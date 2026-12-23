package e2e

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/ledger"
)

// TestInt_A207NightlySummaryAndSLABreachCredit is the A2-07 acceptance flow
// (DESIGN.md §8.4, roadmap A2): a freshly bound agent rents and deploys a
// lease through the real CLI/API/nodeagent; the lease's completed day is
// billed by the real worker, a 10% platform-probe outage is injected into the
// completed period, and the real worker's sla.probe/sla.settle jobs flip the
// lease to breached and apply the 50% SLA credit. The acceptance checks:
//   - `butler reports summary --format md` (the nightly md summary) renders the
//     active lease, benchmark-cited performance, SLA breach and month-to-date
//     rental/credit figures in the wallet timezone/currency;
//   - `butler reports sla --format md` shows the breached lease and the credit
//     with its ledger source_ref;
//   - the wallet balance, credit charge, ledger `sla.credit` entry, events
//     (`sla_breach`, `sla.credit`) and audit row all agree and the region
//     ledger chain verifies.
func TestInt_A207NightlySummaryAndSLABreachCredit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		pg, err := postgres.Run(ctx, "postgres:16",
			postgres.WithDatabase("compute_lease"),
			postgres.WithUsername("lease"),
			postgres.WithPassword("lease"),
			postgres.BasicWaitStrategies(),
		)
		if err != nil {
			t.Fatalf("start postgres container: %v", err)
		}
		testcontainers.CleanupContainer(t, pg)
		dsn, err = pg.ConnectionString(ctx, "sslmode=disable")
		if err != nil {
			t.Fatalf("postgres connection string: %v", err)
		}
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer sqlDB.Close()
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.UpContext(ctx, sqlDB, filepath.Join(repoRoot, "db", "migrations")); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	defer pool.Close()

	binDir := t.TempDir()
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	apiBin := filepath.Join(binDir, "api"+exe)
	butlerBin := filepath.Join(binDir, "butler"+exe)
	nodeagentBin := filepath.Join(binDir, "nodeagent"+exe)
	workerBin := filepath.Join(binDir, "worker"+exe)
	for _, build := range []struct{ out, pkg string }{
		{apiBin, "./cmd/api"},
		{butlerBin, "./cmd/butler"},
		{nodeagentBin, "./cmd/nodeagent"},
		{workerBin, "./cmd/worker"},
	} {
		buildCmd := exec.CommandContext(ctx, "go", "build", "-o", build.out, build.pkg)
		buildCmd.Dir = repoRoot
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("go build %s: %v\n%s", build.pkg, err, out)
		}
	}

	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	userID := "u_a207_" + suffix
	walletID := "w_a207_" + suffix
	agentID := "ag_a207_" + suffix
	policyID := "pol_a207_" + suffix
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO users (id, created_at) VALUES ($1, now())`, userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	// 500 CNY: signing holds 69 (balance 431, held 69); the worker captures
	// 56.99 rental for a full cn-gd day and releases 12.01 (balance 443.01,
	// held 0); the 50% SLA credit is 28.50 (balance 471.51).
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 500, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}

	pki, err := a118CreatePKI(t, filepath.Join(t.TempDir(), "pki"))
	if err != nil {
		t.Fatalf("create node control PKI: %v", err)
	}
	nodeAddr := "127.0.0.1:" + freePort(t)
	apiURL, apiProc := a118StartAPI(t, ctx, apiBin, dsn, []string{
		"NODE_CONTROL_ADDR=" + nodeAddr,
		"NODE_CONTROL_TLS_CERT_FILE=" + pki.serverCertFile,
		"NODE_CONTROL_TLS_KEY_FILE=" + pki.serverKeyFile,
		"NODE_CONTROL_CLIENT_CA_FILE=" + pki.caCertFile,
	})
	defer apiProc.stop()

	nodeID := "nd_a207_" + suffix
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'available')`,
		nodeID, pki.clientCertFP); err != nil {
		t.Fatalf("register node: %v", err)
	}
	a118WaitFor(t, 10*time.Second, "node control TLS listener", nil, func() (bool, error) {
		conn, derr := net.DialTimeout("tcp", nodeAddr, 200*time.Millisecond)
		if derr != nil {
			return false, derr
		}
		_ = conn.Close()
		return true, nil
	})
	nodeEnv := append(os.Environ(),
		"NODE_API_URL=https://"+nodeAddr,
		"NODE_CERT_FILE="+pki.clientCertFile,
		"NODE_KEY_FILE="+pki.clientKeyFile,
		"NODE_CA_FILE="+pki.caCertFile,
		"NODE_SERVER_NAME=localhost",
		"NODE_HEARTBEAT_INTERVAL=100ms",
		"NODE_RUNTIME=dev-cpu",
	)
	nodeProc := a118StartProcess(t, ctx, nodeagentBin, nodeEnv, "nodeagent")
	defer nodeProc.stop()
	a118WaitFor(t, 15*time.Second, "nodeagent heartbeat", func() string { return nodeProc.logs.String() }, func() (bool, error) {
		var seen bool
		if err := sqlDB.QueryRowContext(ctx, `SELECT last_heartbeat IS NOT NULL FROM nodes WHERE id = $1`, nodeID).Scan(&seen); err != nil {
			return false, err
		}
		return seen, nil
	})

	configHome := t.TempDir()
	homeDir := t.TempDir()
	cliEnv := append(os.Environ(),
		"XDG_CONFIG_HOME="+configHome,
		"HOME="+homeDir,
		"BUTLER_KEYCHAIN=file",
		"BUTLER_API_URL="+apiURL,
	)
	runCLI := func(args ...string) (int, string, string) {
		t.Helper()
		runCtx, runCancel := context.WithTimeout(ctx, 45*time.Second)
		defer runCancel()
		cmd := exec.CommandContext(runCtx, butlerBin, append([]string{"--api", apiURL}, args...)...)
		cmd.Env = cliEnv
		var out, errOut bytes.Buffer
		cmd.Stdout = &out
		cmd.Stderr = &errOut
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("butler %v failed to run: %v (stderr=%s)", args, err, errOut.String())
			}
		}
		return code, out.String(), errOut.String()
	}

	// --- Bind the CLI agent via device flow (scripted phone approval) ---
	loginCtx, loginCancel := context.WithTimeout(ctx, 45*time.Second)
	defer loginCancel()
	loginCmd := exec.CommandContext(loginCtx, butlerBin, "--api", apiURL, "auth", "login", "--name", "a2 acceptance agent")
	loginCmd.Env = cliEnv
	loginStdout, err := loginCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var loginErr syncBuffer
	loginCmd.Stderr = &loginErr
	if err := loginCmd.Start(); err != nil {
		t.Fatalf("start butler auth login: %v", err)
	}
	reader := bufio.NewReader(loginStdout)
	firstLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read login prompt: %v (stderr=%s)", err, loginErr.String())
	}
	var prompt struct {
		Status   string `json:"status"`
		UserCode string `json:"user_code"`
	}
	if err := json.Unmarshal([]byte(firstLine), &prompt); err != nil || prompt.Status != "pending" || prompt.UserCode == "" {
		t.Fatalf("decode login prompt: %v line=%s", err, firstLine)
	}
	var agentPubkey []byte
	if err := sqlDB.QueryRowContext(ctx, `SELECT agent_pubkey FROM device_requests WHERE user_code = $1`, prompt.UserCode).Scan(&agentPubkey); err != nil {
		t.Fatalf("query device request: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'a2 acceptance agent', $3, $4, 'active', now())`,
		agentID, walletID, agentPubkey, auth.KeyFingerprint(agentPubkey)); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	a118InsertPolicy(t, ctx, sqlDB, policyID, agentID, 1, a118Policy(agentID, 1, "off"))
	if _, err := sqlDB.ExecContext(ctx, `UPDATE device_requests
		SET status = 'approved', agent_id = $1, scopes = ARRAY['read','lease']
		WHERE user_code = $2`, agentID, prompt.UserCode); err != nil {
		t.Fatalf("approve device request: %v", err)
	}
	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read login result: %v", err)
	}
	if err := loginCmd.Wait(); err != nil {
		t.Fatalf("butler auth login: %v (stderr=%s)", err, loginErr.String())
	}
	if !strings.Contains(string(rest), `"status":"linked"`) {
		t.Fatalf("login result = %s", strings.TrimSpace(string(rest)))
	}

	// --- Rent -> deploy through the real CLI/nodeagent ---
	code, out, errOut := runCLI("lease", "create", "--node-class", "dgx-spark-128g", "--period", "1d", "--recipe", "rc-12")
	if code != 0 {
		t.Fatalf("lease create exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	var leaseResp api.LeaseResponse
	if err := json.Unmarshal([]byte(out), &leaseResp); err != nil || leaseResp.LeaseId == "" || leaseResp.HoldId == nil {
		t.Fatalf("decode lease create: %v (%s)", err, out)
	}
	leaseID := leaseResp.LeaseId
	holdID := *leaseResp.HoldId
	code, out, errOut = runCLI("deploy", "run", leaseID, "--timeout", "60s", "--interval", "100ms")
	if code != 0 {
		t.Fatalf("deploy run exit=%d stderr=%s stdout=%s\nnodeagent:\n%s", code, errOut, out, nodeProc.logs.String())
	}

	// --- Simulate the completed local day (yesterday 00:00 -> today 00:00) ---
	// and inject a 10% platform-probe outage (90 up / 10 down -> 50% credit).
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	nowLocal := time.Now().In(loc)
	todayStart := time.Date(nowLocal.Year(), nowLocal.Month(), nowLocal.Day(), 0, 0, 0, 0, loc)
	periodStart := todayStart.AddDate(0, 0, -1).UTC()
	periodEnd := todayStart.UTC()
	if !periodEnd.Before(time.Now().UTC().Add(time.Second)) {
		t.Fatalf("test clock not after local midnight: periodEnd=%s now=%s", periodEnd, time.Now().UTC())
	}
	if _, err := sqlDB.ExecContext(ctx, `UPDATE leases SET period_start = $2, period_end = $3, period_days = 1 WHERE id = $1`,
		leaseID, periodStart, periodEnd); err != nil {
		t.Fatalf("reshape lease period: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `UPDATE holds SET period_start = $2, period_end = $3, period_days = 1 WHERE id = $1 AND status = 'open'`,
		holdID, periodStart, periodEnd); err != nil {
		t.Fatalf("reshape open hold period: %v", err)
	}
	for i := 0; i < 100; i++ {
		up := i >= 10
		var rtt any
		if up {
			rtt = "10"
		}
		if _, err := sqlDB.ExecContext(ctx, `INSERT INTO sla_samples (lease_id, at, source, up, rtt_ms)
			VALUES ($1, $2, 'platform', $3, $4::numeric)`,
			leaseID, periodStart.Add(time.Duration(i)*time.Minute), up, rtt); err != nil {
			t.Fatalf("insert SLA sample %d: %v", i, err)
		}
	}

	// --- Run the real worker once (all jobs run immediately at startup):
	// billing.hourly charges the 23 billable hours of the day and closes the
	// hold; renewal.evaluate then moves the already-settled lease to expiring;
	// sla.probe observes the 90% period uptime and flips sla_status to breached (+sla_breach);
	// sla.settle applies the 50% credit (28.50) and ledger/event/audit. ---
	workerEnv := append(os.Environ(),
		"DATABASE_URL="+dsn,
		"APP_BASE_URL="+apiURL,
		"ENDPOINT_DOMAIN=localhost",
		"BILLING_INTERVAL=1h",
		"USAGE_INTERVAL=1h",
		"RENEWAL_INTERVAL=1h",
		"LEASE_TIMER_INTERVAL=1h",
		"SLA_PROBE_INTERVAL=1h",
		"SLA_SETTLE_INTERVAL=1h",
		"MIGRATION_OFFER_INTERVAL=1h",
		"WEBHOOK_INTERVAL=1h",
		"EVENTS_RETENTION_INTERVAL=1h",
		"WEBHOOK_SECRET_KEY_FILE="+e2eWebhookKeyFile(t),
	)
	workerProc := a118StartProcess(t, ctx, workerBin, workerEnv, "worker")
	defer workerProc.stop()

	a118WaitFor(t, 40*time.Second, "billing close + SLA breach + credit settlement", func() string { return workerProc.logs.String() }, func() (bool, error) {
		var holdStatus, leaseStatus string
		var settlements, breachEvents, creditEvents int
		err := sqlDB.QueryRowContext(ctx, `SELECT
			h.status,
			l.sla_status,
			(SELECT count(*) FROM sla_period_settlements s
			 WHERE s.lease_id = l.id AND s.period_start = $2 AND s.period_end = $3),
			(SELECT count(*) FROM events e
			 WHERE e.type = 'sla_breach' AND e.payload->>'lease_id' = l.id),
			(SELECT count(*) FROM events e
			 WHERE e.type = 'sla.credit' AND e.payload->>'lease_id' = l.id)
			FROM leases l JOIN holds h ON h.lease_id = l.id
			WHERE l.id = $1 AND h.id = $4`,
			leaseID, periodStart, periodEnd, holdID).Scan(&holdStatus, &leaseStatus, &settlements, &breachEvents, &creditEvents)
		if err != nil {
			return false, err
		}
		return holdStatus != "open" && leaseStatus == "breached" &&
			settlements == 1 && breachEvents >= 1 && creditEvents == 1, nil
	})
	workerProc.stop()

	// --- Ground truth: 23 rental hours (the hour with platform-down samples is not billed, C-5) (56.99), 50% credit (28.50), wallet 471.51 ---
	var rentalOK, holdOK, walletOK, settlementOK bool
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) = 23 AND COALESCE(SUM(amount), 0) = 56.99
		FROM charges WHERE lease_id = $1 AND kind = 'rental_hour'`, leaseID).Scan(&rentalOK); err != nil || !rentalOK {
		t.Fatalf("rental charges check = %v err=%v, want 23 hours summing 56.99", rentalOK, err)
	}
	if err := sqlDB.QueryRowContext(ctx, `SELECT status = 'released' AND captured = 56.99
		FROM holds WHERE id = $1`, holdID).Scan(&holdOK); err != nil || !holdOK {
		t.Fatalf("hold check = %v err=%v, want released/captured 56.99", holdOK, err)
	}
	if err := sqlDB.QueryRowContext(ctx, `SELECT balance = 471.51 AND held = 0 FROM wallets WHERE id = $1`, walletID).Scan(&walletOK); err != nil || !walletOK {
		t.Fatalf("wallet balance check = %v err=%v, want balance 471.51 held 0", walletOK, err)
	}
	var creditChargeID string
	var settlementLedgerSeq int64
	if err := sqlDB.QueryRowContext(ctx, `SELECT credit_percent = 0.50 AND rental_amount = 56.99 AND credit_amount = 28.50
		AND currency = 'CNY' AND uptime = 0.90 AND charge_id IS NOT NULL AND ledger_seq IS NOT NULL
		FROM sla_period_settlements WHERE lease_id = $1 AND period_start = $2 AND period_end = $3`,
		leaseID, periodStart, periodEnd).Scan(&settlementOK); err != nil || !settlementOK {
		t.Fatalf("settlement check = %v err=%v, want 50%% credit 28.50 on 56.99 rental", settlementOK, err)
	}
	if err := sqlDB.QueryRowContext(ctx, `SELECT charge_id, ledger_seq FROM sla_period_settlements
		WHERE lease_id = $1 AND period_start = $2 AND period_end = $3`, leaseID, periodStart, periodEnd).
		Scan(&creditChargeID, &settlementLedgerSeq); err != nil {
		t.Fatalf("query settlement ids: %v", err)
	}
	var ledgerKind string
	if err := sqlDB.QueryRowContext(ctx, `SELECT kind FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`,
		settlementLedgerSeq).Scan(&ledgerKind); err != nil || ledgerKind != "sla.credit" {
		t.Fatalf("ledger entry kind = %q err=%v, want sla.credit", ledgerKind, err)
	}
	var creditAuditOK, creditEventOK, breachEventOK bool
	if err := sqlDB.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM audit_log WHERE action = 'sla.credit' AND ledger_seq = $1 AND agent_id = $2)`,
		settlementLedgerSeq, agentID).Scan(&creditAuditOK); err != nil || !creditAuditOK {
		t.Fatalf("sla.credit audit check = %v err=%v", creditAuditOK, err)
	}
	if err := sqlDB.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM events WHERE type = 'sla.credit' AND payload->>'lease_id' = $1
		  AND payload->>'reason' = 'sla_credit' AND payload->'credit_amount'->>'amount' = '28.50'
		  AND payload->'credit_amount'->>'currency' = 'CNY' AND (payload->>'ledger_seq')::bigint = $2)`,
		leaseID, settlementLedgerSeq).Scan(&creditEventOK); err != nil || !creditEventOK {
		t.Fatalf("sla.credit event check = %v err=%v", creditEventOK, err)
	}
	if err := sqlDB.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM events WHERE type = 'sla_breach' AND payload->>'lease_id' = $1
		  AND payload->>'to' = 'breached' AND payload->>'uptime' = '0.900000')`,
		leaseID).Scan(&breachEventOK); err != nil || !breachEventOK {
		t.Fatalf("sla_breach event check = %v err=%v", breachEventOK, err)
	}
	var maxSeq int64
	if err := sqlDB.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM ledger_entries WHERE region_id = 'cn-gd'`).Scan(&maxSeq); err != nil || maxSeq < 1 {
		t.Fatalf("max ledger seq = %d err=%v", maxSeq, err)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, maxSeq); err != nil {
		t.Fatalf("ledger.VerifyRegion(1..%d): %v", maxSeq, err)
	}

	// --- Nightly md summary (DESIGN.md §8.4: butler reports summary --format md) ---
	code, out, errOut = runCLI("reports", "summary", "--format", "md")
	if code != 0 {
		t.Fatalf("reports summary md exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	summaryMD := out
	wantSummary := []string{
		"# Report: summary",
		"- Region: cn-gd",
		"- Currency: CNY",
		"(Asia/Shanghai)",
		"- Active leases: 1 (expiring: 1)",
		"- Month-to-date net:",
		"## Performance by model",
		"| DeepSeek-V4.1-Flash | 1 | 52 | 1500 | bm-2026-12-dgxspark-dsv41f-fp8 |",
		"## Cost breakdown",
		"- Breached leases: 1",
		"## Suggestions",
		"sla_breach_recorded: 1 lease(s) are in breach",
	}
	for _, want := range wantSummary {
		if !strings.Contains(summaryMD, want) {
			t.Errorf("nightly summary md missing %q:\n%s", want, summaryMD)
		}
	}
	monthStart := time.Date(nowLocal.Year(), nowLocal.Month(), 1, 0, 0, 0, 0, loc).UTC()
	if !periodStart.Before(monthStart) {
		for _, want := range []string{"rental 56.99 CNY", "credits 28.50 CNY", "- Month-to-date net: 28.49 CNY"} {
			if !strings.Contains(summaryMD, want) {
				t.Errorf("nightly summary md missing month-to-date figure %q:\n%s", want, summaryMD)
			}
		}
	}
	if strings.Contains(summaryMD, "LEAK") {
		t.Fatalf("summary md leaked foreign text")
	}

	// --- SLA report: breached lease + credit visible with ledger source_ref ---
	code, out, errOut = runCLI("reports", "sla", "--format", "md")
	if code != 0 {
		t.Fatalf("reports sla md exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	slaMD := out
	ledgerSource := "ledger:cn-gd:" + strconv.FormatInt(settlementLedgerSeq, 10)
	wantSLA := []string{
		"# Report: sla",
		"| " + leaseID + " | breached |",
		"## Breaches",
		leaseID,
		"## Credits",
		"- Total: 28.50 CNY",
		"- Entries: 1",
		creditChargeID,
		"28.50 CNY",
		ledgerSource,
	}
	for _, want := range wantSLA {
		if !strings.Contains(slaMD, want) {
			t.Errorf("SLA report md missing %q:\n%s", want, slaMD)
		}
	}

	// --- Credit + breach are visible to the agent through events poll too ---
	code, out, errOut = runCLI("events", "poll", "--after", "0", "--limit", "100")
	if code != 0 {
		t.Fatalf("events poll exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	var pollResp struct {
		Events []struct {
			Type    string          `json:"type"`
			Payload json.RawMessage `json:"payload"`
		} `json:"events"`
	}
	if err := json.Unmarshal([]byte(out), &pollResp); err != nil {
		t.Fatalf("decode events poll: %v (%s)", err, out)
	}
	seenBreach, seenCredit := false, false
	for _, ev := range pollResp.Events {
		var p struct {
			LeaseID string `json:"lease_id"`
		}
		_ = json.Unmarshal(ev.Payload, &p)
		if p.LeaseID != leaseID {
			continue
		}
		if ev.Type == "sla_breach" {
			seenBreach = true
		}
		if ev.Type == "sla.credit" {
			seenCredit = true
		}
	}
	if !seenBreach || !seenCredit {
		t.Fatalf("events poll missing SLA breach/credit for %s (breach=%v credit=%v)", leaseID, seenBreach, seenCredit)
	}
}
