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
)

// TestInt_A206AuditEveryWriteAppearsWithLedgerSeq is the A2-06 acceptance
// flow: a freshly bound agent rents, deploys, and cancels a lease through the
// real CLI/API/nodeagent, then reads the wallet audit log via `butler audit`.
// Every ledger-backed write from the flow appears in the audit endpoint with
// the matching ledger_seq; draft creation is audited without a ledger seq
// (drafts append no ledger entry); and rows from another wallet or global
// admin rows never appear.
func TestInt_A206AuditEveryWriteAppearsWithLedgerSeq(t *testing.T) {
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
	for _, build := range []struct{ out, pkg string }{
		{apiBin, "./cmd/api"},
		{butlerBin, "./cmd/butler"},
		{nodeagentBin, "./cmd/nodeagent"},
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
	userID := "u_a206_" + suffix
	walletID := "w_a206_" + suffix
	agentID := "ag_a206_" + suffix
	policyID := "pol_a206_" + suffix
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO users (id, created_at) VALUES ($1, now())`, userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 5000, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}

	// Another wallet's audit row and a global admin row that must never be
	// returned to this wallet.
	otherUser := "u_a206_other_" + suffix
	otherWallet := "w_a206_other_" + suffix
	otherAgent := "ag_a206_other_" + suffix
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO users (id, created_at) VALUES ($1, now())`, otherUser); err != nil {
		t.Fatalf("seed other user: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 100, 0)`, otherWallet, otherUser); err != nil {
		t.Fatalf("seed other wallet: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'other agent', '\x09', $3, 'active', now())`, otherAgent, otherWallet, "fp_other_"+suffix); err != nil {
		t.Fatalf("seed other agent: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO audit_log (agent_id, user_id, action, result, created_at)
		VALUES ($1, $2, 'foreign.secret.action', 'LEAK', now()),
		       (NULL, NULL, 'global.admin.action', 'GLOBAL', now())`, otherAgent, otherUser); err != nil {
		t.Fatalf("seed foreign audit rows: %v", err)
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

	nodeID := "nd_a206_" + suffix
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
	loginCmd := exec.CommandContext(loginCtx, butlerBin, "--api", apiURL, "auth", "login", "--name", "a2 audit agent")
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
		VALUES ($1, $2, 'a2 audit agent', $3, $4, 'active', now())`,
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

	// --- Rent -> deploy -> cancel through the real CLI ---
	code, out, errOut := runCLI("lease", "create", "--node-class", "dgx-spark-128g", "--period", "1d", "--recipe", "rc-12")
	if code != 0 {
		t.Fatalf("lease create exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	var leaseResp api.LeaseResponse
	if err := json.Unmarshal([]byte(out), &leaseResp); err != nil || leaseResp.LeaseId == "" {
		t.Fatalf("decode lease create: %v (%s)", err, out)
	}
	leaseID := leaseResp.LeaseId
	code, out, errOut = runCLI("deploy", "run", leaseID, "--timeout", "60s", "--interval", "100ms")
	if code != 0 {
		t.Fatalf("deploy run exit=%d stderr=%s stdout=%s\nnodeagent:\n%s", code, errOut, out, nodeProc.logs.String())
	}
	code, out, errOut = runCLI("lease", "cancel", leaseID)
	if code != 0 {
		t.Fatalf("lease cancel exit=%d stderr=%s stdout=%s", code, errOut, out)
	}

	// --- Ground truth: every ledger entry written for this lease ---
	rows, err := sqlDB.QueryContext(ctx, `SELECT seq, kind FROM ledger_entries WHERE ref_id = $1 ORDER BY seq`, leaseID)
	if err != nil {
		t.Fatalf("query ledger entries: %v", err)
	}
	ledgerBySeq := map[int64]string{}
	var ledgerKinds []string
	for rows.Next() {
		var seq int64
		var kind string
		if err := rows.Scan(&seq, &kind); err != nil {
			t.Fatalf("scan ledger row: %v", err)
		}
		ledgerBySeq[seq] = kind
		ledgerKinds = append(ledgerKinds, kind)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	for _, want := range []string{
		"lease.signed", "lease.provisioning", "lease.ready",
		"lease.terminating", "billing.rental_hour", "billing.cancelled", "lease.terminated",
	} {
		found := false
		for _, kind := range ledgerKinds {
			if kind == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("ledger entries %v missing %s", ledgerKinds, want)
		}
	}

	// --- Read the audit log through the CLI (paginated) ---
	type auditEntry struct {
		SpecVersion  string    `json:"spec_version"`
		ID           int64     `json:"id"`
		AgentID      string    `json:"agent_id"`
		Action       string    `json:"action"`
		ParamsDigest string    `json:"params_digest"`
		Result       string    `json:"result"`
		LedgerSeq    *int64    `json:"ledger_seq"`
		CreatedAt    time.Time `json:"created_at"`
	}
	var entries []auditEntry
	after := int64(0)
	for page := 0; page < 20; page++ {
		code, out, errOut = runCLI("audit", "--since", "7d", "--agent", agentID,
			"--after", fmt.Sprintf("%d", after), "--limit", "100", "--format", "json")
		if code != 0 {
			t.Fatalf("audit exit=%d stderr=%s stdout=%s", code, errOut, out)
		}
		var pageResp struct {
			SpecVersion string       `json:"spec_version"`
			Entries     []auditEntry `json:"entries"`
			NextCursor  int64        `json:"next_cursor"`
			HasMore     bool         `json:"has_more"`
		}
		if err := json.Unmarshal([]byte(out), &pageResp); err != nil {
			t.Fatalf("decode audit page: %v (%s)", err, out)
		}
		if pageResp.SpecVersion != "1.1" {
			t.Fatalf("audit spec_version = %q", pageResp.SpecVersion)
		}
		for _, e := range pageResp.Entries {
			if e.SpecVersion != "1.1" || e.ID <= 0 || e.Action == "" || e.CreatedAt.IsZero() {
				t.Fatalf("malformed audit entry: %+v", e)
			}
			entries = append(entries, e)
		}
		if !pageResp.HasMore {
			break
		}
		if pageResp.NextCursor <= after {
			t.Fatalf("audit cursor did not advance: %d -> %d", after, pageResp.NextCursor)
		}
		after = pageResp.NextCursor
	}
	if len(entries) == 0 {
		t.Fatal("audit returned no entries")
	}

	entryByLedgerSeq := map[int64]auditEntry{}
	actions := map[string]bool{}
	agentScopedOnly := true
	for i, e := range entries {
		if i > 0 && e.ID <= entries[i-1].ID {
			t.Fatalf("audit entries not ascending: %d then %d", entries[i-1].ID, e.ID)
		}
		if e.AgentID != agentID {
			agentScopedOnly = false
		}
		if strings.Contains(e.Result, "LEAK") {
			t.Fatal("audit leaked foreign result text")
		}
		actions[e.Action] = true
		if e.LedgerSeq != nil {
			if prev, dup := entryByLedgerSeq[*e.LedgerSeq]; dup {
				t.Fatalf("ledger_seq %d appears in two audit entries: %s and %s", *e.LedgerSeq, prev.Action, e.Action)
			}
			entryByLedgerSeq[*e.LedgerSeq] = e
		}
	}
	if !agentScopedOnly {
		t.Fatalf("--agent filter returned entries for another agent: %+v", entries)
	}

	// Every ledger-backed write in the e2e flow appears with its ledger_seq.
	for seq, kind := range ledgerBySeq {
		e, ok := entryByLedgerSeq[seq]
		if !ok {
			t.Fatalf("ledger seq %d (%s) missing from audit output (actions=%v)", seq, kind, actions)
		}
		if e.Action != kind {
			t.Fatalf("audit entry for ledger seq %d has action %q, want %q", seq, e.Action, kind)
		}
	}
	// Draft creation is audited too (no ledger entry is appended for drafts).
	if !actions["lease.created"] {
		t.Fatalf("audit missing lease.created (actions=%v)", actions)
	}
	for _, e := range entries {
		if e.Action == "lease.created" && e.LedgerSeq != nil {
			t.Fatalf("lease.created must not carry a ledger_seq (draft appends no ledger entry): %+v", e)
		}
	}
	// Wallet isolation: foreign/global rows are absent.
	for _, leak := range []string{"foreign.secret.action", "global.admin.action"} {
		if actions[leak] {
			t.Fatalf("audit leaked %s", leak)
		}
	}

	// Markdown mode surfaces the same entries with ledger seqs.
	code, out, errOut = runCLI("audit", "--since", "7d", "--agent", agentID, "--format", "md")
	if code != 0 {
		t.Fatalf("audit md exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	if !strings.Contains(out, "# Audit log") || !strings.Contains(out, "lease.terminated") ||
		!strings.Contains(out, "billing.rental_hour") || strings.Contains(out, "LEAK") {
		t.Fatalf("audit md = %s", out)
	}
}
