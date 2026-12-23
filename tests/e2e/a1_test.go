package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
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
	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
)

// TestInt_A118RentDeployKeyRenewalPerMode is the A1 acceptance flow:
//
//	bind -> quote -> rent 1 day -> deploy (real nodeagent over mTLS) -> endpoint key
//	     -> renewal per mode: auto renews via worker, ask needs one human approval,
//	        off expires and grace-terminates.
//
// Human interaction is limited to binding + one renewal approval (scripted DB
// approval as in A0-15/A1-10; WebAuthn passkey UI is covered by A1-04).
func TestInt_A118RentDeployKeyRenewalPerMode(t *testing.T) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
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

	// Build real API, CLI, nodeagent and worker binaries.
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

	// Seed region, user and wallet.
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	userID := "u_a1_" + suffix
	walletID := "w_a1_" + suffix
	agentID := "ag_a1_" + suffix
	policyID := "pol_a1_" + suffix
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO users (id, created_at) VALUES ($1, now())`, userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 5000, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}

	// mTLS node control channel for the real nodeagent binary.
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

	nodeID := "nd_a1_" + suffix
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

	// Fresh isolated CLI agent.
	configHome := t.TempDir()
	homeDir := t.TempDir()
	credPath := filepath.Join(configHome, "butler", "credentials.json")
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

	// --- Binding: butler auth login + scripted phone approval ---
	loginCtx, loginCancel := context.WithTimeout(ctx, 45*time.Second)
	defer loginCancel()
	loginCmd := exec.CommandContext(loginCtx, butlerBin, "--api", apiURL, "auth", "login", "--name", "a1 acceptance agent")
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
		Status          string `json:"status"`
		KeyFingerprint  string `json:"key_fingerprint"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
	}
	if err := json.Unmarshal([]byte(firstLine), &prompt); err != nil || prompt.Status != "pending" || prompt.UserCode == "" {
		t.Fatalf("decode login prompt: %v line=%s", err, firstLine)
	}
	var agentPubkey []byte
	if err := sqlDB.QueryRowContext(ctx, `SELECT agent_pubkey FROM device_requests WHERE user_code = $1`, prompt.UserCode).Scan(&agentPubkey); err != nil {
		t.Fatalf("query device request: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'a1 acceptance agent', $3, $4, 'active', now())`,
		agentID, walletID, agentPubkey, auth.KeyFingerprint(agentPubkey)); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	basePolicy := a118Policy(agentID, 1, "auto")
	a118InsertPolicy(t, ctx, sqlDB, policyID, agentID, 1, basePolicy)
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
	var linked struct {
		Status        string `json:"status"`
		AgentID       string `json:"agent_id"`
		PolicyVersion int    `json:"policy_version"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(rest))), &linked); err != nil ||
		linked.Status != "linked" || linked.AgentID != agentID || linked.PolicyVersion != 1 {
		t.Fatalf("login result = %+v err=%v raw=%s", linked, err, strings.TrimSpace(string(rest)))
	}
	if info, err := os.Stat(credPath); err != nil || info.Size() == 0 {
		t.Fatalf("credentials file missing after login: %v", err)
	}

	// --- 1. Quote by model + budget ---
	code, out, errOut := runCLI("quote", "lease", "--model", "DeepSeek-V4.1-Flash", "--budget-day", "69", "--region", "cn-gd")
	if code != 0 {
		t.Fatalf("quote lease exit=%d stderr=%s", code, errOut)
	}
	var quote api.LeaseQuote
	if err := json.Unmarshal([]byte(out), &quote); err != nil {
		t.Fatalf("decode lease quote: %v (%s)", err, out)
	}
	if quote.NodeClass != "dgx-spark-128g" || quote.RecipeId != "rc-12" || quote.ListRatePerDay.Amount != "69.00" ||
		quote.PrepayHold.Amount != "69.00" || !quote.Fit.Fits {
		t.Fatalf("lease quote = %+v", quote)
	}

	// --- 2. Rent 1 day (create + sign) ---
	code, out, errOut = runCLI("lease", "create", "--node-class", "dgx-spark-128g", "--period", "1d", "--recipe", "rc-12")
	if code != 0 {
		t.Fatalf("lease create exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	var autoLease api.LeaseResponse
	if err := json.Unmarshal([]byte(out), &autoLease); err != nil {
		t.Fatalf("decode lease create: %v (%s)", err, out)
	}
	if autoLease.State != "signed" || autoLease.LeaseId == "" || autoLease.HoldId == nil ||
		!strings.HasPrefix(autoLease.ContractHash, "sha256:") || autoLease.LedgerSeq == nil {
		t.Fatalf("auto lease = %+v", autoLease)
	}

	// --- 3. Deploy via real nodeagent over mTLS ---
	code, out, errOut = runCLI("deploy", "run", autoLease.LeaseId, "--timeout", "60s", "--interval", "100ms")
	if code != 0 {
		t.Fatalf("deploy run exit=%d stderr=%s stdout=%s\nnodeagent:\n%s", code, errOut, out, nodeProc.logs.String())
	}
	var deployStatus api.DeployStatusResponse
	if err := json.Unmarshal([]byte(out), &deployStatus); err != nil {
		t.Fatalf("decode deploy status: %v (%s)", err, out)
	}
	if deployStatus.Status != "ready" || deployStatus.LeaseState != "active" || deployStatus.NodeId == nil ||
		*deployStatus.NodeId != nodeID {
		t.Fatalf("deploy status = %+v", deployStatus)
	}
	var stageNames []string
	for _, st := range deployStatus.Stages {
		stageNames = append(stageNames, st.Stage)
	}
	if strings.Join(stageNames, ",") != "scheduling,pulling,healthcheck,ready" {
		t.Fatalf("deploy stages = %v", stageNames)
	}
	var ledgerKinds []string
	rows, err := sqlDB.QueryContext(ctx, `SELECT kind FROM ledger_entries WHERE ref_id = $1 ORDER BY seq`, autoLease.LeaseId)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var kind string
		if err := rows.Scan(&kind); err != nil {
			t.Fatal(err)
		}
		ledgerKinds = append(ledgerKinds, kind)
	}
	_ = rows.Close()
	if strings.Join(ledgerKinds, ",") != "lease.signed,lease.provisioning,lease.ready" {
		t.Fatalf("auto lease ledger kinds = %v", ledgerKinds)
	}

	// --- 4. Endpoint key (plaintext shown once; hashed in DB; no browser) ---
	code, out, errOut = runCLI("endpoint", "key", "create")
	if code != 0 {
		t.Fatalf("endpoint key create exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	var endpointKey api.EndpointKeyCreatedResponse
	if err := json.Unmarshal([]byte(out), &endpointKey); err != nil {
		t.Fatalf("decode endpoint key: %v (%s)", err, out)
	}
	expectedHostPrefix := "https://" + strings.ReplaceAll(strings.ToLower(autoLease.LeaseId), "_", "-") + ".cn-gd."
	if endpointKey.LeaseId != autoLease.LeaseId || !strings.HasPrefix(endpointKey.ApiKey, "qlk_cn-gd_") ||
		endpointKey.Last4 != endpointKey.ApiKey[len(endpointKey.ApiKey)-4:] ||
		endpointKey.LeaseStatus != "active" || !strings.HasPrefix(endpointKey.Url, expectedHostPrefix) {
		t.Fatalf("endpoint key = %+v", endpointKey)
	}
	var storedHash []byte
	var storedLast4 string
	if err := sqlDB.QueryRowContext(ctx, `SELECT key_hash, last4 FROM endpoint_keys WHERE id = $1`, endpointKey.KeyId).
		Scan(&storedHash, &storedLast4); err != nil {
		t.Fatalf("query endpoint key: %v", err)
	}
	wantHash := sha256.Sum256([]byte(endpointKey.ApiKey))
	if !bytes.Equal(storedHash, wantHash[:]) || storedLast4 != endpointKey.Last4 {
		t.Fatalf("stored endpoint key hash/last4 mismatch")
	}
	for _, table := range []string{"events", "audit_log"} {
		var leaks int
		query := fmt.Sprintf(`SELECT count(*) FROM %s WHERE payload::text LIKE '%%' || $1::text || '%%'`, table)
		if table == "audit_log" {
			query = `SELECT count(*) FROM audit_log WHERE coalesce(result,'') LIKE '%' || $1::text || '%'`
		}
		if err := sqlDB.QueryRowContext(ctx, query, endpointKey.ApiKey).Scan(&leaks); err != nil {
			t.Fatalf("scan %s for plaintext: %v", table, err)
		}
		if leaks != 0 {
			t.Fatalf("%s leaked endpoint key plaintext", table)
		}
	}
	var idemLeaks int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM idempotency WHERE response_body::text LIKE '%' || $1::text || '%'`, endpointKey.ApiKey).Scan(&idemLeaks); err != nil {
		t.Fatalf("scan idempotency for plaintext: %v", err)
	}
	if idemLeaks != 0 {
		t.Fatalf("idempotency response persisted endpoint key plaintext")
	}
	code, out, errOut = runCLI("endpoint", "show", autoLease.LeaseId)
	if code != 0 || !strings.Contains(out, endpointKey.KeyId) || strings.Contains(out, endpointKey.ApiKey) || strings.Contains(out, "api_key") {
		t.Fatalf("endpoint show exit=%d stderr=%s stdout=%s", code, errOut, out)
	}

	// --- 5. Renewal mode auto: worker renews 1 day with no confirmation ---
	autoDue := a118MakeRenewalDue(t, ctx, sqlDB, autoLease.LeaseId, *autoLease.HoldId, walletID, suffix+"_auto", time.Now().UTC(), "66.40")
	worker := a118StartWorker(t, ctx, workerBin, dsn, apiURL)
	a118WaitFor(t, 25*time.Second, "auto renewal via worker", func() string { return worker.logs.String() }, func() (bool, error) {
		var state string
		var periodEnd time.Time
		if err := sqlDB.QueryRowContext(ctx, `SELECT state, period_end FROM leases WHERE id = $1`, autoLease.LeaseId).
			Scan(&state, &periodEnd); err != nil {
			return false, err
		}
		return state == lease.StateActive && periodEnd.Equal(autoDue.NewEnd), nil
	})
	worker.stop()
	var autoRenewEvents int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE type = 'lease.renewed' AND payload->>'lease_id' = $1`, autoLease.LeaseId).
		Scan(&autoRenewEvents); err != nil || autoRenewEvents != 1 {
		t.Fatalf("auto lease.renewed events = %d err=%v", autoRenewEvents, err)
	}
	var autoLedgerRenewed int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.renewed'`, autoLease.LeaseId).
		Scan(&autoLedgerRenewed); err != nil || autoLedgerRenewed != 1 {
		t.Fatalf("auto lease.renewed ledger = %d err=%v", autoLedgerRenewed, err)
	}
	var autoHolds int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1 AND status = 'open'`, autoLease.LeaseId).
		Scan(&autoHolds); err != nil || autoHolds != 2 {
		t.Fatalf("auto open holds = %d err=%v, want 2", autoHolds, err)
	}

	// --- 6. Renewal mode ask: pending_confirmation + one human approval ---
	a118InsertPolicy(t, ctx, sqlDB, policyID, agentID, 2, a118Policy(agentID, 2, "ask"))
	askLease := a118CreateLeaseCLI(t, runCLI)
	a118ActivateSignedLease(t, ctx, pool, askLease.LeaseId)
	askDue := a118MakeRenewalDue(t, ctx, sqlDB, askLease.LeaseId, *askLease.HoldId, walletID, suffix+"_ask", time.Now().UTC(), "60.00")
	code, out, errOut = runCLI("lease", "renew", askLease.LeaseId)
	if code != 3 {
		t.Fatalf("ask renew exit=%d want 3 stderr=%s stdout=%s", code, errOut, out)
	}
	var pending api.PendingConfirmationResponse
	if err := json.Unmarshal([]byte(out), &pending); err != nil {
		t.Fatalf("decode pending renewal: %v (%s)", err, out)
	}
	if pending.Status != api.PendingConfirmation || pending.ConfirmationId == "" ||
		!strings.Contains(pending.RetryWith, "/v1/confirmations/") ||
		!strings.HasPrefix(pending.Qr, "data:image/png;base64,") {
		t.Fatalf("pending renewal = %+v", pending)
	}
	var askState, confStatus, confKind string
	if err := sqlDB.QueryRowContext(ctx, `SELECT state FROM leases WHERE id = $1`, askLease.LeaseId).Scan(&askState); err != nil || askState != lease.StateExpiring {
		t.Fatalf("ask lease state = %q err=%v, want expiring", askState, err)
	}
	if err := sqlDB.QueryRowContext(ctx, `SELECT status, kind FROM confirmations WHERE id = $1`, pending.ConfirmationId).
		Scan(&confStatus, &confKind); err != nil || confStatus != "pending" || confKind != "renew" {
		t.Fatalf("renew confirmation status=%q kind=%q err=%v", confStatus, confKind, err)
	}
	// The one human approval in this flow (scripted phone approval).
	const approvalToken = "qht_a118_single_approval_token"
	a118ApproveRenewalConfirmation(t, ctx, sqlDB, pending.ConfirmationId, userID, approvalToken, time.Now().UTC())
	code, out, errOut = runCLI("lease", "renew", askLease.LeaseId,
		"--confirmation-id", pending.ConfirmationId, "--human-token", approvalToken)
	if code != 0 {
		t.Fatalf("approved ask renew exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	var renewed api.LeaseRenewalResponse
	if err := json.Unmarshal([]byte(out), &renewed); err != nil {
		t.Fatalf("decode renewal: %v (%s)", err, out)
	}
	if renewed.Action != "renewed" || renewed.Mode != "ask" || renewed.ReasonCode == nil ||
		*renewed.ReasonCode != lease.ReasonRenewalApproved || renewed.Hold.Amount != "69.00" ||
		!renewed.PeriodEnd.Equal(askDue.NewEnd) {
		t.Fatalf("ask renewal = %+v", renewed)
	}
	var askRowStatus string
	if err := sqlDB.QueryRowContext(ctx, `SELECT state FROM leases WHERE id = $1`, askLease.LeaseId).Scan(&askRowStatus); err != nil || askRowStatus != lease.StateActive {
		t.Fatalf("ask lease after renewal = %q err=%v", askRowStatus, err)
	}
	if err := sqlDB.QueryRowContext(ctx, `SELECT status FROM confirmations WHERE id = $1`, pending.ConfirmationId).Scan(&confStatus); err != nil || confStatus != "consumed" {
		t.Fatalf("ask confirmation after renewal = %q err=%v, want consumed", confStatus, err)
	}
	var tokenUsed bool
	if err := sqlDB.QueryRowContext(ctx, `SELECT used_at IS NOT NULL FROM human_tokens WHERE confirmation_id = $1`, pending.ConfirmationId).
		Scan(&tokenUsed); err != nil || !tokenUsed {
		t.Fatalf("human token used=%v err=%v, want true", tokenUsed, err)
	}
	// Exactly one approval across the entire flow.
	var approvals int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM confirmations WHERE agent_id = $1 AND status IN ('approved','consumed')`, agentID).
		Scan(&approvals); err != nil || approvals != 1 {
		t.Fatalf("approvals = %d err=%v, want exactly 1", approvals, err)
	}
	var proposals int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM policy_proposals WHERE agent_id = $1`, agentID).Scan(&proposals); err != nil || proposals != 0 {
		t.Fatalf("policy proposals = %d err=%v, want 0", proposals, err)
	}

	// --- 7. Renewal mode off: expires; grace timer settles and terminates ---
	a118InsertPolicy(t, ctx, sqlDB, policyID, agentID, 3, a118Policy(agentID, 3, "off"))
	offLease := a118CreateLeaseCLI(t, runCLI)
	a118ActivateSignedLease(t, ctx, pool, offLease.LeaseId)
	code, out, errOut = runCLI("endpoint", "key", "create", offLease.LeaseId)
	if code != 0 {
		t.Fatalf("off lease endpoint key create exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	var offKey api.EndpointKeyCreatedResponse
	if err := json.Unmarshal([]byte(out), &offKey); err != nil {
		t.Fatalf("decode off lease endpoint key: %v (%s)", err, out)
	}
	a118MakeSimpleDue(t, ctx, sqlDB, offLease.LeaseId, time.Now().UTC())
	code, out, errOut = runCLI("lease", "renew", offLease.LeaseId)
	if code != 0 {
		t.Fatalf("off renew exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	var expiring api.LeaseRenewalResponse
	if err := json.Unmarshal([]byte(out), &expiring); err != nil {
		t.Fatalf("decode off renewal: %v (%s)", err, out)
	}
	if expiring.Action != "expiring" || expiring.ReasonCode == nil || *expiring.ReasonCode != lease.ReasonRenewalOff {
		t.Fatalf("off renewal = %+v", expiring)
	}
	var offConfirms int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM confirmations WHERE kind = 'renew' AND subject->>'lease_id' = $1`, offLease.LeaseId).
		Scan(&offConfirms); err != nil || offConfirms != 0 {
		t.Fatalf("off renewal confirmations = %d err=%v, want 0", offConfirms, err)
	}
	// Move the expiring lease past its grace period; the worker's lease.timers
	// settles the hold and terminates the lease.
	now := time.Now().UTC()
	pastStart := now.Add(-49 * time.Hour)
	pastEnd := now.Add(-25 * time.Hour)
	if _, err := sqlDB.ExecContext(ctx, `UPDATE leases SET period_start = $2, period_end = $3 WHERE id = $1`, offLease.LeaseId, pastStart, pastEnd); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `UPDATE holds SET period_start = $2, period_end = $3 WHERE lease_id = $1 AND status = 'open'`, offLease.LeaseId, pastStart, pastEnd); err != nil {
		t.Fatal(err)
	}
	worker = a118StartWorker(t, ctx, workerBin, dsn, apiURL)
	a118WaitFor(t, 25*time.Second, "off-lease grace termination", func() string { return worker.logs.String() }, func() (bool, error) {
		var state string
		if err := sqlDB.QueryRowContext(ctx, `SELECT state FROM leases WHERE id = $1`, offLease.LeaseId).Scan(&state); err != nil {
			return false, err
		}
		return state == lease.StateTerminated, nil
	})
	worker.stop()
	var offOpenHolds, offTerminatedLedger int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1 AND status = 'open'`, offLease.LeaseId).Scan(&offOpenHolds); err != nil || offOpenHolds != 0 {
		t.Fatalf("off lease open holds = %d err=%v, want 0", offOpenHolds, err)
	}
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.terminated'`, offLease.LeaseId).Scan(&offTerminatedLedger); err != nil || offTerminatedLedger != 1 {
		t.Fatalf("off lease terminated ledger = %d err=%v, want 1", offTerminatedLedger, err)
	}
	var keyRevoked bool
	if err := sqlDB.QueryRowContext(ctx, `SELECT revoked_at IS NOT NULL FROM endpoint_keys WHERE id = $1`, offKey.KeyId).Scan(&keyRevoked); err != nil || !keyRevoked {
		t.Fatalf("off lease endpoint key revoked=%v err=%v, want true", keyRevoked, err)
	}
	var revokeEvents int
	if err := sqlDB.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.key_revoked' AND payload->>'lease_id' = $1 AND payload->>'reason' = 'lease_ended'`, offLease.LeaseId).
		Scan(&revokeEvents); err != nil || revokeEvents != 1 {
		t.Fatalf("off lease endpoint.key_revoked events = %d err=%v, want 1", revokeEvents, err)
	}

	// Ledger chain stays intact through the full lifecycle.
	var maxSeq int64
	if err := sqlDB.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM ledger_entries WHERE region_id = 'cn-gd'`).Scan(&maxSeq); err != nil {
		t.Fatal(err)
	}
	if maxSeq == 0 {
		t.Fatal("ledger has no entries after acceptance flow")
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, maxSeq); err != nil {
		t.Fatalf("ledger.VerifyRegion: %v", err)
	}

	elapsed := time.Since(start)
	if elapsed >= 8*time.Minute {
		t.Errorf("A1 acceptance flow took %s, want < 8m", elapsed)
	} else {
		t.Logf("A1 acceptance flow completed in %s (auto/ask/off renewal modes, ledger seq 1..%d)", elapsed.Round(time.Millisecond), maxSeq)
	}
}

func a118Policy(agentID string, version int, mode string) policy.Policy {
	return policy.Policy{
		Agent:    agentID,
		Version:  version,
		Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax:       "200.00",
			SpendPerMonthMax:       "3000.00",
			UsagePerLeasePerDayMax: "50.00",
			MaxConcurrentLeases:    4,
		},
		Renewal: policy.Renewal{
			Mode:                           mode,
			RenewPeriodDays:                1,
			MaxCostPerRenewal:              "80.00",
			IfLastPeriodActualCostPerDayLe: "69.00",
			IfSLARolling7dGe:               "0.99",
		},
	}
}

func a118InsertPolicy(t *testing.T, ctx context.Context, sqlDB *sql.DB, policyID, agentID string, version int, pol policy.Policy) {
	t.Helper()
	body, hash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatalf("canonical policy v%d: %v", version, err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, $2, $3, $4::jsonb, $5, now())`, policyID, version, agentID, string(body), hash[:]); err != nil {
		t.Fatalf("insert policy v%d: %v", version, err)
	}
}

func a118CreateLeaseCLI(t *testing.T, runCLI func(args ...string) (int, string, string)) api.LeaseResponse {
	t.Helper()
	code, out, errOut := runCLI("lease", "create", "--node-class", "dgx-spark-128g", "--period", "1d", "--recipe", "rc-12")
	if code != 0 {
		t.Fatalf("lease create exit=%d stderr=%s stdout=%s", code, errOut, out)
	}
	var res api.LeaseResponse
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.State != "signed" || res.HoldId == nil {
		t.Fatalf("lease create result = %+v err=%v out=%s", res, err, out)
	}
	return res
}

// a118ActivateSignedLease transitions a signed lease to active through the real
// lease state machine service (used for the ask/off renewal-mode leases that
// do not consume a second node).
func a118ActivateSignedLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID string) {
	t.Helper()
	svc, err := lease.NewRenewalService(pool, pricing.DefaultCatalog(), lease.Config{
		AppBaseURL: "https://app.ql.example",
		Now:        time.Now,
	})
	if err != nil {
		t.Fatalf("lease.NewRenewalService: %v", err)
	}
	var version int
	if err := pool.QueryRow(ctx, `SELECT version FROM leases WHERE id = $1`, leaseID).Scan(&version); err != nil {
		t.Fatalf("query lease version: %v", err)
	}
	tr1, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: leaseID, ExpectedVersion: version, Trigger: lease.TriggerSchedulingOK,
	})
	if err != nil {
		t.Fatalf("Transition scheduling_ok: %v", err)
	}
	tr2, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: leaseID, ExpectedVersion: tr1.Version, Trigger: lease.TriggerHealthcheckPass,
	})
	if err != nil || tr2.To != lease.StateActive {
		t.Fatalf("Transition healthcheck_pass = %+v err=%v", tr2, err)
	}
}

type a118Due struct {
	CurrentEnd time.Time
	NewEnd     time.Time
}

// a118MakeRenewalDue reshapes a freshly active lease into a second-period lease
// whose completed prior period cost prevCharges and whose current period is in
// the 24h renewal notice window (current period started 10m ago so hourly
// billing has no completed windows to capture).
func a118MakeRenewalDue(t *testing.T, ctx context.Context, sqlDB *sql.DB, leaseID, holdID, walletID, suffix string, now time.Time, prevCharges string) a118Due {
	t.Helper()
	now = now.UTC().Truncate(time.Microsecond)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	currentStart := now.Add(-10 * time.Minute).UTC()
	currentEnd := now.Add(2 * time.Hour).UTC()
	leaseStart := currentStart.Add(-24 * time.Hour)
	if _, err := sqlDB.ExecContext(ctx, `UPDATE leases SET period_start = $2, period_end = $3, period_days = 1 WHERE id = $1`,
		leaseID, leaseStart, currentEnd); err != nil {
		t.Fatalf("reshape lease periods: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `UPDATE holds
		SET period_start = $2, period_end = $3, status = 'released', captured = $4::numeric, period_days = 1
		WHERE id = $1`, holdID, leaseStart, currentStart, prevCharges); err != nil {
		t.Fatalf("close previous hold: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO charges (
		id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq
	) VALUES ($1, $2, 'rental_hour', $3::numeric, 'CNY', $4, $5, 1)`,
		"chprev_"+suffix, leaseID, prevCharges, leaseStart, currentStart); err != nil {
		t.Fatalf("insert previous period charge: %v", err)
	}
	currentHoldID := "hd_a1_cur_" + suffix
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO holds (
		id, lease_id, wallet_id, amount, currency, period_start, period_end, status, captured, period_days
	) VALUES ($1, $2, $3, 69, 'CNY', $4, $5, 'open', 0, 1)`,
		currentHoldID, leaseID, walletID, currentStart, currentEnd); err != nil {
		t.Fatalf("insert current hold: %v", err)
	}
	// Capture the previous period's rental charge; the released remainder and
	// the new current hold cancel out in held, so only balance moves.
	if _, err := sqlDB.ExecContext(ctx, `UPDATE wallets SET balance = balance - $2::numeric WHERE id = $1`, walletID, prevCharges); err != nil {
		t.Fatalf("settle previous period on wallet: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO sla_samples (lease_id, at, source, up, rtt_ms)
		VALUES ($1, $2, 'platform', true, 10)`, leaseID, now.Add(-time.Hour)); err != nil {
		t.Fatalf("insert SLA sample: %v", err)
	}
	return a118Due{
		CurrentEnd: currentEnd,
		NewEnd:     currentEnd.In(loc).AddDate(0, 0, 1).UTC(),
	}
}

func a118MakeSimpleDue(t *testing.T, ctx context.Context, sqlDB *sql.DB, leaseID string, now time.Time) {
	t.Helper()
	periodEnd := now.UTC().Add(2 * time.Hour).Truncate(time.Microsecond)
	if _, err := sqlDB.ExecContext(ctx, `UPDATE leases SET period_end = $2 WHERE id = $1`, leaseID, periodEnd); err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `UPDATE holds SET period_end = $2 WHERE lease_id = $1 AND status = 'open'`, leaseID, periodEnd); err != nil {
		t.Fatal(err)
	}
}

func a118ApproveRenewalConfirmation(t *testing.T, ctx context.Context, sqlDB *sql.DB, confID, userID, token string, now time.Time) {
	t.Helper()
	res, err := sqlDB.ExecContext(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1 AND status = 'pending'`, confID, now)
	if err != nil {
		t.Fatalf("approve confirmation: %v", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("approve confirmation rows = %d, want 1", n)
	}
	hash := sha256.Sum256([]byte(token))
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, hash[:], confID, userID, now.Add(15*time.Minute)); err != nil {
		t.Fatalf("insert human token: %v", err)
	}
}

func a118StartAPI(t *testing.T, parent context.Context, apiBin, dsn string, extraEnv []string) (string, *apiProcess) {
	t.Helper()
	// The WebAuthn RP ID is derived from APP_BASE_URL and must be a domain,
	// never an IP address, so clients address the loopback API as localhost.
	port := freePort(t)
	addr := "127.0.0.1:" + port
	apiURL := "http://localhost:" + port
	env := append(os.Environ(),
		"DATABASE_URL="+dsn,
		"ADDR="+addr,
		"APP_BASE_URL="+apiURL,
		"SESSION_SECRET=0123456789abcdef0123456789abcdef",
		"SECURE_COOKIES=false",
		"DEV_FAKE_PAYMENTS=true",
		"DEV_EPHEMERAL_PLATFORM_SIGNER=true",
		"WEBHOOK_SECRET_KEY_FILE="+e2eWebhookKeyFile(t),
	)
	env = append(env, extraEnv...)
	apiCtx, cancel := context.WithCancel(parent)
	cmd := exec.CommandContext(apiCtx, apiBin)
	logs := &syncBuffer{}
	cmd.Stdout = logs
	cmd.Stderr = logs
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start api: %v", err)
	}
	proc := &apiProcess{cmd: cmd, cancel: cancel, logs: logs}
	deadline := time.Now().Add(20 * time.Second)
	client := &http.Client{Timeout: 2 * time.Second}
	for {
		if parent.Err() != nil {
			proc.stop()
			t.Fatalf("api context ended before ready: %v\n%s", parent.Err(), logs.String())
		}
		req, _ := http.NewRequestWithContext(parent, http.MethodGet, apiURL+"/v1/catalog/models", nil)
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return apiURL, proc
			}
		}
		if time.Now().After(deadline) {
			proc.stop()
			t.Fatalf("api did not become ready: %v\n%s", err, logs.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func a118StartProcess(t *testing.T, parent context.Context, bin string, env []string, name string) *apiProcess {
	t.Helper()
	pctx, cancel := context.WithCancel(parent)
	cmd := exec.CommandContext(pctx, bin)
	logs := &syncBuffer{}
	cmd.Stdout = logs
	cmd.Stderr = logs
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start %s: %v", name, err)
	}
	return &apiProcess{cmd: cmd, cancel: cancel, logs: logs}
}

func a118StartWorker(t *testing.T, ctx context.Context, workerBin, dsn, apiURL string) *apiProcess {
	t.Helper()
	env := append(os.Environ(),
		"DATABASE_URL="+dsn,
		"APP_BASE_URL="+apiURL,
		"BILLING_INTERVAL=1h",
		"USAGE_INTERVAL=1h",
		"RENEWAL_INTERVAL=1h",
		"LEASE_TIMER_INTERVAL=1h",
		"WEBHOOK_SECRET_KEY_FILE="+e2eWebhookKeyFile(t),
	)
	return a118StartProcess(t, ctx, workerBin, env, "worker")
}

func a118WaitFor(t *testing.T, timeout time.Duration, what string, logs func() string, fn func() (bool, error)) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		ok, err := fn()
		if err == nil && ok {
			return
		}
		lastErr = err
		if time.Now().After(deadline) {
			extra := ""
			if logs != nil {
				extra = "\nlogs:\n" + logs()
			}
			t.Fatalf("timed out waiting for %s: %v%s", what, lastErr, extra)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

type a118PKI struct {
	caCertFile     string
	serverCertFile string
	serverKeyFile  string
	clientCertFile string
	clientKeyFile  string
	clientCertFP   string
}

func a118CreatePKI(t *testing.T, dir string) (*a118PKI, error) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "a118-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	caFile := filepath.Join(dir, "ca.pem")
	if err := a118WritePEM(caFile, "CERTIFICATE", caDER); err != nil {
		return nil, err
	}
	issue := func(serial int64, cn string, server bool) (certFile, keyFile string, cert *x509.Certificate, err error) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return "", "", nil, err
		}
		eku := x509.ExtKeyUsageClientAuth
		if server {
			eku = x509.ExtKeyUsageServerAuth
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		}
		if server {
			tmpl.DNSNames = []string{"localhost"}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			return "", "", nil, err
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return "", "", nil, err
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return "", "", nil, err
		}
		prefix := "client"
		if server {
			prefix = "server"
		}
		certFile = filepath.Join(dir, prefix+".crt")
		keyFile = filepath.Join(dir, prefix+".key")
		if err := a118WritePEM(certFile, "CERTIFICATE", der); err != nil {
			return "", "", nil, err
		}
		if err := a118WritePEM(keyFile, "EC PRIVATE KEY", keyDER); err != nil {
			return "", "", nil, err
		}
		return certFile, keyFile, parsed, nil
	}
	serverCert, serverKey, _, err := issue(2, "localhost", true)
	if err != nil {
		return nil, err
	}
	clientCert, clientKey, clientParsed, err := issue(3, "a118-node", false)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(clientParsed.Raw)
	return &a118PKI{
		caCertFile:     caFile,
		serverCertFile: serverCert,
		serverKeyFile:  serverKey,
		clientCertFile: clientCert,
		clientKeyFile:  clientKey,
		clientCertFP:   "sha256:" + hex.EncodeToString(sum[:]),
	}, nil
}

func a118WritePEM(path, typeName string, der []byte) error {
	data := pem.EncodeToMemory(&pem.Block{Type: typeName, Bytes: der})
	return os.WriteFile(path, data, 0o600)
}

func TestA118NodeControlPKIHelpers(t *testing.T) {
	pki, err := a118CreatePKI(t, t.TempDir())
	if err != nil {
		t.Fatalf("a118CreatePKI: %v", err)
	}
	serverPair, err := tls.LoadX509KeyPair(pki.serverCertFile, pki.serverKeyFile)
	if err != nil {
		t.Fatalf("load server key pair: %v", err)
	}
	clientPair, err := tls.LoadX509KeyPair(pki.clientCertFile, pki.clientKeyFile)
	if err != nil {
		t.Fatalf("load client key pair: %v", err)
	}
	if len(serverPair.Certificate) == 0 || len(clientPair.Certificate) == 0 {
		t.Fatal("generated key pairs are empty")
	}
	sum := sha256.Sum256(clientPair.Certificate[0])
	if pki.clientCertFP != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("client cert fingerprint = %q", pki.clientCertFP)
	}
	serverCfg, err := nodes.LoadServerTLSConfig(pki.serverCertFile, pki.serverKeyFile, pki.caCertFile)
	if err != nil || serverCfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("server TLS config = %+v err=%v", serverCfg, err)
	}
	if _, err := nodes.LoadClientTLSConfig(pki.clientCertFile, pki.clientKeyFile, pki.caCertFile, "localhost"); err != nil {
		t.Fatalf("client TLS config: %v", err)
	}
}
