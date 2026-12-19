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

// TestInt_A201WatchReceivesLeaseLifecycle is the A2-01 acceptance flow: a
// freshly bound agent starts `butler watch` (SSE), rents and deploys a lease
// through the real API + nodeagent, cancels it, and receives the full lease
// lifecycle including deploy stages over the event stream; the same events are
// then read back with cursor-based `butler events poll`.
func TestInt_A201WatchReceivesLeaseLifecycle(t *testing.T) {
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
	userID := "u_a201_" + suffix
	walletID := "w_a201_" + suffix
	agentID := "ag_a201_" + suffix
	policyID := "pol_a201_" + suffix
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO users (id, created_at) VALUES ($1, now())`, userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 5000, 0)`, walletID, userID); err != nil {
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

	nodeID := "nd_a201_" + suffix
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

	// --- Start `butler watch` (SSE) before creating the lease ---
	watchCtx, watchCancel := context.WithCancel(ctx)
	defer watchCancel()
	watchCmd := exec.CommandContext(watchCtx, butlerBin, "--api", apiURL, "--format", "json", "watch")
	watchCmd.Env = cliEnv
	watchStdout, err := watchCmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var watchErr syncBuffer
	watchCmd.Stderr = &watchErr
	if err := watchCmd.Start(); err != nil {
		t.Fatalf("start butler watch: %v", err)
	}
	watchDone := make(chan error, 1)
	go func() { watchDone <- watchCmd.Wait() }()
	watchLines := make(chan string, 128)
	go func() {
		sc := bufio.NewScanner(watchStdout)
		sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
		for sc.Scan() {
			watchLines <- sc.Text()
		}
		close(watchLines)
	}()

	// --- Rent -> deploy -> cancel ---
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

	// --- Collect lifecycle events from the SSE watch output ---
	wantSequence := []string{"lease.created", "lease.signed", "lease.provisioning", "lease.ready", "lease.terminating", "lease.terminated"}
	positions := map[string]int64{}
	deployStages := map[string]bool{}
	var lastWatchID int64
	collectDeadline := time.After(30 * time.Second)
	for {
		if len(positions) == len(wantSequence) && deployStages["scheduling"] && deployStages["pulling"] && deployStages["healthcheck"] && deployStages["ready"] {
			break
		}
		select {
		case line, ok := <-watchLines:
			if !ok {
				t.Fatalf("watch stream closed early; stderr=%s", watchErr.String())
			}
			var ev struct {
				ID      int64           `json:"id"`
				Type    string          `json:"type"`
				Payload json.RawMessage `json:"payload"`
			}
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("decode watch event %q: %v", line, err)
			}
			if ev.ID > lastWatchID {
				lastWatchID = ev.ID
			}
			var payload struct {
				LeaseID string `json:"lease_id"`
				Stage   string `json:"stage"`
			}
			_ = json.Unmarshal(ev.Payload, &payload)
			if ev.Type == "deploy.stage" && payload.LeaseID == leaseID && payload.Stage != "" {
				deployStages[payload.Stage] = true
				continue
			}
			if payload.LeaseID != leaseID {
				continue
			}
			for i, typ := range wantSequence {
				if ev.Type == typ && positions[typ] == 0 {
					positions[typ] = ev.ID
					if i > 0 {
						prev := wantSequence[i-1]
						if positions[prev] == 0 || positions[prev] >= ev.ID {
							t.Fatalf("event %s id=%d arrived before/equal to %s id=%d", typ, ev.ID, prev, positions[prev])
						}
					}
				}
			}
		case <-collectDeadline:
			t.Fatalf("watch did not deliver full lifecycle: got positions=%v stages=%v stderr=%s", positions, deployStages, watchErr.String())
		}
	}
	watchCancel()
	select {
	case <-watchDone:
	case <-time.After(5 * time.Second):
		t.Fatal("watch process did not stop")
	}
	if err := watchErr.String(); strings.Contains(err, "unknown command") || strings.Contains(err, "panic") {
		t.Fatalf("watch stderr=%s", err)
	}

	// --- Poll the same lifecycle via cursor-based GET /v1/events ---
	polled := map[string]bool{}
	seenStages := map[string]bool{}
	after := int64(0)
	for page := 0; page < 20; page++ {
		code, out, errOut = runCLI("events", "poll", "--after", fmt.Sprintf("%d", after), "--limit", "50")
		if code != 0 {
			t.Fatalf("events poll exit=%d stderr=%s stdout=%s", code, errOut, out)
		}
		var pr struct {
			Events []struct {
				ID      int64           `json:"id"`
				Type    string          `json:"type"`
				Payload json.RawMessage `json:"payload"`
			} `json:"events"`
			NextCursor int64 `json:"next_cursor"`
			HasMore    bool  `json:"has_more"`
		}
		if err := json.Unmarshal([]byte(out), &pr); err != nil {
			t.Fatalf("decode events poll: %v (%s)", err, out)
		}
		for _, ev := range pr.Events {
			var payload struct {
				LeaseID string `json:"lease_id"`
				Stage   string `json:"stage"`
			}
			_ = json.Unmarshal(ev.Payload, &payload)
			if payload.LeaseID != leaseID {
				continue
			}
			polled[ev.Type] = true
			if ev.Type == "deploy.stage" && payload.Stage != "" {
				seenStages[payload.Stage] = true
			}
		}
		if pr.NextCursor <= after {
			// No further progress possible; stop if this page was empty.
			if len(pr.Events) == 0 {
				break
			}
		}
		after = pr.NextCursor
		if !pr.HasMore {
			break
		}
	}
	for _, typ := range wantSequence {
		if !polled[typ] {
			t.Errorf("events poll missing %s (polled=%v)", typ, polled)
		}
	}
	for _, stage := range []string{"scheduling", "pulling", "healthcheck", "ready"} {
		if !seenStages[stage] {
			t.Errorf("events poll missing deploy.stage %s (seen=%v)", stage, seenStages)
		}
	}
}
