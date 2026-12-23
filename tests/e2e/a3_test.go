package e2e

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/auth"
)

type e2eBearerTransport struct {
	base  http.RoundTripper
	token string
}

func (t e2eBearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.Header.Set("Authorization", "Bearer "+t.token)
	if t.base == nil {
		return http.DefaultTransport.RoundTrip(clone)
	}
	return t.base.RoundTrip(clone)
}

func a301CallTool(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (string, map[string]any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("MCP CallTool(%s) protocol error: %v", name, err)
	}
	if res == nil || len(res.Content) != 1 {
		t.Fatalf("MCP CallTool(%s) result = %+v", name, res)
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("MCP CallTool(%s) content = %T", name, res.Content[0])
	}
	if res.IsError {
		t.Fatalf("MCP CallTool(%s) IsError=true: %s", name, tc.Text)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(tc.Text), &obj); err != nil {
		t.Fatalf("MCP CallTool(%s) result is not JSON: %v\n%s", name, err, tc.Text)
	}
	return tc.Text, obj
}

func a301ReadResource(t *testing.T, cs *mcp.ClientSession, uri string) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: uri})
	if err != nil {
		t.Fatalf("MCP ReadResource(%s): %v", uri, err)
	}
	if len(res.Contents) != 1 || res.Contents[0].MIMEType != "application/json" {
		t.Fatalf("MCP ReadResource(%s) contents = %+v", uri, res.Contents)
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(res.Contents[0].Text), &obj); err != nil {
		t.Fatalf("MCP ReadResource(%s) is not JSON: %v\n%s", uri, err, res.Contents[0].Text)
	}
	return obj
}

// TestInt_A301MCPStdioAndHTTPFlow is the A3-01 acceptance flow: the real
// `cmd/mcp` binary is driven over stdio and streamable HTTP by an MCP client
// against the real API, Postgres and nodeagent. It verifies the exact DESIGN
// §10.2 tool/resource inventory (and that no approval tool exists), then runs
// the agent loop over MCP: search -> quote -> create/sign -> deploy trigger and
// status -> endpoint key create/revoke -> wallet -> policy proposal ->
// reports/events/audit -> resources.
func TestInt_A301MCPStdioAndHTTPFlow(t *testing.T) {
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
	mcpBin := filepath.Join(binDir, "mcp"+exe)
	for _, build := range []struct{ out, pkg string }{
		{apiBin, "./cmd/api"},
		{butlerBin, "./cmd/butler"},
		{nodeagentBin, "./cmd/nodeagent"},
		{mcpBin, "./cmd/mcp"},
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
	userID := "u_a301_" + suffix
	walletID := "w_a301_" + suffix
	agentID := "ag_a301_" + suffix
	policyID := "pol_a301_" + suffix
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO users (id, created_at) VALUES ($1, now())`, userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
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

	nodeID := "nd_a301_" + suffix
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

	// --- Bind the agent via the CLI device flow (scripted phone approval) ---
	loginCtx, loginCancel := context.WithTimeout(ctx, 45*time.Second)
	defer loginCancel()
	loginCmd := exec.CommandContext(loginCtx, butlerBin, "--api", apiURL, "auth", "login", "--name", "a3 mcp agent")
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
		VALUES ($1, $2, 'a3 mcp agent', $3, $4, 'active', now())`,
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

	// --- stdio MCP server: real subprocess over CommandTransport ---
	mcpCtx, mcpCancel := context.WithCancel(ctx)
	defer mcpCancel()
	stdioCmd := exec.CommandContext(mcpCtx, mcpBin, "--api", apiURL)
	stdioCmd.Env = cliEnv
	var stdioLogs syncBuffer
	stdioCmd.Stderr = &stdioLogs
	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "a3-e2e", Version: "1.0"}, nil)
	cs, err := mcpClient.Connect(ctx, &mcp.CommandTransport{Command: stdioCmd}, nil)
	if err != nil {
		t.Fatalf("connect stdio MCP server: %v\nlogs:\n%s", err, stdioLogs.String())
	}
	defer cs.Close()

	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var gotTools []string
	for _, tool := range tools.Tools {
		gotTools = append(gotTools, tool.Name)
		if strings.Contains(strings.ToLower(tool.Name), "approve") || strings.Contains(strings.ToLower(tool.Name), "confirm") {
			t.Errorf("MCP exposes an approval-like tool: %s", tool.Name)
		}
	}
	wantTools := []string{
		"audit.export", "deploy.status", "deploy.trigger", "endpoint.get", "endpoint.key_create",
		"endpoint.key_revoke", "events.poll", "lease.cancel", "lease.create", "lease.get",
		"lease.list", "lease.quote", "lease.renew", "lease.search", "market.board", "market.changes",
		"policy.get", "policy.propose", "reports.query", "reports.summary", "route.get",
		"route.history", "route.set", "wallet.get", "wallet.topup_quote",
	}
	gotSorted := append([]string(nil), gotTools...)
	sort.Strings(gotSorted)
	if strings.Join(gotSorted, ",") != strings.Join(wantTools, ",") {
		t.Fatalf("MCP tools = %v\nwant (DESIGN §10.2) = %v", gotSorted, wantTools)
	}
	resources, err := cs.ListResources(ctx, nil)
	if err != nil {
		t.Fatalf("ListResources: %v", err)
	}
	resSet := map[string]bool{}
	for _, r := range resources.Resources {
		resSet[r.URI] = true
	}
	for _, uri := range []string{"catalog://models", "catalog://machines", "policy://current", "report://summary"} {
		if !resSet[uri] {
			t.Errorf("MCP resource %s missing (got %v)", uri, resSet)
		}
	}
	templates, err := cs.ListResourceTemplates(ctx, nil)
	if err != nil {
		t.Fatalf("ListResourceTemplates: %v", err)
	}
	if len(templates.ResourceTemplates) != 1 || templates.ResourceTemplates[0].URITemplate != "contract://{lease_id}" {
		t.Fatalf("MCP resource templates = %+v", templates.ResourceTemplates)
	}
	if _, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "policy.approve", Arguments: map[string]any{}}); err == nil {
		t.Fatal("MCP accepted policy.approve; approval tools must not exist")
	}

	// --- Flow over MCP: search, quote, create/sign ---
	_, search := a301CallTool(t, cs, "lease.search", map[string]any{
		"region": "cn-gd", "model": "DeepSeek-V4.1-Flash",
	})
	if !strings.Contains(fmt.Sprint(search), "rc-12") || !strings.Contains(fmt.Sprint(search), "dgx-spark-128g") {
		t.Fatalf("lease.search = %v", search)
	}
	_, quote := a301CallTool(t, cs, "lease.quote", map[string]any{
		"region": "cn-gd", "node_class": "dgx-spark-128g", "recipe_id": "rc-12", "period_days": 1,
	})
	rate, _ := quote["list_rate_per_day"].(map[string]any)
	if rate["amount"] != "69.00" || rate["currency"] != "CNY" {
		t.Fatalf("lease.quote = %v", quote)
	}
	if !strings.Contains(fmt.Sprint(quote["benchmark"]), "benchmark_id") {
		t.Fatalf("lease.quote missing benchmark citation: %v", quote)
	}
	_, created := a301CallTool(t, cs, "lease.create", map[string]any{
		"node_class": "dgx-spark-128g", "recipe_id": "rc-12", "period_days": 1,
	})
	leaseID, _ := created["lease_id"].(string)
	contractHash, _ := created["contract_hash"].(string)
	if created["state"] != "signed" || !strings.HasPrefix(leaseID, "ls_") || !strings.HasPrefix(contractHash, "sha256:") {
		t.Fatalf("lease.create = %v", created)
	}
	_, detail := a301CallTool(t, cs, "lease.get", map[string]any{"lease_id": leaseID})
	if detail["lease_id"] != leaseID {
		t.Fatalf("lease.get = %v", detail)
	}
	_, leaseList := a301CallTool(t, cs, "lease.list", nil)
	if !strings.Contains(fmt.Sprint(leaseList), leaseID) {
		t.Fatalf("lease.list missing %s: %v", leaseID, leaseList)
	}

	// --- Deploy through MCP (real nodeagent), revoke/renew not needed for lifecycle ---
	_, triggered := a301CallTool(t, cs, "deploy.trigger", map[string]any{"lease_id": leaseID})
	if triggered["lease_id"] != leaseID {
		t.Fatalf("deploy.trigger = %v", triggered)
	}
	deadline := time.Now().Add(60 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		_, st := a301CallTool(t, cs, "deploy.status", map[string]any{"lease_id": leaseID})
		if st["status"] == "ready" || st["lease_state"] == "active" {
			ready = true
			break
		}
		if st["status"] == "failed" || st["lease_state"] == "failed" {
			t.Fatalf("deploy failed: %v\nnodeagent:\n%s", st, nodeProc.logs.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("deploy did not become ready\nnodeagent:\n%s", nodeProc.logs.String())
	}

	// Endpoint metadata and show-once key lifecycle.
	_, keyCreated := a301CallTool(t, cs, "endpoint.key_create", map[string]any{"lease_id": leaseID})
	apiKey, _ := keyCreated["api_key"].(string)
	keyID, _ := keyCreated["key_id"].(string)
	if !strings.HasPrefix(apiKey, "qlk_") || !strings.HasPrefix(keyID, "ek_") {
		t.Fatalf("endpoint.key_create = %v", keyCreated)
	}
	_, endpoint := a301CallTool(t, cs, "endpoint.get", map[string]any{"lease_id": leaseID})
	if !strings.Contains(fmt.Sprint(endpoint), keyID) || strings.Contains(fmt.Sprint(endpoint), apiKey) {
		t.Fatalf("endpoint.get = %v", endpoint)
	}
	_, revoked := a301CallTool(t, cs, "endpoint.key_revoke", map[string]any{"lease_id": leaseID, "key_id": keyID})
	if revoked["status"] != "revoked" {
		t.Fatalf("endpoint.key_revoke = %v", revoked)
	}

	// Wallet read + read-only top-up quote (no funds moved).
	_, wallet := a301CallTool(t, cs, "wallet.get", nil)
	avail, _ := wallet["available"].(map[string]any)
	if wallet["currency"] != "CNY" || avail["amount"] != "431.00" {
		t.Fatalf("wallet.get after signing hold = %v", wallet)
	}
	_, topupQuote := a301CallTool(t, cs, "wallet.topup_quote", map[string]any{"amount": "100.00"})
	if topupQuote["status"] != "quote" || topupQuote["requires_human_approval"] != true {
		t.Fatalf("wallet.topup_quote = %v", topupQuote)
	}
	_, walletAfter := a301CallTool(t, cs, "wallet.get", nil)
	if fmt.Sprint(walletAfter["available"]) != fmt.Sprint(wallet["available"]) {
		t.Fatalf("wallet.topup_quote moved funds: before=%v after=%v", wallet["available"], walletAfter["available"])
	}

	// Policy read + proposal (pending; no approval tool exists).
	_, pol := a301CallTool(t, cs, "policy.get", nil)
	policyObj, _ := pol["policy"].(map[string]any)
	if policyObj["agent"] != agentID {
		t.Fatalf("policy.get = %v", pol)
	}
	_, proposal := a301CallTool(t, cs, "policy.propose", map[string]any{
		"caps": map[string]any{
			"spend_per_lease_max":         map[string]any{"amount": "210.00", "currency": "CNY"},
			"spend_per_month_max":         map[string]any{"amount": "3000.00", "currency": "CNY"},
			"usage_per_lease_per_day_max": map[string]any{"amount": "50.00", "currency": "CNY"},
			"max_concurrent_leases":       4,
		},
		"renewal": map[string]any{
			"mode": "off", "renew_period_days": 1,
			"max_cost_per_renewal": map[string]any{"amount": "80.00", "currency": "CNY"},
		},
	})
	if !strings.HasPrefix(fmt.Sprint(proposal["proposal_id"]), "pp_") ||
		!strings.Contains(fmt.Sprint(proposal["verification_uri"]), "/confirm/") {
		t.Fatalf("policy.propose = %v", proposal)
	}
	if _, polAfter := a301CallTool(t, cs, "policy.get", nil); fmt.Sprint(polAfter["policy"]) != fmt.Sprint(pol["policy"]) {
		t.Fatalf("policy.propose changed the active policy before approval: %v", polAfter)
	}

	// Reports, events and audit over MCP.
	_, summary := a301CallTool(t, cs, "reports.summary", nil)
	// The summary aggregates leases and carries no lease ids (DESIGN.md §6.1).
	summaryData, _ := summary["data"].(map[string]any)
	if summary["report_type"] != "summary" || fmt.Sprint(summaryData["active_leases"]) != "1" {
		t.Fatalf("reports.summary = %v", summary)
	}
	_, anomalies := a301CallTool(t, cs, "reports.query", map[string]any{"report_type": "anomalies"})
	if anomalies["report_type"] != "anomalies" {
		t.Fatalf("reports.query = %v", anomalies)
	}
	_, events := a301CallTool(t, cs, "events.poll", map[string]any{"after": 0, "limit": 100})
	if !strings.Contains(fmt.Sprint(events), "lease.signed") || !strings.Contains(fmt.Sprint(events), "deploy.stage") {
		t.Fatalf("events.poll missing lifecycle events: %v", events)
	}
	_, audit := a301CallTool(t, cs, "audit.export", map[string]any{"since": "7d", "limit": 100})
	if !strings.Contains(fmt.Sprint(audit), "lease.signed") || !strings.Contains(fmt.Sprint(audit), "ledger_seq") {
		t.Fatalf("audit.export = %v", audit)
	}

	// Resources over stdio.
	contractRes := a301ReadResource(t, cs, "contract://"+leaseID)
	if contractRes["contract_hash"] != contractHash {
		t.Fatalf("contract resource hash = %v, want %s", contractRes["contract_hash"], contractHash)
	}
	summaryRes := a301ReadResource(t, cs, "report://summary")
	if summaryRes["report_type"] != "summary" {
		t.Fatalf("report://summary = %v", summaryRes)
	}
	modelsRes := a301ReadResource(t, cs, "catalog://models")
	if !strings.Contains(fmt.Sprint(modelsRes), "DeepSeek-V4.1-Flash") {
		t.Fatalf("catalog://models = %v", modelsRes)
	}
	machinesRes := a301ReadResource(t, cs, "catalog://machines")
	if !strings.Contains(fmt.Sprint(machinesRes), "dgx-spark-128g") {
		t.Fatalf("catalog://machines = %v", machinesRes)
	}
	policyRes := a301ReadResource(t, cs, "policy://current")
	if !strings.Contains(fmt.Sprint(policyRes), agentID) {
		t.Fatalf("policy://current = %v", policyRes)
	}

	// Cancel over MCP to finish the lease lifecycle.
	_, cancelled := a301CallTool(t, cs, "lease.cancel", map[string]any{"lease_id": leaseID})
	if cancelled["state"] != "terminated" && cancelled["state"] != "terminating" {
		t.Fatalf("lease.cancel = %v", cancelled)
	}
	if err := cs.Close(); err != nil {
		t.Fatalf("close stdio MCP session: %v", err)
	}
	if logs := stdioLogs.String(); strings.Contains(logs, "qla_") || strings.Contains(logs, "qlr_") || strings.Contains(logs, apiKey) {
		t.Fatalf("MCP stdio logs leaked secret material:\n%s", logs)
	}

	// --- streamable HTTP MCP server: same tools/resources over loopback HTTP ---
	httpAddr := "127.0.0.1:" + freePort(t)
	httpCtx, httpCancel := context.WithCancel(ctx)
	defer httpCancel()
	httpCmd := exec.CommandContext(httpCtx, mcpBin, "--api", apiURL, "--transport", "http", "--addr", httpAddr)
	httpCmd.Env = cliEnv
	httpLogs := &syncBuffer{}
	httpCmd.Stderr = httpLogs
	if err := httpCmd.Start(); err != nil {
		t.Fatalf("start mcp http: %v", err)
	}
	httpProc := &apiProcess{cmd: httpCmd, cancel: httpCancel, logs: httpLogs}
	defer httpProc.stop()
	a118WaitFor(t, 15*time.Second, "mcp http listener", func() string { return httpLogs.String() }, func() (bool, error) {
		conn, derr := net.DialTimeout("tcp", httpAddr, 200*time.Millisecond)
		if derr != nil {
			return false, derr
		}
		_ = conn.Close()
		return true, nil
	})
	// Audit M7: the loopback HTTP MCP server requires the generated bearer
	// token stored next to the CLI credentials.
	tokenFile := filepath.Join(configHome, "butler", "mcp-http-token")
	var httpToken string
	a118WaitFor(t, 10*time.Second, "mcp http auth token file", func() string { return httpLogs.String() }, func() (bool, error) {
		raw, rerr := os.ReadFile(tokenFile)
		if rerr != nil {
			return false, rerr
		}
		httpToken = strings.TrimSpace(string(raw))
		return len(httpToken) >= 32, nil
	})
	noAuthResp, err := http.Post("http://"+httpAddr, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`))
	if err == nil {
		_, _ = io.Copy(io.Discard, noAuthResp.Body)
		_ = noAuthResp.Body.Close()
		if noAuthResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated MCP HTTP status = %d, want 401", noAuthResp.StatusCode)
		}
	} else {
		t.Fatalf("unauthenticated MCP HTTP request: %v", err)
	}
	authedHTTP := &http.Client{Transport: e2eBearerTransport{base: http.DefaultTransport, token: httpToken}}
	httpClient := mcp.NewClient(&mcp.Implementation{Name: "a3-http-e2e", Version: "1.0"}, nil)
	hcs, err := httpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             "http://" + httpAddr,
		HTTPClient:           authedHTTP,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("connect MCP HTTP server: %v\nlogs:\n%s", err, httpLogs.String())
	}
	defer hcs.Close()
	httpTools, err := hcs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("HTTP ListTools: %v", err)
	}
	if len(httpTools.Tools) != len(wantTools) {
		t.Fatalf("HTTP tools = %d, want %d", len(httpTools.Tools), len(wantTools))
	}
	_, httpWallet := a301CallTool(t, hcs, "wallet.get", nil)
	if httpWallet["currency"] != "CNY" {
		t.Fatalf("HTTP wallet.get = %v", httpWallet)
	}
	httpPolicy := a301ReadResource(t, hcs, "policy://current")
	if !strings.Contains(fmt.Sprint(httpPolicy), agentID) {
		t.Fatalf("HTTP policy://current = %v", httpPolicy)
	}
	if logs := httpLogs.String(); strings.Contains(logs, "qla_") || strings.Contains(logs, "qlr_") || strings.Contains(logs, apiKey) {
		t.Fatalf("MCP HTTP logs leaked secret material:\n%s", logs)
	}
}
