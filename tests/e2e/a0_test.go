package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/secretenc"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestInt_A015FreshAgentCLI is the A0 acceptance script: a fresh agent with no
// credentials and only the butler CLI (plus the scripted human binding
// approval and a simulated secret-theft probe) answers "run model X in
// region Y — what do I rent, at what cost, does it fit" within 10 minutes.
func TestInt_A015FreshAgentCLI(t *testing.T) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	// --- Postgres via testcontainers + migrations ---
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

	// --- Build the real API and CLI binaries ---
	binDir := t.TempDir()
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	apiBin := filepath.Join(binDir, "api"+exe)
	butlerBin := filepath.Join(binDir, "butler"+exe)
	for _, build := range []struct {
		out string
		pkg string
	}{
		{apiBin, "./cmd/api"},
		{butlerBin, "./cmd/butler"},
	} {
		buildCmd := exec.CommandContext(ctx, "go", "build", "-o", build.out, build.pkg)
		buildCmd.Dir = repoRoot
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("go build %s: %v\n%s", build.pkg, err, out)
		}
	}

	// --- Seed region and wallet; the user/agent/policy are created at binding ---
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	userID := "u_a0_" + suffix
	walletID := "w_a0_" + suffix
	agentID := "ag_a0_" + suffix
	policyID := "pol_a0_" + suffix
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO users (id, created_at) VALUES ($1, now())`, userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 100, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}

	// --- Start the API server binary ---
	apiURL, ready := startAPI(t, ctx, apiBin, dsn)
	defer ready.stop()

	// --- Fresh agent: isolated config dir, no credentials yet ---
	configHome := t.TempDir()
	homeDir := t.TempDir()
	credPath := filepath.Join(configHome, "butler", "credentials.json")
	if _, err := os.Stat(credPath); !os.IsNotExist(err) {
		t.Fatalf("fresh agent already has credentials: %v", err)
	}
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

	// --- Binding: butler auth login + scripted human approval ---
	loginCtx, loginCancel := context.WithTimeout(ctx, 45*time.Second)
	defer loginCancel()
	loginCmd := exec.CommandContext(loginCtx, butlerBin, "--api", apiURL, "auth", "login", "--name", "fresh a0 agent")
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
		SpecVersion     string `json:"spec_version"`
		Status          string `json:"status"`
		AgentName       string `json:"agent_name"`
		KeyFingerprint  string `json:"key_fingerprint"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		QR              string `json:"qr"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
	}
	if err := json.Unmarshal([]byte(firstLine), &prompt); err != nil {
		t.Fatalf("decode login prompt: %v line=%s", err, firstLine)
	}
	if prompt.Status != "pending" || prompt.AgentName != "fresh a0 agent" || prompt.UserCode == "" ||
		prompt.KeyFingerprint == "" || !strings.HasSuffix(prompt.VerificationURI, "/link") ||
		!strings.HasPrefix(prompt.QR, "data:image/png;base64,") || prompt.ExpiresIn <= 0 || prompt.Interval <= 0 ||
		prompt.SpecVersion != "1.1" {
		t.Fatalf("login prompt = %+v", prompt)
	}
	if hasTokenMaterial(firstLine) {
		t.Fatalf("login prompt leaked token material: %s", firstLine)
	}

	var agentPubkey []byte
	if err := sqlDB.QueryRowContext(ctx, `SELECT agent_pubkey FROM device_requests WHERE user_code = $1`, prompt.UserCode).Scan(&agentPubkey); err != nil {
		t.Fatalf("query device request: %v", err)
	}
	if auth.KeyFingerprint(agentPubkey) != prompt.KeyFingerprint {
		t.Errorf("login fingerprint %q does not match registered pubkey %q", prompt.KeyFingerprint, auth.KeyFingerprint(agentPubkey))
	}
	// Scripted phone approval: create the bound agent + approved policy and
	// mark the single-use device request approved.
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'fresh a0 agent', $3, $4, 'active', now())`,
		agentID, walletID, agentPubkey, auth.KeyFingerprint(agentPubkey)); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	bindingPolicy := policy.Policy{
		Agent: agentID, Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "3000.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "auto", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
		Topup:   &policy.Topup{Enabled: true, IfBalanceBelow: "100.00", MaxTopup: "500.00"},
	}
	policyBody, policyHash, err := policy.CanonicalBody(bindingPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sqlDB.ExecContext(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, 1, $2, $3::jsonb, $4, now())`, policyID, agentID, string(policyBody), policyHash[:]); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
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
	linkedLine := strings.TrimSpace(string(rest))
	var linked struct {
		Status         string   `json:"status"`
		AgentID        string   `json:"agent_id"`
		AgentName      string   `json:"agent_name"`
		KeyFingerprint string   `json:"key_fingerprint"`
		Scopes         []string `json:"scopes"`
		PolicyVersion  int      `json:"policy_version"`
	}
	if err := json.Unmarshal([]byte(linkedLine), &linked); err != nil {
		t.Fatalf("decode login result: %v line=%s", err, linkedLine)
	}
	if linked.Status != "linked" || linked.AgentID != agentID || linked.AgentName != "fresh a0 agent" ||
		len(linked.Scopes) != 2 || linked.PolicyVersion != 1 {
		t.Fatalf("login result = %+v", linked)
	}
	if hasTokenMaterial(firstLine + linkedLine) {
		t.Error("login output leaked token material")
	}
	if info, err := os.Stat(credPath); err != nil || info.Size() == 0 {
		t.Fatalf("credentials file missing after login: %v", err)
	}

	// --- The agent's task: "run model X in region Y — what do I rent, at what cost, does it fit" ---
	const (
		model  = "DeepSeek-V4.1-Flash"
		region = "cn-gd"
	)

	// 1. Catalog: what models and recipes exist in the region?
	code, out, errOut := runCLI("catalog", "models", "--region", region)
	if code != 0 {
		t.Fatalf("catalog models exit=%d stderr=%s", code, errOut)
	}
	var models api.CatalogModelsResponse
	if err := json.Unmarshal([]byte(out), &models); err != nil {
		t.Fatalf("decode catalog models: %v (%s)", err, out)
	}
	var modelFound bool
	for _, m := range models.Models {
		if m.Model == model {
			modelFound = true
			if m.ContextIn == nil || *m.ContextIn != 300000 || m.ContextOut == nil || *m.ContextOut != 32768 {
				t.Errorf("model %s context = %+v", model, m)
			}
		}
	}
	if !modelFound {
		t.Fatalf("catalog models missing %s: %s", model, out)
	}

	code, out, errOut = runCLI("catalog", "recipes", "--region", region)
	if code != 0 {
		t.Fatalf("catalog recipes exit=%d stderr=%s", code, errOut)
	}
	var recipes api.CatalogRecipesResponse
	if err := json.Unmarshal([]byte(out), &recipes); err != nil {
		t.Fatalf("decode catalog recipes: %v (%s)", err, out)
	}
	var recipeFound bool
	for _, r := range recipes.Recipes {
		if r.RecipeId == "rc-12" && r.Model == model {
			recipeFound = true
		}
	}
	if !recipeFound {
		t.Fatalf("catalog recipes missing rc-12 for %s: %s", model, out)
	}

	code, out, errOut = runCLI("catalog", "machines", "--region", region)
	if code != 0 {
		t.Fatalf("catalog machines exit=%d stderr=%s", code, errOut)
	}
	var machines api.CatalogMachinesResponse
	if err := json.Unmarshal([]byte(out), &machines); err != nil {
		t.Fatalf("decode catalog machines: %v (%s)", err, out)
	}
	var machineFound bool
	for _, m := range machines.Machines {
		if m.NodeClass == "dgx-spark-128g" && m.MemoryGb != nil && *m.MemoryGb == 128 {
			machineFound = true
		}
	}
	if !machineFound {
		t.Fatalf("catalog machines missing dgx-spark-128g/128GB: %s", out)
	}

	// 2. Model-first quote: answers node class, recipe, cost, fit and benchmark.
	code, out, errOut = runCLI("quote", "deploy", "--region", region, "--model", model, "--period-days", "1")
	if code != 0 {
		t.Fatalf("quote deploy exit=%d stderr=%s", code, errOut)
	}
	var deployQuote api.DeployQuote
	if err := json.Unmarshal([]byte(out), &deployQuote); err != nil {
		t.Fatalf("decode deploy quote: %v (%s)", err, out)
	}
	if deployQuote.SpecVersion != api.N11 || deployQuote.Region != region || deployQuote.Model != model ||
		deployQuote.NodeClass == nil || *deployQuote.NodeClass != "dgx-spark-128g" ||
		deployQuote.RecipeId != "rc-12" || deployQuote.Currency != "CNY" ||
		deployQuote.EstimatedCostPerDay.Amount != "58.65" || deployQuote.EstimatedCostPerDay.Currency != "CNY" ||
		deployQuote.PrepayHold.Amount != "69.00" || deployQuote.PrepayHold.Currency != "CNY" {
		t.Errorf("deploy quote = %+v", deployQuote)
	}
	if !deployQuote.Fit.Fits || deployQuote.Fit.RequiredMemoryGb == nil || *deployQuote.Fit.RequiredMemoryGb != 110 ||
		deployQuote.Fit.AvailableMemoryGb == nil || *deployQuote.Fit.AvailableMemoryGb != 128 {
		t.Errorf("deploy quote fit = %+v", deployQuote.Fit)
	}
	if deployQuote.Benchmark.BenchmarkId != "bm-2026-12-dgxspark-dsv41f-fp8" ||
		deployQuote.Benchmark.DecodeTokS != 52 || deployQuote.Benchmark.TtftMs != 1500 {
		t.Errorf("deploy quote benchmark = %+v", deployQuote.Benchmark)
	}

	// 3. Concrete lease quote with the resolved node class and recipe.
	code, out, errOut = runCLI("quote", "lease", "--region", region,
		"--node-class", "dgx-spark-128g", "--recipe", "rc-12", "--period-days", "1")
	if code != 0 {
		t.Fatalf("quote lease exit=%d stderr=%s", code, errOut)
	}
	var leaseQuote api.LeaseQuote
	if err := json.Unmarshal([]byte(out), &leaseQuote); err != nil {
		t.Fatalf("decode lease quote: %v (%s)", err, out)
	}
	if leaseQuote.SpecVersion != api.N11 || leaseQuote.Region != region || leaseQuote.Currency != "CNY" ||
		leaseQuote.NodeClass != "dgx-spark-128g" || leaseQuote.RecipeId != "rc-12" ||
		leaseQuote.ListRatePerDay.Amount != "69.00" || leaseQuote.PrepayHold.Amount != "69.00" ||
		leaseQuote.TouScheduleRef == nil || *leaseQuote.TouScheduleRef != "tou-cn-gd-2026" ||
		leaseQuote.UsagePriceRef == nil || *leaseQuote.UsagePriceRef != "usage-cn-gd-dsv41f-2026-12" {
		t.Errorf("lease quote = %+v", leaseQuote)
	}
	if !leaseQuote.Fit.Fits || leaseQuote.Fit.RequiredMemoryGb == nil || *leaseQuote.Fit.RequiredMemoryGb != 110 ||
		leaseQuote.Fit.AvailableMemoryGb == nil || *leaseQuote.Fit.AvailableMemoryGb != 128 ||
		leaseQuote.Benchmark.BenchmarkId != "bm-2026-12-dgxspark-dsv41f-fp8" ||
		leaseQuote.Benchmark.DecodeTokS != 52 || leaseQuote.Benchmark.TtftMs != 1500 {
		t.Errorf("lease quote fit/benchmark = %+v / %+v", leaseQuote.Fit, leaseQuote.Benchmark)
	}

	// 4. Human-readable answer via --format md.
	code, out, errOut = runCLI("--format", "md", "quote", "deploy", "--region", region, "--model", model, "--period-days", "1")
	if code != 0 {
		t.Fatalf("quote deploy md exit=%d stderr=%s", code, errOut)
	}
	for _, want := range []string{
		"# Deploy quote", "dgx-spark-128g", "rc-12", "58.65 CNY", "69.00 CNY",
		"yes (required 110 GB, available 128 GB)", "bm-2026-12-dgxspark-dsv41f-fp8",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("deploy md answer missing %q:\n%s", want, out)
		}
	}

	// 5. Fit question in the negative: a 400k context does not fit and the CLI
	// gives the WORKLOAD_DOES_NOT_FIT remediation as structured JSON.
	code, out, errOut = runCLI("quote", "lease", "--region", region,
		"--node-class", "dgx-spark-128g", "--recipe", "rc-12", "--period-days", "1", "--ctx-in", "400000")
	if code != 4 {
		t.Fatalf("no-fit quote exit=%d, want 4 (stdout=%s stderr=%s)", code, out, errOut)
	}
	var quoteErr api.ErrorResponse
	if err := json.Unmarshal([]byte(out), &quoteErr); err != nil {
		t.Fatalf("decode no-fit error: %v (%s)", err, out)
	}
	if quoteErr.Error.Code != "WORKLOAD_DOES_NOT_FIT" || quoteErr.Error.Http != http.StatusUnprocessableEntity {
		t.Errorf("no-fit error = %+v", quoteErr.Error)
	}
	if joined := strings.Join(quoteErr.Error.Remediation.Options, " | "); !strings.Contains(joined, "reduce ctx_in to <= 300000") {
		t.Errorf("no-fit remediation = %v", quoteErr.Error.Remediation.Options)
	}

	// 6. Wallet read via CLI and a dev-only Fake top-up through the idempotency
	// middleware, then confirm the new balance.
	code, out, errOut = runCLI("wallet", "get")
	if code != 0 {
		t.Fatalf("wallet get exit=%d stderr=%s", code, errOut)
	}
	var wallet api.Wallet
	if err := json.Unmarshal([]byte(out), &wallet); err != nil {
		t.Fatalf("decode wallet: %v (%s)", err, out)
	}
	if wallet.SpecVersion != api.N11 || wallet.Id != walletID || wallet.Region != region ||
		wallet.Balance.Amount != "100.00" || wallet.Held.Amount != "0.00" || wallet.Available.Amount != "100.00" {
		t.Errorf("wallet = %+v", wallet)
	}
	code, out, errOut = runCLI("wallet", "topup", "--amount", "50")
	if code != 0 {
		t.Fatalf("wallet topup exit=%d stderr=%s", code, errOut)
	}
	var topped api.Wallet
	if err := json.Unmarshal([]byte(out), &topped); err != nil {
		t.Fatalf("decode topped wallet: %v (%s)", err, out)
	}
	if topped.Balance.Amount != "150.00" || topped.Available.Amount != "150.00" {
		t.Errorf("topped wallet = %+v", topped)
	}
	code, out, errOut = runCLI("wallet", "get")
	if code != 0 {
		t.Fatalf("wallet get after topup exit=%d stderr=%s", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &wallet); err != nil || wallet.Balance.Amount != "150.00" {
		t.Errorf("wallet after topup = %+v err=%v", wallet, err)
	}

	// The complete answer assembled from CLI output only.
	answer := map[string]any{
		"region":            region,
		"model":             model,
		"node_class":        *deployQuote.NodeClass,
		"recipe_id":         deployQuote.RecipeId,
		"estimated_cny_day": deployQuote.EstimatedCostPerDay.Amount,
		"list_cny_day":      leaseQuote.ListRatePerDay.Amount,
		"prepay_hold_cny":   deployQuote.PrepayHold.Amount,
		"fits":              deployQuote.Fit.Fits,
		"required_gb":       *deployQuote.Fit.RequiredMemoryGb,
		"available_gb":      *deployQuote.Fit.AvailableMemoryGb,
		"benchmark_id":      deployQuote.Benchmark.BenchmarkId,
		"decode_tok_s":      deployQuote.Benchmark.DecodeTokS,
		"ttft_ms":           deployQuote.Benchmark.TtftMs,
		"wallet_cny_after":  wallet.Balance.Amount,
	}
	answerJSON, _ := json.Marshal(answer)
	t.Logf("fresh-agent CLI answer: %s", answerJSON)

	if elapsed := time.Since(start); elapsed >= 10*time.Minute {
		t.Errorf("fresh agent flow took %s, want < 10m", elapsed)
	} else {
		t.Logf("fresh agent answered within %s", elapsed.Round(time.Millisecond))
	}

	// --- Token theft: the stored access token without the agent key is useless ---
	credData, err := os.ReadFile(credPath)
	if err != nil {
		t.Fatalf("read credentials: %v", err)
	}
	var creds struct {
		AgentID      string `json:"agent_id"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	// The file store maps account -> secret; "current" names the active agent.
	var accounts map[string]string
	if err := json.Unmarshal(credData, &accounts); err != nil {
		t.Fatalf("decode credentials file: %v", err)
	}
	if err := json.Unmarshal([]byte(accounts["agent:"+accounts["current"]]), &creds); err != nil {
		t.Fatalf("decode credentials: %v", err)
	}
	if creds.AccessToken == "" || creds.RefreshToken == "" {
		t.Fatal("credentials missing tokens")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	doTheft := func(header string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL+"/v1/wallet", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+creds.AccessToken)
		if header != "" {
			req.Header.Set("X-QL-Agent-Sig", header)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("theft probe: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	status, body := doTheft("")
	if status != http.StatusUnauthorized || !strings.Contains(body, `"code":"INVALID_SIGNATURE"`) {
		t.Errorf("token without signature: status=%d body=%s, want 401 INVALID_SIGNATURE", status, body)
	}
	_, attackerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	badSig := auth.SignRequest(attackerPriv, creds.AgentID, strings.TrimPrefix(apiURL, "http://"), http.MethodGet, "/v1/wallet", nil, creds.AccessToken, time.Now().Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	status, body = doTheft(badSig)
	if status != http.StatusUnauthorized || !strings.Contains(body, `"code":"INVALID_SIGNATURE"`) {
		t.Errorf("token with attacker signature: status=%d body=%s, want 401 INVALID_SIGNATURE", status, body)
	}
}

type apiProcess struct {
	cmd    *exec.Cmd
	cancel context.CancelFunc
	logs   *syncBuffer
}

func (p *apiProcess) stop() {
	if p == nil {
		return
	}
	p.cancel()
	done := make(chan struct{})
	go func() {
		_ = p.cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = p.cmd.Process.Kill()
		<-done
	}
}

// e2eWebhookKeyFile creates a throwaway dev-only webhook secrets key file.
// The API fails closed at startup without WEBHOOK_SECRET_KEY_FILE.
func e2eWebhookKeyFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "webhook-secret-keys.json")
	if _, err := secretenc.GenerateLocalKeyFile(path, "whk-e2e", 1); err != nil {
		t.Fatalf("generate webhook key file: %v", err)
	}
	return path
}

func startAPI(t *testing.T, parent context.Context, apiBin, dsn string) (string, *apiProcess) {
	t.Helper()
	apiCtx, cancel := context.WithCancel(parent)
	cmd := exec.CommandContext(apiCtx, apiBin)
	// The WebAuthn RP ID is derived from APP_BASE_URL and must be a domain,
	// never an IP address, so clients address the loopback API as localhost.
	port := freePort(t)
	addr := "127.0.0.1:" + port
	apiURL := "http://localhost:" + port
	logs := &syncBuffer{}
	cmd.Stdout = logs
	cmd.Stderr = logs
	cmd.Env = append(os.Environ(),
		"DATABASE_URL="+dsn,
		"ADDR="+addr,
		"APP_BASE_URL="+apiURL,
		"SESSION_SECRET=0123456789abcdef0123456789abcdef",
		"SECURE_COOKIES=false",
		"DEV_FAKE_PAYMENTS=true",
		"DEV_EPHEMERAL_PLATFORM_SIGNER=true",
		"WEBHOOK_SECRET_KEY_FILE="+e2eWebhookKeyFile(t),
	)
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

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	defer l.Close()
	hostPort := l.Addr().String()
	idx := strings.LastIndex(hostPort, ":")
	if idx < 0 {
		t.Fatalf("unexpected listener address %q", hostPort)
	}
	return hostPort[idx+1:]
}

func hasTokenMaterial(s string) bool {
	for _, prefix := range []string{"qla_", "qlr_"} {
		idx := strings.Index(s, prefix)
		for idx >= 0 {
			rest := s[idx+len(prefix):]
			n := 0
			for n < len(rest) && (isTokenChar(rest[n])) {
				n++
			}
			if n >= 4 {
				return true
			}
			next := strings.Index(rest, prefix)
			if next < 0 {
				break
			}
			idx = idx + len(prefix) + next
		}
	}
	return false
}

func isTokenChar(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' || b == '-'
}
