package butler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
)

type fakeQuoteAPI struct {
	mu       sync.Mutex
	pub      ed25519.PublicKey
	clock    *fakeClock
	server   *httptest.Server
	requests []quoteRequest
}

type quoteRequest struct {
	path   string
	body   []byte
	agent  string
	hasSig bool
}

const (
	quoteTestToken   = "qla_quote_cli_access_token"
	quoteTestRefresh = "qlr_quote_cli_refresh_token"
)

func newFakeQuoteAPI(t *testing.T, clock *fakeClock) *fakeQuoteAPI {
	t.Helper()
	f := &fakeQuoteAPI{clock: clock}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/quotes/lease", f.handleLease)
	mux.HandleFunc("POST /v1/quotes/deploy", f.handleDeploy)
	f.server = httptest.NewServer(mux)
	return f
}

func (f *fakeQuoteAPI) Close()      { f.server.Close() }
func (f *fakeQuoteAPI) URL() string { return f.server.URL }

func (f *fakeQuoteAPI) takeRequests() []quoteRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]quoteRequest(nil), f.requests...)
	f.requests = nil
	return out
}

func (f *fakeQuoteAPI) verify(w http.ResponseWriter, r *http.Request, body []byte) bool {
	if _, err := auth.VerifyRequestSignature(f.pub, r.Host, r.Method, r.URL.RequestURI(), body, quoteTestToken, r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, err)
		return false
	}
	f.mu.Lock()
	f.requests = append(f.requests, quoteRequest{
		path: r.URL.Path, body: append([]byte(nil), body...),
		agent: r.Header.Get("Authorization"), hasSig: r.Header.Get("X-QL-Agent-Sig") != "",
	})
	f.mu.Unlock()
	return true
}

func writeFakeQuoteError(w http.ResponseWriter, status int, code apierr.Code, detail string, options []string) {
	e := apierr.New(code, detail, options...)
	e.HTTP = status
	apierr.Write(w, e)
}

func (f *fakeQuoteAPI) handleLease(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	var req api.QuoteLeaseRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "invalid JSON request body", nil)
		return
	}
	if req.Region == "zz-nowhere" {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, `unknown region: "zz-nowhere"`, nil)
		return
	}
	if req.NodeClass == "l40s-48g" && req.RecipeId == "rc-12" {
		writeFakeQuoteError(w, http.StatusUnprocessableEntity, apierr.CodeWorkloadDoesNotFit,
			"recipe rc-12 requires 110 GB at ctx_in 300000 but node class l40s-48g has 48 GB",
			[]string{"use node class dgx-spark-128g (128 GB)"})
		return
	}
	required := float32(110)
	available := float32(128)
	gen := f.clock.Now().UTC()
	periodDays := 1
	if req.PeriodDays != nil {
		periodDays = *req.PeriodDays
	}
	writeTestJSON(w, http.StatusOK, api.LeaseQuote{
		SpecVersion:    api.N11,
		Region:         req.Region,
		Currency:       "CNY",
		NodeClass:      req.NodeClass,
		RecipeId:       req.RecipeId,
		PeriodDays:     periodDays,
		ListRatePerDay: api.Money{Amount: "69.00", Currency: "CNY"},
		PrepayHold:     api.Money{Amount: "69.00", Currency: "CNY"},
		TouScheduleRef: strPtr("tou-cn-gd-2026"),
		UsagePriceRef:  strPtr("usage-cn-gd-dsv41f-2026-12"),
		Fit:            api.QuoteFit{Fits: true, RequiredMemoryGb: &required, AvailableMemoryGb: &available},
		Benchmark:      api.QuoteBenchmark{BenchmarkId: "bm-2026-12-dgxspark-dsv41f-fp8", DecodeTokS: 52, TtftMs: 1500},
		GeneratedAt:    &gen,
	})
}

func (f *fakeQuoteAPI) handleDeploy(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	var req api.QuoteDeployRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "invalid JSON request body", nil)
		return
	}
	if req.Region == "zz-nowhere" {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, `unknown region: "zz-nowhere"`, nil)
		return
	}
	required := float32(40)
	available := float32(48)
	nodeClass := "l40s-48g"
	writeTestJSON(w, http.StatusOK, api.DeployQuote{
		SpecVersion:         api.N11,
		Region:              req.Region,
		Model:               req.Model,
		NodeClass:           &nodeClass,
		RecipeId:            "rc-20",
		PeriodDays:          req.PeriodDays,
		Currency:            "USD",
		EstimatedCostPerDay: api.Money{Amount: "6.80", Currency: "USD"},
		PrepayHold:          api.Money{Amount: "16.00", Currency: "USD"},
		TouScheduleRef:      strPtr("tou-us-west-2026"),
		Fit:                 api.QuoteFit{Fits: true, RequiredMemoryGb: &required, AvailableMemoryGb: &available},
		Benchmark:           api.QuoteBenchmark{BenchmarkId: "bm-2026-12-l40s-qwen3-32b-fp8", DecodeTokS: 64, TtftMs: 700},
	})
}

func newQuoteCLIApp(t *testing.T, apiURL string, clock *fakeClock, store SecretStore, stdout, stderr *bytes.Buffer) *App {
	t.Helper()
	app := NewApp()
	app.Stdout = stdout
	app.Stderr = stderr
	app.Getenv = func(string) string { return "" }
	app.Now = clock.Now
	app.Sleep = func(time.Duration) {}
	app.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	app.Store = store
	return app
}

func newSignedInQuoteApp(t *testing.T, fake *fakeQuoteAPI, clock *fakeClock, stdout, stderr *bytes.Buffer) *App {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.pub = pub
	fake.mu.Unlock()
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	creds := Credentials{
		AgentID: "ag_quote_cli", AgentName: "quote cli",
		APIOrigin:       fake.URL(),
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     quoteTestToken,
		RefreshToken:    quoteTestRefresh,
		AccessExpiresAt: clock.Now().Add(time.Hour),
		Scopes:          []string{"read"},
		PolicyVersion:   1,
	}
	if err := saveCredentials(store, creds); err != nil {
		t.Fatal(err)
	}
	return newQuoteCLIApp(t, fake.URL(), clock, store, stdout, stderr)
}

func TestCLIQuoteJSONAndMD(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)}
	fake := newFakeQuoteAPI(t, clock)
	defer fake.Close()
	var out, errOut bytes.Buffer
	app := newSignedInQuoteApp(t, fake, clock, &out, &errOut)

	// Lease quote JSON (with explicit context flags forwarded).
	if code := app.Run(context.Background(), []string{
		"--api", fake.URL(), "quote", "lease",
		"--region", "cn-gd", "--node-class", "dgx-spark-128g", "--recipe", "rc-12",
		"--period-days", "1", "--ctx-in", "100000", "--ctx-out", "16384",
	}); code != ExitOK {
		t.Fatalf("quote lease exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	var lease api.LeaseQuote
	if err := json.Unmarshal(out.Bytes(), &lease); err != nil {
		t.Fatalf("decode lease quote JSON: %v (%s)", err, out.String())
	}
	if lease.SpecVersion != api.N11 || lease.NodeClass != "dgx-spark-128g" || lease.RecipeId != "rc-12" ||
		lease.ListRatePerDay.Amount != "69.00" || lease.Benchmark.BenchmarkId != "bm-2026-12-dgxspark-dsv41f-fp8" {
		t.Errorf("lease quote JSON = %+v", lease)
	}
	reqs := fake.takeRequests()
	if len(reqs) != 1 || reqs[0].path != "/v1/quotes/lease" || !strings.HasPrefix(reqs[0].agent, "Bearer qla_") || !reqs[0].hasSig {
		t.Fatalf("lease requests = %+v", reqs)
	}
	var sentLease api.QuoteLeaseRequest
	if err := json.Unmarshal(reqs[0].body, &sentLease); err != nil {
		t.Fatal(err)
	}
	if sentLease.Region != "cn-gd" || sentLease.NodeClass != "dgx-spark-128g" || sentLease.RecipeId != "rc-12" ||
		sentLease.PeriodDays == nil || *sentLease.PeriodDays != 1 || sentLease.CtxIn == nil || *sentLease.CtxIn != 100000 ||
		sentLease.CtxOut == nil || *sentLease.CtxOut != 16384 {
		t.Errorf("sent lease request = %+v", sentLease)
	}

	// Lease quote markdown.
	out.Reset()
	if code := app.Run(context.Background(), []string{
		"--api", fake.URL(), "--format", "md", "quote", "lease",
		"--region", "cn-gd", "--node-class", "dgx-spark-128g", "--recipe", "rc-12", "--period-days", "1",
	}); code != ExitOK {
		t.Fatalf("quote lease md exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	for _, want := range []string{
		"# Lease quote", "cn-gd (CNY)", "dgx-spark-128g", "rc-12", "69.00 CNY",
		"tou-cn-gd-2026", "bm-2026-12-dgxspark-dsv41f-fp8", "52", "1500", "110", "128",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("lease md missing %q:\n%s", want, out.String())
		}
	}
	fake.takeRequests()

	// Deploy quote JSON.
	out.Reset()
	if code := app.Run(context.Background(), []string{
		"--api", fake.URL(), "quote", "deploy",
		"--region", "us-west", "--model", "Qwen3-32B", "--node-class", "l40s-48g", "--recipe", "rc-20", "--period-days", "2",
	}); code != ExitOK {
		t.Fatalf("quote deploy exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	var deploy api.DeployQuote
	if err := json.Unmarshal(out.Bytes(), &deploy); err != nil {
		t.Fatalf("decode deploy quote JSON: %v (%s)", err, out.String())
	}
	if deploy.SpecVersion != api.N11 || deploy.Model != "Qwen3-32B" || deploy.NodeClass == nil || *deploy.NodeClass != "l40s-48g" ||
		deploy.EstimatedCostPerDay.Amount != "6.80" || deploy.PrepayHold.Amount != "16.00" ||
		deploy.Benchmark.BenchmarkId != "bm-2026-12-l40s-qwen3-32b-fp8" {
		t.Errorf("deploy quote JSON = %+v", deploy)
	}
	reqs = fake.takeRequests()
	if len(reqs) != 1 || reqs[0].path != "/v1/quotes/deploy" {
		t.Fatalf("deploy requests = %+v", reqs)
	}
	var sentDeploy api.QuoteDeployRequest
	if err := json.Unmarshal(reqs[0].body, &sentDeploy); err != nil {
		t.Fatal(err)
	}
	if sentDeploy.Region != "us-west" || sentDeploy.Model != "Qwen3-32B" || sentDeploy.PeriodDays != 2 ||
		sentDeploy.NodeClass == nil || *sentDeploy.NodeClass != "l40s-48g" ||
		sentDeploy.RecipeId == nil || *sentDeploy.RecipeId != "rc-20" {
		t.Errorf("sent deploy request = %+v", sentDeploy)
	}

	// Deploy quote markdown.
	out.Reset()
	if code := app.Run(context.Background(), []string{
		"--api", fake.URL(), "--format", "md", "quote", "deploy",
		"--region", "us-west", "--model", "Qwen3-32B", "--period-days", "2",
	}); code != ExitOK {
		t.Fatalf("quote deploy md exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	for _, want := range []string{
		"# Deploy quote", "us-west (USD)", "Qwen3-32B", "l40s-48g", "rc-20",
		"6.80 USD", "16.00 USD", "tou-us-west-2026", "bm-2026-12-l40s-qwen3-32b-fp8", "64", "700", "40", "48",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("deploy md missing %q:\n%s", want, out.String())
		}
	}
}

func TestCLIQuoteErrors(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC)}
	fake := newFakeQuoteAPI(t, clock)
	var out, errOut bytes.Buffer
	app := newSignedInQuoteApp(t, fake, clock, &out, &errOut)

	// No-fit 422 is an API error: structured JSON on stdout and exit 4.
	if code := app.Run(context.Background(), []string{
		"--api", fake.URL(), "quote", "lease",
		"--region", "cn-gd", "--node-class", "l40s-48g", "--recipe", "rc-12", "--period-days", "1",
	}); code != ExitAPIError {
		t.Fatalf("no-fit exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), `"code":"WORKLOAD_DOES_NOT_FIT"`) || !strings.Contains(out.String(), `"http":422`) ||
		!strings.Contains(out.String(), "dgx-spark-128g (128 GB)") {
		t.Errorf("no-fit output = %s", out.String())
	}
	fake.takeRequests()

	// Unknown region 400 -> exit 4 with JSON error.
	out.Reset()
	if code := app.Run(context.Background(), []string{
		"--api", fake.URL(), "quote", "lease",
		"--region", "zz-nowhere", "--node-class", "dgx-spark-128g", "--recipe", "rc-12", "--period-days", "1",
	}); code != ExitAPIError {
		t.Fatalf("unknown region exit=%d, want %d", code, ExitAPIError)
	}
	if !strings.Contains(out.String(), `"code":"INTERNAL"`) || !strings.Contains(out.String(), `"http":400`) {
		t.Errorf("unknown region output = %s", out.String())
	}
	fake.takeRequests()

	// Local validation errors exit 2 without calling the API.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"missing region", []string{"quote", "lease", "--node-class", "dgx-spark-128g", "--recipe", "rc-12"}},
		{"missing recipe", []string{"quote", "lease", "--region", "cn-gd", "--node-class", "dgx-spark-128g"}},
		{"missing model", []string{"quote", "deploy", "--region", "cn-gd"}},
		{"zero period", []string{"quote", "deploy", "--region", "cn-gd", "--model", "Qwen3-32B", "--period-days", "0"}},
		{"zero ctx-in", []string{"quote", "deploy", "--region", "cn-gd", "--model", "Qwen3-32B", "--ctx-in", "0"}},
		{"negative ctx-out", []string{"quote", "deploy", "--region", "cn-gd", "--model", "Qwen3-32B", "--ctx-out", "-1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errOut.Reset()
			args := append([]string{"--api", fake.URL()}, tc.args...)
			if code := app.Run(context.Background(), args); code != ExitUsage {
				t.Errorf("exit=%d, want %d (stderr=%s stdout=%s)", code, ExitUsage, errOut.String(), out.String())
			}
		})
	}
	if reqs := fake.takeRequests(); len(reqs) != 0 {
		t.Errorf("local validation errors called the API: %+v", reqs)
	}

	fake.Close()
	out.Reset()
	if code := app.Run(context.Background(), []string{
		"--api", fake.URL(), "quote", "deploy", "--region", "cn-gd", "--model", "Qwen3-32B",
	}); code != ExitNetwork {
		t.Fatalf("closed server exit=%d, want %d", code, ExitNetwork)
	}
}
