package butler

// butler benchmark CLI tests (B4-04, C-6/C-7, DESIGN §10.3): the signed +
// idempotent benchmark write (fresh per-agent key, all required flags,
// no-oracle 404 passthrough, allow-listed rejection), and the public
// credential-free market-data catalog read (untrusted-labelled source).

import (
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

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
)

const benchmarkTestToken = "qla_benchmark_cli_access_token"

type fakeBenchmarkAPI struct {
	t      *testing.T
	clock  *fakeClock
	pub    ed25519.PublicKey
	server *httptest.Server
	mu     sync.Mutex
	// idemKeys records the Idempotency-Key of every benchmark write.
	idemKeys    []string
	runStatus   int
	runResponse []byte
	marketReqs  []string // raw query strings of market-data reads
}

func newFakeBenchmarkAPI(t *testing.T, clock *fakeClock, pub ed25519.PublicKey) *fakeBenchmarkAPI {
	t.Helper()
	f := &fakeBenchmarkAPI{t: t, clock: clock, pub: pub, runStatus: http.StatusOK}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/benchmarks/run", f.handleRun)
	mux.HandleFunc("GET /v1/catalog/market-data", f.handleMarketData)
	f.server = httptest.NewServer(mux)
	return f
}

func (f *fakeBenchmarkAPI) Close()      { f.server.Close() }
func (f *fakeBenchmarkAPI) URL() string { return f.server.URL }

func (f *fakeBenchmarkAPI) checkSigned(w http.ResponseWriter, r *http.Request) bool {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		f.t.Fatal(err)
	}
	uri := r.URL.RequestURI()
	if _, err := auth.VerifyRequestSignature(f.pub, r.Host, r.Method, uri, body, benchmarkTestToken, r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "bad signature"))
		return false
	}
	idem := r.Header.Get("Idempotency-Key")
	if idem == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return false
	}
	f.mu.Lock()
	f.idemKeys = append(f.idemKeys, idem)
	f.mu.Unlock()
	return true
}

func (f *fakeBenchmarkAPI) handleRun(w http.ResponseWriter, r *http.Request) {
	if !f.checkSigned(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(f.runStatus)
	if len(f.runResponse) > 0 {
		_, _ = w.Write(f.runResponse)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"spec_version":  "1.1",
		"submission_id": "bsm_0001",
		"status":        "recorded",
		"benchmark": map[string]any{
			"benchmark_id":   "bm-0001",
			"node_class":     "l40s-48g",
			"recipe_id":      "rc-20",
			"engine_version": "0.11.0",
			"method":         "vllm-bench-serving",
			"ctx_in":         32768,
			"decode_tok_s":   64,
			"ttft_ms":        700,
			"measured_at":    "2026-12-21T10:00:00Z",
			"source":         "owner",
			"node_id":        "nd_1",
		},
	})
}

// handleMarketData is PUBLIC: it must not see a bearer token or signature
// (the public-route table, SI-04), and it records the region query.
func (f *fakeBenchmarkAPI) handleMarketData(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		f.t.Errorf("public market-data read carried a bearer token")
	}
	if r.Header.Get("X-QL-Agent-Sig") != "" {
		f.t.Errorf("public market-data read carried a signature")
	}
	f.mu.Lock()
	f.marketReqs = append(f.marketReqs, r.URL.RawQuery)
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"spec_version": "1.1",
		"region":       "cn-gd",
		"entries": []map[string]any{{
			"model":        "Qwen3-32B",
			"price_in_1k":  "0.000500",
			"price_out_1k": "0.001500",
			"source":       map[string]any{"text": "official-api-prices-2026-12", "untrusted": true},
			"as_of":        "2026-12-01T00:00:00Z",
			"version":      1,
		}},
	})
}

func newBenchmarkCLI(t *testing.T, clock *fakeClock) (*App, *fakeBenchmarkAPI, *syncBuffer, *syncBuffer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeBenchmarkAPI(t, clock, pub)
	t.Cleanup(fake.Close)
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	creds := Credentials{
		AgentID: "ag_benchmark_cli", AgentName: "benchmark cli",
		APIOrigin:       fake.URL(),
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     benchmarkTestToken,
		RefreshToken:    "qlr_benchmark_cli_refresh",
		AccessExpiresAt: clock.Now().Add(time.Hour),
		Scopes:          []string{"read", "lease"},
		PolicyVersion:   1,
	}
	if err := saveCredentials(store, creds); err != nil {
		t.Fatal(err)
	}
	var out, errOut syncBuffer
	app := NewApp()
	app.Stdout = &out
	app.Stderr = &errOut
	app.Getenv = func(string) string { return "" }
	app.Now = clock.Now
	app.Sleep = func(time.Duration) {}
	app.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	app.Store = store
	app.PollInterval = time.Millisecond
	return app, fake, &out, &errOut
}

// TestCLIBenchmarkRunSignedIdempotent pins: benchmark run is a signed write
// with a FRESH per-agent idempotency key (hard rule 9), all flags map to the
// request body, the recorded record renders, and a rerun uses a DIFFERENT
// key (a rerun is a new request, never a replay).
func TestCLIBenchmarkRunSignedIdempotent(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)}
	app, fake, out, _ := newBenchmarkCLI(t, clock)

	run := []string{
		"--api", fake.URL(), "benchmark", "run",
		"--recipe", "rc-20", "--node-class", "l40s-48g", "--node-id", "nd_1",
		"--ctx-in", "32768", "--method", "vllm-bench-serving",
		"--decode-tok-s", "64.5", "--ttft-ms", "690",
	}
	out.Reset()
	if code := app.Run(context.Background(), run); code != 0 {
		t.Fatalf("benchmark run exit = %d, want 0 (out=%s)", code, out.String())
	}
	fake.mu.Lock()
	if len(fake.idemKeys) != 1 || !strings.HasPrefix(fake.idemKeys[0], "ag_benchmark_cli:") {
		t.Fatalf("idempotency keys = %v, want one fresh agent-scoped key", fake.idemKeys)
	}
	key1 := fake.idemKeys[0]
	fake.mu.Unlock()

	var resp struct {
		SubmissionID string `json:"submission_id"`
		Status       string `json:"status"`
		Benchmark    *struct {
			BenchmarkID string  `json:"benchmark_id"`
			Source      *string `json:"source"`
		} `json:"benchmark"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode run output: %v (out=%s)", err, out.String())
	}
	if resp.SubmissionID == "" || resp.Status != "recorded" || resp.Benchmark == nil ||
		resp.Benchmark.BenchmarkID == "" || resp.Benchmark.Source == nil || *resp.Benchmark.Source != "owner" {
		t.Fatalf("run output = %+v, want the recorded record with the owner source citation", resp)
	}

	// A rerun is a new request with a DIFFERENT key (never a replay).
	out.Reset()
	if code := app.Run(context.Background(), run); code != 0 {
		t.Fatalf("second benchmark run exit = %d (out=%s)", code, out.String())
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.idemKeys) != 2 || fake.idemKeys[1] == key1 {
		t.Fatalf("rerun keys = %v, want a second, different key", fake.idemKeys)
	}
}

// TestCLIBenchmarkRunRejectsMissingFlags pins the required-flag gate
// (including --node-id beyond the DESIGN §10.3 sketch — DECISIONS B4-04):
// no HTTP call is made for an incomplete request.
func TestCLIBenchmarkRunRejectsMissingFlags(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)}
	app, fake, _, errOut := newBenchmarkCLI(t, clock)

	cases := [][]string{
		{"--recipe", "rc-20", "--node-class", "l40s-48g", "--node-id", "nd_1", "--ctx-in", "1", "--method", "m", "--decode-tok-s", "1", "--ttft-ms", "1"},
		{"--node-class", "l40s-48g", "--node-id", "nd_1", "--ctx-in", "1", "--method", "m", "--decode-tok-s", "1", "--ttft-ms", "1"},                      // no recipe
		{"--recipe", "rc-20", "--node-id", "nd_1", "--ctx-in", "1", "--method", "m", "--decode-tok-s", "1", "--ttft-ms", "1"},                             // no node-class
		{"--recipe", "rc-20", "--node-class", "l40s-48g", "--ctx-in", "1", "--method", "m", "--decode-tok-s", "1", "--ttft-ms", "1"},                      // no node-id
		{"--recipe", "rc-20", "--node-class", "l40s-48g", "--node-id", "nd_1", "--ctx-in", "0", "--method", "m", "--decode-tok-s", "1", "--ttft-ms", "1"}, // ctx-in <= 0
		{"--recipe", "rc-20", "--node-class", "l40s-48g", "--node-id", "nd_1", "--ctx-in", "1", "--method", "m", "--ttft-ms", "1"},                        // no decode
		{"--recipe", "rc-20", "--node-class", "l40s-48g", "--node-id", "nd_1", "--ctx-in", "1", "--method", "m", "--decode-tok-s", "1"},                   // no ttft
	}
	for _, flags := range cases[1:] {
		errOut.Reset()
		code := app.Run(context.Background(), append([]string{"--api", fake.URL(), "benchmark", "run"}, flags...))
		if code == 0 {
			t.Fatalf("incomplete run accepted: %v", flags)
		}
	}
	// The complete request (cases[0]) succeeds: it pins that the gate
	// rejects only incomplete ones.
	errOut.Reset()
	if code := app.Run(context.Background(), append([]string{"--api", fake.URL(), "benchmark", "run"}, cases[0]...)); code != 0 {
		t.Fatalf("complete run exit = %d (err=%s)", code, errOut.String())
	}
}

// TestCLIBenchmarkRunPassesThroughErrors pins: API errors surface verbatim
// (the no-oracle 404 body is passed through — the CLI never invents an
// oracle), and a rejection renders the allow-listed reason.
func TestCLIBenchmarkRunPassesThroughErrors(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)}
	app, fake, out, _ := newBenchmarkCLI(t, clock)

	run := func() int {
		out.Reset()
		return app.Run(context.Background(), []string{
			"--api", fake.URL(), "benchmark", "run",
			"--recipe", "rc-20", "--node-class", "l40s-48g", "--node-id", "nd_1",
			"--ctx-in", "32768", "--method", "vllm-bench-serving",
			"--decode-tok-s", "64.5", "--ttft-ms", "690",
		})
	}

	// No-oracle 404 (cross-region / foreign node): the generic server body
	// passes through and the exit code is the API-error code.
	e := apierr.New(apierr.CodeInternal, "not found")
	e.HTTP = http.StatusNotFound
	fake.runStatus = http.StatusNotFound
	body, _ := json.Marshal(apierr.Response{SpecVersion: apierr.SpecVersion, Error: e})
	fake.runResponse = body
	if code := run(); code != ExitAPIError {
		t.Fatalf("404 exit = %d, want %d (out=%s)", code, ExitAPIError, out.String())
	}
	if !strings.Contains(out.String(), "not found") {
		t.Fatalf("404 body not passed through: %s", out.String())
	}

	// Rejection: allow-listed reason, no record.
	fake.runStatus = http.StatusOK
	fake.runResponse = []byte(`{"spec_version":"1.1","submission_id":"bsm_0002","status":"rejected","reject_reason":"INVALID_MEASUREMENT"}`)
	if code := run(); code != 0 {
		t.Fatalf("rejected run exit = %d (out=%s)", code, out.String())
	}
	if !strings.Contains(out.String(), "INVALID_MEASUREMENT") {
		t.Fatalf("rejection output = %s, want the allow-listed reason", out.String())
	}
}

// TestCLICatalogMarketDataPublicUntrusted pins the C-7 public read: no
// credentials on the wire, the region query passes through, the source
// text is labelled untrusted (hard rule 7), and a missing --region is a
// local error (no HTTP call).
func TestCLICatalogMarketDataPublicUntrusted(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)}
	app, fake, out, _ := newBenchmarkCLI(t, clock)

	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "catalog", "market-data", "--region", "cn-gd"}); code != 0 {
		t.Fatalf("market-data exit = %d (out=%s)", code, out.String())
	}
	fake.mu.Lock()
	if len(fake.marketReqs) != 1 || fake.marketReqs[0] != "region=cn-gd" {
		t.Fatalf("market-data queries = %v, want region=cn-gd", fake.marketReqs)
	}
	fake.mu.Unlock()
	var resp struct {
		Region  string `json:"region"`
		Entries []struct {
			Source struct {
				Text      string `json:"text"`
				Untrusted bool   `json:"untrusted"`
			} `json:"source"`
			PriceIn1k  string `json:"price_in_1k"`
			PriceOut1k string `json:"price_out_1k"`
			Version    int    `json:"version"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode market-data output: %v (out=%s)", err, out.String())
	}
	if resp.Region != "cn-gd" || len(resp.Entries) != 1 {
		t.Fatalf("market-data response = %+v", resp)
	}
	e := resp.Entries[0]
	if e.Source.Text != "official-api-prices-2026-12" || !e.Source.Untrusted {
		t.Fatalf("source = %+v, want the untrusted-labelled external text", e.Source)
	}
	if e.PriceIn1k != "0.000500" || e.PriceOut1k != "0.001500" || e.Version != 1 {
		t.Fatalf("entry = %+v, want the exact-decimal citation", e)
	}

	// Markdown labels the source column untrusted.
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "--md", "catalog", "market-data", "--region", "cn-gd"}); code != 0 {
		t.Fatalf("market-data md exit = %d (out=%s)", code, out.String())
	}
	if !strings.Contains(out.String(), "Source (untrusted)") || !strings.Contains(out.String(), "official-api-prices-2026-12") {
		t.Fatalf("md output = %s, want the untrusted-labelled source column", out.String())
	}

	// Missing --region: local error, no additional HTTP call.
	fake.mu.Lock()
	before := len(fake.marketReqs)
	fake.mu.Unlock()
	errOut := &syncBuffer{}
	app.Stderr = errOut
	code := app.Run(context.Background(), []string{"--api", fake.URL(), "catalog", "market-data"})
	if code == 0 {
		t.Fatal("market-data without --region accepted")
	}
	fake.mu.Lock()
	if len(fake.marketReqs) != before {
		t.Fatalf("market-data calls grew from %d to %d: a missing region must not hit the API", before, len(fake.marketReqs))
	}
	fake.mu.Unlock()
}
