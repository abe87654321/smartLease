package butler

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
)

const reportsTestToken = "qla_reports_cli_access_token"

type reportsRequest struct {
	path     string
	rawQuery string
}

type fakeReportsAPI struct {
	t      *testing.T
	clock  *fakeClock
	pub    ed25519.PublicKey
	server *httptest.Server
	mu     sync.Mutex
	reqs   []reportsRequest
}

func newFakeReportsAPI(t *testing.T, clock *fakeClock, pub ed25519.PublicKey) *fakeReportsAPI {
	t.Helper()
	f := &fakeReportsAPI{t: t, clock: clock, pub: pub}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/reports/{kind}", f.handleReport)
	f.server = httptest.NewServer(mux)
	return f
}

func (f *fakeReportsAPI) Close()      { f.server.Close() }
func (f *fakeReportsAPI) URL() string { return f.server.URL }

func (f *fakeReportsAPI) handleReport(w http.ResponseWriter, r *http.Request) {
	if _, err := auth.VerifyRequestSignature(f.pub, r.Host, r.Method, r.URL.RequestURI(), nil, reportsTestToken, r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, err)
		return
	}
	kind := r.PathValue("kind")
	q := r.URL.Query()
	f.mu.Lock()
	f.reqs = append(f.reqs, reportsRequest{path: r.URL.Path, rawQuery: r.URL.RawQuery})
	f.mu.Unlock()
	if q.Get("from") == "bad" {
		e := apierr.New(apierr.CodeInternal, "invalid window")
		e.HTTP = http.StatusBadRequest
		apierr.Write(w, e)
		return
	}
	if q.Get("format") == "md" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "# Report: %s\n\n- Region: cn-gd\n", kind)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"spec_version": "1.1",
		"report_type":  kind,
		"generated_at": "2026-12-18T10:00:00Z",
		"region":       "cn-gd",
		"currency":     "CNY",
		"data":         map[string]any{"kind": kind},
		"source_refs":  map[string]string{"kind": "metric:" + kind},
	})
}

func (f *fakeReportsAPI) take() []reportsRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]reportsRequest(nil), f.reqs...)
	f.reqs = nil
	return out
}

func newReportsCLI(t *testing.T, clock *fakeClock) (*App, *fakeReportsAPI, *syncBuffer, *syncBuffer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeReportsAPI(t, clock, pub)
	t.Cleanup(fake.Close)
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	creds := Credentials{
		AgentID: "ag_reports_cli", AgentName: "reports cli",
		APIOrigin:       fake.URL(),
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     reportsTestToken,
		RefreshToken:    "qlr_reports_cli_refresh",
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

func TestCLIReportsAllTypesJSONAndMarkdown(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newReportsCLI(t, clock)

	for _, kind := range []string{"summary", "usage", "cost", "performance", "sla", "anomalies"} {
		out.Reset()
		code := app.Run(context.Background(), []string{"--api", fake.URL(), "reports", kind})
		if code != ExitOK {
			t.Fatalf("reports %s exit=%d stdout=%s stderr=%s", kind, code, out.String(), errOut.String())
		}
		var resp struct {
			SpecVersion string         `json:"spec_version"`
			ReportType  string         `json:"report_type"`
			Data        map[string]any `json:"data"`
		}
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("reports %s output not json: %v (%s)", kind, err, out.String())
		}
		if resp.SpecVersion != "1.1" || resp.ReportType != kind || resp.Data["kind"] != kind {
			t.Fatalf("reports %s output = %+v", kind, resp)
		}
	}
	reqs := fake.take()
	if len(reqs) != 6 {
		t.Fatalf("requests = %d, want 6", len(reqs))
	}
	wantPaths := []string{"summary", "usage", "cost", "performance", "sla", "anomalies"}
	for i, kind := range wantPaths {
		if reqs[i].path != "/v1/reports/"+kind || reqs[i].rawQuery != "" {
			t.Errorf("request[%d] = %+v, want path /v1/reports/%s with empty query", i, reqs[i], kind)
		}
	}

	// Window flags are forwarded on the five windowed reports.
	out.Reset()
	code := app.Run(context.Background(), []string{
		"--api", fake.URL(), "reports", "usage", "--from", "7d", "--to", "2026-12-18T10:00:00Z",
	})
	if code != ExitOK {
		t.Fatalf("reports usage windowed exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	reqs = fake.take()
	if len(reqs) != 1 {
		t.Fatalf("windowed requests = %d", len(reqs))
	}
	q, err := url.ParseQuery(reqs[0].rawQuery)
	if err != nil {
		t.Fatal(err)
	}
	if reqs[0].path != "/v1/reports/usage" || q.Get("from") != "7d" || q.Get("to") != "2026-12-18T10:00:00Z" || q.Get("format") != "" {
		t.Errorf("windowed request = %+v query=%v", reqs[0], q)
	}

	// Markdown passes through the server-rendered markdown unchanged.
	out.Reset()
	code = app.Run(context.Background(), []string{"--api", fake.URL(), "--format", "md", "reports", "summary"})
	if code != ExitOK {
		t.Fatalf("reports summary md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if got, want := out.String(), "# Report: summary\n\n- Region: cn-gd\n"; got != want {
		t.Errorf("md output = %q, want %q", got, want)
	}
	reqs = fake.take()
	if len(reqs) != 1 || reqs[0].path != "/v1/reports/summary" {
		t.Fatalf("md request = %+v", reqs)
	}
	q, _ = url.ParseQuery(reqs[0].rawQuery)
	if q.Get("format") != "md" {
		t.Errorf("md query = %q, want format=md", reqs[0].rawQuery)
	}

	// Summary does not accept --from/--to; windowed reports do.
	out.Reset()
	code = app.Run(context.Background(), []string{"--api", fake.URL(), "reports", "summary", "--from", "7d"})
	if code != ExitUsage {
		t.Errorf("summary --from exit = %d, want %d (stderr=%s)", code, ExitUsage, errOut.String())
	}
}

func TestCLIReportsAPIErrorAndValidation(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newReportsCLI(t, clock)

	out.Reset()
	code := app.Run(context.Background(), []string{"--api", fake.URL(), "reports", "usage", "--from", "bad"})
	if code != ExitAPIError {
		t.Fatalf("bad window exit = %d, want %d (stdout=%s stderr=%s)", code, ExitAPIError, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"code":"INTERNAL"`) || !strings.Contains(out.String(), `"http":400`) {
		t.Errorf("error output = %s", out.String())
	}

	out.Reset()
	code = app.Run(context.Background(), []string{"--api", fake.URL(), "reports", "summary", "--format", "xml"})
	if code != ExitUsage {
		t.Errorf("bad format exit = %d, want %d", code, ExitUsage)
	}
}
