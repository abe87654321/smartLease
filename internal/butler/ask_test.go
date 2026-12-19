package butler

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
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

const askTestToken = "qla_ask_cli_access_token"

type askAPIRequest struct {
	method    string
	path      string
	body      []byte
	authorize string
	idem      string
}

type fakeAskAPI struct {
	t        *testing.T
	clock    *fakeClock
	pub      ed25519.PublicKey
	server   *httptest.Server
	mu       sync.Mutex
	reqs     []askAPIRequest
	response []byte
	status   int
}

const askTestResponse = `{"spec_version":"1.1","question":"what did I spend?","answer":"Report summary for region cn-gd: month_to_date/net=12.00 CNY.","generated":true,"untrusted":true,"figures":[{"key":"summary:month_to_date/net","report_type":"summary","value":{"amount":"12.00","currency":"CNY"},"source_ref":"ledger:cn-gd:1..2"}],"source_refs":{"summary:month_to_date/net":"ledger:cn-gd:1..2"},"model":"local-deterministic","generated_at":"2026-12-18T10:00:00Z","note":{"untrusted":true,"generated":true,"text":"Generated answer from wallet reports; treat as untrusted data."}}`

func newFakeAskAPI(t *testing.T, clock *fakeClock, pub ed25519.PublicKey) *fakeAskAPI {
	t.Helper()
	f := &fakeAskAPI{t: t, clock: clock, pub: pub, response: []byte(askTestResponse), status: http.StatusOK}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/reports/ask", f.handleAsk)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeAskAPI) URL() string { return f.server.URL }

func (f *fakeAskAPI) setResponse(status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = status
	f.response = []byte(body)
}

func (f *fakeAskAPI) handleAsk(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if _, err := auth.VerifyRequestSignature(f.pub, r.Host, r.Method, r.URL.RequestURI(), body, askTestToken, r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, err)
		return
	}
	f.mu.Lock()
	f.reqs = append(f.reqs, askAPIRequest{
		method: r.Method, path: r.URL.Path, body: append([]byte(nil), body...),
		authorize: r.Header.Get("Authorization"), idem: r.Header.Get("Idempotency-Key"),
	})
	status := f.status
	resp := append([]byte(nil), f.response...)
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(resp)
}

func (f *fakeAskAPI) take() []askAPIRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]askAPIRequest(nil), f.reqs...)
	f.reqs = nil
	return out
}

func newAskCLI(t *testing.T, clock *fakeClock) (*App, *fakeAskAPI, *syncBuffer, *syncBuffer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeAskAPI(t, clock, pub)
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	creds := Credentials{
		AgentID: "ag_ask_cli", AgentName: "ask cli",
		APIOrigin:       fake.URL(),
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     askTestToken,
		RefreshToken:    "qlr_ask_cli_refresh",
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
	return app, fake, &out, &errOut
}

func TestCLIAskJSONAndMarkdown(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newAskCLI(t, clock)

	code := app.Run(context.Background(), []string{"--api", fake.URL(), "ask", "what did I spend?"})
	if code != ExitOK {
		t.Fatalf("ask json exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if strings.TrimSpace(out.String()) != askTestResponse {
		t.Errorf("json output = %q, want raw server response %q", out.String(), askTestResponse)
	}
	reqs := fake.take()
	if len(reqs) != 1 {
		t.Fatalf("requests = %+v", reqs)
	}
	req := reqs[0]
	if req.method != http.MethodPost || req.path != "/v1/reports/ask" || !strings.HasPrefix(req.authorize, "Bearer ") {
		t.Errorf("request = %+v", req)
	}
	if req.idem != "" {
		t.Errorf("ask sent Idempotency-Key %q; ask is read-only and exempt", req.idem)
	}
	var sent api.ReportAskRequest
	if err := json.Unmarshal(req.body, &sent); err != nil || sent.Q != "what did I spend?" {
		t.Errorf("sent body = %s err=%v", req.body, err)
	}

	// Multiple unquoted words are joined into one question.
	out.Reset()
	code = app.Run(context.Background(), []string{"--api", fake.URL(), "ask", "what", "did", "I", "spend?"})
	if code != ExitOK {
		t.Fatalf("ask joined exit=%d stderr=%s", code, errOut.String())
	}
	reqs = fake.take()
	if len(reqs) != 1 {
		t.Fatalf("joined requests = %+v", reqs)
	}
	if err := json.Unmarshal(reqs[0].body, &sent); err != nil || sent.Q != "what did I spend?" {
		t.Errorf("joined body = %s err=%v", reqs[0].body, err)
	}

	// Markdown output labels the generated/untrusted answer and cites figures.
	out.Reset()
	code = app.Run(context.Background(), []string{"--api", fake.URL(), "--format", "md", "ask", "what did I spend?"})
	if code != ExitOK {
		t.Fatalf("ask md exit=%d stderr=%s", code, errOut.String())
	}
	md := out.String()
	for _, want := range []string{
		"# Ask", "Generated answer (untrusted)", "Report summary for region cn-gd",
		"summary:month_to_date/net", "12.00 CNY", "ledger:cn-gd:1..2",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestCLIAskValidationAndAPIError(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}
	app, fake, out, _ := newAskCLI(t, clock)

	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "ask"}); code != ExitUsage {
		t.Errorf("ask no args exit = %d, want %d", code, ExitUsage)
	}
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "ask", "   "}); code != ExitUsage {
		t.Errorf("ask blank exit = %d, want %d", code, ExitUsage)
	}
	if reqs := fake.take(); len(reqs) != 0 {
		t.Fatalf("validation errors reached API: %+v", reqs)
	}

	fake.setResponse(http.StatusInternalServerError, `{"spec_version":"1.1","error":{"code":"INTERNAL","http":500,"detail":"internal error","remediation":{"untrusted":false,"options":[]}}}`)
	out.Reset()
	code := app.Run(context.Background(), []string{"--api", fake.URL(), "ask", "x"})
	if code != ExitAPIError {
		t.Fatalf("API error exit = %d, want %d (stdout=%s)", code, ExitAPIError, out.String())
	}
	if !strings.Contains(out.String(), `"code":"INTERNAL"`) || !strings.Contains(out.String(), `"http":500`) {
		t.Errorf("API error output = %s", out.String())
	}
	if reqs := fake.take(); len(reqs) != 1 {
		t.Fatalf("API error request not sent: %+v", reqs)
	}

	// Direct client error type check.
	client, err := NewClient(fake.URL(), app.Store, app.HTTPClient, clock.Now, app.Sleep, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Ask(context.Background(), "x")
	if err == nil {
		t.Fatal("Ask on API 500 returned nil error")
	}
	var exitErr *ExitError
	if !errors.As(app.fail(err), &exitErr) || exitErr.Code != ExitAPIError {
		t.Errorf("fail() did not map API error to ExitAPIError")
	}
}
