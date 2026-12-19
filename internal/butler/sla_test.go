package butler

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

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
)

const slaTestToken = "qla_sla_cli_access_token"

type slaProbeCall struct {
	body string
	idem string
}

type fakeSLAAPI struct {
	t         *testing.T
	clock     *fakeClock
	pub       ed25519.PublicKey
	server    *httptest.Server
	endpoint  *httptest.Server
	leaseList []map[string]any
	mu        sync.Mutex
	probes    []slaProbeCall
	failProbe bool
}

func newFakeSLAAPI(t *testing.T, clock *fakeClock, pub ed25519.PublicKey) *fakeSLAAPI {
	t.Helper()
	f := &fakeSLAAPI{t: t, clock: clock, pub: pub}
	f.endpoint = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	f.leaseList = []map[string]any{
		{"lease_id": "ls_1", "state": "active"},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/leases", f.handleListLeases)
	mux.HandleFunc("GET /v1/leases/{id}/endpoint", f.handleEndpoint)
	mux.HandleFunc("POST /v1/sla/probes", f.handleProbe)
	f.server = httptest.NewServer(mux)
	return f
}

func (f *fakeSLAAPI) Close() {
	f.server.Close()
	f.endpoint.Close()
}

func (f *fakeSLAAPI) URL() string { return f.server.URL }

func (f *fakeSLAAPI) verify(w http.ResponseWriter, r *http.Request, body []byte) bool {
	if _, err := auth.VerifyRequestSignature(f.pub, r.Host, r.Method, r.URL.RequestURI(), body, slaTestToken, r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, err)
		return false
	}
	return true
}

func (f *fakeSLAAPI) handleListLeases(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	writeTestJSON(w, http.StatusOK, map[string]any{"spec_version": "1.1", "leases": f.leaseList})
}

func (f *fakeSLAAPI) handleEndpoint(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	id := r.PathValue("id")
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1", "lease_id": id, "url": f.endpoint.URL,
		"model": "DeepSeek-V4.1-Flash", "status": "active", "keys": []any{},
	})
}

func (f *fakeSLAAPI) handleProbe(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	f.mu.Lock()
	fail := f.failProbe
	f.probes = append(f.probes, slaProbeCall{body: string(body), idem: r.Header.Get("Idempotency-Key")})
	f.mu.Unlock()
	if fail {
		e := apierr.New(apierr.CodeInvalidStateTransition, "lease is not active or expiring")
		e.HTTP = http.StatusConflict
		apierr.Write(w, e)
		return
	}
	var req api.SlaProbeRequest
	if err := json.Unmarshal(body, &req); err != nil {
		apierr.Write(w, apierr.New(apierr.CodeInternal, "bad body"))
		return
	}
	at := f.clock.Now().UTC()
	if req.At != nil {
		at = req.At.UTC()
	}
	resp := api.SlaProbeResponse{
		SpecVersion: api.N11, LeaseId: req.LeaseId, At: at, Source: "client",
		Up: req.Up, RttMs: req.RttMs, Inserted: true, SlaStatus: "ok",
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakeSLAAPI) takeProbes() []slaProbeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]slaProbeCall(nil), f.probes...)
	f.probes = nil
	return out
}

func newSLACLI(t *testing.T, clock *fakeClock) (*App, *fakeSLAAPI, *syncBuffer, *syncBuffer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeSLAAPI(t, clock, pub)
	t.Cleanup(fake.Close)
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	creds := Credentials{
		AgentID: "ag_sla_cli", AgentName: "sla cli",
		APIOrigin:       fake.URL(),
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     slaTestToken,
		RefreshToken:    "qlr_sla_cli_refresh",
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

func TestCLISLAProbeUpJSONAndMD(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newSLACLI(t, clock)
	code := app.Run(context.Background(), []string{"--api", fake.URL(), "sla", "probe"})
	if code != ExitOK {
		t.Fatalf("sla probe exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var resp api.SlaProbeResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode output: %v (%s)", err, out.String())
	}
	if resp.LeaseId != "ls_1" || resp.Source != "client" || !resp.Up || resp.RttMs == nil || !resp.Inserted || resp.SlaStatus != "ok" {
		t.Fatalf("probe response = %+v", resp)
	}
	calls := fake.takeProbes()
	if len(calls) != 1 {
		t.Fatalf("probe calls = %d", len(calls))
	}
	if !strings.HasPrefix(calls[0].idem, "ag_sla_cli:") {
		t.Errorf("idempotency key = %q, want per-agent key", calls[0].idem)
	}
	var sent api.SlaProbeRequest
	if err := json.Unmarshal([]byte(calls[0].body), &sent); err != nil {
		t.Fatalf("decode sent probe: %v", err)
	}
	if sent.LeaseId != "ls_1" || !sent.Up || sent.RttMs == nil || *sent.RttMs == "" || sent.At == nil || !sent.At.Equal(clock.Now()) {
		t.Fatalf("sent probe = %+v", sent)
	}

	out.Reset()
	code = app.Run(context.Background(), []string{"--api", fake.URL(), "--format", "md", "sla", "probe", "--lease", "ls_1"})
	if code != ExitOK {
		t.Fatalf("sla probe md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	md := out.String()
	for _, want := range []string{"# SLA probe", "- Lease: ls_1", "- Up: true", "- SLA status: ok"} {
		if !strings.Contains(md, want) {
			t.Errorf("md output missing %q:\n%s", want, md)
		}
	}
}

func TestCLISLAProbeErrorsAndDownProbe(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newSLACLI(t, clock)

	// Multiple active leases require --lease.
	fake.leaseList = []map[string]any{
		{"lease_id": "ls_1", "state": "active"},
		{"lease_id": "ls_2", "state": "active"},
	}
	out.Reset()
	code := app.Run(context.Background(), []string{"--api", fake.URL(), "sla", "probe"})
	if code != ExitUsage {
		t.Fatalf("ambiguous lease exit=%d want %d stderr=%s", code, ExitUsage, errOut.String())
	}

	// Down probe via a closed server --url still reports up=false.
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	out.Reset()
	code = app.Run(context.Background(), []string{"--api", fake.URL(), "sla", "probe", "--lease", "ls_1", "--url", closedURL})
	if code != ExitOK {
		t.Fatalf("down probe exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var resp api.SlaProbeResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp.Up || resp.RttMs != nil {
		t.Fatalf("down response = %s err=%v", out.String(), err)
	}
	calls := fake.takeProbes()
	if len(calls) != 1 {
		t.Fatalf("down probe calls = %d", len(calls))
	}
	var sent api.SlaProbeRequest
	if err := json.Unmarshal([]byte(calls[0].body), &sent); err != nil || sent.Up || sent.RttMs != nil {
		t.Fatalf("down sent probe = %s err=%v", calls[0].body, err)
	}

	// Invalid --url is rejected locally.
	out.Reset()
	code = app.Run(context.Background(), []string{"--api", fake.URL(), "sla", "probe", "--url", "ftp://x"})
	if code != ExitUsage {
		t.Fatalf("bad url exit=%d want %d", code, ExitUsage)
	}

	// API error maps to exit 4 with error JSON.
	fake.failProbe = true
	out.Reset()
	code = app.Run(context.Background(), []string{"--api", fake.URL(), "sla", "probe", "--lease", "ls_1"})
	if code != ExitAPIError {
		t.Fatalf("api error exit=%d want %d stdout=%s", code, ExitAPIError, out.String())
	}
	if !strings.Contains(out.String(), "INVALID_STATE_TRANSITION") {
		t.Errorf("api error output = %s", out.String())
	}
}
