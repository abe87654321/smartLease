package butler

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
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

const auditTestToken = "qla_audit_cli_access_token"

type fakeAuditAPI struct {
	t       *testing.T
	clock   *fakeClock
	pub     ed25519.PublicKey
	server  *httptest.Server
	mu      sync.Mutex
	queries []string
	fail    bool
}

func newFakeAuditAPI(t *testing.T, clock *fakeClock, pub ed25519.PublicKey) *fakeAuditAPI {
	t.Helper()
	f := &fakeAuditAPI{t: t, clock: clock, pub: pub}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/audit", f.handleList)
	f.server = httptest.NewServer(mux)
	return f
}

func (f *fakeAuditAPI) Close()      { f.server.Close() }
func (f *fakeAuditAPI) URL() string { return f.server.URL }

func (f *fakeAuditAPI) snapshotQueries() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.queries...)
}

func (f *fakeAuditAPI) handleList(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	pub := f.pub
	fail := f.fail
	f.queries = append(f.queries, r.URL.RawQuery)
	f.mu.Unlock()
	if _, err := auth.VerifyRequestSignature(pub, r.Host, r.Method, r.URL.RequestURI(), nil, auditTestToken, r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, err)
		return
	}
	if fail {
		apierr.Write(w, apierr.New(apierr.CodeInternal, "audit backend unavailable"))
		return
	}
	digest := strings.Repeat("ab", 32)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"spec_version": "1.1",
		"entries": []map[string]any{
			{
				"spec_version": "1.1", "id": 11, "agent_id": "ag_events_cli",
				"action": "lease.signed", "params_digest": digest, "result": "signed",
				"ledger_seq": 42, "created_at": "2026-12-18T09:00:00Z",
			},
			{
				"spec_version": "1.1", "id": 12, "action": "lease.created",
				"result": "line1\nline2|pipe", "created_at": "2026-12-18T09:01:00Z",
			},
		},
		"next_cursor": 12,
		"has_more":    true,
	})
}

func newAuditCLI(t *testing.T, clock *fakeClock) (*App, *fakeAuditAPI, *syncBuffer, *syncBuffer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeAuditAPI(t, clock, pub)
	t.Cleanup(fake.Close)
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	creds := Credentials{
		AgentID: "ag_events_cli", AgentName: "audit cli",
		APIOrigin:       fake.URL(),
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     auditTestToken,
		RefreshToken:    "qlr_audit_cli_refresh",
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

func TestCLIAuditJSONAndMD(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newAuditCLI(t, clock)

	if code := app.Run(context.Background(), []string{
		"--api", fake.URL(), "--format", "json", "audit",
		"--since", "24h", "--agent", "ag_events_cli", "--after", "5", "--limit", "2",
	}); code != ExitOK {
		t.Fatalf("audit json exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	queries := fake.snapshotQueries()
	if len(queries) != 1 {
		t.Fatalf("audit requests = %v", queries)
	}
	values, err := url.ParseQuery(queries[0])
	if err != nil {
		t.Fatalf("parse audit query %q: %v", queries[0], err)
	}
	if values.Get("since") != "24h" || values.Get("agent") != "ag_events_cli" ||
		values.Get("after") != "5" || values.Get("limit") != "2" {
		t.Fatalf("audit query = %v", values)
	}
	var page AuditPage
	if err := json.Unmarshal(out.Bytes(), &page); err != nil {
		t.Fatalf("decode audit output: %v (%s)", err, out.String())
	}
	if page.SpecVersion != "1.1" || len(page.Entries) != 2 || page.NextCursor != 12 || !page.HasMore {
		t.Fatalf("audit page = %+v", page)
	}
	e0 := page.Entries[0]
	if e0.SpecVersion != "1.1" || e0.ID != 11 || e0.AgentID != "ag_events_cli" ||
		e0.Action != "lease.signed" || e0.Result != "signed" || e0.ParamsDigest != strings.Repeat("ab", 32) ||
		e0.LedgerSeq == nil || *e0.LedgerSeq != 42 {
		t.Fatalf("entry[0] = %+v", e0)
	}
	if page.Entries[1].ID != 12 || page.Entries[1].LedgerSeq != nil ||
		page.Entries[1].Action != "lease.created" {
		t.Fatalf("entry[1] = %+v", page.Entries[1])
	}

	// Default since is 7d.
	out.Reset()
	errOut.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "audit"}); code != ExitOK {
		t.Fatalf("audit default exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	queries = fake.snapshotQueries()
	values, err = url.ParseQuery(queries[len(queries)-1])
	if err != nil {
		t.Fatal(err)
	}
	if values.Get("since") != "7d" || values.Has("agent") || values.Has("after") || values.Has("limit") {
		t.Fatalf("default audit query = %v", values)
	}

	// Markdown table escapes cells and shows "-" for a missing ledger seq.
	out.Reset()
	errOut.Reset()
	if code := app.Run(context.Background(), []string{
		"--api", fake.URL(), "--format", "md", "audit", "--since", "7d",
	}); code != ExitOK {
		t.Fatalf("audit md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	md := out.String()
	for _, want := range []string{
		"# Audit log", "Next cursor: 12", "Has more: true",
		"| 11 |", "lease.signed", "signed", "| 42 |", strings.Repeat("ab", 32),
		"line1 line2\\|pipe", "| - |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("audit md missing %q:\n%s", want, md)
		}
	}
}

func TestCLIAuditValidationAndAPIError(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newAuditCLI(t, clock)
	for _, args := range [][]string{
		{"audit", "--after", "-1"},
		{"audit", "--limit", "0"},
		{"audit", "--limit", "101"},
		{"audit", "--after", "abc"},
		{"audit", "--since", "bogus"},
		{"audit", "--since", "  "},
		{"audit", "--agent", "bad/agent"},
	} {
		out.Reset()
		errOut.Reset()
		if code := app.Run(context.Background(), append([]string{"--api", fake.URL()}, args...)); code != ExitUsage {
			t.Errorf("%v exit=%d want %d stdout=%s stderr=%s", args, code, ExitUsage, out.String(), errOut.String())
		}
	}
	if q := fake.snapshotQueries(); len(q) != 0 {
		t.Fatalf("invalid flags reached API: %v", q)
	}

	fake.mu.Lock()
	fake.fail = true
	fake.mu.Unlock()
	out.Reset()
	errOut.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "audit"}); code != ExitAPIError {
		t.Fatalf("audit API error exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"code":"INTERNAL"`) {
		t.Fatalf("audit API error stdout=%s", out.String())
	}
}
