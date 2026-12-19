package butler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

const eventsTestToken = "qla_events_cli_access_token"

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

func (b *syncBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func (b *syncBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

type fakeEventsAPI struct {
	t              *testing.T
	clock          *fakeClock
	pub            ed25519.PublicKey
	server         *httptest.Server
	mu             sync.Mutex
	poll           []string
	stream         []string
	streams        int
	rateLimitFirst bool
}

func newFakeEventsAPI(t *testing.T, clock *fakeClock, pub ed25519.PublicKey) *fakeEventsAPI {
	t.Helper()
	f := &fakeEventsAPI{t: t, clock: clock, pub: pub}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/events", f.handlePoll)
	mux.HandleFunc("GET /v1/events/stream", f.handleStream)
	f.server = httptest.NewServer(mux)
	return f
}

func (f *fakeEventsAPI) verify(w http.ResponseWriter, r *http.Request) bool {
	f.mu.Lock()
	pub := f.pub
	f.mu.Unlock()
	if _, err := auth.VerifyRequestSignature(pub, r.Method, r.URL.RequestURI(), nil, eventsTestToken, r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, err)
		return false
	}
	return true
}

func (f *fakeEventsAPI) handlePoll(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r) {
		return
	}
	f.mu.Lock()
	f.poll = append(f.poll, r.URL.RawQuery)
	f.mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1",
		"events": []map[string]any{
			{
				"spec_version": "1.1",
				"id":           12,
				"type":         "lease.signed",
				"agent_id":     "ag_events_cli",
				"payload":      map[string]any{"lease_id": "ls_1", "amount": "69.00"},
				"created_at":   "2026-12-18T09:00:00Z",
			},
		},
		"next_cursor": 12,
		"has_more":    false,
	})
}

func (f *fakeEventsAPI) handleStream(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r) {
		return
	}
	f.mu.Lock()
	f.stream = append(f.stream, r.URL.RawQuery)
	f.streams++
	call := f.streams
	rateLimitFirst := f.rateLimitFirst
	f.mu.Unlock()
	if rateLimitFirst && call == 1 {
		apierr.Write(w, apierr.New(apierr.CodeRateLimited, "too many concurrent event streams", "retry after 1 s"))
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	if call == 1 {
		_, _ = fmt.Fprint(w, ": connected\n\n")
		_, _ = fmt.Fprint(w, "id: 20\nevent: lease.signed\ndata: {\"spec_version\":\"1.1\",\"id\":20,\"type\":\"lease.signed\",\"agent_id\":\"ag_events_cli\",\"payload\":{\"lease_id\":\"ls_1\",\"amount\":\"69.00\"},\"created_at\":\"2026-12-18T09:00:00Z\"}\n\n")
		flusher.Flush()
		return
	}
	_, _ = fmt.Fprint(w, ": connected\n\n")
	_, _ = fmt.Fprint(w, "id: 21\nevent: lease.ready\ndata: {\"spec_version\":\"1.1\",\"id\":21,\"type\":\"lease.ready\",\"payload\":{\"lease_id\":\"ls_1\"},\"created_at\":\"2026-12-18T09:01:00Z\"}\n\n")
	flusher.Flush()
	<-r.Context().Done()
}

func (f *fakeEventsAPI) Close()      { f.server.Close() }
func (f *fakeEventsAPI) URL() string { return f.server.URL }

func (f *fakeEventsAPI) takePoll() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string(nil), f.poll...)
	f.poll = nil
	return out
}

func (f *fakeEventsAPI) takeStream() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string(nil), f.stream...)
	f.stream = nil
	return out
}

func newEventsCLI(t *testing.T, clock *fakeClock) (*App, *fakeEventsAPI, *syncBuffer, *syncBuffer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake := newFakeEventsAPI(t, clock, pub)
	t.Cleanup(fake.Close)
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	creds := Credentials{
		AgentID: "ag_events_cli", AgentName: "events cli",
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     eventsTestToken,
		RefreshToken:    "qlr_events_cli_refresh",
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

func TestCLIEventsPollJSONAndMD(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newEventsCLI(t, clock)

	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "events", "poll", "--after", "5", "--limit", "2"}); code != ExitOK {
		t.Fatalf("events poll exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if queries := fake.takePoll(); len(queries) != 1 || queries[0] != "after=5&limit=2" {
		t.Fatalf("poll queries = %v, want after=5&limit=2", queries)
	}
	var page struct {
		SpecVersion string `json:"spec_version"`
		Events      []struct {
			ID      int64           `json:"id"`
			Type    string          `json:"type"`
			AgentID string          `json:"agent_id"`
			Payload json.RawMessage `json:"payload"`
		} `json:"events"`
		NextCursor int64 `json:"next_cursor"`
		HasMore    bool  `json:"has_more"`
	}
	if err := json.Unmarshal(out.Bytes(), &page); err != nil {
		t.Fatalf("decode poll output: %v (%s)", err, out.String())
	}
	if page.SpecVersion != "1.1" || len(page.Events) != 1 || page.Events[0].ID != 12 ||
		page.Events[0].Type != "lease.signed" || page.Events[0].AgentID != "ag_events_cli" ||
		!bytes.Contains(page.Events[0].Payload, []byte(`"amount":"69.00"`)) ||
		page.NextCursor != 12 || page.HasMore {
		t.Fatalf("poll output = %+v", page)
	}

	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "--format", "md", "events", "poll", "--after", "5"}); code != ExitOK {
		t.Fatalf("events poll md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	md := out.String()
	if !strings.Contains(md, "# Events") || !strings.Contains(md, "Next cursor: 12") ||
		!strings.Contains(md, "| 12 | lease.signed |") {
		t.Fatalf("events poll md = %s", md)
	}
	if queries := fake.takePoll(); len(queries) != 1 || queries[0] != "after=5" {
		t.Fatalf("md poll queries = %v, want after=5", queries)
	}
}

func TestCLIEventsValidation(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newEventsCLI(t, clock)
	for _, args := range [][]string{
		{"events", "poll", "--after", "-1"},
		{"events", "poll", "--limit", "0"},
		{"events", "poll", "--limit", "101"},
		{"events", "poll", "--after", "abc"},
		{"watch", "--after", "-1"},
	} {
		out.Reset()
		errOut.Reset()
		if code := app.Run(context.Background(), append([]string{"--api", fake.URL()}, args...)); code != ExitUsage {
			t.Errorf("%v exit=%d want %d stdout=%s stderr=%s", args, code, ExitUsage, out.String(), errOut.String())
		}
	}
	if q := fake.takePoll(); len(q) != 0 {
		t.Errorf("invalid flags reached API: %v", q)
	}
	if q := fake.takeStream(); len(q) != 0 {
		t.Errorf("invalid watch flags reached API: %v", q)
	}
}

func TestCLIWatchStreamsReconnectsAndResumesAfterCursor(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newEventsCLI(t, clock)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- app.Run(ctx, []string{"--api", fake.URL(), "watch", "--after", "15"})
	}()

	waitLines := time.Now().Add(3 * time.Second)
	for strings.Count(strings.TrimSpace(out.String()), "\n") < 1 {
		if time.Now().After(waitLines) {
			cancel()
			t.Fatalf("watch did not emit two events; stdout=%q stderr=%q streams=%v", out.String(), errOut.String(), fake.takeStream())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-done:
		if code != ExitOK {
			t.Fatalf("watch exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watch did not stop after context cancel")
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("watch output lines = %d, want 2: %q", len(lines), out.String())
	}
	decode := func(line string) struct {
		SpecVersion string          `json:"spec_version"`
		ID          int64           `json:"id"`
		Type        string          `json:"type"`
		AgentID     string          `json:"agent_id"`
		Payload     json.RawMessage `json:"payload"`
	} {
		var ev struct {
			SpecVersion string          `json:"spec_version"`
			ID          int64           `json:"id"`
			Type        string          `json:"type"`
			AgentID     string          `json:"agent_id"`
			Payload     json.RawMessage `json:"payload"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("decode watch line %q: %v", line, err)
		}
		return ev
	}
	first, second := decode(lines[0]), decode(lines[1])
	if first.ID != 20 || first.Type != "lease.signed" || first.AgentID != "ag_events_cli" ||
		!bytes.Contains(first.Payload, []byte(`"amount":"69.00"`)) {
		t.Fatalf("first event = %+v payload=%s", first, first.Payload)
	}
	if second.ID != 21 || second.Type != "lease.ready" || !bytes.Contains(second.Payload, []byte(`"lease_id":"ls_1"`)) {
		t.Fatalf("second event = %+v payload=%s", second, second.Payload)
	}
	queries := fake.takeStream()
	if len(queries) < 2 || queries[0] != "after=15" || queries[1] != "after=20" {
		t.Fatalf("stream queries = %v, want [after=15 after=20 ...]", queries)
	}
}

func TestCLIWatchRetriesTransientRateLimit(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newEventsCLI(t, clock)
	fake.mu.Lock()
	fake.rateLimitFirst = true
	fake.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- app.Run(ctx, []string{"--api", fake.URL(), "watch", "--after", "15"})
	}()
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(out.String(), `"id":21`) {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("watch did not retry 429 and deliver event: stdout=%q stderr=%q streams=%v", out.String(), errOut.String(), fake.takeStream())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-done:
		if code != ExitOK {
			t.Fatalf("watch after 429 exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("watch did not stop after cancel")
	}
	queries := fake.takeStream()
	if len(queries) < 2 || queries[0] != "after=15" || queries[1] != "after=15" {
		t.Fatalf("stream queries = %v, want rate-limited retry with same cursor", queries)
	}
}

func TestCLIWatchMarkdownOutputAndAPIError(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	app, fake, out, errOut := newEventsCLI(t, clock)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- app.Run(ctx, []string{"--api", fake.URL(), "--format", "md", "watch"})
	}()
	waitDeadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(out.String(), "## lease.signed") {
		if time.Now().After(waitDeadline) {
			cancel()
			t.Fatalf("watch md output missing event: %q stderr=%q", out.String(), errOut.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if !strings.Contains(out.String(), "Event ID: 20") || !strings.Contains(out.String(), "69.00") {
		t.Fatalf("watch md = %q", out.String())
	}

	// A non-retryable API error on stream open is a structured API error (exit 4).
	errServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apierr.Write(w, apierr.New(apierr.CodeInvalidSignature, "bad signature"))
	}))
	defer errServer.Close()
	out.Reset()
	errOut.Reset()
	if code := app.Run(context.Background(), []string{"--api", errServer.URL, "watch"}); code != ExitAPIError {
		t.Fatalf("watch API error exit=%d want %d stdout=%s stderr=%s", code, ExitAPIError, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"code":"INVALID_SIGNATURE"`) {
		t.Fatalf("watch API error stdout=%s", out.String())
	}
}
