package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	eventbus "github.com/ql/compute-lease/internal/events"
	"github.com/ql/compute-lease/internal/redact"
)

type eventListCall struct {
	walletID string
	after    int64
	limit    int
}

type fakeEventService struct {
	mu        sync.Mutex
	calls     []eventListCall
	subOwners []string
	listFn    func(ctx context.Context, walletID string, after int64, limit int) (eventbus.Page, error)
	subFn     func(ctx context.Context) (<-chan struct{}, error)
	poll      time.Duration
	heartbeat time.Duration
}

func (f *fakeEventService) List(ctx context.Context, walletID string, after int64, limit int) (eventbus.Page, error) {
	f.mu.Lock()
	f.calls = append(f.calls, eventListCall{walletID: walletID, after: after, limit: limit})
	fn := f.listFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, walletID, after, limit)
	}
	return eventbus.Page{}, nil
}

func (f *fakeEventService) Subscribe(ctx context.Context, owner string) (<-chan struct{}, error) {
	f.mu.Lock()
	if owner != "ag_events" && f.subFn == nil {
		f.mu.Unlock()
		return nil, eventbus.ErrInvalidInput
	}
	f.subOwners = append(f.subOwners, owner)
	fn := f.subFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	ch := make(chan struct{}, 1)
	return ch, nil
}

func (f *fakeEventService) PollInterval() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.poll > 0 {
		return f.poll
	}
	return time.Hour
}

func (f *fakeEventService) HeartbeatInterval() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.heartbeat > 0 {
		return f.heartbeat
	}
	return time.Hour
}

func (f *fakeEventService) snapshotCalls() []eventListCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]eventListCall(nil), f.calls...)
}

type eventsAPIEnv struct {
	handler http.Handler
	svc     *fakeEventService
	store   *fakeAuthStore
	priv    ed25519.PrivateKey
	token   string
	agent   string
	wallet  string
	now     time.Time
}

func newEventsAPIEnv(t *testing.T, svc *fakeEventService) *eventsAPIEnv {
	t.Helper()
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	return newEventsAPIEnvWithExpiry(t, svc, now, now.Add(time.Hour))
}

func newEventsAPIEnvWithExpiry(t *testing.T, svc *fakeEventService, now, tokenExpiresAt time.Time) *eventsAPIEnv {
	t.Helper()
	var eventSvc eventService
	if svc != nil {
		eventSvc = svc
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeAuthStore()
	const token = "qla_events_api_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_events", WalletID: "w_events",
		Scopes: []string{"read", "lease"}, ExpiresAt: tokenExpiresAt, AgentPubkey: pub, AgentStatus: "active",
	}
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
		events:        eventSvc,
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &eventsAPIEnv{handler: h, svc: svc, store: store, priv: priv, token: token, agent: "ag_events", wallet: "w_events", now: now}
}

func (e *eventsAPIEnv) sign(t *testing.T, method, pathWithQuery string) (string, string) {
	t.Helper()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sig := auth.SignRequest(e.priv, e.agent, "app.ql.example", method, pathWithQuery, nil, e.token, e.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	return "Bearer " + e.token, sig
}

func (e *eventsAPIEnv) do(t *testing.T, method, pathWithQuery string, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	bearer, sig := e.sign(t, method, pathWithQuery)
	req := httptest.NewRequest(method, pathWithQuery, nil)
	req.Header.Set("Authorization", bearer)
	req.Header.Set("X-QL-Agent-Sig", sig)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Header(), rec.Body.Bytes()
}

func decodeErrorCode(t *testing.T, body []byte) apierr.Code {
	t.Helper()
	var env struct {
		Error struct {
			Code apierr.Code `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode error body %q: %v", body, err)
	}
	return env.Error.Code
}

func TestListEventsEndpointScopesToPrincipalWallet(t *testing.T) {
	svc := &fakeEventService{
		listFn: func(_ context.Context, walletID string, after int64, limit int) (eventbus.Page, error) {
			if walletID != "w_events" {
				t.Fatalf("walletID = %q, want principal wallet w_events", walletID)
			}
			return eventbus.Page{
				Events: []eventbus.Event{
					{
						ID: 7, WalletID: walletID, AgentID: "ag_events", Type: "lease.signed",
						Payload:   json.RawMessage(`{"lease_id":"ls_1","amount":"69.00"}`),
						CreatedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC),
					},
					{
						ID: 8, WalletID: walletID, Type: "invoice.issued",
						Payload:   json.RawMessage(`{"lease_id":"ls_1"}`),
						CreatedAt: time.Date(2026, 12, 18, 9, 5, 0, 0, time.UTC),
					},
				},
				NextCursor: 8,
				HasMore:    true,
			}, nil
		},
	}
	env := newEventsAPIEnv(t, svc)
	code, headers, body := env.do(t, http.MethodGet, "/v1/events?after=5&limit=2&wallet_id=w_other", nil)
	if code != http.StatusOK {
		t.Fatalf("status = %d body=%s", code, body)
	}
	if headers.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", headers.Get("Cache-Control"))
	}
	var resp struct {
		SpecVersion string `json:"spec_version"`
		Events      []struct {
			ID        int64           `json:"id"`
			Type      string          `json:"type"`
			AgentID   string          `json:"agent_id"`
			Payload   json.RawMessage `json:"payload"`
			CreatedAt time.Time       `json:"created_at"`
		} `json:"events"`
		NextCursor int64 `json:"next_cursor"`
		HasMore    bool  `json:"has_more"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode response: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || len(resp.Events) != 2 || resp.NextCursor != 8 || !resp.HasMore {
		t.Fatalf("response = %+v", resp)
	}
	if resp.Events[0].ID != 7 || resp.Events[0].Type != "lease.signed" || resp.Events[0].AgentID != "ag_events" ||
		!bytes.Contains(resp.Events[0].Payload, []byte(`"amount":"69.00"`)) {
		t.Fatalf("event[0] = %+v payload=%s", resp.Events[0], resp.Events[0].Payload)
	}
	if resp.Events[1].ID != 8 || resp.Events[1].AgentID != "" || resp.Events[1].Type != "invoice.issued" {
		t.Fatalf("event[1] = %+v", resp.Events[1])
	}
	calls := svc.snapshotCalls()
	if len(calls) != 1 || calls[0].walletID != "w_events" || calls[0].after != 5 || calls[0].limit != 2 {
		t.Fatalf("service calls = %+v", calls)
	}
}

func TestListEventsEndpointDefaultsAndValidation(t *testing.T) {
	svc := &fakeEventService{
		listFn: func(_ context.Context, _ string, _ int64, _ int) (eventbus.Page, error) {
			return eventbus.Page{}, nil
		},
	}
	env := newEventsAPIEnv(t, svc)
	code, _, body := env.do(t, http.MethodGet, "/v1/events", nil)
	if code != http.StatusOK {
		t.Fatalf("default status = %d body=%s", code, body)
	}
	if !bytes.Contains(body, []byte(`"events":[]`)) || !bytes.Contains(body, []byte(`"next_cursor":0`)) {
		t.Fatalf("empty page body = %s", body)
	}
	calls := svc.snapshotCalls()
	if len(calls) != 1 || calls[0].walletID != "w_events" || calls[0].after != 0 || calls[0].limit != eventbus.DefaultLimit {
		t.Fatalf("default call = %+v", calls)
	}

	for _, path := range []string{
		"/v1/events?after=-1",
		"/v1/events?after=abc",
		"/v1/events?limit=0",
		"/v1/events?limit=101",
		"/v1/events?limit=-3",
	} {
		code, _, body := env.do(t, http.MethodGet, path, nil)
		if code != http.StatusBadRequest {
			t.Errorf("%s status = %d body=%s, want 400", path, code, body)
		}
	}
}

func TestStreamEventsSSEBacklogLastEventIDAndLiveNotify(t *testing.T) {
	notify := make(chan struct{}, 1)
	var mu sync.Mutex
	eventsList := []eventbus.Event{
		{
			ID: 11, WalletID: "w_events", AgentID: "ag_events", Type: "lease.ready",
			Payload:   json.RawMessage(`{"lease_id":"ls_1"}`),
			CreatedAt: time.Date(2026, 12, 18, 9, 10, 0, 0, time.UTC),
		},
	}
	svc := &fakeEventService{
		subFn: func(context.Context) (<-chan struct{}, error) { return notify, nil },
		listFn: func(_ context.Context, walletID string, after int64, limit int) (eventbus.Page, error) {
			mu.Lock()
			defer mu.Unlock()
			var out []eventbus.Event
			for _, ev := range eventsList {
				if ev.ID > after {
					out = append(out, ev)
				}
			}
			page := eventbus.Page{Events: out, NextCursor: after}
			if len(out) > 0 {
				page.NextCursor = out[len(out)-1].ID
			}
			return page, nil
		},
	}
	env := newEventsAPIEnv(t, svc)
	srv := httptest.NewServer(env.handler)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	path := "/v1/events/stream?after=9"
	bearer, sig := env.sign(t, http.MethodGet, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", bearer)
	req.Header.Set("X-QL-Agent-Sig", sig)
	// Last-Event-ID must take precedence over the after query parameter.
	req.Header.Set("Last-Event-ID", "10")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("stream request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("stream status = %d body=%s", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q", ct)
	}
	if !strings.Contains(resp.Header.Get("Cache-Control"), "no-cache") {
		t.Fatalf("Cache-Control = %q", resp.Header.Get("Cache-Control"))
	}
	if resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("X-Accel-Buffering = %q", resp.Header.Get("X-Accel-Buffering"))
	}

	reader := bufio.NewReader(resp.Body)
	connected, err := readSSEFrame(reader)
	if err != nil || connected.Comment != "connected" {
		t.Fatalf("connected frame = %+v err=%v", connected, err)
	}
	frame, err := readSSEFrame(reader)
	if err != nil {
		t.Fatalf("read event 11: %v", err)
	}
	if frame.ID != "11" || frame.Event != "lease.ready" {
		t.Fatalf("event 11 frame = %+v", frame)
	}
	if !bytes.Contains([]byte(frame.Data), []byte(`"id":11`)) || !bytes.Contains([]byte(frame.Data), []byte(`"payload":{"lease_id":"ls_1"}`)) ||
		!bytes.Contains([]byte(frame.Data), []byte(`"spec_version":"1.1"`)) {
		t.Fatalf("event 11 data = %s", frame.Data)
	}
	calls := svc.snapshotCalls()
	if len(calls) == 0 || calls[0].walletID != "w_events" || calls[0].after != 10 {
		t.Fatalf("stream first list call = %+v, want wallet w_events after 10", calls)
	}

	// A new committed event wakes the stream via the notify channel.
	mu.Lock()
	eventsList = append(eventsList, eventbus.Event{
		ID: 12, WalletID: "w_events", Type: "lease.terminated\ninjected",
		Payload:   json.RawMessage(`{"lease_id":"ls_1","amount":"66.40"}`),
		CreatedAt: time.Date(2026, 12, 18, 9, 12, 0, 0, time.UTC),
	})
	mu.Unlock()
	select {
	case notify <- struct{}{}:
	default:
	}
	frame2, err := readSSEFrame(reader)
	if err != nil {
		t.Fatalf("read event 12: %v", err)
	}
	if frame2.ID != "12" || frame2.Event != "message" {
		t.Fatalf("event 12 frame id=%q event=%q, want sanitized message event", frame2.ID, frame2.Event)
	}
	if !bytes.Contains([]byte(frame2.Data), []byte(`"id":12`)) {
		t.Fatalf("event 12 data = %s", frame2.Data)
	}
	if strings.Contains(frame2.Data, "\ninjected") || strings.Contains(frame2.Event, "\n") {
		t.Fatalf("SSE frame allowed newline injection: %+v", frame2)
	}
	cancel()
}

func TestStreamEventsHeartbeatAndPollFallback(t *testing.T) {
	svc := &fakeEventService{
		poll:      20 * time.Millisecond,
		heartbeat: 30 * time.Millisecond,
	}
	env := newEventsAPIEnv(t, svc)
	srv := httptest.NewServer(env.handler)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	path := "/v1/events/stream"
	bearer, sig := env.sign(t, http.MethodGet, path)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
	req.Header.Set("Authorization", bearer)
	req.Header.Set("X-QL-Agent-Sig", sig)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("stream request: %v", err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	sawHeartbeat := false
	for i := 0; i < 20; i++ {
		frame, err := readSSEFrame(reader)
		if err != nil {
			t.Fatalf("read frame: %v", err)
		}
		if frame.Comment == "keepalive" {
			sawHeartbeat = true
			break
		}
	}
	if !sawHeartbeat {
		t.Fatal("did not receive keepalive heartbeat")
	}
	cancel()
	deadline := time.Now().Add(time.Second)
	for {
		calls := svc.snapshotCalls()
		if len(calls) >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("poll fallback list calls = %d, want >=2", len(calls))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestStreamEventsClosesWhenAccessTokenExpires(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	svc := &fakeEventService{poll: time.Hour, heartbeat: time.Hour}
	env := newEventsAPIEnvWithExpiry(t, svc, now, now.Add(150*time.Millisecond))
	srv := httptest.NewServer(env.handler)
	defer srv.Close()

	path := "/v1/events/stream"
	bearer, sig := env.sign(t, http.MethodGet, path)
	req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", bearer)
	req.Header.Set("X-QL-Agent-Sig", sig)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("stream request: %v", err)
	}
	defer resp.Body.Close()
	reader := bufio.NewReader(resp.Body)
	if frame, err := readSSEFrame(reader); err != nil || frame.Comment != "connected" {
		t.Fatalf("connected frame = %+v err=%v", frame, err)
	}
	closed := make(chan error, 1)
	go func() {
		_, err := readSSEFrame(reader)
		closed <- err
	}()
	select {
	case err := <-closed:
		if !errors.Is(err, io.EOF) && !strings.Contains(errString(err), "closed") && !strings.Contains(errString(err), "reset") {
			t.Fatalf("stream close error = %v, want EOF/closed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not close when access token expired")
	}
}

func TestStreamEventsClosesWhenAgentRevokedOrFrozen(t *testing.T) {
	for _, status := range []string{"revoked", "frozen"} {
		t.Run(status, func(t *testing.T) {
			svc := &fakeEventService{poll: time.Hour, heartbeat: 20 * time.Millisecond}
			env := newEventsAPIEnv(t, svc)
			srv := httptest.NewServer(env.handler)
			defer srv.Close()

			path := "/v1/events/stream"
			bearer, sig := env.sign(t, http.MethodGet, path)
			req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", bearer)
			req.Header.Set("X-QL-Agent-Sig", sig)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("stream request: %v", err)
			}
			defer resp.Body.Close()
			reader := bufio.NewReader(resp.Body)
			if frame, err := readSSEFrame(reader); err != nil || frame.Comment != "connected" {
				t.Fatalf("connected frame = %+v err=%v", frame, err)
			}
			// Freeze/revoke the agent after the stream was authorized at connect.
			env.store.mu.Lock()
			for k, rec := range env.store.accessTokens {
				rec.AgentStatus = status
				env.store.accessTokens[k] = rec
			}
			env.store.mu.Unlock()
			closed := make(chan error, 1)
			go func() {
				for {
					frame, err := readSSEFrame(reader)
					if err != nil {
						closed <- err
						return
					}
					if frame.Comment != "" {
						continue
					}
					closed <- nil
					return
				}
			}()
			select {
			case err := <-closed:
				if err == nil {
					t.Fatal("stream delivered an event frame after agent was " + status)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("stream did not close after agent was " + status)
			}
		})
	}
}

func TestWriteSSEEventSplitsMultilinePayload(t *testing.T) {
	var buf bytes.Buffer
	ev := eventbus.Event{
		ID: 42, WalletID: "w_events", Type: "lease.signed",
		Payload:   json.RawMessage("{\n\"lease_id\": \"ls_1\",\r\n\"amount\": \"69.00\"\n}"),
		CreatedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC),
	}
	if err := writeSSEEvent(&buf, ev); err != nil {
		t.Fatalf("writeSSEEvent: %v", err)
	}
	raw := buf.String()
	if strings.Contains(strings.ReplaceAll(raw, "\r\n", "\n"), "\n\n\n") {
		t.Fatalf("unexpected blank injection in frame: %q", raw)
	}
	frame, err := readSSEFrame(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatalf("readSSEFrame: %v", err)
	}
	if frame.ID != "42" || frame.Event != "lease.signed" {
		t.Fatalf("frame = %+v", frame)
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(frame.Data), &data); err != nil {
		t.Fatalf("reassembled data is not JSON: %v (%q)", err, frame.Data)
	}
	if data["id"].(float64) != 42 || data["payload"].(map[string]any)["lease_id"] != "ls_1" {
		t.Fatalf("frame data = %v", data)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestStreamEventsErrorsBeforeHeaders(t *testing.T) {
	t.Run("too many streams maps 429", func(t *testing.T) {
		svc := &fakeEventService{
			subFn: func(context.Context) (<-chan struct{}, error) { return nil, eventbus.ErrTooManyStreams },
		}
		env := newEventsAPIEnv(t, svc)
		code, headers, body := env.do(t, http.MethodGet, "/v1/events/stream", nil)
		if code != http.StatusTooManyRequests || decodeErrorCode(t, body) != apierr.CodeRateLimited {
			t.Fatalf("status=%d body=%s, want 429 RATE_LIMITED", code, body)
		}
		if headers.Get("Retry-After") == "" {
			t.Fatal("429 missing Retry-After")
		}
		if strings.HasPrefix(headers.Get("Content-Type"), "text/event-stream") {
			t.Fatalf("Content-Type = %q, want JSON error", headers.Get("Content-Type"))
		}
	})
	t.Run("subscriber failure is 500 JSON", func(t *testing.T) {
		svc := &fakeEventService{
			subFn: func(context.Context) (<-chan struct{}, error) { return nil, errors.New("listen failed") },
		}
		env := newEventsAPIEnv(t, svc)
		code, headers, body := env.do(t, http.MethodGet, "/v1/events/stream", nil)
		if code != http.StatusInternalServerError || decodeErrorCode(t, body) != apierr.CodeInternal {
			t.Fatalf("status=%d body=%s, want 500 INTERNAL", code, body)
		}
		if strings.HasPrefix(headers.Get("Content-Type"), "text/event-stream") {
			t.Fatalf("Content-Type = %q, want JSON error", headers.Get("Content-Type"))
		}
	})
	t.Run("invalid Last-Event-ID is 400 before headers", func(t *testing.T) {
		env := newEventsAPIEnv(t, &fakeEventService{})
		code, headers, body := env.do(t, http.MethodGet, "/v1/events/stream", map[string]string{"Last-Event-ID": "-5"})
		if code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s, want 400", code, body)
		}
		if strings.HasPrefix(headers.Get("Content-Type"), "text/event-stream") {
			t.Fatal("invalid cursor opened an event stream")
		}
	})
	t.Run("nil event service is 500", func(t *testing.T) {
		env := newEventsAPIEnv(t, nil)
		code, _, body := env.do(t, http.MethodGet, "/v1/events", nil)
		if code != http.StatusInternalServerError || decodeErrorCode(t, body) != apierr.CodeInternal {
			t.Fatalf("status=%d body=%s, want 500 INTERNAL", code, body)
		}
		code, _, body = env.do(t, http.MethodGet, "/v1/events/stream", nil)
		if code != http.StatusInternalServerError || decodeErrorCode(t, body) != apierr.CodeInternal {
			t.Fatalf("stream status=%d body=%s, want 500 INTERNAL", code, body)
		}
	})
}

type sseFrame struct {
	ID      string
	Event   string
	Data    string
	Comment string
}

func readSSEFrame(r *bufio.Reader) (sseFrame, error) {
	var frame sseFrame
	var dataLines []string
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return sseFrame{}, err
		}
		line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
		if line == "" {
			frame.Data = strings.Join(dataLines, "\n")
			return frame, nil
		}
		if strings.HasPrefix(line, ":") {
			frame.Comment = strings.TrimSpace(strings.TrimPrefix(line, ":"))
			continue
		}
		field, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "id":
			frame.ID = value
		case "event":
			frame.Event = value
		case "data":
			dataLines = append(dataLines, value)
		}
	}
}
