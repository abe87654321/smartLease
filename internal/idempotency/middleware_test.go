package idempotency

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
)

type testAgentKey struct{}

func agentFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(testAgentKey{}).(string)
	return v, ok
}

func withTestAgent(req *http.Request, agent string) *http.Request {
	return req.WithContext(context.WithValue(req.Context(), testAgentKey{}, agent))
}

type memStore struct {
	mu               sync.Mutex
	records          map[string]Record
	getErr           error
	insertErr        error
	completeErr      error
	deleteErr        error
	inserts          int
	completes        int
	completeCalls    int
	completeFailures int
	deletes          int
	beforeDelete     func()
}

func newMemStore() *memStore {
	return &memStore{records: make(map[string]Record)}
}

func (s *memStore) key(agent, key string) string { return agent + "\x00" + key }

func (s *memStore) Get(_ context.Context, agentID, key string) (Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.getErr != nil {
		return Record{}, s.getErr
	}
	rec, ok := s.records[s.key(agentID, key)]
	if !ok {
		return Record{}, ErrNotFound
	}
	rec.ResponseBody = append([]byte(nil), rec.ResponseBody...)
	rec.RequestHash = append([]byte(nil), rec.RequestHash...)
	return rec, nil
}

func (s *memStore) Insert(_ context.Context, rec Record) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.insertErr != nil {
		return false, s.insertErr
	}
	s.inserts++
	k := s.key(rec.AgentID, rec.Key)
	if _, exists := s.records[k]; exists {
		return false, nil
	}
	s.records[k] = rec
	return true, nil
}

func (s *memStore) Complete(_ context.Context, agentID, key string, status int, body []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.completeCalls++
	if s.completeErr != nil {
		return false, s.completeErr
	}
	if s.completeFailures > 0 {
		s.completeFailures--
		return false, errors.New("transient complete failure")
	}
	k := s.key(agentID, key)
	rec, ok := s.records[k]
	if !ok || rec.ResponseStatus != 0 {
		return false, nil
	}
	rec.ResponseStatus = status
	rec.ResponseBody = append([]byte(nil), body...)
	s.records[k] = rec
	s.completes++
	return true, nil
}

func (s *memStore) Delete(_ context.Context, agentID, key string, createdAt time.Time) (bool, error) {
	s.mu.Lock()
	hook := s.beforeDelete
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deleteErr != nil {
		return false, s.deleteErr
	}
	k := s.key(agentID, key)
	rec, ok := s.records[k]
	if !ok || !rec.CreatedAt.Equal(createdAt) {
		return false, nil
	}
	s.deletes++
	delete(s.records, k)
	return true, nil
}

func (s *memStore) record(agent, key string) (Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[s.key(agent, key)]
	return rec, ok
}

func (s *memStore) put(rec Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[s.key(rec.AgentID, rec.Key)] = rec
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestMiddleware(t *testing.T, store Store, cfg Config) *Middleware {
	t.Helper()
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC) }
	}
	if cfg.Principal == nil {
		cfg.Principal = agentFromContext
	}
	mw, err := New(store, cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return mw
}

func errorCode(t *testing.T, body []byte) (string, int) {
	t.Helper()
	var env struct {
		Error struct {
			Code string `json:"code"`
			HTTP int    `json:"http"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode error body: %v (%s)", err, body)
	}
	return env.Error.Code, env.Error.HTTP
}

func writeReq(method, target, agent, body, idem string) *http.Request {
	var rd *bytes.Reader
	if body == "" {
		rd = bytes.NewReader(nil)
	} else {
		rd = bytes.NewReader([]byte(body))
	}
	req := httptest.NewRequest(method, target, rd)
	if agent != "" {
		req = withTestAgent(req, agent)
	}
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	return req
}

func TestMiddlewareRequiresKeyOnWrites(t *testing.T) {
	store := newMemStore()
	mw := newTestMiddleware(t, store, Config{})
	calls := 0
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}))

	for _, tc := range []struct {
		name string
		req  *http.Request
	}{
		{"missing", writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "")},
		{"blank", writeReq(http.MethodDelete, "/v1/auth/agents/ag_1", "ag_1", "", "   ")},
		{"too long", writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, strings.Repeat("k", 201))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, tc.req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s, want 400", rec.Code, rec.Body.String())
			}
			if tc.name != "too long" {
				code, httpStatus := errorCode(t, rec.Body.Bytes())
				if code != "IDEMPOTENCY_KEY_REQUIRED" || httpStatus != 400 {
					t.Errorf("error = %s/%d, want IDEMPOTENCY_KEY_REQUIRED/400", code, httpStatus)
				}
			}
		})
	}
	if calls != 0 || store.inserts != 0 {
		t.Errorf("invalid requests reached handler (%d) or store (%d)", calls, store.inserts)
	}

	// Write route without a principal is rejected before touching the handler.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "", `{}`, "key-1"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no-principal status = %d body=%s, want 401", rec.Code, rec.Body.String())
	}
	code, _ := errorCode(t, rec.Body.Bytes())
	if code != "UNAUTHENTICATED" {
		t.Errorf("no-principal error = %s", code)
	}
}

func TestMiddlewareSkipsSafeAndExemptRoutes(t *testing.T) {
	store := newMemStore()
	mw := newTestMiddleware(t, store, Config{})
	calls := 0
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	}))

	requests := []*http.Request{
		writeReq(http.MethodGet, "/v1/wallet", "", "", ""),
		writeReq(http.MethodHead, "/v1/wallet", "", "", ""),
		writeReq(http.MethodPost, "/v1/oauth/device", "", `{}`, ""),
		writeReq(http.MethodPost, "/v1/oauth/token", "", `{}`, ""),
		writeReq(http.MethodPost, "/v1/oauth/refresh", "", `{}`, ""),
		writeReq(http.MethodPost, "/v1/quotes/lease", "ag_1", `{}`, ""),
		writeReq(http.MethodPost, "/v1/quotes/deploy", "ag_1", `{}`, ""),
		writeReq(http.MethodPost, "/v1/reports/ask", "ag_1", `{"q":"x"}`, ""),
		writeReq(http.MethodPost, "/link/approve", "", "", ""),
		writeReq(http.MethodGet, "/v1/auth/agents", "ag_1", "", ""),
	}
	for _, req := range requests {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("%s %s status = %d, want 200", req.Method, req.URL.Path, rec.Code)
		}
	}
	if calls != len(requests) {
		t.Errorf("handler calls = %d, want %d", calls, len(requests))
	}
	if store.inserts != 0 || len(store.records) != 0 {
		t.Errorf("exempt/safe routes touched idempotency store: inserts=%d records=%d", store.inserts, len(store.records))
	}
}

// Every POST exempt from idempotency must be an explicit, reviewed entry:
// either single-use self-verifying OAuth or a read-only quote/query route
// documented as read-only in the OpenAPI spec.
func TestIdempotencyExemptWritesAreExplicitAndReadOnly(t *testing.T) {
	expected := map[string]string{
		"POST /v1/oauth/device":  "self-verifying",
		"POST /v1/oauth/token":   "self-verifying",
		"POST /v1/oauth/refresh": "self-verifying",
		"POST /v1/quotes/deploy": "read-only",
		"POST /v1/quotes/lease":  "read-only",
		"POST /v1/reports/ask":   "read-only",
	}
	if len(idempotencyExemptWrites) != len(expected) {
		t.Errorf("exempt writes = %d, want %d", len(idempotencyExemptWrites), len(expected))
	}
	swagger, err := api.GetSpec()
	if err != nil {
		t.Fatalf("api.GetSpec: %v", err)
	}
	for route := range idempotencyExemptWrites {
		kind, ok := expected[route]
		if !ok {
			t.Errorf("unexplained idempotency exemption %q; update the reviewed allowlist", route)
			continue
		}
		parts := strings.SplitN(route, " ", 2)
		if len(parts) != 2 || parts[0] != http.MethodPost {
			t.Errorf("unexpected exempt route format %q", route)
			continue
		}
		item := swagger.Paths.Find(parts[1])
		if item == nil || item.Post == nil {
			t.Errorf("exempt route %q missing from OpenAPI", route)
			continue
		}
		if kind == "read-only" && !strings.Contains(strings.ToLower(item.Post.Description), "read-only") {
			t.Errorf("read-only exempt route %q must be documented as read-only in OpenAPI", route)
		}
	}
}

func TestMiddlewareReplaysSameKeySameBodyAndRejectsMismatch(t *testing.T) {
	store := newMemStore()
	mw := newTestMiddleware(t, store, Config{})
	calls := 0
	var seenBody string
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		buf := new(bytes.Buffer)
		_, _ = buf.ReadFrom(r.Body)
		seenBody = buf.String()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"spec_version":"1.1","n":` + string(rune('0'+calls)) + `}`))
	}))

	bodyA := `{"amount":{"amount":"50.00","currency":"CNY"},"x":1}`
	bodyReordered := `{"x":1,"amount":{"currency":"CNY","amount":"50.00"}}`
	req := writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", bodyA, "key-1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated || rec.Body.String() != `{"spec_version":"1.1","n":1}` {
		t.Fatalf("first response = %d %s", rec.Code, rec.Body.String())
	}
	if seenBody != bodyA {
		t.Errorf("handler body = %q, want original %q", seenBody, bodyA)
	}

	// Same key + same semantic body (different JSON key order) replays the
	// stored response without re-running the handler.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", bodyReordered, "key-1"))
	if rec.Code != http.StatusCreated || rec.Body.String() != `{"spec_version":"1.1","n":1}` {
		t.Fatalf("replay response = %d %s", rec.Code, rec.Body.String())
	}
	if calls != 1 || store.completes != 1 {
		t.Errorf("calls=%d completes=%d, want 1/1", calls, store.completes)
	}

	// Same key + different body -> 409 IDEMPOTENCY_KEY_REUSED.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{"amount":{"amount":"99.00","currency":"CNY"}}`, "key-1"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("mismatch status = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	code, httpStatus := errorCode(t, rec.Body.Bytes())
	if code != "IDEMPOTENCY_KEY_REUSED" || httpStatus != 409 {
		t.Errorf("mismatch error = %s/%d, want IDEMPOTENCY_KEY_REUSED/409", code, httpStatus)
	}
	if calls != 1 {
		t.Errorf("mismatch re-ran handler: calls=%d", calls)
	}

	// Same key + same body on a different path -> 409 (request hash includes
	// method and path).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/other/write", "ag_1", bodyA, "key-1"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("different-path status = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	code, _ = errorCode(t, rec.Body.Bytes())
	if code != "IDEMPOTENCY_KEY_REUSED" {
		t.Errorf("different-path error = %s", code)
	}
}

func TestMiddlewareScopedPerAgent(t *testing.T) {
	store := newMemStore()
	mw := newTestMiddleware(t, store, Config{})
	calls := map[string]int{}
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent, _ := agentFromContext(r.Context())
		calls[agent]++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"agent":"` + agent + `"}`))
	}))

	for _, agent := range []string{"ag_1", "ag_2"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", agent, `{"same":true}`, "shared-key"))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s response = %d %s", agent, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), agent) {
			t.Errorf("%s body = %s", agent, rec.Body.String())
		}
	}
	if calls["ag_1"] != 1 || calls["ag_2"] != 1 {
		t.Errorf("calls = %v, want one execution per agent", calls)
	}

	// Each agent's replay returns its own response.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{"same":true}`, "shared-key"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ag_1") {
		t.Errorf("ag_1 replay = %d %s", rec.Code, rec.Body.String())
	}
	if calls["ag_1"] != 1 || calls["ag_2"] != 1 {
		t.Errorf("replay ran handler: %v", calls)
	}
}

func TestMiddlewareReplaysEmptyResponse(t *testing.T) {
	store := newMemStore()
	mw := newTestMiddleware(t, store, Config{})
	calls := 0
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusNoContent)
	}))
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, writeReq(http.MethodDelete, "/v1/auth/agents/ag_2", "ag_1", "", "delete-key"))
		if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
			t.Fatalf("attempt %d response = %d body=%q", i, rec.Code, rec.Body.String())
		}
	}
	if calls != 1 {
		t.Errorf("handler calls = %d, want 1", calls)
	}
}

func TestMiddlewareExpiresAfterTTL(t *testing.T) {
	clock := &testClock{t: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	store := newMemStore()
	mw := newTestMiddleware(t, store, Config{Now: clock.Now, TTL: 24 * time.Hour})
	calls := 0
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"call": calls})
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{"a":1}`, "ttl-key"))
	if rec.Code != http.StatusOK {
		t.Fatalf("first status = %d", rec.Code)
	}

	clock.Advance(24*time.Hour - time.Second)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{"a":1}`, "ttl-key"))
	if calls != 1 || !strings.Contains(rec.Body.String(), `"call":1`) {
		t.Errorf("pre-TTL call: calls=%d body=%s", calls, rec.Body.String())
	}

	clock.Advance(2 * time.Second)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{"a":2}`, "ttl-key"))
	if calls != 2 || rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"call":2`) {
		t.Errorf("post-TTL call: calls=%d status=%d body=%s", calls, rec.Code, rec.Body.String())
	}
	if store.deletes != 1 {
		t.Errorf("expired record deletes = %d, want 1", store.deletes)
	}
}

func TestMiddlewareConcurrentSameKeyRunsHandlerOnce(t *testing.T) {
	store := newMemStore()
	mw := newTestMiddleware(t, store, Config{WaitTimeout: 2 * time.Second, PollInterval: 5 * time.Millisecond})
	entered := make(chan struct{})
	release := make(chan struct{})
	calls := 0
	var mu sync.Mutex
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		calls++
		mu.Unlock()
		close(entered)
		<-release
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{"amount":"1"}`, "conc-key"))
		firstDone <- rec
	}()
	<-entered
	secondDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{"amount":"1"}`, "conc-key"))
		secondDone <- rec
	}()
	time.Sleep(30 * time.Millisecond)
	close(release)
	first := <-firstDone
	second := <-secondDone
	if first.Code != http.StatusOK || second.Code != http.StatusOK {
		t.Fatalf("responses = %d/%d, want 200/200", first.Code, second.Code)
	}
	if first.Body.String() != `{"ok":true}` || second.Body.String() != `{"ok":true}` {
		t.Errorf("bodies = %q / %q", first.Body.String(), second.Body.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Errorf("handler calls = %d, want 1", calls)
	}
}

func TestMiddlewareWaiterOfPanickedOwnerGetsRetryableConflict(t *testing.T) {
	store := newMemStore()
	mw := newTestMiddleware(t, store, Config{WaitTimeout: 2 * time.Second, PollInterval: 5 * time.Millisecond})
	entered := make(chan struct{})
	release := make(chan struct{})
	h := mw.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(entered)
		<-release
		panic("owner panic")
	}))

	ownerDone := make(chan struct{})
	go func() {
		defer close(ownerDone)
		defer func() { _ = recover() }()
		h.ServeHTTP(httptest.NewRecorder(), writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "panic-race"))
	}()

	<-entered
	waiterDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "panic-race"))
		waiterDone <- rec
	}()
	time.Sleep(30 * time.Millisecond)
	close(release)
	<-ownerDone

	rec := <-waiterDone
	if rec.Code != http.StatusConflict {
		t.Fatalf("waiter of panicked owner status = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	code, httpStatus := errorCode(t, rec.Body.Bytes())
	if code != "INTERNAL" || httpStatus != 409 {
		t.Errorf("waiter error = %s/%d, want INTERNAL/409", code, httpStatus)
	}
	if _, ok := store.record("ag_1", "panic-race"); ok {
		t.Error("pending placeholder survived owner panic")
	}
}

func TestMiddlewarePendingRecordTimeout(t *testing.T) {
	clock := &testClock{t: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	store := newMemStore()
	store.put(Record{
		AgentID: "ag_1", Key: "stuck", RequestHash: hashRequest(writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "stuck"), []byte(`{}`)),
		CreatedAt: clock.Now(),
	})
	mw := newTestMiddleware(t, store, Config{
		Now: clock.Now, WaitTimeout: 60 * time.Millisecond, PollInterval: 5 * time.Millisecond,
	})
	calls := 0
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "stuck"))
	if rec.Code != http.StatusConflict {
		t.Fatalf("stuck pending status = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	code, _ := errorCode(t, rec.Body.Bytes())
	if code != "INTERNAL" {
		t.Errorf("stuck pending error = %s", code)
	}
	if calls != 0 {
		t.Errorf("stuck pending ran handler %d times", calls)
	}
}

func TestMiddlewareStoreErrors(t *testing.T) {
	ctx := context.Background()
	_ = ctx
	t.Run("get error", func(t *testing.T) {
		store := newMemStore()
		store.getErr = errors.New("db down")
		mw := newTestMiddleware(t, store, Config{})
		calls := 0
		h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls++ }))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "k"))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "db down") {
			t.Errorf("raw store error leaked: %s", rec.Body.String())
		}
		if calls != 0 {
			t.Errorf("handler ran on get error")
		}
	})
	t.Run("insert error", func(t *testing.T) {
		store := newMemStore()
		store.insertErr = errors.New("db down")
		mw := newTestMiddleware(t, store, Config{})
		h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { t.Error("handler ran") }))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "k"))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})
	t.Run("complete error keeps pending record", func(t *testing.T) {
		store := newMemStore()
		store.completeErr = errors.New("db down")
		mw := newTestMiddleware(t, store, Config{})
		calls := 0
		h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "k"))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		if calls != 1 {
			t.Errorf("handler calls = %d, want 1", calls)
		}
		if rec, ok := store.record("ag_1", "k"); !ok || rec.ResponseStatus != 0 {
			t.Errorf("pending record after complete failure = %+v ok=%v", rec, ok)
		}
		if store.deletes != 0 {
			t.Errorf("complete failure deleted placeholder (%d), risking re-execution", store.deletes)
		}
		if store.completeCalls != 3 {
			t.Errorf("complete attempts = %d, want 3", store.completeCalls)
		}
	})
}

func TestMiddlewareCompleteRetrySucceeds(t *testing.T) {
	store := newMemStore()
	store.completeFailures = 2
	mw := newTestMiddleware(t, store, Config{})
	calls := 0
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "retry-key"))
	if rec.Code != http.StatusOK || rec.Body.String() != `{"ok":true}` {
		t.Fatalf("response = %d %s, want 200 original body", rec.Code, rec.Body.String())
	}
	if calls != 1 || store.completeCalls != 3 || store.completes != 1 {
		t.Errorf("calls=%d completeCalls=%d completes=%d, want 1/3/1", calls, store.completeCalls, store.completes)
	}
	// Replay still works after the successful retry.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "retry-key"))
	if rec.Code != http.StatusOK || rec.Body.String() != `{"ok":true}` || calls != 1 {
		t.Errorf("replay after retry = %d %s calls=%d", rec.Code, rec.Body.String(), calls)
	}
}

func TestMiddlewareTTLExpiryRaceExecutesOnce(t *testing.T) {
	clock := &testClock{t: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	store := newMemStore()
	store.put(Record{
		AgentID: "ag_1", Key: "race-key",
		RequestHash: hashRequest(writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{"a":1}`, "race-key"), []byte(`{"a":1}`)),
		CreatedAt:   clock.Now().Add(-25 * time.Hour),
	})
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var once sync.Once
	store.beforeDelete = func() {
		once.Do(func() { close(entered) })
		<-release
	}
	mw := newTestMiddleware(t, store, Config{
		Now: clock.Now, WaitTimeout: 2 * time.Second, PollInterval: 5 * time.Millisecond,
	})
	var calls int32
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

	results := make(chan *httptest.ResponseRecorder, 2)
	for i := 0; i < 2; i++ {
		go func() {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{"a":1}`, "race-key"))
			results <- rec
		}()
	}
	<-entered
	// Give the second goroutine time to observe the expired record before both
	// race the CAS delete/insert.
	time.Sleep(30 * time.Millisecond)
	close(release)
	a, b := <-results, <-results
	if a.Code != http.StatusOK || b.Code != http.StatusOK {
		t.Fatalf("race responses = %d/%d, want 200/200", a.Code, b.Code)
	}
	if a.Body.String() != `{"ok":true}` || b.Body.String() != `{"ok":true}` {
		t.Errorf("race bodies = %q / %q", a.Body.String(), b.Body.String())
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Errorf("handler calls during TTL race = %d, want 1", got)
	}
}

func TestMiddlewareBodyTooLarge(t *testing.T) {
	store := newMemStore()
	mw := newTestMiddleware(t, store, Config{})
	calls := 0
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls++ }))
	body := strings.Repeat("a", maxBodyBytes+1)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", body, "big-key"))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize body status = %d, want 413", rec.Code)
	}
	code, httpStatus := errorCode(t, rec.Body.Bytes())
	if code != "INTERNAL" || httpStatus != 413 {
		t.Errorf("oversize body error = %s/%d", code, httpStatus)
	}
	if calls != 0 || store.inserts != 0 {
		t.Errorf("oversize body reached handler/store")
	}
}

func TestMiddlewareNonJSONResponseReplay(t *testing.T) {
	store := newMemStore()
	mw := newTestMiddleware(t, store, Config{})
	calls := 0
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("plain text"))
	}))
	first := httptest.NewRecorder()
	h.ServeHTTP(first, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "text-key"))
	if first.Code != http.StatusOK || first.Body.String() != "plain text" {
		t.Fatalf("first response = %d %q", first.Code, first.Body.String())
	}
	replay := httptest.NewRecorder()
	h.ServeHTTP(replay, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "text-key"))
	if replay.Code != http.StatusOK || replay.Body.Len() != 0 || calls != 1 {
		t.Errorf("non-JSON replay = %d body=%q calls=%d, want 200 empty body once", replay.Code, replay.Body.String(), calls)
	}
}

func TestMiddlewareRedactResponseBeforePersist(t *testing.T) {
	store := newMemStore()
	redact := func(_ *http.Request, _ int, body []byte) []byte {
		return bytes.ReplaceAll(body, []byte("qlk_secret_shown_once"), []byte("REDACTED"))
	}
	mw := newTestMiddleware(t, store, Config{RedactResponse: redact})
	h := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"api_key":"qlk_secret_shown_once"}`))
	}))
	first := httptest.NewRecorder()
	h.ServeHTTP(first, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "secret-key"))
	if first.Code != http.StatusCreated || !strings.Contains(first.Body.String(), "qlk_secret_shown_once") {
		t.Fatalf("first response = %d %s", first.Code, first.Body.String())
	}
	if rec, _ := store.record("ag_1", "secret-key"); strings.Contains(string(rec.ResponseBody), "qlk_secret_shown_once") {
		t.Errorf("stored response body leaked secret: %s", rec.ResponseBody)
	}
	replay := httptest.NewRecorder()
	h.ServeHTTP(replay, writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "secret-key"))
	if replay.Code != http.StatusCreated || strings.Contains(replay.Body.String(), "qlk_secret_shown_once") ||
		!strings.Contains(replay.Body.String(), "REDACTED") {
		t.Errorf("replay response = %d %s, want redacted body", replay.Code, replay.Body.String())
	}
}

func TestMiddlewarePropagatesPanicAndCleansPlaceholder(t *testing.T) {
	store := newMemStore()
	mw := newTestMiddleware(t, store, Config{})
	h := mw.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))
	func() {
		defer func() {
			if recover() == nil {
				t.Error("panic was swallowed")
			}
		}()
		h.ServeHTTP(httptest.NewRecorder(), writeReq(http.MethodPost, "/v1/wallet/topup", "ag_1", `{}`, "panic-key"))
	}()
	if _, ok := store.record("ag_1", "panic-key"); ok {
		t.Error("placeholder not cleaned after handler panic")
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(nil, Config{}); err == nil {
		t.Error("New(nil store) succeeded")
	}
	mw, err := New(newMemStore(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	if mw.ttl != 24*time.Hour || mw.waitTimeout <= 0 || mw.pollInterval <= 0 {
		t.Errorf("defaults ttl=%v wait=%v poll=%v", mw.ttl, mw.waitTimeout, mw.pollInterval)
	}
}
