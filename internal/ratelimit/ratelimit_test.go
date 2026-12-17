package ratelimit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewValidation(t *testing.T) {
	if _, err := New(0, time.Second); err == nil {
		t.Error("New(0, ...) succeeded, want error")
	}
	if _, err := New(-1, time.Second); err == nil {
		t.Error("New(-1, ...) succeeded, want error")
	}
	if _, err := New(1, 0); err == nil {
		t.Error("New(1, 0) succeeded, want error")
	}
	if _, err := New(1, -time.Second); err == nil {
		t.Error("New(1, negative) succeeded, want error")
	}
	if _, err := New(1, time.Second); err != nil {
		t.Errorf("New(1, time.Second) error = %v", err)
	}
}

func TestAllowFixedWindow(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	l, err := New(3, time.Minute, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}

	for i, wantRemaining := range []int{2, 1, 0} {
		allowed, remaining, retry := l.Allow("agent-1")
		if !allowed || remaining != wantRemaining || retry != 0 {
			t.Fatalf("call %d: allowed=%v remaining=%d retry=%v, want true/%d/0", i+1, allowed, remaining, retry, wantRemaining)
		}
	}
	allowed, remaining, retry := l.Allow("agent-1")
	if allowed || remaining != 0 || retry != time.Minute {
		t.Fatalf("4th call: allowed=%v remaining=%d retry=%v, want false/0/1m", allowed, remaining, retry)
	}

	now = now.Add(30 * time.Second)
	allowed, remaining, retry = l.Allow("agent-1")
	if allowed || remaining != 0 || retry != 30*time.Second {
		t.Fatalf("mid-window call: allowed=%v remaining=%d retry=%v, want false/0/30s", allowed, remaining, retry)
	}

	now = now.Add(30 * time.Second)
	allowed, remaining, retry = l.Allow("agent-1")
	if !allowed || remaining != 2 || retry != 0 {
		t.Fatalf("new-window call: allowed=%v remaining=%d retry=%v, want true/2/0", allowed, remaining, retry)
	}
}

func TestAllowIndependentKeys(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	l, err := New(1, time.Minute, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := l.Allow("a"); !ok {
		t.Fatal("key a first call denied")
	}
	if ok, _, _ := l.Allow("a"); ok {
		t.Fatal("key a second call allowed")
	}
	if ok, remaining, _ := l.Allow("b"); !ok || remaining != 0 {
		t.Fatalf("key b first call: ok=%v remaining=%d", ok, remaining)
	}
}

func TestExpiredBucketsAreSwept(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	l, err := New(5, time.Minute, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"a", "b", "c"} {
		l.Allow(key)
	}
	now = now.Add(time.Minute)
	l.Allow("d")
	l.mu.Lock()
	n := len(l.buckets)
	l.mu.Unlock()
	if n > 2 {
		t.Fatalf("expired buckets not swept: %d remain (want <=2: old a/b/c + new d)", n)
	}
	if _, exists := l.buckets["d"]; !exists {
		t.Fatal("new key d missing after sweep")
	}
}

func TestMaxKeysBoundsMemoryAndFailsClosed(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	l, err := New(1, time.Minute, WithClock(func() time.Time { return now }), WithMaxKeys(3))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"k1", "k2", "k3"} {
		if ok, _, _ := l.Allow(key); !ok {
			t.Fatalf("key %s first request denied", key)
		}
	}
	// Table is full with live buckets: a new key is denied (fail closed) and
	// existing buckets are retained, not evicted/reset.
	ok, remaining, retry := l.Allow("k4")
	if ok || remaining != 0 || retry != time.Minute {
		t.Fatalf("new key at full table: ok=%v remaining=%d retry=%v, want false/0/1m", ok, remaining, retry)
	}
	l.mu.Lock()
	n := len(l.buckets)
	orderLen := l.order.Len()
	_, k1Exists := l.buckets["k1"]
	_, k4Exists := l.buckets["k4"]
	l.mu.Unlock()
	if n > 3 || orderLen > 3 {
		t.Fatalf("bucket count = %d (order %d), want <= 3", n, orderLen)
	}
	if !k1Exists {
		t.Error("live bucket k1 was evicted at full table")
	}
	if k4Exists {
		t.Error("denied new key k4 was inserted into full table")
	}
	// The existing bucket must remain rate limited (no quota reset).
	if ok, _, _ := l.Allow("k1"); ok {
		t.Error("existing rate-limited key k1 was served after full-table churn (fail open)")
	}

	// Once a window passes, expired buckets are freed and new keys work.
	now = now.Add(time.Minute)
	if ok, _, _ := l.Allow("k4"); !ok {
		t.Error("new key k4 still denied after window expiry")
	}

	l2, err := New(1, time.Minute, WithClock(func() time.Time { return now }), WithMaxKeys(10))
	if err != nil {
		t.Fatal(err)
	}
	longKey := strings.Repeat("x", 1_000_000)
	if ok, _, _ := l2.Allow(longKey); !ok {
		t.Fatal("long key first request denied")
	}
	l2.mu.Lock()
	for stored := range l2.buckets {
		if len(stored) > 256 {
			t.Errorf("stored key length = %d, want bounded <= 256", len(stored))
		}
	}
	l2.mu.Unlock()
}

func TestAllowConcurrentLimit(t *testing.T) {
	l, err := New(10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _, _ := l.Allow("shared"); ok {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != 10 {
		t.Fatalf("allowed = %d, want exactly 10", got)
	}
}

func TestMiddleware429HeadersAndBody(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	l, err := New(1, time.Minute, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	h := l.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	req1 := httptest.NewRequest(http.MethodGet, "/v1/wallet", nil)
	req1.RemoteAddr = "203.0.113.5:43120"
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first status = %d, want 200", rec1.Code)
	}
	if rec1.Header().Get("X-RateLimit-Limit") != "1" {
		t.Errorf("first X-RateLimit-Limit = %q, want 1", rec1.Header().Get("X-RateLimit-Limit"))
	}
	if rec1.Header().Get("X-RateLimit-Remaining") != "0" {
		t.Errorf("first X-RateLimit-Remaining = %q, want 0", rec1.Header().Get("X-RateLimit-Remaining"))
	}

	req2 := httptest.NewRequest(http.MethodGet, "/v1/wallet", nil)
	req2.RemoteAddr = "203.0.113.5:9999"
	req2.Header.Set("X-Forwarded-For", "198.51.100.7")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429", rec2.Code)
	}
	if got := rec2.Header().Get("Retry-After"); got != "60" {
		t.Errorf("Retry-After = %q, want 60", got)
	}
	if got := rec2.Header().Get("X-RateLimit-Limit"); got != "1" {
		t.Errorf("X-RateLimit-Limit = %q, want 1", got)
	}
	if got := rec2.Header().Get("X-RateLimit-Remaining"); got != "0" {
		t.Errorf("X-RateLimit-Remaining = %q, want 0", got)
	}
	if calls.Load() != 1 {
		t.Errorf("handler calls = %d, want 1", calls.Load())
	}

	var doc struct {
		SpecVersion string `json:"spec_version"`
		Error       struct {
			Code        string `json:"code"`
			HTTP        int    `json:"http"`
			Detail      string `json:"detail"`
			Remediation struct {
				Untrusted bool     `json:"untrusted"`
				Options   []string `json:"options"`
			} `json:"remediation"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &doc); err != nil {
		t.Fatalf("429 body invalid JSON: %v\n%s", err, rec2.Body.String())
	}
	if doc.SpecVersion != "1.1" || doc.Error.Code != "RATE_LIMITED" || doc.Error.HTTP != 429 {
		t.Errorf("429 body = %+v", doc)
	}
	if doc.Error.Remediation.Untrusted || len(doc.Error.Remediation.Options) == 0 {
		t.Errorf("429 remediation = %+v", doc.Error.Remediation)
	}
	if !strings.Contains(doc.Error.Remediation.Options[0], "retry") {
		t.Errorf("429 remediation option = %q", doc.Error.Remediation.Options[0])
	}

	// A different client IP is unaffected.
	req3 := httptest.NewRequest(http.MethodGet, "/v1/wallet", nil)
	req3.RemoteAddr = "203.0.113.6:43120"
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Errorf("other IP status = %d, want 200", rec3.Code)
	}

	// After the window expires the first client is allowed again.
	now = now.Add(time.Minute)
	rec4 := httptest.NewRecorder()
	h.ServeHTTP(rec4, req1)
	if rec4.Code != http.StatusOK {
		t.Errorf("after window status = %d, want 200", rec4.Code)
	}
}

type agentKeyCtx struct{}

func TestMiddlewareWithKey(t *testing.T) {
	l, err := New(1, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// Custom keys must come from trusted server-side state (e.g. the
	// authenticated agent ID in context), never a raw client header.
	h := l.MiddlewareWithKey(func(r *http.Request) string {
		v, _ := r.Context().Value(agentKeyCtx{}).(string)
		return v
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, agent := range []string{"ag_1", "ag_2"} {
		req := httptest.NewRequest(http.MethodGet, "/v1/wallet", nil)
		req.RemoteAddr = "203.0.113.5:43120"
		req = req.WithContext(context.WithValue(req.Context(), agentKeyCtx{}, agent))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("agent %s status = %d, want 200", agent, rec.Code)
		}
	}
}
