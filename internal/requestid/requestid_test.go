package requestid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"
)

var idPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

func TestNewProducesRandomHexIDs(t *testing.T) {
	seen := make(map[string]bool, 200)
	for i := 0; i < 200; i++ {
		id := New()
		if !idPattern.MatchString(id) {
			t.Fatalf("New() = %q, want 32 lowercase hex chars", id)
		}
		if seen[id] {
			t.Fatalf("New() returned duplicate ID %q", id)
		}
		seen[id] = true
	}
}

func TestMiddlewarePreservesValidIncomingID(t *testing.T) {
	const incoming = "client-req_12345678"
	var gotCtx string
	var gotHeader string
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCtx = FromContext(r.Context())
		gotHeader = w.Header().Get(Header)
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodGet, "/v1/wallet", nil)
	req.Header.Set(Header, incoming)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if gotCtx != incoming {
		t.Errorf("context ID = %q, want %q", gotCtx, incoming)
	}
	if gotHeader != incoming {
		t.Errorf("response header = %q, want %q", gotHeader, incoming)
	}
	if rec.Header().Get(Header) != incoming {
		t.Errorf("recorder header = %q, want %q", rec.Header().Get(Header), incoming)
	}
}

func TestMiddlewareReplacesInvalidIncomingID(t *testing.T) {
	badIDs := []string{
		"",
		"short",
		"has space in it",
		"line\nbreak-12345678",
		"<script>alert(1)</script>",
		string(make([]byte, 200)),
	}
	for _, bad := range badIDs {
		var gotCtx string
		h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotCtx = FromContext(r.Context())
		}))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if bad != "" {
			req.Header.Set(Header, bad)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if !idPattern.MatchString(gotCtx) {
			t.Errorf("invalid incoming ID %q was not replaced: ctx ID = %q", bad, gotCtx)
		}
		if rec.Header().Get(Header) != gotCtx {
			t.Errorf("response header %q != ctx ID %q", rec.Header().Get(Header), gotCtx)
		}
	}
}

func TestFromContextEmptyWhenMissing(t *testing.T) {
	if got := FromContext(context.Background()); got != "" {
		t.Errorf("FromContext(background) = %q, want empty", got)
	}
}

func TestMiddlewareConcurrentUnique(t *testing.T) {
	const n = 64
	ids := make(chan string, n)
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ids <- FromContext(r.Context())
	}))
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			h.ServeHTTP(httptest.NewRecorder(), req)
		}()
	}
	wg.Wait()
	close(ids)
	seen := make(map[string]bool, n)
	for id := range ids {
		if !idPattern.MatchString(id) {
			t.Errorf("bad ID %q", id)
		}
		if seen[id] {
			t.Errorf("duplicate ID %q", id)
		}
		seen[id] = true
	}
}
