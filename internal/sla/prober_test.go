package sla

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPProberOutcomes(t *testing.T) {
	ctx := context.Background()
	prober := &HTTPProber{Timeout: time.Second}

	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ok.Close()
	out := prober.Probe(ctx, ProbeTarget{LeaseID: "ls_1", URL: ok.URL})
	if !out.Up || out.RTTMs == nil || out.RTTMs.IsNegative() {
		t.Fatalf("200 outcome = %+v", out)
	}

	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unhealthy.Close()
	out = prober.Probe(ctx, ProbeTarget{LeaseID: "ls_1", URL: unhealthy.URL})
	if out.Up || out.RTTMs != nil {
		t.Fatalf("503 outcome = %+v, want down without rtt", out)
	}

	var redirectTargetHits int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&redirectTargetHits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/health", http.StatusFound)
	}))
	defer redirect.Close()
	out = prober.Probe(ctx, ProbeTarget{LeaseID: "ls_1", URL: redirect.URL})
	if !out.Up {
		t.Fatalf("redirect outcome = %+v, want reachable (3xx)", out)
	}
	if atomic.LoadInt64(&redirectTargetHits) != 0 {
		t.Fatal("HTTP prober followed a redirect, want no redirect following")
	}

	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	out = prober.Probe(ctx, ProbeTarget{LeaseID: "ls_1", URL: closedURL})
	if out.Up || out.RTTMs != nil {
		t.Fatalf("closed outcome = %+v, want down", out)
	}

	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(200 * time.Millisecond):
		case <-r.Context().Done():
		}
	}))
	defer slow.Close()
	short := &HTTPProber{Timeout: 20 * time.Millisecond}
	out = short.Probe(ctx, ProbeTarget{LeaseID: "ls_1", URL: slow.URL})
	if out.Up {
		t.Fatalf("timeout outcome = %+v, want down", out)
	}
}
