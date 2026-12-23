package nodes_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
)

func TestFakeNodeRunRetriesTransientHeartbeatErrorsWithBackoff(t *testing.T) {
	var mu sync.Mutex
	heartbeats := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/node/v1/heartbeat" {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		heartbeats++
		n := heartbeats
		mu.Unlock()
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("control plane restarting"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(nodes.NodeState{
			SpecVersion: nodes.SpecVersion, NodeID: "nd_retry", Status: nodes.NodeStatusAvailable,
		})
	}))
	defer srv.Close()

	var retryBackoffs []time.Duration
	fake, err := nodes.NewFakeNode(nodes.FakeNodeConfig{
		BaseURL: srv.URL,
		Client:  srv.Client(),
		OnRetry: func(err error, backoff time.Duration) {
			if err == nil {
				t.Errorf("OnRetry called with nil error")
			}
			retryBackoffs = append(retryBackoffs, backoff)
		},
	})
	if err != nil {
		t.Fatalf("NewFakeNode: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	steps := 0
	go func() {
		done <- fake.Run(ctx, time.Millisecond, func(nodes.FakeNodeStep) error {
			steps++
			if steps >= 2 {
				cancel()
			}
			return nil
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error after transient failures: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not recover from transient 503 errors")
	}
	mu.Lock()
	hb := heartbeats
	mu.Unlock()
	if hb < 4 || steps < 2 {
		t.Fatalf("heartbeats=%d steps=%d, want >=4 heartbeats and >=2 successful steps", hb, steps)
	}
	if len(retryBackoffs) < 2 || retryBackoffs[0] != time.Millisecond || retryBackoffs[1] != 2*time.Millisecond {
		t.Fatalf("retry backoffs = %v, want [1ms 2ms ...]", retryBackoffs)
	}
}

func TestFakeNodeRunReturnsPermanentControlError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("certificate not registered"))
	}))
	defer srv.Close()
	retries := 0
	fake, err := nodes.NewFakeNode(nodes.FakeNodeConfig{
		BaseURL: srv.URL,
		Client:  srv.Client(),
		OnRetry: func(error, time.Duration) { retries++ },
	})
	if err != nil {
		t.Fatalf("NewFakeNode: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err = fake.Run(ctx, time.Millisecond, nil)
	if err == nil || !strings.Contains(err.Error(), "status 403") {
		t.Fatalf("Run error = %v, want permanent status 403 error", err)
	}
	if retries != 0 {
		t.Fatalf("retries after permanent 403 = %d, want 0", retries)
	}
}

func TestFakeNodeRunRetriesTransientOnStepErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/node/v1/heartbeat" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(nodes.NodeState{
			SpecVersion: nodes.SpecVersion, NodeID: "nd_onstep", Status: nodes.NodeStatusAvailable,
		})
	}))
	defer srv.Close()
	var backoffs []time.Duration
	fake, err := nodes.NewFakeNode(nodes.FakeNodeConfig{
		BaseURL: srv.URL,
		Client:  srv.Client(),
		OnRetry: func(_ error, backoff time.Duration) { backoffs = append(backoffs, backoff) },
	})
	if err != nil {
		t.Fatalf("NewFakeNode: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	stepCalls := 0
	go func() {
		done <- fake.Run(ctx, time.Millisecond, func(nodes.FakeNodeStep) error {
			stepCalls++
			if stepCalls <= 2 {
				return errors.New("temporary stage-report failure")
			}
			cancel()
			return nil
		})
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned error after transient onStep failures: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not recover from transient onStep errors")
	}
	if stepCalls != 3 {
		t.Fatalf("onStep calls = %d, want 3 (two failures + success)", stepCalls)
	}
	if len(backoffs) < 2 || backoffs[0] != time.Millisecond || backoffs[1] != 2*time.Millisecond {
		t.Fatalf("onStep retry backoffs = %v, want [1ms 2ms ...]", backoffs)
	}
}
