package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/nodeagent/gateway"
)

func TestControlUsageSinkSendsStreamingOnlyWhenTrue(t *testing.T) {
	var mu sync.Mutex
	var batches []nodes.UsageBatchInput
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in nodes.UsageBatchInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		mu.Lock()
		batches = append(batches, in)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(nodes.UsageBatchResult{SpecVersion: nodes.SpecVersion, BatchID: in.BatchID, Accepted: true})
	}))
	defer srv.Close()
	control, err := nodes.NewFakeNode(nodes.FakeNodeConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	sink := controlUsageSink{control: control}
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	base := gateway.UsageBatch{
		NodeID: "nd_n", BatchID: "ub_1", LeaseID: "ls_1",
		TokensIn: 2, TokensOut: 1, WindowStart: now, WindowEnd: now.Add(time.Second),
	}
	if err := sink.EmitUsageBatch(context.Background(), base); err != nil {
		t.Fatalf("non-streaming emit: %v", err)
	}
	streaming := base
	streaming.BatchID = "ub_2"
	streaming.Streaming = true
	if err := sink.EmitUsageBatch(context.Background(), streaming); err != nil {
		t.Fatalf("streaming emit: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(batches) != 2 {
		t.Fatalf("batches = %d, want 2", len(batches))
	}
	if batches[0].Streaming != nil {
		t.Fatalf("non-streaming mapped Streaming = %v, want nil (old-style omission)", *batches[0].Streaming)
	}
	if batches[1].Streaming == nil || !*batches[1].Streaming {
		t.Fatalf("streaming mapped Streaming = %#v, want pointer to true", batches[1].Streaming)
	}
}

func TestControlOutcomeSinkPostsWireShape(t *testing.T) {
	var mu sync.Mutex
	var got nodes.RequestOutcomeInput
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/node/v1/request-outcomes" {
			http.NotFound(w, r)
			return
		}
		var in nodes.RequestOutcomeInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		mu.Lock()
		got = in
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(nodes.RequestOutcomeResult{SpecVersion: nodes.SpecVersion, BatchID: in.BatchID, DeploymentID: in.DeploymentID, Accepted: true})
	}))
	defer srv.Close()
	control, err := nodes.NewFakeNode(nodes.FakeNodeConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	err = controlOutcomeSink{control: control}.ReportRequestOutcomes(context.Background(), gateway.RequestOutcomeBatch{
		BatchID: "ro_1", DeploymentID: "pd_out", WindowStart: start, WindowEnd: start.Add(time.Minute),
		OKCount: 2, HTTP5xxCount: 1, TimeoutCount: 3, BrokenCount: 4, TooBusyCount: 5,
	})
	if err != nil {
		t.Fatalf("ReportRequestOutcomes: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if got.BatchID != "ro_1" || got.DeploymentID != "pd_out" || got.OKCount != 2 || got.HTTP5xxCount != 1 ||
		got.TimeoutCount != 3 || got.BrokenCount != 4 || got.TooBusyCount != 5 {
		t.Fatalf("posted outcome = %+v", got)
	}
}
