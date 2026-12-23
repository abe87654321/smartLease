package gateway_test

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/nodeagent/gateway"
)

type telemetrySink struct {
	mu      sync.Mutex
	records []gateway.RequestTelemetry
}

func (s *telemetrySink) RecordRequestTelemetry(_ context.Context, rec gateway.RequestTelemetry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, rec)
}

func (s *telemetrySink) snapshot() []gateway.RequestTelemetry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]gateway.RequestTelemetry(nil), s.records...)
}

func TestGatewayRequestTelemetryLatencyAndErrorRecords(t *testing.T) {
	_, pair := testTLS(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"chatcmpl-up","object":"chat.completion","model":"DeepSeek-V4.1-Flash","choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":12,"completion_tokens":7,"total_tokens":19,"prompt_tokens_details":{"cached_tokens":3}}}`)
	}))
	defer upstream.Close()
	sink := &recordingSink{}
	telemetry := &telemetrySink{}
	clock := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	gw, err := gateway.New(gateway.Config{
		NodeID:      "nd_tel",
		UpstreamURL: upstream.URL,
		TLSConfig:   &tls.Config{Certificates: []tls.Certificate{pair}},
		Sink:        sink,
		Now:         func() time.Time { clock = clock.Add(2 * time.Millisecond); return clock },
		Telemetry:   telemetry,
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	if err := gw.SetKeyHashes("ls_1", [][]byte{keyHash("qlk_telemetry_key")}); err != nil {
		t.Fatal(err)
	}

	// Unauthenticated error request: recorded with auth_error and no scope.
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions?token=secret-query", strings.NewReader(`{"messages":[]}`))
	req.Header.Set("Authorization", "Bearer qlk_wrong")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad key status = %d, want 401", rec.Code)
	}

	// Successful lease request: recorded with lease scope, 200 ok, latency.
	req = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"m","messages":[]}`))
	req.Header.Set("Authorization", "Bearer qlk_telemetry_key")
	rec = httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid request status = %d body=%s, want 200", rec.Code, rec.Body.String())
	}
	records := telemetry.snapshot()
	if len(records) != 2 {
		t.Fatalf("telemetry records = %d (%+v), want 2", len(records), records)
	}
	bad := records[0]
	if bad.NodeID != "nd_tel" || bad.Method != http.MethodPost || bad.Path != "/v1/chat/completions" ||
		bad.Status != http.StatusUnauthorized || bad.Outcome != "auth_error" || bad.ScopeKind != "" ||
		bad.LatencyMS < 0 || strings.Contains(bad.Path, "secret-query") {
		t.Fatalf("unauth telemetry = %+v", bad)
	}
	ok := records[1]
	if ok.NodeID != "nd_tel" || ok.ScopeKind != "lease" || ok.LeaseID != "ls_1" ||
		ok.Status != http.StatusOK || ok.Outcome != "ok" || ok.LatencyMS <= 0 ||
		ok.Path != "/v1/chat/completions" || ok.Streaming {
		t.Fatalf("lease telemetry = %+v", ok)
	}
	// Telemetry carries no token/body material.
	for _, r := range records {
		if strings.Contains(r.Path+" "+r.LeaseID+" "+r.ContractID+" "+r.DeploymentID, "qlk_") {
			t.Fatalf("telemetry leaked key material: %+v", r)
		}
	}
}
