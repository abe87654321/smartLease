package security

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/nodeagent/gateway"
)

type secGatewaySink struct {
	batches []gateway.UsageBatch
}

func (s *secGatewaySink) EmitUsageBatch(_ context.Context, batch gateway.UsageBatch) error {
	s.batches = append(s.batches, batch)
	return nil
}

// Endpoint API keys are checked by SHA-256 hash in constant time (never by
// plaintext comparison), bad keys never reach upstream, and throttled leases
// return 429 CAP_REACHED without proxying.
func TestSec_EndpointGatewayHashesKeyAndThrottles(t *testing.T) {
	var upstreamCalls int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&upstreamCalls, 1)
		if r.Header.Get("Authorization") != "" {
			t.Errorf("gateway forwarded Authorization header upstream")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"x","usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`)
	}))
	defer upstream.Close()

	cert := secTestCert(t, "gateway")
	sink := &secGatewaySink{}
	gw, err := gateway.New(gateway.Config{
		NodeID:      "nd_sec",
		UpstreamURL: upstream.URL,
		TLSConfig:   &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}}}},
		Sink:        sink,
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	const token = "qlk_cn-gd_security_endpoint_key_123456"
	sum := sha256.Sum256([]byte(token))
	if err := gw.SetKeyHashes("ls_sec", [][]byte{sum[:]}); err != nil {
		t.Fatalf("SetKeyHashes: %v", err)
	}
	// Plaintext keys are rejected as hashes.
	if err := gw.SetKeyHashes("ls_plain", [][]byte{[]byte(token)}); err == nil {
		t.Fatal("SetKeyHashes accepted a plaintext key instead of a SHA-256 hash")
	}
	// A second lease cannot silently share the default upstream; multi-lease
	// isolation requires SetLease with a per-lease upstream.
	otherSum := sha256.Sum256([]byte("qlk_cn-gd_other_security_key_123456"))
	if err := gw.SetKeyHashes("ls_other", [][]byte{otherSum[:]}); err == nil {
		t.Fatal("SetKeyHashes allowed a second lease to share the default upstream")
	}

	do := func(auth string) (int, []byte) {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"x","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Content-Type", "application/json")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}

	// Bad key: 401, no upstream call, raw key not echoed in error body.
	code, body := do("Bearer qlk_cn-gd_wrong_key_123456")
	if code != http.StatusUnauthorized || strings.Contains(string(body), "wrong_key") {
		t.Fatalf("bad key status=%d body=%s", code, body)
	}
	var errResp apierr.Response
	if err := json.Unmarshal(body, &errResp); err != nil || errResp.Error.Code != apierr.CodeUnauthenticated {
		t.Fatalf("bad key error = %+v err=%v", errResp, err)
	}
	if atomic.LoadInt64(&upstreamCalls) != 0 || len(sink.batches) != 0 {
		t.Fatalf("bad key reached upstream/sink")
	}

	// Valid key: proxied, hashed check succeeds, usage batch emitted.
	code, body = do("Bearer " + token)
	if code != http.StatusOK {
		t.Fatalf("valid key status=%d body=%s", code, body)
	}
	if atomic.LoadInt64(&upstreamCalls) != 1 || len(sink.batches) != 1 {
		t.Fatalf("valid key upstream=%d batches=%d", upstreamCalls, len(sink.batches))
	}
	b := sink.batches[0]
	if b.LeaseID != "ls_sec" || b.NodeID != "nd_sec" || b.TokensIn != 5 || b.TokensOut != 2 {
		t.Fatalf("batch = %+v", b)
	}

	// Throttled lease: 429 CAP_REACHED, no upstream call, no new batch.
	gw.SetThrottled("ls_sec", true)
	code, body = do("Bearer " + token)
	if code != http.StatusTooManyRequests {
		t.Fatalf("throttled status=%d body=%s, want 429", code, body)
	}
	errResp = apierr.Response{}
	if err := json.Unmarshal(body, &errResp); err != nil || errResp.Error.Code != apierr.CodeCapReached {
		t.Fatalf("throttled error = %+v err=%v", errResp, err)
	}
	if atomic.LoadInt64(&upstreamCalls) != 1 || len(sink.batches) != 1 {
		t.Fatalf("throttled request reached upstream/sink")
	}
}
