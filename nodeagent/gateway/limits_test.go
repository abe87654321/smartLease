package gateway_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/nodeagent/gateway"
)

func TestGatewayPathAllowListRejectsAdminAndDebugPaths(t *testing.T) {
	var calls int64
	upstream := func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"object":"list","data":[]}`)
	}
	_, _, client, base := startStreamingGateway(t, upstream)
	const token = "qlk_cn-gd_stream_key_1234567890"
	for _, path := range []string{"/v1/admin/config", "/debug/pprof/", "/metrics", "/v1/chat/completions/extra"} {
		req, _ := http.NewRequest(http.MethodGet, base+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || decodeErrorCode(t, raw) != apierr.CodeInternal {
			t.Fatalf("GET %s status=%d body=%s, want 404 INTERNAL", path, resp.StatusCode, raw)
		}
	}
	if atomic.LoadInt64(&calls) != 0 {
		t.Fatalf("disallowed paths reached upstream: calls=%d", calls)
	}
	// Methods are restricted per path.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v1/chat/completions"},
		{http.MethodPut, "/v1/chat/completions"},
		{http.MethodDelete, "/v1/embeddings"},
		{http.MethodPost, "/v1/models"},
	} {
		req, _ := http.NewRequest(tc.method, base+tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s status=%d body=%s, want 405", tc.method, tc.path, resp.StatusCode, raw)
		}
	}
	if atomic.LoadInt64(&calls) != 0 {
		t.Fatalf("disallowed methods reached upstream: calls=%d", calls)
	}
	req, _ := http.NewRequest(http.MethodGet, base+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"object":"list"`) {
		t.Fatalf("allowed /v1/models status=%d body=%s", resp.StatusCode, raw)
	}
	if atomic.LoadInt64(&calls) != 1 {
		t.Fatalf("allowed path upstream calls=%d, want 1", calls)
	}
}

func TestGatewayRequestAndResponseBodyCaps(t *testing.T) {
	var calls int64
	upstream := func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		_, _ = io.Copy(io.Discard, r.Body)
		if strings.Contains(r.URL.RawQuery, "big=1") {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, strings.Repeat("x", 512))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	}
	up := httptest.NewServer(http.HandlerFunc(upstream))
	defer up.Close()
	pool, pair := testTLS(t)
	sink := &recordingSink{}
	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_limits", UpstreamURL: up.URL,
		TLSConfig:            &tls.Config{Certificates: []tls.Certificate{pair}},
		Sink:                 sink,
		MaxRequestBodyBytes:  64,
		MaxResponseBodyBytes: 128,
	})
	if err != nil {
		t.Fatal(err)
	}
	const token = "qlk_cn-gd_limits_key_1234567890"
	if err := gw.SetKeyHashes("ls_limits", [][]byte{keyHash(token)}); err != nil {
		t.Fatal(err)
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	errCh := make(chan error, 1)
	go func() { errCh <- gw.Serve(ctx, ln) }()
	defer func() { cancel(); <-errCh }()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13,
	}}}
	base := "https://" + ln.Addr().String()
	do := func(path, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, base+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(raw)
	}

	// Oversized request body rejected before upstream.
	status, body := do("/v1/chat/completions", strings.Repeat("a", 200))
	if status != http.StatusRequestEntityTooLarge || atomic.LoadInt64(&calls) != 0 {
		t.Fatalf("oversized request status=%d calls=%d body=%s", status, calls, body)
	}
	// Oversized non-streaming response rejected.
	status, body = do("/v1/chat/completions?big=1", `{"stream":false}`)
	if status != http.StatusBadGateway || !strings.Contains(body, "INTERNAL") {
		t.Fatalf("oversized response status=%d body=%s", status, body)
	}
	// Compression is rejected so stream_options cannot be hidden from the gateway.
	req, _ := http.NewRequest(http.MethodPost, base+"/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("content-encoding status=%d body=%s, want 415", resp.StatusCode, raw)
	}
	// Small request/response still works.
	status, body = do("/v1/chat/completions", `{"stream":false}`)
	if status != http.StatusOK || !strings.Contains(body, `"usage"`) {
		t.Fatalf("small request status=%d body=%s", status, body)
	}
}

func TestGatewayNonStreamingMissingOrZeroUsageFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"missing usage", `{"id":"x","choices":[{"message":{"content":"ok"}}]}`},
		{"all-zero usage", `{"id":"x","choices":[],"usage":{"prompt_tokens":0,"completion_tokens":0,"prompt_tokens_details":{"cached_tokens":0}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int64
			upstream := func(w http.ResponseWriter, _ *http.Request) {
				atomic.AddInt64(&calls, 1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.body)
			}
			_, sink, client, base := startStreamingGateway(t, upstream)
			const token = "qlk_cn-gd_stream_key_1234567890"
			doReq := func() (int, []byte) {
				req, _ := http.NewRequest(http.MethodPost, base+"/v1/chat/completions",
					strings.NewReader(`{"model":"m","messages":[]}`))
				req.Header.Set("Authorization", "Bearer "+token)
				req.Header.Set("Content-Type", "application/json")
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				return resp.StatusCode, raw
			}
			status, raw := doReq()
			if status != http.StatusBadGateway {
				t.Fatalf("%s status=%d body=%s, want 502", tc.name, status, raw)
			}
			if len(sink.snapshot()) != 0 {
				t.Fatalf("%s emitted batch: %+v", tc.name, sink.snapshot())
			}
			status, raw = doReq()
			if status != http.StatusTooManyRequests || decodeErrorCode(t, raw) != apierr.CodeCapReached {
				t.Fatalf("%s post-failure status=%d body=%s, want 429 CAP_REACHED", tc.name, status, raw)
			}
			if atomic.LoadInt64(&calls) != 1 {
				t.Fatalf("%s upstream calls=%d, want 1", tc.name, calls)
			}
		})
	}
}

func TestGatewayStreamingAllZeroUsageFailsClosed(t *testing.T) {
	var calls int64
	upstream := func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n\n")
		_, _ = io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":0,\"completion_tokens\":0}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}
	_, sink, client, base := startStreamingGateway(t, upstream)
	const token = "qlk_cn-gd_stream_key_1234567890"
	doReq := func() (int, []byte) {
		req, _ := http.NewRequest(http.MethodPost, base+"/v1/chat/completions",
			strings.NewReader(`{"model":"m","messages":[],"stream":true}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, raw
	}
	status, raw := doReq()
	if status != http.StatusOK || !strings.Contains(string(raw), "x") {
		t.Fatalf("zero-usage stream status=%d body=%s", status, raw)
	}
	if len(sink.snapshot()) != 0 {
		t.Fatalf("zero-usage stream emitted batch: %+v", sink.snapshot())
	}
	status, raw = doReq()
	if status != http.StatusTooManyRequests || decodeErrorCode(t, raw) != apierr.CodeCapReached {
		t.Fatalf("post-zero-usage status=%d body=%s, want 429 CAP_REACHED", status, raw)
	}
	if atomic.LoadInt64(&calls) != 1 {
		t.Fatalf("zero-usage upstream calls=%d, want 1", calls)
	}
}

func TestGatewayCapsInflightRequestsPerLease(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	var calls int64
	upstream := func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":2,"completion_tokens":1}}`)
	}
	up := httptest.NewServer(http.HandlerFunc(upstream))
	defer up.Close()
	pool, pair := testTLS(t)
	sink := &recordingSink{}
	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_inflight", UpstreamURL: up.URL,
		TLSConfig:           &tls.Config{Certificates: []tls.Certificate{pair}},
		Sink:                sink,
		MaxInflightPerLease: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	const token = "qlk_cn-gd_inflight_key_1234567890"
	if err := gw.SetKeyHashes("ls_inflight", [][]byte{keyHash(token)}); err != nil {
		t.Fatal(err)
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	errCh := make(chan error, 1)
	go func() { errCh <- gw.Serve(ctx, ln) }()
	defer func() { cancel(); <-errCh }()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13,
	}}}
	url := "https://" + ln.Addr().String() + "/v1/chat/completions"
	call := func() (*http.Response, []byte, error) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, url,
			strings.NewReader(`{"model":"m","messages":[]}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, raw, nil
	}
	firstDone := make(chan error, 1)
	go func() {
		resp, raw, err := call()
		if err != nil {
			firstDone <- err
			return
		}
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"usage"`) {
			firstDone <- fmt.Errorf("first request status=%d body=%s", resp.StatusCode, raw)
			return
		}
		firstDone <- nil
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first request did not reach upstream")
	}
	// Second concurrent request exceeds the per-lease limit and is rejected
	// before reaching upstream.
	resp, raw, err := call()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusTooManyRequests || decodeErrorCode(t, raw) != apierr.CodeRateLimited {
		close(release)
		t.Fatalf("concurrent request status=%d body=%s, want 429 RATE_LIMITED", resp.StatusCode, raw)
	}
	if atomic.LoadInt64(&calls) != 1 {
		close(release)
		t.Fatalf("upstream calls while first in flight=%d, want 1", calls)
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatal(err)
	}
	// Slot released after first completes.
	resp, raw, err = call()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-release status=%d body=%s", resp.StatusCode, raw)
	}
	if len(sink.snapshot()) != 2 {
		t.Fatalf("usage batches=%d, want 2", len(sink.snapshot()))
	}
}
