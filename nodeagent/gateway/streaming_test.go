package gateway_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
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

func startStreamingGateway(t *testing.T, upstream http.HandlerFunc) (*gateway.Gateway, *recordingSink, *http.Client, string) {
	t.Helper()
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	pool, pair := testTLS(t)
	sink := &recordingSink{}
	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_stream", UpstreamURL: up.URL,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}, Sink: sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	const token = "qlk_cn-gd_stream_key_1234567890"
	if err := gw.SetKeyHashes("ls_stream", [][]byte{keyHash(token)}); err != nil {
		t.Fatal(err)
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- gw.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-errCh:
		case <-time.After(5 * time.Second):
			t.Error("gateway did not shut down")
		}
	})
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13,
	}}}
	return gw, sink, client, "https://" + ln.Addr().String()
}

func TestGatewayStreamingMetersUsageAndForcesIncludeUsage(t *testing.T) {
	var sawIncludeUsage int64
	upstream := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Stream        bool `json:"stream"`
			StreamOptions struct {
				IncludeUsage bool `json:"include_usage"`
			} `json:"stream_options"`
		}
		if err := json.Unmarshal(body, &req); err != nil || !req.Stream || !req.StreamOptions.IncludeUsage {
			t.Errorf("upstream request stream=%v include_usage=%v body=%s", req.Stream, req.StreamOptions.IncludeUsage, body)
		} else {
			atomic.AddInt64(&sawIncludeUsage, 1)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		flusher := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: {\"id\":\"c1\",\"choices\":[],\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":5,\"prompt_tokens_details\":{\"cached_tokens\":2}}}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}
	_, sink, client, base := startStreamingGateway(t, upstream)
	const token = "qlk_cn-gd_stream_key_1234567890"
	body := `{"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true,"stream_options":{"include_usage":false}}`
	req, _ := http.NewRequest(http.MethodPost, base+"/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"content":"hi"`) || !strings.Contains(string(raw), "[DONE]") {
		t.Fatalf("stream status=%d body=%s", resp.StatusCode, raw)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("stream content-type = %q", ct)
	}
	if atomic.LoadInt64(&sawIncludeUsage) != 1 {
		t.Fatalf("include_usage requests = %d, want 1", sawIncludeUsage)
	}
	batches := sink.snapshot()
	if len(batches) != 1 {
		t.Fatalf("usage batches = %+v, want 1", batches)
	}
	b := batches[0]
	if b.LeaseID != "ls_stream" || b.TokensIn != 11 || b.TokensOut != 5 || b.TokensCache != 2 {
		t.Fatalf("stream usage batch = %+v", b)
	}
}

func TestGatewayStreamingClientDisconnectStillMeters(t *testing.T) {
	started := make(chan struct{})
	upstream := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\n")
		flusher.Flush()
		close(started)
		time.Sleep(150 * time.Millisecond)
		_, _ = io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":4}}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}
	_, sink, client, base := startStreamingGateway(t, upstream)
	const token = "qlk_cn-gd_stream_key_1234567890"
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/chat/completions",
		strings.NewReader(`{"model":"m","messages":[],"stream":true}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, "first") {
		t.Fatalf("first streamed chunk = %q err=%v", line, err)
	}
	// Client disconnects mid-stream before the usage chunk arrives.
	cancel()
	_ = resp.Body.Close()
	<-started

	deadline := time.Now().Add(3 * time.Second)
	for {
		batches := sink.snapshot()
		if len(batches) == 1 {
			if batches[0].TokensIn != 9 || batches[0].TokensOut != 4 {
				t.Fatalf("disconnect usage batch = %+v", batches[0])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("usage batch not emitted after mid-stream client disconnect: %+v", batches)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestGatewayStreamingMissingUsageChunkFailsClosed(t *testing.T) {
	var calls int64
	upstream := func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"no usage\"}}]}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}
	gw, sink, client, base := startStreamingGateway(t, upstream)
	const token = "qlk_cn-gd_stream_key_1234567890"
	doReq := func() (*http.Response, []byte) {
		t.Helper()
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
		return resp, raw
	}
	resp, raw := doReq()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "no usage") {
		t.Fatalf("missing-usage stream status=%d body=%s", resp.StatusCode, raw)
	}
	if len(sink.snapshot()) != 0 {
		t.Fatalf("missing-usage stream emitted batch: %+v", sink.snapshot())
	}
	// Fail closed: the lease is throttled and cannot generate unmetered tokens.
	resp, raw = doReq()
	if resp.StatusCode != http.StatusTooManyRequests || decodeErrorCode(t, raw) != apierr.CodeCapReached {
		t.Fatalf("post-missing-usage status=%d body=%s, want 429 CAP_REACHED", resp.StatusCode, raw)
	}
	// A later control-plane throttle=false update must not clear the sticky
	// metering-failure flag.
	gw.SetThrottled("ls_stream", false)
	resp, raw = doReq()
	if resp.StatusCode != http.StatusTooManyRequests || decodeErrorCode(t, raw) != apierr.CodeCapReached {
		t.Fatalf("post-throttle-clear status=%d body=%s, want 429 CAP_REACHED", resp.StatusCode, raw)
	}
	if atomic.LoadInt64(&calls) != 1 {
		t.Fatalf("upstream calls = %d, want 1 (second request throttled before upstream)", calls)
	}
}
