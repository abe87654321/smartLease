package gateway_test

// B2-07 gateway measurement: per metered request the gateway measures
// duration_ms (start -> completion) and ttft_ms (streaming: first SSE data
// event; non-streaming: completion, i.e. equals the duration) on its own
// clock. These tests use a deterministic stepping clock (1 s per now() call,
// the pattern of TestGatewayRequiresValidAPIKeyAndMetersUsage) and assert
// the measured semantics on the emitted batch.

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ql/compute-lease/nodeagent/gateway"
)

func TestGatewayMeasuresDurationAndTTFTNonStreaming(t *testing.T) {
	nowCalls := int64(0)
	base := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	env := newGatewayEnv(t, func() time.Time {
		n := atomic.AddInt64(&nowCalls, 1)
		return base.Add(time.Duration(n) * time.Second)
	})
	const token = "qlk_cn-gd_valid_endpoint_key_123456"
	if err := env.gw.SetKeyHashes("ls_1", [][]byte{keyHash(token)}); err != nil {
		t.Fatalf("SetKeyHashes: %v", err)
	}
	resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions", token,
		`{"model":"m","messages":[{"role":"user","content":"hi"}]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	batches := env.sink.snapshot()
	if len(batches) != 1 {
		t.Fatalf("batches = %d, want 1", len(batches))
	}
	b := batches[0]
	if b.DurationMS <= 0 {
		t.Fatalf("duration_ms = %d, want > 0 (measured)", b.DurationMS)
	}
	// Non-streaming: there is no first-token moment; the ttft IS the
	// completion, so it equals the duration exactly.
	if b.TTFTMS != b.DurationMS {
		t.Fatalf("ttft_ms = %d, want == duration_ms %d (non-streaming)", b.TTFTMS, b.DurationMS)
	}
	if got := b.WindowEnd.Sub(b.WindowStart).Milliseconds(); got != b.DurationMS {
		t.Fatalf("window span = %d ms, want the measured duration_ms %d", got, b.DurationMS)
	}
}

// TestGatewayMeasuresDurationAndTTFTStreaming pins the streaming semantics:
// ttft_ms is the FIRST data event (content start — not the final usage
// chunk, not [DONE]) and duration_ms runs to the final chunk, so on a
// stepping clock ttft < duration.
func TestGatewayMeasuresDurationAndTTFTStreaming(t *testing.T) {
	pool, pair := testTLS(t)
	nowCalls := int64(0)
	base := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	now := func() time.Time {
		n := atomic.AddInt64(&nowCalls, 1)
		return base.Add(time.Duration(n) * time.Second)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("no flusher")
			return
		}
		// First data event (content start), then the final usage chunk,
		// then the terminal marker.
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":7,\"total_tokens\":19}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	t.Cleanup(upstream.Close)
	sink := &recordingSink{}
	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_meas", UpstreamURL: upstream.URL,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}},
		Sink:      sink, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	const token = "qlk_cn-gd_valid_endpoint_key_123456"
	if err := gw.SetKeyHashes("ls_1", [][]byte{keyHash(token)}); err != nil {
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
		case err := <-errCh:
			if err != nil {
				t.Errorf("gw.Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("gateway did not shut down")
		}
	})
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13,
	}}}
	req, err := http.NewRequest(http.MethodPost, "https://"+ln.Addr().String()+"/v1/chat/completions",
		strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "hi") {
		t.Fatalf("status = %d body = %q", resp.StatusCode, raw)
	}
	batches := sink.snapshot()
	if len(batches) != 1 {
		t.Fatalf("batches = %d, want 1", len(batches))
	}
	b := batches[0]
	if b.TTFTMS <= 0 {
		t.Fatalf("ttft_ms = %d, want > 0 (measured at first data event)", b.TTFTMS)
	}
	if b.DurationMS <= b.TTFTMS {
		t.Fatalf("duration_ms = %d, want > ttft_ms %d (stream ends after first token)", b.DurationMS, b.TTFTMS)
	}
	if gap := b.DurationMS - b.TTFTMS; gap < 1000 {
		t.Fatalf("duration - ttft = %d ms, want >= 1000 (at least one clock step of streaming after first token)", gap)
	}
	if got := b.WindowEnd.Sub(b.WindowStart).Milliseconds(); got != b.DurationMS {
		t.Fatalf("window span = %d ms, want the measured duration_ms %d", got, b.DurationMS)
	}
}

// TestGatewayTTFTUnaffectedByClientBackpressure pins B2-08 (B2-07 review
// low): the streaming ttft_ms is stamped at the moment the first content
// line is READ from upstream, before the gateway writes it to the client.
// A slow client backpressures the client write, but must not delay the
// stamp — the stamp measures the upstream, not the client. The upstream
// sends one oversized first content line (32 MiB: CI runners' loopback socket
// buffers can swallow 4 MiB whole, and the write to a non-reading client must
// block; the gateway caps a response at 64 MiB), then the
// usage chunk. The clock is under test control, so machine speed cannot
// matter: the client reads nothing until the gateway has taken the stamp,
// then moves the clock 5 s on and drains the body. The ttft is therefore
// exactly 0 and the duration exactly 5 s. With the regression (stamp after
// the client write) the stamp waits for a client that is waiting for the
// stamp, and the test fails on its timeout.
func TestGatewayTTFTUnaffectedByClientBackpressure(t *testing.T) {
	const clientDelay = 5 * time.Second
	base := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	var clockOffset atomic.Int64
	var upstreamSending atomic.Bool
	stamped := make(chan struct{})
	var stampOnce sync.Once
	// The gateway's first clock reading after the upstream starts sending is
	// the first-token stamp.
	now := func() time.Time {
		at := base.Add(time.Duration(clockOffset.Load()))
		if upstreamSending.Load() {
			stampOnce.Do(func() { close(stamped) })
		}
		return at
	}
	pool, pair := testTLS(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("no flusher")
			return
		}
		upstreamSending.Store(true)
		payload := strings.Repeat("x", 32<<20)
		_, _ = fmt.Fprintf(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\n", payload)
		flusher.Flush()
		// The usage chunk + terminal marker land only after the client
		// drains the oversized first line (pipe backpressure).
		_, _ = io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":7,\"total_tokens\":19}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	t.Cleanup(upstream.Close)
	sink := &recordingSink{}
	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_backp", UpstreamURL: upstream.URL,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}},
		Sink:      sink, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	const token = "qlk_cn-gd_valid_endpoint_key_123456"
	if err := gw.SetKeyHashes("ls_1", [][]byte{keyHash(token)}); err != nil {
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
		case err := <-errCh:
			if err != nil {
				t.Errorf("gw.Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("gateway did not shut down")
		}
	})
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13,
	}}}
	req, err := http.NewRequest(http.MethodPost, "https://"+ln.Addr().String()+"/v1/chat/completions",
		strings.NewReader(`{"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// The slow client: no reads until the stamp is taken, so the gateway's
	// write of the oversized first line blocks until the read below.
	select {
	case <-stamped:
	case <-time.After(30 * time.Second):
		t.Fatal("no ttft stamp while the client was not reading: it must be taken at upstream read time, not after the client write")
	}
	clockOffset.Store(int64(clientDelay))
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	batches := sink.snapshot()
	if len(batches) != 1 {
		t.Fatalf("batches = %d, want 1", len(batches))
	}
	b := batches[0]
	if b.TTFTMS != 0 {
		t.Fatalf("ttft_ms = %d, want 0 (stamped at upstream read time, not after the client write)", b.TTFTMS)
	}
	// The stream could only end once the client read: the duration spans the
	// slow delivery.
	if b.DurationMS != clientDelay.Milliseconds() {
		t.Fatalf("duration_ms = %d, want %d (stream ends after the client's delayed read)", b.DurationMS, clientDelay.Milliseconds())
	}
}
