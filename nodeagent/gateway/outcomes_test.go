package gateway_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/nodeagent/gateway"
)

type outcomeEnv struct {
	gw       *gateway.Gateway
	sink     *recordingSink
	client   *http.Client
	base     string
	upstream string
}

func startOutcomeGateway(t *testing.T, now func() time.Time, upstream http.HandlerFunc, mutate func(*gateway.Config)) *outcomeEnv {
	t.Helper()
	pool, pair := testTLS(t)
	up := httptest.NewServer(upstream)
	t.Cleanup(up.Close)
	sink := &recordingSink{}
	cfg := gateway.Config{
		NodeID:      "nd_out",
		UpstreamURL: up.URL,
		TLSConfig:   &tls.Config{Certificates: []tls.Certificate{pair}},
		Sink:        sink,
		Now:         now,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	gw, err := gateway.New(cfg)
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	if err := gw.SetPoolDeployment("pd_out", up.URL, "", []gateway.PoolBinding{
		{KeyHash: keyHash(poolKey), ContractID: "ct_out", SessionID: "ss_out", ExpiresAt: now().Add(2 * time.Hour)},
	}); err != nil {
		t.Fatalf("SetPoolDeployment: %v", err)
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatalf("gateway.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- gw.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("gateway.Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("gateway did not shut down")
		}
	})
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13,
	}}}
	return &outcomeEnv{gw: gw, sink: sink, client: client, base: "https://" + ln.Addr().String(), upstream: up.URL}
}

func (e *outcomeEnv) request(t *testing.T, method, path, token, body string) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.base+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, raw
}

func collectOutcomes(t *testing.T, gw *gateway.Gateway, at time.Time) []gateway.RequestOutcomeBatch {
	t.Helper()
	return gw.CollectRequestOutcomes(at.Add(2 * time.Minute))
}

func TestGatewayOutcomesOKAndStreamingFlag(t *testing.T) {
	fixed := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	upstream := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte(`"stream":true`)) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n")
			_, _ = io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":1}}\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":2,"completion_tokens":1}}`)
	}
	env := startOutcomeGateway(t, func() time.Time { return fixed }, upstream, nil)

	resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m","messages":[]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("non-streaming status = %d, want 200", resp.StatusCode)
	}
	resp, raw := env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m","messages":[],"stream":true}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "hi") {
		t.Fatalf("streaming status = %d body = %s", resp.StatusCode, raw)
	}

	batches := env.sink.snapshot()
	if len(batches) != 2 {
		t.Fatalf("usage batches = %d, want 2", len(batches))
	}
	if batches[0].Streaming {
		t.Fatal("non-streaming batch Streaming = true, want false")
	}
	if !batches[1].Streaming {
		t.Fatal("streaming batch Streaming = false, want true")
	}
	nonStreamingJSON, err := json.Marshal(batches[0])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(nonStreamingJSON, []byte(`"streaming"`)) {
		t.Fatalf("non-streaming batch JSON carries streaming: %s", nonStreamingJSON)
	}
	streamingJSON, err := json.Marshal(batches[1])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(streamingJSON, []byte(`"streaming":true`)) {
		t.Fatalf("streaming batch JSON missing streaming:true: %s", streamingJSON)
	}

	outcomes := collectOutcomes(t, env.gw, fixed)
	if len(outcomes) != 1 {
		t.Fatalf("outcome batches = %+v, want 1", outcomes)
	}
	if outcomes[0].DeploymentID != "pd_out" || outcomes[0].OKCount != 2 {
		t.Fatalf("ok outcome = %+v, want 2 ok", outcomes[0])
	}
	if outcomes[0].HTTP5xxCount+outcomes[0].TimeoutCount+outcomes[0].BrokenCount+outcomes[0].TooBusyCount != 0 {
		t.Fatalf("unexpected non-ok counts: %+v", outcomes[0])
	}
}

func TestGatewayOutcomesHTTP5xxAndNoUsageBatchOnFailure(t *testing.T) {
	fixed := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	upstream := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"error":"upstream failed"}`)
	}
	env := startOutcomeGateway(t, func() time.Time { return fixed }, upstream, nil)
	resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m"}`)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", resp.StatusCode)
	}
	// A failed request emits no usage batch, so it can create no
	// usage_batches row and no usage charge downstream.
	if n := len(env.sink.snapshot()); n != 0 {
		t.Fatalf("usage batches on failed request = %d, want 0", n)
	}
	outcomes := collectOutcomes(t, env.gw, fixed)
	if len(outcomes) != 1 || outcomes[0].HTTP5xxCount != 1 || outcomes[0].OKCount != 0 {
		t.Fatalf("http_5xx outcome = %+v, want one http_5xx", outcomes)
	}
}

func TestGatewayOutcomesTimeout(t *testing.T) {
	fixed := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	upstream := func(w http.ResponseWriter, _ *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":2,"completion_tokens":1}}`)
	}
	env := startOutcomeGateway(t, func() time.Time { return fixed }, upstream, func(cfg *gateway.Config) {
		cfg.Client = &http.Client{Timeout: 50 * time.Millisecond}
	})
	resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m"}`)
	close(release)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	outcomes := collectOutcomes(t, env.gw, fixed)
	if len(outcomes) != 1 || outcomes[0].TimeoutCount != 1 || outcomes[0].HTTP5xxCount != 0 {
		t.Fatalf("timeout outcome = %+v, want one timeout", outcomes)
	}
}

func TestGatewayOutcomesBrokenStream(t *testing.T) {
	fixed := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	upstream := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n")
	}
	env := startOutcomeGateway(t, func() time.Time { return fixed }, upstream, nil)
	resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m","stream":true}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (headers already sent)", resp.StatusCode)
	}
	outcomes := collectOutcomes(t, env.gw, fixed)
	if len(outcomes) != 1 || outcomes[0].BrokenCount != 1 || outcomes[0].OKCount != 0 {
		t.Fatalf("broken outcome = %+v, want one broken", outcomes)
	}
}

// TestGatewayOutcomesStreamReadErrorAfterUsageStillMeters pins the B5-03
// security-review MEDIUM fix: a stream that delivers a complete usage chunk
// and then ends with a non-EOF read error (e.g. upstream reset) MUST still
// meter the parsed tokens (the usage chunk is the authoritative statement)
// and MUST NOT sticky-flag the session; the outcome is broken (the stream
// ended abnormally) while metering succeeded.
func TestGatewayOutcomesStreamReadErrorAfterUsageStillMeters(t *testing.T) {
	fixed := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	upstream := func(w http.ResponseWriter, _ *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("upstream ResponseWriter is not a Hijacker")
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			t.Errorf("Hijack: %v", err)
			return
		}
		_, _ = fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
		payload := "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n" +
			"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":4}}\n\n"
		_, _ = fmt.Fprintf(buf, "%x\r\n%s\r\n", len(payload), payload)
		_ = buf.Flush()
		// Close WITHOUT the terminating zero-length chunk: the gateway's
		// next body read fails with a non-EOF error after the usage line.
		_ = conn.Close()
	}
	env := startOutcomeGateway(t, func() time.Time { return fixed }, upstream, nil)
	resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m","stream":true}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (stream headers already sent)", resp.StatusCode)
	}
	batches := env.sink.snapshot()
	if len(batches) != 1 {
		t.Fatalf("usage batches after early stream end with a parsed usage chunk = %d, want 1", len(batches))
	}
	b := batches[0]
	if b.TokensIn != 9 || b.TokensOut != 4 || !b.Streaming {
		t.Fatalf("metered batch = %+v, want tokens 9/4 streaming=true", b)
	}
	outcomes := collectOutcomes(t, env.gw, fixed)
	if len(outcomes) != 1 || outcomes[0].BrokenCount != 1 || outcomes[0].OKCount != 0 {
		t.Fatalf("broken-stream outcome = %+v, want one broken (metered but stream aborted)", outcomes)
	}
	// The session was NOT sticky-flagged: a second request succeeds and
	// meters again.
	resp, _ = env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m","stream":true}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second request status = %d, want 200 (usage was metered, no metering-failure flag)", resp.StatusCode)
	}
	if n := len(env.sink.snapshot()); n != 2 {
		t.Fatalf("usage batches after second request = %d, want 2", n)
	}
}

// TestGatewayOutcomesStreamEmitFailureIsBroken pins the symmetric
// classification of a streaming metering emit failure: the parsed usage
// could not be stored, so the scope is sticky-flagged (fail closed — the
// next request is 429 CAP_REACHED) and the outcome is broken (not ok).
func TestGatewayOutcomesStreamEmitFailureIsBroken(t *testing.T) {
	fixed := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	upstream := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}]}\n\n")
		_, _ = io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":4}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}
	env := startOutcomeGateway(t, func() time.Time { return fixed }, upstream, nil)
	env.sink.err = errors.New("control channel down")
	resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m","stream":true}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (stream headers already sent)", resp.StatusCode)
	}
	outcomes := collectOutcomes(t, env.gw, fixed)
	if len(outcomes) != 1 || outcomes[0].BrokenCount != 1 || outcomes[0].OKCount != 0 {
		t.Fatalf("stream emit-failure outcome = %+v, want one broken", outcomes)
	}
	resp, raw := env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m","stream":true}`)
	if resp.StatusCode != http.StatusTooManyRequests || decodeErrorCode(t, raw) != apierr.CodeCapReached {
		t.Fatalf("follow-up request status=%d body=%s, want 429 CAP_REACHED (sticky metering failure)", resp.StatusCode, raw)
	}
	// The refused 429 request itself emits no outcome sample.
	if outcomes := collectOutcomes(t, env.gw, fixed); len(outcomes) != 0 {
		t.Fatalf("sticky-metering 429 produced outcomes: %+v", outcomes)
	}
}

func TestGatewayOutcomesClientGoneUpstreamFinishedIsOK(t *testing.T) {
	fixed := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	started := make(chan struct{})
	upstream := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"first\"}}]}\n\n")
		flusher.Flush()
		close(started)
		time.Sleep(150 * time.Millisecond)
		_, _ = io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":4}}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}
	env := startOutcomeGateway(t, func() time.Time { return fixed }, upstream, nil)
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, env.base+"/v1/chat/completions",
		strings.NewReader(`{"model":"m","messages":[],"stream":true}`))
	req.Header.Set("Authorization", "Bearer "+poolKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := env.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_, _ = resp.Body.Read(buf)
	cancel()
	_ = resp.Body.Close()
	<-started
	deadline := time.Now().Add(3 * time.Second)
	for len(env.sink.snapshot()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("usage batch not emitted after client disconnect")
		}
		time.Sleep(10 * time.Millisecond)
	}
	outcomes := collectOutcomes(t, env.gw, fixed)
	if len(outcomes) != 1 || outcomes[0].OKCount != 1 || outcomes[0].BrokenCount != 0 {
		t.Fatalf("client-gone outcome = %+v, want one ok", outcomes)
	}
}

func TestGatewayOutcomesTooBusy(t *testing.T) {
	fixed := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	upstream := func(w http.ResponseWriter, _ *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":2,"completion_tokens":1}}`)
	}
	env := startOutcomeGateway(t, func() time.Time { return fixed }, upstream, func(cfg *gateway.Config) {
		cfg.MaxInflightPerLease = 1
	})
	firstDone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, env.base+"/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
		req.Header.Set("Authorization", "Bearer "+poolKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := env.client.Do(req)
		if err != nil {
			firstDone <- 0
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		firstDone <- resp.StatusCode
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first request never reached upstream")
	}
	resp, raw := env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m"}`)
	if resp.StatusCode != http.StatusTooManyRequests || decodeErrorCode(t, raw) != apierr.CodeRateLimited {
		t.Fatalf("second status = %d body = %s, want 429 RATE_LIMITED", resp.StatusCode, raw)
	}
	close(release)
	if code := <-firstDone; code != http.StatusOK {
		t.Fatalf("first status = %d, want 200", code)
	}
	outcomes := collectOutcomes(t, env.gw, fixed)
	if len(outcomes) != 1 || outcomes[0].TooBusyCount != 1 || outcomes[0].OKCount != 1 {
		t.Fatalf("too_busy outcome = %+v, want ok=1 too_busy=1", outcomes)
	}
}

func TestGatewayOutcomesIgnoreRejectedAndInvalidRequests(t *testing.T) {
	fixed := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	upstream := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("mode") == "400" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":2,"completion_tokens":1}}`)
	}
	env := startOutcomeGateway(t, func() time.Time { return fixed }, upstream, nil)

	// Upstream 4xx and invalid request bodies are not counted.
	if resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions?mode=400", poolKey, `{"model":"m"}`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("upstream 400 status = %d", resp.StatusCode)
	}
	if resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{not json`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid body status = %d", resp.StatusCode)
	}
	// Authentication, path, method and draining checks all run before
	// outcome accounting.
	if resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions", "qls_wrong", `{"model":"m"}`); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad key status = %d", resp.StatusCode)
	}
	if resp, _ := env.request(t, http.MethodPost, "/v1/admin", poolKey, `{"model":"m"}`); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("bad path status = %d", resp.StatusCode)
	}
	if resp, _ := env.request(t, http.MethodGet, "/v1/chat/completions", poolKey, ""); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("bad method status = %d", resp.StatusCode)
	}
	env.gw.SetDraining(true)
	if resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m"}`); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("draining status = %d", resp.StatusCode)
	}
	env.gw.SetDraining(false)
	// A throttled pool binding is refused before outcome accounting.
	if err := env.gw.SetPoolDeployment("pd_out", env.upstream, "", []gateway.PoolBinding{
		{KeyHash: keyHash(poolKey), ContractID: "ct_out", SessionID: "ss_out", ExpiresAt: fixed.Add(2 * time.Hour), Throttled: true},
	}); err != nil {
		t.Fatal(err)
	}
	if resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m"}`); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("throttled status = %d", resp.StatusCode)
	}

	if outcomes := collectOutcomes(t, env.gw, fixed); len(outcomes) != 0 {
		t.Fatalf("rejected/invalid requests produced outcomes: %+v", outcomes)
	}
}

type outcomeRecordingSink struct {
	mu      sync.Mutex
	calls   []gateway.RequestOutcomeBatch
	failN   int
	success chan gateway.RequestOutcomeBatch
}

func (s *outcomeRecordingSink) ReportRequestOutcomes(_ context.Context, batch gateway.RequestOutcomeBatch) error {
	s.mu.Lock()
	s.calls = append(s.calls, batch)
	if s.failN > 0 {
		s.failN--
		s.mu.Unlock()
		return errors.New("control channel offline")
	}
	s.mu.Unlock()
	select {
	case s.success <- batch:
	default:
	}
	return nil
}

func (s *outcomeRecordingSink) snapshot() []gateway.RequestOutcomeBatch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]gateway.RequestOutcomeBatch(nil), s.calls...)
}

func TestRequestOutcomeQueueRetryKeepsBatchIDAndDropsOldest(t *testing.T) {
	q := &gateway.RequestOutcomeQueue{}
	first := gateway.RequestOutcomeBatch{BatchID: "ro_1", DeploymentID: "pd_out", OKCount: 1}
	q.Enqueue(first)
	sink := &outcomeRecordingSink{failN: 1, success: make(chan gateway.RequestOutcomeBatch, 4)}
	if err := q.Drain(context.Background(), sink); err == nil {
		t.Fatal("first drain succeeded despite offline sink")
	}
	if q.Len() != 1 {
		t.Fatalf("queue len after failed drain = %d, want 1", q.Len())
	}
	if err := q.Drain(context.Background(), sink); err != nil {
		t.Fatalf("second drain: %v", err)
	}
	if q.Len() != 0 {
		t.Fatalf("queue len after successful drain = %d, want 0", q.Len())
	}
	calls := sink.snapshot()
	if len(calls) != 2 || calls[0].BatchID != "ro_1" || calls[1].BatchID != "ro_1" {
		t.Fatalf("retry calls = %+v, want same batch_id twice", calls)
	}

	// At most 60 batches are kept; the oldest are dropped and counted.
	var many []gateway.RequestOutcomeBatch
	for i := 1; i <= 65; i++ {
		many = append(many, gateway.RequestOutcomeBatch{BatchID: "ro_" + strconv.Itoa(i), DeploymentID: "pd_out", OKCount: 1})
	}
	dropped := q.Enqueue(many...)
	if dropped != 5 || q.Len() != 60 {
		t.Fatalf("enqueue 65: dropped=%d len=%d, want dropped=5 len=60", dropped, q.Len())
	}
	sink2 := &outcomeRecordingSink{success: make(chan gateway.RequestOutcomeBatch, 64)}
	if err := q.Drain(context.Background(), sink2); err != nil {
		t.Fatalf("drain capped queue: %v", err)
	}
	calls = sink2.snapshot()
	if len(calls) != 60 || calls[0].BatchID != "ro_6" || calls[59].BatchID != "ro_65" {
		t.Fatalf("capped drain = %d calls first=%q last=%q, want ro_6..ro_65", len(calls), calls[0].BatchID, calls[len(calls)-1].BatchID)
	}
}

func TestRequestOutcomeQueueDrainStopsAtFirstFailureKeepsOrder(t *testing.T) {
	q := &gateway.RequestOutcomeQueue{}
	b1 := gateway.RequestOutcomeBatch{BatchID: "ro_1", DeploymentID: "pd_out", OKCount: 1}
	b2 := gateway.RequestOutcomeBatch{BatchID: "ro_2", DeploymentID: "pd_out", OKCount: 2}
	b3 := gateway.RequestOutcomeBatch{BatchID: "ro_3", DeploymentID: "pd_out", OKCount: 3}
	q.Enqueue(b1, b2, b3)
	sink := &outcomeRecordingSink{failN: 0, success: make(chan gateway.RequestOutcomeBatch, 4)}
	// Fail on the second call only.
	sink.failN = 0
	failingSink := &selectiveOutcomeSink{failID: "ro_2", calls: sink}
	if err := q.Drain(context.Background(), failingSink); err == nil {
		t.Fatal("drain succeeded despite failing second batch")
	}
	if q.Len() != 2 {
		t.Fatalf("queue len after mid-drain failure = %d, want 2 (b2, b3 remain)", q.Len())
	}
	if got := failingSink.ids(); len(got) != 2 || got[0] != "ro_1" || got[1] != "ro_2" {
		t.Fatalf("first drain calls = %v, want ro_1 then ro_2", got)
	}
	// Retry continues from the head (ro_2) in order with the same batch ids.
	failingSink.failID = ""
	if err := q.Drain(context.Background(), failingSink); err != nil {
		t.Fatalf("second drain: %v", err)
	}
	if q.Len() != 0 {
		t.Fatalf("queue len after successful drain = %d, want 0", q.Len())
	}
	got := failingSink.ids()
	if len(got) != 4 || got[2] != "ro_2" || got[3] != "ro_3" {
		t.Fatalf("drain order = %v, want ro_1,ro_2,ro_2,ro_3", got)
	}
}

type selectiveOutcomeSink struct {
	failID string
	calls  *outcomeRecordingSink
	seen   []string
}

func (s *selectiveOutcomeSink) ReportRequestOutcomes(ctx context.Context, batch gateway.RequestOutcomeBatch) error {
	s.seen = append(s.seen, batch.BatchID)
	if batch.BatchID == s.failID {
		return errors.New("transient failure")
	}
	return s.calls.ReportRequestOutcomes(ctx, batch)
}

func (s *selectiveOutcomeSink) ids() []string {
	return append([]string(nil), s.seen...)
}

func TestGatewayRequestOutcomeReporterRetriesSameBatchID(t *testing.T) {
	base := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	var nowNs atomic.Int64
	nowNs.Store(base.UnixNano())
	now := func() time.Time { return time.Unix(0, nowNs.Load()).UTC() }
	upstream := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":2,"completion_tokens":1}}`)
	}
	env := startOutcomeGateway(t, now, upstream, nil)
	if resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m"}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	nowNs.Store(base.Add(2 * time.Minute).UnixNano())
	sink := &outcomeRecordingSink{failN: 1, success: make(chan gateway.RequestOutcomeBatch, 4)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		env.gw.RunRequestOutcomeReporter(ctx, sink, 5*time.Millisecond, slog.New(slog.NewTextHandler(io.Discard, nil)))
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	select {
	case batch := <-sink.success:
		if batch.BatchID == "" || batch.DeploymentID != "pd_out" || batch.OKCount != 1 {
			t.Fatalf("reported batch = %+v", batch)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("reporter never delivered; calls=%+v", sink.snapshot())
	}
	calls := sink.snapshot()
	if len(calls) != 2 || calls[0].BatchID != calls[1].BatchID {
		t.Fatalf("reporter retry calls = %+v, want the same batch_id retried", calls)
	}
}
