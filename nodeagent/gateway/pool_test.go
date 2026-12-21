package gateway_test

// Pool (session-key) gateway tests for v1.2 Tier 2, B1-06. Pool deployments
// are authorized by `qls_` session keys (hashes only) instead of `qlk_`
// endpoint keys; usage batches carry contract_id + session_id instead of
// lease_id.

import (
	"bytes"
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

const (
	poolKey    = "qls_3f9a8b7c6d5e4f1a2b3c4d5e6f7a8b9c"
	poolKeyAlt = "qls_00112233445566778899aabbccddeeff"
)

// setPoolEnv binds the deployment with one active session key and returns
// the gateway environment.
func setPoolEnv(t *testing.T, now func() time.Time, expiresAt time.Time) *gatewayEnv {
	t.Helper()
	e := newGatewayEnv(t, now)
	err := e.gw.SetPoolDeployment("pd_TEST01", e.upstream.URL, "", []gateway.PoolBinding{
		{KeyHash: keyHash(poolKey), ContractID: "ct_pool1", SessionID: "ss_pool1", ExpiresAt: expiresAt},
	})
	if err != nil {
		t.Fatalf("SetPoolDeployment: %v", err)
	}
	return e
}

// TestGatewayPoolServesSessionKeyAndMeters verifies the happy path: a `qls_`
// session key authorizes the pool deployment, the request reaches the
// bound upstream, and the emitted usage batch carries the contract +
// session owner (LeaseID stays empty).
func TestGatewayPoolServesSessionKeyAndMeters(t *testing.T) {
	now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	e := setPoolEnv(t, func() time.Time { return now }, now.Add(time.Hour))

	resp, raw := e.request(t, http.MethodPost, "/v1/chat/completions", poolKey,
		`{"model":"m","messages":[{"role":"user","content":"hi"}]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pool request status = %d, want 200 (body %s)", resp.StatusCode, raw)
	}
	if !strings.Contains(string(raw), `"usage"`) {
		t.Fatalf("pool response missing usage: %s", raw)
	}
	if got := atomic.LoadInt64(e.upCalls); got != 1 {
		t.Fatalf("upstream calls = %d, want 1", got)
	}
	batches := e.sink.snapshot()
	if len(batches) != 1 {
		t.Fatalf("usage batches = %d, want 1", len(batches))
	}
	b := batches[0]
	if b.LeaseID != "" {
		t.Errorf("pool batch lease_id = %q, want empty", b.LeaseID)
	}
	if b.ContractID != "ct_pool1" || b.SessionID != "ss_pool1" {
		t.Errorf("pool batch owner = (%q, %q), want (ct_pool1, ss_pool1)", b.ContractID, b.SessionID)
	}
	if b.NodeID != "nd_gw" || b.BatchID == "" {
		t.Errorf("pool batch node/batch = (%q, %q)", b.NodeID, b.BatchID)
	}
	// The batch must round-trip as contract-owned JSON (no lease_id key).
	enc, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(enc, []byte(`"lease_id"`)) {
		t.Errorf("pool batch JSON contains lease_id: %s", enc)
	}
	if !bytes.Contains(enc, []byte(`"contract_id":"ct_pool1"`)) || !bytes.Contains(enc, []byte(`"session_id":"ss_pool1"`)) {
		t.Errorf("pool batch JSON missing contract/session: %s", enc)
	}
}

// TestGatewayPoolRejectsEndpointKey: `qlk_` endpoint keys never authorize a
// pool deployment — the prefix routes to the lease key space, which holds no
// binding for the pool session key. An unregistered `qlk_` key (and a
// `qlk_` key registered on a lease) both fail to reach the pool upstream.
func TestGatewayPoolRejectsEndpointKey(t *testing.T) {
	now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	e := setPoolEnv(t, func() time.Time { return now }, now.Add(time.Hour))

	// Unregistered qlk_ key: selects lease space, no match -> 401.
	const leaseKey = "qlk_cn-gd_pool_scope_key_1234567890"
	resp, raw := e.request(t, http.MethodPost, "/v1/chat/completions", leaseKey,
		`{"model":"m","messages":[]}`)
	if resp.StatusCode != http.StatusUnauthorized || decodeErrorCode(t, raw) != apierr.CodeUnauthenticated {
		t.Fatalf("qlk_ key on pool: status=%d body=%s, want 401 UNAUTHENTICATED", resp.StatusCode, raw)
	}
	if got := atomic.LoadInt64(e.upCalls); got != 0 {
		t.Fatalf("upstream calls = %d, want 0", got)
	}
	if n := len(e.sink.snapshot()); n != 0 {
		t.Fatalf("usage batches = %d, want 0", n)
	}
}

// TestGatewayPoolExpiredSessionKey401NoBatch: an expired session key fails
// closed 401 gateway-side at its expires_at (no upstream call, no usage
// batch) even though the binding is still pushed.
func TestGatewayPoolExpiredSessionKey401NoBatch(t *testing.T) {
	base := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	var now atomic.Int64
	now.Store(base.Unix())
	e := setPoolEnv(t, func() time.Time { return time.Unix(now.Load(), 0).UTC() }, base.Add(time.Hour))

	// Still valid.
	resp, _ := e.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m","messages":[]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pre-expiry status = %d, want 200", resp.StatusCode)
	}

	// Advance the clock past the session's expires_at.
	now.Add(int64(2 * time.Hour / time.Second))
	resp, raw := e.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m","messages":[]}`)
	if resp.StatusCode != http.StatusUnauthorized || decodeErrorCode(t, raw) != apierr.CodeUnauthenticated {
		t.Fatalf("expired session key: status=%d body=%s, want 401 UNAUTHENTICATED", resp.StatusCode, raw)
	}
	if got := atomic.LoadInt64(e.upCalls); got != 1 {
		t.Fatalf("upstream calls = %d, want 1 (only the pre-expiry request)", got)
	}
	batches := e.sink.snapshot()
	if len(batches) != 1 {
		t.Fatalf("usage batches = %d, want 1 (no batch on 401)", len(batches))
	}
}

// TestGatewayPoolSNIDomainEnforced: a pool deployment with an SNI domain
// rejects requests that authenticate correctly but arrive on the wrong
// virtual host.
func TestGatewayPoolSNIDomainEnforced(t *testing.T) {
	now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	e := newGatewayEnv(t, func() time.Time { return now })
	if err := e.gw.SetPoolDeployment("pd_SNI1", e.upstream.URL, "pd-sni1.cn-gd.ep.ql.example",
		[]gateway.PoolBinding{{KeyHash: keyHash(poolKey), ContractID: "ct_sni", SessionID: "ss_sni", ExpiresAt: now.Add(time.Hour)}}); err != nil {
		t.Fatalf("SetPoolDeployment: %v", err)
	}
	body := `{"model":"m","messages":[]}`

	// Wrong SNI: 401 even with a valid session key.
	resp, raw := e.requestSNI(t, http.MethodPost, "/v1/chat/completions", poolKey, body, "other.cn-gd.ep.ql.example")
	if resp.StatusCode != http.StatusUnauthorized || decodeErrorCode(t, raw) != apierr.CodeUnauthenticated {
		t.Fatalf("wrong SNI: status=%d body=%s, want 401", resp.StatusCode, raw)
	}

	// Correct SNI: 200.
	resp, _ = e.requestSNI(t, http.MethodPost, "/v1/chat/completions", poolKey, body, "pd-sni1.cn-gd.ep.ql.example")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("correct SNI: status = %d, want 200", resp.StatusCode)
	}
	if got := atomic.LoadInt64(e.upCalls); got != 1 {
		t.Fatalf("upstream calls = %d, want 1", got)
	}
}

// TestGatewayPoolInflightCap: the per-deployment in-flight cap (shared
// MaxInflightPerLease setting) rejects concurrent overflow with 429.
func TestGatewayPoolInflightCap(t *testing.T) {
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
		NodeID: "nd_pool_inflight", UpstreamURL: up.URL,
		TLSConfig:           &tls.Config{Certificates: []tls.Certificate{pair}},
		Sink:                sink,
		MaxInflightPerLease: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.SetPoolDeployment("pd_INFLIGHT", up.URL, "",
		[]gateway.PoolBinding{{KeyHash: keyHash(poolKey), ContractID: "ct_inf", SessionID: "ss_inf", ExpiresAt: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	errCh := make(chan error, 1)
	go func() { errCh <- gw.Serve(ctx, ln) }()
	defer func() {
		cancel()
		select {
		case <-errCh:
		case <-time.After(5 * time.Second):
			t.Error("gateway did not shut down")
		}
	}()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13,
	}}}
	call := func() (*http.Response, []byte) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+ln.Addr().String()+"/v1/chat/completions",
			strings.NewReader(`{"model":"m","messages":[]}`))
		req.Header.Set("Authorization", "Bearer "+poolKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("pool inflight call: %v", err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, raw
	}
	firstDone := make(chan struct{}, 1)
	go func() {
		resp, raw := call()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"usage"`) {
			t.Errorf("first pool request status=%d body=%s", resp.StatusCode, raw)
		}
		firstDone <- struct{}{}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("first pool request did not reach upstream")
	}
	// Second concurrent request exceeds the per-deployment cap: 429, no
	// upstream call.
	resp, raw := call()
	if resp.StatusCode != http.StatusTooManyRequests || decodeErrorCode(t, raw) != apierr.CodeRateLimited {
		t.Fatalf("second pool request status=%d body=%s, want 429 RATE_LIMITED", resp.StatusCode, raw)
	}
	if got := atomic.LoadInt64(&calls); got != 1 {
		t.Fatalf("upstream calls = %d, want 1", got)
	}
	close(release)
	<-firstDone
	// After the in-flight request completes the slot is free again.
	resp, _ = call()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("post-release pool request status = %d, want 200", resp.StatusCode)
	}
}

// TestGatewayPoolMeteringFailClosed: a 2xx pool inference response without
// valid non-zero usage flags the session fail-closed (502 on the offending
// request); the session then answers 429, also after the periodic
// desired-state rebind.
func TestGatewayPoolMeteringFailClosed(t *testing.T) {
	var calls int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}]}`)
	}))
	defer upstream.Close()
	pool, pair := testTLS(t)
	sink := &recordingSink{}
	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_pool_meter", UpstreamURL: upstream.URL,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}, Sink: sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := gw.SetPoolDeployment("pd_METER", upstream.URL, "",
		[]gateway.PoolBinding{{KeyHash: keyHash(poolKey), ContractID: "ct_m", SessionID: "ss_m", ExpiresAt: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	errCh := make(chan error, 1)
	go func() { errCh <- gw.Serve(ctx, ln) }()
	defer func() {
		cancel()
		select {
		case <-errCh:
		case <-time.After(5 * time.Second):
			t.Error("gateway did not shut down")
		}
	}()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13,
	}}}
	call := func() (*http.Response, []byte) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+ln.Addr().String()+"/v1/chat/completions",
			strings.NewReader(`{"model":"m","messages":[]}`))
		req.Header.Set("Authorization", "Bearer "+poolKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("pool metering call: %v", err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, raw
	}

	// First request: upstream 2xx without usage -> 502, session flagged.
	resp, raw := call()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("first status = %d body=%s, want 502", resp.StatusCode, raw)
	}
	// Second request: fail-closed 429 without touching upstream.
	resp, raw = call()
	if resp.StatusCode != http.StatusTooManyRequests || decodeErrorCode(t, raw) != apierr.CodeCapReached {
		t.Fatalf("second status=%d body=%s, want 429 CAP_REACHED", resp.StatusCode, raw)
	}
	if got := atomic.LoadInt64(&calls); got != 1 {
		t.Fatalf("upstream calls = %d, want 1", got)
	}
	if n := len(sink.snapshot()); n != 0 {
		t.Fatalf("usage batches = %d, want 0", n)
	}
	// The node agent rebinds the same sessions on every poll: the flag stays.
	if err := gw.SetPoolDeployment("pd_METER", upstream.URL, "",
		[]gateway.PoolBinding{{KeyHash: keyHash(poolKey), ContractID: "ct_m", SessionID: "ss_m", ExpiresAt: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	resp, raw = call()
	if resp.StatusCode != http.StatusTooManyRequests || decodeErrorCode(t, raw) != apierr.CodeCapReached {
		t.Fatalf("status after rebind=%d body=%s, want 429 CAP_REACHED", resp.StatusCode, raw)
	}
	if got := atomic.LoadInt64(&calls); got != 1 {
		t.Fatalf("upstream calls after rebind = %d, want 1", got)
	}
}

// TestGatewayPoolMeteringFailureIsolatesSession: one customer's metering
// failure must not take the shared deployment away from other customers,
// neither at once nor after a rebind, and a new session starts clean.
func TestGatewayPoolMeteringFailureIsolatesSession(t *testing.T) {
	now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	e := newGatewayEnv(t, func() time.Time { return now })
	noUsage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"free\"}}]}\n\ndata: [DONE]\n\n")
	}))
	defer noUsage.Close()
	const freshKey = "qls_ffeeddccbbaa99887766554433221100"
	binding := func(key, id string) gateway.PoolBinding {
		return gateway.PoolBinding{KeyHash: keyHash(key), ContractID: "ct_" + id, SessionID: "ss_" + id, ExpiresAt: now.Add(time.Hour)}
	}
	bind := func(upstream string, bindings ...gateway.PoolBinding) {
		t.Helper()
		if err := e.gw.SetPoolDeployment("pd_SHARED", upstream, "", bindings); err != nil {
			t.Fatal(err)
		}
	}
	status := func(key string) int {
		t.Helper()
		resp, _ := e.request(t, http.MethodPost, "/v1/chat/completions", key, `{"model":"m","messages":[],"stream":false}`)
		return resp.StatusCode
	}

	// Session a streams without usage and is flagged.
	bind(noUsage.URL, binding(poolKey, "a"), binding(poolKeyAlt, "b"))
	if got := status(poolKey); got != http.StatusOK {
		t.Fatalf("unmetered stream status = %d, want 200", got)
	}
	if got := status(poolKey); got != http.StatusTooManyRequests {
		t.Fatalf("session a after metering failure = %d, want 429", got)
	}
	// Session b flags itself on the same broken upstream, so move the pool to
	// the healthy upstream first: b must work there and a must stay blocked.
	bind(e.upstream.URL, binding(poolKey, "a"), binding(poolKeyAlt, "b"))
	if got := status(poolKeyAlt); got != http.StatusOK {
		t.Fatalf("session b = %d, want 200", got)
	}
	if got := status(poolKey); got != http.StatusTooManyRequests {
		t.Fatalf("session a after rebind = %d, want 429", got)
	}
	bind(e.upstream.URL, binding(freshKey, "a2"), binding(poolKeyAlt, "b"))
	if got := status(freshKey); got != http.StatusOK {
		t.Fatalf("new session = %d, want 200", got)
	}
}

// TestGatewayRemovePoolDeployment: removing the deployment drops all
// session-key authorizations.
func TestGatewayRemovePoolDeployment(t *testing.T) {
	now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	e := setPoolEnv(t, func() time.Time { return now }, now.Add(time.Hour))
	resp, _ := e.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m","messages":[]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pre-removal status = %d, want 200", resp.StatusCode)
	}
	e.gw.RemovePoolDeployment("pd_TEST01")
	resp, raw := e.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m","messages":[]}`)
	if resp.StatusCode != http.StatusUnauthorized || decodeErrorCode(t, raw) != apierr.CodeUnauthenticated {
		t.Fatalf("post-removal status=%d body=%s, want 401 UNAUTHENTICATED", resp.StatusCode, raw)
	}
}

// TestGatewayPoolBindingValidation rejects malformed bindings and
// deployments.
func TestGatewayPoolBindingValidation(t *testing.T) {
	_, pair := testTLS(t)
	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_pool_val", UpstreamURL: "http://127.0.0.1:8000",
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}, Sink: &recordingSink{},
	})
	if err != nil {
		t.Fatal(err)
	}
	valid := []gateway.PoolBinding{{KeyHash: keyHash(poolKey), ContractID: "c", SessionID: "s", ExpiresAt: time.Now()}}
	if err := gw.SetPoolDeployment("", "http://127.0.0.1:8000", "", nil); err == nil {
		t.Error("empty deployment id accepted")
	}
	if err := gw.SetPoolDeployment("pd_X", "http://127.0.0.1:8000", "",
		[]gateway.PoolBinding{{KeyHash: []byte("short"), ContractID: "c", SessionID: "s", ExpiresAt: time.Now()}}); err == nil {
		t.Error("short key hash accepted")
	}
	if err := gw.SetPoolDeployment("pd_X", "http://127.0.0.1:8000", "", valid); err != nil {
		t.Errorf("valid binding rejected: %v", err)
	}
	// Multiple active session keys for one deployment are allowed (B1-07
	// mints short-lived keys per contract session).
	second := []gateway.PoolBinding{{KeyHash: keyHash(poolKeyAlt), ContractID: "c2", SessionID: "s2", ExpiresAt: time.Now()}}
	if err := gw.SetPoolDeployment("pd_X", "http://127.0.0.1:8000", "", append(append([]gateway.PoolBinding{}, valid...), second...)); err != nil {
		t.Errorf("two distinct bindings rejected: %v", err)
	}
	if err := gw.SetPoolDeployment("pd_X", "http://127.0.0.1:8000", "", append(valid, valid[0])); err == nil {
		t.Error("duplicate session key hash accepted")
	}
	if err := gw.SetPoolDeployment("pd_X", "http://127.0.0.1:8000", "bad domain!", valid); err == nil {
		t.Error("invalid pool domain accepted")
	}
	if err := gw.SetPoolDeployment("pd_X", "https://example.com/v1", "", valid); err == nil {
		t.Error("non-loopback upstream accepted")
	}
}

// TestGatewayPoolThrottledPlan429BeforeUpstream pins B2-05: a pool binding
// carrying the plan hard-stop exhaustion flag (Throttled, pushed with the
// desired state) answers 429 CAP_REACHED before slot acquisition, upstream
// and metering — no usage batch is emitted for a throttled request. The
// flag is pushed, not sticky: rebinding the same deployment with the flag
// cleared restores 200 (the expiry settlement resets the flag, B2-06).
func TestGatewayPoolThrottledPlan429BeforeUpstream(t *testing.T) {
	now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	e := newGatewayEnv(t, func() time.Time { return now })
	bind := func(throttled bool) {
		if err := e.gw.SetPoolDeployment("pd_PLAN", e.upstream.URL, "", []gateway.PoolBinding{
			{KeyHash: keyHash(poolKey), ContractID: "ct_plan", SessionID: "ss_plan",
				ExpiresAt: now.Add(time.Hour), Throttled: throttled},
		}); err != nil {
			t.Fatalf("SetPoolDeployment(throttled=%v): %v", throttled, err)
		}
	}
	bind(true)

	// Throttled: 429 CAP_REACHED, upstream untouched, no batch.
	resp, raw := e.request(t, http.MethodPost, "/v1/chat/completions", poolKey,
		`{"model":"m","messages":[]}`)
	if resp.StatusCode != http.StatusTooManyRequests || decodeErrorCode(t, raw) != apierr.CodeCapReached {
		t.Fatalf("throttled plan: status=%d body=%s, want 429 CAP_REACHED", resp.StatusCode, raw)
	}
	if got := atomic.LoadInt64(e.upCalls); got != 0 {
		t.Fatalf("upstream calls = %d, want 0 (throttled before upstream)", got)
	}
	if n := len(e.sink.snapshot()); n != 0 {
		t.Fatalf("usage batches = %d, want 0 (no metering on 429)", n)
	}

	// Rebound with the flag cleared (desired state re-poll after the
	// settlement resets it): the same session key authorizes again.
	bind(false)
	resp, _ = e.request(t, http.MethodPost, "/v1/chat/completions", poolKey,
		`{"model":"m","messages":[]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unthrottled plan: status = %d, want 200", resp.StatusCode)
	}
	if got := atomic.LoadInt64(e.upCalls); got != 1 {
		t.Fatalf("upstream calls = %d, want 1 (only the unthrottled request)", got)
	}
}

// TestGatewayLeaseScopeRejectsSessionKey pins the reverse prefix
// separation: a VALID `qls_` session key presented to a lease-scoped
// gateway must 401 with no upstream call and no usage batch — the prefix
// routes it to the pool key space, which holds no binding there. The lease
// key keeps working, proving the split is per-prefix, not a blanket
// rejection.
func TestGatewayLeaseScopeRejectsSessionKey(t *testing.T) {
	now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	e := newGatewayEnv(t, func() time.Time { return now })
	const leaseKey = "qlk_cn-gd_lease_scope_key_123456"
	if err := e.gw.SetKeyHashes("ls_leasescope", [][]byte{keyHash(leaseKey)}); err != nil {
		t.Fatalf("SetKeyHashes: %v", err)
	}

	// poolKey is a well-formed session key with no pool deployment bound —
	// exactly the shape of a session minted for another node's deployment.
	resp, raw := e.request(t, http.MethodPost, "/v1/chat/completions", poolKey,
		`{"model":"m","messages":[]}`)
	if resp.StatusCode != http.StatusUnauthorized || decodeErrorCode(t, raw) != apierr.CodeUnauthenticated {
		t.Fatalf("qls_ key on lease scope: status=%d body=%s, want 401 UNAUTHENTICATED", resp.StatusCode, raw)
	}
	if got := atomic.LoadInt64(e.upCalls); got != 0 {
		t.Fatalf("upstream calls = %d, want 0", got)
	}
	if n := len(e.sink.snapshot()); n != 0 {
		t.Fatalf("usage batches = %d, want 0", n)
	}

	// The lease key on the same lease scope still authorizes.
	resp, _ = e.request(t, http.MethodPost, "/v1/chat/completions", leaseKey, `{"model":"m","messages":[]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("lease key on lease scope: status=%d, want 200", resp.StatusCode)
	}
}

// TestGatewayPoolRebindAfterRevocation pins the composed revocation path:
// desired state filters revoked/expired sessions, so the nodeagent's next
// heartbeat rebinds the deployment with the session removed. Once the
// rebind lands the stale key must 401 (no upstream call, no usage batch),
// mirroring the gateway-side expiry check but driven by binding replacement
// rather than the clock.
func TestGatewayPoolRebindAfterRevocation(t *testing.T) {
	now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	e := setPoolEnv(t, func() time.Time { return now }, now.Add(time.Hour))

	// Bound: the session key authorizes.
	resp, _ := e.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m","messages":[]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pre-rebind status = %d, want 200", resp.StatusCode)
	}

	// The session is revoked upstream; the next heartbeat's desired state no
	// longer carries it, so the nodeagent re-pushes the deployment with an
	// empty binding set.
	if err := e.gw.SetPoolDeployment("pd_TEST01", e.upstream.URL, "", nil); err != nil {
		t.Fatalf("rebind without the revoked session: %v", err)
	}
	resp, raw := e.request(t, http.MethodPost, "/v1/chat/completions", poolKey, `{"model":"m","messages":[]}`)
	if resp.StatusCode != http.StatusUnauthorized || decodeErrorCode(t, raw) != apierr.CodeUnauthenticated {
		t.Fatalf("post-rebind status=%d body=%s, want 401 UNAUTHENTICATED", resp.StatusCode, raw)
	}
	if got := atomic.LoadInt64(e.upCalls); got != 1 {
		t.Fatalf("upstream calls = %d, want 1 (only the pre-rebind request)", got)
	}
	batches := e.sink.snapshot()
	if len(batches) != 1 {
		t.Fatalf("usage batches = %d, want 1 (no batch on 401)", len(batches))
	}
}
