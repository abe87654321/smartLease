package gateway_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/nodeagent/gateway"
)

func testTLS(t *testing.T) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "gateway-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pool, pair
}

type recordingSink struct {
	mu      sync.Mutex
	batches []gateway.UsageBatch
	err     error
}

func (s *recordingSink) EmitUsageBatch(_ context.Context, batch gateway.UsageBatch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.batches = append(s.batches, batch)
	return nil
}

func (s *recordingSink) snapshot() []gateway.UsageBatch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]gateway.UsageBatch(nil), s.batches...)
}

func keyHash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

type gatewayEnv struct {
	base     string
	client   *http.Client
	gw       *gateway.Gateway
	sink     *recordingSink
	upstream *httptest.Server
	upCalls  *int64
	stop     func()
}

func newGatewayEnv(t *testing.T, now func() time.Time) *gatewayEnv {
	t.Helper()
	pool, pair := testTLS(t)
	var calls int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		if r.Header.Get("Authorization") != "" {
			t.Errorf("gateway leaked Authorization header to upstream: %q", r.Header.Get("Authorization"))
		}
		switch r.URL.Path {
		case "/v1/chat/completions":
			body, _ := io.ReadAll(r.Body)
			if !bytes.Contains(body, []byte(`"messages"`)) {
				t.Errorf("upstream request body = %s", body)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"chatcmpl-up","object":"chat.completion","model":"DeepSeek-V4.1-Flash","choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":12,"completion_tokens":7,"total_tokens":19,"prompt_tokens_details":{"cached_tokens":3}}}`)
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"DeepSeek-V4.1-Flash"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(upstream.Close)

	sink := &recordingSink{}
	gw, err := gateway.New(gateway.Config{
		NodeID:      "nd_gw",
		UpstreamURL: upstream.URL,
		TLSConfig:   &tls.Config{Certificates: []tls.Certificate{pair}},
		Sink:        sink,
		Now:         now,
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatalf("gateway.Listen: %v", err)
	}
	if host, _, err := net.SplitHostPort(ln.Addr().String()); err != nil || host != "127.0.0.1" {
		t.Fatalf("gateway listener addr = %q, want 127.0.0.1 loopback", ln.Addr())
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- gw.Serve(ctx, ln) }()
	stop := func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("gateway.Serve returned %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("gateway did not shut down")
		}
	}
	t.Cleanup(stop)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: pool, MinVersion: tls.VersionTLS13,
	}}}
	return &gatewayEnv{
		base: "https://" + ln.Addr().String(), client: client, gw: gw,
		sink: sink, upstream: upstream, upCalls: &calls, stop: stop,
	}
}

func (e *gatewayEnv) request(t *testing.T, method, path, token, body string) (*http.Response, []byte) {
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

// requestSNI is like request but controls the TLS ServerName sent in the
// ClientHello (per-lease virtual host / SNI routing). Server certificate
// verification is skipped: the tests exercise SNI selection, not PKI.
func (e *gatewayEnv) requestSNI(t *testing.T, method, path, token, body, serverName string) (*http.Response, []byte) {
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
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, ServerName: serverName, MinVersion: tls.VersionTLS12,
	}}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s (sni=%s): %v", method, path, serverName, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, raw
}

func decodeErrorCode(t *testing.T, body []byte) apierr.Code {
	t.Helper()
	var env apierr.Response
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode error response: %v (%s)", err, body)
	}
	return env.Error.Code
}

func TestGatewayRequiresValidAPIKeyAndMetersUsage(t *testing.T) {
	nowCalls := int64(0)
	base := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	env := newGatewayEnv(t, func() time.Time {
		n := atomic.AddInt64(&nowCalls, 1)
		return base.Add(time.Duration(n) * time.Second)
	})
	const token = "qlk_cn-gd_valid_endpoint_key_123456"
	if err := env.gw.SetKeyHashes("ls_1", [][]byte{keyHash(token)}); err != nil {
		t.Fatalf("SetKeyHashes: %v", err)
	}

	// Missing and wrong keys are rejected without touching upstream or sink.
	for _, bad := range []string{"", "qlk_cn-gd_wrong_key"} {
		resp, body := env.request(t, http.MethodPost, "/v1/chat/completions", bad, `{"model":"x","messages":[{"role":"user","content":"hi"}]}`)
		if resp.StatusCode != http.StatusUnauthorized || decodeErrorCode(t, body) != apierr.CodeUnauthenticated {
			t.Fatalf("bad key %q status=%d body=%s, want 401 UNAUTHENTICATED", bad, resp.StatusCode, body)
		}
	}
	if atomic.LoadInt64(env.upCalls) != 0 || len(env.sink.snapshot()) != 0 {
		t.Fatalf("bad key reached upstream/sink: calls=%d batches=%d", atomic.LoadInt64(env.upCalls), len(env.sink.snapshot()))
	}

	// Valid key proxies the request and emits one usage batch from upstream usage.
	resp, body := env.request(t, http.MethodPost, "/v1/chat/completions?trace=1", token,
		`{"model":"DeepSeek-V4.1-Flash","messages":[{"role":"user","content":"hi"}]}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"chatcmpl-up"`) {
		t.Fatalf("valid request status=%d body=%s", resp.StatusCode, body)
	}
	if got := atomic.LoadInt64(env.upCalls); got != 1 {
		t.Fatalf("upstream calls = %d, want 1", got)
	}
	batches := env.sink.snapshot()
	if len(batches) != 1 {
		t.Fatalf("usage batches = %+v, want 1", batches)
	}
	b := batches[0]
	if b.NodeID != "nd_gw" || b.LeaseID != "ls_1" || b.BatchID == "" ||
		b.TokensIn != 12 || b.TokensOut != 7 || b.TokensCache != 3 {
		t.Fatalf("usage batch = %+v", b)
	}
	if b.WindowStart.IsZero() || b.WindowEnd.IsZero() || b.WindowEnd.Before(b.WindowStart) {
		t.Fatalf("usage batch window = %v..%v", b.WindowStart, b.WindowEnd)
	}

	// Non-usage endpoints pass through without emitting a batch.
	resp, body = env.request(t, http.MethodGet, "/v1/models", token, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "DeepSeek-V4.1-Flash") {
		t.Fatalf("models status=%d body=%s", resp.StatusCode, body)
	}
	if len(env.sink.snapshot()) != 1 {
		t.Fatalf("non-usage response emitted batch: %+v", env.sink.snapshot())
	}
}

func TestGatewayThrottleReturns429CapReached(t *testing.T) {
	env := newGatewayEnv(t, nil)
	const token = "qlk_cn-gd_throttle_key_1234567890"
	if err := env.gw.SetKeyHashes("ls_1", [][]byte{keyHash(token)}); err != nil {
		t.Fatal(err)
	}
	env.gw.SetThrottled("ls_1", true)
	resp, body := env.request(t, http.MethodPost, "/v1/chat/completions", token,
		`{"model":"x","messages":[{"role":"user","content":"hi"}]}`)
	if resp.StatusCode != http.StatusTooManyRequests || decodeErrorCode(t, body) != apierr.CodeCapReached {
		t.Fatalf("throttled status=%d body=%s, want 429 CAP_REACHED", resp.StatusCode, body)
	}
	if atomic.LoadInt64(env.upCalls) != 0 || len(env.sink.snapshot()) != 0 {
		t.Fatalf("throttled request reached upstream/sink")
	}
	env.gw.SetThrottled("ls_1", false)
	resp, body = env.request(t, http.MethodPost, "/v1/chat/completions", token,
		`{"model":"x","messages":[{"role":"user","content":"hi"}]}`)
	if resp.StatusCode != http.StatusOK || len(env.sink.snapshot()) != 1 {
		t.Fatalf("unthrottled status=%d batches=%d body=%s", resp.StatusCode, len(env.sink.snapshot()), body)
	}
}

// TestGatewaySuspendedLeaseReturns503 (v1.2 C-1, DESIGN.md §4.3): while a
// lease is suspended the gateway rejects every request with 503
// LEASE_SUSPENDED before any throttling, upstream call or usage metering, and
// suspension wins over throttling. Clearing the suspension restores service.
func TestGatewaySuspendedLeaseReturns503(t *testing.T) {
	env := newGatewayEnv(t, nil)
	const token = "qlk_cn-gd_suspended_key_123456"
	if err := env.gw.SetKeyHashes("ls_1", [][]byte{keyHash(token)}); err != nil {
		t.Fatal(err)
	}
	env.gw.SetSuspended("ls_1", true)
	resp, body := env.request(t, http.MethodPost, "/v1/chat/completions", token,
		`{"model":"x","messages":[{"role":"user","content":"hi"}]}`)
	if resp.StatusCode != http.StatusServiceUnavailable || decodeErrorCode(t, body) != apierr.CodeLeaseSuspended {
		t.Fatalf("suspended status=%d body=%s, want 503 LEASE_SUSPENDED", resp.StatusCode, body)
	}
	if atomic.LoadInt64(env.upCalls) != 0 || len(env.sink.snapshot()) != 0 {
		t.Fatalf("suspended request reached upstream/sink: calls=%d batches=%d",
			atomic.LoadInt64(env.upCalls), len(env.sink.snapshot()))
	}

	// Suspension wins over throttling: same 503, not 429.
	env.gw.SetThrottled("ls_1", true)
	resp, body = env.request(t, http.MethodPost, "/v1/chat/completions", token,
		`{"model":"x","messages":[{"role":"user","content":"hi"}]}`)
	if resp.StatusCode != http.StatusServiceUnavailable || decodeErrorCode(t, body) != apierr.CodeLeaseSuspended {
		t.Fatalf("suspended+throttled status=%d body=%s, want 503 LEASE_SUSPENDED", resp.StatusCode, body)
	}

	// Resume clears the 503; the (still throttled) lease then throttles.
	env.gw.SetSuspended("ls_1", false)
	resp, body = env.request(t, http.MethodPost, "/v1/chat/completions", token,
		`{"model":"x","messages":[{"role":"user","content":"hi"}]}`)
	if resp.StatusCode != http.StatusTooManyRequests || decodeErrorCode(t, body) != apierr.CodeCapReached {
		t.Fatalf("resumed+throttled status=%d body=%s, want 429 CAP_REACHED", resp.StatusCode, body)
	}
	if atomic.LoadInt64(env.upCalls) != 0 || len(env.sink.snapshot()) != 0 {
		t.Fatalf("throttled request reached upstream/sink")
	}

	// Fully restored: 200 and exactly one usage batch.
	env.gw.SetThrottled("ls_1", false)
	resp, body = env.request(t, http.MethodPost, "/v1/chat/completions", token,
		`{"model":"DeepSeek-V4.1-Flash","messages":[{"role":"user","content":"hi"}]}`)
	if resp.StatusCode != http.StatusOK || len(env.sink.snapshot()) != 1 {
		t.Fatalf("resumed status=%d batches=%d body=%s", resp.StatusCode, len(env.sink.snapshot()), body)
	}
}

// TestGatewaySuspendedLeasePerLeaseSNI (v1.2 C-1 + per-lease virtual hosts):
// a suspended lease answers 503 LEASE_SUSPENDED only to its own key over its
// own SNI virtual host. The same key presented over another lease's virtual
// host is 401 UNAUTHENTICATED (a lease A key can never be used over lease B's
// host, and a suspended lease's 503 is never revealed through a foreign
// virtual host), suspension never reaches the upstream or the usage sink, and
// the other lease keeps serving over its own SNI.
func TestGatewaySuspendedLeasePerLeaseSNI(t *testing.T) {
	env := newGatewayEnv(t, nil)
	const keyA = "qlk_cn-gd_sni_a_key_1234567890"
	const keyB = "qlk_cn-gd_sni_b_key_1234567890"
	const body = `{"model":"x","messages":[{"role":"user","content":"hi"}]}`
	const domainA = "ls-a.cn-gd.ep.ql.example"
	const domainB = "ls-b.cn-gd.ep.ql.example"
	if err := env.gw.SetLease("ls_a", [][]byte{keyHash(keyA)}, env.upstream.URL); err != nil {
		t.Fatal(err)
	}
	if err := env.gw.SetLease("ls_b", [][]byte{keyHash(keyB)}, env.upstream.URL); err != nil {
		t.Fatal(err)
	}
	if err := env.gw.SetLeaseDomain("ls_a", domainA); err != nil {
		t.Fatal(err)
	}
	if err := env.gw.SetLeaseDomain("ls_b", domainB); err != nil {
		t.Fatal(err)
	}
	env.gw.SetSuspended("ls_a", true)

	// Correct key + correct SNI over the suspended lease: 503 LEASE_SUSPENDED.
	resp, respBody := env.requestSNI(t, http.MethodPost, "/v1/chat/completions", keyA, body, domainA)
	if resp.StatusCode != http.StatusServiceUnavailable || decodeErrorCode(t, respBody) != apierr.CodeLeaseSuspended {
		t.Fatalf("suspended correct SNI status=%d body=%s, want 503 LEASE_SUSPENDED", resp.StatusCode, respBody)
	}
	// Correct key over the OTHER lease's virtual host: 401, not 503.
	resp, respBody = env.requestSNI(t, http.MethodPost, "/v1/chat/completions", keyA, body, domainB)
	if resp.StatusCode != http.StatusUnauthorized || decodeErrorCode(t, respBody) != apierr.CodeUnauthenticated {
		t.Fatalf("suspended wrong SNI status=%d body=%s, want 401 UNAUTHENTICATED", resp.StatusCode, respBody)
	}
	// Correct key with a non-matching SNI: 401.
	resp, respBody = env.requestSNI(t, http.MethodPost, "/v1/chat/completions", keyA, body, "other.example")
	if resp.StatusCode != http.StatusUnauthorized || decodeErrorCode(t, respBody) != apierr.CodeUnauthenticated {
		t.Fatalf("suspended unmatched SNI status=%d body=%s, want 401 UNAUTHENTICATED", resp.StatusCode, respBody)
	}
	if got := atomic.LoadInt64(env.upCalls); got != 0 || len(env.sink.snapshot()) != 0 {
		t.Fatalf("suspended requests reached upstream/sink: calls=%d batches=%d", got, len(env.sink.snapshot()))
	}

	// Lease B is unaffected by A's suspension: 200 over its own SNI, and its
	// usage batch is the only one.
	resp, respBody = env.requestSNI(t, http.MethodPost, "/v1/chat/completions", keyB, body, domainB)
	if resp.StatusCode != http.StatusOK || len(env.sink.snapshot()) != 1 {
		t.Fatalf("lease B status=%d batches=%d body=%s, want 200 + 1 batch", resp.StatusCode, len(env.sink.snapshot()), respBody)
	}
	for _, b := range env.sink.snapshot() {
		if b.LeaseID != "ls_b" {
			t.Fatalf("usage batch lease = %q, want ls_b: %+v", b.LeaseID, b)
		}
	}

	// Resume: A serves over its own SNI again.
	env.gw.SetSuspended("ls_a", false)
	resp, respBody = env.requestSNI(t, http.MethodPost, "/v1/chat/completions", keyA, body, domainA)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resumed A status=%d body=%s, want 200", resp.StatusCode, respBody)
	}
}

func TestGatewayKeyRotationRevocationAndHashedOnly(t *testing.T) {
	env := newGatewayEnv(t, nil)
	const oldToken = "qlk_cn-gd_old_key_1234567890"
	const newToken = "qlk_cn-gd_new_key_1234567890"
	const otherToken = "qlk_cn-gd_other_lease_key_123456"
	body := `{"model":"x","messages":[{"role":"user","content":"hi"}]}`

	if err := env.gw.SetKeyHashes("ls_1", [][]byte{keyHash(oldToken)}); err != nil {
		t.Fatal(err)
	}
	// Plaintext token bytes are not accepted as a key hash.
	if err := env.gw.SetKeyHashes("ls_plain", [][]byte{[]byte(oldToken)}); err == nil {
		t.Fatal("SetKeyHashes accepted a non-32-byte hash")
	}
	if err := env.gw.SetKeyHashes("ls_dup", [][]byte{keyHash(oldToken)}); err == nil {
		t.Fatal("SetKeyHashes accepted a hash already bound to another lease")
	}
	if err := env.gw.SetKeyHashes("ls_default2", [][]byte{keyHash("qlk_cn-gd_second_default_key_1234")}); err == nil {
		t.Fatal("default upstream allowed more than one lease; use SetLease required")
	}
	if err := env.gw.SetLease("ls_other", [][]byte{keyHash(otherToken)}, env.upstream.URL); err != nil {
		t.Fatal(err)
	}
	env.gw.SetThrottled("ls_other", true)

	resp, _ := env.request(t, http.MethodPost, "/v1/chat/completions", oldToken, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("old key status=%d", resp.StatusCode)
	}
	// Throttling another lease does not affect ls_1.
	resp, _ = env.request(t, http.MethodPost, "/v1/chat/completions", oldToken, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("other lease throttle affected ls_1: status=%d", resp.StatusCode)
	}
	resp, _ = env.request(t, http.MethodPost, "/v1/chat/completions", otherToken, body)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("throttled other lease status=%d, want 429", resp.StatusCode)
	}

	// Rotation replaces the active hash set: old dies, new works.
	if err := env.gw.SetKeyHashes("ls_1", [][]byte{keyHash(newToken)}); err != nil {
		t.Fatal(err)
	}
	resp, _ = env.request(t, http.MethodPost, "/v1/chat/completions", oldToken, body)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("rotated old key status=%d, want 401", resp.StatusCode)
	}
	resp, _ = env.request(t, http.MethodPost, "/v1/chat/completions", newToken, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("new key status=%d, want 200", resp.StatusCode)
	}
	// Revocation (empty set) rejects immediately.
	if err := env.gw.SetKeyHashes("ls_1", nil); err != nil {
		t.Fatal(err)
	}
	resp, _ = env.request(t, http.MethodPost, "/v1/chat/completions", newToken, body)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked key status=%d, want 401", resp.StatusCode)
	}
	// RemoveLease clears keys and throttle state; the default upstream can be
	// bound again afterwards.
	env.gw.RemoveLease("ls_1")
	if err := env.gw.SetKeyHashes("ls_1", [][]byte{keyHash(newToken)}); err != nil {
		t.Fatalf("SetKeyHashes after RemoveLease: %v", err)
	}
	resp, _ = env.request(t, http.MethodPost, "/v1/chat/completions", newToken, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("re-bound key status=%d, want 200", resp.StatusCode)
	}
	// Batches carry the lease matching the key.
	env.gw.SetThrottled("ls_other", false)
	resp, _ = env.request(t, http.MethodPost, "/v1/chat/completions", otherToken, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("other lease status=%d", resp.StatusCode)
	}
	var sawOther bool
	for _, b := range env.sink.snapshot() {
		if b.LeaseID == "ls_other" {
			sawOther = true
		}
	}
	if !sawOther {
		t.Fatalf("usage batches missing ls_other: %+v", env.sink.snapshot())
	}
}

func TestGatewayConfigValidationTLSAndSinkFailure(t *testing.T) {
	_, pair := testTLS(t)
	valid := gateway.Config{
		NodeID:      "nd_gw",
		UpstreamURL: "http://127.0.0.1:8000",
		TLSConfig:   &tls.Config{Certificates: []tls.Certificate{pair}},
		Sink:        &recordingSink{},
	}
	if _, err := gateway.New(valid); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	tests := []struct {
		name   string
		mutate func(*gateway.Config)
	}{
		{"missing node id", func(c *gateway.Config) { c.NodeID = "" }},
		{"missing upstream", func(c *gateway.Config) { c.UpstreamURL = "" }},
		{"non-loopback upstream", func(c *gateway.Config) { c.UpstreamURL = "http://example.com:8000" }},
		{"bad upstream scheme", func(c *gateway.Config) { c.UpstreamURL = "ftp://127.0.0.1:8000" }},
		{"missing tls", func(c *gateway.Config) { c.TLSConfig = nil }},
		{"tls without cert", func(c *gateway.Config) { c.TLSConfig = &tls.Config{} }},
		{"missing sink", func(c *gateway.Config) { c.Sink = nil }},
		{"non-loopback listen", func(c *gateway.Config) { c.ListenAddr = "0.0.0.0:0" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := valid
			tt.mutate(&cfg)
			if _, err := gateway.New(cfg); err == nil {
				t.Fatal("New accepted invalid config")
			}
		})
	}

	// Gateway listener is TLS-only: a plaintext HTTP request fails.
	pool, pair2 := testTLS(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	}))
	defer upstream.Close()
	sink := &recordingSink{}
	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_gw", UpstreamURL: upstream.URL,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair2}}, Sink: sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- gw.Serve(ctx, ln) }()
	defer func() {
		cancel()
		<-errCh
	}()
	plain := &http.Client{Timeout: 2 * time.Second}
	if resp, err := plain.Get("http://" + ln.Addr().String() + "/v1/models"); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode < 400 {
			t.Fatalf("gateway accepted a plaintext HTTP request with status %d", resp.StatusCode)
		}
	}

	// Sink failure after a successful upstream call returns 502 and does not
	// pass the response off as successfully metered.
	const token = "qlk_cn-gd_sink_fail_key_1234567890"
	if err := gw.SetKeyHashes("ls_1", [][]byte{keyHash(token)}); err != nil {
		t.Fatal(err)
	}
	sink.err = errors.New("sink down")
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
	req, _ := http.NewRequest(http.MethodPost, "https://"+ln.Addr().String()+"/v1/chat/completions", strings.NewReader(`{"messages":[]}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("sink failure request: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || decodeErrorCode(t, raw) != apierr.CodeInternal {
		t.Fatalf("sink failure status=%d body=%s, want 502 INTERNAL", resp.StatusCode, raw)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGatewayPerLeaseUpstreamIsolation(t *testing.T) {
	pool, pair := testTLS(t)
	var callsA, callsB int64
	upstreamA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&callsA, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"model-a","usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	}))
	defer upstreamA.Close()
	upstreamB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&callsB, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"model-b","usage":{"prompt_tokens":2,"completion_tokens":2,"total_tokens":4}}`)
	}))
	defer upstreamB.Close()

	sink := &recordingSink{}
	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_multi", UpstreamURL: upstreamA.URL,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}, Sink: sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	const tokenA = "qlk_cn-gd_lease_a_key_1234567890"
	const tokenB = "qlk_cn-gd_lease_b_key_1234567890"
	if err := gw.SetLease("ls_a", [][]byte{keyHash(tokenA)}, upstreamA.URL); err != nil {
		t.Fatal(err)
	}
	if err := gw.SetLease("ls_b", [][]byte{keyHash(tokenB)}, upstreamB.URL); err != nil {
		t.Fatal(err)
	}
	// Same hash cannot be bound to another lease.
	if err := gw.SetLease("ls_dup", [][]byte{keyHash(tokenA)}, upstreamB.URL); err == nil {
		t.Fatal("SetLease accepted hash already bound to another lease")
	}
	if err := gw.SetLease("ls_bad_upstream", [][]byte{keyHash("qlk_cn-gd_bad_up_1234567890")}, "http://example.com"); err == nil {
		t.Fatal("SetLease accepted non-loopback upstream")
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- gw.Serve(ctx, ln) }()
	defer func() { cancel(); <-errCh }()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
	base := "https://" + ln.Addr().String()
	do := func(token string) string {
		req, _ := http.NewRequest(http.MethodPost, base+"/v1/chat/completions", strings.NewReader(`{"messages":[]}`))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request status=%d body=%s", resp.StatusCode, raw)
		}
		return string(raw)
	}
	if body := do(tokenA); !strings.Contains(body, "model-a") {
		t.Fatalf("lease A routed to wrong upstream: %s", body)
	}
	if body := do(tokenB); !strings.Contains(body, "model-b") {
		t.Fatalf("lease B routed to wrong upstream: %s", body)
	}
	if atomic.LoadInt64(&callsA) != 1 || atomic.LoadInt64(&callsB) != 1 {
		t.Fatalf("upstream calls A=%d B=%d, want 1/1", callsA, callsB)
	}
	batches := sink.snapshot()
	if len(batches) != 2 || batches[0].LeaseID != "ls_a" || batches[1].LeaseID != "ls_b" {
		t.Fatalf("batches = %+v, want ls_a then ls_b", batches)
	}
}

func TestGatewayUpstreamErrorsNegativeUsageNonJSONAndOverride(t *testing.T) {
	var upstreamHost string
	var calls int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		if r.Host != upstreamHost {
			t.Errorf("upstream Host = %q, want %q (Host override leaked)", r.Host, upstreamHost)
		}
		switch r.URL.Query().Get("case") {
		case "error":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"upstream boom"}`)
		case "negative":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":-5,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":-2}}}`)
		case "nonjson":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, `hello`)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
		}
	}))
	defer upstream.Close()
	upstreamHost = strings.TrimPrefix(upstream.URL, "http://")

	pool, pair := testTLS(t)
	sink := &recordingSink{}
	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_edge", UpstreamURL: upstream.URL,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}, Sink: sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	const token = "qlk_cn-gd_edge_key_1234567890"
	if err := gw.SetKeyHashes("ls_edge", [][]byte{keyHash(token)}); err != nil {
		t.Fatal(err)
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- gw.Serve(ctx, ln) }()
	defer func() { cancel(); <-errCh }()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
	base := "https://" + ln.Addr().String()
	do := func(method, path, host string) (int, string) {
		req, _ := http.NewRequest(method, base+path, strings.NewReader(`{"messages":[]}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		if host != "" {
			req.Host = host
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(raw)
	}

	// Upstream error status/body pass through, no batch.
	code, body := do(http.MethodPost, "/v1/chat/completions?case=error", "")
	if code != http.StatusInternalServerError || !strings.Contains(body, "upstream boom") || len(sink.snapshot()) != 0 {
		t.Fatalf("upstream error code=%d body=%s batches=%d", code, body, len(sink.snapshot()))
	}
	// Negative usage clamps to zero, still emits a batch with non-negative values.
	code, body = do(http.MethodPost, "/v1/chat/completions?case=negative", "")
	if code != http.StatusOK {
		t.Fatalf("negative usage status=%d body=%s", code, body)
	}
	batches := sink.snapshot()
	if len(batches) != 1 || batches[0].TokensIn != 0 || batches[0].TokensOut != 3 || batches[0].TokensCache != 0 {
		t.Fatalf("negative usage batch = %+v", batches)
	}
	// Non-JSON 2xx on the non-metered /v1/models metadata path passes through without a batch.
	code, body = do(http.MethodGet, "/v1/models?case=nonjson", "")
	if code != http.StatusOK || body != "hello" || len(sink.snapshot()) != 1 {
		t.Fatalf("non-json code=%d body=%q batches=%d", code, body, len(sink.snapshot()))
	}
	// Forged Host header does not change upstream target.
	code, body = do(http.MethodPost, "/v1/chat/completions?case=ok&x=1", "evil.example")
	if code != http.StatusOK || len(sink.snapshot()) != 2 {
		t.Fatalf("forged host code=%d body=%s batches=%d", code, body, len(sink.snapshot()))
	}
	if atomic.LoadInt64(&calls) != 4 {
		t.Fatalf("upstream calls = %d, want 4", calls)
	}
}

func TestGatewayDoesNotFollowUpstreamRedirects(t *testing.T) {
	var secondCalls int64
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&secondCalls, 1)
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	}))
	defer second.Close()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL+"/steal", http.StatusFound)
	}))
	defer upstream.Close()
	pool, pair := testTLS(t)
	sink := &recordingSink{}
	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_redir", UpstreamURL: upstream.URL,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}, Sink: sink,
	})
	if err != nil {
		t.Fatal(err)
	}
	const token = "qlk_cn-gd_redir_key_1234567890"
	if err := gw.SetKeyHashes("ls_redir", [][]byte{keyHash(token)}); err != nil {
		t.Fatal(err)
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- gw.Serve(ctx, ln) }()
	defer func() { cancel(); <-errCh }()
	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, _ := http.NewRequest(http.MethodPost, "https://"+ln.Addr().String()+"/v1/chat/completions", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || atomic.LoadInt64(&secondCalls) != 0 || len(sink.snapshot()) != 0 {
		t.Fatalf("redirect status=%d secondCalls=%d batches=%d body=%s", resp.StatusCode, secondCalls, len(sink.snapshot()), raw)
	}
}

func TestGatewayUsageEmitSurvivesClientCancel(t *testing.T) {
	pool, pair := testTLS(t)
	reqCtx, cancelReq := context.WithCancel(context.Background())
	var sinkCtxErr error
	emitted := make(chan struct{})
	sink := &cancelCheckingSink{done: emitted, check: func(ctx context.Context) {
		sinkCtxErr = ctx.Err()
	}}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		cancelReq() // client disconnected after upstream consumed tokens
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"usage":{"prompt_tokens":4,"completion_tokens":2}}`)),
			Request:    r,
		}, nil
	})}
	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_cancel", UpstreamURL: "http://127.0.0.1:18000",
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}, Sink: sink,
		Client: client,
	})
	if err != nil {
		t.Fatal(err)
	}
	const token = "qlk_cn-gd_cancel_key_1234567890"
	if err := gw.SetKeyHashes("ls_cancel", [][]byte{keyHash(token)}); err != nil {
		t.Fatal(err)
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- gw.Serve(ctx, ln) }()
	defer func() { cancel(); <-errCh }()
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, "https://"+ln.Addr().String()+"/v1/chat/completions", strings.NewReader(`{"messages":[]}`))
	req.Header.Set("Authorization", "Bearer "+token)
	// The gateway's upstream call succeeds and cancels reqCtx before sink emit;
	// the response write may fail because the client context is cancelled, but
	// the batch must still be emitted with a live detached context.
	_, _ = (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}).Do(req)
	select {
	case <-emitted:
	case <-time.After(2 * time.Second):
		t.Fatal("usage batch was not emitted after client cancel")
	}
	batches := sink.batches()
	if len(batches) != 1 || batches[0].LeaseID != "ls_cancel" || batches[0].TokensIn != 4 || batches[0].TokensOut != 2 {
		t.Fatalf("cancel batches = %+v, want one ls_cancel batch", batches)
	}
	if sinkCtxErr != nil {
		t.Fatalf("sink context was cancelled: %v", sinkCtxErr)
	}
}

type cancelCheckingSink struct {
	mu    sync.Mutex
	got   []gateway.UsageBatch
	check func(context.Context)
	done  chan struct{}
	once  sync.Once
}

func (s *cancelCheckingSink) EmitUsageBatch(ctx context.Context, batch gateway.UsageBatch) error {
	if s.check != nil {
		s.check(ctx)
	}
	s.mu.Lock()
	s.got = append(s.got, batch)
	s.mu.Unlock()
	if s.done != nil {
		s.once.Do(func() { close(s.done) })
	}
	return nil
}

func (s *cancelCheckingSink) batches() []gateway.UsageBatch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]gateway.UsageBatch(nil), s.got...)
}
