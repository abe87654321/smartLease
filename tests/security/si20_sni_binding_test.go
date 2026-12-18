package security

import (
	"bytes"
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
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/nodeagent/gateway"
	"github.com/ql/compute-lease/nodeagent/tunnel"
)

// SI-20 (per-lease SNI isolation): a lease's endpoint key cannot be used over
// another lease's virtual host / SNI, missing TLS state fails closed, and the
// rejection is indistinguishable from a bad key (no oracle) with no upstream
// call or usage batch.
func TestSec_SI20_LeaseSNIBindingIsolation(t *testing.T) {
	const (
		leaseA   = "ls_SNIA"
		leaseB   = "ls_SNIB"
		regionID = "cn-gd"
		keyA     = "qlk_cn-gd_SI20_SNI_KEY_A_0123456789"
		keyB     = "qlk_cn-gd_SI20_SNI_KEY_B_0123456789"
		badKey   = "qlk_cn-gd_SI20_SNI_BAD_KEY_0123456789"
	)
	domainA, err := tunnel.LeaseDomain(leaseA, regionID, "")
	if err != nil {
		t.Fatalf("LeaseDomain A: %v", err)
	}
	domainB, err := tunnel.LeaseDomain(leaseB, regionID, "")
	if err != nil {
		t.Fatalf("LeaseDomain B: %v", err)
	}
	ca, err := tunnel.NewDevCA(nil)
	if err != nil {
		t.Fatalf("NewDevCA: %v", err)
	}
	store := tunnel.NewCertStore(nil)
	for _, item := range []struct{ leaseID, domain string }{
		{leaseA, domainA},
		{leaseB, domainB},
	} {
		certPEM, keyPEM, err := ca.IssueLeaseCert(item.leaseID, regionID, "")
		if err != nil {
			t.Fatalf("IssueLeaseCert %s: %v", item.leaseID, err)
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("X509KeyPair %s: %v", item.leaseID, err)
		}
		if err := store.AddLeaseCertificate(item.leaseID, regionID, "", pair); err != nil {
			t.Fatalf("AddLeaseCertificate %s: %v", item.leaseID, err)
		}
	}

	var upstreamCalls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	}))
	defer upstream.Close()

	sink := &si20Sink{}
	gw, err := gateway.New(gateway.Config{
		NodeID:      "nd_sni_sec",
		UpstreamURL: upstream.URL,
		TLSConfig:   store.TLSConfig(),
		Sink:        sink,
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	sumA := sha256.Sum256([]byte(keyA))
	if err := gw.SetLease(leaseA, [][]byte{sumA[:]}, upstream.URL); err != nil {
		t.Fatalf("SetLease A: %v", err)
	}
	sumB := sha256.Sum256([]byte(keyB))
	if err := gw.SetLease(leaseB, [][]byte{sumB[:]}, upstream.URL); err != nil {
		t.Fatalf("SetLease B: %v", err)
	}
	if err := gw.SetLeaseDomain(leaseA, domainA); err != nil {
		t.Fatalf("SetLeaseDomain A: %v", err)
	}
	if err := gw.SetLeaseDomain(leaseB, domainB); err != nil {
		t.Fatalf("SetLeaseDomain B: %v", err)
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatalf("gateway.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- gw.Serve(ctx, ln) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("gateway did not shut down")
		}
	}()

	clientFor := func(domain string) *http.Client {
		return &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    ca.CertPool(),
					ServerName: domain,
					MinVersion: tls.VersionTLS12,
				},
				DisableKeepAlives: true,
			},
		}
	}
	post := func(client *http.Client, token string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "https://"+ln.Addr().String()+"/v1/chat/completions",
			strings.NewReader(`{"messages":[{"role":"user","content":"hi"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, body
	}

	clientA := clientFor(domainA)
	clientB := clientFor(domainB)
	if code, body := post(clientA, keyA); code != http.StatusOK {
		t.Fatalf("lease A own SNI status=%d body=%s", code, body)
	}
	if code, body := post(clientB, keyB); code != http.StatusOK {
		t.Fatalf("lease B own SNI status=%d body=%s", code, body)
	}
	if got := upstreamCalls.Load(); got != 2 {
		t.Fatalf("upstream calls after valid requests = %d, want 2", got)
	}

	// Bad key and cross-SNI key produce the same generic 401 body (no oracle)
	// and never reach upstream or the sink.
	badCode, badBody := post(clientA, badKey)
	crossCode, crossBody := post(clientB, keyA)
	reverseCode, reverseBody := post(clientA, keyB)
	for name, tc := range map[string]struct {
		code int
		body []byte
	}{
		"bad key":          {badCode, badBody},
		"key A over SNI B": {crossCode, crossBody},
		"key B over SNI A": {reverseCode, reverseBody},
	} {
		if tc.code != http.StatusUnauthorized {
			t.Fatalf("%s status=%d body=%s, want 401", name, tc.code, tc.body)
		}
		if !bytes.Equal(tc.body, badBody) {
			t.Fatalf("%s body %s differs from bad-key body %s (oracle)", name, tc.body, badBody)
		}
		var decoded apierr.Response
		if err := json.Unmarshal(tc.body, &decoded); err != nil || decoded.Error.Code != apierr.CodeUnauthenticated {
			t.Fatalf("%s error = %+v err=%v", name, decoded, err)
		}
	}
	if got := upstreamCalls.Load(); got != 2 {
		t.Fatalf("rejected requests reached upstream: calls=%d", got)
	}
	if len(sink.batches) != 2 {
		t.Fatalf("usage batches = %d, want 2", len(sink.batches))
	}

	// Missing TLS state fails closed for a domain-bound lease.
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+keyA)
	req.TLS = nil
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !bytes.Equal(rec.Body.Bytes(), badBody) {
		t.Fatalf("nil TLS status=%d body=%s, want 401 identical to bad-key body", rec.Code, rec.Body.Bytes())
	}
	if got := upstreamCalls.Load(); got != 2 {
		t.Fatalf("nil TLS request reached upstream: calls=%d", got)
	}
}
