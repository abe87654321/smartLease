package gateway_test

import (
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

func TestGatewayLeaseDomainBindsTLSSNI(t *testing.T) {
	_, pair := testTLS(t)
	var upstreamCalls int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&upstreamCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	}))
	defer upstream.Close()

	gw, err := gateway.New(gateway.Config{
		NodeID: "nd_sni", UpstreamURL: upstream.URL,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}}, Sink: &recordingSink{},
	})
	if err != nil {
		t.Fatal(err)
	}
	const (
		tokenA  = "qlk_cn-gd_lease_a_sni_key_1234567890"
		tokenB  = "qlk_cn-gd_lease_b_sni_key_1234567890"
		domainA = "ls-a.cn-gd.ep.ql.example"
		domainB = "ls-b.cn-gd.ep.ql.example"
	)
	if err := gw.SetLease("ls_a", [][]byte{keyHash(tokenA)}, upstream.URL); err != nil {
		t.Fatal(err)
	}
	// Domain binding may be installed before the key set (SetKeyHashes then
	// attaches the default upstream to the existing lease state).
	if err := gw.SetLeaseDomain("ls_b", strings.ToUpper(domainB)+"."); err != nil {
		t.Fatal(err)
	}
	if err := gw.SetKeyHashes("ls_b", [][]byte{keyHash(tokenB)}); err != nil {
		t.Fatal(err)
	}
	if err := gw.SetLeaseDomain("ls_a", domainA); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "bad domain", "https://x", "a..b", "-a.example", "a-.example", "1.2.3.4", "127.0.0.1"} {
		if err := gw.SetLeaseDomain("ls_x", bad); err == nil {
			t.Errorf("SetLeaseDomain accepted %q", bad)
		}
	}
	if err := gw.SetLeaseDomain("", domainA); err == nil {
		t.Fatal("SetLeaseDomain accepted empty lease id")
	}

	do := func(token, sni string) (int, apierr.Code) {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"messages":[]}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.TLS = &tls.ConnectionState{ServerName: sni}
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		var decoded apierr.Response
		_ = json.Unmarshal(rec.Body.Bytes(), &decoded)
		return rec.Code, decoded.Error.Code
	}

	// Matching domain and key succeeds.
	if code, _ := do(tokenA, domainA); code != http.StatusOK {
		t.Fatalf("lease A own domain status=%d", code)
	}
	if code, _ := do(tokenB, domainB+".local"); code == http.StatusOK {
		// wrong SNI must fail
		t.Fatal("lease B accepted unrelated SNI")
	}
	if code, errCode := do(tokenB, domainB); code != http.StatusOK {
		t.Fatalf("lease B own domain status=%d code=%s", code, errCode)
	}

	// A key presented over B's SNI (or missing TLS state) is rejected before
	// upstream, throttle, or metering; the error does not reveal the key.
	before := atomic.LoadInt64(&upstreamCalls)
	for _, tc := range []struct{ token, sni string }{
		{tokenA, domainB},
		{tokenB, domainA},
		{tokenA, ""},
	} {
		code, errCode := do(tc.token, tc.sni)
		if code != http.StatusUnauthorized || errCode != apierr.CodeUnauthenticated {
			t.Fatalf("cross-SNI status=%d code=%s", code, errCode)
		}
	}
	if atomic.LoadInt64(&upstreamCalls) != before {
		t.Fatalf("cross-SNI request reached upstream")
	}

	// RemoveLease clears the domain binding along with keys/upstream.
	gw.RemoveLease("ls_a")
	if code, _ := do(tokenA, domainA); code != http.StatusUnauthorized {
		t.Fatalf("removed lease still authorized: %d", code)
	}
}
