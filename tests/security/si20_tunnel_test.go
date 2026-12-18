package security

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/nodeagent/gateway"
	"github.com/ql/compute-lease/nodeagent/tunnel"
)

type si20Sink struct {
	batches []gateway.UsageBatch
}

func (s *si20Sink) EmitUsageBatch(_ context.Context, batch gateway.UsageBatch) error {
	s.batches = append(s.batches, batch)
	return nil
}

type si20SafeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *si20SafeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *si20SafeBuffer) BytesCopy() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.b.Bytes()...)
}

// si20Relay is a raw TCP byte forwarder with no TLS awareness: it records
// exactly what crosses it and never terminates TLS. It models the frps SNI
// passthrough hop (frps forwards the encrypted stream to frpc unchanged).
type si20Relay struct {
	ln     net.Listener
	target string
	c2s    si20SafeBuffer
	s2c    si20SafeBuffer
	done   chan struct{}
}

func newSI20Relay(t *testing.T, target string) *si20Relay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	r := &si20Relay{ln: ln, target: target, done: make(chan struct{}, 8)}
	go r.accept()
	t.Cleanup(func() { _ = ln.Close() })
	return r
}

func (r *si20Relay) Port() int { return r.ln.Addr().(*net.TCPAddr).Port }

func (r *si20Relay) accept() {
	for {
		client, err := r.ln.Accept()
		if err != nil {
			return
		}
		go r.handle(client)
	}
}

func (r *si20Relay) handle(client net.Conn) {
	defer client.Close()
	server, err := net.Dial("tcp", r.target)
	if err != nil {
		r.done <- struct{}{}
		return
	}
	defer server.Close()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(io.MultiWriter(server, &r.c2s), client)
		if tcp, ok := server.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(io.MultiWriter(client, &r.s2c), server)
		if tcp, ok := client.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()
	wg.Wait()
	r.done <- struct{}{}
}

// SI-20: the tunnel hop (frps / SNI router) must see only TLS records and SNI,
// never HTTP or prompt plaintext. TLS terminates at the node gateway with the
// per-lease certificate; generated frpc config uses SNI passthrough (`https`
// proxies without a TLS-terminating plugin) and TLS to frps.
func TestSec_SI20_FrpsSeesNoPlaintext(t *testing.T) {
	const (
		leaseID   = "ls_SEC20"
		regionID  = "cn-gd"
		prompt    = "SI20-PROMPT-PLAINTEXT-MUST-NOT-CROSS-TUNNEL"
		response  = "SI20-RESPONSE-PLAINTEXT-MUST-NOT-CROSS-TUNNEL"
		endpointK = "qlk_cn-gd_SI20_ENDPOINT_KEY_0123456789"
	)
	domain, err := tunnel.LeaseDomain(leaseID, regionID, "")
	if err != nil {
		t.Fatalf("LeaseDomain: %v", err)
	}

	ca, err := tunnel.NewDevCA(nil)
	if err != nil {
		t.Fatalf("NewDevCA: %v", err)
	}
	certPEM, keyPEM, err := ca.IssueLeaseCert(leaseID, regionID, "")
	if err != nil {
		t.Fatalf("IssueLeaseCert: %v", err)
	}
	leaseCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	store := tunnel.NewCertStore(nil)
	if err := store.AddLeaseCertificate(leaseID, regionID, "", leaseCert); err != nil {
		t.Fatalf("AddLeaseCertificate: %v", err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !bytes.Contains(body, []byte(prompt)) {
			t.Errorf("upstream did not receive prompt body")
		}
		if r.Header.Get("Authorization") != "" {
			t.Errorf("gateway forwarded endpoint key to upstream")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"resp","choices":[{"message":{"content":"`+response+`"}}],"usage":{"prompt_tokens":11,"completion_tokens":3,"total_tokens":14}}`)
	}))
	defer upstream.Close()

	sink := &si20Sink{}
	gw, err := gateway.New(gateway.Config{
		NodeID:      "nd_sec20",
		UpstreamURL: upstream.URL,
		TLSConfig:   store.TLSConfig(),
		Sink:        sink,
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	sum := sha256.Sum256([]byte(endpointK))
	if err := gw.SetKeyHashes(leaseID, [][]byte{sum[:]}); err != nil {
		t.Fatalf("SetKeyHashes: %v", err)
	}
	if err := gw.SetLeaseDomain(leaseID, domain); err != nil {
		t.Fatalf("SetLeaseDomain: %v", err)
	}
	gwLn, err := gw.Listen()
	if err != nil {
		t.Fatalf("gateway.Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gwDone := make(chan error, 1)
	go func() { gwDone <- gw.Serve(ctx, gwLn) }()

	relay := newSI20Relay(t, gwLn.Addr().String())
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    ca.CertPool(),
				ServerName: domain,
				MinVersion: tls.VersionTLS12,
			},
			DisableKeepAlives: true,
		},
	}
	req, err := http.NewRequest(http.MethodPost, "https://127.0.0.1:"+itoa(relay.Port())+"/v1/chat/completions",
		strings.NewReader(`{"model":"test-model","messages":[{"role":"user","content":"`+prompt+`"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+endpointK)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request through SNI relay failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte(response)) {
		t.Fatalf("gateway response status=%d body=%s", resp.StatusCode, body)
	}
	if len(sink.batches) != 1 || sink.batches[0].LeaseID != leaseID {
		t.Fatalf("usage batches = %+v", sink.batches)
	}
	select {
	case <-relay.done:
	case <-time.After(3 * time.Second):
		t.Fatal("relay connection did not finish")
	}

	c2s := relay.c2s.BytesCopy()
	s2c := relay.s2c.BytesCopy()
	if len(c2s) == 0 || len(s2c) == 0 {
		t.Fatalf("relay captured no traffic: c2s=%d s2c=%d", len(c2s), len(s2c))
	}
	if !bytes.Contains(c2s, []byte(domain)) {
		t.Fatal("captured ClientHello does not carry the lease SNI")
	}
	si20AssertTLSRecordsOnly(t, "client->frps", c2s)
	si20AssertTLSRecordsOnly(t, "frps->client", s2c)
	si20AssertNoPlaintext(t, "client->frps", c2s, prompt, response, endpointK)
	si20AssertNoPlaintext(t, "frps->client", s2c, prompt, response, endpointK)

	// A client asking for another SNI must not receive the lease certificate.
	badCfg := &tls.Config{RootCAs: ca.CertPool(), ServerName: "other." + domain, MinVersion: tls.VersionTLS12}
	if conn, err := tls.Dial("tcp", gwLn.Addr().String(), badCfg); err == nil {
		conn.Close()
		t.Fatal("unknown SNI handshake unexpectedly succeeded")
	}

	// Generated frpc config must use TLS to frps and SNI-passthrough proxies
	// only (no TLS-terminating plugin that would expose plaintext to frps).
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := tunnel.WriteTokenFile(tokenFile, "sec20-node-credential-0123456789"); err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, ca.CertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	rawCfg, err := tunnel.BuildClientConfig(tunnel.ClientConfig{
		ServerAddr:    "frps.invalid",
		ServerPort:    7000,
		TokenFile:     tokenFile,
		TrustedCAFile: caFile,
		ServerName:    "frps.invalid",
		Leases:        []tunnel.LeaseProxy{{LeaseID: leaseID, Region: regionID, LocalPort: 8443}},
	})
	if err != nil {
		t.Fatalf("BuildClientConfig: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(rawCfg, &parsed); err != nil {
		t.Fatal(err)
	}
	transport := parsed["transport"].(map[string]any)
	if transport["tls"].(map[string]any)["enable"] != true {
		t.Fatalf("frpc config does not force TLS to frps: %s", rawCfg)
	}
	proxies := parsed["proxies"].([]any)
	if len(proxies) != 1 {
		t.Fatalf("proxies = %v", proxies)
	}
	proxy := proxies[0].(map[string]any)
	if proxy["type"] != "https" {
		t.Fatalf("proxy type = %v, want https SNI passthrough", proxy["type"])
	}
	if _, ok := proxy["plugin"]; ok {
		t.Fatalf("proxy uses a TLS plugin: %s", rawCfg)
	}
	for _, forbidden := range []string{"http2https", "https2http", "https2https", "tls2", "crtPath", "keyPath"} {
		if strings.Contains(string(rawCfg), forbidden) {
			t.Fatalf("generated config contains TLS-terminating setting %q", forbidden)
		}
	}

	cancel()
	select {
	case err := <-gwDone:
		if err != nil {
			t.Fatalf("gateway Serve: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("gateway did not shut down")
	}
}

func si20AssertNoPlaintext(t *testing.T, name string, data []byte, secrets ...string) {
	t.Helper()
	needles := append([]string{
		"HTTP/1.1", "POST /v1/", "Authorization", "Bearer", "qlk_",
		`"messages"`, `"model"`, `"usage"`, `"choices"`,
	}, secrets...)
	for _, needle := range needles {
		if bytes.Contains(data, []byte(needle)) {
			t.Errorf("%s capture contains plaintext %q", name, needle)
		}
	}
}

func si20AssertTLSRecordsOnly(t *testing.T, name string, data []byte) {
	t.Helper()
	offset := 0
	records := 0
	for offset < len(data) {
		if len(data)-offset < 5 {
			t.Fatalf("%s: %d trailing non-TLS-record bytes", name, len(data)-offset)
		}
		typ := data[offset]
		major, minor := data[offset+1], data[offset+2]
		length := int(binary.BigEndian.Uint16(data[offset+3 : offset+5]))
		if typ < 0x14 || typ > 0x17 {
			t.Fatalf("%s: invalid TLS record type 0x%02x at offset %d", name, typ, offset)
		}
		if major != 0x03 || minor > 0x04 {
			t.Fatalf("%s: invalid TLS record version 0x%02x%02x at offset %d", name, major, minor, offset)
		}
		if length <= 0 || length > 18432 || offset+5+length > len(data) {
			t.Fatalf("%s: invalid TLS record length %d at offset %d", name, length, offset)
		}
		offset += 5 + length
		records++
	}
	if records == 0 {
		t.Fatalf("%s: no TLS records captured", name)
	}
	if data[0] != 0x16 {
		t.Fatalf("%s: stream does not begin with a TLS handshake record (got 0x%02x)", name, data[0])
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
