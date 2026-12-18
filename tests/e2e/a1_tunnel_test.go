package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/ql/compute-lease/nodeagent/gateway"
	"github.com/ql/compute-lease/nodeagent/tunnel"
)

const (
	a114FRPSImage = "ghcr.io/fatedier/frps:v0.72.1"
	a114FRPCImage = "ghcr.io/fatedier/frpc:v0.72.1"
)

type a114SafeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *a114SafeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *a114SafeBuffer) BytesCopy() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.b.Bytes()...)
}

type a114Relay struct {
	ln     net.Listener
	target string
	c2s    a114SafeBuffer
	s2c    a114SafeBuffer
	done   chan struct{}
}

func newA114Relay(t *testing.T, target string) *a114Relay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("relay listen: %v", err)
	}
	r := &a114Relay{ln: ln, target: target, done: make(chan struct{}, 8)}
	go r.accept()
	t.Cleanup(func() { _ = ln.Close() })
	return r
}

func (r *a114Relay) Port() int { return r.ln.Addr().(*net.TCPAddr).Port }

func (r *a114Relay) accept() {
	for {
		client, err := r.ln.Accept()
		if err != nil {
			return
		}
		go r.handle(client)
	}
}

func (r *a114Relay) handle(client net.Conn) {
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

func a114FreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func a114WaitTCP(t *testing.T, addr string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s to listen", addr)
}

// TestInt_A114FrpTunnelSNIPassthrough runs the real frps and frpc containers
// with TLS passthrough (SNI routing) in front of the node gateway. It captures
// both hops — client->frps and frpc->gateway — and verifies SI-20: the tunnel
// operator sees TLS records only, while TLS terminates at the gateway with the
// platform-issued per-lease certificate and the gateway proxies to vLLM.
//
// Containers use host networking so frpc can reach the loopback-only gateway
// with the loopback localIP enforced by the config writer; CI runs on Linux.
func TestInt_A114FrpTunnelSNIPassthrough(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("frp host-network container e2e requires Linux host networking")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	const (
		leaseIDA   = "ls_E2E14"
		leaseIDB   = "ls_E2E14B"
		regionID   = "cn-gd"
		promptA    = "A114-PROMPT-A-PLAINTEXT-MUST-NOT-CROSS-FRPS"
		promptB    = "A114-PROMPT-B-PLAINTEXT-MUST-NOT-CROSS-FRPS"
		response   = "A114-RESPONSE-PLAINTEXT-MUST-NOT-CROSS-FRPS"
		endpointKA = "qlk_cn-gd_A114_ENDPOINT_KEY_A_0123456789"
		endpointKB = "qlk_cn-gd_A114_ENDPOINT_KEY_B_0123456789"
		token      = "e2e14-node-credential-0123456789"
	)
	domainA, err := tunnel.LeaseDomain(leaseIDA, regionID, "")
	if err != nil {
		t.Fatalf("LeaseDomain A: %v", err)
	}
	domainB, err := tunnel.LeaseDomain(leaseIDB, regionID, "")
	if err != nil {
		t.Fatalf("LeaseDomain B: %v", err)
	}

	// Platform dev CA issues the per-lease gateway certificates and the frps
	// link certificate; frpc pins this CA and server name for its TLS link.
	ca, err := tunnel.NewDevCA(nil)
	if err != nil {
		t.Fatalf("NewDevCA: %v", err)
	}
	leaseCertAPEM, leaseKeyAPEM, err := ca.IssueLeaseCert(leaseIDA, regionID, "")
	if err != nil {
		t.Fatalf("IssueLeaseCert A: %v", err)
	}
	leaseCertA, err := tls.X509KeyPair(leaseCertAPEM, leaseKeyAPEM)
	if err != nil {
		t.Fatalf("lease A X509KeyPair: %v", err)
	}
	leaseCertBPEM, leaseKeyBPEM, err := ca.IssueLeaseCert(leaseIDB, regionID, "")
	if err != nil {
		t.Fatalf("IssueLeaseCert B: %v", err)
	}
	leaseCertB, err := tls.X509KeyPair(leaseCertBPEM, leaseKeyBPEM)
	if err != nil {
		t.Fatalf("lease B X509KeyPair: %v", err)
	}

	frpsCertPEM, frpsKeyPEM, err := ca.IssueServerCert([]string{"frps.dev.test"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("IssueServerCert: %v", err)
	}

	frpsBindPort := a114FreePort(t)
	frpsVhostPort := a114FreePort(t)
	frpsCfg := strings.Join([]string{
		`bindAddr = "127.0.0.1"`,
		`proxyBindAddr = "127.0.0.1"`,
		`bindPort = ` + a114Itoa(frpsBindPort),
		`vhostHTTPSPort = ` + a114Itoa(frpsVhostPort),
		`auth.method = "token"`,
		`auth.token = "` + token + `"`,
		`transport.tls.force = true`,
		`transport.tls.certFile = "/e2e-frps.crt"`,
		`transport.tls.keyFile = "/e2e-frps.key"`,
		`log.to = "console"`,
		`log.level = "info"`,
	}, "\n") + "\n"

	frps, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image: a114FRPSImage,
			Cmd:   []string{"-c", "/e2e-frps.toml"},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.NetworkMode = container.NetworkMode("host")
			},
			Files: []testcontainers.ContainerFile{
				{Reader: strings.NewReader(frpsCfg), ContainerFilePath: "/e2e-frps.toml", FileMode: 0o600},
				{Reader: bytes.NewReader(frpsCertPEM), ContainerFilePath: "/e2e-frps.crt", FileMode: 0o644},
				{Reader: bytes.NewReader(frpsKeyPEM), ContainerFilePath: "/e2e-frps.key", FileMode: 0o600},
			},
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start frps: %v", err)
	}
	testcontainers.CleanupContainer(t, frps)
	a114WaitTCP(t, "127.0.0.1:"+a114Itoa(frpsBindPort), 45*time.Second)
	a114WaitTCP(t, "127.0.0.1:"+a114Itoa(frpsVhostPort), 45*time.Second)

	// Gateway terminates TLS with the per-lease cert and proxies to a fake
	// vLLM upstream on loopback.
	var upstreamCalls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		body, _ := io.ReadAll(r.Body)
		if !bytes.Contains(body, []byte(promptA)) && !bytes.Contains(body, []byte(promptB)) {
			t.Errorf("upstream did not receive prompt body")
		}
		if r.Header.Get("Authorization") != "" {
			t.Errorf("gateway forwarded endpoint key to upstream")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"a114","choices":[{"message":{"content":"`+response+`"}}],"usage":{"prompt_tokens":17,"completion_tokens":4,"total_tokens":21}}`)
	}))
	defer upstream.Close()

	certs := tunnel.NewCertStore(nil)
	if err := certs.AddLeaseCertificate(leaseIDA, regionID, "", leaseCertA); err != nil {
		t.Fatalf("AddLeaseCertificate A: %v", err)
	}
	if err := certs.AddLeaseCertificate(leaseIDB, regionID, "", leaseCertB); err != nil {
		t.Fatalf("AddLeaseCertificate B: %v", err)
	}
	sink := &a114Sink{}
	gw, err := gateway.New(gateway.Config{
		NodeID:      "nd_e2e14",
		UpstreamURL: upstream.URL,
		TLSConfig:   certs.TLSConfig(),
		Sink:        sink,
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	sumA := sha256.Sum256([]byte(endpointKA))
	if err := gw.SetLease(leaseIDA, [][]byte{sumA[:]}, upstream.URL); err != nil {
		t.Fatalf("SetLease A: %v", err)
	}
	sumB := sha256.Sum256([]byte(endpointKB))
	if err := gw.SetLease(leaseIDB, [][]byte{sumB[:]}, upstream.URL); err != nil {
		t.Fatalf("SetLease B: %v", err)
	}
	if err := gw.SetLeaseDomain(leaseIDA, domainA); err != nil {
		t.Fatalf("SetLeaseDomain A: %v", err)
	}
	if err := gw.SetLeaseDomain(leaseIDB, domainB); err != nil {
		t.Fatalf("SetLeaseDomain B: %v", err)
	}
	gwLn, err := gw.Listen()
	if err != nil {
		t.Fatalf("gateway.Listen: %v", err)
	}
	gwCtx, gwCancel := context.WithCancel(ctx)
	defer gwCancel()
	go func() { _ = gw.Serve(gwCtx, gwLn) }()

	// Egress tap between frpc and gateway. If frps terminated TLS, this hop
	// would carry plaintext HTTP; with passthrough it carries the client's TLS.
	egress := newA114Relay(t, gwLn.Addr().String())

	// frpc config generated by nodeagent/tunnel, with credentials in a
	// per-node token file (never inline) and TLS verification pinned to our CA.
	baseFRPC := tunnel.ClientConfig{
		ServerAddr:    "127.0.0.1",
		ServerPort:    frpsBindPort,
		TokenFile:     "/e2e-frpc.token",
		TrustedCAFile: "/e2e-frpc-ca.crt",
		ServerName:    "frps.dev.test",
		Leases: []tunnel.LeaseProxy{
			{LeaseID: leaseIDA, Region: regionID, LocalPort: egress.Port()},
			{LeaseID: leaseIDB, Region: regionID, LocalPort: egress.Port()},
		},
	}
	cfgPath := filepath.Join(t.TempDir(), "frpc.json")
	if err := tunnel.WriteClientConfig(cfgPath, baseFRPC); err != nil {
		t.Fatalf("WriteClientConfig: %v", err)
	}
	frpcCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read frpc config: %v", err)
	}
	// Second config exercises the documented `transport.tls.useSystemCa` field
	// against the real frpc v0.72.1 binary (verified inside the container).
	systemCACfg := baseFRPC
	systemCACfg.TrustedCAFile = ""
	systemCACfg.UseSystemCA = true
	systemCAPath := filepath.Join(t.TempDir(), "frpc-systemca.json")
	if err := tunnel.WriteClientConfig(systemCAPath, systemCACfg); err != nil {
		t.Fatalf("WriteClientConfig system CA: %v", err)
	}
	systemCARaw, err := os.ReadFile(systemCAPath)
	if err != nil {
		t.Fatalf("read system CA frpc config: %v", err)
	}

	frpc, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image: a114FRPCImage,
			Cmd:   []string{"-c", "/e2e-frpc.json"},
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.NetworkMode = container.NetworkMode("host")
			},
			Files: []testcontainers.ContainerFile{
				{Reader: bytes.NewReader(frpcCfg), ContainerFilePath: "/e2e-frpc.json", FileMode: 0o600},
				{Reader: bytes.NewReader(systemCARaw), ContainerFilePath: "/e2e-frpc-systemca.json", FileMode: 0o600},
				{Reader: strings.NewReader(token), ContainerFilePath: "/e2e-frpc.token", FileMode: 0o600},
				{Reader: bytes.NewReader(ca.CertPEM()), ContainerFilePath: "/e2e-frpc-ca.crt", FileMode: 0o644},
			},
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start frpc: %v", err)
	}
	testcontainers.CleanupContainer(t, frpc)
	verifyCode, verifyOut, err := frpc.Exec(ctx, []string{"/usr/bin/frpc", "verify", "-c", "/e2e-frpc-systemca.json"})
	if err != nil {
		t.Fatalf("frpc verify system-CA config exec: %v", err)
	}
	verifyRaw, _ := io.ReadAll(verifyOut)
	if verifyCode != 0 {
		t.Fatalf("frpc verify system-CA config exit=%d output=%s", verifyCode, verifyRaw)
	}

	// Ingress tap captures exactly the bytes the tunnel operator's frps port
	// receives from the end client.
	ingress := newA114Relay(t, "127.0.0.1:"+a114Itoa(frpsVhostPort))

	newClient := func(domain string, wantLeaf []byte) *http.Client {
		return &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    ca.CertPool(),
					ServerName: domain,
					MinVersion: tls.VersionTLS12,
					VerifyConnection: func(cs tls.ConnectionState) error {
						if len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, wantLeaf) {
							return fmt.Errorf("gateway did not serve the expected per-lease certificate for %s", domain)
						}
						return nil
					},
				},
				DisableKeepAlives: true,
			},
		}
	}
	clientA := newClient(domainA, leaseCertA.Certificate[0])
	clientB := newClient(domainB, leaseCertB.Certificate[0])

	post := func(client *http.Client, prompt, endpointKey string) (int, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			"https://127.0.0.1:"+a114Itoa(ingress.Port())+"/v1/chat/completions",
			strings.NewReader(`{"model":"test-model","messages":[{"role":"user","content":"`+prompt+`"}]}`))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+endpointKey)
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, body, nil
	}

	deadline := time.Now().Add(60 * time.Second)
	var lastStatus int
	var lastBody []byte
	var lastErr error
	for {
		if time.Now().After(deadline) {
			t.Fatalf("request A via frps/frpc did not succeed: status=%d body=%s err=%v", lastStatus, lastBody, lastErr)
		}
		status, body, err := post(clientA, promptA, endpointKA)
		if err != nil {
			lastErr = err
			time.Sleep(250 * time.Millisecond)
			continue
		}
		lastStatus, lastBody, lastErr = status, body, nil
		if status == http.StatusOK && bytes.Contains(body, []byte(response)) {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}

	// Lease B's SNI serves lease B's certificate and its own key succeeds;
	// lease A's key presented over lease B's SNI is rejected before upstream.
	status, body, err := post(clientB, promptB, endpointKB)
	if err != nil || status != http.StatusOK || !bytes.Contains(body, []byte(response)) {
		t.Fatalf("request B via frps/frpc: status=%d body=%s err=%v", status, body, err)
	}
	callsAfterB := upstreamCalls.Load()
	if callsAfterB < 2 {
		t.Fatalf("upstream calls after A+B = %d, want at least 2", callsAfterB)
	}
	status, body, err = post(clientB, promptA, endpointKA)
	if err != nil {
		t.Fatalf("cross-SNI request transport error: %v", err)
	}
	if status != http.StatusUnauthorized {
		t.Fatalf("cross-SNI request status=%d body=%s, want 401", status, body)
	}
	if upstreamCalls.Load() != callsAfterB {
		t.Fatalf("cross-SNI request reached upstream: calls=%d want %d", upstreamCalls.Load(), callsAfterB)
	}

	// Wait for the relays to flush the connection.
	waitRelayDone := func(r *a114Relay) {
		t.Helper()
		timeout := time.After(5 * time.Second)
		for {
			select {
			case <-r.done:
				return
			case <-timeout:
				// Some earlier failed attempts may have left a connection
				// open; inspect whatever was captured.
				return
			default:
				time.Sleep(10 * time.Millisecond)
			}
		}
	}
	waitRelayDone(ingress)
	waitRelayDone(egress)

	batches := sink.snapshot()
	seenLease := map[string]bool{}
	for _, b := range batches {
		seenLease[b.LeaseID] = true
	}
	if !seenLease[leaseIDA] || !seenLease[leaseIDB] {
		t.Fatalf("usage batches missing lease ids: %+v", batches)
	}
	ingressC2S := ingress.c2s.BytesCopy()
	ingressS2C := ingress.s2c.BytesCopy()
	egressC2S := egress.c2s.BytesCopy()
	egressS2C := egress.s2c.BytesCopy()
	for name, capture := range map[string][]byte{
		"ingress client->frps": ingressC2S,
		"ingress frps->client": ingressS2C,
		"egress frpc->gateway": egressC2S,
		"egress gateway->frpc": egressS2C,
	} {
		if len(capture) == 0 {
			t.Fatalf("%s captured no bytes", name)
		}
		a114AssertTLSRecordsOnly(t, name, capture)
		a114AssertNoPlaintext(t, name, capture, promptA, promptB, response, endpointKA, endpointKB)
	}
	for _, domain := range []string{domainA, domainB} {
		if !bytes.Contains(ingressC2S, []byte(domain)) {
			t.Fatalf("ingress capture missing lease SNI %s in ClientHello", domain)
		}
		if !bytes.Contains(egressC2S, []byte(domain)) {
			t.Fatalf("egress capture missing forwarded ClientHello SNI %s", domain)
		}
	}

	gwCancel()
	time.Sleep(100 * time.Millisecond)
}

// TestInt_A114DevFRPSConfigStarts starts the committed dev frps config from
// deploy/dev/frps/frps.toml in the pinned image with a test token. It verifies
// the environment-templated config renders and starts, that the frpc link port
// refuses plaintext (transport.tls.force), and that the SNI passthrough port
// accepts a TLS ClientHello.
func TestInt_A114DevFRPSConfigStarts(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	cfgPath := filepath.Join("..", "..", "deploy", "dev", "frps", "frps.toml")
	cfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read dev frps config: %v", err)
	}
	frps, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        a114FRPSImage,
			Cmd:          []string{"-c", "/e2e-dev-frps.toml"},
			Env:          map[string]string{"FRP_DEV_TOKEN": "dev-only-e2e-frps-token-0123456789"},
			ExposedPorts: []string{"7000/tcp", "8443/tcp"},
			Files: []testcontainers.ContainerFile{
				{Reader: bytes.NewReader(cfg), ContainerFilePath: "/e2e-dev-frps.toml", FileMode: 0o600},
			},
			WaitingFor: wait.ForAll(
				wait.ForListeningPort("7000/tcp"),
				wait.ForListeningPort("8443/tcp"),
			).WithDeadline(45 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start dev frps: %v", err)
	}
	testcontainers.CleanupContainer(t, frps)
	host, err := frps.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bindPort, err := frps.MappedPort(ctx, "7000/tcp")
	if err != nil {
		t.Fatal(err)
	}
	vhostPort, err := frps.MappedPort(ctx, "8443/tcp")
	if err != nil {
		t.Fatal(err)
	}

	// The frpc control port must reject plaintext HTTP because TLS is forced.
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, bindPort.Port()), 5*time.Second)
	if err != nil {
		t.Fatalf("dial frps control port: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: frps.invalid\r\n\r\n"); err != nil {
		t.Fatalf("write plaintext to frps: %v", err)
	}
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	_ = conn.Close()
	if bytes.Contains(buf[:n], []byte("HTTP/")) {
		t.Fatalf("frps accepted plaintext HTTP on frpc link: %q", buf[:n])
	}

	// The vhost HTTPS port accepts a TLS ClientHello (unknown SNI is closed
	// because no proxy is registered, but the TCP/TLS listener is live).
	vhostConn, err := net.DialTimeout("tcp", net.JoinHostPort(host, vhostPort.Port()), 5*time.Second)
	if err != nil {
		t.Fatalf("dial frps vhost HTTPS port: %v", err)
	}
	_ = vhostConn.SetDeadline(time.Now().Add(5 * time.Second))
	tlsConn := tls.Client(vhostConn, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "unknown.example.test",
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err == nil {
		_ = tlsConn.Close()
		t.Fatal("frps vhost port completed a TLS handshake for an unknown SNI")
	}
	_ = tlsConn.Close()
}

type a114Sink struct {
	mu      sync.Mutex
	batches []gateway.UsageBatch
}

func (s *a114Sink) EmitUsageBatch(_ context.Context, batch gateway.UsageBatch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batches = append(s.batches, batch)
	return nil
}

func (s *a114Sink) snapshot() []gateway.UsageBatch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]gateway.UsageBatch(nil), s.batches...)
}

func a114Itoa(n int) string {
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

func a114AssertNoPlaintext(t *testing.T, name string, data []byte, secrets ...string) {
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

func a114AssertTLSRecordsOnly(t *testing.T, name string, data []byte) {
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
