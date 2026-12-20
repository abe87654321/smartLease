package main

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
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/nodeagent/tunnel"
)

func TestConfigFromEnvRealModeRequiresDataPlaneSettings(t *testing.T) {
	t.Setenv("NODE_API_URL", "https://127.0.0.1:9443")
	t.Setenv("NODE_CERT_FILE", "node.pem")
	t.Setenv("NODE_KEY_FILE", "node-key.pem")
	t.Setenv("NODE_CA_FILE", "ca.pem")
	t.Setenv("NODE_MODE", "bogus")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted bogus NODE_MODE")
	}
	t.Setenv("NODE_MODE", "real")
	// Missing real-mode settings fail closed.
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted real mode without tunnel/cert settings")
	}
	t.Setenv("NODE_LEASE_CERT_DIR", t.TempDir())
	t.Setenv("NODE_TUNNEL_CONFIG", filepath.Join(t.TempDir(), "frpc.json"))
	t.Setenv("NODE_TUNNEL_TOKEN_FILE", filepath.Join(t.TempDir(), "token"))
	t.Setenv("NODE_TUNNEL_SERVER_ADDR", "frps.example.test")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted real mode without tunnel TLS verification")
	}
	t.Setenv("NODE_TUNNEL_USE_SYSTEM_CA", "notabool")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted invalid NODE_TUNNEL_USE_SYSTEM_CA")
	}
	t.Setenv("NODE_TUNNEL_USE_SYSTEM_CA", "true")
	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv real: %v", err)
	}
	if cfg.Mode != "real" || cfg.GatewayAddr != defaultGatewayAddr || cfg.TunnelServerPort != defaultTunnelPort ||
		cfg.EndpointDomain != tunnel.DefaultEndpointDomain || cfg.FRPCBinary != tunnel.DefaultFRPCBinary ||
		!cfg.TunnelUseSystemCA || cfg.NodeID != defaultNodeID {
		t.Fatalf("real config = %+v", cfg)
	}
}

func TestDecodeEndpointKeyHashes(t *testing.T) {
	sum := sha256.Sum256([]byte("qlk_cn-gd_test"))
	got, err := decodeEndpointKeyHashes([]string{hex.EncodeToString(sum[:])})
	if err != nil || len(got) != 1 || !bytes.Equal(got[0], sum[:]) {
		t.Fatalf("decode hashes = %x err=%v", got, err)
	}
	for _, bad := range []string{"zz", "abcd", strings.Repeat("00", 31)} {
		if _, err := decodeEndpointKeyHashes([]string{bad}); err == nil {
			t.Fatalf("decode accepted bad hash %q", bad)
		}
	}
}

type fakeProcess struct {
	done chan struct{}
	once sync.Once
}

func (p *fakeProcess) Wait() error { <-p.done; return nil }
func (p *fakeProcess) Stop() error { p.once.Do(func() { close(p.done) }); return nil }
func (p *fakeProcess) Kill() error { p.once.Do(func() { close(p.done) }); return nil }

type fakeLauncher struct {
	mu    sync.Mutex
	args  [][]string
	procs []*fakeProcess
}

func (l *fakeLauncher) Start(_ context.Context, _ string, args ...string) (tunnel.Process, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.args = append(l.args, append([]string(nil), args...))
	p := &fakeProcess{done: make(chan struct{})}
	l.procs = append(l.procs, p)
	return p, nil
}

func (l *fakeLauncher) calls() [][]string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([][]string, len(l.args))
	for i := range l.args {
		out[i] = append([]string(nil), l.args[i]...)
	}
	return out
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type realTestPKI struct {
	caFile, serverCert, serverKey, clientCert, clientKey string
	serverTLS                                            *tls.Config
	clientCertFile, clientKeyFile                        string
}

func newRealTestPKI(t *testing.T, dir string) *realTestPKI {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "real-test-ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "ca.pem")
	writePEM(t, caFile, "CERTIFICATE", caDER)

	issue := func(name string, server bool) (certFile, keyFile string) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		eku := x509.ExtKeyUsageClientAuth
		if server {
			eku = x509.ExtKeyUsageServerAuth
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{eku},
		}
		if server {
			tmpl.DNSNames = []string{"localhost"}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certFile = filepath.Join(dir, name+".crt")
		keyFile = filepath.Join(dir, name+".key")
		writePEM(t, certFile, "CERTIFICATE", der)
		writePEM(t, keyFile, "EC PRIVATE KEY", keyDER)
		return certFile, keyFile
	}
	serverCert, serverKey := issue("server", true)
	clientCert, clientKey := issue("client", false)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	serverPair, err := tls.LoadX509KeyPair(serverCert, serverKey)
	if err != nil {
		t.Fatal(err)
	}
	clientPool := x509.NewCertPool()
	clientPool.AddCert(caCert)
	return &realTestPKI{
		caFile: caFile, serverCert: serverCert, serverKey: serverKey, clientCert: clientCert, clientKey: clientKey,
		serverTLS: &tls.Config{
			Certificates: []tls.Certificate{serverPair},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    clientPool,
			MinVersion:   tls.VersionTLS12,
		},
		clientCertFile: clientCert, clientKeyFile: clientKey,
	}
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

type realControl struct {
	mu            sync.Mutex
	hashes        []string
	throttled     bool
	suspended     bool
	stateOverride string // when set, the served assignment state regardless of deploy progress (restart simulation)
	batches       chan nodes.UsageBatchInput
	leasesHandler *nodes.Assignment
	// servedState is the assignment state last served on a heartbeat; the
	// deploy-stage guard below mirrors the real control plane
	// (internal/nodes registry: deploy stages are accepted only for
	// provisioning/active leases).
	servedState string
	// stageCalls counts ACCEPTED deploy-stage reports; heartbeats counts
	// heartbeats served. Both let the tests prove liveness and that no
	// stage report was attempted for a state the control plane would
	// reject.
	stageCalls int
	heartbeats int

	// Pool mode (v1.2 B1-06): when poolMode is set the heartbeat serves a
	// pool deployment instead of a lease assignment.
	poolMode       bool
	poolState      string   // "provisioning", "active", "disabled"
	poolHashes     []string // session-key hashes pushed in desired state
	poolContractID string
	poolSessionID  string
	poolReports    int
}

func (c *realControl) poolAssignmentLocked(state string) *nodes.PoolAssignment {
	return &nodes.PoolAssignment{
		DeploymentID: "pd_REAL1", NodeID: "nd_real", Region: "cn-gd", Currency: "CNY",
		NodeClass: "dgx-spark-128g", NodeTrust: "platform",
		RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash", State: state,
		SessionKeys: []nodes.PoolKeyBinding{{
			KeyHashHex: c.poolHashes[0], ContractID: c.poolContractID,
			SessionID: c.poolSessionID, ExpiresAt: time.Now().Add(time.Hour),
		}},
	}
}

func (c *realControl) handler() http.Handler {
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("POST /node/v1/heartbeat", func(w http.ResponseWriter, _ *http.Request) {
		if c.poolMode {
			c.mu.Lock()
			state := c.poolState
			c.heartbeats++
			c.mu.Unlock()
			if state == "" {
				state = "provisioning"
			}
			if state == "disabled" {
				// Disabled/absent: the node is released; no pool desired state.
				write(w, nodes.NodeState{SpecVersion: nodes.SpecVersion, NodeID: "nd_real", Status: nodes.NodeStatusAvailable})
				return
			}
			c.mu.Lock()
			assign := c.poolAssignmentLocked(state)
			c.mu.Unlock()
			status := nodes.NodeStatusAssigned
			if state == "active" {
				status = nodes.NodeStatusActive
			}
			write(w, nodes.NodeState{
				SpecVersion: nodes.SpecVersion, NodeID: "nd_real", Status: status, Pool: assign,
			})
			return
		}
		c.mu.Lock()
		deployed := c.leasesHandler != nil || c.stateOverride != ""
		state, suspended := "provisioning", false
		if deployed {
			state = "active"
			if c.leasesHandler != nil {
				state = c.leasesHandler.State
			}
			suspended = c.suspended
			if c.stateOverride != "" {
				state = c.stateOverride
				suspended = suspended || state == "suspended"
			}
			if suspended {
				state = "suspended"
			}
		}
		c.servedState = state
		c.heartbeats++
		hashes := append([]string(nil), c.hashes...)
		throttled := c.throttled
		c.mu.Unlock()
		if deployed {
			write(w, nodes.NodeState{
				SpecVersion: nodes.SpecVersion, NodeID: "nd_real", Status: nodes.NodeStatusActive,
				Assignment: &nodes.Assignment{
					LeaseID: "ls_real", NodeID: "nd_real", ContractID: "ct_real", ContractHash: "sha256:" + strings.Repeat("ab", 32),
					Region: "cn-gd", Currency: "CNY", NodeClass: "dgx-spark-128g", NodeTrust: "platform",
					RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm",
					CtxIn: 4096, CtxOut: 512, State: state, EndpointKeyHashes: hashes, UsageThrottled: throttled, Suspended: suspended,
				},
			})
			return
		}
		write(w, nodes.NodeState{
			SpecVersion: nodes.SpecVersion, NodeID: "nd_real", Status: nodes.NodeStatusAssigned,
			Assignment: &nodes.Assignment{
				LeaseID: "ls_real", NodeID: "nd_real", ContractID: "ct_real", ContractHash: "sha256:" + strings.Repeat("ab", 32),
				Region: "cn-gd", Currency: "CNY", NodeClass: "dgx-spark-128g", NodeTrust: "platform",
				RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm",
				CtxIn: 4096, CtxOut: 512, State: "provisioning", EndpointKeyHashes: hashes,
			},
		})
	})
	mux.HandleFunc("POST /node/v1/deploy-stage", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			LeaseID string `json:"lease_id"`
			Stage   string `json:"stage"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		// Mirror the real control plane (internal/nodes registry): deploy
		// stages are accepted only for provisioning/active leases. A stage
		// for any other state is rejected — which is exactly what takes the
		// nodeagent into a crash loop if it ever deploys one (fix round 3).
		c.mu.Lock()
		st := c.servedState
		accepted := st == "provisioning" || st == "active"
		if accepted {
			c.stageCalls++
		}
		c.mu.Unlock()
		if !accepted {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"spec_version": nodes.SpecVersion,
				"error":        map[string]any{"code": "INVALID_STATE_TRANSITION", "http": 409, "detail": "deploy stage rejected for lease state " + st},
			})
			return
		}
		write(w, nodes.DeployStageResult{SpecVersion: nodes.SpecVersion, LeaseID: req.LeaseID, Stage: req.Stage, State: st})
	})
	mux.HandleFunc("POST /node/v1/healthcheck", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			LeaseID string `json:"lease_id"`
			Passed  bool   `json:"passed"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Passed {
			c.mu.Lock()
			assign := c.assignmentLocked("active")
			c.leasesHandler = assign
			c.mu.Unlock()
			write(w, nodes.HealthcheckResult{SpecVersion: nodes.SpecVersion, LeaseID: req.LeaseID, State: "active", Version: 1})
			return
		}
		write(w, nodes.HealthcheckResult{SpecVersion: nodes.SpecVersion, LeaseID: req.LeaseID, State: "failed", Version: 1})
	})
	mux.HandleFunc("POST /node/v1/pool-healthcheck", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			DeploymentID string `json:"deployment_id"`
			Passed       bool   `json:"passed"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		c.mu.Lock()
		c.poolReports++
		if req.Passed {
			c.poolState = "active"
		} else {
			c.poolState = "disabled"
		}
		c.mu.Unlock()
		state := "active"
		if !req.Passed {
			state = "disabled"
		}
		write(w, nodes.PoolHealthcheckResult{SpecVersion: nodes.SpecVersion, DeploymentID: req.DeploymentID, State: state})
	})
	mux.HandleFunc("GET /node/v1/desired-state", func(w http.ResponseWriter, _ *http.Request) {
		if c.poolMode {
			c.mu.Lock()
			state := c.poolState
			c.mu.Unlock()
			if state == "" {
				state = "provisioning"
			}
			if state == "disabled" {
				write(w, nodes.NodeState{SpecVersion: nodes.SpecVersion, NodeID: "nd_real", Status: nodes.NodeStatusAvailable})
				return
			}
			c.mu.Lock()
			assign := c.poolAssignmentLocked(state)
			c.mu.Unlock()
			status := nodes.NodeStatusAssigned
			if state == "active" {
				status = nodes.NodeStatusActive
			}
			write(w, nodes.NodeState{SpecVersion: nodes.SpecVersion, NodeID: "nd_real", Status: status, Pool: assign})
			return
		}
		c.mu.Lock()
		assign := c.assignmentLocked("active")
		c.leasesHandler = assign
		c.mu.Unlock()
		write(w, nodes.NodeState{SpecVersion: nodes.SpecVersion, NodeID: "nd_real", Status: nodes.NodeStatusActive, Assignment: assign})
	})
	mux.HandleFunc("POST /node/v1/usage-batches", func(w http.ResponseWriter, r *http.Request) {
		var batch nodes.UsageBatchInput
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		select {
		case c.batches <- batch:
		default:
		}
		write(w, nodes.UsageBatchResult{SpecVersion: nodes.SpecVersion, LeaseID: batch.LeaseID, BatchID: batch.BatchID, Accepted: true})
	})
	return mux
}

func (c *realControl) assignmentLocked(state string) *nodes.Assignment {
	return &nodes.Assignment{
		LeaseID: "ls_real", NodeID: "nd_real", ContractID: "ct_real", ContractHash: "sha256:" + strings.Repeat("ab", 32),
		Region: "cn-gd", Currency: "CNY", NodeClass: "dgx-spark-128g", NodeTrust: "platform",
		RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm",
		CtxIn: 4096, CtxOut: 512, State: state,
		EndpointKeyHashes: append([]string(nil), c.hashes...), UsageThrottled: c.throttled, Suspended: c.suspended,
	}
}

func TestRealNodeAgentWiresGatewayTunnelAndUsageSink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dir := t.TempDir()
	pki := newRealTestPKI(t, dir)
	const endpointKey = "qlk_cn-gd_REAL_NODEAGENT_TEST_KEY_0123456789"
	sum := sha256.Sum256([]byte(endpointKey))
	control := &realControl{hashes: []string{hex.EncodeToString(sum[:])}, batches: make(chan nodes.UsageBatchInput, 4)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: control.handler(), TLSConfig: pki.serverTLS}
	tlsLn := tls.NewListener(ln, pki.serverTLS)
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()

	// Pre-place the per-lease certificate (pluggable filesystem provider seam).
	leaseCA, err := tunnel.NewDevCA(time.Now)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := leaseCA.IssueLeaseCert("ls_real", "cn-gd", tunnel.DefaultEndpointDomain)
	if err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(dir, "lease-certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certDir, "ls-real.crt"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certDir, "ls-real.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "frpc.token")
	if err := os.WriteFile(tokenFile, []byte("test-frpc-token-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	frpcConfig := filepath.Join(dir, "frpc.json")
	launcher := &fakeLauncher{}
	cfg := Config{
		APIURL: "https://" + ln.Addr().String(), CertFile: pki.clientCertFile, KeyFile: pki.clientKeyFile,
		CAFile: pki.caFile, ServerName: "localhost", HeartbeatInterval: 50 * time.Millisecond,
		Runtime: "dev-cpu", Mode: "real", NodeID: "nd_real", GatewayAddr: "127.0.0.1:0",
		GatewayUpstreamURL: defaultGatewayUpstream, EndpointDomain: tunnel.DefaultEndpointDomain,
		LeaseCertDir: certDir, TunnelConfigPath: frpcConfig, TunnelTokenFile: tokenFile,
		TunnelServerAddr: "frps.dev.test", TunnelServerPort: 7000, TunnelTrustedCA: pki.caFile,
		TunnelServerName: "frps.dev.test", FRPCBinary: "frpc", Now: time.Now, Logger: testLogger(),
		tunnelLauncher: launcher,
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan error, 1)
	go func() { runDone <- runNode(runCtx, cfg) }()
	defer func() {
		runCancel()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			t.Error("real nodeagent did not stop")
		}
	}()

	// Wait until the tunnel supervisor has launched frpc for the lease proxy.
	// Windows rejects rename over an open file, so do not poll the config file
	// while the supervisor may be rewriting it; wait for launch calls to settle.
	deadline := time.Now().Add(10 * time.Second)
	for len(launcher.calls()) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("frpc was never launched: calls=%v", launcher.calls())
		}
		time.Sleep(20 * time.Millisecond)
	}
	firstCall := time.Now()
	for len(launcher.calls()) < 2 && time.Since(firstCall) < 500*time.Millisecond {
		time.Sleep(20 * time.Millisecond)
	}
	raw, rerr := os.ReadFile(frpcConfig)
	if rerr != nil {
		t.Fatalf("read frpc config: %v", rerr)
	}
	var doc struct {
		Proxies []struct {
			CustomDomains []string `json:"customDomains"`
			LocalIP       string   `json:"localIP"`
			LocalPort     int      `json:"localPort"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Proxies) != 1 {
		t.Fatalf("frpc config missing lease proxy: %s err=%v", raw, err)
	}
	localPort := doc.Proxies[0].LocalPort
	proxyDomain := doc.Proxies[0].CustomDomains[0]
	if doc.Proxies[0].LocalIP != "127.0.0.1" {
		t.Fatalf("frpc proxy localIP = %q", doc.Proxies[0].LocalIP)
	}
	if proxyDomain != "ls-real.cn-gd.ep.ql.example" {
		t.Fatalf("proxy domain = %q", proxyDomain)
	}
	if calls := launcher.calls(); len(calls) == 0 || len(calls[0]) < 2 || calls[0][0] != "-c" {
		t.Fatalf("frpc launcher calls = %v", calls)
	}

	// Wait until the gateway accepts requests with the pushed key hash.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: leaseCA.CertPool(), ServerName: proxyDomain, MinVersion: tls.VersionTLS12,
	}}}
	gatewayURL := fmt.Sprintf("https://127.0.0.1:%d/v1/chat/completions", localPort)
	call := func() (int, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, gatewayURL,
			strings.NewReader(`{"model":"DeepSeek-V4.1-Flash","messages":[{"role":"user","content":"hello real node"}]}`))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+endpointKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, raw, nil
	}
	var status int
	var body []byte
	deadline = time.Now().Add(10 * time.Second)
	for {
		var cerr error
		status, body, cerr = call()
		if cerr == nil && status == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("gateway request did not succeed: status=%d body=%s err=%v", status, body, cerr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(string(body), "dev-cpu ok") || !strings.Contains(string(body), `"usage"`) {
		t.Fatalf("gateway response = %s", body)
	}
	select {
	case batch := <-control.batches:
		if batch.LeaseID != "ls_real" || batch.BatchID == "" || batch.TokensIn <= 0 || batch.TokensOut <= 0 {
			t.Fatalf("usage batch = %+v", batch)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("gateway usage batch did not reach control channel")
	}

	// Cap throttle flag pushed via desired state is applied by the gateway.
	control.mu.Lock()
	control.throttled = true
	control.mu.Unlock()
	deadline = time.Now().Add(5 * time.Second)
	for {
		status, body, err = call()
		if err == nil && status == http.StatusTooManyRequests && strings.Contains(string(body), "CAP_REACHED") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("throttle not applied: status=%d body=%s err=%v", status, body, err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// v1.2 C-1: a suspended assignment stops the runtime in place (no wipe)
	// and the gateway serves 503 LEASE_SUSPENDED, winning over throttling.
	control.mu.Lock()
	control.suspended = true
	control.mu.Unlock()
	deadline = time.Now().Add(5 * time.Second)
	for {
		status, body, err = call()
		if err == nil && status == http.StatusServiceUnavailable && strings.Contains(string(body), "LEASE_SUSPENDED") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("suspension not applied: status=%d body=%s err=%v", status, body, err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Resume: the node restarts the stopped runtime and healthchecks it; the
	// lease is still throttled, so the gateway answers 429 again.
	control.mu.Lock()
	control.suspended = false
	control.mu.Unlock()
	deadline = time.Now().Add(5 * time.Second)
	for {
		status, body, err = call()
		if err == nil && status == http.StatusTooManyRequests && strings.Contains(string(body), "CAP_REACHED") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("resume not applied: status=%d body=%s err=%v", status, body, err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Unthrottle: the restarted runtime serves traffic end to end again.
	control.mu.Lock()
	control.throttled = false
	control.mu.Unlock()
	deadline = time.Now().Add(5 * time.Second)
	for {
		status, body, err = call()
		if err == nil && status == http.StatusOK && strings.Contains(string(body), "dev-cpu ok") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("resumed runtime not serving: status=%d body=%s err=%v", status, body, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestRealNodeAgentPoolDeployGatewayAndUsageSink (v1.2 B1-06): the real
// nodeagent reconciles a pool deployment — deploys the recipe through the
// supervisor (scope = deployment id), binds the gateway to the session-key
// hash + SNI domain, tunnels the pool endpoint, and forwards usage batches
// with contract_id/session_id. A qlk_ endpoint key is rejected 401 (pool
// scope accepts session keys only). When the control plane disables the
// deployment the node tears the pool down (gateway 401, tunnel unbound).
func TestRealNodeAgentPoolDeployGatewayAndUsageSink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	dir := t.TempDir()
	pki := newRealTestPKI(t, dir)
	const sessionKey = "qls_cn-gd_REAL_POOL_TEST_KEY_0123456789"
	sum := sha256.Sum256([]byte(sessionKey))
	control := &realControl{
		poolMode: true, poolState: "provisioning",
		poolHashes:     []string{hex.EncodeToString(sum[:])},
		poolContractID: "ct_pool_real", poolSessionID: "ss_pool_real",
		batches: make(chan nodes.UsageBatchInput, 4),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: control.handler(), TLSConfig: pki.serverTLS}
	tlsLn := tls.NewListener(ln, pki.serverTLS)
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()

	// Pre-place the per-deployment certificate (scoped by the deployment id,
	// same filesystem seam as lease certificates).
	leaseCA, err := tunnel.NewDevCA(time.Now)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := leaseCA.IssueLeaseCert("pd_REAL1", "cn-gd", tunnel.DefaultEndpointDomain)
	if err != nil {
		t.Fatalf("issue pool cert: %v", err)
	}
	certDir := filepath.Join(dir, "lease-certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certDir, "pd-real1.crt"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certDir, "pd-real1.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "frpc.token")
	if err := os.WriteFile(tokenFile, []byte("test-frpc-token-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	frpcConfig := filepath.Join(dir, "frpc.json")
	launcher := &fakeLauncher{}
	cfg := Config{
		APIURL: "https://" + ln.Addr().String(), CertFile: pki.clientCertFile, KeyFile: pki.clientKeyFile,
		CAFile: pki.caFile, ServerName: "localhost", HeartbeatInterval: 50 * time.Millisecond,
		Runtime: "dev-cpu", Mode: "real", NodeID: "nd_real", GatewayAddr: "127.0.0.1:0",
		GatewayUpstreamURL: defaultGatewayUpstream, EndpointDomain: tunnel.DefaultEndpointDomain,
		LeaseCertDir: certDir, TunnelConfigPath: frpcConfig, TunnelTokenFile: tokenFile,
		TunnelServerAddr: "frps.dev.test", TunnelServerPort: 7000, TunnelTrustedCA: pki.caFile,
		TunnelServerName: "frps.dev.test", FRPCBinary: "frpc", Now: time.Now, Logger: testLogger(),
		tunnelLauncher: launcher,
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan error, 1)
	go func() { runDone <- runNode(runCtx, cfg) }()
	defer func() {
		runCancel()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			t.Error("real nodeagent did not stop")
		}
	}()

	// Wait for the tunnel to launch frpc for the pool proxy and assert the
	// pool endpoint domain derives from the deployment id.
	deadline := time.Now().Add(10 * time.Second)
	for len(launcher.calls()) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("frpc was never launched for the pool proxy: calls=%v", launcher.calls())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Let the launch calls settle, then read the config once (Windows rejects
	// rename over an open file while the supervisor may rewrite it).
	firstCall := time.Now()
	for len(launcher.calls()) < 2 && time.Since(firstCall) < 500*time.Millisecond {
		time.Sleep(20 * time.Millisecond)
	}
	raw, rerr := os.ReadFile(frpcConfig)
	if rerr != nil {
		t.Fatalf("read frpc config: %v", rerr)
	}
	var doc struct {
		Proxies []struct {
			CustomDomains []string `json:"customDomains"`
			LocalIP       string   `json:"localIP"`
			LocalPort     int      `json:"localPort"`
		} `json:"proxies"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Proxies) != 1 {
		t.Fatalf("frpc config missing pool proxy: %s err=%v", raw, err)
	}
	localPort := doc.Proxies[0].LocalPort
	proxyDomain := doc.Proxies[0].CustomDomains[0]
	if doc.Proxies[0].LocalIP != "127.0.0.1" {
		t.Fatalf("frpc proxy localIP = %q", doc.Proxies[0].LocalIP)
	}
	if proxyDomain != "pd-real1.cn-gd.ep.ql.example" {
		t.Fatalf("pool proxy domain = %q, want pd-real1.cn-gd.ep.ql.example", proxyDomain)
	}

	// The gateway accepts the qls_ session key (with the pool SNI domain) and
	// the usage batch carries the contract/session owner.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: leaseCA.CertPool(), ServerName: proxyDomain, MinVersion: tls.VersionTLS12,
	}}}
	gatewayURL := fmt.Sprintf("https://127.0.0.1:%d/v1/chat/completions", localPort)
	call := func(token string) (int, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, gatewayURL,
			strings.NewReader(`{"model":"DeepSeek-V4.1-Flash","messages":[{"role":"user","content":"hello pool"}]}`))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, body, nil
	}
	var status int
	var body []byte
	deadline = time.Now().Add(10 * time.Second)
	for {
		var cerr error
		status, body, cerr = call(sessionKey)
		if cerr == nil && status == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pool gateway request did not succeed: status=%d body=%s err=%v", status, body, cerr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(string(body), "dev-cpu ok") || !strings.Contains(string(body), `"usage"`) {
		t.Fatalf("pool gateway response = %s", body)
	}
	select {
	case batch := <-control.batches:
		if batch.LeaseID != "" || batch.ContractID != "ct_pool_real" || batch.SessionID != "ss_pool_real" || batch.BatchID == "" {
			t.Fatalf("pool usage batch = %+v", batch)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pool usage batch did not reach control channel")
	}

	// A qlk_ endpoint key never authorizes the pool deployment: 401.
	status, body, err = call("qlk_cn-gd_REAL_POOL_ENDPOINT_KEY_0123456789")
	if err != nil || status != http.StatusUnauthorized || !strings.Contains(string(body), "UNAUTHENTICATED") {
		t.Fatalf("qlk_ key on pool: status=%d body=%s err=%v, want 401", status, body, err)
	}

	// Disable the deployment: the node tears the pool down (gateway 401 from
	// an unknown key, tunnel proxy unbound).
	control.mu.Lock()
	control.poolState = "disabled"
	control.mu.Unlock()
	deadline = time.Now().Add(10 * time.Second)
	for {
		status, _, err = call(sessionKey)
		if err == nil && status == http.StatusUnauthorized {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pool teardown not applied: status=%d err=%v", status, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The tunnel supervisor removes the proxy when the lease binding clears.
	deadline = time.Now().Add(10 * time.Second)
	for {
		raw, rerr := os.ReadFile(frpcConfig)
		if rerr == nil {
			var cleared struct {
				Proxies []struct {
					CustomDomains []string `json:"customDomains"`
				} `json:"proxies"`
			}
			if json.Unmarshal(raw, &cleared) == nil && len(cleared.Proxies) == 0 {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("frpc proxy not unbound after teardown: %s", raw)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestRealNodeAgentRestartDuringSuspension (v1.2 B0-07): after a nodeagent
// restart the in-memory instance map is empty, but the control plane still
// owns the assignment. A lease suspended at restart time has no local
// runtime — the nodeagent must still bind the gateway (endpoint key hashes,
// SNI domain, 503 flag) so the endpoint answers 503 LEASE_SUSPENDED instead
// of 401 UNAUTHENTICATED from an unknown key. On terminal release the lease
// is cleaned up: the SNI certificate and gateway binding are removed (requests
// fail the TLS handshake — the 503 state is gone) and the tunnel proxy is
// unbound (frpc config has no proxies).
func TestRealNodeAgentRestartDuringSuspension(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	dir := t.TempDir()
	pki := newRealTestPKI(t, dir)
	const endpointKey = "qlk_cn-gd_REAL_RESTART_SUSPENDED_KEY_0123"
	sum := sha256.Sum256([]byte(endpointKey))
	control := &realControl{
		hashes:        []string{hex.EncodeToString(sum[:])},
		stateOverride: "suspended", // the control plane serves a suspended lease: restart during suspension
		batches:       make(chan nodes.UsageBatchInput, 4),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: control.handler(), TLSConfig: pki.serverTLS}
	tlsLn := tls.NewListener(ln, pki.serverTLS)
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()

	// Pre-place the per-lease certificate (pluggable filesystem provider seam).
	leaseCA, err := tunnel.NewDevCA(time.Now)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := leaseCA.IssueLeaseCert("ls_real", "cn-gd", tunnel.DefaultEndpointDomain)
	if err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(dir, "lease-certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certDir, "ls-real.crt"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certDir, "ls-real.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	tokenFile := filepath.Join(dir, "frpc.token")
	if err := os.WriteFile(tokenFile, []byte("test-frpc-token-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	frpcConfig := filepath.Join(dir, "frpc.json")
	launcher := &fakeLauncher{}
	cfg := Config{
		APIURL: "https://" + ln.Addr().String(), CertFile: pki.clientCertFile, KeyFile: pki.clientKeyFile,
		CAFile: pki.caFile, ServerName: "localhost", HeartbeatInterval: 50 * time.Millisecond,
		Runtime: "dev-cpu", Mode: "real", NodeID: "nd_real", GatewayAddr: "127.0.0.1:0",
		GatewayUpstreamURL: defaultGatewayUpstream, EndpointDomain: tunnel.DefaultEndpointDomain,
		LeaseCertDir: certDir, TunnelConfigPath: frpcConfig, TunnelTokenFile: tokenFile,
		TunnelServerAddr: "frps.dev.test", TunnelServerPort: 7000, TunnelTrustedCA: pki.caFile,
		TunnelServerName: "frps.dev.test", FRPCBinary: "frpc", Now: time.Now, Logger: testLogger(),
		tunnelLauncher: launcher,
	}

	runCtx, runCancel := context.WithCancel(ctx)
	runDone := make(chan error, 1)
	go func() { runDone <- runNode(runCtx, cfg) }()
	defer func() {
		runCancel()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			t.Error("real nodeagent did not stop")
		}
	}()
	// If the node process exits early (e.g. a transient control-channel error
	// aborting the heartbeat loop), surface the real error instead of burning
	// the whole polling deadline.
	nodeExited := func(phase string) {
		select {
		case err := <-runDone:
			t.Fatalf("real nodeagent exited during %s: %v", phase, err)
		default:
		}
	}

	// The suspended lease's proxy must be registered (tunnel bound). The
	// supervisor writes the config and then launches frpc, so wait for the
	// SECOND launch call (initial proxy-less config + post-lease-update
	// rewrite). Do not poll the config file meanwhile: Windows rejects a
	// rename over a file whose handle is still held (e.g. by our own read),
	// and a failed rewrite would kill the tunnel supervisor.
	deadline := time.Now().Add(20 * time.Second)
	for len(launcher.calls()) < 2 {
		nodeExited("tunnel bind")
		if time.Now().After(deadline) {
			t.Fatalf("frpc never relaunched with the lease proxy: calls=%v", launcher.calls())
		}
		time.Sleep(20 * time.Millisecond)
	}
	var doc struct {
		Proxies []struct {
			LocalPort int `json:"localPort"`
		} `json:"proxies"`
	}
	var raw []byte
	raw, rerr := os.ReadFile(frpcConfig)
	if rerr != nil {
		t.Fatalf("read frpc config: %v", rerr)
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Proxies) != 1 {
		t.Fatalf("frpc config has %d proxies after lease update, want 1: %s", len(doc.Proxies), raw)
	}
	localPort := doc.Proxies[0].LocalPort

	// The suspended lease's endpoint must answer 503 LEASE_SUSPENDED over its
	// SNI virtual host — even though this process never deployed a local
	// runtime for it. Keep-alives are disabled so every call opens a fresh
	// TLS connection: after terminal cleanup the SNI certificate is gone and
	// only connections established BEFORE the cleanup would still be served.
	client := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: leaseCA.CertPool(), ServerName: "ls-real.cn-gd.ep.ql.example", MinVersion: tls.VersionTLS12},
	}}
	gatewayURL := fmt.Sprintf("https://127.0.0.1:%d/v1/chat/completions", localPort)
	call := func() (int, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, gatewayURL,
			strings.NewReader(`{"model":"DeepSeek-V4.1-Flash","messages":[{"role":"user","content":"hello restarted node"}]}`))
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+endpointKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, body, nil
	}
	var status int
	var body []byte
	deadline = time.Now().Add(20 * time.Second)
	for {
		var cerr error
		status, body, cerr = call()
		if cerr == nil && status == http.StatusServiceUnavailable && strings.Contains(string(body), "LEASE_SUSPENDED") {
			break
		}
		nodeExited("suspended endpoint poll")
		if time.Now().After(deadline) {
			t.Fatalf("suspended endpoint after restart = %d %q err=%v, want 503 LEASE_SUSPENDED", status, body, cerr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// A suspended lease produces no upstream traffic and no usage batches.
	time.Sleep(200 * time.Millisecond)
	if got := len(control.batches); got != 0 {
		t.Fatalf("usage batches while suspended = %d, want 0", got)
	}

	// v1.2 B0-07 fix round 3 (N1): expiring/terminating after a restart must
	// NOT trigger re-provisioning. The control plane accepts deploy stages
	// only for provisioning/active leases, so a Deploy here would be
	// rejected and the heartbeat loop (which exits on error) would crash in
	// a loop, taking the whole node offline. The node must stay alive and
	// inert: no deploy, no stage reports, endpoint not serving.
	expectInert := func(servedState string) {
		control.mu.Lock()
		hbBefore, stagesBefore := control.heartbeats, control.stageCalls
		control.mu.Unlock()
		deadline := time.Now().Add(20 * time.Second)
		for {
			control.mu.Lock()
			hb, stages := control.heartbeats, control.stageCalls
			control.mu.Unlock()
			if stages > stagesBefore {
				t.Fatalf("deploy stages accepted for %s lease (before=%d now=%d), want none", servedState, stagesBefore, stages)
			}
			if hb >= hbBefore+2 {
				break // two clean heartbeats: onStep ran and the node is alive
			}
			nodeExited("inert " + servedState + " poll")
			if time.Now().After(deadline) {
				t.Fatalf("node did not keep heartbeating in %s state (heartbeats=%d): it exited", servedState, hb)
			}
			time.Sleep(50 * time.Millisecond)
		}
		var cerr error
		status, body, cerr = call()
		if status != http.StatusServiceUnavailable || !strings.Contains(string(body), "LEASE_SUSPENDED") {
			t.Fatalf("endpoint in %s state = %d %q err=%v, want 503 LEASE_SUSPENDED (inert: no deploy)", servedState, status, body, cerr)
		}
	}
	control.mu.Lock()
	control.stateOverride = "expiring"
	control.mu.Unlock()
	expectInert("expiring")
	control.mu.Lock()
	control.stateOverride = "terminating"
	control.mu.Unlock()
	expectInert("terminating")

	// Resume after restart (v1.2 B0-07 fix round 2): the control plane flips
	// the lease back to active. No local instance exists (the process
	// "restarted" during suspension) and the control plane reports active
	// rather than provisioning, so its deployer callback never fires — the
	// nodeagent must re-provision on its own: deploy the runtime, clear the
	// stale 503 flag, and serve the endpoint again.
	control.mu.Lock()
	control.stateOverride = "active"
	control.mu.Unlock()
	deadline = time.Now().Add(20 * time.Second)
	for {
		var cerr error
		status, body, cerr = call()
		if cerr == nil && status == http.StatusOK && strings.Contains(string(body), "dev-cpu ok") {
			break
		}
		nodeExited("resumed endpoint poll")
		if time.Now().After(deadline) {
			t.Fatalf("resumed endpoint after restart = %d %q err=%v, want 200 dev-cpu ok (no stale 503)", status, body, cerr)
		}
		time.Sleep(50 * time.Millisecond)
	}
	select {
	case batch := <-control.batches:
		if batch.LeaseID != "ls_real" {
			t.Fatalf("usage batch after resume = %+v, want lease ls_real", batch)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("usage batch after resume did not reach control channel")
	}
	// The resume re-provision reports exactly the four deploy stages (the
	// control plane accepts them because the lease is active); the inert
	// expiring/terminating phases reported none.
	control.mu.Lock()
	stages := control.stageCalls
	control.mu.Unlock()
	if stages != 4 {
		t.Fatalf("accepted deploy stages after resume = %d, want 4 (scheduling pulling healthcheck ready)", stages)
	}

	// Terminal release: the control plane reports the lease terminated. The
	// node must clean up — the SNI certificate and the gateway binding go
	// away (requests fail the TLS handshake, so the 503 state is gone) and the
	// tunnel proxy is unbound.
	control.mu.Lock()
	control.suspended = false
	control.stateOverride = "terminated"
	control.mu.Unlock()
	deadline = time.Now().Add(20 * time.Second)
	var lastStatus int
	var lastBody []byte
	for {
		var cerr error
		lastStatus, lastBody, cerr = call()
		if cerr != nil {
			break // the SNI certificate is gone: new connections fail the TLS handshake
		}
		nodeExited("terminal handshake poll")
		if time.Now().After(deadline) {
			t.Fatalf("terminal cleanup incomplete: last status=%d body=%s", lastStatus, lastBody)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The proxy-removal rewrite happens before the third launch, so wait for
	// the launch count (same Windows-rename reason as above) and read the
	// config exactly once.
	for len(launcher.calls()) < 3 {
		nodeExited("terminal tunnel unbind")
		if time.Now().After(deadline) {
			t.Fatalf("frpc never relaunched without the lease proxy: calls=%v", launcher.calls())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if raw, rerr := os.ReadFile(frpcConfig); rerr != nil {
		t.Fatalf("read frpc config: %v", rerr)
	} else if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Proxies) != 0 {
		t.Fatalf("tunnel proxy not unbound after terminal release: %s", raw)
	}
}
