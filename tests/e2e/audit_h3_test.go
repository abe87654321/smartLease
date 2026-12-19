package e2e

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/nodeagent/tunnel"
)

type auditH3Control struct {
	mu        sync.Mutex
	hashes    []string
	throttled bool
	active    bool
	batches   chan nodes.UsageBatchInput
}

func (c *auditH3Control) assignment(state string) *nodes.Assignment {
	c.mu.Lock()
	defer c.mu.Unlock()
	hashes := append([]string(nil), c.hashes...)
	return &nodes.Assignment{
		LeaseID: "ls_real", NodeID: "nd_real", ContractID: "ct_real",
		ContractHash: "sha256:" + strings.Repeat("ab", 32),
		Region:       "cn-gd", Currency: "CNY", NodeClass: "dgx-spark-128g", NodeTrust: "platform",
		RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm",
		CtxIn: 4096, CtxOut: 512, State: state, EndpointKeyHashes: hashes, UsageThrottled: c.throttled,
	}
}

func (c *auditH3Control) handler() http.Handler {
	mux := http.NewServeMux()
	write := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("POST /node/v1/heartbeat", func(w http.ResponseWriter, _ *http.Request) {
		c.mu.Lock()
		active := c.active
		c.mu.Unlock()
		if active {
			write(w, nodes.NodeState{SpecVersion: nodes.SpecVersion, NodeID: "nd_real", Status: nodes.NodeStatusActive, Assignment: c.assignment("active")})
			return
		}
		write(w, nodes.NodeState{SpecVersion: nodes.SpecVersion, NodeID: "nd_real", Status: nodes.NodeStatusAssigned, Assignment: c.assignment("provisioning")})
	})
	mux.HandleFunc("POST /node/v1/deploy-stage", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			LeaseID string `json:"lease_id"`
			Stage   string `json:"stage"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		write(w, nodes.DeployStageResult{SpecVersion: nodes.SpecVersion, LeaseID: req.LeaseID, Stage: req.Stage, State: "provisioning"})
	})
	mux.HandleFunc("POST /node/v1/healthcheck", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			LeaseID string `json:"lease_id"`
			Passed  bool   `json:"passed"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Passed {
			c.mu.Lock()
			c.active = true
			c.mu.Unlock()
			write(w, nodes.HealthcheckResult{SpecVersion: nodes.SpecVersion, LeaseID: req.LeaseID, State: "active", Version: 1})
			return
		}
		write(w, nodes.HealthcheckResult{SpecVersion: nodes.SpecVersion, LeaseID: req.LeaseID, State: "failed", Version: 1})
	})
	mux.HandleFunc("GET /node/v1/desired-state", func(w http.ResponseWriter, _ *http.Request) {
		c.mu.Lock()
		c.active = true
		c.mu.Unlock()
		write(w, nodes.NodeState{SpecVersion: nodes.SpecVersion, NodeID: "nd_real", Status: nodes.NodeStatusActive, Assignment: c.assignment("active")})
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

// Binary-level acceptance for audit H3: real nodeagent mode wires control
// channel, supervisor (dev-cpu runtime), gateway and frpc tunnel config/process
// using a stub frpc process (real frps/frpc container flow and per-lease CA
// issuance remain the deferred integration item).
func TestInt_AuditH3RealNodeAgentBinary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	nodeagentBin := filepath.Join(binDir, "nodeagent"+exe)
	build := exec.CommandContext(ctx, "go", "build", "-o", nodeagentBin, "./cmd/nodeagent")
	build.Dir = repoRoot
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build nodeagent: %v\n%s", err, out)
	}
	stubSrcDir := filepath.Join(binDir, "frpcstub")
	if err := os.MkdirAll(stubSrcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stubSrc := `package main

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func main() {
	if p := os.Getenv("FRPC_STUB_LOG"); p != "" {
		if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			fmt.Fprintf(f, "%d %s\n", os.Getpid(), strings.Join(os.Args, " "))
			_ = f.Close()
		}
	}
	time.Sleep(10 * time.Minute)
}
`
	if err := os.WriteFile(filepath.Join(stubSrcDir, "main.go"), []byte(stubSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	stubBin := filepath.Join(binDir, "frpc"+exe)
	stubBuild := exec.CommandContext(ctx, "go", "build", "-o", stubBin, ".")
	stubBuild.Dir = stubSrcDir
	stubBuild.Env = append(os.Environ(), "GO111MODULE=off")
	if out, err := stubBuild.CombinedOutput(); err != nil {
		t.Fatalf("go build frpc stub: %v\n%s", err, out)
	}

	dir := t.TempDir()
	pki, err := a118CreatePKI(t, filepath.Join(dir, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, err := nodes.LoadServerTLSConfig(pki.serverCertFile, pki.serverKeyFile, pki.caCertFile)
	if err != nil {
		t.Fatalf("server TLS: %v", err)
	}
	const endpointKey = "qlk_cn-gd_REAL_NODEAGENT_BINARY_KEY_0123456789"
	sum := sha256.Sum256([]byte(endpointKey))
	stubLog := filepath.Join(dir, "frpc-stub.log")
	control := &auditH3Control{hashes: []string{hex.EncodeToString(sum[:])}, batches: make(chan nodes.UsageBatchInput, 4)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: control.handler(), TLSConfig: serverTLS}
	go func() { _ = srv.Serve(tls.NewListener(ln, serverTLS)) }()
	defer srv.Close()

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
	gwPortStr := freePort(t)
	gwPort, err := strconv.Atoi(gwPortStr)
	if err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(),
		"NODE_API_URL=https://"+ln.Addr().String(),
		"NODE_CERT_FILE="+pki.clientCertFile,
		"NODE_KEY_FILE="+pki.clientKeyFile,
		"NODE_CA_FILE="+pki.caCertFile,
		"NODE_SERVER_NAME=localhost",
		"NODE_HEARTBEAT_INTERVAL=50ms",
		"NODE_RUNTIME=dev-cpu",
		"NODE_MODE=real",
		"NODE_ID=nd_real",
		"NODE_GATEWAY_ADDR=127.0.0.1:"+gwPortStr,
		"NODE_ENDPOINT_DOMAIN="+tunnel.DefaultEndpointDomain,
		"NODE_LEASE_CERT_DIR="+certDir,
		"NODE_TUNNEL_CONFIG="+frpcConfig,
		"NODE_TUNNEL_TOKEN_FILE="+tokenFile,
		"NODE_TUNNEL_SERVER_ADDR=frps.dev.test",
		"NODE_TUNNEL_SERVER_PORT=7000",
		"NODE_TUNNEL_CA_FILE="+pki.caCertFile,
		"NODE_TUNNEL_SERVER_NAME=frps.dev.test",
		"NODE_FRPC_BIN="+stubBin,
		"FRPC_STUB_LOG="+stubLog,
	)
	nodeProc := a118StartProcess(t, ctx, nodeagentBin, env, "nodeagent-audit-h3")
	defer func() {
		nodeProc.stop()
		if raw, err := os.ReadFile(stubLog); err == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
				fields := strings.Fields(line)
				if len(fields) == 0 {
					continue
				}
				var pid int
				if _, err := fmt.Sscanf(fields[0], "%d", &pid); err == nil && pid > 0 {
					if proc, err := os.FindProcess(pid); err == nil {
						_ = proc.Kill()
					}
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: leaseCA.CertPool(), ServerName: "ls-real.cn-gd." + tunnel.DefaultEndpointDomain, MinVersion: tls.VersionTLS12,
	}}}
	gatewayURL := fmt.Sprintf("https://127.0.0.1:%d/v1/chat/completions", gwPort)
	call := func() (int, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, gatewayURL,
			strings.NewReader(`{"model":"DeepSeek-V4.1-Flash","messages":[{"role":"user","content":"hello binary real node"}]}`))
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
	deadline := time.Now().Add(20 * time.Second)
	var status int
	var body []byte
	for {
		var cerr error
		status, body, cerr = call()
		if cerr == nil && status == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("gateway request failed: status=%d body=%s err=%v\nlogs:\n%s", status, body, cerr, nodeProc.logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(string(body), "dev-cpu ok") {
		t.Fatalf("gateway body = %s", body)
	}
	select {
	case batch := <-control.batches:
		if batch.LeaseID != "ls_real" || batch.TokensIn <= 0 || batch.TokensOut <= 0 {
			t.Fatalf("usage batch = %+v", batch)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no usage batch reported\nlogs:\n%s", nodeProc.logs.String())
	}
	// Wait for the stub frpc launches to settle before reading the config
	// (Windows rejects rename over an open file while the supervisor rewrites).
	stubDeadline := time.Now().Add(10 * time.Second)
	firstStub := time.Time{}
	for {
		raw, rerr := os.ReadFile(stubLog)
		if rerr == nil {
			lines := 0
			for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
				if strings.TrimSpace(l) != "" {
					lines++
				}
			}
			if lines >= 1 && firstStub.IsZero() {
				firstStub = time.Now()
			}
			if lines >= 2 || (!firstStub.IsZero() && time.Since(firstStub) > 800*time.Millisecond) {
				break
			}
		}
		if time.Now().After(stubDeadline) {
			t.Fatalf("frpc stub never started\nlogs:\n%s", nodeProc.logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)
	var rawCfg []byte
	var doc struct {
		Proxies []struct {
			CustomDomains []string `json:"customDomains"`
			LocalPort     int      `json:"localPort"`
		} `json:"proxies"`
	}
	cfgDeadline := time.Now().Add(5 * time.Second)
	for {
		rawCfg, err = os.ReadFile(frpcConfig)
		if err == nil && json.Unmarshal(rawCfg, &doc) == nil && len(doc.Proxies) == 1 {
			break
		}
		if time.Now().After(cfgDeadline) {
			t.Fatalf("frpc config = %s err=%v\nlogs:\n%s", rawCfg, err, nodeProc.logs.String())
		}
		time.Sleep(150 * time.Millisecond)
	}
	if doc.Proxies[0].LocalPort != gwPort || doc.Proxies[0].CustomDomains[0] != "ls-real.cn-gd."+tunnel.DefaultEndpointDomain {
		t.Fatalf("frpc config = %s\nlogs:\n%s", rawCfg, nodeProc.logs.String())
	}
	control.mu.Lock()
	control.throttled = true
	control.mu.Unlock()
	deadline = time.Now().Add(10 * time.Second)
	for {
		var cerr error
		status, body, cerr = call()
		if cerr == nil && status == http.StatusTooManyRequests && strings.Contains(string(body), "CAP_REACHED") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("throttle not applied: status=%d body=%s err=%v\nlogs:\n%s", status, body, cerr, nodeProc.logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}
