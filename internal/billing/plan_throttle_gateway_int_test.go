package billing_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/nodeagent/gateway"
)

func billingGatewayTLS(t *testing.T) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "gateway-throttle-test"},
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
	certPool := x509.NewCertPool()
	certPool.AddCert(cert)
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
	return certPool, pair
}

type billingUsageSink struct {
	batches int64
}

func (s *billingUsageSink) EmitUsageBatch(context.Context, gateway.UsageBatch) error {
	atomic.AddInt64(&s.batches, 1)
	return nil
}

// TestInt_PlanHardStopThrottleToDesiredStateToGateway429 pins the DB-backed
// end-to-end seam recorded by the B2/B4 security reviews: a real hard_stop
// plan quota exhaustion writes plan_quotas.throttled, the real
// ListActiveTokenSessionsForDeployment desired-state path carries it to the
// node, and the production gateway answers 429 CAP_REACHED before upstream
// or metering (no usage batch emitted, no upstream call).
func TestInt_PlanHardStopThrottleToDesiredStateToGateway429(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("thr%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 5_000_000, 0, tokencontract.OverflowHardStop)

	nodeID := "nd_" + suffix
	depID := "pd_" + suffix
	poolKeyID := "ek_" + suffix
	sessionID := "ts_" + suffix
	poolKey := "qlk_cn-gd_" + suffix
	sessionKey := "qls_cn-gd_" + suffix
	certSum := sha256.Sum256([]byte("thr-node-" + suffix))
	if _, err := pool.Exec(ctx, `INSERT INTO nodes
		(id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'active', $3)`,
		nodeID, "sha256:"+hex.EncodeToString(certSum[:]), now); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO pool_deployments
		(id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', $3, $3)`,
		depID, nodeID, now); err != nil {
		t.Fatalf("seed pool deployment: %v", err)
	}
	poolKeyHash := sha256.Sum256([]byte(poolKey))
	if _, err := pool.Exec(ctx, `INSERT INTO endpoint_keys
		(id, lease_id, key_hash, last4, created_at, expires_at, revoked_at, contract_id, scope_kind)
		VALUES ($1, NULL, $2, 'aaaa', $3, NULL, NULL, $4, 'plan')`,
		poolKeyID, poolKeyHash[:], now, planID); err != nil {
		t.Fatalf("seed plan pool key: %v", err)
	}
	sessionHash := sha256.Sum256([]byte(sessionKey))
	if _, err := pool.Exec(ctx, `INSERT INTO token_sessions
		(id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, 'bbbb', 'cn-gd', $6, $7)`,
		sessionID, planID, poolKeyID, depID, sessionHash[:], now, now.Add(2*time.Hour)); err != nil {
		t.Fatalf("seed token session: %v", err)
	}

	billingSvc := newFlowBillingService(t, pool, platform, now)
	// Batch 1 partially exhausts input but leaves output quota -> no throttle.
	insertFlowUsageBatch(t, ctx, pool, nodeID, "ub_c1_"+suffix, planID, "", 11_000_000, 2_000_000, 0, now)
	if _, err := billingSvc.RunUsageIngest(ctx); err != nil {
		t.Fatalf("RunUsageIngest batch1: %v", err)
	}
	assertPlanQuotas(t, ctx, pool, planID, 0, 3_000_000, 0, false)

	// Batch 2 exhausts the last bucket through the real hard_stop ingest tx.
	insertFlowUsageBatch(t, ctx, pool, nodeID, "ub_c2_"+suffix, planID, "", 1_000_000, 3_000_000, 0, now)
	results, err := billingSvc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("RunUsageIngest batch2: %v", err)
	}
	var throttledResult bool
	for _, r := range results {
		if r.ContractID == planID && r.BatchID == "ub_c2_"+suffix {
			throttledResult = r.Throttled
		}
	}
	if !throttledResult {
		t.Fatalf("batch2 result not throttled: %+v", results)
	}
	assertPlanQuotas(t, ctx, pool, planID, 0, 0, 0, true)

	// Real desired-state SQL carries the flag to the node binding.
	nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}
	state, err := nodesSvc.DesiredState(ctx, nodeID)
	if err != nil {
		t.Fatalf("DesiredState: %v", err)
	}
	if state.Pool == nil || state.Pool.DeploymentID != depID {
		t.Fatalf("desired pool = %+v, want deployment %s", state.Pool, depID)
	}
	var binding *nodes.PoolKeyBinding
	for i := range state.Pool.SessionKeys {
		if state.Pool.SessionKeys[i].SessionID == sessionID {
			binding = &state.Pool.SessionKeys[i]
		}
	}
	if binding == nil || !binding.Throttled || binding.ContractID != planID {
		t.Fatalf("desired binding = %+v, want throttled plan session %s", binding, sessionID)
	}
	rawKeyHash, err := hex.DecodeString(binding.KeyHashHex)
	if err != nil || len(rawKeyHash) != sha256.Size {
		t.Fatalf("desired key hash = %q err=%v", binding.KeyHashHex, err)
	}

	// Feed the desired-state binding into the production gateway.
	certPool, pair := billingGatewayTLS(t)
	var upstreamCalls int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&upstreamCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":2,"completion_tokens":1}}`)
	}))
	defer upstream.Close()
	sink := &billingUsageSink{}
	gw, err := gateway.New(gateway.Config{
		NodeID:      nodeID,
		UpstreamURL: upstream.URL,
		TLSConfig:   &tls.Config{Certificates: []tls.Certificate{pair}},
		Sink:        sink,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	if err := gw.SetPoolDeployment(depID, upstream.URL, "", []gateway.PoolBinding{{
		KeyHash: rawKeyHash, ContractID: binding.ContractID, SessionID: binding.SessionID,
		ExpiresAt: binding.ExpiresAt, Throttled: binding.Throttled,
	}}); err != nil {
		t.Fatalf("SetPoolDeployment: %v", err)
	}
	ln, err := gw.Listen()
	if err != nil {
		t.Fatalf("Gateway.Listen: %v", err)
	}
	serveCtx, cancel := context.WithCancel(ctx)
	serveDone := make(chan error, 1)
	go func() { serveDone <- gw.Serve(serveCtx, ln) }()
	defer func() {
		cancel()
		select {
		case err := <-serveDone:
			if err != nil {
				t.Errorf("gateway.Serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("gateway did not shut down")
		}
	}()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: certPool, MinVersion: tls.VersionTLS12,
	}}}
	req, err := http.NewRequest(http.MethodPost, "https://"+ln.Addr().String()+"/v1/chat/completions",
		strings.NewReader(`{"model":"DeepSeek-V4.1-Flash"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+sessionKey)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("gateway request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(string(body), "CAP_REACHED") {
		t.Fatalf("throttled plan gateway response = %d %s, want 429 CAP_REACHED", resp.StatusCode, body)
	}
	if got := atomic.LoadInt64(&upstreamCalls); got != 0 {
		t.Fatalf("throttled plan reached upstream %d times, want 0", got)
	}
	if got := atomic.LoadInt64(&sink.batches); got != 0 {
		t.Fatalf("throttled plan emitted %d usage batches, want 0", got)
	}
}
