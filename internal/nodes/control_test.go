package nodes_test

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
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/region"
)

func validNodeInput() nodes.RegisterInput {
	return nodes.RegisterInput{
		ID:            "nd_test1",
		RegionID:      "cn-gd",
		NodeClass:     "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity,
		Trust:         nodes.TrustPlatform,
		CertFp:        "sha256:" + strings.Repeat("ab", 32),
	}
}

func TestNodeInputValidate(t *testing.T) {
	cat := nodes.DefaultCatalog()
	regions := region.DefaultRegistry()
	valid := validNodeInput()
	if err := valid.Validate(cat, regions); err != nil {
		t.Fatalf("valid input rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*nodes.RegisterInput)
	}{
		{"empty id", func(in *nodes.RegisterInput) { in.ID = "" }},
		{"bad id", func(in *nodes.RegisterInput) { in.ID = "bad id" }},
		{"unknown region", func(in *nodes.RegisterInput) { in.RegionID = "zz-nowhere" }},
		{"unknown node class", func(in *nodes.RegisterInput) { in.NodeClass = "missing" }},
		{"invalid location class", func(in *nodes.RegisterInput) { in.LocationClass = "moon" }},
		{"location class not offered for machine", func(in *nodes.RegisterInput) { in.LocationClass = nodes.LocationSameRegion }},
		{"invalid trust", func(in *nodes.RegisterInput) { in.Trust = "third_party" }},
		{"trust not offered for machine", func(in *nodes.RegisterInput) { in.Trust = nodes.TrustCommunity }},
		{"empty cert fp", func(in *nodes.RegisterInput) { in.CertFp = "" }},
		{"malformed cert fp", func(in *nodes.RegisterInput) { in.CertFp = "cert-fp" }},
		{"short cert fp", func(in *nodes.RegisterInput) { in.CertFp = "sha256:abcd" }},
		{"uppercase cert fp", func(in *nodes.RegisterInput) { in.CertFp = "sha256:" + strings.Repeat("AB", 32) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := valid
			tt.mutate(&in)
			if err := in.Validate(cat, regions); !errors.Is(err, nodes.ErrInvalidNode) {
				t.Fatalf("Validate() error = %v, want ErrInvalidNode", err)
			}
		})
	}
}

func TestCertFingerprint(t *testing.T) {
	ca := newTestCA(t)
	cert := ca.issue(t, "client", true)
	fp := nodes.CertFingerprint(cert)
	sum := sha256.Sum256(cert.Raw)
	want := "sha256:" + hex.EncodeToString(sum[:])
	if fp != want {
		t.Fatalf("CertFingerprint = %q, want %q", fp, want)
	}
	if len(fp) != len("sha256:")+64 {
		t.Fatalf("fingerprint length = %d", len(fp))
	}
	if fp != nodes.CertFingerprint(cert) {
		t.Fatal("CertFingerprint is not deterministic")
	}
}

type fakeControlBackend struct {
	authenticate func(context.Context, string) (nodes.Node, error)
	heartbeat    func(context.Context, string, time.Duration) (nodes.NodeState, error)
	desired      func(context.Context, string) (nodes.NodeState, error)
	healthcheck  func(context.Context, string, string, bool) (nodes.HealthcheckResult, error)
	poolHealth   func(context.Context, string, string, bool) (nodes.PoolHealthcheckResult, error)
	deployStage  func(context.Context, string, string, string) (nodes.DeployStageResult, error)

	lastNodeID       string
	lastWait         time.Duration
	lastLease        string
	lastStage        string
	lastPassed       bool
	healthCalls      int
	usageBatch       func(nodeID string, batch nodes.UsageBatchInput) (nodes.UsageBatchResult, error)
	requestOutcome   func(nodeID string, batch nodes.RequestOutcomeInput) (nodes.RequestOutcomeResult, error)
	outcomeCalls     int
	lastOutcome      nodes.RequestOutcomeInput
	drain            func(context.Context, string) (nodes.DrainCompleteResult, error)
	drainCalls       int
	claimCode        func(ctx context.Context, nodeID string) (nodes.ClaimCodeResult, error)
	claimCodeCalls   int
	tunnelCredential func(ctx context.Context, nodeID string) (nodes.TunnelCredentialResult, error)
}

func (f *fakeControlBackend) Authenticate(ctx context.Context, certFp string) (nodes.Node, error) {
	if f.authenticate != nil {
		return f.authenticate(ctx, certFp)
	}
	return nodes.Node{}, nodes.ErrNodeNotFound
}

func (f *fakeControlBackend) Heartbeat(ctx context.Context, nodeID string, wait time.Duration) (nodes.NodeState, error) {
	f.lastNodeID = nodeID
	f.lastWait = wait
	if f.heartbeat != nil {
		return f.heartbeat(ctx, nodeID, wait)
	}
	return nodes.NodeState{SpecVersion: "1.1", NodeID: nodeID, Status: nodes.NodeStatusAvailable}, nil
}

func (f *fakeControlBackend) DesiredState(ctx context.Context, nodeID string) (nodes.NodeState, error) {
	f.lastNodeID = nodeID
	if f.desired != nil {
		return f.desired(ctx, nodeID)
	}
	return nodes.NodeState{SpecVersion: "1.1", NodeID: nodeID, Status: nodes.NodeStatusAvailable}, nil
}

func (f *fakeControlBackend) ReportHealthcheck(ctx context.Context, nodeID, leaseID string, passed bool) (nodes.HealthcheckResult, error) {
	f.lastNodeID = nodeID
	f.lastLease = leaseID
	f.lastPassed = passed
	f.healthCalls++
	if f.healthcheck != nil {
		return f.healthcheck(ctx, nodeID, leaseID, passed)
	}
	return nodes.HealthcheckResult{LeaseID: leaseID, State: "active", Version: 3, LedgerSeq: 2}, nil
}

func (f *fakeControlBackend) ReportDeployStage(ctx context.Context, nodeID, leaseID, stage string) (nodes.DeployStageResult, error) {
	f.lastNodeID = nodeID
	f.lastLease = leaseID
	f.lastStage = stage
	if f.deployStage != nil {
		return f.deployStage(ctx, nodeID, leaseID, stage)
	}
	return nodes.DeployStageResult{LeaseID: leaseID, Stage: stage, State: "provisioning", Version: 2}, nil
}

func (f *fakeControlBackend) ReportPoolHealthcheck(ctx context.Context, nodeID, deploymentID string, passed bool) (nodes.PoolHealthcheckResult, error) {
	f.lastNodeID = nodeID
	f.lastLease = deploymentID
	f.lastPassed = passed
	f.healthCalls++
	if f.poolHealth != nil {
		return f.poolHealth(ctx, nodeID, deploymentID, passed)
	}
	return nodes.PoolHealthcheckResult{SpecVersion: nodes.SpecVersion, DeploymentID: deploymentID, State: nodes.PoolStatusActive}, nil
}

func (f *fakeControlBackend) ReportUsageBatch(_ context.Context, nodeID string, batch nodes.UsageBatchInput) (nodes.UsageBatchResult, error) {
	f.lastNodeID = nodeID
	f.lastLease = batch.LeaseID
	if f.usageBatch != nil {
		return f.usageBatch(nodeID, batch)
	}
	return nodes.UsageBatchResult{SpecVersion: nodes.SpecVersion, LeaseID: batch.LeaseID, BatchID: batch.BatchID, Accepted: true}, nil
}

func (f *fakeControlBackend) ReportRequestOutcomes(_ context.Context, nodeID string, batch nodes.RequestOutcomeInput) (nodes.RequestOutcomeResult, error) {
	f.lastNodeID = nodeID
	f.lastOutcome = batch
	f.outcomeCalls++
	if f.requestOutcome != nil {
		return f.requestOutcome(nodeID, batch)
	}
	return nodes.RequestOutcomeResult{SpecVersion: nodes.SpecVersion, BatchID: batch.BatchID, DeploymentID: batch.DeploymentID, Accepted: true}, nil
}

func (f *fakeControlBackend) ReportDrainComplete(ctx context.Context, nodeID string) (nodes.DrainCompleteResult, error) {
	f.lastNodeID = nodeID
	f.drainCalls++
	if f.drain != nil {
		return f.drain(ctx, nodeID)
	}
	return nodes.DrainCompleteResult{SpecVersion: nodes.SpecVersion, NodeID: nodeID, Status: nodes.DrainCompleteStatusNoActiveDrain}, nil
}

func (f *fakeControlBackend) IssueClaimCode(ctx context.Context, nodeID string) (nodes.ClaimCodeResult, error) {
	f.lastNodeID = nodeID
	f.claimCodeCalls++
	if f.claimCode != nil {
		return f.claimCode(ctx, nodeID)
	}
	return nodes.ClaimCodeResult{SpecVersion: nodes.SpecVersion, NodeID: nodeID, ClaimCode: "qnc_test"}, nil
}

func (f *fakeControlBackend) IssueTunnelCredential(ctx context.Context, nodeID string) (nodes.TunnelCredentialResult, error) {
	f.lastNodeID = nodeID
	if f.tunnelCredential != nil {
		return f.tunnelCredential(ctx, nodeID)
	}
	return nodes.TunnelCredentialResult{SpecVersion: nodes.SpecVersion, NodeID: nodeID, Token: "qft_test", Version: 1}, nil
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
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
	return &testCA{cert: cert, key: key, pool: pool}
}

func (c *testCA) issue(t *testing.T, commonName string, client bool) *x509.Certificate {
	t.Helper()
	cert, _ := c.issueKeyPair(t, commonName, client)
	return cert
}

func (c *testCA) issueKeyPair(t *testing.T, commonName string, client bool) (*x509.Certificate, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if client {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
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
	return cert, pair
}

func verifiedTLSRequest(method, path string, body []byte, cert *x509.Certificate, verified bool) *http.Request {
	var r *http.Request
	if body != nil {
		r = httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	if verified {
		r.TLS.VerifiedChains = [][]*x509.Certificate{{cert}}
	}
	return r
}

func TestControlRequiresVerifiedClientCert(t *testing.T) {
	ca := newTestCA(t)
	known := ca.issue(t, "known-node", true)
	unknown := ca.issue(t, "unknown-node", true)

	backend := &fakeControlBackend{
		authenticate: func(_ context.Context, fp string) (nodes.Node, error) {
			if fp == nodes.CertFingerprint(known) {
				return nodes.Node{ID: "nd_known", CertFp: fp, Status: nodes.NodeStatusAvailable}, nil
			}
			return nodes.Node{}, nodes.ErrNodeNotFound
		},
	}
	h, err := nodes.NewControlHandler(backend)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		request  func() *http.Request
		wantCode int
	}{
		{
			name: "no TLS",
			request: func() *http.Request {
				return httptest.NewRequest(http.MethodPost, "/node/v1/heartbeat", strings.NewReader(`{}`))
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "unverified cert",
			request: func() *http.Request {
				return verifiedTLSRequest(http.MethodPost, "/node/v1/heartbeat", []byte(`{}`), known, false)
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "unknown cert",
			request: func() *http.Request {
				return verifiedTLSRequest(http.MethodPost, "/node/v1/heartbeat", []byte(`{}`), unknown, true)
			},
			wantCode: http.StatusUnauthorized,
		},
		{
			name: "known cert",
			request: func() *http.Request {
				return verifiedTLSRequest(http.MethodPost, "/node/v1/heartbeat", []byte(`{}`), known, true)
			},
			wantCode: http.StatusOK,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, tt.request())
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d body=%s, want %d", rec.Code, rec.Body.String(), tt.wantCode)
			}
		})
	}
	if backend.lastNodeID != "nd_known" {
		t.Fatalf("backend node id = %q, want nd_known from certificate", backend.lastNodeID)
	}
}

func TestControlEndpointsUseCertIdentity(t *testing.T) {
	ca := newTestCA(t)
	known := ca.issue(t, "known-node", true)
	node := nodes.Node{ID: "nd_known", CertFp: nodes.CertFingerprint(known), Status: nodes.NodeStatusAvailable}
	assignment := &nodes.Assignment{
		LeaseID: "ls_1", ContractID: "ct_1", ContractHash: "sha256:" + strings.Repeat("ab", 32),
		Region: "cn-gd", Currency: "CNY", NodeClass: "dgx-spark-128g", NodeTrust: "platform",
		RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm",
		CtxIn: 100000, CtxOut: 4096, State: "provisioning",
		PeriodStart: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
		PeriodEnd:   time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC),
	}
	backend := &fakeControlBackend{
		authenticate: func(_ context.Context, fp string) (nodes.Node, error) {
			if fp != node.CertFp {
				return nodes.Node{}, nodes.ErrNodeNotFound
			}
			return node, nil
		},
		heartbeat: func(_ context.Context, nodeID string, _ time.Duration) (nodes.NodeState, error) {
			return nodes.NodeState{SpecVersion: "1.1", NodeID: nodeID, Status: nodes.NodeStatusAssigned, Assignment: assignment}, nil
		},
		desired: func(_ context.Context, nodeID string) (nodes.NodeState, error) {
			return nodes.NodeState{SpecVersion: "1.1", NodeID: nodeID, Status: nodes.NodeStatusActive, Assignment: assignment}, nil
		},
		healthcheck: func(_ context.Context, nodeID, leaseID string, passed bool) (nodes.HealthcheckResult, error) {
			if !passed {
				return nodes.HealthcheckResult{}, nodes.ErrInvalidNode
			}
			return nodes.HealthcheckResult{LeaseID: leaseID, State: "active", Version: 3, LedgerSeq: 2}, nil
		},
	}
	h, err := nodes.NewControlHandler(backend)
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/heartbeat", []byte(`{"wait_seconds":7}`), known, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("heartbeat status=%d body=%s", rec.Code, rec.Body.String())
	}
	if backend.lastNodeID != "nd_known" || backend.lastWait != 7*time.Second {
		t.Fatalf("heartbeat call node=%q wait=%v", backend.lastNodeID, backend.lastWait)
	}
	var state nodes.NodeState
	if err := json.Unmarshal(rec.Body.Bytes(), &state); err != nil {
		t.Fatalf("decode heartbeat response: %v (%s)", err, rec.Body.String())
	}
	if state.SpecVersion != "1.1" || state.NodeID != "nd_known" || state.Assignment == nil || state.Assignment.LeaseID != "ls_1" {
		t.Fatalf("heartbeat state = %+v", state)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodGet, "/node/v1/desired-state", nil, known, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("desired-state status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/healthcheck", []byte(`{"lease_id":"ls_1","passed":true}`), known, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("healthcheck status=%d body=%s", rec.Code, rec.Body.String())
	}
	if backend.lastNodeID != "nd_known" || backend.lastLease != "ls_1" || !backend.lastPassed {
		t.Fatalf("healthcheck call node=%q lease=%q passed=%v", backend.lastNodeID, backend.lastLease, backend.lastPassed)
	}
	var hc nodes.HealthcheckResult
	if err := json.Unmarshal(rec.Body.Bytes(), &hc); err != nil {
		t.Fatalf("decode healthcheck response: %v", err)
	}
	if hc.State != "active" || hc.Version != 3 || hc.LedgerSeq != 2 {
		t.Fatalf("healthcheck response = %+v", hc)
	}

	// Body-supplied node identity is rejected as an unknown field rather than
	// being trusted.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/heartbeat", []byte(`{"node_id":"nd_other"}`), known, true))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("heartbeat with node_id status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/healthcheck", []byte(`{"lease_id":"","passed":true}`), known, true))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("healthcheck without lease status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
}

// TestControlPoolHealthcheckUsesCertIdentity verifies the B1-06
// POST /node/v1/pool-healthcheck route: the node identity comes from the
// client certificate (never the body), the body carries only
// deployment_id + passed, and unknown fields are rejected.
func TestControlPoolHealthcheckUsesCertIdentity(t *testing.T) {
	ca := newTestCA(t)
	known := ca.issue(t, "known-node", true)
	var gotDeployment string
	backend := &fakeControlBackend{
		authenticate: func(_ context.Context, fp string) (nodes.Node, error) {
			if fp != nodes.CertFingerprint(known) {
				return nodes.Node{}, nodes.ErrNodeNotFound
			}
			return nodes.Node{ID: "nd_known", CertFp: fp, Status: nodes.NodeStatusAssigned}, nil
		},
		poolHealth: func(_ context.Context, nodeID, deploymentID string, passed bool) (nodes.PoolHealthcheckResult, error) {
			if nodeID != "nd_known" {
				return nodes.PoolHealthcheckResult{}, nodes.ErrNodeNotFound
			}
			gotDeployment = deploymentID
			if !passed {
				return nodes.PoolHealthcheckResult{DeploymentID: deploymentID, State: nodes.PoolStatusDisabled}, nil
			}
			return nodes.PoolHealthcheckResult{SpecVersion: nodes.SpecVersion, DeploymentID: deploymentID, State: nodes.PoolStatusActive}, nil
		},
	}
	h, err := nodes.NewControlHandler(backend)
	if err != nil {
		t.Fatal(err)
	}

	// Pass: 200 with the active transition.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/pool-healthcheck",
		[]byte(`{"deployment_id":"pd_1","passed":true}`), known, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("pool-healthcheck status=%d body=%s", rec.Code, rec.Body.String())
	}
	if gotDeployment != "pd_1" {
		t.Fatalf("backend deployment = %q, want pd_1", gotDeployment)
	}
	if !backend.lastPassed {
		t.Fatal("backend passed = false, want true")
	}
	var res nodes.PoolHealthcheckResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode pool-healthcheck response: %v (%s)", err, rec.Body.String())
	}
	if res.DeploymentID != "pd_1" || res.State != nodes.PoolStatusActive || res.Idempotent {
		t.Fatalf("pool-healthcheck response = %+v", res)
	}
	if res.SpecVersion != nodes.SpecVersion {
		t.Fatalf("response spec_version = %q, want %q", res.SpecVersion, nodes.SpecVersion)
	}

	// Fail: provisioning -> disabled.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/pool-healthcheck",
		[]byte(`{"deployment_id":"pd_1","passed":false}`), known, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("pool-healthcheck(fail) status=%d body=%s", rec.Code, rec.Body.String())
	}
	res = nodes.PoolHealthcheckResult{}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode pool-healthcheck(fail): %v", err)
	}
	if res.State != nodes.PoolStatusDisabled {
		t.Fatalf("pool-healthcheck(fail) state = %q, want %q", res.State, nodes.PoolStatusDisabled)
	}

	// Missing deployment_id: 400.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/pool-healthcheck",
		[]byte(`{"passed":true}`), known, true))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("pool-healthcheck without deployment status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}

	// Body-supplied identity is rejected (unknown field), not trusted.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/pool-healthcheck",
		[]byte(`{"deployment_id":"pd_1","node_id":"nd_other","passed":true}`), known, true))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("pool-healthcheck with node_id status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}

	// An unknown deployment is mapped to 404 (ErrPoolNotFound).
	backend.poolHealth = func(_ context.Context, _, _ string, _ bool) (nodes.PoolHealthcheckResult, error) {
		return nodes.PoolHealthcheckResult{}, nodes.ErrPoolNotFound
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/pool-healthcheck",
		[]byte(`{"deployment_id":"pd_missing","passed":true}`), known, true))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("pool-healthcheck unknown deployment status=%d body=%s, want 404", rec.Code, rec.Body.String())
	}
}

func TestControlTunnelCredentialUsesCertIdentityAndNoBody(t *testing.T) {
	ca := newTestCA(t)
	known := ca.issue(t, "known-node", true)
	var gotNodeID string
	backend := &fakeControlBackend{
		authenticate: func(_ context.Context, fp string) (nodes.Node, error) {
			if fp != nodes.CertFingerprint(known) {
				return nodes.Node{}, nodes.ErrNodeNotFound
			}
			return nodes.Node{ID: "nd_known", CertFp: fp, Status: nodes.NodeStatusAvailable}, nil
		},
		tunnelCredential: func(_ context.Context, nodeID string) (nodes.TunnelCredentialResult, error) {
			gotNodeID = nodeID
			return nodes.TunnelCredentialResult{
				SpecVersion: nodes.SpecVersion, NodeID: nodeID, Token: "qft_control_test_0123456789",
				Version: 2, IssuedAt: time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC),
			}, nil
		},
	}
	h, err := nodes.NewControlHandler(backend)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/tunnel-credential", []byte(`{}`), known, true))
	if rec.Code != http.StatusCreated {
		t.Fatalf("tunnel-credential status=%d body=%s, want 201", rec.Code, rec.Body.String())
	}
	if gotNodeID != "nd_known" {
		t.Fatalf("backend node id = %q, want nd_known from certificate", gotNodeID)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
	}
	var res nodes.TunnelCredentialResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode tunnel-credential response: %v", err)
	}
	if res.SpecVersion != nodes.SpecVersion || res.NodeID != "nd_known" || res.Token != "qft_control_test_0123456789" ||
		res.Version != 2 || !res.IssuedAt.Equal(time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC)) {
		t.Fatalf("tunnel-credential response = %+v", res)
	}

	// Body-supplied identity / extra fields are rejected, never trusted.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/tunnel-credential",
		[]byte(`{"node_id":"nd_other"}`), known, true))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("tunnel-credential with body field status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	// No certificate fails closed before touching the backend.
	gotNodeID = ""
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/node/v1/tunnel-credential", strings.NewReader(`{}`)))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("tunnel-credential without cert status=%d body=%s, want 401", rec.Code, rec.Body.String())
	}
	if gotNodeID != "" {
		t.Fatalf("unauthenticated request reached backend for %q", gotNodeID)
	}
}

func TestControlDeployStageEndpointUsesCertIdentity(t *testing.T) {
	ca := newTestCA(t)
	known := ca.issue(t, "known-node", true)
	backend := &fakeControlBackend{
		authenticate: func(_ context.Context, fp string) (nodes.Node, error) {
			if fp != nodes.CertFingerprint(known) {
				return nodes.Node{}, nodes.ErrNodeNotFound
			}
			return nodes.Node{ID: "nd_known", CertFp: fp, Status: nodes.NodeStatusAvailable}, nil
		},
		deployStage: func(_ context.Context, nodeID, leaseID, stage string) (nodes.DeployStageResult, error) {
			return nodes.DeployStageResult{
				LeaseID: leaseID, Stage: stage, State: "provisioning", Version: 2,
			}, nil
		},
	}
	h, err := nodes.NewControlHandler(backend)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/deploy-stage",
		[]byte(`{"lease_id":"ls_1","stage":"pulling"}`), known, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("deploy-stage status=%d body=%s", rec.Code, rec.Body.String())
	}
	if backend.lastNodeID != "nd_known" || backend.lastLease != "ls_1" || backend.lastStage != "pulling" {
		t.Fatalf("deploy-stage backend call node=%q lease=%q stage=%q",
			backend.lastNodeID, backend.lastLease, backend.lastStage)
	}
	var res nodes.DeployStageResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode deploy-stage response: %v (%s)", err, rec.Body.String())
	}
	if res.SpecVersion != "1.1" || res.LeaseID != "ls_1" || res.Stage != "pulling" || res.State != "provisioning" || res.Version != 2 {
		t.Fatalf("deploy-stage response = %+v", res)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/deploy-stage",
		[]byte(`{"lease_id":"ls_1","stage":"bogus"}`), known, true))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid stage status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/deploy-stage",
		[]byte(`{"lease_id":"ls_1","stage":"pulling","node_id":"nd_other"}`), known, true))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("deploy-stage with node_id status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/deploy-stage",
		[]byte(`{"lease_id":"","stage":"pulling"}`), known, true))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("deploy-stage without lease status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
}

func TestFakeNodeStepOverMTLS(t *testing.T) {
	ca := newTestCA(t)
	serverCert, serverPair := ca.issueKeyPair(t, "api", false)
	clientCert, clientPair := ca.issueKeyPair(t, "fake-node", true)
	_ = serverCert

	assignmentProvisioning := &nodes.Assignment{
		LeaseID: "ls_fake", ContractID: "ct_fake", ContractHash: "sha256:" + strings.Repeat("cd", 32),
		Region: "cn-gd", Currency: "CNY", NodeClass: "dgx-spark-128g", NodeTrust: "platform",
		RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm",
		CtxIn: 100000, CtxOut: 4096, State: "provisioning",
		PeriodStart: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
		PeriodEnd:   time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC),
	}
	active := *assignmentProvisioning
	active.State = "active"
	var backend *fakeControlBackend
	backend = &fakeControlBackend{
		authenticate: func(_ context.Context, fp string) (nodes.Node, error) {
			if fp != nodes.CertFingerprint(clientCert) {
				return nodes.Node{}, nodes.ErrNodeNotFound
			}
			return nodes.Node{ID: "nd_fake", CertFp: fp, Status: nodes.NodeStatusAvailable}, nil
		},
		heartbeat: func(_ context.Context, nodeID string, _ time.Duration) (nodes.NodeState, error) {
			if backend.healthCalls > 0 {
				return nodes.NodeState{SpecVersion: "1.1", NodeID: nodeID, Status: nodes.NodeStatusActive, Assignment: &active}, nil
			}
			return nodes.NodeState{SpecVersion: "1.1", NodeID: nodeID, Status: nodes.NodeStatusAssigned, Assignment: assignmentProvisioning}, nil
		},
		desired: func(_ context.Context, nodeID string) (nodes.NodeState, error) {
			return nodes.NodeState{SpecVersion: "1.1", NodeID: nodeID, Status: nodes.NodeStatusActive, Assignment: &active}, nil
		},
		healthcheck: func(_ context.Context, _ string, leaseID string, passed bool) (nodes.HealthcheckResult, error) {
			if leaseID != "ls_fake" || !passed {
				return nodes.HealthcheckResult{}, nodes.ErrInvalidNode
			}
			return nodes.HealthcheckResult{LeaseID: leaseID, State: "active", Version: 3, LedgerSeq: 2}, nil
		},
	}
	handler, err := nodes.NewControlHandler(backend)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(handler)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = nodes.ServerTLSConfig(serverPair, ca.pool)
	ts.StartTLS()
	defer ts.Close()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: nodes.ClientTLSConfig(clientPair, ca.pool, "localhost")}}
	fake, err := nodes.NewFakeNode(nodes.FakeNodeConfig{BaseURL: ts.URL, Client: client})
	if err != nil {
		t.Fatal(err)
	}
	step, err := fake.Step(context.Background())
	if err != nil {
		t.Fatalf("Step: %v", err)
	}
	if !step.ReportedHealthcheck || step.Healthcheck == nil || step.Healthcheck.State != "active" {
		t.Fatalf("first step = %+v", step)
	}
	if step.State.Assignment == nil || step.State.Assignment.State != "active" {
		t.Fatalf("first step state = %+v", step.State)
	}
	if backend.healthCalls != 1 {
		t.Fatalf("healthcheck calls = %d, want 1", backend.healthCalls)
	}
	step2, err := fake.Step(context.Background())
	if err != nil {
		t.Fatalf("second Step: %v", err)
	}
	if step2.ReportedHealthcheck || backend.healthCalls != 1 {
		t.Fatalf("second step reported healthcheck=%v calls=%d, want false/1", step2.ReportedHealthcheck, backend.healthCalls)
	}

	// A client without a client certificate must not complete the mTLS
	// handshake with the control server.
	noCert := &http.Client{Transport: &http.Transport{TLSClientConfig: nodes.ClientTLSConfig(tls.Certificate{}, ca.pool, "localhost")}}
	if _, err := noCert.Get(ts.URL + "/node/v1/desired-state"); err == nil {
		t.Fatal("control server accepted a client without a certificate")
	}
}

// TestFakeNodeStepPoolDeployAndHealthcheck (v1.2 B1-06) verifies the FakeNode
// pool branch: when desired state carries a provisioning pool deployment (and
// no lease assignment) Step runs the configured pool deployer and then
// reports a passing pool-healthcheck, so the control plane flips the
// deployment to active. A failing deployer reports a FAILING pool-healthcheck
// so the control plane disables the deployment and releases the node instead
// of stranding it in provisioning. Lease healthchecks are never attempted for
// pool state.
func TestFakeNodeStepPoolDeployAndHealthcheck(t *testing.T) {
	ca := newTestCA(t)
	_, serverPair := ca.issueKeyPair(t, "api", false)
	clientCert, clientPair := ca.issueKeyPair(t, "fake-node", true)

	provisioning := &nodes.PoolAssignment{
		DeploymentID: "pd_fake", NodeID: "nd_fake", Region: "cn-gd", Currency: "CNY",
		NodeClass: "dgx-spark-128g", NodeTrust: "platform",
		RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash", State: nodes.PoolStatusProvisioning,
		SessionKeys: []nodes.PoolKeyBinding{{
			KeyHashHex: strings.Repeat("ab", 32), ContractID: "ct_fake", SessionID: "ss_fake",
			ExpiresAt: time.Now().Add(time.Hour),
		}},
	}
	active := *provisioning
	active.State = nodes.PoolStatusActive

	var (
		poolReports       int
		deployCalls       int
		deployErr         error
		lastPool          nodes.PoolAssignment
		lastPassed        bool
		leaseSeen         bool
		forceProvisioning = true
	)
	backend := &fakeControlBackend{
		authenticate: func(_ context.Context, fp string) (nodes.Node, error) {
			if fp != nodes.CertFingerprint(clientCert) {
				return nodes.Node{}, nodes.ErrNodeNotFound
			}
			return nodes.Node{ID: "nd_fake", CertFp: fp, Status: nodes.NodeStatusAssigned}, nil
		},
		heartbeat: func(_ context.Context, nodeID string, _ time.Duration) (nodes.NodeState, error) {
			if forceProvisioning || poolReports == 0 {
				return nodes.NodeState{SpecVersion: "1.1", NodeID: nodeID, Status: nodes.NodeStatusAssigned, Pool: provisioning}, nil
			}
			return nodes.NodeState{SpecVersion: "1.1", NodeID: nodeID, Status: nodes.NodeStatusActive, Pool: &active}, nil
		},
		desired: func(_ context.Context, nodeID string) (nodes.NodeState, error) {
			if forceProvisioning || poolReports == 0 {
				return nodes.NodeState{SpecVersion: "1.1", NodeID: nodeID, Status: nodes.NodeStatusAssigned, Pool: provisioning}, nil
			}
			return nodes.NodeState{SpecVersion: "1.1", NodeID: nodeID, Status: nodes.NodeStatusActive, Pool: &active}, nil
		},
		healthcheck: func(context.Context, string, string, bool) (nodes.HealthcheckResult, error) {
			leaseSeen = true
			return nodes.HealthcheckResult{}, nodes.ErrInvalidNode
		},
		poolHealth: func(_ context.Context, nodeID, deploymentID string, passed bool) (nodes.PoolHealthcheckResult, error) {
			if nodeID != "nd_fake" || deploymentID != "pd_fake" {
				return nodes.PoolHealthcheckResult{}, nodes.ErrPoolNotFound
			}
			poolReports++
			lastPassed = passed
			state := nodes.PoolStatusActive
			if !passed {
				state = nodes.PoolStatusDisabled
			}
			return nodes.PoolHealthcheckResult{SpecVersion: nodes.SpecVersion, DeploymentID: deploymentID, State: state}, nil
		},
	}
	handler, err := nodes.NewControlHandler(backend)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(handler)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = nodes.ServerTLSConfig(serverPair, ca.pool)
	ts.StartTLS()
	defer ts.Close()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: nodes.ClientTLSConfig(clientPair, ca.pool, "localhost")}}
	fake, err := nodes.NewFakeNode(nodes.FakeNodeConfig{
		BaseURL: ts.URL, Client: client,
		DeployPool: func(_ context.Context, pool nodes.PoolAssignment) error {
			deployCalls++
			lastPool = pool
			return deployErr
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Step 1: provisioning pool → deployer runs once, passing pool-healthcheck
	// reported, deployment reported back as active.
	step, err := fake.Step(context.Background())
	if err != nil {
		t.Fatalf("Step: %v", err)
	}
	if !step.ReportedPoolHealthcheck || step.ReportedHealthcheck || step.PoolHealthcheck == nil || step.PoolHealthcheck.State != nodes.PoolStatusActive {
		t.Fatalf("first step = %+v", step)
	}
	if leaseSeen {
		t.Fatal("lease healthcheck attempted for pool state")
	}
	if deployCalls != 1 || lastPool.DeploymentID != "pd_fake" || lastPool.State != nodes.PoolStatusProvisioning {
		t.Fatalf("deploy calls=%d pool=%+v", deployCalls, lastPool)
	}
	if poolReports != 1 || !lastPassed {
		t.Fatalf("pool reports=%d lastPassed=%v, want 1/true", poolReports, lastPassed)
	}
	// Deployment is active now: no deploy, no pool-healthcheck.
	forceProvisioning = false
	step2, err := fake.Step(context.Background())
	if err != nil {
		t.Fatalf("second Step: %v", err)
	}
	if step2.ReportedPoolHealthcheck || deployCalls != 1 || poolReports != 1 {
		t.Fatalf("second step reported=%v deploys=%d reports=%d, want false/1/1", step2.ReportedPoolHealthcheck, deployCalls, poolReports)
	}
	if step2.State.Pool == nil || step2.State.Pool.State != nodes.PoolStatusActive {
		t.Fatalf("second step state = %+v", step2.State)
	}

	// Step 3: a failing deployer reports a FAILING pool-healthcheck so the
	// control plane disables the deployment (no stranding in provisioning).
	deployErr = fmt.Errorf("synthetic deploy failure")
	forceProvisioning = true
	step3, err := fake.Step(context.Background())
	if err == nil || !strings.Contains(err.Error(), "pool deploy failed") {
		t.Fatalf("third step err = %v, want pool deploy failed", err)
	}
	if step3.ReportedPoolHealthcheck || poolReports != 2 || lastPassed {
		t.Fatalf("third step reported=%v reports=%d lastPassed=%v, want false/2/false", step3.ReportedPoolHealthcheck, poolReports, lastPassed)
	}
}

// TestControlDrainCompleteUsesCertIdentity (B3-04, §6.15) verifies the
// POST /node/v1/drain-complete route: the node identity comes from the
// verified client certificate, the body carries NO fields (any field or
// garbage is 400 before the backend is reached), and the ack is the
// server-built DrainCompleteResult.
func TestControlDrainCompleteUsesCertIdentity(t *testing.T) {
	ca := newTestCA(t)
	known := ca.issue(t, "known-node", true)
	var gotNode string
	backend := &fakeControlBackend{
		authenticate: func(_ context.Context, fp string) (nodes.Node, error) {
			if fp != nodes.CertFingerprint(known) {
				return nodes.Node{}, nodes.ErrNodeNotFound
			}
			return nodes.Node{ID: "nd_known", CertFp: fp, Status: nodes.NodeStatusAvailable}, nil
		},
		drain: func(_ context.Context, nodeID string) (nodes.DrainCompleteResult, error) {
			gotNode = nodeID
			if nodeID != "nd_known" {
				return nodes.DrainCompleteResult{}, nodes.ErrNodeNotFound
			}
			return nodes.DrainCompleteResult{SpecVersion: nodes.SpecVersion, NodeID: nodeID, WindowID: "nw_1", Status: nodes.DrainCompleteStatusDrained}, nil
		},
	}
	h, err := nodes.NewControlHandler(backend)
	if err != nil {
		t.Fatal(err)
	}

	// Empty body: 200 with the server-resolved window + the drained ack.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/drain-complete", nil, known, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("drain-complete status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var res nodes.DrainCompleteResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode drain-complete response: %v (%s)", err, rec.Body.String())
	}
	if res.NodeID != "nd_known" || res.WindowID != "nw_1" ||
		res.Status != nodes.DrainCompleteStatusDrained || res.SpecVersion != nodes.SpecVersion {
		t.Fatalf("drain-complete response = %+v", res)
	}
	if gotNode != "nd_known" || backend.lastNodeID != "nd_known" {
		t.Fatalf("backend identity = %q/%q, want the certificate's node", gotNode, backend.lastNodeID)
	}

	// An explicit {} body is accepted too (still zero fields).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/drain-complete", []byte(`{}`), known, true))
	if rec.Code != http.StatusOK {
		t.Fatalf("drain-complete {} status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	if backend.drainCalls != 2 {
		t.Fatalf("drain calls = %d, want 2", backend.drainCalls)
	}

	// Any field at all is rejected 400 BEFORE the backend is reached: a node
	// can never steer the report to another window or node.
	for _, raw := range []string{`{"window_id":"nw_1"}`, `{"node_id":"nd_other"}`, `not-json`} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/drain-complete", []byte(raw), known, true))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("drain-complete %q status=%d body=%s, want 400", raw, rec.Code, rec.Body.String())
		}
	}
	if backend.drainCalls != 2 {
		t.Fatalf("rejected bodies reached the backend: drain calls = %d, want 2", backend.drainCalls)
	}

	// Without a verified client certificate: 401, backend untouched.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/drain-complete", nil, known, false))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("drain-complete unverified cert status=%d body=%s, want 401", rec.Code, rec.Body.String())
	}
	if backend.drainCalls != 2 {
		t.Fatalf("unauthenticated call reached the backend: drain calls = %d, want 2", backend.drainCalls)
	}

	// A no-oracle backend sentinel maps to 401 (never a 404 oracle).
	backend.drain = func(context.Context, string) (nodes.DrainCompleteResult, error) {
		return nodes.DrainCompleteResult{}, nodes.ErrNodeNotFound
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/drain-complete", nil, known, true))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("drain-complete sentinel status=%d body=%s, want 401", rec.Code, rec.Body.String())
	}
}

// TestControlClaimCodeUsesCertIdentity: a node can only get a code for
// itself. The identity is the client certificate, any body field is refused,
// and a node with an owner gets no code.
func TestControlClaimCodeUsesCertIdentity(t *testing.T) {
	ca := newTestCA(t)
	known := ca.issue(t, "known-node", true)
	unknown := ca.issue(t, "unknown-node", true)
	var issueErr error
	backend := &fakeControlBackend{
		authenticate: func(_ context.Context, fp string) (nodes.Node, error) {
			if fp != nodes.CertFingerprint(known) {
				return nodes.Node{}, nodes.ErrNodeNotFound
			}
			return nodes.Node{ID: "nd_known", CertFp: fp, Status: nodes.NodeStatusAvailable}, nil
		},
		claimCode: func(_ context.Context, nodeID string) (nodes.ClaimCodeResult, error) {
			return nodes.ClaimCodeResult{NodeID: nodeID, ClaimCode: "qnc_secret"}, issueErr
		},
	}
	h, err := nodes.NewControlHandler(backend)
	if err != nil {
		t.Fatal(err)
	}
	post := func(body []byte, cert *x509.Certificate, verified bool) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, verifiedTLSRequest(http.MethodPost, "/node/v1/claim-code", body, cert, verified))
		return rec
	}

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"unverified": post(nil, known, false),
		"unknown":    post(nil, unknown, true),
	} {
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s certificate: status=%d body=%s, want 401", name, rec.Code, rec.Body.String())
		}
	}
	if rec := post([]byte(`{"node_id":"nd_other"}`), known, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("body node_id: status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	if backend.claimCodeCalls != 0 {
		t.Fatalf("refused requests reached the backend %d times", backend.claimCodeCalls)
	}

	rec := post(nil, known, true)
	var res nodes.ClaimCodeResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode claim-code response: %v (%s)", err, rec.Body.String())
	}
	if rec.Code != http.StatusCreated || rec.Header().Get("Cache-Control") != "no-store" ||
		res.NodeID != "nd_known" || res.ClaimCode != "qnc_secret" || res.SpecVersion != nodes.SpecVersion {
		t.Fatalf("claim-code: status=%d headers=%v body=%+v", rec.Code, rec.Header(), res)
	}

	issueErr = nodes.ErrNodeOwned
	if rec := post(nil, known, true); rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), "qnc_") {
		t.Fatalf("owned node: status=%d body=%s, want 409 without a code", rec.Code, rec.Body.String())
	}
}
