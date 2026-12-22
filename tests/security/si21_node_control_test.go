package security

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
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
)

type secNodeBackend struct {
	nodesByFP map[string]nodes.Node
	calls     int
	lastNode  string
	lastLease string
}

func (b *secNodeBackend) Authenticate(_ context.Context, fp string) (nodes.Node, error) {
	n, ok := b.nodesByFP[fp]
	if !ok {
		return nodes.Node{}, nodes.ErrNodeNotFound
	}
	if n.Status == nodes.NodeStatusDisabled {
		return nodes.Node{}, nodes.ErrNodeDisabled
	}
	return n, nil
}

func (b *secNodeBackend) Heartbeat(_ context.Context, nodeID string, _ time.Duration) (nodes.NodeState, error) {
	b.calls++
	b.lastNode = nodeID
	return nodes.NodeState{SpecVersion: nodes.SpecVersion, NodeID: nodeID, Status: nodes.NodeStatusAvailable}, nil
}

func (b *secNodeBackend) DesiredState(_ context.Context, nodeID string) (nodes.NodeState, error) {
	b.calls++
	b.lastNode = nodeID
	return nodes.NodeState{SpecVersion: nodes.SpecVersion, NodeID: nodeID, Status: nodes.NodeStatusAvailable}, nil
}

func (b *secNodeBackend) ReportHealthcheck(_ context.Context, nodeID, leaseID string, _ bool) (nodes.HealthcheckResult, error) {
	b.calls++
	b.lastNode = nodeID
	b.lastLease = leaseID
	return nodes.HealthcheckResult{LeaseID: leaseID, State: "active", Version: 3}, nil
}

func (b *secNodeBackend) ReportDeployStage(_ context.Context, nodeID, leaseID, stage string) (nodes.DeployStageResult, error) {
	b.calls++
	b.lastNode = nodeID
	b.lastLease = leaseID
	return nodes.DeployStageResult{LeaseID: leaseID, Stage: stage, State: "provisioning", Version: 2}, nil
}

func (b *secNodeBackend) ReportPoolHealthcheck(_ context.Context, nodeID, deploymentID string, _ bool) (nodes.PoolHealthcheckResult, error) {
	b.calls++
	b.lastNode = nodeID
	b.lastLease = deploymentID
	return nodes.PoolHealthcheckResult{SpecVersion: nodes.SpecVersion, DeploymentID: deploymentID, State: nodes.PoolStatusActive}, nil
}

func (b *secNodeBackend) ReportUsageBatch(_ context.Context, nodeID string, batch nodes.UsageBatchInput) (nodes.UsageBatchResult, error) {
	b.calls++
	b.lastNode = nodeID
	b.lastLease = batch.LeaseID
	return nodes.UsageBatchResult{SpecVersion: nodes.SpecVersion, LeaseID: batch.LeaseID, BatchID: batch.BatchID, Accepted: true}, nil
}

func (b *secNodeBackend) ReportRequestOutcomes(_ context.Context, nodeID string, batch nodes.RequestOutcomeInput) (nodes.RequestOutcomeResult, error) {
	b.calls++
	b.lastNode = nodeID
	return nodes.RequestOutcomeResult{SpecVersion: nodes.SpecVersion, BatchID: batch.BatchID, DeploymentID: batch.DeploymentID, Accepted: true}, nil
}

func (b *secNodeBackend) ReportDrainComplete(_ context.Context, nodeID string) (nodes.DrainCompleteResult, error) {
	b.calls++
	b.lastNode = nodeID
	return nodes.DrainCompleteResult{SpecVersion: nodes.SpecVersion, NodeID: nodeID, Status: nodes.DrainCompleteStatusNoActiveDrain}, nil
}

func (b *secNodeBackend) IssueClaimCode(_ context.Context, nodeID string) (nodes.ClaimCodeResult, error) {
	b.calls++
	b.lastNode = nodeID
	return nodes.ClaimCodeResult{SpecVersion: nodes.SpecVersion, NodeID: nodeID, ClaimCode: "qnc_si21"}, nil
}

func (b *secNodeBackend) IssueTunnelCredential(_ context.Context, nodeID string) (nodes.TunnelCredentialResult, error) {
	b.calls++
	b.lastNode = nodeID
	return nodes.TunnelCredentialResult{SpecVersion: nodes.SpecVersion, NodeID: nodeID, Token: "qft_si21_token", Version: 1}, nil
}

func secTestCert(t *testing.T, commonName string) *x509.Certificate {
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
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func secNodeRequest(method, path string, body []byte, cert *x509.Certificate, verified bool) *http.Request {
	var req *http.Request
	if body != nil {
		req = httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if cert != nil {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
		if verified {
			req.TLS.VerifiedChains = [][]*x509.Certificate{{cert}}
		}
	}
	return req
}

// The node control channel is an internal mTLS surface: identity comes only
// from a verified client certificate whose DER SHA-256 fingerprint is
// registered, unknown and disabled nodes share the same 401 body, and request
// bodies cannot override the node identity.
func TestSec_NodeControlChannelRequiresVerifiedCertAndCertIdentity(t *testing.T) {
	known := secTestCert(t, "known")
	unknown := secTestCert(t, "unknown")
	disabled := secTestCert(t, "disabled")
	fp := func(c *x509.Certificate) string {
		sum := sha256.Sum256(c.Raw)
		return "sha256:" + hex.EncodeToString(sum[:])
	}
	backend := &secNodeBackend{nodesByFP: map[string]nodes.Node{
		fp(known):    {ID: "nd_known", CertFp: fp(known), Status: nodes.NodeStatusAvailable},
		fp(disabled): {ID: "nd_disabled", CertFp: fp(disabled), Status: nodes.NodeStatusDisabled},
	}}
	handler, err := nodes.NewControlHandler(backend)
	if err != nil {
		t.Fatal(err)
	}

	// Missing TLS, unverified chain and unknown cert are all 401.
	for _, tc := range []struct {
		name string
		req  *http.Request
	}{
		{"no TLS", secNodeRequest(http.MethodPost, "/node/v1/heartbeat", []byte(`{}`), nil, false)},
		{"unverified cert", secNodeRequest(http.MethodPost, "/node/v1/heartbeat", []byte(`{}`), known, false)},
		{"unknown cert", secNodeRequest(http.MethodPost, "/node/v1/heartbeat", []byte(`{}`), unknown, true)},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, tc.req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status=%d body=%s, want 401", tc.name, rec.Code, rec.Body.String())
		}
	}
	if backend.calls != 0 {
		t.Fatalf("unauthenticated requests reached backend %d times", backend.calls)
	}

	// Unknown and disabled certificates return byte-identical 401 responses
	// (no node existence oracle).
	recUnknown := httptest.NewRecorder()
	handler.ServeHTTP(recUnknown, secNodeRequest(http.MethodGet, "/node/v1/desired-state", nil, unknown, true))
	recDisabled := httptest.NewRecorder()
	handler.ServeHTTP(recDisabled, secNodeRequest(http.MethodGet, "/node/v1/desired-state", nil, disabled, true))
	if recUnknown.Code != http.StatusUnauthorized || recDisabled.Code != http.StatusUnauthorized {
		t.Fatalf("unknown=%d disabled=%d, want 401/401", recUnknown.Code, recDisabled.Code)
	}
	if recUnknown.Body.String() != recDisabled.Body.String() {
		t.Fatalf("unknown and disabled responses differ: %q vs %q", recUnknown.Body.String(), recDisabled.Body.String())
	}

	// Body-supplied node_id is rejected and never reaches the backend.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/heartbeat", []byte(`{"node_id":"nd_other"}`), known, true))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("heartbeat with body node_id status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	if backend.calls != 0 || backend.lastNode != "" {
		t.Fatalf("body node_id reached backend: calls=%d node=%q", backend.calls, backend.lastNode)
	}

	// Valid cert identity is used for heartbeat and healthcheck.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/heartbeat", []byte(`{}`), known, true))
	if rec.Code != http.StatusOK || backend.lastNode != "nd_known" {
		t.Fatalf("heartbeat status=%d backend node=%q body=%s", rec.Code, backend.lastNode, rec.Body.String())
	}
	var state nodes.NodeState
	if err := json.Unmarshal(rec.Body.Bytes(), &state); err != nil || state.NodeID != "nd_known" {
		t.Fatalf("heartbeat response = %+v err=%v", state, err)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/healthcheck", []byte(`{"lease_id":"ls_1","passed":true}`), known, true))
	if rec.Code != http.StatusOK || backend.lastNode != "nd_known" || backend.lastLease != "ls_1" {
		t.Fatalf("healthcheck status=%d node=%q lease=%q", rec.Code, backend.lastNode, backend.lastLease)
	}

	// deploy-stage shares the same mTLS, strict-JSON and cert-identity rules.
	before := backend.calls
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/deploy-stage",
		[]byte(`{"lease_id":"ls_1","stage":"pulling"}`), nil, false))
	if rec.Code != http.StatusUnauthorized || backend.calls != before {
		t.Fatalf("deploy-stage without cert status=%d calls=%d, want 401/no backend call", rec.Code, backend.calls)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/deploy-stage",
		[]byte(`{"lease_id":"ls_1","stage":"pulling","node_id":"nd_other"}`), known, true))
	if rec.Code != http.StatusBadRequest || backend.calls != before {
		t.Fatalf("deploy-stage body node_id status=%d calls=%d, want 400/no backend call", rec.Code, backend.calls)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/deploy-stage",
		[]byte(`{"lease_id":"ls_1","stage":"pulling"}`), known, true))
	if rec.Code != http.StatusOK || backend.lastNode != "nd_known" || backend.lastLease != "ls_1" {
		t.Fatalf("deploy-stage valid cert status=%d node=%q lease=%q", rec.Code, backend.lastNode, backend.lastLease)
	}

	// usage-batches shares the same mTLS, strict-JSON and cert-identity rules.
	beforeUsage := backend.calls
	usageBody := []byte(`{"batch_id":"ub_1","lease_id":"ls_1","tokens_in":10,"tokens_out":2,"tokens_cache":0,"window_start":"2026-12-18T10:00:00Z","window_end":"2026-12-18T10:00:01Z"}`)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/usage-batches", usageBody, nil, false))
	if rec.Code != http.StatusUnauthorized || backend.calls != beforeUsage {
		t.Fatalf("usage-batches without cert status=%d calls=%d, want 401/no backend call", rec.Code, backend.calls)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/usage-batches",
		[]byte(`{"batch_id":"ub_1","lease_id":"ls_1","node_id":"nd_other"}`), known, true))
	if rec.Code != http.StatusBadRequest || backend.calls != beforeUsage {
		t.Fatalf("usage-batches body node_id status=%d calls=%d, want 400/no backend call", rec.Code, backend.calls)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/usage-batches", usageBody, known, true))
	if rec.Code != http.StatusOK || backend.lastNode != "nd_known" || backend.lastLease != "ls_1" {
		t.Fatalf("usage-batches valid cert status=%d node=%q lease=%q", rec.Code, backend.lastNode, backend.lastLease)
	}

	// request-outcomes (B5-03) shares the same mTLS, strict-JSON and
	// cert-identity rules.
	beforeOutcomes := backend.calls
	outcomeBody := []byte(`{"batch_id":"ro_1","deployment_id":"pd_1","window_start":"2026-12-18T10:00:00Z","window_end":"2026-12-18T10:01:00Z","ok_count":1,"http_5xx_count":0,"timeout_count":0,"broken_count":0,"too_busy_count":0}`)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/request-outcomes", outcomeBody, nil, false))
	if rec.Code != http.StatusUnauthorized || backend.calls != beforeOutcomes {
		t.Fatalf("request-outcomes without cert status=%d calls=%d, want 401/no backend call", rec.Code, backend.calls)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/request-outcomes",
		[]byte(`{"batch_id":"ro_1","deployment_id":"pd_1","node_id":"nd_other"}`), known, true))
	if rec.Code != http.StatusBadRequest || backend.calls != beforeOutcomes {
		t.Fatalf("request-outcomes body node_id status=%d calls=%d, want 400/no backend call", rec.Code, backend.calls)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/request-outcomes", outcomeBody, known, true))
	if rec.Code != http.StatusOK || backend.lastNode != "nd_known" {
		t.Fatalf("request-outcomes valid cert status=%d node=%q, want 200/nd_known", rec.Code, backend.lastNode)
	}

	// pool-healthcheck (v1.2 B1-06) shares the same mTLS, strict-JSON and
	// cert-identity rules: no cert is 401 without a backend call, a
	// body-supplied node_id is rejected 400, and the cert identity is used.
	beforePool := backend.calls
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/pool-healthcheck",
		[]byte(`{"deployment_id":"pd_1","passed":true}`), nil, false))
	if rec.Code != http.StatusUnauthorized || backend.calls != beforePool {
		t.Fatalf("pool-healthcheck without cert status=%d calls=%d, want 401/no backend call", rec.Code, backend.calls)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/pool-healthcheck",
		[]byte(`{"deployment_id":"pd_1","node_id":"nd_other","passed":true}`), known, true))
	if rec.Code != http.StatusBadRequest || backend.calls != beforePool {
		t.Fatalf("pool-healthcheck body node_id status=%d calls=%d, want 400/no backend call", rec.Code, backend.calls)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/pool-healthcheck",
		[]byte(`{"passed":true}`), known, true))
	if rec.Code != http.StatusBadRequest || backend.calls != beforePool {
		t.Fatalf("pool-healthcheck missing deployment status=%d calls=%d, want 400/no backend call", rec.Code, backend.calls)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/pool-healthcheck",
		[]byte(`{"deployment_id":"pd_1","passed":true}`), known, true))
	if rec.Code != http.StatusOK || backend.lastNode != "nd_known" || backend.lastLease != "pd_1" {
		t.Fatalf("pool-healthcheck valid cert status=%d node=%q dep=%q", rec.Code, backend.lastNode, backend.lastLease)
	}

	// The control handler does not expose agent /v1 routes.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodGet, "/v1/wallet", nil, known, true))
	if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("control handler served /v1/wallet with status %d", rec.Code)
	}
}
