package nodes_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/frpsauth"
	"github.com/ql/compute-lease/internal/nodes"
)

func TestInt_TunnelCredentialIssueRotateRevokeAndScopes(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("tc_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 22, 2, 0, 0, 0, time.UTC)
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}
	ca := newTestCA(t)
	cert := ca.issue(t, "node-"+suffix, true)
	fp := nodes.CertFingerprint(cert)
	nodeID := "nd_tc_" + suffix
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: fp,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	res1, err := svc.IssueTunnelCredential(ctx, nodeID)
	if err != nil {
		t.Fatalf("IssueTunnelCredential: %v", err)
	}
	if !strings.HasPrefix(res1.Token, nodes.TunnelCredentialPrefix) || len(res1.Token) < 32 ||
		res1.NodeID != nodeID || res1.Version != 1 || res1.SpecVersion != nodes.SpecVersion || !res1.IssuedAt.Equal(now) {
		t.Fatalf("issued credential = %+v", res1)
	}
	// Only the SHA-256 hash is stored; the plaintext token and hash bytes must
	// never be logged in the audit row.
	wantHash := sha256.Sum256([]byte(res1.Token))
	var storedHash []byte
	var version int
	var revoked *time.Time
	if err := pool.QueryRow(ctx, `SELECT token_hash, credential_version, revoked_at FROM node_tunnel_credentials WHERE node_id = $1`, nodeID).
		Scan(&storedHash, &version, &revoked); err != nil {
		t.Fatalf("read credential row: %v", err)
	}
	if !bytes.Equal(storedHash, wantHash[:]) || version != 1 || revoked != nil {
		t.Fatalf("stored credential hash/version/revoked = %x/%d/%v", storedHash, version, revoked)
	}
	if strings.Contains(string(storedHash), res1.Token) {
		t.Fatal("stored credential contains plaintext token")
	}
	var auditParams []byte
	var auditResult string
	if err := pool.QueryRow(ctx, `SELECT params_digest, result FROM audit_log WHERE action = 'node.tunnel_credential_issued' ORDER BY created_at DESC, id DESC LIMIT 1`).
		Scan(&auditParams, &auditResult); err != nil {
		t.Fatalf("read audit row: %v", err)
	}
	if strings.Contains(string(auditParams), res1.Token) || strings.Contains(auditResult, res1.Token) {
		t.Fatal("audit row leaked tunnel credential")
	}

	dir, err := frpsauth.NewDBDirectory(pool)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(token string) bool {
		t.Helper()
		h := sha256.Sum256([]byte(token))
		ok, err := dir.VerifyTunnelCredential(ctx, nodeID, h[:])
		if err != nil {
			t.Fatalf("VerifyTunnelCredential: %v", err)
		}
		return ok
	}
	if !verify(res1.Token) {
		t.Fatal("directory did not verify freshly issued credential")
	}
	if _, err := svc.IssueTunnelCredential(ctx, "nd_missing_"+suffix); !errors.Is(err, nodes.ErrNodeNotFound) {
		t.Fatalf("missing node err = %v, want ErrNodeNotFound", err)
	}

	// Re-issuing rotates: version increments, new hash works, old token fails.
	res2, err := svc.IssueTunnelCredential(ctx, nodeID)
	if err != nil {
		t.Fatalf("rotate credential: %v", err)
	}
	if res2.Version != 2 || res2.Token == res1.Token {
		t.Fatalf("rotated credential = %+v", res2)
	}
	if verify(res1.Token) || !verify(res2.Token) {
		t.Fatal("rotation did not replace the active credential hash")
	}

	// Scopes: live lease and active pool deployment are authorized; terminal /
	// disabled rows are not.
	leaseID := "ls_tc_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, node_id, state, period_start, period_end)
		VALUES ($1, $2, $3, 'cn-gd', $4, 'active', $5, $6)`,
		leaseID, f.walletID, f.agentID, nodeID, now, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("seed lease: %v", err)
	}
	poolID := "pd_tc_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'r_tc', 'm_tc', 'active', $3, $3)`,
		poolID, nodeID, now); err != nil {
		t.Fatalf("seed pool deployment: %v", err)
	}
	scopes, err := dir.ListTunnelScopes(ctx, nodeID)
	if err != nil {
		t.Fatalf("ListTunnelScopes: %v", err)
	}
	gotScopes := map[string]bool{}
	for _, s := range scopes {
		gotScopes[s.ID] = s.RegionID == "cn-gd"
	}
	if !gotScopes[leaseID] || !gotScopes[poolID] || len(scopes) != 2 {
		t.Fatalf("scopes = %+v, want lease %s and pool %s", scopes, leaseID, poolID)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'terminated' WHERE id = $1`, leaseID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE pool_deployments SET status = 'disabled' WHERE id = $1`, poolID); err != nil {
		t.Fatal(err)
	}
	scopes, err = dir.ListTunnelScopes(ctx, nodeID)
	if err != nil {
		t.Fatalf("ListTunnelScopes after terminal: %v", err)
	}
	if len(scopes) != 0 {
		t.Fatalf("terminal scopes = %+v, want none", scopes)
	}

	// Explicit revoke fails closed for the directory; reissue clears revocation.
	if err := svc.RevokeTunnelCredential(ctx, nodeID); err != nil {
		t.Fatalf("RevokeTunnelCredential: %v", err)
	}
	if verify(res2.Token) {
		t.Fatal("revoked credential still verified")
	}
	res3, err := svc.IssueTunnelCredential(ctx, nodeID)
	if err != nil {
		t.Fatalf("reissue after revoke: %v", err)
	}
	if res3.Version != 3 || !verify(res3.Token) || verify(res2.Token) {
		t.Fatalf("reissued credential = %+v", res3)
	}

	// Disabled nodes cannot obtain or use a tunnel credential.
	if _, err := pool.Exec(ctx, `UPDATE nodes SET status = 'disabled' WHERE id = $1`, nodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IssueTunnelCredential(ctx, nodeID); !errors.Is(err, nodes.ErrNodeDisabled) {
		t.Fatalf("disabled node issue err = %v, want ErrNodeDisabled", err)
	}
	if verify(res3.Token) {
		t.Fatal("disabled node credential still verified")
	}
}
