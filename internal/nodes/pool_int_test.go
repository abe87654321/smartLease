package nodes_test

// Pool deployment integration tests (v1.2 Tier 2, B1-06): lifecycle,
// desired-state session-key bindings (hashes only), scheduling exclusion and
// contract (pool) usage batches.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

// poolRecipeResolver adapts the pricing catalog to nodes.RecipeResolver (the
// production wiring lives in cmd/api; the test uses the same adapter shape).
type poolRecipeResolver struct {
	cat *pricing.Catalog
}

func (p poolRecipeResolver) Recipe(id string) (nodes.RecipeSpec, error) {
	r, err := p.cat.Recipe(id)
	if err != nil {
		return nodes.RecipeSpec{}, err
	}
	return nodes.RecipeSpec{
		Model:         r.Model,
		Quant:         r.Quant,
		Engine:        r.Engine,
		EngineImage:   r.EngineImage,
		EngineVersion: r.EngineVersion,
		CtxIn:         r.CtxIn,
		CtxOut:        r.CtxOut,
	}, nil
}

func newPoolIntService(t *testing.T, pool *pgxpool.Pool, now time.Time) *nodes.Service {
	t.Helper()
	svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{
		Now:            func() time.Time { return now },
		RecipeResolver: poolRecipeResolver{cat: pricing.DefaultCatalog()},
	})
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}
	return svc
}

func registerPoolNode(t *testing.T, ctx context.Context, pool *pgxpool.Pool, svc *nodes.Service, suffix string) string {
	t.Helper()
	ca := newTestCA(t)
	cert := ca.issue(t, "pool-node-"+suffix, true)
	nodeID := "nd_pool_" + suffix
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(cert),
	}); err != nil {
		t.Fatalf("Register pool node: %v", err)
	}
	return nodeID
}

func nodeStatus(t *testing.T, ctx context.Context, pool *pgxpool.Pool, nodeID string) string {
	t.Helper()
	var status string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&status); err != nil {
		t.Fatalf("read node status: %v", err)
	}
	return status
}

func poolDeploymentStatus(t *testing.T, ctx context.Context, pool *pgxpool.Pool, depID string) string {
	t.Helper()
	var status string
	if err := pool.QueryRow(ctx, `SELECT status FROM pool_deployments WHERE id = $1`, depID).Scan(&status); err != nil {
		t.Fatalf("read pool deployment status: %v", err)
	}
	return status
}

// seedPoolFlowContract seeds the owner chain plus one signed flow token
// contract (via tokenflow, exactly as B1-04 writes it) and a flow pool key
// for it. Returns the contract and pool key ids.
func seedPoolFlowContract(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix string, now time.Time) (contractID, poolKeyID string) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	userID := "u_pf_" + suffix
	walletID := "w_pf_" + suffix
	agentID := "ag_pf_" + suffix
	policyID := "pol_pf_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 1000, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'pool flow test agent', $3, $4, 'active', $5)`,
		agentID, walletID, []byte(pub), auth.KeyFingerprint(pub), now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	pol := policy.Policy{
		Agent: agentID, Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "3000.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{
			Mode: "auto", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00",
			IfLastPeriodActualCostPerDayLe: "69.00", IfSLARolling7dGe: "0.99",
			StopAfter: "2027-01-31",
		},
	}
	body, hash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatalf("canonical policy: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, 1, $2, $3::jsonb, $4, $5)`, policyID, agentID, string(body), hash[:], now); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	signer, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	flowSvc, err := tokenflow.NewService(pool, pricing.DefaultCatalog(), signer, tokenflow.Config{
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("tokenflow.NewService: %v", err)
	}
	res, err := flowSvc.CreateFlow(ctx, tokenflow.CreateInput{
		AgentID: agentID, WalletID: walletID, Region: "cn-gd", RecipeID: "rc-12",
	})
	if err != nil {
		t.Fatalf("CreateFlow: %v", err)
	}
	signed := res.Contract
	if err := tokencontract.SignAsLessee(&signed, priv, now); err != nil {
		t.Fatalf("SignAsLessee: %v", err)
	}
	if _, err := flowSvc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: agentID, WalletID: walletID, LesseeSig: signed.Signatures.LesseeAgent.Sig,
	}); err != nil {
		t.Fatalf("Sign flow contract: %v", err)
	}
	poolKeyID = "ek_pf_" + suffix
	keyHash := sha256.Sum256([]byte("pool-flow-key-" + suffix))
	if _, err := pool.Exec(ctx, `INSERT INTO endpoint_keys (id, lease_id, key_hash, last4, created_at, expires_at, revoked_at, contract_id, scope_kind)
		VALUES ($1, NULL, $2, 'aaaa', $3, NULL, NULL, $4, 'flow')`,
		poolKeyID, keyHash[:], now, res.ContractID); err != nil {
		t.Fatalf("seed flow pool key: %v", err)
	}
	return res.ContractID, poolKeyID
}

// seedTokenSession inserts one token session for the deployment.
func seedTokenSession(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id, contractID, poolKeyID, depID string, now, expiresAt time.Time, revoked bool) {
	t.Helper()
	keyHash := sha256.Sum256([]byte("session-" + id))
	var revokedAt any = nil
	if revoked {
		revokedAt = now
	}
	if _, err := pool.Exec(ctx, `INSERT INTO token_sessions (id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at, revoked_at)
		VALUES ($1, $2, $3, $4, $5, 'bbbb', 'cn-gd', $6, $7, $8)`,
		id, contractID, poolKeyID, depID, keyHash[:], now, expiresAt, revokedAt); err != nil {
		t.Fatalf("seed token session: %v", err)
	}
}

func countRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatalf("count query %q: %v", query, err)
	}
	return n
}

// TestInt_PoolDeploymentCreateValidationAndConflicts covers pool deployment
// creation: catalog recipe/model validation and every conflict branch.
func TestInt_PoolDeploymentCreateValidationAndConflicts(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("pc%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	svc := newPoolIntService(t, pool, now)

	// A service without a recipe resolver refuses pool creation.
	plainSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("plain NewService: %v", err)
	}
	noNode := "nd_noresolver_" + suffix
	ca := newTestCA(t)
	cert := ca.issue(t, noNode, true)
	if _, err := plainSvc.Register(ctx, nodes.RegisterInput{
		ID: noNode, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(cert),
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := plainSvc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
		NodeID: noNode, RegionID: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	}); err == nil {
		t.Fatal("CreatePoolDeployment accepted with no recipe resolver")
	}

	nodeID := registerPoolNode(t, ctx, pool, svc, "a"+suffix)

	valid := nodes.CreatePoolDeploymentInput{
		NodeID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	}
	// Unknown recipe / model mismatch: catalog validation.
	bad := valid
	bad.RecipeID = "rc-does-not-exist"
	if _, err := svc.CreatePoolDeployment(ctx, bad); !strings.Contains(err.Error(), nodes.ErrPoolRecipeUnresolved.Error()) {
		t.Fatalf("unknown recipe err = %v, want ErrPoolRecipeUnresolved", err)
	}
	bad = valid
	bad.Model = "Other-Model"
	if _, err := svc.CreatePoolDeployment(ctx, bad); !strings.Contains(err.Error(), nodes.ErrPoolRecipeUnresolved.Error()) {
		t.Fatalf("model mismatch err = %v, want ErrPoolRecipeUnresolved", err)
	}
	// Region mismatch: the node's region wins.
	bad = valid
	bad.RegionID = "us-east"
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('us-east', 'USD', 'America/New_York', 'US', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreatePoolDeployment(ctx, bad); err == nil || !strings.Contains(err.Error(), "region mismatch") {
		t.Fatalf("region mismatch err = %v, want region mismatch", err)
	}
	// Node class mismatch.
	bad = valid
	bad.NodeClass = "l40s-48g"
	if _, err := svc.CreatePoolDeployment(ctx, bad); !strings.Contains(err.Error(), nodes.ErrPoolConflict.Error()) {
		t.Fatalf("class mismatch err = %v, want ErrPoolConflict", err)
	}
	// Community trust is rejected.
	commID := "nd_comm_" + suffix
	commCert := ca.issue(t, commID, true)
	// Register already refuses community trust for this class; insert the row
	// directly so CreatePoolDeployment's own check is what gets exercised.
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', $2, 'available')`,
		commID, nodes.CertFingerprint(commCert)); err != nil {
		t.Fatalf("seed community node: %v", err)
	}
	if _, err := svc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
		NodeID: commID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	}); !strings.Contains(err.Error(), nodes.ErrPoolConflict.Error()) {
		t.Fatalf("community node err = %v, want ErrPoolConflict", err)
	}
	// Disabled node is rejected.
	disabledID := "nd_dis_" + suffix
	disCert := ca.issue(t, disabledID, true)
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: disabledID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(disCert),
	}); err != nil {
		t.Fatalf("register disabled node: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE nodes SET status = $1 WHERE id = $2`, nodes.NodeStatusDisabled, disabledID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
		NodeID: disabledID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	}); !strings.Contains(err.Error(), nodes.ErrNodeDisabled.Error()) {
		t.Fatalf("disabled node err = %v, want ErrNodeDisabled", err)
	}
	// A node with a live lease assignment is rejected.
	leaseNodeID := registerPoolNode(t, ctx, pool, svc, "lease"+suffix)
	f := seedNodeLeaseFixture(t, ctx, pool, "lease_"+suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)
	if _, err := pool.Exec(ctx, `UPDATE leases SET node_id = $1, state = 'provisioning' WHERE id = $2`, leaseNodeID, leaseID); err != nil {
		t.Fatalf("attach lease to node: %v", err)
	}
	if _, err := svc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
		NodeID: leaseNodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	}); !strings.Contains(err.Error(), nodes.ErrPoolConflict.Error()) {
		t.Fatalf("lease-assigned node err = %v, want ErrPoolConflict", err)
	}

	// Valid creation: provisioning deployment, node flips to assigned.
	dep, err := svc.CreatePoolDeployment(ctx, valid)
	if err != nil {
		t.Fatalf("CreatePoolDeployment: %v", err)
	}
	if dep.ID[:3] != "pd_" || dep.Status != nodes.PoolStatusProvisioning || dep.NodeID != nodeID {
		t.Fatalf("deployment = %+v", dep)
	}
	if status := poolDeploymentStatus(t, ctx, pool, dep.ID); status != nodes.PoolStatusProvisioning {
		t.Fatalf("stored status = %q, want provisioning", status)
	}
	if status := nodeStatus(t, ctx, pool, nodeID); status != nodes.NodeStatusAssigned {
		t.Fatalf("node status = %q, want assigned", status)
	}

	// Re-create on the same node is a conflict while any row exists
	// (disabled rows count too — one deployment per node, ever).
	if _, err := svc.CreatePoolDeployment(ctx, valid); !strings.Contains(err.Error(), nodes.ErrPoolConflict.Error()) {
		t.Fatalf("re-create err = %v, want ErrPoolConflict", err)
	}

	// Caller-supplied ids must follow the pd_ shape, the DNS-label-safe
	// charset and the 63-char total cap (the id maps to the tunnel SNI
	// label, capped at 63, and the supervisor container name).
	otherID := registerPoolNode(t, ctx, pool, svc, "b"+suffix)
	for _, badID := range []string{
		"ls_badshape",                   // wrong prefix
		"pd_UPPERCASE1",                 // uppercase body
		"pd_a_b",                        // underscore in the body
		"pd_trailing-",                  // hyphen last
		"pd_" + strings.Repeat("a", 61), // 64 total: exceeds the label cap
		"pd_" + strings.Repeat("a", 127),
	} {
		if _, err := svc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
			ID: badID, NodeID: otherID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
		}); err == nil {
			t.Fatalf("caller-supplied id %q accepted", badID)
		}
	}
	maxID := "pd_" + strings.Repeat("a", 60) // 63 total: the cap
	if _, err := svc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
		ID: maxID, NodeID: otherID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	}); err != nil {
		t.Fatalf("caller-supplied 63-char id rejected: %v", err)
	}

	// GetPoolDeploymentForNode returns the live deployment; a node without
	// one returns ErrPoolNotFound.
	got, err := svc.GetPoolDeploymentForNode(ctx, nodeID)
	if err != nil || got.ID != dep.ID {
		t.Fatalf("GetPoolDeploymentForNode = %+v err=%v", got, err)
	}
	if _, err := svc.GetPoolDeploymentForNode(ctx, otherID+"missing"); err == nil || !strings.Contains(err.Error(), nodes.ErrPoolNotFound.Error()) {
		t.Fatalf("GetPoolDeploymentForNode(missing) err = %v, want ErrPoolNotFound", err)
	}

	// ListActivePoolDeployments: region required, only active rows, optional
	// recipe/model filters, deterministic order by id.
	if _, err := svc.ListActivePoolDeployments(ctx, "", "", ""); err == nil {
		t.Fatal("ListActivePoolDeployments without region accepted")
	}
	if rows, err := svc.ListActivePoolDeployments(ctx, "cn-gd", "", ""); err != nil || len(rows) != 0 {
		t.Fatalf("list while provisioning = %v err=%v, want none", rows, err)
	}
	if _, err := svc.ReportPoolHealthcheck(ctx, nodeID, dep.ID, true); err != nil {
		t.Fatalf("activate: %v", err)
	}
	rows, err := svc.ListActivePoolDeployments(ctx, "cn-gd", "", "")
	if err != nil || len(rows) != 1 || rows[0].ID != dep.ID {
		t.Fatalf("list active = %v err=%v, want the deployment", rows, err)
	}
	if rows, _ := svc.ListActivePoolDeployments(ctx, "cn-gd", "rc-13", ""); len(rows) != 0 {
		t.Fatalf("recipe filter leaked rows: %v", rows)
	}
	if rows, _ := svc.ListActivePoolDeployments(ctx, "cn-gd", "rc-12", "Wrong-Model"); len(rows) != 0 {
		t.Fatalf("model filter leaked rows: %v", rows)
	}
	if rows, _ := svc.ListActivePoolDeployments(ctx, "cn-gd", "rc-12", "DeepSeek-V4.1-Flash"); len(rows) != 1 {
		t.Fatalf("matching filters = %v, want 1", rows)
	}
}

// TestInt_PoolHealthcheckTransitions covers the healthcheck-driven state
// machine plus the platform-scoped events/audit rows.
func TestInt_PoolHealthcheckTransitions(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("ph%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	svc := newPoolIntService(t, pool, now)

	passNode := registerPoolNode(t, ctx, pool, svc, "pass"+suffix)
	failNode := registerPoolNode(t, ctx, pool, svc, "fail"+suffix)
	otherNode := registerPoolNode(t, ctx, pool, svc, "other"+suffix)

	passDep, err := svc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
		NodeID: passNode, RegionID: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	})
	if err != nil {
		t.Fatalf("create pass deployment: %v", err)
	}
	failDep, err := svc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
		NodeID: failNode, RegionID: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	})
	if err != nil {
		t.Fatalf("create fail deployment: %v", err)
	}

	// A foreign node cannot report for the deployment.
	if _, err := svc.ReportPoolHealthcheck(ctx, otherNode, passDep.ID, true); !strings.Contains(err.Error(), nodes.ErrPoolNotAssigned.Error()) {
		t.Fatalf("foreign node report err = %v, want ErrPoolNotAssigned", err)
	}
	// Unknown deployment / node.
	if _, err := svc.ReportPoolHealthcheck(ctx, passNode, "pd_missing", true); !strings.Contains(err.Error(), nodes.ErrPoolNotFound.Error()) {
		t.Fatalf("unknown deployment err = %v, want ErrPoolNotFound", err)
	}
	if _, err := svc.ReportPoolHealthcheck(ctx, "nd_missing", passDep.ID, true); !strings.Contains(err.Error(), nodes.ErrNodeNotFound.Error()) {
		t.Fatalf("unknown node err = %v, want ErrNodeNotFound", err)
	}

	// Pass: provisioning -> active, node -> active, ready event + audit.
	res, err := svc.ReportPoolHealthcheck(ctx, passNode, passDep.ID, true)
	if err != nil {
		t.Fatalf("ReportPoolHealthcheck(pass): %v", err)
	}
	if res.State != nodes.PoolStatusActive || res.Idempotent {
		t.Fatalf("pass result = %+v, want active non-idempotent", res)
	}
	if status := poolDeploymentStatus(t, ctx, pool, passDep.ID); status != nodes.PoolStatusActive {
		t.Fatalf("deployment status = %q, want active", status)
	}
	if status := nodeStatus(t, ctx, pool, passNode); status != nodes.NodeStatusActive {
		t.Fatalf("node status = %q, want active", status)
	}
	ready := countRows(t, ctx, pool, `SELECT count(*) FROM events WHERE type = 'pool_deployment.ready' AND payload->>'deployment_id' = $1`, passDep.ID)
	if ready != 1 {
		t.Fatalf("pool_deployment.ready events = %d, want 1", ready)
	}
	// Platform-scoped: empty wallet id, NULL agent id — invisible to every
	// wallet-scoped stream, no ledger row (pool deployments hold no money).
	var walletID string
	if err := pool.QueryRow(ctx, `SELECT wallet_id FROM events WHERE type = 'pool_deployment.ready' AND payload->>'deployment_id' = $1`, passDep.ID).Scan(&walletID); err != nil {
		t.Fatal(err)
	}
	if walletID != "" {
		t.Fatalf("ready event wallet_id = %q, want empty (platform-scoped)", walletID)
	}
	audit := countRows(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE agent_id IS NULL AND action = 'pool_deployment.ready'`)
	if audit != 1 {
		t.Fatalf("ready audit rows = %d, want 1", audit)
	}
	ledgerRows := countRows(t, ctx, pool, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, passDep.ID)
	if ledgerRows != 0 {
		t.Fatalf("pool deployment ledger rows = %d, want 0", ledgerRows)
	}

	// Repeated pass: idempotent, no second event.
	res, err = svc.ReportPoolHealthcheck(ctx, passNode, passDep.ID, true)
	if err != nil || !res.Idempotent || res.State != nodes.PoolStatusActive {
		t.Fatalf("repeat pass = %+v err=%v, want idempotent active", res, err)
	}
	if ready := countRows(t, ctx, pool, `SELECT count(*) FROM events WHERE type = 'pool_deployment.ready' AND payload->>'deployment_id' = $1`, passDep.ID); ready != 1 {
		t.Fatalf("ready events after replay = %d, want 1", ready)
	}

	// Fail on an active deployment is an invalid transition.
	if _, err := svc.ReportPoolHealthcheck(ctx, passNode, passDep.ID, false); err == nil || !strings.Contains(err.Error(), nodes.ErrInvalidStateTransition.Error()) {
		t.Fatalf("fail on active err = %v, want ErrInvalidStateTransition", err)
	}

	// Fail: provisioning -> disabled, node released to available, failed event.
	res, err = svc.ReportPoolHealthcheck(ctx, failNode, failDep.ID, false)
	if err != nil {
		t.Fatalf("ReportPoolHealthcheck(fail): %v", err)
	}
	if res.State != nodes.PoolStatusDisabled {
		t.Fatalf("fail result = %+v, want disabled", res)
	}
	if status := poolDeploymentStatus(t, ctx, pool, failDep.ID); status != nodes.PoolStatusDisabled {
		t.Fatalf("deployment status = %q, want disabled", status)
	}
	if status := nodeStatus(t, ctx, pool, failNode); status != nodes.NodeStatusAvailable {
		t.Fatalf("node status = %q, want available", status)
	}
	failed := countRows(t, ctx, pool, `SELECT count(*) FROM events WHERE type = 'pool_deployment.failed' AND payload->>'deployment_id' = $1`, failDep.ID)
	if failed != 1 {
		t.Fatalf("pool_deployment.failed events = %d, want 1", failed)
	}
	// No deployment event exists for creation (only ready/failed).
	created := countRows(t, ctx, pool, `SELECT count(*) FROM events WHERE type LIKE 'pool_deployment%' AND payload->>'deployment_id' = $1`, failDep.ID)
	if created != 1 {
		t.Fatalf("failed deployment pool events = %d, want 1 (failed only)", created)
	}

	// FreeCounts excludes pool nodes: the active pool node is not free; the
	// released (disabled) node and the never-deployed 'other' node are.
	counts, err := svc.FreeCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := counts[nodes.FreeCountKey("cn-gd", "dgx-spark-128g")]; n != 2 {
		t.Fatalf("free count = %d, want 2 (released node + undeployed other node)", n)
	}
}

// TestInt_PoolDesiredStateHashesOnly verifies the node desired state: Pool
// carries only hashes (never plaintext), active sessions only, and lease
// scheduling stays unaffected.
func TestInt_PoolDesiredStateHashesOnly(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("ds%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	svc := newPoolIntService(t, pool, now)
	nodeID := registerPoolNode(t, ctx, pool, svc, "ds"+suffix)
	dep, err := svc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
		NodeID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	})
	if err != nil {
		t.Fatalf("create deployment: %v", err)
	}
	if _, err := svc.ReportPoolHealthcheck(ctx, nodeID, dep.ID, true); err != nil {
		t.Fatalf("activate: %v", err)
	}
	contractID, poolKeyID := seedPoolFlowContract(t, ctx, pool, "ds"+suffix, now)
	seedTokenSession(t, ctx, pool, "ts_active_"+suffix, contractID, poolKeyID, dep.ID, now, now.Add(time.Hour), false)
	seedTokenSession(t, ctx, pool, "ts_expired_"+suffix, contractID, poolKeyID, dep.ID, now, now.Add(-time.Minute), false)
	seedTokenSession(t, ctx, pool, "ts_revoked_"+suffix, contractID, poolKeyID, dep.ID, now, now.Add(time.Hour), true)

	// The heartbeat long-poll stops immediately once a pool deployment is
	// present (mirrors the lease-assignment stop condition).
	state, err := svc.Heartbeat(ctx, nodeID, nodes.MaxHeartbeatWait)
	if err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if state.Assignment != nil {
		t.Fatalf("pool node carries lease assignment: %+v", state.Assignment)
	}
	if state.Pool == nil {
		t.Fatalf("pool node desired state has no pool: %+v", state)
	}
	p := *state.Pool
	if p.DeploymentID != dep.ID || p.NodeID != nodeID || p.Region != "cn-gd" || p.Currency != "CNY" ||
		p.NodeClass != "dgx-spark-128g" || p.NodeTrust != string(nodes.TrustPlatform) ||
		p.RecipeID != "rc-12" || p.Model != "DeepSeek-V4.1-Flash" || p.State != nodes.PoolStatusActive {
		t.Fatalf("pool assignment = %+v", p)
	}
	if len(p.SessionKeys) != 1 {
		t.Fatalf("session keys = %d, want 1 (active only)", len(p.SessionKeys))
	}
	b := p.SessionKeys[0]
	if b.SessionID != "ts_active_"+suffix || b.ContractID != contractID || b.KeyHashHex == "" || len(b.KeyHashHex) != 64 {
		t.Fatalf("session binding = %+v", b)
	}
	if decoded, err := hex.DecodeString(b.KeyHashHex); err != nil || len(decoded) != sha256.Size {
		t.Fatalf("session key hash is not 32 bytes of hex: %q (%v)", b.KeyHashHex, err)
	}
	if b.KeyHashHex != strings.ToLower(b.KeyHashHex) {
		t.Fatalf("session key hash is not lowercase: %q", b.KeyHashHex)
	}

	// The serialized desired state must not contain the session plaintext —
	// only the 32-byte hash. The session key itself never entered this
	// process; assert the JSON carries no 64-char-plus key material beyond
	// the documented hash field.
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{contractID + "-plaintext", "qls_"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("desired state leaked %q: %s", leak, raw)
		}
	}

	// DesiredState (non-mutating) agrees with the heartbeat.
	ds, err := svc.DesiredState(ctx, nodeID)
	if err != nil || ds.Pool == nil || ds.Pool.DeploymentID != dep.ID {
		t.Fatalf("DesiredState pool = %+v err=%v", ds.Pool, err)
	}

	// The pool node is never schedulable as available: FreeCounts excludes it
	// while it is assigned/active.
	counts, err := svc.FreeCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := counts[nodes.FreeCountKey("cn-gd", "dgx-spark-128g")]; n != 0 {
		t.Fatalf("free count with active pool node = %d, want 0", n)
	}

	// Offline recovery of a pool node restores its status (assigned while
	// provisioning, active while active) instead of becoming available.
	if _, err := pool.Exec(ctx, `UPDATE nodes SET status = $1 WHERE id = $2`, nodes.NodeStatusOffline, nodeID); err != nil {
		t.Fatal(err)
	}
	recState, err := svc.Heartbeat(ctx, nodeID, 0)
	if err != nil {
		t.Fatalf("recovery heartbeat: %v", err)
	}
	if recState.Pool == nil || recState.Pool.State != nodes.PoolStatusActive {
		t.Fatalf("recovery state = %+v", recState)
	}
	if status := nodeStatus(t, ctx, pool, nodeID); status != nodes.NodeStatusActive {
		t.Fatalf("recovered node status = %q, want active", status)
	}
}

// TestInt_PoolDesiredStateCarriesPlanThrottle pins B2-05: the desired-state
// session binding carries plan_quotas.throttled (the plan's hard-stop
// quota-exhaustion flag) so the gateway can 429 the plan's sessions; flow
// sessions (no plan_quotas row) read false.
func TestInt_PoolDesiredStateCarriesPlanThrottle(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("pthr%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	svc := newPoolIntService(t, pool, now)
	nodeID := registerPoolNode(t, ctx, pool, svc, "pthr"+suffix)
	dep, err := svc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
		NodeID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	})
	if err != nil {
		t.Fatalf("create deployment: %v", err)
	}
	if _, err := svc.ReportPoolHealthcheck(ctx, nodeID, dep.ID, true); err != nil {
		t.Fatalf("activate: %v", err)
	}
	// One exhausted plan contract (plan_quotas.throttled = true) and one
	// plain flow contract (no plan_quotas row) — both bound to the
	// deployment through active sessions.
	planContractID, planKeyID := seedPoolFlowContract(t, ctx, pool, "pthrplan"+suffix, now)
	if _, err := pool.Exec(ctx, `INSERT INTO plan_quotas (
		contract_id, tokens_in_total, tokens_out_total, tokens_cache_total,
		tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining,
		valid_until, max_concurrency, max_context, overflow_policy, price, currency, purchased_at, throttled
	) VALUES ($1, 0, 0, 0, 0, 0, 0, $2, 1, 1, 'hard_stop', 60.000000, 'CNY', $3, true)`,
		planContractID, now.AddDate(0, 0, 30), now); err != nil {
		t.Fatalf("seed throttled plan_quotas: %v", err)
	}
	flowContractID, flowKeyID := seedPoolFlowContract(t, ctx, pool, "pthrflow"+suffix, now)
	seedTokenSession(t, ctx, pool, "ts_pthr_plan_"+suffix, planContractID, planKeyID, dep.ID, now, now.Add(time.Hour), false)
	seedTokenSession(t, ctx, pool, "ts_pthr_flow_"+suffix, flowContractID, flowKeyID, dep.ID, now, now.Add(time.Hour), false)

	state, err := svc.Heartbeat(ctx, nodeID, nodes.MaxHeartbeatWait)
	if err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if state.Pool == nil || len(state.Pool.SessionKeys) != 2 {
		t.Fatalf("pool desired state = %+v, want 2 session keys", state.Pool)
	}
	bySession := map[string]nodes.PoolKeyBinding{}
	for _, b := range state.Pool.SessionKeys {
		bySession[b.SessionID] = b
	}
	if b := bySession["ts_pthr_plan_"+suffix]; !b.Throttled || b.ContractID != planContractID {
		t.Fatalf("plan session binding = %+v, want throttled=true for %s", b, planContractID)
	}
	if b := bySession["ts_pthr_flow_"+suffix]; b.Throttled || b.ContractID != flowContractID {
		t.Fatalf("flow session binding = %+v, want throttled=false for %s", b, flowContractID)
	}
	// The flag crosses the node control channel as additive JSON.
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"throttled":true`) {
		t.Fatalf("desired state JSON missing the throttled flag: %s", raw)
	}
}

// TestInt_PoolContractUsageBatch verifies contract (pool) usage batches:
// session -> contract ownership, deployment node/region checks, and the
// lease/contract owner XOR in storage.
func TestInt_PoolContractUsageBatch(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("ub%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	svc := newPoolIntService(t, pool, now)
	nodeID := registerPoolNode(t, ctx, pool, svc, "ub"+suffix)
	otherNodeID := registerPoolNode(t, ctx, pool, svc, "ubother"+suffix)
	dep, err := svc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
		NodeID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	})
	if err != nil {
		t.Fatalf("create deployment: %v", err)
	}
	if _, err := svc.ReportPoolHealthcheck(ctx, nodeID, dep.ID, true); err != nil {
		t.Fatalf("activate: %v", err)
	}
	contractID, poolKeyID := seedPoolFlowContract(t, ctx, pool, "ub"+suffix, now)
	seedTokenSession(t, ctx, pool, "ts_ub_"+suffix, contractID, poolKeyID, dep.ID, now, now.Add(time.Hour), false)

	winStart, winEnd := now.Add(-time.Minute), now
	batch := nodes.UsageBatchInput{
		BatchID: "ub_test_" + suffix, ContractID: contractID, SessionID: "ts_ub_" + suffix,
		TokensIn: 120, TokensOut: 30, TokensCache: 12,
		WindowStart: winStart, WindowEnd: winEnd,
	}
	// Structural owner XOR violations.
	bad := batch
	bad.BatchID = "ub_test_x1"
	bad.LeaseID = "ls_1"
	if _, err := svc.ReportUsageBatch(ctx, nodeID, bad); err == nil {
		t.Fatal("lease + contract batch accepted")
	}
	bad = batch
	bad.BatchID = "ub_test_x2"
	bad.SessionID = ""
	if _, err := svc.ReportUsageBatch(ctx, nodeID, bad); err == nil {
		t.Fatal("contract batch without session accepted")
	}
	bad = batch
	bad.BatchID = "ub_test_x3"
	bad.LeaseID = "ls_1"
	bad.ContractID = ""
	bad.SessionID = "ts_ub_" + suffix
	if _, err := svc.ReportUsageBatch(ctx, nodeID, bad); err == nil {
		t.Fatal("lease batch with session accepted")
	}
	// Wrong contract for the session.
	bad = batch
	bad.BatchID = "ub_test_x4"
	bad.ContractID = "ct_wrong"
	if _, err := svc.ReportUsageBatch(ctx, nodeID, bad); !strings.Contains(err.Error(), nodes.ErrNodeNotAssigned.Error()) {
		t.Fatalf("wrong contract err = %v, want ErrNodeNotAssigned", err)
	}
	// Unknown session.
	bad = batch
	bad.BatchID = "ub_test_x5"
	bad.SessionID = "ts_missing"
	if _, err := svc.ReportUsageBatch(ctx, nodeID, bad); !strings.Contains(err.Error(), nodes.ErrAssignmentNotFound.Error()) {
		t.Fatalf("unknown session err = %v, want ErrAssignmentNotFound", err)
	}
	// A different node cannot report for the session's deployment.
	if _, err := svc.ReportUsageBatch(ctx, otherNodeID, batch); !strings.Contains(err.Error(), nodes.ErrNodeNotAssigned.Error()) {
		t.Fatalf("cross-node batch err = %v, want ErrNodeNotAssigned", err)
	}

	// Valid batch: stored with contract + session owner and NULL lease_id.
	res, err := svc.ReportUsageBatch(ctx, nodeID, batch)
	if err != nil {
		t.Fatalf("ReportUsageBatch: %v", err)
	}
	if !res.Accepted || res.Duplicate || res.LeaseID != "" || res.ContractID != contractID || res.SessionID != "ts_ub_"+suffix {
		t.Fatalf("batch result = %+v", res)
	}
	var leaseID, storedContract, storedSession string
	if err := pool.QueryRow(ctx, `SELECT coalesce(lease_id,''), coalesce(contract_id,''), coalesce(session_id,'') FROM usage_batches WHERE node_id = $1 AND batch_id = $2`, nodeID, batch.BatchID).Scan(&leaseID, &storedContract, &storedSession); err != nil {
		t.Fatalf("read batch row: %v", err)
	}
	if leaseID != "" || storedContract != contractID || storedSession != "ts_ub_"+suffix {
		t.Fatalf("stored batch owners = (%q, %q, %q)", leaseID, storedContract, storedSession)
	}
	// Idempotent replay.
	res, err = svc.ReportUsageBatch(ctx, nodeID, batch)
	if err != nil || !res.Duplicate || res.Accepted {
		t.Fatalf("replay result = %+v err=%v, want duplicate", res, err)
	}

	// A session whose deployment row does not exist is rejected with
	// ErrPoolNotFound (defensive branch: the FK normally guarantees the
	// deployment exists, so the test drops the constraint, points the
	// session at a missing deployment, and restores everything after).
	seedTokenSession(t, ctx, pool, "ts_nodp_"+suffix, contractID, poolKeyID, dep.ID, now, now.Add(time.Hour), false)
	var conName string
	if err := pool.QueryRow(ctx, `SELECT conname FROM pg_constraint
		WHERE conrelid = 'token_sessions'::regclass AND contype = 'f' AND confrelid = 'pool_deployments'::regclass`).Scan(&conName); err != nil {
		t.Fatalf("find deployment FK: %v", err)
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE token_sessions DROP CONSTRAINT `+conName); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(ctx, `UPDATE token_sessions SET deployment_id = $1 WHERE id = $2`, dep.ID, "ts_nodp_"+suffix); err != nil {
			t.Log("restore session deployment: ", err)
		}
		if _, err := pool.Exec(ctx, `ALTER TABLE token_sessions ADD CONSTRAINT `+conName+` FOREIGN KEY (deployment_id) REFERENCES pool_deployments`); err != nil {
			t.Log("restore deployment FK: ", err)
		}
	})
	if _, err := pool.Exec(ctx, `UPDATE token_sessions SET deployment_id = $1 WHERE id = $2`, "pd_missing_"+suffix, "ts_nodp_"+suffix); err != nil {
		t.Fatal(err)
	}
	ndp := batch
	ndp.BatchID = "ub_test_nodp"
	ndp.SessionID = "ts_nodp_" + suffix
	if _, err := svc.ReportUsageBatch(ctx, nodeID, ndp); !strings.Contains(err.Error(), nodes.ErrPoolNotFound.Error()) {
		t.Fatalf("missing deployment err = %v, want ErrPoolNotFound", err)
	}

	// DECISIONS B1-06(5): a batch metered while the session key was valid is
	// legitimate usage even if the session expired or was revoked by report
	// time — both are accepted and stored (billing semantics are B1-08's).
	seedTokenSession(t, ctx, pool, "ts_exp_"+suffix, contractID, poolKeyID, dep.ID, now, now.Add(-time.Hour), false)
	expBatch := batch
	expBatch.BatchID = "ub_test_exp"
	expBatch.SessionID = "ts_exp_" + suffix
	if res, err := svc.ReportUsageBatch(ctx, nodeID, expBatch); err != nil || !res.Accepted || res.ContractID != contractID || res.SessionID != "ts_exp_"+suffix {
		t.Fatalf("expired-session batch = %+v err=%v, want accepted", res, err)
	}
	seedTokenSession(t, ctx, pool, "ts_rev_"+suffix, contractID, poolKeyID, dep.ID, now, now.Add(time.Hour), true)
	revBatch := batch
	revBatch.BatchID = "ub_test_rev"
	revBatch.SessionID = "ts_rev_" + suffix
	if res, err := svc.ReportUsageBatch(ctx, nodeID, revBatch); err != nil || !res.Accepted || res.ContractID != contractID || res.SessionID != "ts_rev_"+suffix {
		t.Fatalf("revoked-session batch = %+v err=%v, want accepted", res, err)
	}
	var expLease, expContract, expSession string
	if err := pool.QueryRow(ctx, `SELECT coalesce(lease_id,''), coalesce(contract_id,''), coalesce(session_id,'') FROM usage_batches WHERE node_id = $1 AND batch_id = $2`, nodeID, expBatch.BatchID).Scan(&expLease, &expContract, &expSession); err != nil {
		t.Fatal(err)
	}
	if expLease != "" || expContract != contractID || expSession != "ts_exp_"+suffix {
		t.Fatalf("expired-session batch stored owners = (%q, %q, %q)", expLease, expContract, expSession)
	}

	// A disabled deployment rejects new batches.
	if _, err := pool.Exec(ctx, `UPDATE pool_deployments SET status = $1 WHERE id = $2`, nodes.PoolStatusDisabled, dep.ID); err != nil {
		t.Fatal(err)
	}
	again := batch
	again.BatchID = "ub_test_again"
	if _, err := svc.ReportUsageBatch(ctx, nodeID, again); !strings.Contains(err.Error(), nodes.ErrInvalidStateTransition.Error()) {
		t.Fatalf("disabled deployment batch err = %v, want ErrInvalidStateTransition", err)
	}

	// Lease batches keep working on a lease-assigned node (unchanged path).
	f := seedNodeLeaseFixture(t, ctx, pool, "ublease_"+suffix, now)
	leaseID2, _ := createSignedLease(t, ctx, pool, f)
	leaseNode := registerPoolNode(t, ctx, pool, svc, "ublease"+suffix)
	if _, err := pool.Exec(ctx, `UPDATE leases SET node_id = $1, state = 'active' WHERE id = $2`, leaseNode, leaseID2); err != nil {
		t.Fatalf("attach lease: %v", err)
	}
	// The window must start at/after the lease period start (created at
	// `now`); a window starting before it is rejected (usage_int_test pins
	// the boundary).
	leaseBatch := nodes.UsageBatchInput{
		BatchID: "ub_lease_" + suffix, LeaseID: leaseID2,
		TokensIn: 10, TokensOut: 5,
		WindowStart: now, WindowEnd: now.Add(time.Second),
	}
	if res, err := svc.ReportUsageBatch(ctx, leaseNode, leaseBatch); err != nil || !res.Accepted || res.ContractID != "" || res.SessionID != "" {
		t.Fatalf("lease batch = %+v err=%v", res, err)
	}
	var leaseOwner, leaseContract, leaseSession string
	if err := pool.QueryRow(ctx, `SELECT coalesce(lease_id,''), coalesce(contract_id,''), coalesce(session_id,'') FROM usage_batches WHERE node_id = $1 AND batch_id = $2`, leaseNode, leaseBatch.BatchID).Scan(&leaseOwner, &leaseContract, &leaseSession); err != nil {
		t.Fatal(err)
	}
	if leaseOwner != leaseID2 || leaseContract != "" || leaseSession != "" {
		t.Fatalf("lease batch stored owners = (%q, %q, %q), want (%q, '', '')", leaseOwner, leaseContract, leaseSession, leaseID2)
	}
}

var _ = region.DefaultRegistry
