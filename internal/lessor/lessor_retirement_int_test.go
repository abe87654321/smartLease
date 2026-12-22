package lessor_test

// Node retirement (B3-07, DESIGN §9.3/§10.1, IMPLEMENTATION §6.17): the
// 30-day notice, the admission exclusion during the notice, and the
// effective-time worker fan-out (migration offers, node disable, pool
// deployment disable, endpoint-key + session cascade revocation, row close)
// — idempotent throughout.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
)

// seedRetirementNode seeds the owned node under retirement plus its
// surrounding rows (active lease, lease endpoint key, pool deployment, plan
// contract, pool key, live session). The rows are seeded directly (fixture
// precedent): they stand in for a node that has been in service long enough
// to hold a lease, a key, and a pool deployment.
func seedRetirementNode(t *testing.T, ctx context.Context, pool *pgxpool.Pool, f lessorFixture, suffix string, now time.Time) {
	t.Helper()
	nodeID := "nd_ret_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id, last_heartbeat)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', 'cert-fp-'||$1, 'available', $2, $3)`,
		nodeID, f.userID, now); err != nil {
		t.Fatalf("seed retirement node: %v", err)
	}
	// Same-region, same-class replacement with a fresh heartbeat: the
	// offer's target (FindReplacementNodeForOutage).
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id, last_heartbeat)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', 'cert-fp-'||$1, 'available', $2, $3)`,
		"nd_repl_"+suffix, f.userID, now); err != nil {
		t.Fatalf("seed replacement node: %v", err)
	}
	leaseID := "ls_ret_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, node_id, state, period_start, period_end)
		VALUES ($1, $2, $3, 'cn-gd', $4, 'active', $5, $6)`,
		leaseID, f.walletID, f.agentID, nodeID, now, now.Add(30*24*time.Hour)); err != nil {
		t.Fatalf("seed lease: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO endpoint_keys (id, lease_id, key_hash, last4, created_at)
		VALUES ($1, $2, $3, 'ab12', $4)`,
		"ek_ret_"+suffix, leaseID, []byte{0x01}, now); err != nil {
		t.Fatalf("seed endpoint key: %v", err)
	}
	// The pool side of the same node: deployment + plan contract + pool key
	// + one live (unexpired, unrevoked) session.
	contractID := "ct_ret_" + suffix
	body := []byte(`{"plan":"retirement-int"}`)
	bodyHash := sha256.Sum256(body)
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, body, body_hash, wallet_id, agent_id, region_id)
		VALUES ($1, NULL, 'plan', $2::jsonb, $3, $4, $5, 'cn-gd')`,
		contractID, body, bodyHash[:], f.walletID, f.agentID); err != nil {
		t.Fatalf("seed contract: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO endpoint_keys (id, lease_id, contract_id, scope_kind, key_hash, last4, created_at)
		VALUES ($1, NULL, $2, 'plan', $3, 'cd34', $4)`,
		"pk_ret_"+suffix, contractID, []byte{0x02}, now); err != nil {
		t.Fatalf("seed pool key: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'r_ret', 'm_ret', 'active', $3, $3)`,
		"pd_ret_"+suffix, nodeID, now); err != nil {
		t.Fatalf("seed pool deployment: %v", err)
	}
	sessionHash := make([]byte, 32)
	if _, err := rand.Read(sessionHash); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO token_sessions (id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, 'cd34', 'cn-gd', $6, $7)`,
		"ts_ret_"+suffix, contractID, "pk_ret_"+suffix, "pd_ret_"+suffix, sessionHash, now, now.Add(time.Hour)); err != nil {
		t.Fatalf("seed token session: %v", err)
	}
}

func newRetirementSvc(t *testing.T, pool *pgxpool.Pool, at time.Time, cfg lessor.Config) *lessor.Service {
	t.Helper()
	cfg.Now = func() time.Time { return at }
	if cfg.AppBaseURL == "" {
		cfg.AppBaseURL = "https://app.ql.example"
	}
	if cfg.Catalog == nil {
		cfg.Catalog = lessorTestCatalog{cat: pricing.DefaultCatalog()}
	}
	svc, err := lessor.NewService(db.NewStore(pool), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func countEventsByWallet(t *testing.T, pool *pgxpool.Pool, walletID, eventType string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM events WHERE wallet_id = $1 AND type = $2`,
		walletID, eventType).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func eventPayload(t *testing.T, pool *pgxpool.Pool, walletID, eventType string) map[string]any {
	t.Helper()
	ctx := context.Background()
	var payload string
	if err := pool.QueryRow(ctx, `SELECT payload::text FROM events WHERE wallet_id = $1 AND type = $2 ORDER BY created_at ASC, id ASC LIMIT 1`,
		walletID, eventType).Scan(&payload); err != nil {
		t.Fatalf("read %s payload: %v", eventType, err)
	}
	out := map[string]any{}
	if err := json.Unmarshal([]byte(payload), &out); err != nil {
		t.Fatalf("decode %s payload: %v (%s)", eventType, err, payload)
	}
	return out
}

func nodeStatus(t *testing.T, pool *pgxpool.Pool, nodeID string) string {
	t.Helper()
	var st string
	if err := pool.QueryRow(context.Background(), `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&st); err != nil {
		t.Fatal(err)
	}
	return st
}

func retirementStatus(t *testing.T, pool *pgxpool.Pool, nodeID string) string {
	t.Helper()
	var st string
	if err := pool.QueryRow(context.Background(), `SELECT status FROM node_retirements WHERE node_id = $1`, nodeID).Scan(&st); err != nil {
		t.Fatalf("read retirement row: %v", err)
	}
	return st
}

// TestInt_RetirementNotice pins the request path: the server-computed
// effective_at (no client input), the node.retiring event + audit (no
// secrets), every no-oracle rejection (unknown, cross-owner, platform,
// region mismatch, already-retired, non-lessor), the typed 409 for a node
// already in notice, and the admission exclusions during the notice (shared
// §6.15 predicate + pool deployment exclusion) while the active lease keeps
// running.
func TestInt_RetirementNotice(t *testing.T) {
	ctx := context.Background()
	pool := openLessorTestPool(t)
	suffix := fmt.Sprintf("notice_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	f := seedLessorFixture(t, ctx, pool, suffix, now)
	svc := newRetirementSvc(t, pool, now, lessor.Config{})
	onboard(t, ctx, pool, svc, f, now, "Retire farm", "hw")
	seedRetirementNode(t, ctx, pool, f, suffix, now)
	nodeID := "nd_ret_" + suffix

	// A non-active lessor (no profile) never reaches the store: the same
	// no-oracle 404 as an unknown node.
	if _, err := svc.RequestRetirement(ctx, f.otherAgent, nodeID); !errors.Is(err, lessor.ErrRetirementNotFound) {
		t.Fatalf("non-lessor retire err = %v, want ErrRetirementNotFound (no oracle)", err)
	}

	// Hard rule 10: an owned node in another region is invisible to the
	// actor's region.
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ($1, 'us-east', 'dgx-spark-128g', 'same_city', 'community', 'cert-fp-'||$1, 'available', $2)`,
		"nd_crossregion_"+suffix, f.userID); err != nil {
		t.Fatalf("seed cross-region node: %v", err)
	}
	// Every ineligible node is the same no-oracle 404.
	for _, id := range []string{
		"nd_missing_" + suffix,     // unknown node
		"nd_owned_" + suffix,       // owned by someone else
		"nd_claim_" + suffix,       // platform node (no owner)
		"nd_crossregion_" + suffix, // owned, other region (hard rule 10)
	} {
		if _, err := svc.RequestRetirement(ctx, f.agentID, id); !errors.Is(err, lessor.ErrRetirementNotFound) {
			t.Fatalf("retire %s err = %v, want ErrRetirementNotFound (no oracle)", id, err)
		}
	}

	// The eligible request succeeds: the server computes effective_at =
	// now + 30 days (default notice — the request carries no body).
	ret, err := svc.RequestRetirement(ctx, f.agentID, nodeID)
	if err != nil {
		t.Fatalf("RequestRetirement: %v", err)
	}
	if ret.NodeID != nodeID || ret.OwnerID != f.userID || ret.RegionID != "cn-gd" ||
		ret.NodeClass != "dgx-spark-128g" || ret.Trust != "community" || ret.Status != lessor.RetirementStatusNotice {
		t.Fatalf("retirement = %+v", ret)
	}
	if !ret.AnnouncedAt.Equal(now) || !ret.EffectiveAt.Equal(now.Add(lessor.DefaultRetirementNotice)) {
		t.Fatalf("announced %v effective %v, want %v / %v (server-computed)",
			ret.AnnouncedAt, ret.EffectiveAt, now, now.Add(lessor.DefaultRetirementNotice))
	}
	if st := retirementStatus(t, pool, nodeID); st != "notice" {
		t.Fatalf("row status = %q, want notice", st)
	}
	var announced, effective time.Time
	if err := pool.QueryRow(ctx, `SELECT announced_at, effective_at FROM node_retirements WHERE node_id = $1`, nodeID).
		Scan(&announced, &effective); err != nil {
		t.Fatal(err)
	}
	if !announced.Equal(now) || !effective.Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("stored times = %v / %v", announced, effective)
	}
	// The node row itself is untouched by the notice.
	if st := nodeStatus(t, pool, nodeID); st != "available" {
		t.Fatalf("node status after notice = %q, want available (untouched)", st)
	}
	// The wallet-scoped node.retiring event: server-built payload, no
	// secrets (no cert fingerprint, no tunnel credential fields).
	if n := countEventsByWallet(t, pool, f.walletID, "node.retiring"); n != 1 {
		t.Fatalf("node.retiring events = %d, want 1", n)
	}
	p := eventPayload(t, pool, f.walletID, "node.retiring")
	if p["node_id"] != nodeID || p["owner_id"] != f.userID || p["region_id"] != "cn-gd" || p["node_class"] != "dgx-spark-128g" {
		t.Fatalf("node.retiring payload = %v", p)
	}
	for _, forbidden := range []string{"cert_fp", "cert", "token", "credential", "frpc"} {
		if _, ok := p[forbidden]; ok {
			t.Fatalf("node.retiring payload carries %q (forbidden secret field)", forbidden)
		}
	}
	if n := auditCount(t, pool, f.userID, "node.retiring"); n != 1 {
		t.Fatalf("node.retiring audit = %d, want 1", n)
	}

	// The owner's node list flags the node as retiring.
	ownerNodes, err := svc.ListNodesForOwner(ctx, f.agentID)
	if err != nil {
		t.Fatalf("ListNodesForOwner: %v", err)
	}
	var found bool
	for _, n := range ownerNodes {
		if n.ID == nodeID {
			found = true
			if !n.Retiring {
				t.Fatalf("owner node %s: Retiring = false, want true", nodeID)
			}
		}
	}
	if !found {
		t.Fatalf("retiring node missing from owner list: %+v", ownerNodes)
	}

	// No new admission on the retiring node (shared §6.15 predicate).
	if out, err := svc.AdmissionCheck(ctx, nodeID, now.Add(2*time.Hour), now.Add(3*time.Hour)); err != nil || out != lessor.AdmissionNoCapacity {
		t.Fatalf("admission on retiring node = %s err=%v, want no_capacity", out, err)
	}
	// ...and the node cannot be claimed by another lessor.
	if _, err := svc.AssignNode(ctx, f.agentID, nodeID, "qnc_unknown"); !errors.Is(err, lessor.ErrNodeNotFound) {
		t.Fatalf("claim on retiring node err = %v, want ErrNodeNotFound", err)
	}

	// Pool exclusion: the node's live pool deployment is not admission.
	nodesSvc, err := nodes.NewService(pool, nil, nodes.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	deps, err := nodesSvc.ListActivePoolDeployments(ctx, "cn-gd", "", "")
	if err != nil {
		t.Fatalf("ListActivePoolDeployments: %v", err)
	}
	byNode := map[string]bool{}
	for _, d := range deps {
		byNode[d.NodeID] = true
	}
	if byNode[nodeID] {
		t.Fatalf("retiring node's pool deployment %s is listed as active", "pd_ret_"+suffix)
	}
	if !byNode["nd_pooled_"+suffix] {
		t.Fatalf("healthy pooled node missing from active deployments: %+v", deps)
	}

	// A second request is the typed 409 (already in progress).
	if _, err := svc.RequestRetirement(ctx, f.agentID, nodeID); !errors.Is(err, lessor.ErrAlreadyRetiring) {
		t.Fatalf("second request err = %v, want ErrAlreadyRetiring", err)
	}
	// A terminal 'retired' row is back in the no-oracle 404 family.
	if _, err := pool.Exec(ctx, `UPDATE node_retirements SET status = 'retired' WHERE node_id = $1`, nodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RequestRetirement(ctx, f.agentID, nodeID); !errors.Is(err, lessor.ErrRetirementNotFound) {
		t.Fatalf("retired node err = %v, want ErrRetirementNotFound (no oracle)", err)
	}
	// Restore the row for the admission assertions already done above.
	if _, err := pool.Exec(ctx, `UPDATE node_retirements SET status = 'notice' WHERE node_id = $1`, nodeID); err != nil {
		t.Fatal(err)
	}

	// The active lease keeps RUNNING through the notice (DESIGN §10.1):
	// only new admission is excluded.
	var leaseState, leaseNode string
	if err := pool.QueryRow(ctx, `SELECT state, node_id FROM leases WHERE id = $1`, "ls_ret_"+suffix).Scan(&leaseState, &leaseNode); err != nil {
		t.Fatal(err)
	}
	if leaseState != "active" || leaseNode != nodeID {
		t.Fatalf("lease during notice = %s on %s, want active on %s", leaseState, leaseNode, nodeID)
	}
}

// TestInt_RetirementEffective pins the node.retire worker: the effective-
// time fan-out runs in one idempotent transaction (same-region migration
// offer with ledger/event/audit, node disabled, pool deployment disabled,
// endpoint keys + live sessions cascade-revoked, row closed to 'retired',
// node.retired event), a rerun is a full no-op, and a row stuck at
// 'retiring' (a crashed attempt) is completed by the next tick.
func TestInt_RetirementEffective(t *testing.T) {
	ctx := context.Background()
	pool := openLessorTestPool(t)
	suffix := fmt.Sprintf("eff_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 7, 0, 0, 0, time.UTC)
	f := seedLessorFixture(t, ctx, pool, suffix, now)
	svc := newRetirementSvc(t, pool, now, lessor.Config{})
	onboard(t, ctx, pool, svc, f, now, "Effective farm", "hw")
	seedRetirementNode(t, ctx, pool, f, suffix, now)
	nodeID := "nd_ret_" + suffix
	leaseID := "ls_ret_" + suffix

	if _, err := svc.RequestRetirement(ctx, f.agentID, nodeID); err != nil {
		t.Fatalf("RequestRetirement: %v", err)
	}
	// Active M4 frpc credential: the effective-time fan-out must revoke it.
	credHash := sha256.Sum256([]byte("qft_retirement_credential_" + suffix))
	if _, err := pool.Exec(ctx, `INSERT INTO node_tunnel_credentials (node_id, token_hash, credential_version, issued_at)
		VALUES ($1, $2, 1, $3)`, nodeID, credHash[:], now); err != nil {
		t.Fatalf("seed tunnel credential: %v", err)
	}
	effective := now.Add(lessor.DefaultRetirementNotice)

	// The shared fixture's own retiring node falls due at the same time: keep
	// it out of this test's counts.
	if _, err := pool.Exec(ctx, `DELETE FROM node_retirements WHERE node_id = $1`, "nd_retiring_"+suffix); err != nil {
		t.Fatal(err)
	}
	// The seeded session is live at the effective time. Two more must stay
	// untouched: one on this node that has expired by then, and a live one on
	// another node's deployment.
	if _, err := pool.Exec(ctx, `UPDATE token_sessions SET expires_at = $2 WHERE id = $1`, "ts_ret_"+suffix, effective.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	for i, s := range []struct {
		id, deployment string
		expires        time.Time
	}{
		{"ts_expired_" + suffix, "pd_ret_" + suffix, effective.Add(-time.Hour)},
		{"ts_other_" + suffix, "pd_pooled_" + suffix, effective.Add(time.Hour)},
	} {
		hash := sha256.Sum256([]byte{byte(i)})
		if _, err := pool.Exec(ctx, `INSERT INTO token_sessions (id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, 'cd34', 'cn-gd', $6, $7)`,
			s.id, "ct_ret_"+suffix, "pk_ret_"+suffix, s.deployment, hash[:], now, s.expires); err != nil {
			t.Fatalf("seed session %s: %v", s.id, err)
		}
	}

	// Before the effective time: nothing is due.
	res, err := newRetirementSvc(t, pool, effective.Add(-time.Minute), lessor.Config{}).RunNodeRetire(ctx)
	if err != nil {
		t.Fatalf("early tick: %v", err)
	}
	if res.Retired != 0 {
		t.Fatalf("early tick = %+v, want no-op (effective not reached)", res)
	}
	if st := retirementStatus(t, pool, nodeID); st != "notice" {
		t.Fatalf("status after early tick = %q, want notice", st)
	}

	// At the effective time the tick runs the full fan-out.
	at := effective.Add(time.Minute)
	// The replacement node is still online then: only a node with a fresh
	// heartbeat can be an offer's target.
	if _, err := pool.Exec(ctx, `UPDATE nodes SET last_heartbeat = $2 WHERE id = $1`, "nd_repl_"+suffix, at); err != nil {
		t.Fatal(err)
	}
	res, err = newRetirementSvc(t, pool, at, lessor.Config{}).RunNodeRetire(ctx)
	if err != nil {
		t.Fatalf("effective tick: %v", err)
	}
	if res.Retired != 1 || res.MigrationOffers != 1 || res.RevokedEndpointKeys != 1 ||
		res.RevokedSessions != 1 || res.PoolDeploymentDisabled != 1 {
		t.Fatalf("effective tick = %+v, want 1/1/1/1/1", res)
	}

	// Row closed; node disabled; lease still RUNNING (migration is an offer,
	// not a termination) at version 1.
	if st := retirementStatus(t, pool, nodeID); st != "retired" {
		t.Fatalf("row status = %q, want retired", st)
	}
	if st := nodeStatus(t, pool, nodeID); st != "disabled" {
		t.Fatalf("node status = %q, want disabled", st)
	}
	var credRevoked *time.Time
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM node_tunnel_credentials WHERE node_id = $1`, nodeID).Scan(&credRevoked); err != nil {
		t.Fatalf("read tunnel credential: %v", err)
	}
	if credRevoked == nil || !credRevoked.Equal(at) {
		t.Fatalf("tunnel credential revoked_at = %v, want %v", credRevoked, at)
	}
	var leaseState string
	var leaseVersion int32
	if err := pool.QueryRow(ctx, `SELECT state, version FROM leases WHERE id = $1`, leaseID).Scan(&leaseState, &leaseVersion); err != nil {
		t.Fatal(err)
	}
	if leaseState != "active" || leaseVersion != 1 {
		t.Fatalf("lease after effective = %s v%d, want active v1 (offer, not termination)", leaseState, leaseVersion)
	}

	// The migration offer: dedupe row (once per lease/node/effective_at)
	// with the same-region target and the NODE_RETIREMENT reason.
	var offerTarget, offerReason, offerNode string
	var offerOutage time.Time
	if err := pool.QueryRow(ctx, `SELECT target_node_id, reason, node_id, outage_started_at FROM migration_offers
		WHERE lease_id = $1`, leaseID).Scan(&offerTarget, &offerReason, &offerNode, &offerOutage); err != nil {
		t.Fatalf("migration offer row: %v", err)
	}
	if offerNode != nodeID || offerReason != lessor.RetirementReasonNodeRetirement || !offerOutage.Equal(effective) {
		t.Fatalf("offer = node %s reason %s at %v, want %s / NODE_RETIREMENT / %v", offerNode, offerReason, offerOutage, nodeID, effective)
	}
	if offerTarget != "nd_repl_"+suffix {
		t.Fatalf("offer target = %q, want the same-region replacement", offerTarget)
	}

	// One ledger entry per offer — and the chain it extends still verifies.
	var ledgerCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE region_id = 'cn-gd' AND kind = 'lease.migration_offered' AND ref_id = $1`,
		leaseID).Scan(&ledgerCount); err != nil {
		t.Fatal(err)
	}
	if ledgerCount != 1 {
		t.Fatalf("ledger entries = %d, want 1", ledgerCount)
	}
	if tail, err := ledger.VerifyRegionTail(ctx, pool, "cn-gd"); err != nil || tail != 1 {
		t.Fatalf("ledger chain after retirement append: tail=%d err=%v, want a valid chain", tail, err)
	}

	// Wallet-scoped events: one per fan-out step, pinned payloads.
	if n := countEventsByWallet(t, pool, f.walletID, "lease.migration_offered"); n != 1 {
		t.Fatalf("lease.migration_offered events = %d, want 1", n)
	}
	offerP := eventPayload(t, pool, f.walletID, "lease.migration_offered")
	if offerP["lease_id"] != leaseID || offerP["trigger"] != "migration_offered" ||
		offerP["reason"] != lessor.RetirementReasonNodeRetirement || offerP["same_region_only"] != true ||
		offerP["no_extra_cost"] != true || offerP["target_node_id"] != "nd_repl_"+suffix {
		t.Fatalf("lease.migration_offered payload = %v", offerP)
	}
	if n := countEventsByWallet(t, pool, f.walletID, "endpoint.key_revoked"); n != 1 {
		t.Fatalf("endpoint.key_revoked events = %d, want 1", n)
	}
	keyP := eventPayload(t, pool, f.walletID, "endpoint.key_revoked")
	if keyP["lease_id"] != leaseID || keyP["last4"] != "ab12" || keyP["reason"] != lessor.RetirementRevokeReason {
		t.Fatalf("endpoint.key_revoked payload = %v", keyP)
	}
	if n := countEventsByWallet(t, pool, f.walletID, "token_session.revoked"); n != 1 {
		t.Fatalf("token_session.revoked events = %d, want 1", n)
	}
	sessP := eventPayload(t, pool, f.walletID, "token_session.revoked")
	if sessP["contract_id"] != "ct_ret_"+suffix || sessP["session_id"] != "ts_ret_"+suffix ||
		sessP["pool_key_id"] != "pk_ret_"+suffix || sessP["reason"] != lessor.RetirementRevokeReason {
		t.Fatalf("token_session.revoked payload = %v", sessP)
	}
	// The platform-scoped events (empty wallet: invisible to every wallet
	// stream): the deployment disable and the completion.
	if n := countEventsByWallet(t, pool, "", "pool_deployment.failed"); n != 1 {
		t.Fatalf("pool_deployment.failed events = %d, want 1", n)
	}
	depP := eventPayload(t, pool, "", "pool_deployment.failed")
	if depP["deployment_id"] != "pd_ret_"+suffix || depP["node_id"] != nodeID ||
		depP["reason"] != lessor.RetirementReasonNodeRetirement {
		t.Fatalf("pool_deployment.failed payload = %v", depP)
	}
	if n := countEventsByWallet(t, pool, "", "node.retired"); n != 1 {
		t.Fatalf("node.retired events = %d, want 1", n)
	}
	retP := eventPayload(t, pool, "", "node.retired")
	if retP["node_id"] != nodeID || retP["owner_id"] != f.userID || retP["migration_offers"] != float64(1) ||
		retP["revoked_endpoint_keys"] != float64(1) || retP["revoked_sessions"] != float64(1) ||
		retP["pool_deployment_disabled"] != float64(1) {
		t.Fatalf("node.retired payload = %v", retP)
	}

	// Audit rows (the completion row carries the owner as principal).
	if n := auditCount(t, pool, f.userID, "node.retired"); n != 1 {
		t.Fatalf("node.retired audit = %d, want 1", n)
	}
	var auditSeq *int64
	if err := pool.QueryRow(ctx, `SELECT ledger_seq FROM audit_log WHERE agent_id = $1 AND action = 'lease.migration_offered'`,
		f.agentID).Scan(&auditSeq); err != nil || auditSeq == nil {
		t.Fatalf("lease.migration_offered audit ledger_seq = %v err=%v, want set", auditSeq, err)
	}

	// The rows themselves: key + session revoked, deployment disabled.
	var keyRevoked, sessRevoked *time.Time
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM endpoint_keys WHERE id = $1`, "ek_ret_"+suffix).Scan(&keyRevoked); err != nil {
		t.Fatal(err)
	}
	if keyRevoked == nil {
		t.Fatal("lease endpoint key not revoked")
	}
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM token_sessions WHERE id = $1`, "ts_ret_"+suffix).Scan(&sessRevoked); err != nil {
		t.Fatal(err)
	}
	if sessRevoked == nil {
		t.Fatal("token session not revoked")
	}
	var wronglyRevoked int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE id = ANY($1) AND revoked_at IS NOT NULL`,
		[]string{"ts_expired_" + suffix, "ts_other_" + suffix}).Scan(&wronglyRevoked); err != nil || wronglyRevoked != 0 {
		t.Fatalf("expired or other-node sessions revoked = %d err=%v, want 0", wronglyRevoked, err)
	}
	var depStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM pool_deployments WHERE id = $1`, "pd_ret_"+suffix).Scan(&depStatus); err != nil {
		t.Fatal(err)
	}
	if depStatus != "disabled" {
		t.Fatalf("deployment status = %q, want disabled", depStatus)
	}

	// Idempotent rerun: everything already moved — a full no-op, no
	// duplicate offers, events, or ledger entries.
	res, err = newRetirementSvc(t, pool, at.Add(time.Minute), lessor.Config{}).RunNodeRetire(ctx)
	if err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if res.Retired != 0 || res.MigrationOffers != 0 || res.RevokedEndpointKeys != 0 ||
		res.RevokedSessions != 0 || res.PoolDeploymentDisabled != 0 {
		t.Fatalf("rerun = %+v, want all zeros", res)
	}
	var offerCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM migration_offers WHERE lease_id = $1`, leaseID).Scan(&offerCount); err != nil {
		t.Fatal(err)
	}
	if offerCount != 1 {
		t.Fatalf("migration offers after rerun = %d, want 1", offerCount)
	}
	if tail, err := ledger.VerifyRegionTail(ctx, pool, "cn-gd"); err != nil || tail != 1 {
		t.Fatalf("ledger after rerun: tail=%d err=%v, want still 1 entry", tail, err)
	}
	for _, et := range []string{"lease.migration_offered", "endpoint.key_revoked", "token_session.revoked"} {
		if n := countEventsByWallet(t, pool, f.walletID, et); n != 1 {
			t.Fatalf("%s events after rerun = %d, want 1", et, n)
		}
	}
	if n := countEventsByWallet(t, pool, "", "node.retired"); n != 1 {
		t.Fatalf("node.retired events after rerun = %d, want 1", n)
	}

	// A row stuck at 'retiring' (a crashed attempt) is completed by the
	// next tick.
	node2 := "nd_ret2_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', 'cert-fp-'||$1, 'available', $2)`,
		node2, f.userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, node_id, state, period_start, period_end)
		VALUES ($1, $2, $3, 'cn-gd', $4, 'active', $5, $6)`,
		"ls_ret2_"+suffix, f.walletID, f.agentID, node2, now, now.Add(30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	eff2 := now.Add(-time.Hour) // already past
	if _, err := pool.Exec(ctx, `INSERT INTO node_retirements (node_id, announced_at, effective_at, status, created_at, updated_at)
		VALUES ($1, $2, $3, 'retiring', $2, $2)`, node2, eff2.Add(-30*24*time.Hour), eff2); err != nil {
		t.Fatalf("seed stuck retirement: %v", err)
	}
	res, err = newRetirementSvc(t, pool, at.Add(2*time.Minute), lessor.Config{}).RunNodeRetire(ctx)
	if err != nil {
		t.Fatalf("resume tick: %v", err)
	}
	if res.Retired != 1 || res.MigrationOffers != 1 {
		t.Fatalf("resume tick = %+v, want retired=1 offers=1", res)
	}
	if st := retirementStatus(t, pool, node2); st != "retired" {
		t.Fatalf("stuck row status = %q, want retired", st)
	}
	if st := nodeStatus(t, pool, node2); st != "disabled" {
		t.Fatalf("stuck node status = %q, want disabled", st)
	}
}

// auditCount counts audit rows for (user, action).
func auditCount(t *testing.T, pool *pgxpool.Pool, userID, action string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE user_id = $1 AND action = $2`,
		userID, action).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
