package billing_test

// Plan expiry settlement integration tests (B2-06, IMPLEMENTATION.md §6.14):
// the plan.expire worker settles every plan past its valid_until — exact
// pro-rata refund of the unused weighted quota credited to the wallet with a
// refund charge + billing.plan_refund ledger anchor, the plan marked settled
// (refunded_at / refund_amount, throttled reset), and the plan's pool keys +
// live sessions revoked in the same transaction. Idempotent (the guarded
// settle write is one-shot), fail-closed on a tampered contract, and the
// refund never counts against the agent's caps. These run on CI
// (TestInt_*); locally they are compile-only.
//
// All money is CNY at the seeded cn-gd DeepSeek-V4.1-Flash price
// (per-1M in/out/cache = 2.00/8.00/0.50).

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

// planExpiryDeploymentLister adapts *nodes.Service to
// tokenflow.DeploymentLister (mirrors the cmd/api adapter).
type planExpiryDeploymentLister struct {
	svc *nodes.Service
}

func (n planExpiryDeploymentLister) ListActivePoolDeployments(ctx context.Context, regionID, recipeID, model string) ([]tokenflow.PoolDeploymentRef, error) {
	deps, err := n.svc.ListActivePoolDeployments(ctx, regionID, recipeID, model)
	if err != nil {
		return nil, err
	}
	out := make([]tokenflow.PoolDeploymentRef, 0, len(deps))
	for _, d := range deps {
		out = append(out, tokenflow.PoolDeploymentRef{
			ID: d.ID, RegionID: d.RegionID, RecipeID: d.RecipeID, Model: d.Model,
		})
	}
	return out, nil
}

// newPlanExpirySessionServices builds the real endpointkeys + tokenflow
// services (with the deployment lister) so the test creates pool keys and
// sessions through the production paths.
func newPlanExpirySessionServices(t *testing.T, pool *pgxpool.Pool, platform contract.Signer, now func() time.Time) (*tokenflow.Service, *endpointkeys.Service) {
	t.Helper()
	keys, err := endpointkeys.NewService(pool, endpointkeys.Config{Now: now})
	if err != nil {
		t.Fatalf("endpointkeys.NewService: %v", err)
	}
	nodeSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: now})
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}
	svc, err := tokenflow.NewService(pool, pricing.DefaultCatalog(), platform, tokenflow.Config{
		Now: now, PoolKeys: keys, Deployments: planExpiryDeploymentLister{svc: nodeSvc},
	})
	if err != nil {
		t.Fatalf("tokenflow.NewService: %v", err)
	}
	return svc, keys
}

// seedPlanExpiryDeployment seeds a node and an active pool deployment on it
// for the contract workload (same shape as the tokenflow session tests).
func seedPlanExpiryDeployment(t *testing.T, ctx context.Context, pool *pgxpool.Pool, depID, nodeID, suffix string, now time.Time) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'available')`,
		nodeID, "fp_planexp_"+suffix); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', $3, $3)`,
		depID, nodeID, now); err != nil {
		t.Fatalf("seed pool deployment: %v", err)
	}
}

// addPlanExpiryPoolKeyAndSession creates a pool key and one live session for
// the plan through the real services.
func addPlanExpiryPoolKeyAndSession(t *testing.T, ctx context.Context, svc *tokenflow.Service, keys *endpointkeys.Service, f flowBillingFixture, contractID string) (keyID, sessionID string) {
	t.Helper()
	pk, err := keys.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey: %v", err)
	}
	sess, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	return pk.KeyID, sess.SessionID
}

// setPlanExpiryRemaining rewrites the plan's remaining quota counters (and
// optionally the throttle flag) directly — the ingest path is covered by the
// B2-05 suite, the expiry suite only needs deterministic counters.
func setPlanExpiryRemaining(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string, remIn, remOut, remCache int64, throttled bool) {
	t.Helper()
	if _, err := pool.Exec(ctx, `UPDATE plan_quotas
		SET tokens_in_remaining = $2, tokens_out_remaining = $3, tokens_cache_remaining = $4, throttled = $5
		WHERE contract_id = $1`, contractID, remIn, remOut, remCache, throttled); err != nil {
		t.Fatalf("set plan remaining: %v", err)
	}
}

// expirePlanQuotas forces the plan's valid_until into the past so the
// expiry worker picks it up without waiting valid_days. The purchase is
// backdated with it, keeping the plan's lifetime window (purchased_at ->
// valid_until — the refund charge's window) well-formed with start before
// end. The refund math only reads the price and token counters, so the
// backdating cannot change any expected amount.
func expirePlanQuotas(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string, until time.Time) {
	t.Helper()
	if _, err := pool.Exec(ctx, `UPDATE plan_quotas
		SET purchased_at = $3, valid_until = $2
		WHERE contract_id = $1`, contractID, until, until.Add(-24*time.Hour)); err != nil {
		t.Fatalf("expire plan: %v", err)
	}
}

func assertPlanSettled(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID, wantRefund string, wantThrottled bool) {
	t.Helper()
	var refunded bool
	var refund string
	var throttled bool
	if err := pool.QueryRow(ctx, `SELECT refunded_at IS NOT NULL, coalesce(refund_amount::text, ''), throttled
		FROM plan_quotas WHERE contract_id = $1`, contractID).
		Scan(&refunded, &refund, &throttled); err != nil {
		t.Fatalf("query plan_quotas: %v", err)
	}
	if !refunded {
		t.Fatalf("plan %s not settled (refunded_at NULL)", contractID)
	}
	if wantRefund != "" && refund != wantRefund {
		t.Fatalf("refund_amount = %s, want %s", refund, wantRefund)
	}
	if throttled != wantThrottled {
		t.Fatalf("throttled = %v, want %v", throttled, wantThrottled)
	}
}

func assertPlanUnsettled(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string) {
	t.Helper()
	var refunded bool
	if err := pool.QueryRow(ctx, `SELECT refunded_at IS NOT NULL FROM plan_quotas WHERE contract_id = $1`,
		contractID).Scan(&refunded); err != nil {
		t.Fatalf("query plan_quotas: %v", err)
	}
	if refunded {
		t.Fatalf("plan %s was settled, want unsettled", contractID)
	}
}

func countPlanRefundCharges(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE contract_id = $1 AND kind = 'refund'`,
		contractID).Scan(&n); err != nil {
		t.Fatalf("count refund charges: %v", err)
	}
	return n
}

func countPlanRefundLedger(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'billing.plan_refund'`,
		contractID).Scan(&n); err != nil {
		t.Fatalf("count refund ledger: %v", err)
	}
	return n
}

// TestInt_PlanExpiryRefundsUnusedQuota pins the full settlement: the exact
// pro-rata refund is credited to the wallet, recorded as a refund charge +
// billing.plan_refund ledger entry, the plan is marked settled (throttled
// reset), the plan's pool key and live session are revoked with their
// events, and plan.expired + plan.refunded are emitted. A rerun settles
// nothing (no double refund), and an unrelated flow contract of the same
// agent is untouched.
func TestInt_PlanExpiryRefundsUnusedQuota(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planex1_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)

	// 10M in + 1M out + 0 cache = 20.00 + 8.00 + 0.00 = 28.00 CNY.
	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")

	// A live pool key + session (the settlement must revoke both).
	sessSvc, keys := newPlanExpirySessionServices(t, pool, platform, func() time.Time { return now })
	depID := "pd_planex1_" + suffix
	seedPlanExpiryDeployment(t, ctx, pool, depID, "nd_planex1_"+suffix, suffix, now)
	keyID, sessionID := addPlanExpiryPoolKeyAndSession(t, ctx, sessSvc, keys, f, planID)

	// Partial usage: 6M in + 0.5M out remain (weighted 12.00 + 4.00 =
	// 16.00 of the 28.00 total) and the plan is past its valid_until.
	// (The throttle flag is set first: the settlement must reset it.)
	setPlanExpiryRemaining(t, ctx, pool, planID, 6_000_000, 500_000, 0, true)
	expirePlanQuotas(t, ctx, pool, planID, now.Add(-time.Hour))

	svc := newFlowBillingService(t, pool, platform, now)
	results, err := svc.RunPlanExpiry(ctx)
	if err != nil {
		t.Fatalf("RunPlanExpiry: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	r := results[0]
	if r.ContractID != planID || r.Refund.ValueString() != "16.00" || r.Currency != "CNY" ||
		!strings.HasPrefix(r.ChargeID, "ch_") || r.LedgerSeq < 1 {
		t.Fatalf("result = %+v, want refund 16.00 CNY with charge + ledger", r)
	}
	assertEventSet(t, r.Events, []string{billing.EventPlanExpired, billing.EventPlanRefunded})
	if r.RevokedKeys != 1 || r.RevokedSessions != 1 {
		t.Fatalf("revocations = keys %d sessions %d, want 1/1", r.RevokedKeys, r.RevokedSessions)
	}

	// Wallet credited, plan settled, throttle reset.
	assertFlowWallet(t, ctx, pool, f.walletID, "88.000000", "0.000000")
	assertPlanSettled(t, ctx, pool, planID, "16.000000", false)

	// The refund charge: contract-owned, NULL lease, ledger-backed.
	var kind, leaseID, contractRef, amount string
	var seq int64
	if err := pool.QueryRow(ctx, `SELECT kind, coalesce(lease_id,''), coalesce(contract_id,''), amount::text, ledger_seq
		FROM charges WHERE id = $1`, r.ChargeID).Scan(&kind, &leaseID, &contractRef, &amount, &seq); err != nil {
		t.Fatalf("query charge: %v", err)
	}
	if kind != "refund" || leaseID != "" || contractRef != planID || amount != "16.000000" || seq != r.LedgerSeq {
		t.Fatalf("charge row = kind %s lease %q contract %q amount %s seq %d", kind, leaseID, contractRef, amount, seq)
	}
	var ledgerKind, ledgerRef string
	if err := pool.QueryRow(ctx, `SELECT kind, ref_id FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`,
		r.LedgerSeq).Scan(&ledgerKind, &ledgerRef); err != nil {
		t.Fatalf("query ledger entry: %v", err)
	}
	if ledgerKind != "billing.plan_refund" || ledgerRef != planID {
		t.Fatalf("ledger entry = %s %s, want billing.plan_refund %s", ledgerKind, ledgerRef, planID)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, r.LedgerSeq); err != nil {
		t.Fatalf("ledger verify: %v", err)
	}
	if n := countPlanRefundCharges(t, ctx, pool, planID); n != 1 {
		t.Fatalf("refund charges = %d, want 1", n)
	}
	if n := countPlanRefundLedger(t, ctx, pool, planID); n != 1 {
		t.Fatalf("billing.plan_refund entries = %d, want 1", n)
	}

	// Key + session revoked with their events.
	var keyRevoked, sessRevoked bool
	if err := pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM endpoint_keys WHERE id = $1`, keyID).
		Scan(&keyRevoked); err != nil || !keyRevoked {
		t.Fatalf("pool key revoked = %v err=%v, want true", keyRevoked, err)
	}
	if err := pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM token_sessions WHERE id = $1`, sessionID).
		Scan(&sessRevoked); err != nil || !sessRevoked {
		t.Fatalf("session revoked = %v err=%v, want true", sessRevoked, err)
	}
	if n := countEvents(t, ctx, pool, f.walletID, "endpoint.key_revoked"); n != 1 {
		t.Fatalf("endpoint.key_revoked events = %d, want 1", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, "token_session.revoked"); n != 1 {
		t.Fatalf("token_session.revoked events = %d, want 1", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanExpired); n != 1 {
		t.Fatalf("plan.expired events = %d, want 1", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanRefunded); n != 1 {
		t.Fatalf("plan.refunded events = %d, want 1", n)
	}

	// Idempotent rerun: nothing left to settle, no second refund.
	results, err = svc.RunPlanExpiry(ctx)
	if err != nil {
		t.Fatalf("rerun RunPlanExpiry: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("rerun results = %+v, want none", results)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "88.000000", "0.000000")
	if n := countPlanRefundCharges(t, ctx, pool, planID); n != 1 {
		t.Fatalf("refund charges after rerun = %d, want 1", n)
	}

	// A flow contract of the same agent is untouched by the plan settlement.
	flowID := createSignedFlowContract(t, ctx, pool, f, platform, now)
	flowPK, err := keys.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: flowID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("flow CreatePoolKey: %v", err)
	}
	if _, err := svc.RunPlanExpiry(ctx); err != nil {
		t.Fatalf("third RunPlanExpiry: %v", err)
	}
	var flowRevoked bool
	if err := pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM endpoint_keys WHERE id = $1`, flowPK.KeyID).
		Scan(&flowRevoked); err != nil || flowRevoked {
		t.Fatalf("flow pool key revoked = %v err=%v, want false", flowRevoked, err)
	}
}

// TestInt_PlanExpiryFullyUsedRefundsZero pins the zero-amount settlement: a
// fully used plan refunds 0.00 with NO wallet credit, NO charge row and NO
// ledger entry, but is still settled — refunded_at / refund_amount set,
// throttled reset, keys/sessions revoked, and plan.expired + plan.refunded
// still emitted (DESIGN.md §6.3).
func TestInt_PlanExpiryFullyUsedRefundsZero(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planex2_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)

	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 0, tokencontract.OverflowHardStop)
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")

	sessSvc, keys := newPlanExpirySessionServices(t, pool, platform, func() time.Time { return now })
	depID := "pd_planex2_" + suffix
	seedPlanExpiryDeployment(t, ctx, pool, depID, "nd_planex2_"+suffix, suffix, now)
	keyID, _ := addPlanExpiryPoolKeyAndSession(t, ctx, sessSvc, keys, f, planID)

	// Fully used (hard_stop exhausted: throttled) and expired.
	setPlanExpiryRemaining(t, ctx, pool, planID, 0, 0, 0, true)
	expirePlanQuotas(t, ctx, pool, planID, now.Add(-time.Hour))

	svc := newFlowBillingService(t, pool, platform, now)
	results, err := svc.RunPlanExpiry(ctx)
	if err != nil {
		t.Fatalf("RunPlanExpiry: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	r := results[0]
	if !r.Refund.IsZero() || r.ChargeID != "" || r.LedgerSeq != 0 {
		t.Fatalf("zero settlement = %+v, want zero refund, no charge, no ledger seq", r)
	}
	assertEventSet(t, r.Events, []string{billing.EventPlanExpired, billing.EventPlanRefunded})

	// No money moved at all — but the plan is settled.
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	assertPlanSettled(t, ctx, pool, planID, "0.000000", false)
	if n := countPlanRefundCharges(t, ctx, pool, planID); n != 0 {
		t.Fatalf("refund charges = %d, want 0 for a zero refund", n)
	}
	if n := countPlanRefundLedger(t, ctx, pool, planID); n != 0 {
		t.Fatalf("billing.plan_refund entries = %d, want 0 for a zero refund", n)
	}
	var keyRevoked bool
	if err := pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM endpoint_keys WHERE id = $1`, keyID).
		Scan(&keyRevoked); err != nil || !keyRevoked {
		t.Fatalf("pool key revoked = %v err=%v, want true", keyRevoked, err)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanExpired); n != 1 {
		t.Fatalf("plan.expired events = %d, want 1", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanRefunded); n != 1 {
		t.Fatalf("plan.refunded events = %d, want 1 (a zero settlement still emits it)", n)
	}

	// Rerun: nothing to settle.
	results, err = svc.RunPlanExpiry(ctx)
	if err != nil {
		t.Fatalf("rerun RunPlanExpiry: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("rerun results = %+v, want none", results)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
}

// TestInt_PlanExpiryConcurrentWorkersOneRefund pins the concurrency
// guarantee: multiple worker ticks racing on the same plan settle it exactly
// once — the guarded settle write (refunded_at IS NULL under the row lock)
// admits a single winner, so the wallet is credited once and exactly one
// refund charge exists.
func TestInt_PlanExpiryConcurrentWorkersOneRefund(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planex3_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)

	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
	setPlanExpiryRemaining(t, ctx, pool, planID, 6_000_000, 500_000, 0, false)
	expirePlanQuotas(t, ctx, pool, planID, now.Add(-time.Hour))

	svc := newFlowBillingService(t, pool, platform, now)
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		allErrs []error
		allRes  []billing.PlanExpiryResult
	)
	for g := 0; g < 3; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rs, err := svc.RunPlanExpiry(ctx)
			mu.Lock()
			defer mu.Unlock()
			allRes = append(allRes, rs...)
			if err != nil {
				allErrs = append(allErrs, err)
			}
		}()
	}
	wg.Wait()
	if len(allErrs) != 0 {
		t.Fatalf("concurrent RunPlanExpiry errors: %v", allErrs)
	}
	if len(allRes) != 1 {
		t.Fatalf("concurrent settlements = %d, want exactly 1", len(allRes))
	}
	if allRes[0].Refund.ValueString() != "16.00" {
		t.Fatalf("winner refund = %s, want 16.00", allRes[0].Refund.ValueString())
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "88.000000", "0.000000")
	if n := countPlanRefundCharges(t, ctx, pool, planID); n != 1 {
		t.Fatalf("refund charges = %d, want 1", n)
	}
	assertPlanSettled(t, ctx, pool, planID, "16.000000", false)
}

// TestInt_PlanExpiryUnexpiredUntouched pins the scan predicate: a plan whose
// valid_until is in the future is not a candidate — the tick settles nothing
// and the plan's money, keys and state are untouched.
func TestInt_PlanExpiryUnexpiredUntouched(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planex4_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)

	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")

	sessSvc, keys := newPlanExpirySessionServices(t, pool, platform, func() time.Time { return now })
	depID := "pd_planex4_" + suffix
	seedPlanExpiryDeployment(t, ctx, pool, depID, "nd_planex4_"+suffix, suffix, now)
	keyID, _ := addPlanExpiryPoolKeyAndSession(t, ctx, sessSvc, keys, f, planID)

	svc := newFlowBillingService(t, pool, platform, now)
	results, err := svc.RunPlanExpiry(ctx)
	if err != nil {
		t.Fatalf("RunPlanExpiry: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("results = %+v, want none (plan not expired)", results)
	}
	assertPlanUnsettled(t, ctx, pool, planID)
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	var keyRevoked bool
	if err := pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM endpoint_keys WHERE id = $1`, keyID).
		Scan(&keyRevoked); err != nil || keyRevoked {
		t.Fatalf("pool key revoked = %v err=%v, want false", keyRevoked, err)
	}
}

// TestInt_PlanExpiryRefundExcludedFromCaps pins the AUDIT-M2 rule: the
// expiry refund is a wallet credit and never consumes monthly cap headroom —
// after the plan purchase (29.00) of a 40.00 cap, a 14.50 refund leaves the
// overflow headroom at exactly 11.00 (not 11.00 − 14.50).
func TestInt_PlanExpiryRefundExcludedFromCaps(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planex5_%d", time.Now().UnixNano())
	// Monthly cap 40.00: the 29.00 plan purchase leaves 11.00 of headroom.
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "40.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)

	// 10M in + 1M out + 2M cache = 20.00 + 8.00 + 1.00 = 29.00 CNY.
	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 2_000_000, tokencontract.OverflowFlow)
	assertFlowWallet(t, ctx, pool, f.walletID, "71.000000", "0.000000")

	// Half the weighted quota remains: 5M in + 0.5M out + 1M cache =
	// 10.00 + 4.00 + 0.50 = 14.50 of the 29.00 total -> refund 14.50.
	setPlanExpiryRemaining(t, ctx, pool, planID, 5_000_000, 500_000, 1_000_000, false)
	expirePlanQuotas(t, ctx, pool, planID, now.Add(-time.Hour))

	svc := newFlowBillingService(t, pool, platform, now)
	results, err := svc.RunPlanExpiry(ctx)
	if err != nil {
		t.Fatalf("RunPlanExpiry: %v", err)
	}
	if len(results) != 1 || results[0].Refund.ValueString() != "14.50" {
		t.Fatalf("results = %+v, want one 14.50 refund", results)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "85.500000", "0.000000")

	// The same agent's FLOW contract usage is still bounded by the 11.00
	// monthly headroom — the 14.50 refund added no headroom. A 10M input
	// batch prices to 20.00 and charges min(20.00, 11.00, 85.50) = 11.00.
	flowID := createSignedFlowContract(t, ctx, pool, f, platform, now)
	insertFlowUsageBatch(t, ctx, pool, "nd_planex5", "ub_planex5", flowID, "", 10_000_000, 0, 0, now)
	res, err := svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("RunUsageIngest: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("ingest results = %+v, want 1", res)
	}
	if res[0].Priced.ValueString() != "20.00" || res[0].Charged.ValueString() != "11.00" || res[0].Absorbed.ValueString() != "9.00" {
		t.Fatalf("overflow = priced %s charged %s absorbed %s, want 20.00/11.00/9.00 (refund adds no cap headroom)",
			res[0].Priced.ValueString(), res[0].Charged.ValueString(), res[0].Absorbed.ValueString())
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "74.500000", "0.000000")
}

// TestInt_PlanExpiryFailsClosedOnTamperedContract pins the fail-closed rule:
// a plan whose stored contract no longer verifies (tampered signed body) is
// NOT settled — the tick reports the error, the plan stays unsettled for the
// next tick and operator attention, and no money, event or revocation
// happens. A healthy plan in the same tick still settles.
func TestInt_PlanExpiryFailsClosedOnTamperedContract(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planex6_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)

	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")

	sessSvc, keys := newPlanExpirySessionServices(t, pool, platform, func() time.Time { return now })
	depID := "pd_planex6_" + suffix
	seedPlanExpiryDeployment(t, ctx, pool, depID, "nd_planex6_"+suffix, suffix, now)
	keyID, _ := addPlanExpiryPoolKeyAndSession(t, ctx, sessSvc, keys, f, planID)

	// Rewrite the signed quota without re-signing: the JCS body hash no
	// longer matches the stored body_hash.
	if _, err := pool.Exec(ctx, `UPDATE contracts
		SET body = jsonb_set(body, '{plan,quota,in}', '999999999'::jsonb) WHERE id = $1`, planID); err != nil {
		t.Fatal(err)
	}
	setPlanExpiryRemaining(t, ctx, pool, planID, 6_000_000, 500_000, 0, false)
	expirePlanQuotas(t, ctx, pool, planID, now.Add(-time.Hour))

	svc := newFlowBillingService(t, pool, platform, now)
	results, err := svc.RunPlanExpiry(ctx)
	if err == nil {
		t.Fatal("RunPlanExpiry on a tampered plan succeeded")
	}
	if len(results) != 0 {
		t.Fatalf("results = %+v, want none", results)
	}
	// Left unsettled; nothing moved.
	assertPlanUnsettled(t, ctx, pool, planID)
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	if n := countPlanRefundCharges(t, ctx, pool, planID); n != 0 {
		t.Fatalf("refund charges = %d, want 0", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanExpired); n != 0 {
		t.Fatalf("plan.expired events = %d, want 0", n)
	}
	var keyRevoked bool
	if err := pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM endpoint_keys WHERE id = $1`, keyID).
		Scan(&keyRevoked); err != nil || keyRevoked {
		t.Fatalf("pool key revoked = %v err=%v, want false", keyRevoked, err)
	}

	// A healthy plan in the same tick still settles (the failure does not
	// poison the run): 1M in + 1M out unused = 10.00 full refund.
	planID2 := createSignedPlanContract(t, ctx, pool, f, platform, now,
		1_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
	expirePlanQuotas(t, ctx, pool, planID2, now.Add(-time.Hour))
	results, err = svc.RunPlanExpiry(ctx)
	if err == nil {
		t.Fatal("second RunPlanExpiry succeeded, want the tampered plan's error")
	}
	if len(results) != 1 || results[0].ContractID != planID2 || results[0].Refund.ValueString() != "10.00" {
		t.Fatalf("second results = %+v err=%v, want the healthy plan settled (10.00)", results, err)
	}
}
