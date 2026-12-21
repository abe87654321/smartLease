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
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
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

// cleanupPlanContractRows removes a plan contract's rows (usage batches,
// token sessions, pool keys, plan_quotas, charges, guarantee credits,
// contract) at test end so a FAIL-CLOSED test — which deliberately leaves an
// expired-unsettled plan or a pending batch behind — cannot poison a LATER
// test on a shared TEST_DATABASE_URL pool: ListExpiredUnsettledPlans and
// ListPendingUsageBatches are unscoped whole-table sweeps, so a leftover
// expired-unsettled plan (healthy or tampered) would be settled or
// re-errored by a later RunPlanExpiry, and a leftover pending batch would be
// ingested by a later RunUsageIngest (breaking its len(results) assertion).
// The current fail-closed call sites write no money rows, so the charge and
// plan_guarantee_credits deletes are no-ops there; they are included so a
// future test that leaves money rows behind cannot orphan an FK reference
// into the deleted contract (0022: charges.contract_id, 0023:
// plan_guarantee_credits.contract_id). Ledger entries are append-only
// (hard rule 5 — the DB trigger forbids UPDATE/DELETE) and are left in place;
// they are wallet/region scoped and never swept by the plan workers.
// Children are deleted before the contract (0022 FKs). Registered
// via t.Cleanup so the rows are removed even when the test fails.
func cleanupPlanContractRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string) {
	t.Helper()
	t.Cleanup(func() {
		for _, stmt := range []string{
			`DELETE FROM usage_batches WHERE contract_id = $1`,
			`DELETE FROM token_sessions WHERE contract_id = $1`,
			`DELETE FROM endpoint_keys WHERE contract_id = $1`,
			`DELETE FROM plan_quotas WHERE contract_id = $1`,
			`DELETE FROM charges WHERE contract_id = $1`,
			`DELETE FROM plan_guarantee_credits WHERE contract_id = $1`,
			`DELETE FROM contracts WHERE id = $1`,
		} {
			if _, err := pool.Exec(ctx, stmt, contractID); err != nil {
				t.Logf("cleanup plan contract %s: %v", contractID, err)
			}
		}
	})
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
	cleanupPlanContractRows(t, ctx, pool, planID) // fail-closed: the expired-unsettled tampered plan must not outlive the test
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

// TestInt_PlanExpiryLateBatchBothPolicies pins the B2-06 fix (DECISIONS
// B2-06 fix): a usage batch metered before the plan's valid_until but ingested
// AFTER the plan.expire settlement is absorbed as prepaid tail usage — it
// draws down nothing, is charged nothing for BOTH overflow policies, and
// leaves the plan and wallet untouched (no double refund, no free in-quota
// tokens, no overflow charge on already-refunded quota). The opposite
// ordering (ingest first, settle later) draws the batch down normally and the
// settle refund reflects the lowered remaining quota.
//
// Arithmetic (cn-gd DeepSeek-V4.1-Flash: per-1M in/out = 2.00/8.00 CNY):
// Phase A — 10M-in plan (price 20.00); remaining 4M; settle refunds
// 4M/10M×20.00 = 8.00 (wallet 80→88). A late 6M-in batch (would overflow the
// 4M by 2M) is then ingested: absorbed → remaining stays 4M, no charge (flow
// would otherwise charge 2M×2.00 = 4.00), wallet stays 88.00.
// Phase B — fresh 10M-in plan (price 20.00, wallet 88→68); a 3M-in batch
// ingested FIRST draws down to 7M (in-quota, no charge); settle refunds
// 7M/10M×20.00 = 14.00 (wallet 68→82) — the ingest-first ordering lowers the
// refund from 20.00 to 14.00.
func TestInt_PlanExpiryLateBatchBothPolicies(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	lateStart := now.Add(-2 * time.Hour) // metered before valid_until (now-1h)

	for _, tc := range []struct {
		name   string
		policy string
	}{
		{"flow", tokencontract.OverflowFlow},
		{"hardstop", tokencontract.OverflowHardStop},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suffix := fmt.Sprintf("planlate_%s_%d", tc.name, time.Now().UnixNano())
			f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
			platform := newFlowPlatformSigner(t)
			svc := newFlowBillingService(t, pool, platform, now)

			// Phase A: settle FIRST, then a late (overflowing) batch is
			// ingested and must be absorbed.
			planA := createSignedPlanContract(t, ctx, pool, f, platform, now,
				10_000_000, 0, 0, tc.policy)
			assertFlowWallet(t, ctx, pool, f.walletID, "80.000000", "0.000000")
			setPlanExpiryRemaining(t, ctx, pool, planA, 4_000_000, 0, 0, false)
			expirePlanQuotas(t, ctx, pool, planA, now.Add(-time.Hour))

			results, err := svc.RunPlanExpiry(ctx)
			if err != nil {
				t.Fatalf("RunPlanExpiry (phase A): %v", err)
			}
			if len(results) != 1 || results[0].Refund.ValueString() != "8.00" {
				t.Fatalf("phase A settle = %+v err=%v, want one 8.00 refund", results, err)
			}
			assertFlowWallet(t, ctx, pool, f.walletID, "88.000000", "0.000000")

			insertFlowUsageBatch(t, ctx, pool, "nd_planlate", "ub_late_a", planA, "", 6_000_000, 0, 0, lateStart)
			res, err := svc.RunUsageIngest(ctx)
			if err != nil {
				t.Fatalf("RunUsageIngest (late batch): %v", err)
			}
			if len(res) != 1 {
				t.Fatalf("late batch results = %+v, want 1", res)
			}
			lr := res[0]
			if !lr.PlanSettled {
				t.Fatalf("late batch result = %+v, want PlanSettled true (absorbed)", lr)
			}
			if lr.Priced.ValueString() != "0.00" || lr.Charged.ValueString() != "0.00" ||
				lr.Absorbed.ValueString() != "0.00" || lr.ChargeID != "" || lr.LedgerSeq != 0 {
				t.Fatalf("late batch = %+v, want all-zero money and no charge/ledger", lr)
			}
			// No drawdown, no charge, no wallet movement from the late batch.
			assertPlanQuotas(t, ctx, pool, planA, 4_000_000, 0, 0, false)
			assertFlowWallet(t, ctx, pool, f.walletID, "88.000000", "0.000000")
			if n := countContractUsageCharges(t, ctx, pool, planA); n != 0 {
				t.Fatalf("usage charges after late batch = %d, want 0 (absorbed, no charge)", n)
			}
			if n := countPlanRefundCharges(t, ctx, pool, planA); n != 1 {
				t.Fatalf("refund charges = %d, want 1 (no double refund)", n)
			}
			var ingested, chargeID, absorbed string
			if err := pool.QueryRow(ctx, `SELECT ingested_at IS NOT NULL, coalesce(charge_id,''), absorbed_amount::text
				FROM usage_batches WHERE node_id='nd_planlate' AND batch_id='ub_late_a'`).
				Scan(&ingested, &chargeID, &absorbed); err != nil {
				t.Fatal(err)
			}
			if ingested != "true" || chargeID != "" || absorbed != "0.000000" {
				t.Fatalf("late batch row ingested=%s charge=%q absorbed=%s, want true/''/0.000000", ingested, chargeID, absorbed)
			}

			// Phase B: a batch ingested FIRST draws the quota down, then the
			// settle refunds the lowered remaining (7M of 10M = 14.00).
			planB := createSignedPlanContract(t, ctx, pool, f, platform, now,
				10_000_000, 0, 0, tc.policy)
			assertFlowWallet(t, ctx, pool, f.walletID, "68.000000", "0.000000")
			insertFlowUsageBatch(t, ctx, pool, "nd_planlate", "ub_late_b", planB, "", 3_000_000, 0, 0, lateStart)
			res, err = svc.RunUsageIngest(ctx)
			if err != nil {
				t.Fatalf("RunUsageIngest (phase B batch): %v", err)
			}
			if len(res) != 1 {
				t.Fatalf("phase B results = %+v, want 1", res)
			}
			if res[0].PlanSettled {
				t.Fatalf("phase B batch = %+v, want NOT absorbed (ingested before settle)", res[0])
			}
			assertPlanQuotas(t, ctx, pool, planB, 7_000_000, 0, 0, false)
			assertFlowWallet(t, ctx, pool, f.walletID, "68.000000", "0.000000") // in-quota: no charge

			expirePlanQuotas(t, ctx, pool, planB, now.Add(-time.Hour))
			results, err = svc.RunPlanExpiry(ctx)
			if err != nil {
				t.Fatalf("RunPlanExpiry (phase B): %v", err)
			}
			if len(results) != 1 || results[0].ContractID != planB || results[0].Refund.ValueString() != "14.00" {
				t.Fatalf("phase B settle = %+v err=%v, want planB refunded 14.00 (7M of 10M)", results, err)
			}
			assertFlowWallet(t, ctx, pool, f.walletID, "82.000000", "0.000000")
		})
	}
}

// TestInt_PlanExpiryNilPlatformSignerSettlesNothing pins the fail-closed rule
// for the settle path: without a configured platform signer the stored plan
// contract cannot be re-verified, so the plan is left unsettled with no money,
// charge, event or revocation.
func TestInt_PlanExpiryNilPlatformSignerSettlesNothing(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("plansign_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)

	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
	cleanupPlanContractRows(t, ctx, pool, planID) // fail-closed: the expired-unsettled plan must not outlive the test
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	setPlanExpiryRemaining(t, ctx, pool, planID, 6_000_000, 500_000, 0, false)
	expirePlanQuotas(t, ctx, pool, planID, now.Add(-time.Hour))

	// A service with NO platform signer: the settle must fail closed.
	svc := newFlowBillingService(t, pool, nil, now)
	results, err := svc.RunPlanExpiry(ctx)
	if err == nil {
		t.Fatal("RunPlanExpiry without a platform signer succeeded")
	}
	if len(results) != 0 {
		t.Fatalf("results = %+v, want none", results)
	}
	assertPlanUnsettled(t, ctx, pool, planID)
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	if n := countPlanRefundCharges(t, ctx, pool, planID); n != 0 {
		t.Fatalf("refund charges = %d, want 0", n)
	}
	if n := countPlanRefundLedger(t, ctx, pool, planID); n != 0 {
		t.Fatalf("refund ledger entries = %d, want 0", n)
	}
}

// TestInt_PlanExpiryStoredPriceDriftFailsClosed pins the settle drift guard:
// a plan_quotas.price that no longer matches the signed plan price is data
// corruption — the settle fails closed (ErrContractInvalid) and the plan is
// left unsettled with no money movement.
func TestInt_PlanExpiryStoredPriceDriftFailsClosed(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planprice_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)

	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 0, tokencontract.OverflowFlow) // signed price 28.00
	cleanupPlanContractRows(t, ctx, pool, planID) // fail-closed: the expired-unsettled plan must not outlive the test
	// Tamper the stored price (not the signed contract): 28.00 -> 27.00.
	if _, err := pool.Exec(ctx, `UPDATE plan_quotas SET price = 27.00 WHERE contract_id = $1`, planID); err != nil {
		t.Fatal(err)
	}
	setPlanExpiryRemaining(t, ctx, pool, planID, 6_000_000, 500_000, 0, false)
	expirePlanQuotas(t, ctx, pool, planID, now.Add(-time.Hour))

	svc := newFlowBillingService(t, pool, platform, now)
	results, err := svc.RunPlanExpiry(ctx)
	if err == nil {
		t.Fatal("RunPlanExpiry on a price-drifted plan succeeded")
	}
	if len(results) != 0 {
		t.Fatalf("results = %+v, want none", results)
	}
	assertPlanUnsettled(t, ctx, pool, planID)
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	if n := countPlanRefundCharges(t, ctx, pool, planID); n != 0 {
		t.Fatalf("refund charges = %d, want 0", n)
	}
}

// TestInt_PlanExpiryCrossRegionFailsClosed pins the region-isolation guard at
// settlement: a plan whose contracts.region_id no longer matches its wallet's
// region (hard rule 10) is left unsettled with no money movement.
func TestInt_PlanExpiryCrossRegionFailsClosed(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planxreg_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	// A second CN region (for the region_id FK) the plan will be retagged to.
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-bj', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed cn-bj region: %v", err)
	}

	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
	cleanupPlanContractRows(t, ctx, pool, planID) // fail-closed: the expired-unsettled plan must not outlive the test
	// Retag the contract row to a different region than its wallet (cn-gd).
	if _, err := pool.Exec(ctx, `UPDATE contracts SET region_id = 'cn-bj' WHERE id = $1`, planID); err != nil {
		t.Fatal(err)
	}
	setPlanExpiryRemaining(t, ctx, pool, planID, 6_000_000, 500_000, 0, false)
	expirePlanQuotas(t, ctx, pool, planID, now.Add(-time.Hour))

	svc := newFlowBillingService(t, pool, platform, now)
	results, err := svc.RunPlanExpiry(ctx)
	if err == nil {
		t.Fatal("RunPlanExpiry on a cross-region plan succeeded")
	}
	if len(results) != 0 {
		t.Fatalf("results = %+v, want none", results)
	}
	assertPlanUnsettled(t, ctx, pool, planID)
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
}

// TestInt_PlanExpiryMultiKeyMultiSessionFanout pins the revocation fan-out:
// settling a plan with multiple pool keys and live sessions revokes EVERY key
// and session in the same transaction, emitting one endpoint.key_revoked /
// token_session.revoked event and one audit row per revocation, plus the two
// plan events.
func TestInt_PlanExpiryMultiKeyMultiSessionFanout(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planfan_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)

	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
	sessSvc, keys := newPlanExpirySessionServices(t, pool, platform, func() time.Time { return now })
	depID := "pd_planfan_" + suffix
	seedPlanExpiryDeployment(t, ctx, pool, depID, "nd_planfan_"+suffix, suffix, now)
	// Two pool keys, each with one live session (max_concurrency is 2).
	var keyIDs, sessIDs []string
	for i := 0; i < 2; i++ {
		k, s := addPlanExpiryPoolKeyAndSession(t, ctx, sessSvc, keys, f, planID)
		keyIDs = append(keyIDs, k)
		sessIDs = append(sessIDs, s)
	}
	setPlanExpiryRemaining(t, ctx, pool, planID, 5_000_000, 500_000, 0, false)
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
	if r.RevokedKeys != 2 || r.RevokedSessions != 2 {
		t.Fatalf("revocations = keys %d sessions %d, want 2/2", r.RevokedKeys, r.RevokedSessions)
	}
	assertEventSet(t, r.Events, []string{billing.EventPlanExpired, billing.EventPlanRefunded})
	// Every key and session is revoked in the DB.
	for _, id := range keyIDs {
		var rev bool
		if err := pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM endpoint_keys WHERE id = $1`, id).
			Scan(&rev); err != nil || !rev {
			t.Fatalf("pool key %s revoked = %v err=%v, want true", id, rev, err)
		}
	}
	for _, id := range sessIDs {
		var rev bool
		if err := pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM token_sessions WHERE id = $1`, id).
			Scan(&rev); err != nil || !rev {
			t.Fatalf("session %s revoked = %v err=%v, want true", id, rev, err)
		}
	}
	// One event + one audit row per revocation, plus the two plan events.
	if n := countEvents(t, ctx, pool, f.walletID, "endpoint.key_revoked"); n != 2 {
		t.Fatalf("endpoint.key_revoked events = %d, want 2", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, "token_session.revoked"); n != 2 {
		t.Fatalf("token_session.revoked events = %d, want 2", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanExpired); n != 1 {
		t.Fatalf("plan.expired events = %d, want 1", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanRefunded); n != 1 {
		t.Fatalf("plan.refunded events = %d, want 1", n)
	}
	var audit int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log
		WHERE agent_id = $1 AND action IN ('endpoint.key_revoked','token_session.revoked')`, f.agentID).
		Scan(&audit); err != nil {
		t.Fatal(err)
	}
	if audit != 4 {
		t.Fatalf("revocation audit rows = %d, want 4 (2 keys + 2 sessions)", audit)
	}
}

// newJPYPlanCatalogs builds a pricing catalog that carries a JPY region
// ("jp") with a per-1M usage price for DeepSeek-V4.1-Flash, so a kind-plan
// contract can be created and settled in a zero-decimal currency end to end.
// The node catalog gains a "jp" machine so the recipe has a benchmark on an
// offered node class in the region.
func newJPYPlanCatalogs(t *testing.T) *pricing.Catalog {
	t.Helper()
	jp := region.Region{ID: "jp", Currency: "JPY", Timezone: "Asia/Tokyo", Jurisdiction: "JP"}
	regReg, err := region.NewRegistry(append(region.DefaultRegions(), jp)...)
	if err != nil {
		t.Fatalf("region registry: %v", err)
	}
	nodeCat, err := nodes.NewCatalog(regReg, nodes.SeedNodeClasses(),
		append(nodes.SeedMachines(), nodes.Machine{
			NodeClass: "dgx-spark-128g", Region: "jp",
			LocationClass: nodes.LocationSameRegion, NodeTrust: nodes.TrustPlatform,
		}))
	if err != nil {
		t.Fatalf("node catalog: %v", err)
	}
	jpPrice := pricing.UsagePrice{
		ID:         "usage-jp-dsv41f-2026-12",
		Region:     "jp",
		Model:      "DeepSeek-V4.1-Flash",
		Per1MIn:    money.MustParse("20", "JPY"),
		Per1MOut:   money.MustParse("80", "JPY"),
		Per1MCache: money.MustParse("5", "JPY"),
		ValidFrom:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	}
	usage := append(append([]pricing.UsagePrice{}, pricing.SeedUsagePrices()...), jpPrice)
	cat, err := pricing.NewCatalog(regReg, nodeCat, pricing.SeedModels(), pricing.SeedRecipes(),
		pricing.SeedBenchmarks(), usage, pricing.SeedTOUSchedules(), pricing.SeedListRates())
	if err != nil {
		t.Fatalf("pricing catalog: %v", err)
	}
	return cat
}

// seedJPYBillingFixture seeds a "jp" JPY region, user, wallet, agent and an
// approved JPY policy (the JPY counterpart of seedFlowBillingFixture).
func seedJPYBillingFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix, balance string, now time.Time) flowBillingFixture {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('jp', 'JPY', 'Asia/Tokyo', 'JP', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	f := flowBillingFixture{
		userID:   "u_" + suffix,
		walletID: "w_" + suffix,
		agentID:  "ag_" + suffix,
		policyID: "pol_" + suffix,
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, f.userID, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'jp', 'JPY', $3::numeric, 0)`, f.walletID, f.userID, balance); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.lesseePub, f.lesseePriv = pub, priv
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'jpy plan test agent', $3, $4, 'active', $5)`,
		f.agentID, f.walletID, []byte(pub), auth.KeyFingerprint(pub), now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	pol := policy.Policy{
		Agent: f.agentID, Version: 1, Currency: "JPY",
		Caps: policy.Caps{
			SpendPerLeaseMax:       "1000000",
			SpendPerMonthMax:       "3000000",
			UsagePerLeasePerDayMax: "10000000",
			MaxConcurrentLeases:    5,
		},
		Renewal: policy.Renewal{
			Mode:                           "auto",
			RenewPeriodDays:                1,
			MaxCostPerRenewal:              "80000",
			IfLastPeriodActualCostPerDayLe: "69000",
			IfSLARolling7dGe:               "0.99",
			StopAfter:                      "2027-01-31",
		},
	}
	body, hash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatalf("canonical policy: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, 1, $2, $3::jsonb, $4, $5)`, f.policyID, f.agentID, string(body), hash[:], now); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	return f
}

// createSignedPlanContractWithCatalog is createSignedPlanContract against a
// custom pricing catalog and region (the JPY path uses a non-default catalog).
func createSignedPlanContractWithCatalog(t *testing.T, ctx context.Context, pool *pgxpool.Pool, cat *pricing.Catalog, f flowBillingFixture, platform contract.Signer, now time.Time, regionID string, quotaIn, quotaOut, quotaCache int64, overflow string) string {
	t.Helper()
	svc, err := tokenflow.NewService(pool, cat, platform, tokenflow.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("tokenflow.NewService: %v", err)
	}
	res, err := svc.CreatePlan(ctx, tokenflow.PlanCreateInput{
		AgentID: f.agentID, WalletID: f.walletID, Region: regionID, RecipeID: "rc-12",
		QuotaIn: quotaIn, QuotaOut: quotaOut, QuotaCache: quotaCache,
		ValidDays: 30, MaxConcurrency: 2, MaxContext: 300_000,
		OverflowPolicy: overflow,
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	c := res.Contract
	if err := tokencontract.SignAsLessee(&c, f.lesseePriv, now); err != nil {
		t.Fatalf("SignAsLessee: %v", err)
	}
	signed, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
		LesseeSig: c.Signatures.LesseeAgent.Sig,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if signed.State != tokenflow.StateSigned || signed.LedgerSeq < 1 {
		t.Fatalf("sign result = %+v", signed)
	}
	return signed.ContractID
}

// TestInt_PlanExpiryJPYZeroDecimal pins the zero-decimal (JPY) settle path
// end to end: the pro-rata refund is rounded half-away-from-zero to whole
// JPY (0 minor units) and the wallet, charge and ledger all carry whole-JPY
// amounts.
//
// Arithmetic (jp DeepSeek-V4.1-Flash: per-1M in/out = 20/80 JPY):
// plan 3M in + 1M out → price 3×20 + 1×80 = 140 JPY (total_weighted 140).
// remaining 123,456 in + 50,000 out → remaining_weighted = 123456/1e6×20 +
// 50000/1e6×80 = 2.46912 + 4.0 = 6.46912 JPY. refund = 140×6.46912/140 =
// 6.46912 → rounded to whole JPY = 6 JPY. Wallet 1000 − 140 + 6 = 866 JPY.
func TestInt_PlanExpiryJPYZeroDecimal(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planjpy_%d", time.Now().UnixNano())
	cat := newJPYPlanCatalogs(t)
	f := seedJPYBillingFixture(t, ctx, pool, suffix, "1000", now)
	platform := newFlowPlatformSigner(t)

	planID := createSignedPlanContractWithCatalog(t, ctx, pool, cat, f, platform, now,
		"jp", 3_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
	// 1000 − 140 (purchase) = 860 JPY.
	assertFlowWallet(t, ctx, pool, f.walletID, "860.000000", "0.000000")

	setPlanExpiryRemaining(t, ctx, pool, planID, 123_456, 50_000, 0, false)
	expirePlanQuotas(t, ctx, pool, planID, now.Add(-time.Hour))

	cfg := billing.Config{Now: func() time.Time { return now }, PlatformSigner: platform}
	svc, err := billing.NewService(pool, cat, cfg)
	if err != nil {
		t.Fatalf("billing.NewService: %v", err)
	}
	results, err := svc.RunPlanExpiry(ctx)
	if err != nil {
		t.Fatalf("RunPlanExpiry: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	r := results[0]
	// 6.46912 JPY rounds half-away-from-zero to 6 JPY (0 decimals).
	if r.Refund.ValueString() != "6" || r.Currency != "JPY" {
		t.Fatalf("refund = %s %s, want 6 JPY (zero-decimal rounding)", r.Refund.ValueString(), r.Currency)
	}
	assertEventSet(t, r.Events, []string{billing.EventPlanExpired, billing.EventPlanRefunded})
	// 860 + 6 = 866 JPY.
	assertFlowWallet(t, ctx, pool, f.walletID, "866.000000", "0.000000")
	assertPlanSettled(t, ctx, pool, planID, "6.000000", false)
	var kind, amount, currency string
	var seq int64
	if err := pool.QueryRow(ctx, `SELECT kind, amount::text, currency, ledger_seq FROM charges WHERE id = $1`, r.ChargeID).
		Scan(&kind, &amount, &currency, &seq); err != nil {
		t.Fatalf("query charge: %v", err)
	}
	if kind != "refund" || amount != "6.000000" || currency != "JPY" || seq != r.LedgerSeq {
		t.Fatalf("charge = kind %s amount %s %s seq %d, want refund 6.000000 JPY %d", kind, amount, currency, seq, r.LedgerSeq)
	}
	if n := countPlanRefundCharges(t, ctx, pool, planID); n != 1 {
		t.Fatalf("refund charges = %d, want 1", n)
	}
}

// TestInt_PlanExpirySettleDriftFailsClosed pins the settle-side drift guards
// (B2-06 fix round): any drift between the stored plan_quotas row and the
// signed plan body / wallet fails closed with ErrContractInvalid BEFORE the
// one-shot settle claim — the plan is left unsettled with no refund, no
// charge, no event. (The remaining > total guard is pinned statically in
// SI-33: the 0023 CHECK (remaining <= total) makes that state unreachable
// through the DB, so it is defense-in-depth, not a live tamper vector.)
func TestInt_PlanExpirySettleDriftFailsClosed(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name   string
		tamper func(t *testing.T, ctx context.Context, pool *pgxpool.Pool, planID string)
	}{
		{
			// plan_quotas.currency != wallet currency: the stored price would
			// be parsed on the wrong minor-unit scale for the refund math.
			name: "currency_drift",
			tamper: func(t *testing.T, ctx context.Context, pool *pgxpool.Pool, planID string) {
				if _, err := pool.Exec(ctx, `UPDATE plan_quotas SET currency = 'USD' WHERE contract_id = $1`, planID); err != nil {
					t.Fatalf("tamper currency: %v", err)
				}
			},
		},
		{
			// stored quota total != signed plan quota: the signed body is
			// authoritative for the pro-rata weights. 9M stays >= remaining
			// 6M, so the 0023 remaining<=total CHECK passes and only the
			// signed-body drift check fires.
			name: "quota_total_drift",
			tamper: func(t *testing.T, ctx context.Context, pool *pgxpool.Pool, planID string) {
				if _, err := pool.Exec(ctx, `UPDATE plan_quotas SET tokens_in_total = 9_000_000 WHERE contract_id = $1`, planID); err != nil {
					t.Fatalf("tamper total: %v", err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suffix := fmt.Sprintf("plandrft_%s_%d", tc.name, time.Now().UnixNano())
			f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
			platform := newFlowPlatformSigner(t)
			planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
				10_000_000, 1_000_000, 0, tokencontract.OverflowFlow) // signed price 28.00
			cleanupPlanContractRows(t, ctx, pool, planID) // fail-closed: the expired-unsettled plan must not outlive the test
			assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
			setPlanExpiryRemaining(t, ctx, pool, planID, 6_000_000, 500_000, 0, false)
			tc.tamper(t, ctx, pool, planID)
			expirePlanQuotas(t, ctx, pool, planID, now.Add(-time.Hour))

			svc := newFlowBillingService(t, pool, platform, now)
			results, err := svc.RunPlanExpiry(ctx)
			if err == nil {
				t.Fatalf("RunPlanExpiry on a %s plan succeeded", tc.name)
			}
			if len(results) != 0 {
				t.Fatalf("results = %+v, want none", results)
			}
			assertPlanUnsettled(t, ctx, pool, planID)
			assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
			if n := countPlanRefundCharges(t, ctx, pool, planID); n != 0 {
				t.Fatalf("refund charges = %d, want 0", n)
			}
			if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanRefunded); n != 0 {
				t.Fatalf("plan.refunded events = %d, want 0", n)
			}
		})
	}
}

// TestInt_PlanQuotasDrawdownGuardSettledPlan pins the DB-level backstop in
// UpdatePlanQuotasDrawdown (AND refunded_at IS NULL, B2-06 fix round): a
// direct drawdown against a settled plan misses with 0 rows and changes
// nothing, even though the tokens fit the stored remaining. The service
// never reaches this state (a settled plan's batches are absorbed before
// any drawdown), so the SQL guard is pinned directly.
func TestInt_PlanQuotasDrawdownGuardSettledPlan(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("plangrd_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)

	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 0, 0, tokencontract.OverflowFlow)
	assertPlanQuotas(t, ctx, pool, planID, 10_000_000, 0, 0, false)
	q := db.New(pool)

	// Control: an unsettled plan draws down normally.
	n, err := q.UpdatePlanQuotasDrawdown(ctx, db.UpdatePlanQuotasDrawdownParams{
		TokensIn: 3_000_000, TokensOut: 0, TokensCache: 0, ContractID: planID,
	})
	if err != nil || n != 1 {
		t.Fatalf("control drawdown rows=%d err=%v, want 1", n, err)
	}
	assertPlanQuotas(t, ctx, pool, planID, 7_000_000, 0, 0, false)

	// Mark the plan settled (the service does this atomically in
	// SettlePlanQuotas; a raw timestamp simulates the settled state for the
	// SQL guard).
	if _, err := pool.Exec(ctx, `UPDATE plan_quotas SET refunded_at = $2, refund_amount = 0
		WHERE contract_id = $1`, planID, now); err != nil {
		t.Fatal(err)
	}

	// The guarded drawdown must now miss: 0 rows, no remaining change.
	n, err = q.UpdatePlanQuotasDrawdown(ctx, db.UpdatePlanQuotasDrawdownParams{
		TokensIn: 1_000_000, TokensOut: 0, TokensCache: 0, ContractID: planID,
	})
	if err != nil {
		t.Fatalf("guarded drawdown: %v", err)
	}
	if n != 0 {
		t.Fatalf("guarded drawdown rows = %d, want 0 (refunded_at IS NULL guard)", n)
	}
	assertPlanQuotas(t, ctx, pool, planID, 7_000_000, 0, 0, false)
}

// TestInt_PlanExpiryNilSignerLateBatchStaysPending pins the verify-first
// ordering on the ingest path (B2-06 fix round): a batch for an
// already-settled plan ingested with a NIL platform signer fails closed in
// verifyStoredPlanContract (the nil-signer check) BEFORE the absorbed-tail
// branch — the batch stays pending (no absorb mark, no money), and a later
// healthy tick (with the signer configured) still absorbs it: one retry is
// enough, nothing is lost and nothing is double-counted.
func TestInt_PlanExpiryNilSignerLateBatchStaysPending(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	lateStart := now.Add(-2 * time.Hour)
	suffix := fmt.Sprintf("plansigning_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)

	// Settle the plan with a healthy service first: 10M in + 1M out = 28.00,
	// wallet 100 -> 72; remaining 6M in + 0.5M out -> refund 16.00 -> 88.00.
	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
	cleanupPlanContractRows(t, ctx, pool, planID) // in case a mid-test failure leaves the late batch pending
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	setPlanExpiryRemaining(t, ctx, pool, planID, 6_000_000, 500_000, 0, false)
	expirePlanQuotas(t, ctx, pool, planID, now.Add(-time.Hour))
	results, err := newFlowBillingService(t, pool, platform, now).RunPlanExpiry(ctx)
	if err != nil {
		t.Fatalf("RunPlanExpiry: %v", err)
	}
	if len(results) != 1 || results[0].Refund.ValueString() != "16.00" {
		t.Fatalf("settle = %+v err=%v, want one 16.00 refund", results, err)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "88.000000", "0.000000")
	assertPlanSettled(t, ctx, pool, planID, "16.000000", false)

	// A late batch now ingested with a NIL platform signer: the nil-signer
	// check in verifyStoredPlanContract precedes the absorbed-tail branch,
	// so the ingest fails closed and the batch stays pending.
	insertFlowUsageBatch(t, ctx, pool, "nd_plansigning", "ub_late_nil", planID, "", 1_000_000, 0, 0, lateStart)
	res, err := newFlowBillingService(t, pool, nil, now).RunUsageIngest(ctx)
	if err == nil {
		t.Fatal("ingest of a settled plan's late batch without a platform signer succeeded")
	}
	if len(res) != 0 {
		t.Fatalf("nil-signer results = %+v, want none (the batch must stay pending, unabsorbed)", res)
	}
	assertBatchStillPending(t, ctx, pool, "nd_plansigning", "ub_late_nil")
	assertPlanQuotas(t, ctx, pool, planID, 6_000_000, 500_000, 0, false)
	assertFlowWallet(t, ctx, pool, f.walletID, "88.000000", "0.000000")
	if n := countPlanRefundCharges(t, ctx, pool, planID); n != 1 {
		t.Fatalf("refund charges = %d, want 1 (the earlier settle only)", n)
	}

	// A healthy tick later still absorbs the pending batch: no drawdown, no
	// charge, no wallet movement (the mark is committed — B2-06 fix round 2).
	res, err = newFlowBillingService(t, pool, platform, now).RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("healthy RunUsageIngest: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("healthy ingest results = %+v, want 1", res)
	}
	lr := res[0]
	if !lr.PlanSettled || lr.Priced.ValueString() != "0.00" || lr.Charged.ValueString() != "0.00" ||
		lr.Absorbed.ValueString() != "0.00" || lr.ChargeID != "" {
		t.Fatalf("late batch = %+v, want absorbed (PlanSettled, all-zero money, no charge)", lr)
	}
	assertPlanQuotas(t, ctx, pool, planID, 6_000_000, 500_000, 0, false)
	assertFlowWallet(t, ctx, pool, f.walletID, "88.000000", "0.000000")
	var ingested bool
	var chargeID string
	if err := pool.QueryRow(ctx, `SELECT ingested_at IS NOT NULL, coalesce(charge_id, '')
		FROM usage_batches WHERE node_id = 'nd_plansigning' AND batch_id = 'ub_late_nil'`).
		Scan(&ingested, &chargeID); err != nil {
		t.Fatal(err)
	}
	if !ingested || chargeID != "" {
		t.Fatalf("late batch row ingested=%v charge=%q, want true/'' (mark committed)", ingested, chargeID)
	}
}
