package billing_test

// Plan (kind-plan) usage billing integration tests (B2-05, IMPLEMENTATION.md
// §6.14): per-bucket quota drawdown in the same transaction as any
// charge/ledger, overflow flow pricing at the pinned usage price with the
// shared agent:<id>:month:<ym> cap scope, hard_stop absorption with
// first-exhaustion throttling, fail-closed contract verification, and
// concurrent-batch quota safety. These run on CI (TestInt_*); locally they
// are compile-only.
//
// All money is CNY at the seeded cn-gd DeepSeek-V4.1-Flash price
// (per-1M in/out/cache = 2.00/8.00/0.50; internal/billing/flow_usage_int_test.go
// fixture). Plan price = quota/1M × rate per bucket (B2-04).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

// createSignedPlanContract creates + signs a plan token contract through the
// real tokenflow service (the B2-04 lifecycle): create is draft-only (no
// money), sign purchases the quota (exact debit, plan_purchase charge,
// billing.plan_purchase ledger anchor and the plan_quotas row in one
// committed transaction).
func createSignedPlanContract(t *testing.T, ctx context.Context, pool *pgxpool.Pool, f flowBillingFixture, platform contract.Signer, now time.Time, quotaIn, quotaOut, quotaCache int64, overflow string) string {
	t.Helper()
	svc, err := tokenflow.NewService(pool, pricing.DefaultCatalog(), platform, tokenflow.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("tokenflow.NewService: %v", err)
	}
	res, err := svc.CreatePlan(ctx, tokenflow.PlanCreateInput{
		AgentID: f.agentID, WalletID: f.walletID, Region: "cn-gd", RecipeID: "rc-12",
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

func assertPlanQuotas(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string, remIn, remOut, remCache int64, wantThrottled bool) {
	t.Helper()
	var in, out, cache int64
	var throttled bool
	if err := pool.QueryRow(ctx, `SELECT tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining, throttled
		FROM plan_quotas WHERE contract_id = $1`, contractID).
		Scan(&in, &out, &cache, &throttled); err != nil {
		t.Fatalf("query plan_quotas: %v", err)
	}
	if in != remIn || out != remOut || cache != remCache || throttled != wantThrottled {
		t.Fatalf("plan_quotas remaining = %d/%d/%d throttled=%v, want %d/%d/%d throttled=%v",
			in, out, cache, throttled, remIn, remOut, remCache, wantThrottled)
	}
}

func countContractUsageCharges(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE contract_id = $1 AND kind = 'usage'`, contractID).Scan(&n); err != nil {
		t.Fatalf("count usage charges: %v", err)
	}
	return n
}

func countContractUsageLedger(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'billing.usage'`, contractID).Scan(&n); err != nil {
		t.Fatalf("count usage ledger: %v", err)
	}
	return n
}

func countEvents(t *testing.T, ctx context.Context, pool *pgxpool.Pool, walletID, eventType string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND type = $2`, walletID, eventType).Scan(&n); err != nil {
		t.Fatalf("count events: %v", err)
	}
	return n
}

func assertEventSet(t *testing.T, events []string, want []string) {
	t.Helper()
	if len(events) != len(want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
	got := map[string]bool{}
	for _, e := range events {
		got[e] = true
	}
	for _, w := range want {
		if !got[w] {
			t.Fatalf("events = %v, missing %q", events, w)
		}
	}
}

// TestInt_PlanUsageNoOverflowNoCharge pins the prepaid case: a batch fully
// inside the quota draws the buckets down in the same transaction, but
// opens no charge row, writes no ledger entry and debits no wallet —
// absorbed 0, batch marked ingested, re-run is a no-op.
func TestInt_PlanUsageNoOverflowNoCharge(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planA_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "500.00", "1000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	// 100M in + 10M out + 20M cache = 200.00 + 80.00 + 10.00 = 290.00 CNY.
	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		100_000_000, 10_000_000, 20_000_000, tokencontract.OverflowFlow)
	assertFlowWallet(t, ctx, pool, f.walletID, "210.000000", "0.000000")
	assertPlanQuotas(t, ctx, pool, planID, 100_000_000, 10_000_000, 20_000_000, false)
	svc := newFlowBillingService(t, pool, platform, now)

	// 40M in (10M cached) + 5M out — fully inside the quota.
	insertFlowUsageBatch(t, ctx, pool, "nd_plan", "ub_a1", planID, "", 40_000_000, 5_000_000, 10_000_000, now)
	results, err := svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("RunUsageIngest: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	r := results[0]
	if r.ContractID != planID || r.LeaseID != "" {
		t.Fatalf("result owner = lease %q contract %q, want plan %q", r.LeaseID, r.ContractID, planID)
	}
	// Prepaid: nothing priced, charged or absorbed for the in-quota batch.
	if r.Priced.ValueString() != "0.00" || r.Charged.ValueString() != "0.00" ||
		r.Absorbed.ValueString() != "0.00" || r.ChargeID != "" || r.LedgerSeq != 0 ||
		r.Throttled || len(r.Events) != 0 {
		t.Fatalf("result = %+v, want all-zero money, no charge/ledger/events", r)
	}

	// No money moved; no hold; the only charge is the purchase.
	assertNoHolds(t, ctx, pool, f.walletID)
	assertFlowWallet(t, ctx, pool, f.walletID, "210.000000", "0.000000")
	assertContractCharges(t, ctx, pool, planID, 1, "") // plan_purchase only
	if n := countContractUsageCharges(t, ctx, pool, planID); n != 0 {
		t.Fatalf("usage charges = %d, want 0 (in-quota tokens are prepaid)", n)
	}
	if n := countContractUsageLedger(t, ctx, pool, planID); n != 0 {
		t.Fatalf("billing.usage ledger entries = %d, want 0", n)
	}
	var ingested bool
	var chargeID, absorbed string
	if err := pool.QueryRow(ctx, `SELECT ingested_at IS NOT NULL, coalesce(charge_id,''), absorbed_amount::text
		FROM usage_batches WHERE node_id = 'nd_plan' AND batch_id = 'ub_a1'`).Scan(&ingested, &chargeID, &absorbed); err != nil {
		t.Fatal(err)
	}
	if !ingested || chargeID != "" || absorbed != "0.000000" {
		t.Fatalf("batch row ingested=%t charge=%q absorbed=%s", ingested, chargeID, absorbed)
	}
	assertPlanQuotas(t, ctx, pool, planID, 60_000_000, 5_000_000, 10_000_000, false)

	// Idempotent rerun.
	results, err = svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("rerun results = %+v, want none", results)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "210.000000", "0.000000")
}

// TestInt_PlanUsageFlowOverflowCharges pins the overflow flow policy: only
// the OVERFLOW is priced at the pinned usage price (the in-quota portion is
// prepaid and never re-priced), charged min(priced, monthly headroom, wallet
// available), and recorded as a contract charge + billing.usage ledger entry
// + audit. Quota exhaustion with overflow flow does NOT throttle.
func TestInt_PlanUsageFlowOverflowCharges(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planB_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	// 10M in + 1M out + 2M cache = 20.00 + 8.00 + 1.00 = 29.00 CNY.
	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 2_000_000, tokencontract.OverflowFlow)
	assertFlowWallet(t, ctx, pool, f.walletID, "71.000000", "0.000000")
	svc := newFlowBillingService(t, pool, platform, now)

	// 14M in (3M cached) + 2M out: consumes 10M/1M/2M, overflows 4M/1M/1M.
	// Overflow charge: (4M−1M)*2 + 1M*0.5 + 1M*8 = 6.00 + 0.50 + 8.00 = 14.50.
	insertFlowUsageBatch(t, ctx, pool, "nd_plan", "ub_b1", planID, "", 14_000_000, 2_000_000, 3_000_000, now)
	results, err := svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("RunUsageIngest: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	r := results[0]
	if r.Priced.ValueString() != "14.50" || r.Charged.ValueString() != "14.50" ||
		r.Absorbed.ValueString() != "0.00" || !strings.HasPrefix(r.ChargeID, "ch_") || r.LedgerSeq < 1 ||
		r.Throttled || len(r.Events) != 0 {
		t.Fatalf("result = %+v, want priced/charged 14.50, no absorb, no throttle, no events", r)
	}

	assertFlowWallet(t, ctx, pool, f.walletID, "56.500000", "0.000000")
	assertNoHolds(t, ctx, pool, f.walletID)
	assertContractCharges(t, ctx, pool, planID, 2, "43.500000") // purchase 29.00 + usage 14.50
	var kind, leaseID, contractRef, amount string
	var seq int64
	if err := pool.QueryRow(ctx, `SELECT kind, coalesce(lease_id,''), coalesce(contract_id,''), amount::text, ledger_seq
		FROM charges WHERE id = $1`, r.ChargeID).Scan(&kind, &leaseID, &contractRef, &amount, &seq); err != nil {
		t.Fatalf("query charge: %v", err)
	}
	if kind != "usage" || leaseID != "" || contractRef != planID || amount != "14.500000" || seq != r.LedgerSeq {
		t.Fatalf("charge row = kind %s lease %q contract %q amount %s seq %d", kind, leaseID, contractRef, amount, seq)
	}
	var ledgerKind, ledgerRef string
	if err := pool.QueryRow(ctx, `SELECT kind, ref_id FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`,
		r.LedgerSeq).Scan(&ledgerKind, &ledgerRef); err != nil {
		t.Fatalf("query ledger entry: %v", err)
	}
	if ledgerKind != "billing.usage" || ledgerRef != planID {
		t.Fatalf("ledger entry = %s %s, want billing.usage %s", ledgerKind, ledgerRef, planID)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, r.LedgerSeq); err != nil {
		t.Fatalf("ledger verify: %v", err)
	}
	// The quota is fully consumed, but overflow flow never throttles.
	assertPlanQuotas(t, ctx, pool, planID, 0, 0, 0, false)
}

// TestInt_PlanUsageFlowOverflowCapClamps pins the monthly-cap bound: the
// plan purchase counts against the agent's shared monthly cap (caps.sql),
// the overflow charge is clamped to the remaining headroom, the excess is
// absorbed, and the shared agent:<id>:month:<ym> scope fires cap.warning +
// cap.reached exactly once.
func TestInt_PlanUsageFlowOverflowCapClamps(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planB2_%d", time.Now().UnixNano())
	// Monthly cap 40.00: the 29.00 purchase leaves 11.00 of headroom.
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "40.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 2_000_000, tokencontract.OverflowFlow)
	assertFlowWallet(t, ctx, pool, f.walletID, "71.000000", "0.000000")
	svc := newFlowBillingService(t, pool, platform, now)

	// Same overflow as TestInt_PlanUsageFlowOverflowCharges: priced 14.50.
	insertFlowUsageBatch(t, ctx, pool, "nd_plan", "ub_b2", planID, "", 14_000_000, 2_000_000, 3_000_000, now)
	results, err := svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("RunUsageIngest: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	r := results[0]
	// Charged = min(14.50 priced, 40.00−29.00 headroom, 71.00 wallet) = 11.00.
	if r.Priced.ValueString() != "14.50" || r.Charged.ValueString() != "11.00" || r.Absorbed.ValueString() != "3.50" {
		t.Fatalf("result = %+v, want priced 14.50 charged 11.00 absorbed 3.50", r)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "60.000000", "0.000000")
	assertContractCharges(t, ctx, pool, planID, 2, "40.000000") // purchase 29.00 + usage 11.00
	// The purchase (29.00) + charge (11.00) land exactly on the 40.00 cap:
	// both the 80% warning and the 100% reached event fire once, on the
	// shared scope (no lease/flow charges exist for this agent-month).
	assertEventSet(t, r.Events, []string{"cap.warning", "cap.reached"})
	if n := countEvents(t, ctx, pool, f.walletID, "cap.warning"); n != 1 {
		t.Fatalf("cap.warning events = %d, want 1", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, "cap.reached"); n != 1 {
		t.Fatalf("cap.reached events = %d, want 1", n)
	}
	var absorbed string
	if err := pool.QueryRow(ctx, `SELECT absorbed_amount::text FROM usage_batches
		WHERE node_id = 'nd_plan' AND batch_id = 'ub_b2'`).Scan(&absorbed); err != nil {
		t.Fatal(err)
	}
	if absorbed != "3.500000" {
		t.Fatalf("batch absorbed = %s, want 3.500000", absorbed)
	}
}

// TestInt_PlanUsageFlowOverflowWalletFloor pins the wallet bound: the
// overflow charge is clamped to the wallet's available balance, the excess
// is absorbed, and the wallet lands exactly on zero (never negative).
func TestInt_PlanUsageFlowOverflowWalletFloor(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planB3_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	// 41M in + 1M out + 0 cache = 82.00 + 8.00 + 0.00 = 90.00 CNY.
	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		41_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
	assertFlowWallet(t, ctx, pool, f.walletID, "10.000000", "0.000000")
	svc := newFlowBillingService(t, pool, platform, now)

	// 44M in (1M cached) + 2M out: consumes 41M/1M/0, overflows 3M/1M/1M.
	// Overflow charge: (3M−1M)*2 + 1M*0.5 + 1M*8 = 4.00 + 0.50 + 8.00 = 12.50.
	insertFlowUsageBatch(t, ctx, pool, "nd_plan", "ub_b3", planID, "", 44_000_000, 2_000_000, 1_000_000, now)
	results, err := svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("RunUsageIngest: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	r := results[0]
	// Charged = min(12.50 priced, ~2970 headroom, 10.00 wallet) = 10.00.
	if r.Priced.ValueString() != "12.50" || r.Charged.ValueString() != "10.00" || r.Absorbed.ValueString() != "2.50" {
		t.Fatalf("result = %+v, want priced 12.50 charged 10.00 absorbed 2.50", r)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "0.000000", "0.000000")
	if len(r.Events) != 0 {
		t.Fatalf("events = %v, want none (10.00 is 0.3%% of the monthly cap)", r.Events)
	}
	assertContractCharges(t, ctx, pool, planID, 2, "100.000000") // purchase 90.00 + usage 10.00
	assertPlanQuotas(t, ctx, pool, planID, 0, 0, 0, false)
}

// TestInt_PlanUsageHardStopThrottles pins the hard_stop policy: the overflow
// is absorbed (never priced, no charge row, no ledger), the plan is
// throttled ONLY when the TOTAL remaining quota reaches zero, exactly once
// (first exhaustion: plan.quota_exhausted once + plan.throttled deduped),
// and later batches stay absorbed without re-emitting events. The wallet is
// never touched for absorbed tokens.
func TestInt_PlanUsageHardStopThrottles(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planC_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	// 10M in + 5M out + 0 cache = 20.00 + 40.00 + 0.00 = 60.00 CNY.
	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 5_000_000, 0, tokencontract.OverflowHardStop)
	assertFlowWallet(t, ctx, pool, f.walletID, "40.000000", "0.000000")
	svc := newFlowBillingService(t, pool, platform, now)

	// Batch 1: 11M in + 2M out → consumes 10M/2M, remainder 0/3M/0 — a
	// partial overflow while the output bucket remains: absorbed, no throttle.
	insertFlowUsageBatch(t, ctx, pool, "nd_plan", "ub_c1", planID, "", 11_000_000, 2_000_000, 0, now)
	results, err := svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("RunUsageIngest batch1: %v", err)
	}
	if len(results) != 1 || results[0].Throttled || len(results[0].Events) != 0 {
		t.Fatalf("batch1 results = %+v, want one unthrottled result with no events", results)
	}
	if results[0].Priced.ValueString() != "0.00" || results[0].Charged.ValueString() != "0.00" || results[0].Absorbed.ValueString() != "0.00" {
		t.Fatalf("batch1 = %+v, want all-zero money (hard_stop never prices)", results[0])
	}
	assertPlanQuotas(t, ctx, pool, planID, 0, 3_000_000, 0, false)

	// Batch 2: 1M in + 3M out → consumes 0/3M, remainder 0/0/0 — first
	// exhaustion: throttled, both events emitted once.
	insertFlowUsageBatch(t, ctx, pool, "nd_plan", "ub_c2", planID, "", 1_000_000, 3_000_000, 0, now)
	results, err = svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("RunUsageIngest batch2: %v", err)
	}
	if len(results) != 1 || !results[0].Throttled {
		t.Fatalf("batch2 results = %+v, want one throttled result", results)
	}
	assertEventSet(t, results[0].Events, []string{billing.EventPlanQuotaExhausted, billing.EventPlanThrottled})
	assertPlanQuotas(t, ctx, pool, planID, 0, 0, 0, true)

	// Batch 3: any usage after exhaustion is absorbed again; the flag is
	// already set, so no events are re-emitted and the result is not a new
	// first-exhaustion.
	insertFlowUsageBatch(t, ctx, pool, "nd_plan", "ub_c3", planID, "", 1_000_000, 1_000_000, 0, now)
	results, err = svc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("RunUsageIngest batch3: %v", err)
	}
	if len(results) != 1 || results[0].Throttled || len(results[0].Events) != 0 {
		t.Fatalf("batch3 results = %+v, want one unthrottled result with no re-emitted events", results)
	}
	assertPlanQuotas(t, ctx, pool, planID, 0, 0, 0, true)

	// No money moved for the absorbed overflow: the wallet is still at the
	// post-purchase balance, the only charge is the purchase, and there is
	// no billing.usage ledger entry. The events fired exactly once.
	assertFlowWallet(t, ctx, pool, f.walletID, "40.000000", "0.000000")
	if n := countContractUsageCharges(t, ctx, pool, planID); n != 0 {
		t.Fatalf("usage charges = %d, want 0 (hard_stop absorbs)", n)
	}
	if n := countContractUsageLedger(t, ctx, pool, planID); n != 0 {
		t.Fatalf("billing.usage ledger entries = %d, want 0", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanQuotaExhausted); n != 1 {
		t.Fatalf("plan.quota_exhausted events = %d, want 1", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanThrottled); n != 1 {
		t.Fatalf("plan.throttled events = %d, want 1", n)
	}
	var audit int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log
		WHERE agent_id = $1 AND action IN ('plan.quota_exhausted','plan.throttled')`, f.agentID).Scan(&audit); err != nil {
		t.Fatal(err)
	}
	if audit < 2 {
		t.Fatalf("throttle audit rows = %d, want >= 2", audit)
	}
}

// TestInt_PlanUsageFailsClosed pins the fail-closed verification: every
// broken-contract shape leaves the batch pending with no quota drawdown, no
// money movement and no ledger entry.
func TestInt_PlanUsageFailsClosed(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	platform := newFlowPlatformSigner(t)

	seed := func(name, balance, monthly string) flowBillingFixture {
		suffix := fmt.Sprintf("planFC_%s_%d", name, time.Now().UnixNano())
		return seedFlowBillingFixture(t, ctx, pool, suffix, balance, monthly, "10000.00", now)
	}
	assertNoMoney := func(f flowBillingFixture, contractID, batchID, wantBalance string) {
		t.Helper()
		assertBatchStillPending(t, ctx, pool, "nd_plan", batchID)
		assertFlowWallet(t, ctx, pool, f.walletID, wantBalance, "0.000000")
		if n := countContractUsageCharges(t, ctx, pool, contractID); n != 0 {
			t.Fatalf("usage charges = %d, want 0", n)
		}
		if n := countContractUsageLedger(t, ctx, pool, contractID); n != 0 {
			t.Fatalf("billing.usage ledger entries = %d, want 0", n)
		}
	}

	t.Run("unsigned_plan", func(t *testing.T) {
		f := seed("unsigned", "100.00", "3000.00")
		svc, err := tokenflow.NewService(pool, pricing.DefaultCatalog(), platform, tokenflow.Config{Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		res, err := svc.CreatePlan(ctx, tokenflow.PlanCreateInput{
			AgentID: f.agentID, WalletID: f.walletID, Region: "cn-gd", RecipeID: "rc-12",
			QuotaIn: 10_000_000, QuotaOut: 1_000_000, QuotaCache: 0,
			ValidDays: 30, MaxConcurrency: 2, MaxContext: 300_000,
			OverflowPolicy: tokencontract.OverflowFlow,
		})
		if err != nil {
			t.Fatalf("CreatePlan: %v", err)
		}
		insertFlowUsageBatch(t, ctx, pool, "nd_plan", "ub_fc_unsigned", res.ContractID, "", 1_000_000, 100, 0, now)
		_, err = newFlowBillingService(t, pool, platform, now).RunUsageIngest(ctx)
		if err == nil {
			t.Fatal("ingest of a batch for an unsigned plan succeeded")
		}
		assertNoMoney(f, res.ContractID, "ub_fc_unsigned", "100.000000")
		removePendingBatch(t, ctx, pool, "nd_plan", "ub_fc_unsigned")
	})

	t.Run("tampered_body", func(t *testing.T) {
		f := seed("tampered", "100.00", "3000.00")
		planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
			10_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
		// Rewrite the signed quota without re-signing: the JCS body hash
		// no longer matches the stored body_hash.
		if _, err := pool.Exec(ctx, `UPDATE contracts
			SET body = jsonb_set(body, '{plan,quota,in}', '999999999'::jsonb) WHERE id = $1`, planID); err != nil {
			t.Fatal(err)
		}
		insertFlowUsageBatch(t, ctx, pool, "nd_plan", "ub_fc_tampered", planID, "", 1_000_000, 100, 0, now)
		_, err := newFlowBillingService(t, pool, platform, now).RunUsageIngest(ctx)
		if err == nil {
			t.Fatal("ingest of a batch for a tampered plan succeeded")
		}
		assertNoMoney(f, planID, "ub_fc_tampered", "72.000000") // 100.00 - 28.00 purchase
		assertPlanQuotas(t, ctx, pool, planID, 10_000_000, 1_000_000, 0, false)
		removePendingBatch(t, ctx, pool, "nd_plan", "ub_fc_tampered")
	})

	t.Run("wrong_price_ref", func(t *testing.T) {
		f := seed("priceref", "100.00", "3000.00")
		planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
			10_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
		// Tamper the pinned usage price ref and re-sign BOTH signatures over
		// the tampered body (the agent key and the platform key are both
		// available in the test): the contract is validly signed, but the
		// price ref does not resolve in the catalog — ingest must fail
		// closed for BOTH overflow policies, before any drawdown.
		var bodyBytes []byte
		if err := pool.QueryRow(ctx, `SELECT body FROM contracts WHERE id = $1`, planID).Scan(&bodyBytes); err != nil {
			t.Fatal(err)
		}
		var c tokencontract.TokenContract
		if err := json.Unmarshal(bodyBytes, &c); err != nil {
			t.Fatal(err)
		}
		c.Pricing.Usage.PriceRef = "usage-cn-gd-dsv41f-9999-99"
		c.Signatures = &tokencontract.Signatures{}
		if err := tokencontract.SignAsLessee(&c, f.lesseePriv, now); err != nil {
			t.Fatal(err)
		}
		if err := tokencontract.SignAsLessor(ctx, &c, platform, now); err != nil {
			t.Fatal(err)
		}
		body, err := tokencontract.CanonicalBody(c)
		if err != nil {
			t.Fatal(err)
		}
		hash, err := tokencontract.Hash(c)
		if err != nil {
			t.Fatal(err)
		}
		lesseeSig, err := base64.RawURLEncoding.DecodeString(c.Signatures.LesseeAgent.Sig)
		if err != nil {
			t.Fatal(err)
		}
		lessorSig, err := base64.RawURLEncoding.DecodeString(c.Signatures.Lessor.Sig)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE contracts
			SET body = $1::jsonb, body_hash = $2, lessee_sig = $3, lessor_sig = $4 WHERE id = $5`,
			body, hash[:], lesseeSig, lessorSig, planID); err != nil {
			t.Fatal(err)
		}
		insertFlowUsageBatch(t, ctx, pool, "nd_plan", "ub_fc_priceref", planID, "", 1_000_000, 100, 0, now)
		_, err = newFlowBillingService(t, pool, platform, now).RunUsageIngest(ctx)
		if err == nil {
			t.Fatal("ingest of a batch for an unresolvable price ref succeeded")
		}
		assertNoMoney(f, planID, "ub_fc_priceref", "72.000000")
		assertPlanQuotas(t, ctx, pool, planID, 10_000_000, 1_000_000, 0, false)
		removePendingBatch(t, ctx, pool, "nd_plan", "ub_fc_priceref")
	})

	t.Run("nil_platform_signer", func(t *testing.T) {
		f := seed("nilsigner", "100.00", "3000.00")
		planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
			10_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
		insertFlowUsageBatch(t, ctx, pool, "nd_plan", "ub_fc_nilsigner", planID, "", 1_000_000, 100, 0, now)
		_, err := newFlowBillingService(t, pool, nil, now).RunUsageIngest(ctx)
		if err == nil {
			t.Fatal("ingest without a platform signer succeeded")
		}
		assertNoMoney(f, planID, "ub_fc_nilsigner", "72.000000")
		assertPlanQuotas(t, ctx, pool, planID, 10_000_000, 1_000_000, 0, false)
		removePendingBatch(t, ctx, pool, "nd_plan", "ub_fc_nilsigner")
	})

	t.Run("foreign_session", func(t *testing.T) {
		f := seed("session", "100.00", "3000.00")
		planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
			10_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
		// The session id does not belong to this contract.
		insertFlowUsageBatch(t, ctx, pool, "nd_plan", "ub_fc_session", planID, "ss_nosuch", 1_000_000, 100, 0, now)
		_, err := newFlowBillingService(t, pool, platform, now).RunUsageIngest(ctx)
		if err == nil {
			t.Fatal("ingest of a batch with a foreign session succeeded")
		}
		assertNoMoney(f, planID, "ub_fc_session", "72.000000")
		assertPlanQuotas(t, ctx, pool, planID, 10_000_000, 1_000_000, 0, false)
		removePendingBatch(t, ctx, pool, "nd_plan", "ub_fc_session")
	})
}

// TestInt_PlanUsageConcurrentBatchesNeverNegative pins the concurrency
// guarantee: concurrent ingest transactions serialize on the plan_quotas
// row lock, so the per-bucket min-split can never drive a remaining counter
// negative — the final counters are the exact deterministic drawdown of the
// total tokens, and the 0023 CHECK never fires.
func TestInt_PlanUsageConcurrentBatchesNeverNegative(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("planCC_%d", time.Now().UnixNano())
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "3000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	// 10M in + 1M out + 0 cache = 20.00 + 8.00 + 0.00 = 28.00 CNY.
	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 0, tokencontract.OverflowHardStop)
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")

	// 5 batches × 4M in (20M total) against 10M of input quota.
	for i := 1; i <= 5; i++ {
		insertFlowUsageBatch(t, ctx, pool, "nd_plan", fmt.Sprintf("ub_cc%d", i), planID, "", 4_000_000, 0, 0, now)
	}
	svc := newFlowBillingService(t, pool, platform, now)
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		allErrs []error
		results []billing.UsageIngestResult
	)
	for g := 0; g < 3; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rs, err := svc.RunUsageIngest(ctx)
			mu.Lock()
			defer mu.Unlock()
			results = append(results, rs...)
			if err != nil {
				allErrs = append(allErrs, err)
			}
		}()
	}
	wg.Wait()
	if len(allErrs) != 0 {
		t.Fatalf("concurrent ingest errors: %v", allErrs)
	}
	if len(results) != 5 {
		t.Fatalf("total results = %d, want 5", len(results))
	}
	for _, r := range results {
		if r.Priced.ValueString() != "0.00" || r.Charged.ValueString() != "0.00" || r.Absorbed.ValueString() != "0.00" {
			t.Fatalf("hard_stop result = %+v, want all-zero money", r)
		}
	}
	// Deterministic final state: 10M of the 20M input tokens drawn down,
	// the output bucket untouched, no throttle (output remains), wallet and
	// money untouched.
	assertPlanQuotas(t, ctx, pool, planID, 0, 1_000_000, 0, false)
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	if n := countContractUsageCharges(t, ctx, pool, planID); n != 0 {
		t.Fatalf("usage charges = %d, want 0", n)
	}
	var pending int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM usage_batches
		WHERE node_id = 'nd_plan' AND ingested_at IS NULL AND batch_id LIKE 'ub_cc%'`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if pending != 0 {
		t.Fatalf("pending concurrent batches = %d, want 0", pending)
	}
}
