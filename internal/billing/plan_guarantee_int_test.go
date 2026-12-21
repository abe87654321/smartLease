package billing_test

// Plan throughput-guarantee credit integration tests (B2-07,
// IMPLEMENTATION.md §6.14): the plan.guarantee worker credits the wallet the
// breached tier (10/25/50 %, capped 50 %) of each completed aligned window's
// pro-rata plan fee when the observed decode rate falls below the signed
// benchmark floor or the observed (p95) ttft exceeds it. The credit is
// one-shot per window (PK-deduped claim), concurrent-safe, idempotent,
// fail-closed on a tampered contract, and never counts against caps. These
// run on CI (TestInt_*); locally they are compile-only.
//
// Money: the rc-12 plan at the seeded cn-gd DeepSeek-V4.1-Flash price
// (per-1M in/out = 2.00/8.00 CNY): 10M in + 1M out = 28.00 CNY, 30 days,
// 60-minute windows. window_fee = 28 × 60 / (30 × 1440) = 0.03888… -> 0.04
// (rounded to minor units FIRST); credit = window_fee × tier / 100 (rounded):
// tier 10 -> 0.00, tier 25 -> 0.01, tier 50 -> 0.02.
//
// Measurement rows are inserted directly with ingested_at set (the worker
// aggregates settled usage only — DECISIONS B2-07); the B2-05 ingest path
// (session, quota drawdown) is pinned by its own suite.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/tokencontract"
)

// seedPlanGuaranteeFixture seeds the flow billing fixture (100.00 CNY
// wallet), then purchases + signs the standard rc-12 plan (10M in + 1M out,
// 30 days, 28.00 CNY) at now. The plan's guarantee floors come from the
// pinned rc-12 benchmark: 52 tok/s decode, 1500 ms ttft, 60-minute windows.
// The wallet sits at 72.00 after the purchase debit.
func seedPlanGuaranteeFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix string, now time.Time) (flowBillingFixture, contract.Signer, string) {
	t.Helper()
	f := seedFlowBillingFixture(t, ctx, pool, suffix, "100.00", "10000.00", "10000.00", now)
	platform := newFlowPlatformSigner(t)
	planID := createSignedPlanContract(t, ctx, pool, f, platform, now,
		10_000_000, 1_000_000, 0, tokencontract.OverflowFlow)
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	return f, platform, planID
}

// cleanupPlanGuaranteeRows removes this plan's guarantee money rows before
// the contract itself (FKs), so a shared TEST_DATABASE_URL pool stays clean
// even for tests that deliberately leave the plan unsettled.
func cleanupPlanGuaranteeRows(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string) {
	t.Helper()
	t.Cleanup(func() {
		for _, stmt := range []string{
			`DELETE FROM plan_guarantee_credits WHERE contract_id = $1`,
			`DELETE FROM charges WHERE contract_id = $1`,
			`DELETE FROM usage_batches WHERE contract_id = $1`,
			`DELETE FROM plan_quotas WHERE contract_id = $1`,
			`DELETE FROM contracts WHERE id = $1`,
		} {
			if _, err := pool.Exec(ctx, stmt, contractID); err != nil {
				t.Logf("cleanup plan guarantee %s: %v", contractID, err)
			}
		}
	})
}

// insertPlanGuaranteeBatch inserts one measured usage batch for the plan,
// fully inside its aligned window, with ingested_at set (settled usage)
// unless ingested is the zero time (a stuck pending batch).
func insertPlanGuaranteeBatch(t *testing.T, ctx context.Context, pool *pgxpool.Pool, nodeID, batchID, contractID string, start, end time.Time, tokensOut, durationMS, ttftMS int64, ingested time.Time) {
	t.Helper()
	var duration, ttft, ing any
	if durationMS > 0 {
		duration = durationMS
	}
	if ttftMS > 0 {
		ttft = fmt.Sprintf("%d", ttftMS)
	}
	if !ingested.IsZero() {
		ing = ingested
	}
	if _, err := pool.Exec(ctx, `INSERT INTO usage_batches (
		node_id, batch_id, contract_id, tokens_out, window_start, window_end,
		duration_ms, ttft_ms, ingested_at
	) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		nodeID, batchID, contractID, tokensOut, start, end, duration, ttft, ing); err != nil {
		t.Fatalf("insert plan guarantee batch: %v", err)
	}
}

func countPlanGuaranteeCredits(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM plan_guarantee_credits WHERE contract_id = $1`, contractID).Scan(&n); err != nil {
		t.Fatalf("count guarantee credits: %v", err)
	}
	return n
}

func countPlanGuaranteeCharges(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE contract_id = $1 AND kind = 'credit'`, contractID).Scan(&n); err != nil {
		t.Fatalf("count guarantee charge rows: %v", err)
	}
	return n
}

func countPlanGuaranteeLedger(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'plan.guarantee_credit'`, contractID).Scan(&n); err != nil {
		t.Fatalf("count guarantee ledger: %v", err)
	}
	return n
}

// TestInt_PlanGuaranteeCreditsBreachedWindow pins the full credit path: a
// breached completed window credits the wallet the 50 % tier of the window
// fee (0.02 of 28.00/720), writes the one-shot claim row + ledger anchor +
// credit charge + event, and a rerun credits nothing (dedupe).
func TestInt_PlanGuaranteeCreditsBreachedWindow(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC) // worker tick
	purchase := now.Add(-150 * time.Minute)                // 10:00
	suffix := fmt.Sprintf("plang1_%d", time.Now().UnixNano())
	f, platform, planID := seedPlanGuaranteeFixture(t, ctx, pool, suffix, purchase)
	cleanupPlanGuaranteeRows(t, ctx, pool, planID)
	svc := newFlowBillingService(t, pool, platform, now)

	// Window [11:00,12:00): 200k out / 5000 s measured = 40 tok/s vs the
	// 52 tok/s floor -> 23 % shortfall -> tier 50; ttft 1400 (healthy).
	insertPlanGuaranteeBatch(t, ctx, pool, "nd_plang1", "ub_g1", planID,
		now.Add(-90*time.Minute), now.Add(-90*time.Minute).Add(time.Second),
		200_000, 5_000_000, 1400, now.Add(-89*time.Minute))

	results, err := svc.RunPlanGuarantee(ctx)
	if err != nil {
		t.Fatalf("RunPlanGuarantee: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	r := results[0]
	if r.ContractID != planID || r.TierPercent != 50 || r.Credit.ValueString() != "0.02" ||
		r.Currency != "CNY" || !r.Credited || r.ChargeID == "" || r.LedgerSeq < 1 {
		t.Fatalf("result = %+v, want tier 50 credit 0.02 CNY with charge + ledger", r)
	}
	if ws, we := now.Add(-90*time.Minute), now.Add(-30*time.Minute); !r.WindowStart.Equal(ws) || !r.WindowEnd.Equal(we) {
		t.Fatalf("result window = %s..%s, want %s..%s", r.WindowStart, r.WindowEnd, ws, we)
	}

	// Wallet credited; the claim row, charge, ledger anchor and event exist.
	assertFlowWallet(t, ctx, pool, f.walletID, "72.020000", "0.000000")
	var tier, credit, obsDecode, obsTtft string
	var tokensOut, seq int64
	if err := pool.QueryRow(ctx, `SELECT tier_percent::text, credit_amount::text,
		coalesce(observed_decode_tok_s::text, ''), coalesce(observed_ttft_ms::text, ''),
		tokens_out, ledger_seq
		FROM plan_guarantee_credits WHERE contract_id = $1`, planID).
		Scan(&tier, &credit, &obsDecode, &obsTtft, &tokensOut, &seq); err != nil {
		t.Fatalf("query credit row: %v", err)
	}
	if tier != "50" || credit != "0.020000" || obsDecode != "40" || obsTtft != "1400" || tokensOut != 200_000 || seq != r.LedgerSeq {
		t.Fatalf("credit row = tier %s credit %s decode %s ttft %s tokens %d seq %d, want 50 / 0.020000 / 40 / 1400 / 200000 / %d",
			tier, credit, obsDecode, obsTtft, tokensOut, seq, r.LedgerSeq)
	}
	var kind, leaseID, contractRef, amount string
	var ws, we time.Time
	var chargeSeq int64
	if err := pool.QueryRow(ctx, `SELECT kind, coalesce(lease_id, ''), coalesce(contract_id, ''), amount::text,
		window_start, window_end, ledger_seq
		FROM charges WHERE id = $1`, r.ChargeID).
		Scan(&kind, &leaseID, &contractRef, &amount, &ws, &we, &chargeSeq); err != nil {
		t.Fatalf("query charge: %v", err)
	}
	if kind != "credit" || leaseID != "" || contractRef != planID || amount != "0.020000" || chargeSeq != r.LedgerSeq ||
		!ws.Equal(r.WindowStart) || !we.Equal(r.WindowEnd) {
		t.Fatalf("charge row = kind %s lease %q contract %q amount %s window %s..%s seq %d", kind, leaseID, contractRef, amount, ws, we, chargeSeq)
	}
	var ledgerKind, ledgerRef string
	if err := pool.QueryRow(ctx, `SELECT kind, ref_id FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`,
		r.LedgerSeq).Scan(&ledgerKind, &ledgerRef); err != nil {
		t.Fatalf("query ledger entry: %v", err)
	}
	if ledgerKind != billing.LedgerPlanGuaranteeCredit || ledgerRef != planID {
		t.Fatalf("ledger entry = %s %s, want %s %s", ledgerKind, ledgerRef, billing.LedgerPlanGuaranteeCredit, planID)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, r.LedgerSeq); err != nil {
		t.Fatalf("ledger verify: %v", err)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanGuaranteeCredit); n != 1 {
		t.Fatalf("plan.guarantee_credit events = %d, want 1", n)
	}

	// Idempotent rerun: the PK claim already exists, nothing is re-credited.
	results, err = svc.RunPlanGuarantee(ctx)
	if err != nil {
		t.Fatalf("rerun RunPlanGuarantee: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("rerun results = %+v, want none", results)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "72.020000", "0.000000")
	if n := countPlanGuaranteeCredits(t, ctx, pool, planID); n != 1 {
		t.Fatalf("credit rows after rerun = %d, want 1", n)
	}
	if n := countPlanGuaranteeCharges(t, ctx, pool, planID); n != 1 {
		t.Fatalf("credit charges after rerun = %d, want 1", n)
	}
	if n := countPlanGuaranteeLedger(t, ctx, pool, planID); n != 1 {
		t.Fatalf("ledger anchors after rerun = %d, want 1", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanGuaranteeCredit); n != 1 {
		t.Fatalf("events after rerun = %d, want 1", n)
	}
}

// TestInt_PlanGuaranteeBelowThresholdAndHealthyNoCredit pins the no-credit
// cases: a window under the 100k tokens_out active-traffic threshold and a
// healthy window (60 tok/s >= 52 floor) are evaluated to nothing — no claim
// row, no ledger, no charge, no event, no money.
func TestInt_PlanGuaranteeBelowThresholdAndHealthyNoCredit(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	purchase := now.Add(-150 * time.Minute)
	suffix := fmt.Sprintf("plang2_%d", time.Now().UnixNano())
	f, platform, planID := seedPlanGuaranteeFixture(t, ctx, pool, suffix, purchase)
	cleanupPlanGuaranteeRows(t, ctx, pool, planID)
	svc := newFlowBillingService(t, pool, platform, now)

	// Window [10:00,11:00) low traffic (50k < 100k) despite a deep breach;
	// window [11:00,12:00) active traffic (300k) but healthy (60 tok/s).
	insertPlanGuaranteeBatch(t, ctx, pool, "nd_plang2", "ub_g2a", planID,
		now.Add(-150*time.Minute), now.Add(-150*time.Minute).Add(time.Second),
		50_000, 5_000_000, 2000, now.Add(-149*time.Minute))
	insertPlanGuaranteeBatch(t, ctx, pool, "nd_plang2", "ub_g2b", planID,
		now.Add(-90*time.Minute), now.Add(-90*time.Minute).Add(time.Second),
		300_000, 5_000_000, 1400, now.Add(-89*time.Minute))

	results, err := svc.RunPlanGuarantee(ctx)
	if err != nil {
		t.Fatalf("RunPlanGuarantee: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("results = %+v, want none", results)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	if n := countPlanGuaranteeCredits(t, ctx, pool, planID); n != 0 {
		t.Fatalf("credit rows = %d, want 0", n)
	}
	if n := countPlanGuaranteeLedger(t, ctx, pool, planID); n != 0 {
		t.Fatalf("ledger anchors = %d, want 0", n)
	}
	if n := countPlanGuaranteeCharges(t, ctx, pool, planID); n != 0 {
		t.Fatalf("credit charges = %d, want 0", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanGuaranteeCredit); n != 0 {
		t.Fatalf("events = %d, want 0", n)
	}
}

// TestInt_PlanGuaranteeZeroRoundingWritesAuditRowNoMoney pins the zero-
// amount breach: tier 10 of a 0.04 window fee rounds to 0.00 — the window
// still gets its one-shot claim row + ledger anchor + event (marked
// evaluated, never re-evaluated), but NO wallet credit and NO charge row
// (DECISIONS B2-07, the plan_expiry zero-refund precedent).
func TestInt_PlanGuaranteeZeroRoundingWritesAuditRowNoMoney(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	purchase := now.Add(-150 * time.Minute)
	suffix := fmt.Sprintf("plang3_%d", time.Now().UnixNano())
	f, platform, planID := seedPlanGuaranteeFixture(t, ctx, pool, suffix, purchase)
	cleanupPlanGuaranteeRows(t, ctx, pool, planID)
	svc := newFlowBillingService(t, pool, platform, now)

	// Window [11:00,12:00): 250k / 5000 s = 50 tok/s -> 3.8 % shortfall ->
	// tier 10; credit = 0.04 × 10 % = 0.004 -> 0.00.
	insertPlanGuaranteeBatch(t, ctx, pool, "nd_plang3", "ub_g3", planID,
		now.Add(-90*time.Minute), now.Add(-90*time.Minute).Add(time.Second),
		250_000, 5_000_000, 1400, now.Add(-89*time.Minute))

	results, err := svc.RunPlanGuarantee(ctx)
	if err != nil {
		t.Fatalf("RunPlanGuarantee: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	r := results[0]
	if r.TierPercent != 10 || r.Credit.ValueString() != "0.00" || !r.Credited || r.ChargeID != "" || r.LedgerSeq < 1 {
		t.Fatalf("result = %+v, want tier 10 credit 0.00 no charge but ledger anchor", r)
	}
	// Wallet untouched; the audit row + anchor + event exist at zero amount.
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	var credit string
	var seq int64
	if err := pool.QueryRow(ctx, `SELECT credit_amount::text, ledger_seq FROM plan_guarantee_credits WHERE contract_id = $1`,
		planID).Scan(&credit, &seq); err != nil {
		t.Fatalf("query credit row: %v", err)
	}
	if credit != "0.000000" || seq != r.LedgerSeq {
		t.Fatalf("credit row = %s seq %d, want 0.000000 seq %d", credit, seq, r.LedgerSeq)
	}
	if n := countPlanGuaranteeLedger(t, ctx, pool, planID); n != 1 {
		t.Fatalf("ledger anchors = %d, want 1 (zero credits still anchor)", n)
	}
	if n := countPlanGuaranteeCharges(t, ctx, pool, planID); n != 0 {
		t.Fatalf("credit charges = %d, want 0 (no money, no charge row)", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanGuaranteeCredit); n != 1 {
		t.Fatalf("events = %d, want 1", n)
	}
	// The window is marked evaluated: a rerun credits nothing.
	results, err = svc.RunPlanGuarantee(ctx)
	if err != nil {
		t.Fatalf("rerun RunPlanGuarantee: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("rerun results = %+v, want none", results)
	}
	if n := countPlanGuaranteeCredits(t, ctx, pool, planID); n != 1 {
		t.Fatalf("credit rows after rerun = %d, want 1", n)
	}
}

// TestInt_PlanGuaranteeTwoWindowsExactShortfallTiers pins the per-window
// aggregation and the exact-10 % shortfall boundary (>= 10 % -> tier 25, not
// 10): two consecutive breached windows each credit 25 % of the window fee.
func TestInt_PlanGuaranteeTwoWindowsExactShortfallTiers(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	purchase := now.Add(-150 * time.Minute)
	suffix := fmt.Sprintf("plang4_%d", time.Now().UnixNano())
	f, platform, planID := seedPlanGuaranteeFixture(t, ctx, pool, suffix, purchase)
	cleanupPlanGuaranteeRows(t, ctx, pool, planID)
	svc := newFlowBillingService(t, pool, platform, now)

	// Window [10:00,11:00): 234k / 5000 s = 46.8 tok/s -> shortfall is
	// EXACTLY 10 % -> tier 25 (not 10). Window [11:00,12:00): 230k / 5000 s
	// = 46 tok/s -> 11.5 % shortfall -> tier 25.
	insertPlanGuaranteeBatch(t, ctx, pool, "nd_plang4", "ub_g4a", planID,
		now.Add(-150*time.Minute), now.Add(-150*time.Minute).Add(time.Second),
		234_000, 5_000_000, 1400, now.Add(-149*time.Minute))
	insertPlanGuaranteeBatch(t, ctx, pool, "nd_plang4", "ub_g4b", planID,
		now.Add(-90*time.Minute), now.Add(-90*time.Minute).Add(time.Second),
		230_000, 5_000_000, 1400, now.Add(-89*time.Minute))

	results, err := svc.RunPlanGuarantee(ctx)
	if err != nil {
		t.Fatalf("RunPlanGuarantee: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v, want 2", results)
	}
	total := "0.00"
	for i, r := range results {
		if r.TierPercent != 25 || r.Credit.ValueString() != "0.01" {
			t.Fatalf("result %d = %+v, want tier 25 credit 0.01", i, r)
		}
		total = addMoneyString(t, total, r.Credit.ValueString())
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "72.020000", "0.000000")
	if total != "0.02" {
		t.Fatalf("total credit = %s, want 0.02", total)
	}
	if n := countPlanGuaranteeCredits(t, ctx, pool, planID); n != 2 {
		t.Fatalf("credit rows = %d, want 2", n)
	}
	if n := countPlanGuaranteeCharges(t, ctx, pool, planID); n != 2 {
		t.Fatalf("credit charges = %d, want 2", n)
	}
	if n := countPlanGuaranteeLedger(t, ctx, pool, planID); n != 2 {
		t.Fatalf("ledger anchors = %d, want 2", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanGuaranteeCredit); n != 2 {
		t.Fatalf("events = %d, want 2", n)
	}
}

// TestInt_PlanGuaranteePendingBatchIgnored pins the ingested-only rule: a
// stuck pending batch (ingested_at NULL) in an otherwise-breached window
// neither creates nor suppresses a credit — the worker sees no settled
// usage for the window and credits nothing (DECISIONS B2-07).
func TestInt_PlanGuaranteePendingBatchIgnored(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	purchase := now.Add(-150 * time.Minute)
	suffix := fmt.Sprintf("plang5_%d", time.Now().UnixNano())
	f, platform, planID := seedPlanGuaranteeFixture(t, ctx, pool, suffix, purchase)
	cleanupPlanGuaranteeRows(t, ctx, pool, planID)
	svc := newFlowBillingService(t, pool, platform, now)

	// Window [11:00,12:00): a would-be 50 % breach still pending ingest:
	// invisible to the worker (ingested-only rule).
	insertPlanGuaranteeBatch(t, ctx, pool, "nd_plang5", "ub_g5", planID,
		now.Add(-90*time.Minute), now.Add(-90*time.Minute).Add(time.Second),
		200_000, 5_000_000, 1400, time.Time{})

	results, err := svc.RunPlanGuarantee(ctx)
	if err != nil {
		t.Fatalf("RunPlanGuarantee: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("results = %+v, want none (pending batch is not settled usage)", results)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	if n := countPlanGuaranteeCredits(t, ctx, pool, planID); n != 0 {
		t.Fatalf("credit rows = %d, want 0", n)
	}

	// Once the same batch ingests, the window credits exactly once.
	if _, err := pool.Exec(ctx, `UPDATE usage_batches SET ingested_at = $1
		WHERE node_id = 'nd_plang5' AND batch_id = 'ub_g5'`, now.Add(-89*time.Minute)); err != nil {
		t.Fatalf("mark ingested: %v", err)
	}
	results, err = svc.RunPlanGuarantee(ctx)
	if err != nil {
		t.Fatalf("post-ingest RunPlanGuarantee: %v", err)
	}
	if len(results) != 1 || results[0].TierPercent != 50 || results[0].Credit.ValueString() != "0.02" {
		t.Fatalf("post-ingest results = %+v, want one tier-50 0.02 credit", results)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "72.020000", "0.000000")
}

// TestInt_PlanGuaranteeExpiredPlanNotCredited pins the candidate predicate:
// a plan past its valid_until is not a guarantee candidate — even a breached
// window inside its former lifetime earns nothing.
func TestInt_PlanGuaranteeExpiredPlanNotCredited(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	purchase := now.Add(-150 * time.Minute)
	suffix := fmt.Sprintf("plang6_%d", time.Now().UnixNano())
	f, platform, planID := seedPlanGuaranteeFixture(t, ctx, pool, suffix, purchase)
	cleanupPlanGuaranteeRows(t, ctx, pool, planID)
	svc := newFlowBillingService(t, pool, platform, now)

	// Expire the plan at 10:30 (worker now is 12:30): the breached window
	// [09:00,10:00) sits inside its former lifetime but the plan is no
	// longer a candidate (valid_until <= now).
	expirePlanQuotas(t, ctx, pool, planID, purchase.Add(30*time.Minute))
	insertPlanGuaranteeBatch(t, ctx, pool, "nd_plang6", "ub_g6", planID,
		purchase.Add(-time.Hour), purchase.Add(-time.Hour).Add(time.Second),
		200_000, 5_000_000, 1400, purchase.Add(-59*time.Minute))

	results, err := svc.RunPlanGuarantee(ctx)
	if err != nil {
		t.Fatalf("RunPlanGuarantee: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("results = %+v, want none (expired plan is not a candidate)", results)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	if n := countPlanGuaranteeCredits(t, ctx, pool, planID); n != 0 {
		t.Fatalf("credit rows = %d, want 0", n)
	}
}

// TestInt_PlanGuaranteeConcurrentWorkersOneCredit pins the concurrency
// guarantee: multiple workers racing on the same breached window credit it
// exactly once — the PK-deduped claim admits one winner; the losers roll
// back with no money and report an idempotent skip, not an error.
func TestInt_PlanGuaranteeConcurrentWorkersOneCredit(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	purchase := now.Add(-150 * time.Minute)
	suffix := fmt.Sprintf("plang7_%d", time.Now().UnixNano())
	f, platform, planID := seedPlanGuaranteeFixture(t, ctx, pool, suffix, purchase)
	cleanupPlanGuaranteeRows(t, ctx, pool, planID)
	svc := newFlowBillingService(t, pool, platform, now)

	// Window [11:00,12:00) breached (40 tok/s -> tier 50).
	insertPlanGuaranteeBatch(t, ctx, pool, "nd_plang7", "ub_g7", planID,
		now.Add(-90*time.Minute), now.Add(-90*time.Minute).Add(time.Second),
		200_000, 5_000_000, 1400, now.Add(-89*time.Minute))

	const workers = 4
	var wg sync.WaitGroup
	errs := make([]error, workers)
	totalCredits := make([]int, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results, err := svc.RunPlanGuarantee(ctx)
			errs[i] = err
			totalCredits[i] = len(results)
		}(i)
	}
	wg.Wait()
	credited := 0
	for i := range errs {
		if errs[i] != nil {
			t.Fatalf("worker %d: %v (racing workers fail closed, not with errors)", i, errs[i])
		}
		credited += totalCredits[i]
	}
	if credited != 1 {
		t.Fatalf("credits across %d workers = %d, want exactly 1", workers, credited)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "72.020000", "0.000000")
	if n := countPlanGuaranteeCredits(t, ctx, pool, planID); n != 1 {
		t.Fatalf("credit rows = %d, want 1", n)
	}
	if n := countPlanGuaranteeCharges(t, ctx, pool, planID); n != 1 {
		t.Fatalf("credit charges = %d, want 1", n)
	}
	if n := countPlanGuaranteeLedger(t, ctx, pool, planID); n != 1 {
		t.Fatalf("ledger anchors = %d, want 1", n)
	}
	if n := countEvents(t, ctx, pool, f.walletID, billing.EventPlanGuaranteeCredit); n != 1 {
		t.Fatalf("events = %d, want 1", n)
	}
}

// TestInt_PlanGuaranteeFloorDriftFailsClosed pins the signed-body cross-
// check: a plan_quotas floor that does not match the signed contract body
// (here: the stored min decode raised from 52 to 60, which would credit a
// tier that the signed contract does not) fails closed — the worker reports
// the error for operator attention and moves no money, writes no row.
func TestInt_PlanGuaranteeFloorDriftFailsClosed(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	purchase := now.Add(-150 * time.Minute)
	suffix := fmt.Sprintf("plang8_%d", time.Now().UnixNano())
	f, platform, planID := seedPlanGuaranteeFixture(t, ctx, pool, suffix, purchase)
	cleanupPlanGuaranteeRows(t, ctx, pool, planID)
	svc := newFlowBillingService(t, pool, platform, now)

	// Tamper: stored floor 60 vs signed 52. Against 60 the window's 50
	// tok/s is healthy; against the signed 52 it breaches. Either way a
	// correct worker must not trust the row.
	if _, err := pool.Exec(ctx, `UPDATE plan_quotas SET guarantee_min_decode_tok_s = 60 WHERE contract_id = $1`, planID); err != nil {
		t.Fatalf("tamper floor: %v", err)
	}
	insertPlanGuaranteeBatch(t, ctx, pool, "nd_plang8", "ub_g8", planID,
		now.Add(-90*time.Minute), now.Add(-90*time.Minute).Add(time.Second),
		250_000, 5_000_000, 1400, now.Add(-89*time.Minute))

	results, err := svc.RunPlanGuarantee(ctx)
	if err == nil {
		t.Fatalf("RunPlanGuarantee = nil error, want the drift reported fail closed")
	}
	if len(results) != 0 {
		t.Fatalf("results = %+v, want none (drifted plan never credits)", results)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	if n := countPlanGuaranteeCredits(t, ctx, pool, planID); n != 0 {
		t.Fatalf("credit rows = %d, want 0", n)
	}
	if n := countPlanGuaranteeLedger(t, ctx, pool, planID); n != 0 {
		t.Fatalf("ledger anchors = %d, want 0", n)
	}
}

// TestInt_PlanGuaranteeDownwardFloorDriftFailsClosed pins the B2-08 scan-
// level drift check (B2-07 review low): the lock-free pre-filter computes
// breach tiers from the STORED plan_quotas floors, so a floor tampered DOWN
// (here: min decode lowered from 52 to 40) would make a truly breached
// window look healthy and silently suppress the credit — the under-lock
// drift guards would never run for a window the pre-filter dropped. The
// scan now cross-checks the stored floors against the verified signed body
// before trusting them: the worker reports the drift, moves no money, and
// writes no row (the signed 52 floor means the 50 tok/s window breaches at
// tier 10 — the tamper would have hidden an owed credit).
func TestInt_PlanGuaranteeDownwardFloorDriftFailsClosed(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	now := time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC)
	purchase := now.Add(-150 * time.Minute)
	suffix := fmt.Sprintf("plang9_%d", time.Now().UnixNano())
	f, platform, planID := seedPlanGuaranteeFixture(t, ctx, pool, suffix, purchase)
	cleanupPlanGuaranteeRows(t, ctx, pool, planID)
	svc := newFlowBillingService(t, pool, platform, now)

	// Tamper: stored floor 40 vs signed 52. Against 40 the window's 50
	// tok/s is healthy (no breach, pre-filter would drop it silently);
	// against the signed 52 it breaches at tier 10.
	if _, err := pool.Exec(ctx, `UPDATE plan_quotas SET guarantee_min_decode_tok_s = 40 WHERE contract_id = $1`, planID); err != nil {
		t.Fatalf("tamper floor down: %v", err)
	}
	insertPlanGuaranteeBatch(t, ctx, pool, "nd_plang9", "ub_g9", planID,
		now.Add(-90*time.Minute), now.Add(-90*time.Minute).Add(time.Second),
		250_000, 5_000_000, 1400, now.Add(-89*time.Minute))

	results, err := svc.RunPlanGuarantee(ctx)
	if err == nil {
		t.Fatal("RunPlanGuarantee = nil error, want the downward floor drift reported fail closed")
	}
	if !errors.Is(err, billing.ErrContractInvalid) {
		t.Fatalf("drift error = %v, want ErrContractInvalid", err)
	}
	if len(results) != 0 {
		t.Fatalf("results = %+v, want none (drifted plan never credits)", results)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "72.000000", "0.000000")
	if n := countPlanGuaranteeCredits(t, ctx, pool, planID); n != 0 {
		t.Fatalf("credit rows = %d, want 0", n)
	}
	if n := countPlanGuaranteeCharges(t, ctx, pool, planID); n != 0 {
		t.Fatalf("credit charges = %d, want 0", n)
	}
	if n := countPlanGuaranteeLedger(t, ctx, pool, planID); n != 0 {
		t.Fatalf("ledger anchors = %d, want 0", n)
	}
}

// addMoneyString adds two minor-unit decimal strings (test-side only, exact
// shopspring-free integer math on the 6-decimal ledger scale).
func addMoneyString(t *testing.T, a, b string) string {
	t.Helper()
	p := func(s string) int64 {
		t.Helper()
		var whole, frac string
		if i := indexByte(s, '.'); i >= 0 {
			whole, frac = s[:i], s[i+1:]
		} else {
			whole = s
		}
		for len(frac) < 6 {
			frac += "0"
		}
		wholeV := int64(0)
		for _, c := range whole {
			if c < '0' || c > '9' {
				t.Fatalf("bad money string %q", s)
			}
			wholeV = wholeV*10 + int64(c-'0')
		}
		fracV := int64(0)
		for _, c := range frac[:6] {
			fracV = fracV*10 + int64(c-'0')
		}
		return wholeV*1_000_000 + fracV
	}
	sum := p(a) + p(b)
	whole := sum / 1_000_000
	frac := sum % 1_000_000
	out := fmt.Sprintf("%d.", whole)
	for i := 5; i >= 0; i-- {
		out += string(rune('0' + frac%10))
		frac /= 10
	}
	return out
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}
