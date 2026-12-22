package tokenflow_test

// Plan contract integration tests (B2-04, DESIGN.md §4.1) against Postgres:
// draft create (no money moves), purchase-at-sign (exact wallet debit,
// plan_purchase charge with window_start = window_end, the
// billing.plan_purchase ledger anchor and the plan_quotas row in one
// committed transaction), cap re-check failures with zero money movement,
// double-sign one-winner, and plan-aware pool keys and session admission.
// These run on CI (TestInt_*); locally they are compile-only.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

// standardPlanCreditTiers is the plan-state mirror of
// tokencontract.StandardCreditTiers (exact decimal threshold strings).
var standardPlanCreditTiers = []tokenflow.PlanCreditTier{
	{Metric: tokencontract.MetricDecodeShortfallPct, Threshold: "0", CreditPct: 10},
	{Metric: tokencontract.MetricDecodeShortfallPct, Threshold: "10", CreditPct: 25},
	{Metric: tokencontract.MetricDecodeShortfallPct, Threshold: "20", CreditPct: 50},
	{Metric: tokencontract.MetricTTFTRatio, Threshold: "1.1", CreditPct: 25},
	{Metric: tokencontract.MetricTTFTRatio, Threshold: "1.25", CreditPct: 50},
}

// planTermInput is the standard B2-04 test term for the seeded cn-gd catalog
// (rc-12 / DeepSeek-V4.1-Flash, per-1M in/out/cache 2.00/8.00/0.50 CNY):
// 200M in + 10M out + 40M cache = 400.00 + 80.00 + 20.00 = 500.00 CNY.
func planTermInput(f flowFixture) tokenflow.PlanCreateInput {
	return tokenflow.PlanCreateInput{
		AgentID: f.agentID, WalletID: f.walletID, Region: "cn-gd", RecipeID: "rc-12",
		QuotaIn: 200_000_000, QuotaOut: 10_000_000, QuotaCache: 40_000_000,
		ValidDays: 30, MaxConcurrency: 2, MaxContext: 300_000,
		OverflowPolicy: tokencontract.OverflowFlow,
	}
}

// setPolicyCaps rewrites the fixture's approved policy with the given spend
// caps (plan purchases need headroom the default 200.00 per-lease cap does
// not have).
func setPolicyCaps(t *testing.T, ctx context.Context, pool *pgxpool.Pool, f flowFixture, perLease, monthly string) {
	t.Helper()
	pol := flowTestPolicy(f.currency)
	pol.Agent = f.agentID
	pol.Caps.SpendPerLeaseMax = perLease
	pol.Caps.SpendPerMonthMax = monthly
	body, hash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatalf("canonical policy: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE policies SET body = $1::jsonb, body_hash = $2 WHERE id = $3`,
		string(body), hash[:], f.policyID); err != nil {
		t.Fatalf("update policy: %v", err)
	}
}

// assertNoPlanMoney pins a failed (or not-yet-happened) plan purchase: the
// wallet is untouched and no charge, ledger entry, plan_quotas row, signed
// event or signature exists for the contract (hard rule 2).
func assertNoPlanMoney(t *testing.T, ctx context.Context, pool *pgxpool.Pool, walletID, contractID, wantBalance string) {
	t.Helper()
	assertFlowWallet(t, ctx, pool, walletID, wantBalance, "0.000000")
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE contract_id = $1`, contractID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("charges for %s = %d err=%v, want 0", contractID, n, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM plan_quotas WHERE contract_id = $1`, contractID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("plan_quotas for %s = %d err=%v, want 0", contractID, n, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, contractID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("ledger entries for %s = %d err=%v, want 0", contractID, n, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type IN ('plan.signed','token_contract.signed')
		AND payload->>'contract_id' = $1`, contractID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("signed events for %s = %d err=%v, want 0", contractID, n, err)
	}
	var unsigned bool
	if err := pool.QueryRow(ctx, `SELECT lessee_sig IS NULL AND lessor_sig IS NULL AND ledger_seq IS NULL
		FROM contracts WHERE id = $1`, contractID).Scan(&unsigned); err != nil || !unsigned {
		t.Fatalf("contract %s signed = %v err=%v, want unsigned", contractID, unsigned, err)
	}
}

// TestInt_PlanCreateSignPurchaseLifecycle pins the DESIGN §4.1 lifecycle:
// create writes no money, sign purchases in one transaction (exact debit,
// point-in-time charge, ledger anchor, plan_quotas), and Get returns the
// signed state with its plan_state.
func TestInt_PlanCreateSignPurchaseLifecycle(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("plnlifecycle_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	setPolicyCaps(t, ctx, pool, f, "1000.00", "5000.00")
	clockNow := now
	svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })

	res, err := svc.CreatePlan(ctx, planTermInput(f))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if res.State != tokenflow.StateDraft || !strings.HasPrefix(res.ContractID, "ct_") {
		t.Fatalf("create result = %+v", res)
	}
	c := res.Contract
	if c.Kind != tokencontract.KindPlan || c.Region != "cn-gd" || c.Currency != "CNY" {
		t.Fatalf("contract header = %+v", c)
	}
	if c.Plan == nil {
		t.Fatal("contract has no plan term")
	}
	if c.Plan.Quota.In != 200_000_000 || c.Plan.Quota.Out != 10_000_000 || c.Plan.Quota.Cache != 40_000_000 {
		t.Fatalf("quota = %+v", c.Plan.Quota)
	}
	// Server-computed exact price: 400.00 + 80.00 + 20.00 = 500.00 CNY.
	if c.Plan.Price.ValueString() != "500.00" || c.Plan.Price.Currency() != "CNY" {
		t.Fatalf("price = %s %s, want 500.00 CNY", c.Plan.Price.ValueString(), c.Plan.Price.Currency())
	}
	if c.Plan.ValidDays != 30 || c.Plan.MaxConcurrency != 2 || c.Plan.MaxContext != 300_000 ||
		c.Plan.OverflowPolicy != tokencontract.OverflowFlow {
		t.Fatalf("plan term = %+v", c.Plan)
	}
	tg := c.Plan.ThroughputGuarantee
	if tg.BenchmarkID != "bm-2026-12-dgxspark-dsv41f-fp8" || tg.MinDecodeTokS.String() != "52" ||
		tg.MaxTTFTMs.String() != "1500" || tg.WindowMinutes != 60 ||
		!reflect.DeepEqual(tg.CreditTiers, tokencontract.StandardCreditTiers) {
		t.Fatalf("throughput guarantee = %+v", tg)
	}
	if c.Signatures != nil {
		t.Fatalf("draft must carry no signatures, got %+v", c.Signatures)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("contract Validate: %v", err)
	}

	// Create wrote no money: wallet untouched, no holds, no ledger entry,
	// one created event (kind plan) and one audit entry.
	assertNoPlanMoney(t, ctx, pool, f.walletID, res.ContractID, "1000.000000")
	var createdCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'token_contract.created'
		AND payload->>'contract_id' = $1 AND payload->>'kind' = 'plan'`, res.ContractID).Scan(&createdCount); err != nil || createdCount != 1 {
		t.Fatalf("token_contract.created(plan) events = %d err=%v, want 1", createdCount, err)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'token_contract.created'`,
		f.agentID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("created audit = %d err=%v, want 1", auditCount, err)
	}
	var kind string
	var leaseID sql.NullString
	if err := pool.QueryRow(ctx, `SELECT kind FROM contracts WHERE id = $1`, res.ContractID).Scan(&kind); err != nil ||
		kind != "plan" {
		t.Fatalf("stored kind = %q err=%v, want plan", kind, err)
	}
	if err := pool.QueryRow(ctx, `SELECT lease_id FROM contracts WHERE id = $1`, res.ContractID).Scan(&leaseID); err != nil ||
		leaseID.Valid {
		t.Fatalf("draft plan lease_id = %v, want NULL", leaseID)
	}

	// Purchase at sign.
	sig := flowLesseeSignature(t, c, f.lesseePriv, clockNow)
	signed, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if signed.State != tokenflow.StateSigned || signed.LedgerSeq < 1 {
		t.Fatalf("sign result = %+v", signed)
	}
	ps := signed.PlanState
	if ps == nil {
		t.Fatal("sign result has no plan state")
	}
	if ps.QuotaInTotal != 200_000_000 || ps.QuotaInRemaining != 200_000_000 ||
		ps.QuotaOutTotal != 10_000_000 || ps.QuotaOutRemaining != 10_000_000 ||
		ps.QuotaCacheTotal != 40_000_000 || ps.QuotaCacheRemaining != 40_000_000 {
		t.Fatalf("plan state quotas = %+v", ps)
	}
	if !ps.ValidUntil.Equal(clockNow.AddDate(0, 0, 30)) || !ps.PurchasedAt.Equal(clockNow) ||
		ps.Throttled || ps.OverflowPolicy != tokencontract.OverflowFlow ||
		ps.MaxConcurrency != 2 || ps.MaxContext != 300_000 {
		t.Fatalf("plan state = %+v", ps)
	}
	if ps.Guarantee == nil || ps.Guarantee.WindowMinutes != 60 ||
		ps.Guarantee.MinDecodeTokS != "52" || ps.Guarantee.MaxTTFTMs != "1500" {
		t.Fatalf("plan state guarantee = %+v", ps.Guarantee)
	}
	// B2-08: the plan-state guarantee mirrors the signed term — the pinned
	// benchmark and the standard credit tiers (exact decimal thresholds).
	if ps.Guarantee.BenchmarkID != "bm-2026-12-dgxspark-dsv41f-fp8" ||
		!reflect.DeepEqual(ps.Guarantee.CreditTiers, standardPlanCreditTiers) {
		t.Fatalf("plan state guarantee = %+v", ps.Guarantee)
	}

	// The exact debit: 1000.00 - 500.00, nothing held.
	assertFlowWallet(t, ctx, pool, f.walletID, "500.000000", "0.000000")

	// The charge: kind plan_purchase, contract-owned (NULL lease),
	// point-in-time window (start = end = sign time), exact amount.
	var leaseIDCh sql.NullString
	var chargeKind, chargeCurrency, amount string
	var windowStart, windowEnd time.Time
	if err := pool.QueryRow(ctx, `SELECT lease_id, kind, amount::text, currency, window_start, window_end
		FROM charges WHERE contract_id = $1`, res.ContractID).
		Scan(&leaseIDCh, &chargeKind, &amount, &chargeCurrency, &windowStart, &windowEnd); err != nil {
		t.Fatalf("query charge: %v", err)
	}
	if leaseIDCh.Valid || chargeKind != "plan_purchase" || chargeCurrency != "CNY" || amount != "500.000000" {
		t.Fatalf("charge lease=%v kind=%q currency=%q amount=%s", leaseIDCh, chargeKind, chargeCurrency, amount)
	}
	if !windowStart.Equal(clockNow) || !windowEnd.Equal(clockNow) || !windowStart.Equal(windowEnd) {
		t.Fatalf("charge window = %v..%v, want %v..%v (start = end = sign time)", windowStart, windowEnd, clockNow, clockNow)
	}

	// The ledger anchor: billing.plan_purchase ref'd to the contract, with a
	// body carrying the plan terms of the purchase (IMPLEMENTATION.md §6.13).
	var entryKind, entryBody string
	if err := pool.QueryRow(ctx, `SELECT kind, body::text FROM ledger_entries WHERE region_id = 'cn-gd' AND ref_id = $1`,
		res.ContractID).Scan(&entryKind, &entryBody); err != nil || entryKind != tokenflow.LedgerPlanPurchase {
		t.Fatalf("ledger entry = %q err=%v, want %s", entryKind, err, tokenflow.LedgerPlanPurchase)
	}
	entryBody = strings.ReplaceAll(entryBody, `": `, `":`) // jsonb prints a space after each key
	for _, frag := range []string{
		`"contract_id":"` + res.ContractID + `"`, `"kind":"plan_purchase"`,
		`"amount":"500.00"`, `"currency":"CNY"`,
		`"quota_in":200000000`, `"quota_out":10000000`, `"quota_cache":40000000`,
		`"valid_days":30`, `"overflow_policy":"flow"`,
	} {
		if !strings.Contains(entryBody, frag) {
			t.Errorf("ledger body %s missing %q", entryBody, frag)
		}
	}

	// The plan_quotas row: totals = remaining, lifetime from sign time,
	// guarantee floors from the pinned benchmark, not throttled, not refunded.
	var inTotal, inRemaining int64
	var validUntil, purchasedAt time.Time
	var maxConc, maxCtx int
	var overflow, priceText string
	var throttled bool
	var refundedAt sql.NullTime
	var winMin int
	var floorDecode, floorTTFT string
	if err := pool.QueryRow(ctx, `SELECT tokens_in_total, tokens_in_remaining, valid_until, max_concurrency,
		max_context, overflow_policy, price::text, purchased_at, throttled, refunded_at,
		guarantee_window_minutes, guarantee_min_decode_tok_s::text, guarantee_max_ttft_ms::text
		FROM plan_quotas WHERE contract_id = $1`, res.ContractID).
		Scan(&inTotal, &inRemaining, &validUntil, &maxConc, &maxCtx, &overflow, &priceText, &purchasedAt,
			&throttled, &refundedAt, &winMin, &floorDecode, &floorTTFT); err != nil {
		t.Fatalf("query plan_quotas: %v", err)
	}
	if inTotal != 200_000_000 || inRemaining != 200_000_000 || maxConc != 2 || maxCtx != 300_000 ||
		overflow != "flow" || priceText != "500.000000" || throttled || refundedAt.Valid ||
		winMin != 60 || floorDecode != "52" || floorTTFT != "1500" {
		t.Fatalf("plan_quotas = %d/%d %d %d %q %s throttled=%v refunded=%v %d %q %q",
			inTotal, inRemaining, maxConc, maxCtx, overflow, priceText, throttled, refundedAt.Valid, winMin, floorDecode, floorTTFT)
	}
	if !validUntil.Equal(clockNow.AddDate(0, 0, 30)) || !purchasedAt.Equal(clockNow) {
		t.Fatalf("plan_quotas lifetime = %v..%v, want %v..%v", purchasedAt, validUntil, clockNow, clockNow.AddDate(0, 0, 30))
	}

	// Both events, in order (plan.signed first, DESIGN §4.1).
	var eventTypes []string
	rows, err := pool.Query(ctx, `SELECT type FROM events
		WHERE type IN ('plan.signed','token_contract.signed') AND payload->>'contract_id' = $1
		ORDER BY id`, res.ContractID)
	if err != nil {
		t.Fatalf("query events: %v", err)
	}
	for rows.Next() {
		var et string
		if err := rows.Scan(&et); err != nil {
			t.Fatal(err)
		}
		eventTypes = append(eventTypes, et)
	}
	rows.Close()
	if len(eventTypes) != 2 || eventTypes[0] != "plan.signed" || eventTypes[1] != "token_contract.signed" {
		t.Fatalf("signed events = %v, want [plan.signed token_contract.signed]", eventTypes)
	}

	// Get: signed, kind-aware ledger anchor, plan_state present.
	detail, err := svc.Get(ctx, tokenflow.GetInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if detail.State != tokenflow.StateSigned || detail.Kind != tokencontract.KindPlan || detail.LedgerSeq != signed.LedgerSeq {
		t.Fatalf("detail = %+v", detail)
	}
	gps := detail.PlanState
	if gps == nil {
		t.Fatal("Get: signed plan has no plan state")
	}
	if gps.QuotaInTotal != 200_000_000 || gps.QuotaInRemaining != 200_000_000 ||
		!gps.ValidUntil.Equal(clockNow.AddDate(0, 0, 30)) ||
		gps.Guarantee == nil || gps.Guarantee.MinDecodeTokS != "52" || gps.Guarantee.MaxTTFTMs != "1500" {
		t.Fatalf("get plan state = %+v", gps)
	}
	// B2-08: the read-back guarantee carries the signed benchmark + standard
	// credit tiers (from the verified body, not the row).
	if gps.Guarantee.BenchmarkID != "bm-2026-12-dgxspark-dsv41f-fp8" ||
		!reflect.DeepEqual(gps.Guarantee.CreditTiers, standardPlanCreditTiers) {
		t.Fatalf("get plan state guarantee = %+v", gps.Guarantee)
	}
	// A cross-agent read is a no-op (no existence oracle).
	other := seedFlowFixture(t, ctx, pool, suffix+"_other", "cn-gd", "CNY", "100.00", now)
	if _, err := svc.Get(ctx, tokenflow.GetInput{
		ContractID: res.ContractID, AgentID: other.agentID, WalletID: other.walletID,
	}); !errors.Is(err, tokenflow.ErrContractNotFound) {
		t.Fatalf("cross-agent Get err = %v, want ErrContractNotFound", err)
	}
}

// TestInt_PlanPurchaseCapFailures pins the sign-time cap re-check
// (IMPLEMENTATION.md §6.13, B2-01 ruling-2 order: per-lease, monthly,
// balance): every failing check writes NOTHING, and a prior plan purchase
// counts against the monthly cap of the next one.
func TestInt_PlanPurchaseCapFailures(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	base := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)

	t.Run("over per-lease cap", func(t *testing.T) {
		suffix := fmt.Sprintf("planperlease_%d", time.Now().UnixNano())
		now := base
		f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
		// 500.00 price > 400.00 per-lease cap.
		setPolicyCaps(t, ctx, pool, f, "400.00", "5000.00")
		svc, _ := newFlowService(t, pool, func() time.Time { return now })
		res, err := svc.CreatePlan(ctx, planTermInput(f))
		if err != nil {
			t.Fatalf("CreatePlan: %v", err)
		}
		// Create does not check caps: the draft exists, nothing moved.
		assertNoPlanMoney(t, ctx, pool, f.walletID, res.ContractID, "1000.000000")
		sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, now)
		_, err = svc.Sign(ctx, tokenflow.SignInput{
			ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
		})
		if !errors.Is(err, caps.ErrOverPerLeaseCap) {
			t.Fatalf("Sign err = %v, want ErrOverPerLeaseCap", err)
		}
		assertNoPlanMoney(t, ctx, pool, f.walletID, res.ContractID, "1000.000000")
	})

	t.Run("plan purchase consumes the monthly cap", func(t *testing.T) {
		suffix := fmt.Sprintf("planmonthly_%d", time.Now().UnixNano())
		now := base
		f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1200.00", now)
		// Per-lease 1000.00 passes for a 500.00 plan; monthly 800.00 leaves
		// room for exactly one 500.00 purchase this month.
		setPolicyCaps(t, ctx, pool, f, "1000.00", "800.00")
		svc, _ := newFlowService(t, pool, func() time.Time { return now })

		first, err := svc.CreatePlan(ctx, planTermInput(f))
		if err != nil {
			t.Fatalf("CreatePlan 1: %v", err)
		}
		sig := flowLesseeSignature(t, first.Contract, f.lesseePriv, now)
		if _, err := svc.Sign(ctx, tokenflow.SignInput{
			ContractID: first.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
		}); err != nil {
			t.Fatalf("Sign 1: %v", err)
		}
		assertFlowWallet(t, ctx, pool, f.walletID, "700.000000", "0.000000")

		second, err := svc.CreatePlan(ctx, planTermInput(f))
		if err != nil {
			t.Fatalf("CreatePlan 2: %v", err)
		}
		sig2 := flowLesseeSignature(t, second.Contract, f.lesseePriv, now)
		_, err = svc.Sign(ctx, tokenflow.SignInput{
			ContractID: second.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig2,
		})
		// Month-to-date 500.00 (the first plan_purchase) + 500.00 > 800.00.
		if !errors.Is(err, caps.ErrOverMonthlyCap) {
			t.Fatalf("Sign 2 err = %v, want ErrOverMonthlyCap (a plan purchase must count against the monthly cap)", err)
		}
		// The failed second purchase wrote nothing; the first stands.
		assertNoPlanMoney(t, ctx, pool, f.walletID, second.ContractID, "700.000000")
		var purchases int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE contract_id = $1 AND kind = 'plan_purchase'`,
			first.ContractID).Scan(&purchases); err != nil || purchases != 1 {
			t.Fatalf("first plan purchase charges = %d err=%v, want 1", purchases, err)
		}
	})

	t.Run("insufficient balance", func(t *testing.T) {
		suffix := fmt.Sprintf("planbalance_%d", time.Now().UnixNano())
		now := base
		f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "499.99", now)
		setPolicyCaps(t, ctx, pool, f, "1000.00", "5000.00")
		svc, _ := newFlowService(t, pool, func() time.Time { return now })
		res, err := svc.CreatePlan(ctx, planTermInput(f))
		if err != nil {
			t.Fatalf("CreatePlan: %v", err)
		}
		sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, now)
		_, err = svc.Sign(ctx, tokenflow.SignInput{
			ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
		})
		if !errors.Is(err, caps.ErrInsufficientBalance) {
			t.Fatalf("Sign err = %v, want ErrInsufficientBalance", err)
		}
		assertNoPlanMoney(t, ctx, pool, f.walletID, res.ContractID, "499.990000")
	})
}

// TestInt_PlanDoubleSignOneWinner pins the concurrent-sign guarantee: two
// sign attempts on the same draft commit exactly one purchase (contract row
// lock + all-NULL guarded update, DESIGN §4.1); the loser sees the signed
// row and fails with ErrInvalidStateTransition before any money moves.
func TestInt_PlanDoubleSignOneWinner(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("plandouble_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 4, 30, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	setPolicyCaps(t, ctx, pool, f, "1000.00", "5000.00")
	svc, _ := newFlowService(t, pool, func() time.Time { return now })

	res, err := svc.CreatePlan(ctx, planTermInput(f))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, now)
	in := tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
	}

	const n = 2
	type outcome struct {
		res tokenflow.SignResult
		err error
	}
	outcomes := make([]outcome, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			r, e := svc.Sign(ctx, in)
			outcomes[i] = outcome{res: r, err: e}
		}(i)
	}
	close(start)
	wg.Wait()

	won, lost := 0, 0
	for i, o := range outcomes {
		switch {
		case o.err == nil:
			won++
		case errors.Is(o.err, tokenflow.ErrInvalidStateTransition):
			lost++
		default:
			t.Fatalf("sign %d err = %v, want nil or ErrInvalidStateTransition", i, o.err)
		}
	}
	if won != 1 || lost != 1 {
		t.Fatalf("outcomes = %d winners / %d losers, want 1 / 1", won, lost)
	}

	// Exactly one purchase: one debit, one charge, one plan_quotas row, one
	// ledger entry, both events once.
	assertFlowWallet(t, ctx, pool, f.walletID, "500.000000", "0.000000")
	for q, label := range map[string]string{
		`SELECT count(*) FROM charges WHERE contract_id = $1`:                                               "charges",
		`SELECT count(*) FROM plan_quotas WHERE contract_id = $1`:                                           "plan_quotas",
		`SELECT count(*) FROM ledger_entries WHERE ref_id = $1`:                                             "ledger entries",
		`SELECT count(*) FROM events WHERE type = 'plan.signed' AND payload->>'contract_id' = $1`:           "plan.signed events",
		`SELECT count(*) FROM events WHERE type = 'token_contract.signed' AND payload->>'contract_id' = $1`: "token_contract.signed events",
	} {
		var cnt int
		if err := pool.QueryRow(ctx, q, res.ContractID).Scan(&cnt); err != nil || cnt != 1 {
			t.Fatalf("%s = %d err=%v, want 1 (double purchase regression)", label, cnt, err)
		}
	}
}

// TestInt_PlanPoolKeyAndSessionAdmission pins plan-aware sessions (DESIGN
// §4.1): pool keys of scope plan, at/over the signed max_concurrency new
// sessions are rejected (ErrPlanConcurrentLimitExceeded), and expired or
// refunded plans reject new sessions (ErrPlanNotServiceable).
func TestInt_PlanPoolKeyAndSessionAdmission(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("plansess_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	setPolicyCaps(t, ctx, pool, f, "1000.00", "5000.00")
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })

	res, err := svc.CreatePlan(ctx, planTermInput(f)) // MaxConcurrency 2
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, clockNow)
	if _, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Pool key for a signed plan: scope 'plan', contract-owned.
	pk, err := keys.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey: %v", err)
	}
	var scopeKind string
	var leaseID sql.NullString
	var contractID sql.NullString
	if err := pool.QueryRow(ctx, `SELECT scope_kind, lease_id, contract_id FROM endpoint_keys WHERE id = $1`,
		pk.KeyID).Scan(&scopeKind, &leaseID, &contractID); err != nil {
		t.Fatalf("query endpoint key: %v", err)
	}
	if scopeKind != "plan" || leaseID.Valid || !contractID.Valid || contractID.String != res.ContractID {
		t.Fatalf("endpoint key scope=%q lease=%v contract=%v, want plan / NULL / %s", scopeKind, leaseID, contractID, res.ContractID)
	}

	seedPoolDeployment(t, ctx, pool, "pd_plan_"+suffix, "nd_plan_"+suffix, suffix, clockNow)

	// Two sessions fit the signed max_concurrency 2.
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	}); err != nil {
		t.Fatalf("CreateSession 1: %v", err)
	}
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	}); err != nil {
		t.Fatalf("CreateSession 2: %v", err)
	}
	// The third is rejected: no session row, nothing written.
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	}); !errors.Is(err, tokenflow.ErrPlanConcurrentLimitExceeded) {
		t.Fatalf("CreateSession 3 err = %v, want ErrPlanConcurrentLimitExceeded", err)
	}
	var sessionCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE pool_key_id = $1`, pk.KeyID).
		Scan(&sessionCount); err != nil || sessionCount != 2 {
		t.Fatalf("sessions after concurrency rejection = %d err=%v, want 2", sessionCount, err)
	}

	// Expired plan (valid_until <= now) rejects new sessions.
	if _, err := pool.Exec(ctx, `UPDATE plan_quotas SET valid_until = $1 WHERE contract_id = $2`,
		clockNow.Add(-time.Hour), res.ContractID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	}); !errors.Is(err, tokenflow.ErrPlanNotServiceable) {
		t.Fatalf("expired plan CreateSession err = %v, want ErrPlanNotServiceable", err)
	}

	// Refunded plan rejects new sessions too.
	if _, err := pool.Exec(ctx, `UPDATE plan_quotas SET valid_until = $1, refunded_at = $2, refund_amount = '500.00'
		WHERE contract_id = $3`, clockNow.AddDate(0, 0, 30), clockNow, res.ContractID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	}); !errors.Is(err, tokenflow.ErrPlanNotServiceable) {
		t.Fatalf("refunded plan CreateSession err = %v, want ErrPlanNotServiceable", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE pool_key_id = $1`, pk.KeyID).
		Scan(&sessionCount); err != nil || sessionCount != 2 {
		t.Fatalf("sessions after non-serviceable rejections = %d err=%v, want 2", sessionCount, err)
	}
}

// TestInt_PlanConcurrentSessionAdmission pins the concurrency guarantee under
// real parallelism (the plan_quotas row lock serializes admissions): with
// max_concurrency 2, N simultaneous CreateSession calls admit exactly 2 and
// reject the rest with ErrPlanConcurrentLimitExceeded — no over-admission,
// no partial writes from the losers.
func TestInt_PlanConcurrentSessionAdmission(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("planrace_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	setPolicyCaps(t, ctx, pool, f, "1000.00", "5000.00")
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })

	res, err := svc.CreatePlan(ctx, planTermInput(f)) // MaxConcurrency 2
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, clockNow)
	if _, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pk, err := keys.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey: %v", err)
	}
	seedPoolDeployment(t, ctx, pool, "pd_planrace_"+suffix, "nd_planrace_"+suffix, suffix, clockNow)

	const n = 8
	errCh := make(chan error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, e := svc.CreateSession(ctx, tokenflow.SessionInput{
				AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
			}); e != nil && !errors.Is(e, tokenflow.ErrPlanConcurrentLimitExceeded) {
				errCh <- fmt.Errorf("CreateSession err = %v, want nil or ErrPlanConcurrentLimitExceeded", e)
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
	var sessionCount, createdEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE contract_id = $1`, res.ContractID).
		Scan(&sessionCount); err != nil || sessionCount != 2 {
		t.Fatalf("sessions = %d err=%v, want exactly 2 (max_concurrency 2, %d concurrent admissions)", sessionCount, err, n)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'token_session.created'
		AND payload->>'contract_id' = $1`, res.ContractID).Scan(&createdEvents); err != nil || createdEvents != 2 {
		t.Fatalf("token_session.created events = %d err=%v, want exactly 2", createdEvents, err)
	}
	// The losers wrote nothing else: quota counters untouched.
	var inRemaining int64
	if err := pool.QueryRow(ctx, `SELECT tokens_in_remaining FROM plan_quotas WHERE contract_id = $1`, res.ContractID).
		Scan(&inRemaining); err != nil || inRemaining != 200_000_000 {
		t.Fatalf("tokens_in_remaining = %d err=%v, want untouched 200000000", inRemaining, err)
	}
}

// TestInt_PlanSessionCrossAgentNoOracle pins the no-existence-oracle rule for
// plan pool keys and sessions: a plan pool key presented by another agent is
// rejected with the exact same generic error as an unknown key (the lookup
// is by key hash and ownership is checked after it), and the plan's session
// route adds no distinguishable error.
func TestInt_PlanSessionCrossAgentNoOracle(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("planxag_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 6, 30, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	other := seedFlowFixture(t, ctx, pool, suffix+"_other", "cn-gd", "CNY", "100.00", now)
	setPolicyCaps(t, ctx, pool, f, "1000.00", "5000.00")
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })

	res, err := svc.CreatePlan(ctx, planTermInput(f))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, clockNow)
	if _, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pk, err := keys.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey: %v", err)
	}
	seedPoolDeployment(t, ctx, pool, "pd_planxag_"+suffix, "nd_planxag_"+suffix, suffix, clockNow)

	// A foreign agent presenting the plan's pool key gets the same generic
	// not-found as any unknown key — no oracle that the key (or the plan)
	// exists for someone else.
	unknownKey := "qlk_cn-gd_" + strings.Repeat("x", 24)
	for name, in := range map[string]tokenflow.SessionInput{
		"foreign agent, valid plan key": {AgentID: other.agentID, WalletID: other.walletID, PoolKey: pk.APIKey},
		"owner agent, unknown key":      {AgentID: f.agentID, WalletID: f.walletID, PoolKey: unknownKey},
		"foreign agent, unknown key":    {AgentID: other.agentID, WalletID: other.walletID, PoolKey: unknownKey},
	} {
		if _, err := svc.CreateSession(ctx, in); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
			t.Fatalf("%s CreateSession err = %v, want ErrPoolKeyNotFound (no oracle)", name, err)
		}
	}
	var sessionCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE contract_id = $1`, res.ContractID).
		Scan(&sessionCount); err != nil || sessionCount != 0 {
		t.Fatalf("sessions after cross-agent attempts = %d err=%v, want 0", sessionCount, err)
	}
}

// TestInt_GetSignedPlanWithoutQuotasFailsClosed pins the B2-10 (B2-04
// ruling 2) data-corruption branch: the sign transaction creates the
// plan_quotas row atomically with the signatures, so a signed plan missing
// it is corruption — Get must fail closed with ErrContractInvalid (never a
// nil plan_state, never a silent success). CI gate (TestInt_*).
func TestInt_GetSignedPlanWithoutQuotasFailsClosed(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("plnnoqu_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 7, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	setPolicyCaps(t, ctx, pool, f, "1000.00", "5000.00")
	clockNow := now
	svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })

	res, err := svc.CreatePlan(ctx, planTermInput(f))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, clockNow)
	if _, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM plan_quotas WHERE contract_id = $1`, res.ContractID).
		Scan(&n); err != nil || n != 1 {
		t.Fatalf("plan_quotas rows = %d err=%v, want 1 before corruption", n, err)
	}
	// Simulate the corruption: remove the row the sign tx created atomically
	// with the signatures.
	if _, err := pool.Exec(ctx, `DELETE FROM plan_quotas WHERE contract_id = $1`, res.ContractID); err != nil {
		t.Fatalf("delete plan_quotas: %v", err)
	}
	if _, err := svc.Get(ctx, tokenflow.GetInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
	}); !errors.Is(err, tokenflow.ErrContractInvalid) {
		t.Fatalf("Get on a signed plan without plan_quotas err = %v, want ErrContractInvalid (fail closed)", err)
	}
}
