package security

import (
	"strings"
	"testing"
)

// SI-33 (v1.2 B2-06): plan expiry pro-rata refund worker. Pinned invariants:
//
//  1. The candidate scan (valid_until <= now AND refunded_at IS NULL) is a
//     plain SELECT with NO row locks: a scan lock is never held into the
//     per-plan settlement transaction (the B2-04 lock-order note) — each
//     settlement re-checks the predicate under its own row locks.
//  2. The per-plan settle transaction takes the contract-first lock prefix
//     contract -> plan_quotas -> wallet -> agent (shared by every plan path,
//     DECISIONS B2-05) and revokes the plan's pool keys + sessions only
//     AFTER the wallet lock (endpoint_keys -> token_sessions last), so no
//     cycle can form with the ingest, session or pool-key paths.
//  3. Settlement is idempotent and concurrent-safe: the guarded settle
//     write (refunded_at IS NULL) is one-shot under the plan_quotas row
//     lock; a miss (rows != 1) or an already-settled read fails closed with
//     no money movement, so a rerun or a racing worker never refunds twice.
//  4. The stored contract is re-verified exactly as the ingest path (the
//     shared verifyStoredPlanContract: JCS hash constant-time + both
//     signatures + platform signer fail-closed) BEFORE any settle write — a
//     corrupt/tampered plan is left unsettled, never refunded.
//  5. The refund math is exact decimal (SI-1: no float in plan_math.go),
//     half-away-from-zero to the currency's minor units, 0 when nothing
//     remains, capped at the price, and fails closed when the total
//     weighted quota is zero (a zero-priced plan is drift, not a free 0.00
//     settlement).
//  6. Money writes happen only when refund > 0: wallet credit + charge kind
//     'refund' (contract-owned, NULL lease) + ledger 'billing.plan_refund'
//     ref'd to the contract + audit with ledger_seq. A zero refund writes NO
//     wallet/charge/ledger rows but still settles the plan (DESIGN.md §6.3:
//     a zero-amount settlement still emits plan.refunded).
//  7. Always (zero refund or not): the plan is marked settled
//     (refunded_at / refund_amount, throttled reset) and the plan's pool
//     keys + non-revoked/unexpired sessions are revoked in the SAME
//     transaction (endpoint.key_revoked + token_session.revoked reason
//     plan_expired), with plan.expired + plan.refunded events and audit.
//  8. Refunds (like credits) never count against the agent's monthly spend
//     cap (the cap union stays rental_hour/usage/plan_purchase — AUDIT-M2).
//  9. The worker job plan.expire runs PLAN_EXPIRE_INTERVAL (default 5 min)
//     under the advisory lock worker:plan.expire.
// 10. B2-06 fix round: settle-side drift fails closed BEFORE the one-shot
//     claim — plan currency == wallet currency, stored quota totals ==
//     signed plan quota, remaining <= total per bucket (all
//     ErrContractInvalid, no money movement).

// SI-33(1): the candidate scan is lock-free and predicate-pinned.
func TestSec_SI33_ExpiryScanLockFree(t *testing.T) {
	q := querySQL(t, readQuery(t, "tokenflow.sql"), "ListExpiredUnsettledPlans")
	if strings.Contains(q, "FOR UPDATE") || strings.Contains(q, "FOR SHARE") || strings.Contains(q, "SKIP LOCKED") {
		t.Error("ListExpiredUnsettledPlans must be a plain SELECT — no scan lock may be held into the settlement tx")
	}
	for _, frag := range []string{
		"FROM plan_quotas",
		"WHERE valid_until <= $1",
		"AND refunded_at IS NULL",
		"ORDER BY valid_until",
	} {
		if !strings.Contains(q, frag) {
			t.Errorf("ListExpiredUnsettledPlans missing %q", frag)
		}
	}
	// The scan runs on the pool, outside any settlement transaction:
	// RunPlanExpiry lists candidates and delegates the per-plan tx.
	src := readSource(t, "internal/billing/plan_expiry.go")
	run := funcBody(t, src, "func (s *Service) RunPlanExpiry(")
	if !strings.Contains(run, "q.ListExpiredUnsettledPlans(") ||
		!strings.Contains(run, "s.settlePlanExpiry(") {
		t.Error("RunPlanExpiry must scan candidates on the pool and settle per plan in separate transactions")
	}
	if strings.Contains(run, "FOR UPDATE") || strings.Contains(run, "Begin(") {
		t.Error("RunPlanExpiry must not open a settlement transaction around the scan")
	}
}

// SI-33(2)+(4): the settle transaction takes the pinned contract-first lock
// order, re-checks expiry/settled under the plan_quotas lock, and re-verifies
// the signed contract before any settle write.
func TestSec_SI33_SettleLockOrderAndVerification(t *testing.T) {
	src := readSource(t, "internal/billing/plan_expiry.go")
	body := funcBody(t, src, "func (s *Service) settlePlanExpiry(")

	contractLock := strings.Index(body, "q.GetTokenContractForUpdate(")
	planLock := strings.Index(body, "q.GetPlanQuotasForUpdate(")
	walletLock := strings.Index(body, "q.GetWalletByIDForUpdate(")
	agentLock := strings.Index(body, "q.GetLeaseAgentContextForUpdate(")
	if contractLock < 0 || planLock < 0 || walletLock < 0 || agentLock < 0 ||
		contractLock > planLock || planLock > walletLock || walletLock > agentLock {
		t.Fatalf("settle lock order wrong: contract=%d plan_quotas=%d wallet=%d agent=%d (want contract < plan_quotas < wallet < agent)",
			contractLock, planLock, walletLock, agentLock)
	}
	// Under the plan_quotas lock: already settled and not-yet-expired plans
	// are skipped (idempotent + race-safe).
	for _, frag := range []string{
		"quota.RefundedAt.Valid",
		"ErrPlanAlreadySettled",
		"validUntil.After(now)",
		"ErrPlanNotExpired",
	} {
		if !strings.Contains(body, frag) {
			t.Errorf("settlePlanExpiry missing under-lock re-check %q", frag)
		}
	}
	// The stored contract is re-verified (shared ingest verifier) BEFORE the
	// guarded settle write: a tampered plan is left unsettled.
	verify := strings.Index(body, "s.verifyStoredPlanContract(")
	claim := strings.Index(body, "q.SettlePlanQuotas(")
	if verify < 0 || claim < 0 || verify > claim {
		t.Fatalf("settlePlanExpiry must verify the signed contract before claiming the settlement (verify=%d claim=%d)", verify, claim)
	}
	// The stored price must agree with the signed body before the math.
	if !strings.Contains(body, "storedPrice.Cmp(c.Plan.Price)") {
		t.Error("settlePlanExpiry must fail closed when the stored plan price drifts from the signed price")
	}
	// The weights come from the contract's pinned usage price ref, with the
	// region/model/currency cross-checks (hard rule 10).
	for _, frag := range []string{
		"s.catalog.UsagePriceByID(",
		"priceRef.Region != c.Region",
		"priceRef.Model != c.Workload.Model",
		"PlanRefund(c.Plan.Price, priceRef.Per1MIn, priceRef.Per1MOut, priceRef.Per1MCache",
	} {
		if !strings.Contains(body, frag) {
			t.Errorf("settlePlanExpiry missing %q", frag)
		}
	}
	// No hold, ever, on the plan path (DESIGN.md §4.1).
	for _, frag := range []string{"Reserve(", "InsertHold"} {
		if strings.Contains(body, frag) {
			t.Errorf("settlePlanExpiry must not open a hold (found %q)", frag)
		}
	}
}

// SI-33(3): the guarded settle write is the one-shot idempotency detector —
// SQL guard refunded_at IS NULL, Go fail-closed on rows != 1.
func TestSec_SI33_SettleGuardedOneShot(t *testing.T) {
	q := querySQL(t, readQuery(t, "tokenflow.sql"), "SettlePlanQuotas")
	for _, frag := range []string{
		"UPDATE plan_quotas",
		"SET refunded_at",
		"refund_amount",
		"throttled = false",
		"AND refunded_at IS NULL",
	} {
		if !strings.Contains(q, frag) {
			t.Errorf("SettlePlanQuotas missing %q", frag)
		}
	}
	if strings.Contains(q, "float") || strings.Contains(q, "double") {
		t.Error("SettlePlanQuotas must never convert money to a float (SI-1)")
	}
	if !strings.Contains(q, "sqlc.arg(refund_amount)::text::numeric") {
		t.Error("SettlePlanQuotas must write refund_amount from an exact decimal string (SI-1)")
	}
	src := readSource(t, "internal/billing/plan_expiry.go")
	body := funcBody(t, src, "func (s *Service) settlePlanExpiry(")
	for _, frag := range []string{
		"setRows != 1",
		"ErrPlanAlreadySettled",
	} {
		if !strings.Contains(body, frag) {
			t.Errorf("settlePlanExpiry missing fail-closed guard %q", frag)
		}
	}
	// The runner treats the sentinel as an idempotent skip (a racing worker
	// already settled the plan), not an error.
	run := funcBody(t, src, "func (s *Service) RunPlanExpiry(")
	if !strings.Contains(run, "errors.Is(err, ErrPlanAlreadySettled)") {
		t.Error("RunPlanExpiry must skip plans settled by a concurrent worker")
	}
}

// SI-33(5): the refund math is exact decimal end to end, with the pinned
// rounding/clamp/fail-closed semantics.
func TestSec_SI33_RefundMathExactDecimal(t *testing.T) {
	src := readSource(t, "internal/billing/plan_math.go")
	if strings.Contains(src, "float32") || strings.Contains(src, "float64") ||
		strings.Contains(src, "math.") || strings.Contains(src, "binary.") {
		t.Error("plan_math.go must be float-free (SI-1: money is exact decimal / rational)")
	}
	// Shared minor-unit rounding helper: half-away-from-zero via
	// money.Amount.Round at the currency's minor-unit scale.
	round := funcBody(t, src, "func RoundToMinorUnits(")
	for _, frag := range []string{
		"a.Currency().Decimals()",
		"a.Round(places)",
	} {
		if !strings.Contains(round, frag) {
			t.Errorf("RoundToMinorUnits missing %q", frag)
		}
	}
	// The refund function: weights from per-1M prices, the zero/positive
	// short-circuits, the exact-rational division call, the currency, and
	// the price cap (the division helper itself is pinned below).
	refund := funcBody(t, src, "func PlanRefund(")
	for _, frag := range []string{
		"total.IsPositive()",
		"remaining.IsZero()",
		"roundRatDivision(",
		"price.Currency()",
		"refund.Cmp(price)",
	} {
		if !strings.Contains(refund, frag) {
			t.Errorf("PlanRefund missing %q", frag)
		}
	}
	// The division must be exact rational arithmetic, not a float or
	// shopspring's precision-limited decimal division (big.Int.Div is the
	// exact integer division used by the rounding formula itself).
	roundRat := funcBody(t, src, "func roundRatDivision(")
	for _, frag := range []string{"DivRound(", "decimal.Div", ".Rat().Div("} {
		if strings.Contains(roundRat, frag) {
			t.Errorf("roundRatDivision must not use precision-limited division (found %q)", frag)
		}
	}
	for _, frag := range []string{
		"new(big.Rat)",
		"scaled.Num()",
		"decimal.NewFromBigInt(t,",
	} {
		if !strings.Contains(roundRat, frag) {
			t.Errorf("roundRatDivision missing %q", frag)
		}
	}
	if !strings.Contains(src, "big.Rat") {
		t.Error("plan_math.go must evaluate the refund quotient in exact rationals (math/big)")
	}
}

// SI-33(6): money writes only when refund > 0 — wallet credit, refund
// charge (contract-owned, NULL lease), ledger billing.plan_refund, audit
// with ledger_seq. The charge kind and ledger kind constants are pinned.
func TestSec_SI33_MoneyWritesOnlyWhenPositive(t *testing.T) {
	src := readSource(t, "internal/billing/plan_expiry.go")
	for _, want := range []string{
		`LedgerPlanRefund = "billing.plan_refund"`,
		`chargeKindPlanRefund = "refund"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("plan_expiry.go missing constant %q", want)
		}
	}
	body := funcBody(t, src, "func (s *Service) settlePlanExpiry(")
	if !strings.Contains(body, "if refund.IsPositive() {") {
		t.Fatal("settlePlanExpiry must gate all money writes on refund > 0")
	}
	pos := body[strings.Index(body, "if refund.IsPositive() {"):]
	for _, frag := range []string{
		"q.CreditWalletBalance(",
		"Kind: chargeKindPlanRefund",
		"LeaseID: pgtype.Text{}, ContractID: billingNullableText(contractRow.ID)",
		"Kind: LedgerPlanRefund, RefID: contractRow.ID",
		"pgtype.Int8{Int64: entry.Seq, Valid: true}",
	} {
		if !strings.Contains(pos, frag) {
			t.Errorf("refund>0 branch missing %q", frag)
		}
	}
	// The charge window is the plan's lifetime (purchase -> valid_until),
	// like the SLA credit's period window.
	for _, frag := range []string{
		"WindowStart: ts(purchasedAt), WindowEnd: ts(validUntil)",
	} {
		if !strings.Contains(pos, frag) {
			t.Errorf("refund charge window must be the plan's lifetime (missing %q)", frag)
		}
	}
	// The ledger body carries the server-side settlement facts (hard rule 7:
	// no agent-supplied text).
	for _, frag := range []string{
		`json:"contract_id"`,
		`json:"charge_id"`,
		`json:"refund"`,
		`json:"remaining_in"`,
		`json:"remaining_out"`,
		`json:"remaining_cache"`,
	} {
		if !strings.Contains(pos, frag) {
			t.Errorf("refund ledger body missing %q", frag)
		}
	}
	// No UPDATE/DELETE on the ledger anywhere in the package (append-only,
	// hard rule 5) — the SI-31 pin covers the package; this keeps the
	// expiry file itself clean.
	if strings.Contains(body, "DELETE FROM ledger_entries") || strings.Contains(body, "UPDATE ledger_entries") {
		t.Error("settlePlanExpiry must never UPDATE or DELETE ledger entries (hard rule 5)")
	}
}

// SI-33(7): the settlement ALWAYS marks the plan settled and revokes the
// keys + live sessions in the same transaction (even for a zero refund),
// with plan.expired + plan.refunded events (plan.refunded on a zero
// settlement too — DESIGN.md §6.3) and audit.
func TestSec_SI33_AlwaysSettlesAndRevokes(t *testing.T) {
	src := readSource(t, "internal/billing/plan_expiry.go")
	for _, want := range []string{
		`EventPlanExpired = "plan.expired"`,
		`EventPlanRefunded = "plan.refunded"`,
		`planExpiredRevokeReason = "plan_expired"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("plan_expiry.go missing constant %q", want)
		}
	}
	body := funcBody(t, src, "func (s *Service) settlePlanExpiry(")
	claim := strings.Index(body, "q.SettlePlanQuotas(")
	keys := strings.Index(body, "q.RevokePlanPoolKeys(")
	sessions := strings.Index(body, "q.RevokeTokenSessionsForContract(")
	expiredEv := strings.Index(body, "Type: EventPlanExpired")
	refundedEv := strings.Index(body, "Type: EventPlanRefunded")
	if claim < 0 || keys < 0 || sessions < 0 || expiredEv < 0 || refundedEv < 0 ||
		claim > keys || keys > sessions || sessions > expiredEv || expiredEv > refundedEv {
		t.Fatalf("settle order wrong: claim=%d keys=%d sessions=%d expired=%d refunded=%d (want claim < keys < sessions < expired < refunded)",
			claim, keys, sessions, expiredEv, refundedEv)
	}
	// Key + session revocation events carry the pinned reason.
	for _, frag := range []string{
		`Type: "endpoint.key_revoked"`,
		`Type: "token_session.revoked"`,
		"Reason: planExpiredRevokeReason",
		"q.InsertAuditLog(",
	} {
		if !strings.Contains(body, frag) {
			t.Errorf("settlePlanExpiry missing %q", frag)
		}
	}
	// Both plan events are dedupe-guarded inserts with audit: each type
	// must appear at least three times in the settle body — the
	// InsertEventIfAbsent Type, the reported events slice, and the audit
	// Action (gofmt aligns the composite-literal fields, so pin by count,
	// not by exact spacing).
	if !strings.Contains(body, "planEventScopeKey(contractRow.ID)") {
		t.Error("settlePlanExpiry missing the per-plan event scope key")
	}
	for _, ev := range []string{"EventPlanExpired", "EventPlanRefunded"} {
		if got := strings.Count(body, ev); got < 3 {
			t.Errorf("settlePlanExpiry must insert, report and audit %s (found %d refs, want >= 3)", ev, got)
		}
	}
	// Revocation SQL: only non-revoked keys and non-revoked, unexpired
	// sessions are touched (already-expired sessions emit no event — the
	// B1-01 cascade rule), and both are pinned to the plan contract.
	poolSQL := readQuery(t, "poolkeys.sql")
	rk := querySQL(t, poolSQL, "RevokePlanPoolKeys")
	for _, frag := range []string{
		"UPDATE endpoint_keys",
		"SET revoked_at",
		"AND scope_kind IN ('flow','plan')",
		"AND revoked_at IS NULL",
		"RETURNING id, last4",
	} {
		if !strings.Contains(rk, frag) {
			t.Errorf("RevokePlanPoolKeys missing %q", frag)
		}
	}
	rs := querySQL(t, poolSQL, "RevokeTokenSessionsForContract")
	for _, frag := range []string{
		"UPDATE token_sessions",
		"SET revoked_at",
		"WHERE contract_id",
		"AND revoked_at IS NULL",
		"AND expires_at >",
		"RETURNING id, pool_key_id",
	} {
		if !strings.Contains(rs, frag) {
			t.Errorf("RevokeTokenSessionsForContract missing %q", frag)
		}
	}
}

// SI-33(8): the monthly cap union stays rental_hour/usage/plan_purchase —
// refunds (and credits) never consume cap headroom (AUDIT-M2, re-pinned
// here because the expiry worker is what writes the refund charges).
func TestSec_SI33_RefundExcludedFromCaps(t *testing.T) {
	q := querySQL(t, readQuery(t, "caps.sql"), "GetCapsMonthlyCharges")
	if got := strings.Count(q, "kind IN ('rental_hour', 'usage', 'plan_purchase')"); got != 2 {
		t.Errorf("the refund kind must NOT join the monthly cap union (want 2 capped branches, got %d)", got)
	}
	// Exactly two kind filters: the two consumption branches. Credits and
	// refunds are adjustments and must not appear as kind filters
	// (AUDIT-M2; the query's own comments may mention them).
	if got := strings.Count(q, "kind IN"); got != 2 {
		t.Errorf("GetCapsMonthlyCharges has %d kind filters, want exactly the 2 consumption branches", got)
	}
}

// SI-33(9): the worker job wiring — PLAN_EXPIRE_INTERVAL (default 5 min),
// the advisory lock worker:plan.expire, and the tick calls the billing
// service's RunPlanExpiry inside the lock.
func TestSec_SI33_WorkerWiring(t *testing.T) {
	src := readSource(t, "cmd/worker/main.go")
	// Alignment-tolerant pins (gofmt aligns const-block equals signs).
	if !strings.Contains(src, "defaultPlanExpireInterval") || !strings.Contains(src, "5 * time.Minute") {
		t.Error("worker main.go must default PLAN_EXPIRE_INTERVAL to 5 minutes")
	}
	if !strings.Contains(src, "planExpireJobLockKey") || !strings.Contains(src, `"worker:plan.expire"`) {
		t.Error("worker main.go must define the advisory lock key worker:plan.expire")
	}
	if !strings.Contains(src, `parsePositiveDuration("PLAN_EXPIRE_INTERVAL", os.Getenv("PLAN_EXPIRE_INTERVAL"), defaultPlanExpireInterval)`) {
		t.Error("worker main.go must parse PLAN_EXPIRE_INTERVAL as a positive duration with the 5-minute default")
	}
	tick := funcBody(t, src, "func runPlanExpireTick(")
	for _, frag := range []string{
		"runJobWithLock(ctx, pool, planExpireJobLockKey, logger",
		"svc.RunPlanExpiry(ctx)",
	} {
		if !strings.Contains(tick, frag) {
			t.Errorf("runPlanExpireTick missing %q", frag)
		}
	}
	// The tick is registered in the run loop's select.
	loop := funcBody(t, src, "func runLoop(")
	if !strings.Contains(loop, "case <-planExpireTicker.C:") || !strings.Contains(loop, "runPlanExpireTick(ctx, pool, billingSvc, cfg.Logger)") {
		t.Error("runLoop must run plan.expire on its ticker under the lock")
	}
}

// SI-33(10): B2-06 fix round — settle-side drift fails closed BEFORE the
// one-shot claim. The stored price cross-check (pinned in
// TestSec_SI33_SettleLockOrderAndVerification) is joined by three more
// drift guards, all ErrContractInvalid with no money movement: the plan's
// currency must be the wallet (region) currency (a drifted column would put
// the refund math on the wrong minor-unit scale), the stored quota TOTALS
// must equal the signed plan quota (the signed body is authoritative for
// the pro-rata weights), and remaining can never exceed total per bucket
// (an inflated remaining would over-refund; the 0023 CHECK already bounds
// it at the DB level, so this is defense-in-depth against a future schema
// relaxation or a different write path).
func TestSec_SI33_SettleDriftFailsClosed(t *testing.T) {
	src := readSource(t, "internal/billing/plan_expiry.go")
	body := funcBody(t, src, "func (s *Service) settlePlanExpiry(")
	claim := strings.Index(body, "q.SettlePlanQuotas(")
	if claim < 0 {
		t.Fatal("SettlePlanQuotas claim not found in settlePlanExpiry")
	}
	for _, frag := range []string{
		"quota.Currency != walletRow.Currency",
		"quota.TokensInTotal != c.Plan.Quota.In",
		"quota.TokensInRemaining > quota.TokensInTotal",
	} {
		idx := strings.Index(body, frag)
		if idx < 0 {
			t.Errorf("settlePlanExpiry missing drift guard %q", frag)
			continue
		}
		if idx > claim {
			t.Errorf("drift guard %q must fail closed BEFORE the one-shot settle claim (guard=%d claim=%d)", frag, idx, claim)
		}
	}
}
