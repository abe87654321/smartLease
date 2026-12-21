package security

import (
	"strings"
	"testing"
)

// SI-32 (v1.2 B2-04): plan token contracts — purchase at sign, plan-aware
// session admission. Pinned invariants:
//  1. The plan sign transaction is the ONLY money movement for a plan: the
//     price is recomputed from the catalog and must match the signed price,
//     the human-approved caps are re-checked (per-lease, monthly, balance),
//     then the wallet is debited, the plan_purchase charge (window_start =
//     window_end = sign time) and the billing.plan_purchase ledger anchor are
//     written, the plan_quotas row is inserted and the signature update is
//     guarded — all in one transaction. No hold is ever opened for a plan
//     (DESIGN.md §4.1 "Purchase at Sign, no hold").
//  2. Plan creation writes no money rows: the contract row plus the
//     created event and audit entry only.
//  3. plan_purchase counts against the monthly spend cap in BOTH branches of
//     the cap union; credits and refunds never consume headroom.
//  4. Pool keys are scoped by the contract's kind (flow or plan) with a NULL
//     lease_id: the scope is a Go-side parameter from the locked contract
//     row, never a SQL literal and never client input.
//  5. Plan session admission locks the plan_quotas row between the contracts
//     row lock and the endpoint_keys row lock, rejects expired/refunded
//     plans and at/over the signed max_concurrency, and counts only
//     non-revoked, unexpired sessions.
//  6. Pool key creation for a plan applies the SAME serviceability
//     predicate (valid_until > now, refunded_at NULL) under the plan_quotas
//     row lock in the create transaction — an expired or refunded plan
//     accepts no new keys or rotations (B2-04 fix round 1); listing and
//     revocation stay available for cleanup.
//
// B2-05 (plan usage billing, IMPLEMENTATION.md §6.14) adds:
//
//  7. The plan ingest transaction locks contract -> plan_quotas -> wallet
//     -> agent (the contract-first prefix shared by every plan path) and
//     draws the quota buckets down in the SAME tx as the charge/ledger/batch
//     mark — tokens within the quota are never charged (no double charge);
//     no hold on the plan path.
//  8. Overflow is exact-decimal and bounded: flow overflow is charged
//     min(priced, monthly headroom, wallet available) from the shared
//     agent:<id>:month:<ym> cap scope; hard_stop overflow is absorbed,
//     never priced or charged.
//  9. hard_stop throttles ONLY at zero total remaining (all three buckets),
//     first exhaustion only (guarded flip), events plan.quota_exhausted
//     (once) + plan.throttled (deduped, plan:<contract_id> scope); the
//     flag reaches the gateway through desired state and the gateway
//     answers 429 CAP_REACHED before slot/upstream/metering (no usage
//     batch).
//  10. The stored plan contract is re-verified exactly as the flow path
//     (constant-time JCS hash + both signatures + fail-closed nil platform
//     signer) plus the signed plan term.

func TestSec_SI32_PlanSignOneShotPurchase(t *testing.T) {
	src := readSource(t, "internal/tokenflow/plans.go")
	body := funcBody(t, src, "func (s *Service) signPlanPurchase(")

	// Fail-closed order: the catalog price recompute and match come first,
	// then the cap re-check, then the debit; every money write before the
	// guarded signature update.
	order := []string{
		"s.catalog.PlanPrice(",
		"checkPlanPurchaseCaps(",
		"q.ChargeWalletBalance(",
		"ledger.Append(ctx, tx,",
		"q.InsertCharge(",
		"q.InsertPlanQuotas(",
		"q.UpdateTokenContractSigned(",
	}
	prev := -1
	for _, frag := range order {
		idx := strings.Index(body, frag)
		if idx < 0 {
			t.Fatalf("signPlanPurchase missing %q", frag)
		}
		if idx < prev {
			t.Fatalf("signPlanPurchase out of order: %q before its predecessor", frag)
		}
		prev = idx
	}
	// The signed price must equal the catalog price (the client can never
	// set the price; a mismatch is catalog drift or corruption — 500, never
	// a charge of a different amount).
	match := strings.Index(body, "price.Cmp(c.Plan.Price)")
	if match < 0 || match < strings.Index(body, "s.catalog.PlanPrice(") {
		t.Error("signPlanPurchase must compare the recomputed catalog price with the signed plan price")
	}
	// The guarded update (all-NULL guard) pins one winner: a concurrent sign
	// loses with ErrInvalidStateTransition, never a double purchase.
	if !strings.Contains(body, "rows != 1") || !strings.Contains(body, "ErrInvalidStateTransition") {
		t.Error("signPlanPurchase must fail closed when the guarded signature update matches no row")
	}
	// The purchase is a point-in-time charge: window_start = window_end.
	if !strings.Contains(body, "WindowStart: ts(now), WindowEnd: ts(now)") {
		t.Error("plan purchase charge must have window_start = window_end = sign time")
	}
	// Exactly-one owner: contract_id set, lease_id NULL (0022 CHECK).
	if !strings.Contains(body, "LeaseID: pgtype.Text{}, ContractID: nullableText(row.ID), Kind: chargeKindPlanPurchase") {
		t.Error("plan purchase charge must be contract-owned with a NULL lease_id and kind plan_purchase")
	}
	// The ledger anchor is the plan purchase kind, ref'd to the contract.
	if !strings.Contains(body, "Kind: LedgerPlanPurchase, RefID: row.ID") {
		t.Error("signPlanPurchase must append the ledger entry with the plan purchase kind ref'd to the contract")
	}
	// Both events, plan.signed first (DESIGN.md §4.1).
	if !strings.Contains(body, "[]string{EventPlanSigned, EventSigned}") {
		t.Error("signPlanPurchase must emit plan.signed and token_contract.signed, plan.signed first")
	}
	// No hold, ever, on the plan path (DESIGN.md §4.1).
	for _, frag := range []string{"Reserve(", "InsertHold"} {
		if strings.Contains(body, frag) {
			t.Errorf("signPlanPurchase must not open a hold (found %q)", frag)
		}
	}
	// The ledger body carries the plan terms of the purchase
	// (IMPLEMENTATION.md §6.13: contract_id, price, currency, quota,
	// valid_days, overflow_policy).
	for _, frag := range []string{
		"OverflowPolicy: c.Plan.OverflowPolicy",
		`json:"overflow_policy"`,
		`json:"quota_in"`,
		`json:"valid_days"`,
	} {
		if !strings.Contains(body, frag) {
			t.Errorf("signPlanPurchase ledger body must carry the plan purchase terms (missing %q)", frag)
		}
	}
	// The constants.
	for _, want := range []string{
		`EventPlanSigned = "plan.signed"`,
		`LedgerPlanPurchase = "billing.plan_purchase"`,
		`chargeKindPlanPurchase = "plan_purchase"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("plans.go missing constant %q", want)
		}
	}
}

// SI-32(2): Sign dispatches on the stored contract kind inside the same
// transaction the prologue started — plan to the purchase path, flow to the
// no-movement path.
func TestSec_SI32_SignDispatchByKind(t *testing.T) {
	src := readSource(t, "internal/tokenflow/service.go")
	body := funcBody(t, src, "func (s *Service) Sign(")
	if !strings.Contains(body, "row.Kind == tokencontract.KindPlan") {
		t.Error("Sign must branch on the stored contract kind")
	}
	if !strings.Contains(body, "signPlanPurchase(ctx, tx, q, row, c, recomputedHash, contractHashStr, walletRow, agent, now)") {
		t.Error("Sign must route plan contracts to the purchase-at-sign path in the same transaction")
	}
	if !strings.Contains(body, "signFlow(ctx, tx, q, row, c, recomputedHash, contractHashStr, agent, now)") {
		t.Error("Sign must keep the flow path (no wallet movement)")
	}
}

// SI-32(3): plan creation writes no money rows — no debit, no charge, no
// hold, no ledger purchase; the purchase happens at Sign.
func TestSec_SI32_PlanCreateWritesNoMoney(t *testing.T) {
	src := readSource(t, "internal/tokenflow/plans.go")
	body := funcBody(t, src, "func (s *Service) CreatePlan(")
	for _, frag := range []string{"ChargeWalletBalance(", "Reserve(", "InsertHold(", "InsertCharge(", "ledger.Append("} {
		if strings.Contains(body, frag) {
			t.Errorf("CreatePlan must not touch money (found %q)", frag)
		}
	}
	for _, frag := range []string{"tokencontract.BuildPlan(", "s.catalog.PlanPrice(", "q.InsertPlanContract("} {
		if !strings.Contains(body, frag) {
			t.Errorf("CreatePlan missing %q", frag)
		}
	}
}

// SI-32(4): plan_purchase joins the monthly spend cap in BOTH branches of
// the cap union (lease-owned and contract-owned); credits and refunds never
// consume cap headroom (audit M2).
func TestSec_SI32_PlanCapsInMonthlyUnionSQL(t *testing.T) {
	q := querySQL(t, readQuery(t, "caps.sql"), "GetCapsMonthlyCharges")
	if got := strings.Count(q, "kind IN ('rental_hour', 'usage', 'plan_purchase')"); got != 2 {
		t.Errorf("plan_purchase must count in BOTH cap branches, got %d", got)
	}
	for _, kind := range []string{"credit", "refund"} {
		if strings.Contains(q, kind) {
			t.Errorf("GetCapsMonthlyCharges must not count %s charges (audit M2)", kind)
		}
	}
}

// SI-32(5): the pool key insert takes the scope as a parameter (pinned by
// the Go caller to the locked contract's kind) with an explicit NULL
// lease_id; the scope is never a SQL literal and never client input.
func TestSec_SI32_PoolInsertScopeParameterized(t *testing.T) {
	pool := readQuery(t, "poolkeys.sql")
	insert := pool[strings.Index(pool, "name: InsertPoolKey"):]
	if i := strings.Index(insert, "name: "); i > 0 {
		insert = insert[:i]
	}
	start := strings.Index(insert, "INSERT INTO")
	if start < 0 {
		t.Fatal("InsertPoolKey statement not found")
	}
	stmt := insert[start:]
	if j := strings.Index(stmt, ";"); j >= 0 {
		stmt = stmt[:j+1]
	}
	if !strings.Contains(stmt, "VALUES ($1, NULL, $2, $3, $4, $5, $6, $7, $8)") {
		t.Error("InsertPoolKey must insert the scope as a parameter with an explicit NULL lease_id")
	}
	for _, lit := range []string{"'flow'", "'plan'"} {
		if strings.Contains(stmt, lit) {
			t.Errorf("InsertPoolKey scope must never be a SQL literal (found %s)", lit)
		}
	}
	pkg := readSource(t, "internal/endpointkeys/pool.go")
	if !strings.Contains(pkg, "ScopeKind: ref.Kind") {
		t.Error("CreatePoolKey must pass the locked contract's kind as the pool key scope")
	}
}

// SI-32(6): plan_quotas money/decimal columns are exact decimal strings end
// to end (SI-1: money is never a float), the session admission locks the
// row FOR UPDATE, and the active-session count only sees non-revoked,
// unexpired sessions.
func TestSec_SI32_PlanQuotasSQLMoneyAsDecimal(t *testing.T) {
	qf := readQuery(t, "tokenflow.sql")
	insert := querySQL(t, qf, "InsertPlanQuotas")
	if !strings.Contains(insert, "sqlc.arg(price)::text::numeric") {
		t.Error("InsertPlanQuotas must cast the price from an exact decimal string (SI-1)")
	}
	for _, frag := range []string{
		"sqlc.arg(guarantee_min_decode_tok_s)::text::numeric",
		"sqlc.arg(guarantee_max_ttft_ms)::text::numeric",
	} {
		if !strings.Contains(insert, frag) {
			t.Errorf("InsertPlanQuotas guarantee floors must be exact decimal strings (missing %q)", frag)
		}
	}
	for _, name := range []string{"GetPlanQuotas", "GetPlanQuotasForUpdate"} {
		q := querySQL(t, qf, name)
		for _, frag := range []string{
			"price::text AS price",
			"refund_amount::text AS refund_amount",
			"guarantee_min_decode_tok_s::text",
			"guarantee_max_ttft_ms::text",
		} {
			if !strings.Contains(q, frag) {
				t.Errorf("%s must read money/decimal columns as exact text (missing %q)", name, frag)
			}
		}
		if strings.Contains(q, "float") || strings.Contains(q, "double") {
			t.Errorf("%s must never convert money to a float", name)
		}
	}
	if !strings.Contains(querySQL(t, qf, "GetPlanQuotasForUpdate"), "FOR UPDATE") {
		t.Error("GetPlanQuotasForUpdate must lock the plan_quotas row")
	}
	count := querySQL(t, qf, "CountActiveTokenSessionsForContract")
	for _, frag := range []string{
		"FROM token_sessions",
		"WHERE contract_id = $1",
		"AND revoked_at IS NULL",
		"AND expires_at > $2::timestamptz",
	} {
		if !strings.Contains(count, frag) {
			t.Errorf("CountActiveTokenSessionsForContract missing %q", frag)
		}
	}
}

// SI-32(7): plan session admission runs inside the session transaction with
// the pinned lock order (contracts -> plan_quotas -> endpoint_keys ->
// token_sessions), rejects a NOT-serviceable plan, and rejects at/over the
// signed max_concurrency. The kind gate admits flow AND plan both before
// the transaction and under the lock. B4-02: the serviceability predicate is
// router.PlanState.Serviceable — expired OR refunded OR THROTTLED (the
// deliberate B4 behaviour change: a throttled hard_stop plan rejects session
// creation itself, where B2 admitted and 429'd per request at the gateway).
func TestSec_SI32_PlanSessionAdmissionLockOrder(t *testing.T) {
	src := readSource(t, "internal/tokenflow/sessions.go")
	body := funcBody(t, src, "func (s *Service) CreateSession(")
	contractLock := strings.Index(body, "q.LockTokenContractForSession(")
	planLock := strings.Index(body, "q.GetPlanQuotasForUpdate(")
	keyLock := strings.Index(body, "q.LockPoolKeyForSession(")
	insert := strings.Index(body, "q.InsertTokenSession(")
	if contractLock < 0 || planLock < 0 || keyLock < 0 || insert < 0 ||
		contractLock > planLock || planLock > keyLock || keyLock > insert {
		t.Fatalf("plan session lock order wrong: contract=%d plan_quotas=%d endpoint_keys=%d insert=%d",
			contractLock, planLock, keyLock, insert)
	}
	for _, frag := range []string{
		// The B4-02 serviceability state is built from the locked row and
		// rejected under the lock (B2's inline predicate, now router-owned).
		"router.PlanState{",
		"pq.ValidUntil.Time",
		"pq.RefundedAt.Valid",
		"pq.Throttled",
		"planState.Serviceable(now)",
		"ErrPlanNotServiceable",
		"q.CountActiveTokenSessionsForContract(",
		"active >= int64(pq.MaxConcurrency)",
		"ErrPlanConcurrentLimitExceeded",
		"lookup.Kind != tokencontract.KindFlow && lookup.Kind != tokencontract.KindPlan",
		"ctr.Kind != tokencontract.KindFlow && ctr.Kind != tokencontract.KindPlan",
	} {
		if !strings.Contains(body, frag) {
			t.Errorf("CreateSession plan admission missing %q", frag)
		}
	}
}

// SI-32(8): the API fails closed on a failed plan purchase — the cap errors
// map to their documented codes, insufficient balance to 402
// INSUFFICIENT_BALANCE, plan max_concurrency to 409 NO_CAPACITY (a
// client-retryable conflict, unlike the 503 deployment NO_CAPACITY) and an
// expired/refunded plan to 409 INVALID_STATE_TRANSITION.
func TestSec_SI32_PlanPurchaseAPIErrorMapping(t *testing.T) {
	src := readSource(t, "cmd/api/tokenflow.go")
	for _, frag := range []string{
		"caps.ErrOverPerLeaseCap",
		"caps.ErrOverMonthlyCap",
		"caps.ErrInsufficientBalance",
		"apierr.CodeOverPerLeaseCap",
		"apierr.CodeOverMonthlyCap",
		"apierr.CodeInsufficientBalance",
	} {
		if !strings.Contains(src, frag) {
			t.Errorf("tokenflow handler missing plan purchase error mapping %q", frag)
		}
	}
	body := funcBody(t, src, "func writeTokenFlowSessionError(")
	if !strings.Contains(body, "tokenflow.ErrPlanConcurrentLimitExceeded") ||
		!strings.Contains(body, "http.StatusConflict") {
		t.Error("plan max_concurrency must map to 409 NO_CAPACITY")
	}
	if !strings.Contains(body, "tokenflow.ErrPlanNotServiceable") ||
		!strings.Contains(body, "apierr.CodeInvalidStateTransition") {
		t.Error("expired/refunded plan must map to 409 INVALID_STATE_TRANSITION")
	}
	// The pool key routes share the mapping: an expired/refunded plan
	// rejects new keys (and rotations) with 409 INVALID_STATE_TRANSITION.
	pk := readSource(t, "cmd/api/poolkeys.go")
	if !strings.Contains(pk, "endpointkeys.ErrPoolContractNotServiceable") ||
		!strings.Contains(pk, "apierr.CodeInvalidStateTransition") {
		t.Error("pool key routes must map ErrPoolContractNotServiceable to 409 INVALID_STATE_TRANSITION")
	}
	// The sign endpoint documents the plan 402 (fail closed, no pending
	// confirmation).
	spec := readSource(t, "api/openapi.yaml")
	start := strings.Index(spec, "operationId: signTokenContract")
	end := strings.Index(spec[start+1:], "operationId:")
	if start < 0 || end < 0 {
		t.Fatal("signTokenContract operation not found in openapi.yaml")
	}
	sign := spec[start : start+1+end]
	if !strings.Contains(sign, "'402':") || !strings.Contains(sign, "ErrorResponse") {
		t.Error("the sign endpoint must document a 402 INSUFFICIENT_BALANCE response for plan purchases")
	}
}

// SI-32(10): plan usage ingest (B2-05) locks contract -> plan_quotas ->
// wallet -> agent (the contract-first prefix shared by every plan path; the
// flow/lease wallet-first paths never lock plan contracts, so there is no
// cross-kind lock cycle), draws the quota buckets down in the SAME
// transaction as the charge/ledger/batch-mark (atomic — a crash never loses
// quota or double-charges), and opens no hold on the plan path.
func TestSec_SI32_PlanIngestLockOrderAndDrawdown(t *testing.T) {
	src := readSource(t, "internal/billing/plan_usage.go")
	body := funcBody(t, src, "func (s *Service) ingestPlanUsageBatch(")

	contractLock := strings.Index(body, "q.GetTokenContractForUpdate(")
	planLock := strings.Index(body, "q.GetPlanQuotasForUpdate(")
	walletLock := strings.Index(body, "q.GetWalletByIDForUpdate(")
	agentLock := strings.Index(body, "q.GetLeaseAgentContextForUpdate(")
	if contractLock < 0 || planLock < 0 || walletLock < 0 || agentLock < 0 ||
		contractLock > planLock || planLock > walletLock || walletLock > agentLock {
		t.Fatalf("plan ingest lock order wrong: contract=%d plan_quotas=%d wallet=%d agent=%d (want contract < plan_quotas < wallet < agent)",
			contractLock, planLock, walletLock, agentLock)
	}
	// Quota drawdown, batch mark and commit all live in one transaction,
	// after the locks. The mark AND commit pinned here are the MAIN path's
	// (the mark after the drawdown, then the first commit after that mark):
	// the B2-06 absorbed-tail branch also marks and commits the batch, but
	// earlier (before any drawdown), so the first occurrences in the body
	// are not necessarily the main path's (pinned separately below).
	drawdown := strings.Index(body, "q.UpdatePlanQuotasDrawdown(")
	markRel := strings.Index(body[drawdown:], "q.MarkUsageBatchIngested(")
	mark := drawdown + markRel
	commitRel := strings.Index(body[mark:], "tx.Commit(")
	commit := mark + commitRel
	if drawdown < 0 || markRel < 0 || commitRel < 0 ||
		agentLock > drawdown || drawdown > mark {
		t.Fatalf("plan ingest must draw down, mark the batch and commit in the locked transaction: agent=%d drawdown=%d mark=%d commit=%d",
			agentLock, drawdown, mark, commit)
	}
	// B2-06 fix: a settled plan (quota.RefundedAt set, read under the
	// plan_quotas row lock) is absorbed as prepaid tail usage — the
	// refunded_at check precedes the drawdown, so a post-settlement batch
	// never draws down or charges (no double refund, no free tokens).
	settledCheck := strings.Index(body, "quota.RefundedAt.Valid")
	if settledCheck < 0 || settledCheck > drawdown {
		t.Errorf("ingest must check quota.RefundedAt.Valid (absorbed-tail branch) before the drawdown: settled=%d drawdown=%d",
			settledCheck, drawdown)
	}
	// B2-06 fix round 2: the absorbed-tail branch RETURNS EARLY — before the
	// main path's commit — so it must commit its own transaction right after
	// the batch mark: the caller (ingestUsageBatch) only defers a rollback,
	// and an uncommitted mark would be discarded, leaving the batch pending
	// forever (retried and re-rolled-back on every tick).
	absorbTail := body[settledCheck:]
	absorbMark := strings.Index(absorbTail, "q.MarkUsageBatchIngested(")
	absorbRet := strings.Index(absorbTail, "return &UsageIngestResult{")
	if absorbMark < 0 || absorbRet < 0 || absorbMark > absorbRet {
		t.Fatalf("absorbed-tail branch shape changed: mark=%d ret=%d", absorbMark, absorbRet)
	}
	absorbCommit := strings.Index(absorbTail[:absorbRet], "tx.Commit(")
	if absorbCommit < 0 || absorbCommit < absorbMark {
		t.Errorf("absorbed-tail branch must commit its own tx after the mark and before returning (mark=%d commit=%d ret=%d)",
			absorbMark, absorbCommit, absorbRet)
	}
	// No hold, ever, on the plan path (DESIGN.md §4.1 "no hold").
	for _, frag := range []string{"Reserve(", "InsertHold"} {
		if strings.Contains(body, frag) {
			t.Errorf("ingestPlanUsageBatch must not open a hold (found %q)", frag)
		}
	}
}

// SI-32(10b): the ingest dispatch branches on the contract kind — plan
// batches to the plan branch, everything else keeps the pinned flow branch
// (SI-31(5) stays green: the flow call literal is untouched).
func TestSec_SI32_PlanIngestDispatch(t *testing.T) {
	src := readSource(t, "internal/billing/usage_service.go")
	body := funcBody(t, src, "func (s *Service) ingestUsageBatch(")
	if !strings.Contains(body, "preRow.Kind == tokencontract.KindPlan") ||
		!strings.Contains(body, "ingestPlanUsageBatch(ctx, tx, q, batch, now)") {
		t.Error("ingestUsageBatch must dispatch plan batches to the plan branch")
	}
	if !strings.Contains(body, "ingestFlowUsageBatch(ctx, tx, q, batch, now)") {
		t.Error("ingestUsageBatch must keep the flow branch for flow batches")
	}
}

// SI-32(11): tokens within the quota are never charged — the overflow
// branch is the ONLY money path: the charge split is min(priced, monthly
// headroom, wallet available) (the flow split, shared cap scope), the
// charge row + ledger append happen only when charged > 0, and the
// hard_stop case contains no pricing/charging call at all (the overflow is
// absorbed, never priced).
func TestSec_SI32_PlanNoDoubleCharge(t *testing.T) {
	src := readSource(t, "internal/billing/plan_usage.go")
	body := funcBody(t, src, "func (s *Service) ingestPlanUsageBatch(")

	// Flow overflow: priced from the pinned ref, split by the shared
	// headroom/balance bounds, charged only when positive.
	for _, frag := range []string{
		"ComputeUsageCharge(price, draw.OverflowIn, draw.OverflowOut, draw.OverflowCache)",
		"flowChargeSplit(priced, monthlyRemaining, walletAvailable)",
		"if charged.IsPositive() {",
		"q.ChargeWalletBalance(",
		`Kind: "billing.usage"`,
		"ContractID: billingNullableText(contractRow.ID), Kind: \"usage\"",
	} {
		if !strings.Contains(body, frag) {
			t.Errorf("ingestPlanUsageBatch missing %q", frag)
		}
	}
	// The billing branch keys on the SIGNED body's policy (cross-checked
	// against the plan_quotas row: a flipped row would either charge
	// overflow that is contractually absorbed or silently absorb overflow
	// that is contractually charged).
	for _, frag := range []string{
		`c.Plan.OverflowPolicy != quota.OverflowPolicy`,
		"switch overflowPolicy {",
	} {
		if !strings.Contains(body, frag) {
			t.Errorf("ingestPlanUsageBatch missing %q", frag)
		}
	}
	// The hard_stop case (up to the default label) must contain no pricing
	// or money movement: the overflow is absorbed.
	hardStop := strings.Index(body, "case tokencontract.OverflowHardStop:")
	if hardStop < 0 {
		t.Fatal("ingestPlanUsageBatch missing the hard_stop case")
	}
	blockEnd := strings.Index(body[hardStop:], "\n\tdefault:")
	if blockEnd < 0 {
		t.Fatal("hard_stop case has no following default label")
	}
	hardBlock := body[hardStop : hardStop+blockEnd]
	for _, frag := range []string{
		"ComputeUsageCharge(", "flowChargeSplit(", "ChargeWalletBalance(",
		"q.InsertCharge(", "ledger.Append(",
	} {
		if strings.Contains(hardBlock, frag) {
			t.Errorf("hard_stop overflow must be absorbed, never priced or charged (found %q)", frag)
		}
	}
}

// SI-32(12): hard_stop never silently overruns — throttled is set ONLY at
// zero TOTAL remaining (all three buckets), first exhaustion only (the
// guarded flag flip is the detector; a non-1 result fails closed), and the
// events are plan.quota_exhausted (once) + plan.throttled (deduped like cap
// events, plan:<contract_id> scope) with audit.
func TestSec_SI32_PlanHardStopThrottle(t *testing.T) {
	src := readSource(t, "internal/billing/plan_usage.go")
	body := funcBody(t, src, "func (s *Service) ingestPlanUsageBatch(")
	for _, frag := range []string{
		"planQuotaExhausted(newIn, newOut, newCache) && !quota.Throttled",
		"q.SetPlanQuotasThrottled(",
		"setRows != 1",
		"recordPlanThrottleEvents(",
	} {
		if !strings.Contains(body, frag) {
			t.Errorf("ingestPlanUsageBatch missing %q", frag)
		}
	}
	ev := funcBody(t, src, "func (s *Service) recordPlanThrottleEvents(")
	for _, frag := range []string{
		"Type: EventPlanQuotaExhausted",
		"Type: EventPlanThrottled",
		"q.HasCapEvent(",
		"q.InsertEventIfAbsent(",
		"q.InsertAuditLog(",
		"planEventScopeKey(contractRow.ID)",
	} {
		if !strings.Contains(ev, frag) {
			t.Errorf("recordPlanThrottleEvents missing %q", frag)
		}
	}
	// The event constants match the DESIGN.md §6.3 catalog exactly.
	for _, want := range []string{
		`EventPlanQuotaExhausted = "plan.quota_exhausted"`,
		`EventPlanThrottled = "plan.throttled"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("plan_usage.go missing constant %q", want)
		}
	}
}

// SI-32(13): the stored plan contract is re-verified exactly as the flow
// path (constant-time JCS body hash + both signatures + fail-closed nil
// platform signer) and additionally requires the signed plan term — a
// kind-plan body without it is invalid, whatever the signatures.
func TestSec_SI32_PlanContractVerification(t *testing.T) {
	src := readSource(t, "internal/billing/plan_usage.go")
	body := funcBody(t, src, "func (s *Service) verifyStoredPlanContract(")
	for _, fragment := range []string{
		"constantTimeEqual(recomputedHash[:], contractRow.BodyHash)",
		"tokencontract.VerifyLessee(",
		"tokencontract.VerifyLessor(",
		"ErrNoPlatformSigner",
		"tokencontract.KindPlan",
		"c.Plan == nil",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("verifyStoredPlanContract missing %q", fragment)
		}
	}
	// Fail closed: the nil-signer check precedes the lessor verification,
	// and the unsigned-row rejection precedes both.
	nilCheck := strings.Index(body, "s.signer == nil")
	lessorVerify := strings.Index(body, "tokencontract.VerifyLessor(")
	if nilCheck < 0 || lessorVerify < 0 || nilCheck > lessorVerify {
		t.Fatalf("nil platform signer must fail closed before VerifyLessor (nil=%d lessor=%d)", nilCheck, lessorVerify)
	}
	unsignedCheck := strings.Index(body, "contract is not signed")
	if unsignedCheck < 0 || unsignedCheck > nilCheck {
		t.Fatal("unsigned-contract rejection must precede signature verification")
	}
}

// SI-32(14): the quota SQL is fail-closed and float-free — the drawdown
// guard makes a stale row miss with 0 rows instead of writing a negative
// remaining, and the throttle flip is guarded (first exhaustion only).
func TestSec_SI32_PlanQuotaSQLGuards(t *testing.T) {
	qf := readQuery(t, "tokenflow.sql")
	draw := querySQL(t, qf, "UpdatePlanQuotasDrawdown")
	for _, frag := range []string{
		"tokens_in_remaining = tokens_in_remaining - sqlc.arg(tokens_in)",
		"tokens_out_remaining = tokens_out_remaining - sqlc.arg(tokens_out)",
		"tokens_cache_remaining = tokens_cache_remaining - sqlc.arg(tokens_cache)",
		"AND tokens_in_remaining >= sqlc.arg(tokens_in)",
		"AND tokens_out_remaining >= sqlc.arg(tokens_out)",
		"AND tokens_cache_remaining >= sqlc.arg(tokens_cache)",
		// B2-06 fix round: the DB-level backstop that a settled (refunded)
		// plan can never be drawn down again — a post-refund drawdown would
		// count the refunded tokens again (hard_stop) or charge overflow
		// within the refunded quota (flow).
		"AND refunded_at IS NULL",
	} {
		if !strings.Contains(draw, frag) {
			t.Errorf("UpdatePlanQuotasDrawdown missing %q", frag)
		}
	}
	if strings.Contains(draw, "float") || strings.Contains(draw, "double") {
		t.Error("UpdatePlanQuotasDrawdown must never convert to a float")
	}
	set := querySQL(t, qf, "SetPlanQuotasThrottled")
	for _, frag := range []string{"SET throttled = true", "AND NOT throttled"} {
		if !strings.Contains(set, frag) {
			t.Errorf("SetPlanQuotasThrottled missing %q", frag)
		}
	}
}

// SI-32(15): the throttle reaches the gateway fail-closed — desired state
// carries the plan_quotas flag per session binding (flow sessions read
// false), the gateway answers 429 CAP_REACHED for a throttled plan session
// BEFORE slot acquisition/upstream/metering (no usage batch), and the flag
// is pushed on every rebind (not sticky).
func TestSec_SI32_PlanThrottleGatewayFailClosed(t *testing.T) {
	// Desired state: the session binding query reads plan_quotas.throttled.
	nodesSQL := readQuery(t, "nodes.sql")
	q := querySQL(t, nodesSQL, "ListActiveTokenSessionsForDeployment")
	if !strings.Contains(q, "plan_quotas") || !strings.Contains(q, "throttled") {
		t.Error("ListActiveTokenSessionsForDeployment must carry the plan_quotas throttled flag")
	}
	// The SI-30 pinned fragment survives: hash exclusively, never last4.
	if !strings.Contains(q, "SELECT id, contract_id, deployment_id, session_key_hash, expires_at") {
		t.Error("ListActiveTokenSessionsForDeployment lost the pinned session-hash SELECT list")
	}
	if strings.Contains(q, "last4") {
		t.Error("ListActiveTokenSessionsForDeployment must not select last4 into desired state")
	}
	// The binding type carries the flag end to end.
	nodes := readSource(t, "internal/nodes/pool.go")
	if !strings.Contains(nodes, "Throttled bool `json:\"throttled\"`") {
		t.Error("PoolKeyBinding must carry the additive Throttled field")
	}
	// Gateway: the 429 fires before slot acquisition, and the binding's
	// flag feeds the auth scope.
	gw := readSource(t, "nodeagent/gateway/gateway.go")
	serve := funcBody(t, gw, "func (g *Gateway) ServeHTTP(")
	throttle429 := strings.Index(serve, "plan quota exhausted for this session")
	slotAcq := strings.Index(serve, "g.acquirePoolSlot(auth.deployment)")
	if throttle429 < 0 || slotAcq < 0 || throttle429 > slotAcq {
		t.Fatalf("the throttled plan 429 must fire before slot acquisition (429=%d slot=%d)", throttle429, slotAcq)
	}
	if !strings.Contains(serve[throttle429-120:throttle429], "apierr.CodeCapReached") {
		t.Error("the throttled plan 429 must use code CAP_REACHED")
	}
	for _, frag := range []string{
		"throttled:  b.Throttled",
		"throttled:  matchedBinding.throttled",
	} {
		if !strings.Contains(gw, frag) {
			t.Errorf("gateway missing pool throttle wiring %q", frag)
		}
	}
}

// SI-32(9): plan pool key creation is serviceability-gated (B2-04 fix round
// 1): for kind plan the create transaction locks the plan_quotas row and
// rejects an expired (valid_until <= now) or refunded plan fail closed —
// the same predicate session admission applies. A signed plan without the
// row is data corruption (ErrPoolContractInvalid, never a silent admit).
// Revoke and List skip the guard on purpose: an expired plan must still be
// cleanable.
func TestSec_SI32_PoolKeyPlanServiceability(t *testing.T) {
	src := readSource(t, "internal/endpointkeys/pool.go")
	create := funcBody(t, src, "func (s *Service) CreatePoolKey(")
	// The guard runs on plan contracts only, under the plan_quotas row lock,
	// with the exact session-admission predicate.
	for _, frag := range []string{
		"if ref.Kind == tokencontract.KindPlan {",
		"q.GetPlanQuotasForUpdate(ctx, ref.ID)",
		"pq.RefundedAt.Valid || !pq.ValidUntil.Time.After(now)",
		"ErrPoolContractNotServiceable",
	} {
		if !strings.Contains(create, frag) {
			t.Errorf("CreatePoolKey plan serviceability guard missing %q", frag)
		}
	}
	// A signed plan without the plan_quotas row fails closed as invalid
	// data (the sign tx creates the row atomically with the signatures).
	if !strings.Contains(create, `fmt.Errorf("%w: signed plan has no plan_quotas row", ErrPoolContractInvalid)`) {
		t.Error("CreatePoolKey must fail closed when a signed plan has no plan_quotas row")
	}
	// The guard sits after the signed check, before the key insert: no key
	// material is generated for a non-serviceable plan.
	signed := strings.Index(create, "if !ref.Signed {")
	guard := strings.Index(create, "if ref.Kind == tokencontract.KindPlan {")
	insert := strings.Index(create, "q.InsertPoolKey(")
	if signed < 0 || guard < 0 || insert < 0 || signed > guard || guard > insert {
		t.Errorf("CreatePoolKey guard order wrong: signed=%d guard=%d insert=%d", signed, guard, insert)
	}
	// Listing and revocation stay available for an expired/refunded plan
	// (cleanup must never be blocked by serviceability).
	for _, name := range []string{"ListPoolKeys", "RevokePoolKey"} {
		body := funcBody(t, src, "func (s *Service) "+name+"(")
		if strings.Contains(body, "GetPlanQuotasForUpdate") || strings.Contains(body, "ErrPoolContractNotServiceable") {
			t.Errorf("%s must not apply the plan serviceability guard (cleanup stays available)", name)
		}
	}
}
