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
// token_sessions), rejects expired/refunded plans, and rejects at/over the
// signed max_concurrency. The kind gate admits flow AND plan both before
// the transaction and under the lock.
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
		"pq.RefundedAt.Valid || !pq.ValidUntil.Time.After(now)",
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
