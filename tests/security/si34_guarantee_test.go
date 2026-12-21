package security

import (
	"strings"
	"testing"
)

// SI-34 (v1.2 B2-07): plan throughput-guarantee credits. The plan.guarantee
// worker credits the wallet the breached tier (10/25/50 %, capped 50 %) of
// each completed aligned window's pro-rata plan fee when the observed decode
// rate falls below the signed benchmark floor or the observed (p95) ttft
// exceeds it. The invariants are pinned at the SQL and source level so a
// regression must touch the pinned text to pass: the lock-free candidate
// scan (no row locks held into the credit transaction), the ingested-only
// sample aggregation, the one-shot PK-deduped claim, the contract-first lock
// order with the signed-body drift cross-check before any money, the
// positive-amount guard around the wallet credit, the append-only ledger
// anchor, the cap exclusion of 'credit' charges, and the no-float money
// arithmetic (SI-1).

// SI-34(1): the candidate scan is a plain SELECT — NO row locks — with the
// active-plan predicate (valid_until > now, not refunded, both guarantee
// floors set). The scan must never hold a lock into the per-window credit
// transaction (B2-04 lock-order note); each credit re-checks the predicate
// under its own locks.
func TestSec_SI34_GuaranteeCandidateScanLockFree(t *testing.T) {
	q := querySQL(t, readQuery(t, "tokenflow.sql"), "ListGuaranteeCandidatePlans")
	if strings.Contains(q, "FOR UPDATE") || strings.Contains(q, "FOR SHARE") || strings.Contains(q, "FOR NO KEY UPDATE") || strings.Contains(q, "FOR KEY SHARE") {
		t.Errorf("ListGuaranteeCandidatePlans takes a row lock: %s", q)
	}
	for _, fragment := range []string{
		"FROM plan_quotas",
		"valid_until > $1",
		"refunded_at IS NULL",
		"guarantee_min_decode_tok_s IS NOT NULL",
		"guarantee_max_ttft_ms IS NOT NULL",
	} {
		if !strings.Contains(q, fragment) {
			t.Errorf("ListGuaranteeCandidatePlans lost %q", fragment)
		}
	}
}

// SI-34(2): the sample aggregation reads only INGESTED rows (ingested_at IS
// NOT NULL) of the contract inside the evaluation range — settled usage
// only, so an uncredited rerun is stable and a stuck pending batch can
// neither create nor suppress a credit (DECISIONS B2-07). The duration is
// COALESCEd to 0 for unmeasured rows; the ttft comes back as exact decimal
// text (SI-1: no float conversions at the boundary).
func TestSec_SI34_GuaranteeSamplesIngestedOnly(t *testing.T) {
	q := querySQL(t, readQuery(t, "tokenflow.sql"), "GetGuaranteeWindowSamples")
	for _, fragment := range []string{
		"FROM usage_batches",
		"contract_id = $1",
		"ingested_at IS NOT NULL",
		"window_end > $2",
		"window_start <= $3",
		"COALESCE(duration_ms, 0)",
	} {
		if !strings.Contains(q, fragment) {
			t.Errorf("GetGuaranteeWindowSamples lost %q", fragment)
		}
	}
	if strings.Contains(q, "::float") || strings.Contains(q, "float8") {
		t.Errorf("GetGuaranteeWindowSamples converts a measurement to float: %s", q)
	}
}

// SI-34(3): the credit claim is one-shot: the PK (contract_id, window_start,
// window_end) with ON CONFLICT DO NOTHING is the idempotency AND concurrency
// detector — a rerun or a racing worker gets 0 rows and moves no money.
func TestSec_SI34_GuaranteeCreditClaimOneShot(t *testing.T) {
	q := querySQL(t, readQuery(t, "tokenflow.sql"), "InsertPlanGuaranteeCredit")
	for _, fragment := range []string{
		"INSERT INTO plan_guarantee_credits",
		"ON CONFLICT (contract_id, window_start, window_end) DO NOTHING",
	} {
		if !strings.Contains(q, fragment) {
			t.Errorf("InsertPlanGuaranteeCredit lost %q", fragment)
		}
	}
	if strings.Contains(q, "ON CONFLICT DO UPDATE") {
		t.Errorf("InsertPlanGuaranteeCredit may not re-credit a window (DO UPDATE): %s", q)
	}
}

// SI-34(4): the credit transaction takes the contract-first lock prefix
// (contracts -> plan_quotas -> wallet -> agent, DECISIONS B2-05), re-
// derives the window metrics under the lock, and writes the ledger anchor
// BEFORE the claim insert (its seq is stored in the claim row). The wallet
// credit is guarded by credit.IsPositive() — a zero-amount breach tier
// writes the audit row but moves no money and opens no charge row.
func TestSec_SI34_GuaranteeCreditLockOrderAndClaimOrder(t *testing.T) {
	src := readSource(t, "internal/billing/plan_guarantee.go")
	body := funcBody(t, src, "func (s *Service) applyPlanGuaranteeCredit(")

	contractLock := strings.Index(body, "GetTokenContractForUpdate")
	quotaLock := strings.Index(body, "GetPlanQuotasForUpdate")
	walletLock := strings.Index(body, "GetWalletByIDForUpdate")
	agentLock := strings.Index(body, "GetLeaseAgentContextForUpdate")
	if contractLock < 0 || quotaLock < 0 || walletLock < 0 || agentLock < 0 ||
		contractLock > quotaLock || quotaLock > walletLock || walletLock > agentLock {
		t.Fatalf("guarantee credit lock order wrong: contract=%d quotas=%d wallet=%d agent=%d (want contract < quotas < wallet < agent)",
			contractLock, quotaLock, walletLock, agentLock)
	}

	// The signed-body cross-check must run BEFORE the ledger anchor: a
	// tampered floor can never earn a credit.
	driftCheck := strings.Index(body, "guarantee_min_decode_tok_s")
	ledgerAnchor := strings.Index(body, "ledger.Append")
	claimInsert := strings.Index(body, "InsertPlanGuaranteeCredit")
	if driftCheck < 0 || ledgerAnchor < 0 || claimInsert < 0 || driftCheck > ledgerAnchor || ledgerAnchor > claimInsert {
		t.Fatalf("guarantee credit ordering wrong: drift=%d ledger=%d claim=%d (want drift check < ledger anchor < claim)",
			driftCheck, ledgerAnchor, claimInsert)
	}

	// Wallet credit only for a positive amount, and it must follow the
	// claim (no money without the one-shot claim row).
	guard := strings.Index(body, "credit.IsPositive()")
	creditWallet := strings.Index(body, "CreditWalletBalance")
	if guard < 0 || creditWallet < 0 || guard > creditWallet || creditWallet < claimInsert {
		t.Fatalf("wallet credit not guarded after the claim: guard=%d credit=%d claim=%d", guard, creditWallet, claimInsert)
	}
	if !strings.Contains(body, "ErrPlanGuaranteeCredited") {
		t.Error("applyPlanGuaranteeCredit lost the losing-race idempotent skip (ErrPlanGuaranteeCredited)")
	}
}

// SI-34(5): the ledger kind, the event type and the charge kind are the
// pinned constants — 'credit' is the charges.kind that stays OUT of the
// monthly cap union (SI-32), so guarantee credits never consume cap
// headroom, and the ledger anchor kind is the append-only
// plan.guarantee_credit entry.
func TestSec_SI34_GuaranteeKindsPinned(t *testing.T) {
	src := readSource(t, "internal/billing/plan_guarantee.go")
	for _, fragment := range []string{
		`EventPlanGuaranteeCredit = "plan.guarantee_credit"`,
		`LedgerPlanGuaranteeCredit = "plan.guarantee_credit"`,
		`chargeKindGuaranteeCredit = "credit"`,
	} {
		if !strings.Contains(src, fragment) {
			t.Errorf("plan_guarantee.go lost the pinned kind %s", fragment)
		}
	}
	// The credit charge row uses the pinned kind (outside the cap union).
	body := funcBody(t, src, "func (s *Service) applyPlanGuaranteeCredit(")
	if !strings.Contains(body, "Kind: chargeKindGuaranteeCredit") {
		t.Error("the guarantee credit charge must use the pinned chargeKindGuaranteeCredit")
	}
}

// SI-34(6): the monthly cap union counts plan purchases but NEVER credits:
// a guarantee credit (or any credit/refund) must not consume the agent's
// cap headroom (audit M2, SI-32).
func TestSec_SI34_GuaranteeCreditsExcludedFromCaps(t *testing.T) {
	q := querySQL(t, readQuery(t, "caps.sql"), "GetCapsMonthlyCharges")
	if !strings.Contains(q, "plan_purchase") {
		t.Error("GetCapsMonthlyCharges lost plan_purchase (B2-04)")
	}
	if strings.Contains(q, "'credit'") {
		t.Error("GetCapsMonthlyCharges must not count 'credit' charges (guarantee credits are outside the cap)")
	}
}

// SI-34(7): the guarantee math is exact — no float64/float32 anywhere in the
// worker (SI-1: money is never a float). The shortfall and ttft tiers are
// compared by exact rationals / cross-multiplication, and the 100k
// tokens_out active-traffic threshold is pinned.
func TestSec_SI34_GuaranteeNoFloats(t *testing.T) {
	src := readSource(t, "internal/billing/plan_guarantee.go")
	if strings.Contains(src, "float64") || strings.Contains(src, "float32") {
		t.Error("plan_guarantee.go uses a float type (SI-1: exact decimal/rational only)")
	}
	for _, fragment := range []string{
		`guaranteeActiveTrafficTokens = int64(100_000)`,
		"new(big.Rat)",
		"p95NearestRank",
	} {
		if !strings.Contains(src, fragment) {
			t.Errorf("plan_guarantee.go lost %s", fragment)
		}
	}
}

// SI-34(8): the worker job is wired under its own advisory lock key
// (worker:plan.guarantee) — the same pattern as the other billing jobs, so
// only one worker instance runs the guarantee tick at a time and the
// per-window PK claim (not the lock) is what keeps a window credited once
// across restarts.
func TestSec_SI34_GuaranteeWorkerJobWired(t *testing.T) {
	src := readSource(t, "cmd/worker/main.go")
	for _, fragment := range []string{
		`planGuaranteeJobLockKey        = "worker:plan.guarantee"`,
		"runPlanGuaranteeTick",
		"svc.RunPlanGuarantee(ctx)",
		"PLAN_GUARANTEE_INTERVAL",
	} {
		if !strings.Contains(src, fragment) {
			t.Errorf("cmd/worker/main.go lost the guarantee job wiring %s", fragment)
		}
	}
}

// SI-34(9) (B2-08, B2-07 review low): the lock-free candidate evaluation
// cross-checks the STORED plan_quotas guarantee fields (window minutes +
// both floors) against the verified signed body BEFORE the pre-filter
// trusts them. The pre-filter computes breach tiers from the stored floors,
// so a floor tampered DOWN would otherwise make a truly breached window look
// healthy and silently suppress the credit (the under-lock drift guards
// would never run for a window the pre-filter dropped). The cross-check is
// lock-free (plain SELECT + JCS body hash recompute) and fails the plan
// closed for the tick on any mismatch; the under-lock re-verification stays
// the authority for the credit itself.
func TestSec_SI34_GuaranteeScanCrossChecksSignedBody(t *testing.T) {
	src := readSource(t, "internal/billing/plan_guarantee.go")
	body := funcBody(t, src, "func (s *Service) planGuaranteeWindows(")
	scanCheck := strings.Index(body, "checkStoredGuaranteeAgainstSigned")
	samples := strings.Index(body, "GetGuaranteeWindowSamples")
	if scanCheck < 0 || samples < 0 || scanCheck > samples {
		t.Fatalf("the scan must cross-check the signed body BEFORE the sample pre-filter: check=%d samples=%d", scanCheck, samples)
	}
	// The cross-check itself is lock-free: a plain GetTokenContract (never a
	// FOR UPDATE variant) plus the JCS body hash recompute.
	checkBody := funcBody(t, src, "func (s *Service) checkStoredGuaranteeAgainstSigned(")
	if strings.Contains(checkBody, "ForUpdate") {
		t.Errorf("the signed-body scan cross-check must be lock-free (no row locks): %s", checkBody)
	}
	if !strings.Contains(checkBody, "GetTokenContract") || !strings.Contains(checkBody, "tokencontract.Hash") {
		t.Error("the scan cross-check must re-verify the stored body (plain SELECT + JCS hash)")
	}
	for _, fragment := range []string{
		"GuaranteeWindowMinutes",
		"GuaranteeMinDecodeTokS",
		"GuaranteeMaxTtftMs",
	} {
		if !strings.Contains(checkBody, fragment) {
			t.Errorf("the scan cross-check lost the stored guarantee field %s", fragment)
		}
	}
}
