package billing

// Plan throughput-guarantee credits (B2-07, IMPLEMENTATION.md §6.14,
// DESIGN.md §4.1): the plan.guarantee worker evaluates the completed
// aligned rolling windows (default 60 min) of every active guaranteed plan
// against the signed benchmark floors and credits the wallet the breached
// tier (10/25/50 %, capped 50 %) of the window's pro-rata plan fee.
//
// Measurement: the node gateway measures per request duration_ms
// (start -> completion) and ttft_ms (streaming: first data event;
// non-streaming: completion, i.e. equals the duration) into usage_batches
// (0023). A window is creditable only with >= 100k tokens_out (no credit
// for idle/low-traffic windows); the observed decode rate is
// tokens_out / (sum duration/1000) over the measured batches and the
// observed ttft is the p95 (nearest-rank) of the ttft samples. The decode
// shortfall (1 - observed/min) drives the tiers (any -> 10, >= 10 -> 25,
// >= 20 -> 50), the ttft ratio observed/max drives the tiers (strict
// > 1.1 -> 25, > 1.25 -> 50), tier = max, capped 50. All credit math is
// exact decimal (SI-1: no floats), rounded once, half-away-from-zero, to
// the currency's minor units.
//
// Evaluation is lock-free (candidate scan + sample aggregation on the
// pool); the per-window credit transaction re-locks in the contract-first
// order (contract -> plan_quotas -> wallet -> agent, DECISIONS B2-05),
// re-verifies the signed contract, cross-checks the stored plan_quotas
// guarantee fields against the signed body (a tampered floor can never
// earn a credit), re-derives the window metrics under the lock, appends
// the ledger anchor and then CLAIMS the window with the PK-deduped
// plan_guarantee_credits insert before moving any money — a rerun or a
// racing worker never credits a window twice. Credits, like refunds,
// never count against the agent's caps: the charge kind 'credit' stays
// out of the monthly cap union (caps.sql).
//
// B2-08 (B2-07 review): the lock-free pre-filter computes breach tiers
// from the STORED plan_quotas floors, so a floor tampered DOWN in the row
// would silently suppress credits before the under-lock guards could ever
// run for the affected windows. The scan therefore cross-checks every
// candidate's stored guarantee fields (window minutes + both floors)
// against the verified signed body (plain SELECT + JCS body hash) before
// trusting them; any mismatch fails the plan closed for the tick (left
// uncredited, reported via the joined error). The under-lock re-
// verification remains the authority for the credit itself.
//
// DECISIONS B2-07 (documented rulings): a window's metrics aggregate only
// INGESTED rows (ingested_at IS NOT NULL) so uncredited reruns are stable
// and a stuck pending batch can neither create nor suppress a credit; a
// batch counts only in the aligned window it fits FULLY inside (straddling
// batches count in neither); at most the most recent 24 h of completed
// windows are caught up per tick (guaranteeCatchUp) — the worker runs
// every 5 min, and the PK claim, not a time bound, is what keeps long
// gaps safe; a breach tier that rounds to a zero-amount credit still
// writes the audit row (credit row + ledger anchor + event, zero amount,
// no balance movement, no charge row) so the window is marked evaluated
// and never re-evaluated.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/tokencontract"
)

const (
	// EventPlanGuaranteeCredit is emitted once per credited guarantee
	// window (DESIGN.md §6.3).
	EventPlanGuaranteeCredit = "plan.guarantee_credit"
	// LedgerPlanGuaranteeCredit is the ledger kind of the guarantee-credit
	// anchor entry, ref'd to the plan contract.
	LedgerPlanGuaranteeCredit = "plan.guarantee_credit"
	// chargeKindGuaranteeCredit is the charges.kind of the credit row:
	// 'credit' is outside the monthly cap union (caps.sql, SI-32) so
	// guarantee credits never consume cap headroom (AUDIT-M2).
	chargeKindGuaranteeCredit = "credit"
	// guaranteeActiveTrafficTokens is the per-window minimum tokens_out
	// for a window to be creditable (IMPLEMENTATION.md §6.14): no credit
	// for idle/low-traffic windows.
	guaranteeActiveTrafficTokens = int64(100_000)
	// guaranteeCatchUp bounds retroactive evaluation: at most the most
	// recent 24 h of completed aligned windows per plan per tick
	// (DECISIONS B2-07). The worker runs every 5 min (default), so this
	// covers extended downtime; the PK claim, not the bound, is what
	// keeps long gaps from double-crediting.
	guaranteeCatchUp = 24 * time.Hour
)

var (
	// ErrPlanGuaranteeCredited reports that the window's credit row
	// already exists (a rerun or a concurrent worker). It is an idempotent
	// skip, not a failure: RunPlanGuarantee does not report it.
	ErrPlanGuaranteeCredited = errors.New("billing: plan guarantee window already credited")
	// ErrPlanGuaranteeNotActive reports that the plan is no longer active
	// for guarantee credits under the credit lock (settled or expired
	// since the scan, or the window no longer sits inside the locked
	// lifetime). It is an idempotent skip, not a failure.
	ErrPlanGuaranteeNotActive = errors.New("billing: plan not active for guarantee credits")
)

// PlanGuaranteeResult reports one evaluated window by RunPlanGuarantee.
type PlanGuaranteeResult struct {
	ContractID  string
	WindowStart time.Time
	WindowEnd   time.Time
	TierPercent int
	// Credit is the amount credited to the wallet (may be zero: a breach
	// tier that rounds to zero still writes the audit row).
	Credit   money.Amount
	Currency string
	// ChargeID is the credit charge row; empty when Credit is zero (no
	// charge row — DECISIONS B2-07). LedgerSeq is the ledger anchor;
	// always set for a credited window.
	ChargeID  string
	LedgerSeq int64
	// Credited reports whether a credit row was written for the window
	// (false = the window no longer breached under the lock: no-op).
	Credited bool
}

// RunPlanGuarantee evaluates the completed aligned guarantee windows of
// every active signed plan with a throughput guarantee (the plan.guarantee
// worker tick, IMPLEMENTATION.md §6.14). The candidate scan and the sample
// aggregation are lock-free (B2-04 lock-order note); each creditable
// window is credited in its own locked transaction. A per-plan or
// per-window failure does not poison the tick: a tampered or drifted plan
// is left uncredited (reported via the joined returned error, for operator
// attention on the next tick) while healthy plans still credit — the same
// skipped-error pattern as RunPlanExpiry.
func (s *Service) RunPlanGuarantee(ctx context.Context) ([]PlanGuaranteeResult, error) {
	now := s.now().UTC()
	q := db.New(s.db)
	candidates, err := q.ListGuaranteeCandidatePlans(ctx, ts(now))
	if err != nil {
		return nil, fmt.Errorf("billing: list guarantee candidate plans: %w", err)
	}
	results := make([]PlanGuaranteeResult, 0, len(candidates))
	var skipped []error
	for _, cand := range candidates {
		windows, err := s.planGuaranteeWindows(ctx, q, cand, now)
		if err != nil {
			skipped = append(skipped, fmt.Errorf("plan %s: %w", cand.ContractID, err))
			continue
		}
		for _, ev := range windows {
			res, err := s.applyPlanGuaranteeCredit(ctx, cand, ev, now)
			if err != nil {
				if errors.Is(err, ErrPlanGuaranteeCredited) || errors.Is(err, ErrPlanGuaranteeNotActive) {
					// A concurrent worker (or the scan window) already
					// handled this window; the rerun credits nothing for
					// it.
					continue
				}
				skipped = append(skipped, fmt.Errorf("plan %s window %s..%s: %w",
					cand.ContractID, ev.WindowStart.Format(time.RFC3339), ev.WindowEnd.Format(time.RFC3339), err))
				continue
			}
			if res.Credited {
				results = append(results, res)
			}
		}
	}
	return results, errors.Join(skipped...)
}

// guaranteeRowSample is one metered usage row in the evaluation range.
type guaranteeRowSample struct {
	Start     time.Time
	End       time.Time
	TokensOut int64
	// DurationMS is the gateway-measured request duration; 0 = not
	// measured (the row does not contribute to the decode rate).
	DurationMS int64
	// TTFTMs is the gateway-measured time to first token; zero = not
	// measured (the row does not contribute a ttft sample).
	TTFTMs decimal.Decimal
}

// guaranteeWindowEval is one completed aligned window that breached the
// signed floors (the lock-free pre-filter output). The credit transaction
// re-derives it under the lock before trusting it.
type guaranteeWindowEval struct {
	WindowStart time.Time
	WindowEnd   time.Time
	TokensOut   int64
	TierPercent int
	// durationMS is the sum of the measured request durations (decode-rate
	// denominator); 0 = unmeasured.
	durationMS int64
	// ttftP95 is the nearest-rank p95 of the ttft samples; meaningful only
	// when hasTTFT.
	ttftP95 decimal.Decimal
	hasTTFT bool
}

// observedDecodeTokS is the exact observed decode rate (tokens_out /
// duration) as a decimal string with 12-decimal display precision. The
// credit math uses exact rationals, not this string. "" when unmeasurable
// (no measured duration in the window).
func (e guaranteeWindowEval) observedDecodeTokS() string {
	if e.TokensOut <= 0 || e.durationMS <= 0 {
		return ""
	}
	r := new(big.Rat).SetFrac(
		new(big.Int).Mul(big.NewInt(e.TokensOut), big.NewInt(1000)),
		big.NewInt(e.durationMS))
	num, den := r.Num(), r.Denom()
	scaled := new(big.Int).Mul(num, tenTo(12))
	scaled.Div(scaled, den)
	return decimal.NewFromBigInt(scaled, -12).String()
}

// observedTTFTMs is the p95 ttft sample as an exact decimal string ("",
// when the window had no ttft samples).
func (e guaranteeWindowEval) observedTTFTMs() string {
	if !e.hasTTFT {
		return ""
	}
	return e.ttftP95.String()
}

// planGuaranteeWindows fetches the candidate plan's metered rows in the
// evaluation range and computes the breach tier per completed aligned
// window (lock-free pre-filter — no row locks are taken or held).
func (s *Service) planGuaranteeWindows(ctx context.Context, q *db.Queries, cand db.ListGuaranteeCandidatePlansRow, now time.Time) ([]guaranteeWindowEval, error) {
	w := int(cand.GuaranteeWindowMinutes)
	if w < 1 {
		// The signed body enforces 1..1440 at sign, but the row has no
		// range CHECK: a zero (or negative) window minutes is drift —
		// fail closed for the plan (and never divide by it).
		return nil, fmt.Errorf("%w: guarantee window minutes %d", ErrContractInvalid, w)
	}
	minDecode, maxTTFT, err := parseGuaranteeFloors(cand)
	if err != nil {
		return nil, err
	}
	// The pre-filter tiers run on the stored floors; before trusting them,
	// cross-check them against the verified signed body (lock-free) — a
	// downward-tampered stored floor must not suppress credits (B2-08).
	if err := s.checkStoredGuaranteeAgainstSigned(ctx, q, cand); err != nil {
		return nil, err
	}
	purchasedAt := billingTimeFrom(cand.PurchasedAt)
	latestEnd := guaranteeWindowEnd(now, w)
	oldestEnd := latestEnd.Add(-guaranteeCatchUp)
	rows, err := q.GetGuaranteeWindowSamples(ctx, db.GetGuaranteeWindowSamplesParams{
		ContractID:  pgtype.Text{String: cand.ContractID, Valid: true},
		WindowEnd:   ts(oldestEnd), // row window_end > oldestEnd
		WindowStart: ts(latestEnd), // row window_start <= latestEnd
	})
	if err != nil {
		return nil, fmt.Errorf("billing: guarantee window samples: %w", err)
	}
	samples, err := parseGuaranteeRows(rows)
	if err != nil {
		return nil, fmt.Errorf("billing: plan %s: %w", cand.ContractID, err)
	}
	evals, err := guaranteeWindowEvals(samples, purchasedAt, latestEnd, w, minDecode, maxTTFT)
	if err != nil {
		return nil, fmt.Errorf("billing: plan %s: %w", cand.ContractID, err)
	}
	return evals, nil
}

// parseGuaranteeFloors parses the scan row's signed floors (exact decimal
// text, SI-1); a non-positive or unparseable floor is drift — fail closed.
func parseGuaranteeFloors(cand db.ListGuaranteeCandidatePlansRow) (minDecode, maxTTFT decimal.Decimal, err error) {
	minDecode, err = decimal.NewFromString(cand.GuaranteeMinDecodeTokS)
	if err != nil || !minDecode.IsPositive() {
		return minDecode, maxTTFT, fmt.Errorf("%w: guarantee_min_decode_tok_s %q", ErrContractInvalid, cand.GuaranteeMinDecodeTokS)
	}
	maxTTFT, err = decimal.NewFromString(cand.GuaranteeMaxTtftMs)
	if err != nil || !maxTTFT.IsPositive() {
		return minDecode, maxTTFT, fmt.Errorf("%w: guarantee_max_ttft_ms %q", ErrContractInvalid, cand.GuaranteeMaxTtftMs)
	}
	return minDecode, maxTTFT, nil
}

// checkStoredGuaranteeAgainstSigned verifies, lock-free, that the stored
// plan_quotas guarantee fields (window minutes + both floors) agree with
// the signed contract body (B2-08, B2-07 review). The body hash is
// recomputed from the stored body exactly as the under-lock verification
// does, so a stored floor that drifted from the signed floor — which the
// lock-free pre-filter would otherwise trust and which a downward tamper
// would use to suppress credits — fails the plan closed for the tick.
// No row locks are taken (plain SELECT); the under-lock re-verification
// in applyPlanGuaranteeCredit remains the authority for the credit.
func (s *Service) checkStoredGuaranteeAgainstSigned(
	ctx context.Context,
	q *db.Queries,
	cand db.ListGuaranteeCandidatePlansRow,
) error {
	row, err := q.GetTokenContract(ctx, cand.ContractID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: contract %s no longer a flow/plan contract", ErrContractInvalid, cand.ContractID)
		}
		return err
	}
	if row.Kind != tokencontract.KindPlan {
		return fmt.Errorf("%w: contract kind %q is not a plan", ErrContractInvalid, row.Kind)
	}
	var c tokencontract.TokenContract
	if err := json.Unmarshal(row.Body, &c); err != nil {
		return fmt.Errorf("%w: decode body: %v", ErrContractInvalid, err)
	}
	c.Signatures = nil
	recomputedHash, err := tokencontract.Hash(c)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if len(row.BodyHash) != 32 || !constantTimeEqual(recomputedHash[:], row.BodyHash) {
		return fmt.Errorf("%w: contract %s body_hash mismatch", ErrContractInvalid, row.ID)
	}
	if c.Plan == nil {
		return fmt.Errorf("%w: plan contract body carries no plan term", ErrContractInvalid)
	}
	g := c.Plan.ThroughputGuarantee
	if w := int(cand.GuaranteeWindowMinutes); w != g.WindowMinutes {
		return fmt.Errorf("%w: stored guarantee window minutes %d drifted from signed %d",
			ErrContractInvalid, w, g.WindowMinutes)
	}
	storedMin, err := decimal.NewFromString(cand.GuaranteeMinDecodeTokS)
	if err != nil || !storedMin.Equal(g.MinDecodeTokS.Decimal()) {
		return fmt.Errorf("%w: stored guarantee_min_decode_tok_s %s drifted from signed %s",
			ErrContractInvalid, cand.GuaranteeMinDecodeTokS, g.MinDecodeTokS.String())
	}
	storedMax, err := decimal.NewFromString(cand.GuaranteeMaxTtftMs)
	if err != nil || !storedMax.Equal(g.MaxTTFTMs.Decimal()) {
		return fmt.Errorf("%w: stored guarantee_max_ttft_ms %s drifted from signed %s",
			ErrContractInvalid, cand.GuaranteeMaxTtftMs, g.MaxTTFTMs.String())
	}
	return nil
}

func parseGuaranteeRows(rows []db.GetGuaranteeWindowSamplesRow) ([]guaranteeRowSample, error) {
	samples := make([]guaranteeRowSample, 0, len(rows))
	for _, r := range rows {
		ttft, err := decimal.NewFromString(r.TtftMs)
		if err != nil || ttft.IsNegative() {
			return nil, fmt.Errorf("%w: usage ttft_ms %q", ErrContractInvalid, r.TtftMs)
		}
		samples = append(samples, guaranteeRowSample{
			Start:      billingTimeFrom(r.WindowStart),
			End:        billingTimeFrom(r.WindowEnd),
			TokensOut:  r.TokensOut,
			DurationMS: r.DurationMs,
			TTFTMs:     ttft,
		})
	}
	return samples, nil
}

// guaranteeWindowEvals assigns each fully-contained sample row to its
// aligned window and computes the breach tier per completed window
// (pure, exact arithmetic — see the package doc). A row counts only in the
// aligned window it fits FULLY inside: a batch straddling two windows is
// counted in neither (deterministic, no double count). Windows without
// >= guaranteeActiveTrafficTokens tokens_out or without any breached tier
// are dropped (no credit, no row — IMPLEMENTATION.md §6.14). A row that
// violates the measurement invariants (end before start, negative
// tokens_out or duration_ms) is a schema-bypass drift: dropping it would
// change the tier (a dropped tokens_out row can idle a window out of
// creditability, a dropped duration can raise the observed rate), so the
// evaluation FAILS CLOSED — the plan/window is left uncredited and the
// error is reported (B2-08, B2-07 review).
func guaranteeWindowEvals(rows []guaranteeRowSample, purchasedAt, latestEnd time.Time, windowMinutes int, minDecode, maxTTFT decimal.Decimal) ([]guaranteeWindowEval, error) {
	type windowAgg struct {
		start      time.Time
		end        time.Time
		tokensOut  int64
		durationMS int64
		ttft       []decimal.Decimal
	}
	agg := make(map[int64]*windowAgg)
	wNs := int64(time.Duration(windowMinutes) * time.Minute)
	for _, r := range rows {
		if r.End.Before(r.Start) || r.TokensOut < 0 || r.DurationMS < 0 {
			return nil, fmt.Errorf("%w: usage row %s..%s violates measurement invariants (tokens_out %d, duration_ms %d)",
				ErrContractInvalid, r.Start.Format(time.RFC3339), r.End.Format(time.RFC3339), r.TokensOut, r.DurationMS)
		}
		// The containing aligned window: the smallest grid-aligned end >=
		// row.End (integer-ceiling, exact ns arithmetic).
		k := (r.End.UnixNano() + wNs - 1) / wNs
		we := time.Unix(0, k*wNs).UTC()
		ws := we.Add(-time.Duration(wNs))
		if we.After(latestEnd) {
			continue // window not completed yet
		}
		if ws.Before(purchasedAt) {
			continue // window extends before the plan's lifetime
		}
		if r.Start.Before(ws) {
			continue // batch straddles two aligned windows: counted in neither
		}
		a := agg[ws.UnixNano()]
		if a == nil {
			a = &windowAgg{start: ws, end: we}
			agg[ws.UnixNano()] = a
		}
		a.tokensOut += r.TokensOut
		if r.TokensOut > 0 && r.DurationMS > 0 {
			a.durationMS += r.DurationMS
		}
		if r.TTFTMs.IsPositive() {
			a.ttft = append(a.ttft, r.TTFTMs)
		}
	}
	out := make([]guaranteeWindowEval, 0, len(agg))
	for _, a := range agg {
		if a.tokensOut < guaranteeActiveTrafficTokens {
			continue // idle/low-traffic window: no credit, no row
		}
		tier := guaranteeDecodeTier(a.tokensOut, a.durationMS, minDecode)
		if len(a.ttft) > 0 {
			if t := guaranteeTTFTTier(p95NearestRank(a.ttft), maxTTFT); t > tier {
				tier = t
			}
		}
		if tier <= 0 {
			continue // healthy window: no credit, no row
		}
		ev := guaranteeWindowEval{
			WindowStart: a.start, WindowEnd: a.end,
			TokensOut: a.tokensOut, TierPercent: tier,
			durationMS: a.durationMS,
		}
		if len(a.ttft) > 0 {
			ev.ttftP95 = p95NearestRank(a.ttft)
			ev.hasTTFT = true
		}
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].WindowStart.Before(out[j].WindowStart) })
	return out, nil
}

// guaranteeWindowEnd is the most recent COMPLETED aligned window end at
// now: floor(now / W) * W (exact integer epoch-second arithmetic). A window
// ending exactly at now is completed (IMPLEMENTATION.md §6.14).
func guaranteeWindowEnd(now time.Time, windowMinutes int) time.Time {
	w := int64(windowMinutes) * 60
	epoch := now.Unix()
	return time.Unix((epoch/w)*w, 0).UTC()
}

// p95NearestRank is the nearest-rank 95th percentile: sort ascending and
// take the value at rank ceil(0.95 × n) (1-based) — exact integer rank
// arithmetic, no float interpolation (IMPLEMENTATION.md §6.14).
func p95NearestRank(values []decimal.Decimal) decimal.Decimal {
	sorted := make([]decimal.Decimal, len(values))
	copy(sorted, values)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].LessThan(sorted[j]) })
	rank := (95*len(sorted) + 99) / 100 // ceil(95n/100)
	return sorted[rank-1]
}

// guaranteeDecodeTier applies the signed decode-shortfall tiers to the
// exact observed decode rate tokens_out×1000/duration_ms against the floor
// (IMPLEMENTATION.md §6.14): shortfall = max(0, (1 - observed/min) × 100);
// any shortfall > 0 -> 10, >= 10 -> 25, >= 20 -> 50. All comparisons are
// exact rationals. An unmeasured decode rate (duration_ms <= 0) earns no
// decode tier (DECISIONS B2-07).
func guaranteeDecodeTier(tokensOut, durationMS int64, minDecode decimal.Decimal) int {
	if tokensOut <= 0 || durationMS <= 0 || !minDecode.IsPositive() {
		return 0
	}
	observed := new(big.Rat).SetFrac(
		new(big.Int).Mul(big.NewInt(tokensOut), big.NewInt(1000)),
		big.NewInt(durationMS))
	minimum := new(big.Rat).Set(minDecode.Rat())
	shortfall := new(big.Rat).Sub(new(big.Rat).SetInt64(1), new(big.Rat).Quo(observed, minimum))
	if shortfall.Sign() <= 0 {
		return 0
	}
	if shortfall.Cmp(new(big.Rat).SetFrac64(20, 100)) >= 0 {
		return 50
	}
	if shortfall.Cmp(new(big.Rat).SetFrac64(10, 100)) >= 0 {
		return 25
	}
	return 10
}

// guaranteeTTFTTier applies the signed ttft tiers to the exact observed
// (p95) value against the floor (IMPLEMENTATION.md §6.14): ratio > 1.1 ->
// 25, > 1.25 -> 50 — STRICT thresholds, compared by exact cross-
// multiplication (no float division).
func guaranteeTTFTTier(observed, maxTTFT decimal.Decimal) int {
	if !observed.IsPositive() || !maxTTFT.IsPositive() {
		return 0
	}
	if observed.Mul(decimal.NewFromInt(4)).GreaterThan(maxTTFT.Mul(decimal.NewFromInt(5))) {
		return 50
	}
	if observed.Mul(decimal.NewFromInt(10)).GreaterThan(maxTTFT.Mul(decimal.NewFromInt(11))) {
		return 25
	}
	return 0
}

// guaranteeWindowFee is the window's pro-rata share of the signed plan
// price, rounded half-away-from-zero to minor units (IMPLEMENTATION.md
// §6.14: window_fee = price × window_minutes / (valid_days × 1440)).
func guaranteeWindowFee(price money.Amount, windowMinutes, validDays int) (money.Amount, error) {
	if windowMinutes < 1 || validDays < 1 {
		return money.Amount{}, fmt.Errorf("%w: window_minutes %d / valid_days %d", ErrInvalidInput, windowMinutes, validDays)
	}
	if price.IsNegative() {
		return money.Amount{}, fmt.Errorf("%w: plan price must not be negative", ErrInvalidInput)
	}
	numerator := price.Decimal().Mul(decimal.NewFromInt(int64(windowMinutes)))
	denominator := decimal.NewFromInt(int64(validDays) * 1440)
	return roundRatDivision(numerator, denominator, price.Currency())
}

// guaranteeCreditAmount is the tiered credit on the (already minor-unit
// rounded) window fee, rounded half-away-from-zero to minor units
// (IMPLEMENTATION.md §6.14: credit = window_fee × tier / 100).
func guaranteeCreditAmount(fee money.Amount, tierPercent int) (money.Amount, error) {
	if tierPercent < 0 || tierPercent > 50 {
		return money.Amount{}, fmt.Errorf("%w: tier percent %d out of range 0..50", ErrInvalidInput, tierPercent)
	}
	numerator := fee.Decimal().Mul(decimal.NewFromInt(int64(tierPercent)))
	return roundRatDivision(numerator, decimal.NewFromInt(100), fee.Currency())
}

// applyPlanGuaranteeCredit credits one breached window inside a single
// transaction (see the package doc for the lock order and claim order).
// Every failure rolls the whole transaction back — no credit row without
// the money, no money without the claim.
func (s *Service) applyPlanGuaranteeCredit(ctx context.Context, cand db.ListGuaranteeCandidatePlansRow, ev guaranteeWindowEval, now time.Time) (PlanGuaranteeResult, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return PlanGuaranteeResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	// Contract-first lock prefix (DECISIONS B2-05): contracts row, then
	// plan_quotas, then wallet, then agent — the same order the plan ingest
	// and expiry paths use. The guarantee tx takes NO endpoint_keys /
	// token_sessions locks, so it can never cycle with the session or
	// pool-key paths (they lock the wallet-free prefix first).
	contractRow, err := q.GetTokenContractForUpdate(ctx, cand.ContractID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PlanGuaranteeResult{}, ErrContractNotFound
		}
		return PlanGuaranteeResult{}, err
	}
	quota, err := q.GetPlanQuotasForUpdate(ctx, contractRow.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PlanGuaranteeResult{}, fmt.Errorf("%w: signed plan has no plan_quotas row", ErrContractInvalid)
		}
		return PlanGuaranteeResult{}, err
	}
	// Re-check the candidate predicate under the plan_quotas row lock: a
	// plan settled or expired since the lock-free scan is an idempotent
	// skip, and the window must still sit fully inside the locked
	// lifetime.
	purchasedAt := billingTimeFrom(quota.PurchasedAt)
	validUntil := billingTimeFrom(quota.ValidUntil)
	if quota.RefundedAt.Valid || !validUntil.After(now) ||
		ev.WindowStart.Before(purchasedAt) || !ev.WindowEnd.After(purchasedAt) || ev.WindowEnd.After(validUntil) {
		return PlanGuaranteeResult{}, ErrPlanGuaranteeNotActive
	}
	walletRow, err := q.GetWalletByIDForUpdate(ctx, contractRow.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PlanGuaranteeResult{}, ErrWalletNotFound
		}
		return PlanGuaranteeResult{}, err
	}
	agentRow, err := q.GetLeaseAgentContextForUpdate(ctx, contractRow.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PlanGuaranteeResult{}, ErrAgentNotFound
		}
		return PlanGuaranteeResult{}, err
	}
	// Re-verify the stored contract exactly as the ingest and expiry paths
	// (JCS body hash constant-time, both signatures, platform signer
	// fail-closed). A tampered or corrupt plan never earns a credit.
	c, err := s.verifyStoredPlanContract(ctx, q, contractRow, walletRow, agentRow)
	if err != nil {
		return PlanGuaranteeResult{}, err
	}
	// Drift guards (mirror the B2-06 settle checks): the stored row must
	// agree with the signed body, or the credit math would run on
	// tampered numbers — fail closed BEFORE any money movement.
	if quota.Currency != walletRow.Currency {
		return PlanGuaranteeResult{}, fmt.Errorf("%w: plan currency %q drifted from wallet currency %q",
			ErrContractInvalid, quota.Currency, walletRow.Currency)
	}
	storedPrice, err := money.Parse(quota.Price, walletRow.Currency)
	if err != nil {
		return PlanGuaranteeResult{}, fmt.Errorf("%w: stored plan price %q: %v", ErrContractInvalid, quota.Price, err)
	}
	if cmp, err := storedPrice.Cmp(c.Plan.Price); err != nil {
		return PlanGuaranteeResult{}, err
	} else if cmp != 0 {
		return PlanGuaranteeResult{}, fmt.Errorf("%w: stored plan price %s drifted from signed price %s",
			ErrContractInvalid, storedPrice.ValueString(), c.Plan.Price.ValueString())
	}
	g := c.Plan.ThroughputGuarantee
	if w := int(quota.GuaranteeWindowMinutes); w != g.WindowMinutes {
		return PlanGuaranteeResult{}, fmt.Errorf("%w: guarantee window minutes %d drifted from signed %d",
			ErrContractInvalid, w, g.WindowMinutes)
	}
	storedMin, err := decimal.NewFromString(quota.GuaranteeMinDecodeTokS)
	if err != nil || !storedMin.Equal(g.MinDecodeTokS.Decimal()) {
		return PlanGuaranteeResult{}, fmt.Errorf("%w: stored guarantee_min_decode_tok_s %s drifted from signed %s",
			ErrContractInvalid, quota.GuaranteeMinDecodeTokS, g.MinDecodeTokS.String())
	}
	storedMax, err := decimal.NewFromString(quota.GuaranteeMaxTtftMs)
	if err != nil || !storedMax.Equal(g.MaxTTFTMs.Decimal()) {
		return PlanGuaranteeResult{}, fmt.Errorf("%w: stored guarantee_max_ttft_ms %s drifted from signed %s",
			ErrContractInvalid, quota.GuaranteeMaxTtftMs, g.MaxTTFTMs.String())
	}
	// The signed valid_days must equal the stored lifetime (purchase ->
	// valid_until in exact days); the fee math uses the signed value.
	validDays := c.Plan.ValidDays
	if validDays < 1 || !validUntil.Equal(purchasedAt.Add(time.Duration(validDays)*24*time.Hour)) {
		return PlanGuaranteeResult{}, fmt.Errorf("%w: stored lifetime %s..%s drifted from signed valid_days %d",
			ErrContractInvalid, purchasedAt.Format(time.RFC3339), validUntil.Format(time.RFC3339), validDays)
	}

	// Re-derive the window under the lock: the rows can only gain ingested
	// batches after the lock-free scan, and the credit must reflect the
	// locked state (a window whose metrics improved no longer credits; a
	// window the scan missed for being under threshold now that a late
	// batch landed does).
	rows, err := q.GetGuaranteeWindowSamples(ctx, db.GetGuaranteeWindowSamplesParams{
		ContractID:  pgtype.Text{String: contractRow.ID, Valid: true},
		WindowEnd:   ts(ev.WindowStart), // row window_end > window start
		WindowStart: ts(ev.WindowEnd),   // row window_start <= window end
	})
	if err != nil {
		return PlanGuaranteeResult{}, err
	}
	samples, err := parseGuaranteeRows(rows)
	if err != nil {
		return PlanGuaranteeResult{}, err
	}
	// Only THIS window can survive the containment + latestEnd filters
	// above (the previous window's rows are excluded by window_end >
	// WindowStart, later ones by latestEnd = WindowEnd). A row that
	// violates the measurement invariants fails the evaluation closed:
	// the transaction rolls back and the plan is left uncredited (the
	// error is reported by the caller, B2-08).
	nevals, err := guaranteeWindowEvals(samples, purchasedAt, ev.WindowEnd, g.WindowMinutes, g.MinDecodeTokS.Decimal(), g.MaxTTFTMs.Decimal())
	if err != nil {
		return PlanGuaranteeResult{}, err
	}
	locked := guaranteeWindowEval{}
	found := false
	for _, e := range nevals {
		if e.WindowStart.Equal(ev.WindowStart) && e.WindowEnd.Equal(ev.WindowEnd) {
			locked, found = e, true
			break
		}
	}
	if !found || locked.TierPercent <= 0 {
		// No breach under the locked rows (a late batch improved the
		// metrics, or the scan pre-filter raced an ingest): no-op, no
		// credit row. The deferred rollback releases the row locks.
		return PlanGuaranteeResult{ContractID: contractRow.ID, Credited: false}, nil
	}
	ev = locked

	fee, err := guaranteeWindowFee(c.Plan.Price, g.WindowMinutes, validDays)
	if err != nil {
		return PlanGuaranteeResult{}, fmt.Errorf("%w: window fee: %v", ErrContractInvalid, err)
	}
	credit, err := guaranteeCreditAmount(fee, ev.TierPercent)
	if err != nil {
		return PlanGuaranteeResult{}, fmt.Errorf("%w: credit amount: %v", ErrContractInvalid, err)
	}

	// Ledger anchor FIRST (its seq is stored in the credit row and the
	// charge row); a losing race rolls this back with the whole tx.
	body, err := json.Marshal(struct {
		ContractID         string       `json:"contract_id"`
		WindowStart        time.Time    `json:"window_start"`
		WindowEnd          time.Time    `json:"window_end"`
		ObservedDecodeTokS *string      `json:"observed_decode_tok_s"`
		ObservedTtftMs     *string      `json:"observed_ttft_ms"`
		Tier               int          `json:"tier"`
		Credit             money.Amount `json:"credit"`
	}{
		ContractID:  contractRow.ID,
		WindowStart: ev.WindowStart.UTC(), WindowEnd: ev.WindowEnd.UTC(),
		ObservedDecodeTokS: nullableStringPtr(ev.observedDecodeTokS()),
		ObservedTtftMs:     nullableStringPtr(ev.observedTTFTMs()),
		Tier:               ev.TierPercent, Credit: credit,
	})
	if err != nil {
		return PlanGuaranteeResult{}, err
	}
	entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
		RegionID: contractRow.RegionID, Kind: LedgerPlanGuaranteeCredit, RefID: contractRow.ID,
		Body: body, CreatedAt: now,
	})
	if err != nil {
		return PlanGuaranteeResult{}, err
	}
	// CLAIM the window: the PK-deduped insert is the one-shot idempotency
	// and concurrency detector — a miss means a racing worker already
	// credited the window; roll back and move no money.
	setRows, err := q.InsertPlanGuaranteeCredit(ctx, db.InsertPlanGuaranteeCreditParams{
		ContractID:         contractRow.ID,
		WindowStart:        ts(ev.WindowStart),
		WindowEnd:          ts(ev.WindowEnd),
		ObservedDecodeTokS: billingNullableText(ev.observedDecodeTokS()),
		ObservedTtftMs:     billingNullableText(ev.observedTTFTMs()),
		TokensOut:          ev.TokensOut,
		TierPercent:        strconv.Itoa(ev.TierPercent),
		CreditAmount:       credit.ValueString(),
		Currency:           walletRow.Currency,
		LedgerSeq:          entry.Seq,
		CreatedAt:          ts(now),
	})
	if err != nil {
		return PlanGuaranteeResult{}, err
	}
	if setRows != 1 {
		return PlanGuaranteeResult{}, ErrPlanGuaranteeCredited
	}

	var chargeID string
	if credit.IsPositive() {
		// Wallet credit: the credit never counts against the monthly cap
		// (kind 'credit' stays out of the cap union — AUDIT-M2, SI-32).
		if _, err := q.CreditWalletBalance(ctx, db.CreditWalletBalanceParams{
			ID: walletRow.ID, Amount: credit.ValueString(),
		}); err != nil {
			return PlanGuaranteeResult{}, err
		}
		chargeID, err = newBillingID("ch", now)
		if err != nil {
			return PlanGuaranteeResult{}, err
		}
		// The credit charge window is the guarantee window itself: the
		// money is for that window of the plan's service.
		if err := q.InsertCharge(ctx, db.InsertChargeParams{
			ID: chargeID, LeaseID: pgtype.Text{}, ContractID: billingNullableText(contractRow.ID), Kind: chargeKindGuaranteeCredit,
			Currency: walletRow.Currency, WindowStart: ts(ev.WindowStart), WindowEnd: ts(ev.WindowEnd),
			LedgerSeq: entry.Seq, Amount: credit.ValueString(),
		}); err != nil {
			return PlanGuaranteeResult{}, err
		}
	}

	// plan.guarantee_credit event (server-built payload — hard rule 7: no
	// agent-supplied text). The PK claim above admitted THIS transaction as
	// the sole creditor of the window, so the event is once-only.
	payload, err := json.Marshal(struct {
		ContractID         string       `json:"contract_id"`
		WindowStart        time.Time    `json:"window_start"`
		WindowEnd          time.Time    `json:"window_end"`
		TokensOut          int64        `json:"tokens_out"`
		ObservedDecodeTokS string       `json:"observed_decode_tok_s,omitempty"`
		ObservedTtftMs     string       `json:"observed_ttft_ms,omitempty"`
		TierPercent        int          `json:"tier_percent"`
		Credit             money.Amount `json:"credit"`
		Currency           string       `json:"currency"`
		ChargeID           string       `json:"charge_id,omitempty"`
	}{
		ContractID:  contractRow.ID,
		WindowStart: ev.WindowStart.UTC(), WindowEnd: ev.WindowEnd.UTC(),
		TokensOut:          ev.TokensOut,
		ObservedDecodeTokS: ev.observedDecodeTokS(), ObservedTtftMs: ev.observedTTFTMs(),
		TierPercent: ev.TierPercent, Credit: credit, Currency: walletRow.Currency,
		ChargeID: chargeID,
	})
	if err != nil {
		return PlanGuaranteeResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID: walletRow.ID, AgentID: billingNullableText(contractRow.AgentID),
		Type: EventPlanGuaranteeCredit, Payload: payload, CreatedAt: ts(now),
	}); err != nil {
		return PlanGuaranteeResult{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      billingNullableText(contractRow.AgentID),
		UserID:       billingNullableText(walletRow.UserID),
		Action:       LedgerPlanGuaranteeCredit,
		ParamsDigest: entry.Hash[:],
		Result:       billingNullableText(chargeID),
		LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
		CreatedAt:    ts(now),
	}); err != nil {
		return PlanGuaranteeResult{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return PlanGuaranteeResult{}, err
	}
	return PlanGuaranteeResult{
		ContractID:  contractRow.ID,
		WindowStart: ev.WindowStart.UTC(), WindowEnd: ev.WindowEnd.UTC(),
		TierPercent: ev.TierPercent, Credit: credit, Currency: walletRow.Currency,
		ChargeID: chargeID, LedgerSeq: entry.Seq, Credited: true,
	}, nil
}

// nullableStringPtr returns a *string for JSON fields that are null (not
// omitted) when the metric was unmeasured.
func nullableStringPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
