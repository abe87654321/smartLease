package billing

import (
	"fmt"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
)

const (
	// UsageCapDaily is the per-lease local-day usage cap key
	// (policy.caps.usage_per_lease_per_day_max).
	UsageCapDaily = "usage_daily"
	// UsageCapMonthly is the per-agent local-month spend cap key
	// (policy.caps.spend_per_month_max, rental + usage).
	UsageCapMonthly = "monthly_spend"

	// CapWarningPercent is the warning threshold (80% of a cap).
	CapWarningPercent = 80
	// CapReachedPercent is the throttle threshold (100% of a cap).
	CapReachedPercent = 100

	maxUsageBatchesPerRun = 1000
)

// UsageIngestResult reports the outcome of pricing and charging one metered
// usage batch. Exactly one of LeaseID / ContractID is set: lease batches
// carry LeaseID, flow contract batches carry ContractID (B1-08).
type UsageIngestResult struct {
	NodeID      string
	BatchID     string
	LeaseID     string
	ContractID  string
	TokensIn    int64
	TokensOut   int64
	TokensCache int64
	Currency    string
	Priced      money.Amount
	Charged     money.Amount
	Absorbed    money.Amount
	ChargeID    string
	LedgerSeq   int64
	Throttled   bool
	Events      []string
	// PlanSettled is true when a plan batch was absorbed as prepaid tail
	// usage because its plan was already settled by the plan.expire worker
	// at ingest time (quota.RefundedAt set): no quota drawdown, no charge,
	// no ledger entry and no wallet movement — Priced/Charged/Absorbed are
	// all zero and ChargeID is empty (DECISIONS B2-06 fix; the <=60 s
	// metering tail must never be charged or drawn down after the refund).
	PlanSettled bool
}

// DayWindow returns the UTC [start, end) boundaries of now's local calendar
// day in loc. Usage caps reset at local day start.
func DayWindow(now time.Time, loc *time.Location) (time.Time, time.Time) {
	if loc == nil {
		loc = time.UTC
	}
	local := now.In(loc)
	start := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc)
	end := start.AddDate(0, 0, 1)
	return start.UTC(), end.UTC()
}

// ComputeUsageCharge prices a usage batch using exact decimal arithmetic. The
// charge is (non-cached input × per_1m_in + cached input × per_1m_cache +
// output × per_1m_out) / 1,000,000, rounded half-away-from-zero to the
// currency's minor units. tokens_cache is capped at tokens_in so malformed
// batches cannot undercharge input tokens or produce negative amounts.
func ComputeUsageCharge(price pricing.UsagePrice, tokensIn, tokensOut, tokensCache int64) (money.Amount, error) {
	if tokensIn < 0 || tokensOut < 0 || tokensCache < 0 {
		return money.Amount{}, fmt.Errorf("%w: token counts must not be negative", ErrInvalidInput)
	}
	for name, amount := range map[string]money.Amount{
		"per_1m_in": price.Per1MIn, "per_1m_out": price.Per1MOut, "per_1m_cache": price.Per1MCache,
	} {
		if !amount.Valid() || amount.IsNegative() {
			return money.Amount{}, fmt.Errorf("%w: usage price %s is invalid", ErrInvalidInput, name)
		}
	}
	currency := price.Per1MIn.Currency()
	for name, amount := range map[string]money.Amount{
		"per_1m_out": price.Per1MOut, "per_1m_cache": price.Per1MCache,
	} {
		if amount.Currency() != currency {
			return money.Amount{}, fmt.Errorf("%w: usage price %s currency mismatch", ErrInvalidInput, name)
		}
	}
	cached := tokensCache
	if cached > tokensIn {
		cached = tokensIn
	}
	nonCached := tokensIn - cached

	total := decimal.Zero
	total = total.Add(price.Per1MIn.Decimal().Mul(decimal.NewFromInt(nonCached)))
	total = total.Add(price.Per1MCache.Decimal().Mul(decimal.NewFromInt(cached)))
	total = total.Add(price.Per1MOut.Decimal().Mul(decimal.NewFromInt(tokensOut)))
	total = total.Div(decimal.NewFromInt(1_000_000))
	places, err := currency.Decimals()
	if err != nil {
		return money.Amount{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	rounded := total.Round(places)
	amount, err := money.Parse(rounded.StringFixed(places), string(currency))
	if err != nil {
		return money.Amount{}, fmt.Errorf("%w: usage charge: %v", ErrInvalidInput, err)
	}
	return amount, nil
}

// EvaluateUsageCap reports whether used has reached the warning (80%) or
// reached (100%) threshold for cap. A zero cap means no usage is allowed and
// is immediately reached (with no warning threshold). Both amounts must share
// a currency and be non-negative.
func EvaluateUsageCap(cap, used money.Amount) (warned, reached bool, err error) {
	if !cap.Valid() || !used.Valid() {
		return false, false, fmt.Errorf("%w: cap and used must be valid amounts", ErrInvalidInput)
	}
	if cap.IsNegative() || used.IsNegative() {
		return false, false, fmt.Errorf("%w: cap and used must not be negative", ErrInvalidInput)
	}
	if _, err := cap.Cmp(used); err != nil {
		return false, false, err
	}
	if cap.IsZero() {
		return false, true, nil
	}
	if cmp, _ := used.Cmp(cap); cmp >= 0 {
		return true, true, nil
	}
	threshold := cap.Decimal().
		Mul(decimal.NewFromInt(CapWarningPercent)).
		Div(decimal.NewFromInt(100))
	return used.Decimal().Cmp(threshold) >= 0, false, nil
}

func remainingCap(limit, used money.Amount) (money.Amount, error) {
	if _, err := limit.Cmp(used); err != nil {
		return money.Amount{}, err
	}
	zero, err := money.Zero(limit.Currency())
	if err != nil {
		return money.Amount{}, err
	}
	if limit.IsZero() {
		return zero, nil
	}
	if cmp, _ := used.Cmp(limit); cmp >= 0 {
		return zero, nil
	}
	return limit.Sub(used)
}

func minAmount(a, b money.Amount) (money.Amount, error) {
	cmp, err := a.Cmp(b)
	if err != nil {
		return money.Amount{}, err
	}
	if cmp <= 0 {
		return a, nil
	}
	return b, nil
}

// flowChargeSplit bounds a priced flow usage batch by the agent's remaining
// monthly spend cap headroom and the wallet's available balance
// (IMPLEMENTATION.md §6.12): charged = min(priced, monthlyRemaining,
// walletAvailable); absorbed = priced - charged. Overage above either bound
// is absorbed by the platform — the wallet is never charged more than it has
// and never goes negative. All three amounts must share one currency and be
// non-negative.
func flowChargeSplit(priced, monthlyRemaining, walletAvailable money.Amount) (charged, absorbed money.Amount, err error) {
	for name, amount := range map[string]money.Amount{
		"priced": priced, "monthly_remaining": monthlyRemaining, "wallet_available": walletAvailable,
	} {
		if !amount.Valid() {
			return money.Amount{}, money.Amount{}, fmt.Errorf("%w: %s must be a valid amount", ErrInvalidInput, name)
		}
		if amount.IsNegative() {
			return money.Amount{}, money.Amount{}, fmt.Errorf("%w: %s must not be negative", ErrInvalidInput, name)
		}
	}
	currency := priced.Currency()
	if err := monthlyRemaining.CheckCurrency(currency); err != nil {
		return money.Amount{}, money.Amount{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := walletAvailable.CheckCurrency(currency); err != nil {
		return money.Amount{}, money.Amount{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if charged, err = minAmount(priced, monthlyRemaining); err != nil {
		return money.Amount{}, money.Amount{}, err
	}
	if charged, err = minAmount(charged, walletAvailable); err != nil {
		return money.Amount{}, money.Amount{}, err
	}
	if absorbed, err = priced.Sub(charged); err != nil {
		return money.Amount{}, money.Amount{}, err
	}
	return charged, absorbed, nil
}
