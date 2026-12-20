package billing

// Plan pro-rata refund math (B2-06, IMPLEMENTATION.md §6.14, DESIGN.md
// §4.1): exact decimal arithmetic for the plan.expire worker's refund of a
// plan's unused weighted quota. Money is exact decimal end to end (SI-1:
// no binary floating point anywhere in this package); the quotient is
// evaluated in exact rationals, and the single rounding is
// half-away-from-zero to the currency's minor units.

import (
	"fmt"
	"math/big"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
)

// oneMillionTokens is the per-1M token bucket the catalog prices against.
var oneMillionTokens = decimal.NewFromInt(1_000_000)

// RoundToMinorUnits rounds an exact decimal amount half-away-from-zero to
// its currency's minor-unit scale (2 places for CNY/USD, 0 for JPY, ...).
// It is the shared rounding helper for the plan money paths (B2-06 expiry
// refund, B2-07 guarantee credits): one rounding rule across the package,
// never an ad-hoc float round.
func RoundToMinorUnits(a money.Amount) (money.Amount, error) {
	places, err := a.Currency().Decimals()
	if err != nil {
		return money.Amount{}, err
	}
	return a.Round(places)
}

// PlanRefund computes the pro-rata refund of a plan's remaining weighted
// quota at expiry (DESIGN.md §4.1):
//
//	remaining_weighted = rem_in/1M * per_in + rem_out/1M * per_out + rem_cache/1M * per_cache
//	total_weighted     = total_in/1M * per_in + total_out/1M * per_out + total_cache/1M * per_cache
//	refund             = price * remaining_weighted / total_weighted
//	                     (rounded half-away-from-zero to the currency's minor units)
//
// perIn/perOut/perCache are the per-1M prices pinned into the signed
// contract's usage.price_ref and price is the signed plan price (the exact
// sum of the total quotas at those prices, computed at purchase). The
// caller relies on these semantics:
//   - remaining == 0 in every bucket → 0 (a zero-amount settlement);
//   - the refund is capped at price (quota drift can never over-refund);
//   - total_weighted == 0 → error (a zero-priced plan is data drift,
//     never a silent free settlement);
//   - any negative counter or a cross-currency price → error.
func PlanRefund(price, perIn, perOut, perCache money.Amount,
	remIn, remOut, remCache, totalIn, totalOut, totalCache int64) (money.Amount, error) {
	for _, bucket := range []struct {
		name  string
		rem   int64
		total int64
	}{
		{"in", remIn, totalIn},
		{"out", remOut, totalOut},
		{"cache", remCache, totalCache},
	} {
		if bucket.rem < 0 {
			return money.Amount{}, fmt.Errorf("%w: remaining %s quota must not be negative", ErrInvalidInput, bucket.name)
		}
		if bucket.total < 0 {
			return money.Amount{}, fmt.Errorf("%w: total %s quota must not be negative", ErrInvalidInput, bucket.name)
		}
	}
	for _, term := range []struct {
		name string
		a    money.Amount
	}{
		{"per_1m_in", perIn},
		{"per_1m_out", perOut},
		{"per_1m_cache", perCache},
	} {
		if err := term.a.CheckCurrency(price.Currency()); err != nil {
			return money.Amount{}, fmt.Errorf("%w: %s price: %v", ErrInvalidInput, term.name, err)
		}
	}
	if price.IsNegative() {
		return money.Amount{}, fmt.Errorf("%w: plan price must not be negative", ErrInvalidInput)
	}

	// Exact weighted sums: quota/10^6 is an exact decimal division (an
	// integer with at most 12 significant digits divided by 10^6 keeps its
	// significant digits — inside shopspring's 16-digit exact range), and
	// Mul/Add are exact, so the sums carry full precision (SI-1: no float).
	weighted := func(quotaIn, quotaOut, quotaCache int64) decimal.Decimal {
		sum := decimal.Zero
		for _, term := range []struct {
			tokens int64
			per1m  money.Amount
		}{
			{quotaIn, perIn},
			{quotaOut, perOut},
			{quotaCache, perCache},
		} {
			if term.tokens == 0 {
				continue
			}
			sum = sum.Add(term.per1m.Decimal().Mul(decimal.NewFromInt(term.tokens).Div(oneMillionTokens)))
		}
		return sum
	}
	total := weighted(totalIn, totalOut, totalCache)
	if !total.IsPositive() {
		return money.Amount{}, fmt.Errorf("%w: total weighted quota is zero; a zero-priced plan cannot be settled", ErrInvalidInput)
	}
	remaining := weighted(remIn, remOut, remCache)
	if remaining.IsZero() {
		zero, err := money.Zero(price.Currency())
		if err != nil {
			return money.Amount{}, err
		}
		return zero, nil
	}
	refund, err := roundRatDivision(price.Decimal().Mul(remaining), total, price.Currency())
	if err != nil {
		return money.Amount{}, fmt.Errorf("%w: refund division: %v", ErrInvalidInput, err)
	}
	// Drift guard: the refund can never exceed the signed price, whatever
	// the stored counters say (remaining above the total over-refunds by
	// construction — the cap is the backstop).
	if cmp, err := refund.Cmp(price); err != nil {
		return money.Amount{}, err
	} else if cmp > 0 {
		refund = price
	}
	return refund, nil
}

// roundRatDivision divides numerator by denominator with EXACT rational
// arithmetic and rounds the quotient half-away-from-zero to the currency's
// minor-unit scale, returning a money.Amount.
//
// shopspring's decimal.Div is bounded by its 16-significant-digit global
// precision, which cannot round correctly at the numeric(20,6) scale this
// platform stores money at: 14 integer digits need a working precision well
// above 16 to guarantee a 5×10^-3 relative error bound for the final
// minor-unit rounding. The quotient is therefore evaluated in math/big
// rationals — exact for any magnitude — and the single rounding happens
// here, once, to minor units (SI-1).
func roundRatDivision(numerator, denominator decimal.Decimal, cur money.Currency) (money.Amount, error) {
	if !denominator.IsPositive() {
		return money.Amount{}, fmt.Errorf("%w: denominator must be positive", ErrInvalidInput)
	}
	if numerator.IsNegative() {
		return money.Amount{}, fmt.Errorf("%w: numerator must not be negative", ErrInvalidInput)
	}
	places, err := cur.Decimals()
	if err != nil {
		return money.Amount{}, err
	}
	// Lift both sides to exact rationals (a decimal value is unscaled /
	// 10^-exponent; Rat() is exact for any magnitude and sign of the
	// exponent, e.g. 7E-6 = 7/10^6).
	scaled := new(big.Rat).Quo(numerator.Rat(), denominator.Rat())
	a, b := scaled.Num(), scaled.Denom()
	// round_half_away_from_zero(q × 10^places) for q >= 0 is
	// floor((2×a×10^places + b) / (2×b)) — exact integer arithmetic.
	pow := tenTo(places)
	t := new(big.Int).Mul(a, pow)
	t.Mul(t, big.NewInt(2))
	t.Add(t, b)
	t.Div(t, new(big.Int).Mul(b, big.NewInt(2)))
	amount, err := money.FromDecimal(decimal.NewFromBigInt(t, -places), cur)
	if err != nil {
		return money.Amount{}, err
	}
	return amount, nil
}

// tenTo returns 10^e as a *big.Int (e >= 0).
func tenTo(e int32) *big.Int {
	if e <= 0 {
		return big.NewInt(1)
	}
	return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(e)), nil)
}
