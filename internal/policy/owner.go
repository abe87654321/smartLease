package policy

// C4-02 customer account console: the owner changes the five spending /
// renewal fields directly. Everything else in the stored policy (topup,
// notify, confirm_required, renewal details) is copied unchanged.

import (
	"fmt"
	"strings"

	"github.com/ql/compute-lease/internal/money"
)

// OwnerLimitsInput is the owner's raw form input for the five fields.
type OwnerLimitsInput struct {
	SpendPerMonthMax       string
	SpendPerLeaseMax       string
	UsagePerLeasePerDayMax string
	MaxConcurrentLeases    int
	RenewalMode            string
}

// OwnerLimits is normalized/validated owner input (amounts canonical in the
// wallet currency).
type OwnerLimits struct {
	SpendPerMonthMax       string
	SpendPerLeaseMax       string
	UsagePerLeasePerDayMax string
	MaxConcurrentLeases    int
	RenewalMode            string
}

func normalizeLimitAmount(name, raw, currency string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%w: %s is required", ErrInvalidPolicy, name)
	}
	amt, err := money.Parse(raw, currency)
	if err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrInvalidPolicy, name, err)
	}
	if amt.IsNegative() {
		return "", fmt.Errorf("%w: %s must not be negative", ErrInvalidPolicy, name)
	}
	return amt.ValueString(), nil
}

// NormalizeOwnerLimits validates the owner's five fields against the wallet
// currency. Amounts are money.Parse with that currency; empty, negative and
// other-currency syntax are rejected. Renewal mode is off, ask or auto.
func NormalizeOwnerLimits(currency string, in OwnerLimitsInput) (OwnerLimits, error) {
	if _, err := money.ParseCurrency(currency); err != nil {
		return OwnerLimits{}, fmt.Errorf("%w: currency: %v", ErrInvalidPolicy, err)
	}
	month, err := normalizeLimitAmount("spend_per_month_max", in.SpendPerMonthMax, currency)
	if err != nil {
		return OwnerLimits{}, err
	}
	lease, err := normalizeLimitAmount("spend_per_lease_max", in.SpendPerLeaseMax, currency)
	if err != nil {
		return OwnerLimits{}, err
	}
	usage, err := normalizeLimitAmount("usage_per_lease_per_day_max", in.UsagePerLeasePerDayMax, currency)
	if err != nil {
		return OwnerLimits{}, err
	}
	if in.MaxConcurrentLeases < 0 {
		return OwnerLimits{}, fmt.Errorf("%w: max_concurrent_leases must not be negative", ErrInvalidPolicy)
	}
	mode := strings.TrimSpace(in.RenewalMode)
	switch mode {
	case RenewalOff, RenewalAsk, RenewalAuto:
	default:
		return OwnerLimits{}, fmt.Errorf("%w: renewal mode must be off, ask or auto", ErrInvalidPolicy)
	}
	return OwnerLimits{
		SpendPerMonthMax:       month,
		SpendPerLeaseMax:       lease,
		UsagePerLeasePerDayMax: usage,
		MaxConcurrentLeases:    in.MaxConcurrentLeases,
		RenewalMode:            mode,
	}, nil
}

// ApplyOwnerLimits builds the next policy version from the stored policy by
// changing only the five owner fields; every other field is copied verbatim.
func ApplyOwnerLimits(current Policy, limits OwnerLimits) (Policy, error) {
	norm, err := NormalizeOwnerLimits(current.Currency, OwnerLimitsInput(limits))
	if err != nil {
		return Policy{}, err
	}
	proposed := current
	proposed.Caps.SpendPerMonthMax = norm.SpendPerMonthMax
	proposed.Caps.SpendPerLeaseMax = norm.SpendPerLeaseMax
	proposed.Caps.UsagePerLeasePerDayMax = norm.UsagePerLeasePerDayMax
	proposed.Caps.MaxConcurrentLeases = norm.MaxConcurrentLeases
	proposed.Renewal.Mode = norm.RenewalMode
	return ApplyProposal(current, proposed)
}
