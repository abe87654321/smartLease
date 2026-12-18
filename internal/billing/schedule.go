package billing

import (
	"fmt"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
)

// ChargeLine is one computed hourly rental charge. Windows are elapsed UTC
// hours anchored at the lease period start; LocalHour is the hour of
// WindowStart in the region's timezone and selects the TOU multiplier.
type ChargeLine struct {
	WindowStart time.Time
	WindowEnd   time.Time
	LocalHour   int
	Multiplier  decimal.Decimal
	Amount      money.Amount
}

// ComputeInput is the pure input for ComputeHourlyCharges.
type ComputeInput struct {
	PeriodStart      time.Time
	PeriodEnd        time.Time
	Now              time.Time
	Location         *time.Location
	ListRatePerDay   money.Amount
	Schedule         *pricing.TOUSchedule // nil = TOU disabled (multiplier 1)
	MinBillableHours int                  // 0 = no minimum (hourly ticks); >0 = cancel settlement
}

// HourlyCharge computes list_rate_per_day / 24 * multiplier rounded to the
// currency's minor units (IMPLEMENTATION.md §6.6, DESIGN.md §4.3).
func HourlyCharge(listRate money.Amount, multiplier decimal.Decimal) (money.Amount, error) {
	if !listRate.Valid() || !listRate.IsPositive() {
		return money.Amount{}, fmt.Errorf("%w: list rate must be a positive valid amount", ErrInvalidInput)
	}
	if !multiplier.IsPositive() || multiplier.GreaterThan(decimal.NewFromInt(1)) {
		return money.Amount{}, fmt.Errorf("%w: TOU multiplier %s must be in (0,1]", ErrInvalidInput, multiplier)
	}
	places, err := listRate.Currency().Decimals()
	if err != nil {
		return money.Amount{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	value := listRate.Decimal().
		Mul(multiplier).
		Div(decimal.NewFromInt(24)).
		Round(places)
	return money.FromDecimal(value, listRate.Currency())
}

// ComputeHourlyCharges returns the completed elapsed-hour windows in
// [PeriodStart, PeriodEnd) whose end is at or before Now. Each window is one
// real hour, so DST days produce 23 or 25 windows; the TOU multiplier is
// selected by the local hour of the window start (repeated fall-back hours
// use the same local-hour multiplier). When MinBillableHours > 0, at least
// that many windows from PeriodStart are returned (cancel minimum).
func ComputeHourlyCharges(in ComputeInput) ([]ChargeLine, error) {
	if in.PeriodStart.IsZero() || in.PeriodEnd.IsZero() {
		return nil, fmt.Errorf("%w: period start and end are required", ErrInvalidInput)
	}
	if !in.PeriodEnd.After(in.PeriodStart) {
		return nil, fmt.Errorf("%w: period end must be after start", ErrInvalidInput)
	}
	if in.Now.IsZero() {
		return nil, fmt.Errorf("%w: now is required", ErrInvalidInput)
	}
	if in.Location == nil {
		return nil, fmt.Errorf("%w: location is required", ErrInvalidInput)
	}
	if !in.ListRatePerDay.Valid() || !in.ListRatePerDay.IsPositive() {
		return nil, fmt.Errorf("%w: list rate must be a positive valid amount", ErrInvalidInput)
	}
	if in.MinBillableHours < 0 {
		return nil, fmt.Errorf("%w: min billable hours must not be negative", ErrInvalidInput)
	}

	cutoff := in.Now
	if cutoff.After(in.PeriodEnd) {
		cutoff = in.PeriodEnd
	}
	makeLine := func(windowStart time.Time) (ChargeLine, error) {
		windowEnd := windowStart.Add(time.Hour)
		localHour := windowStart.In(in.Location).Hour()
		multiplier := decimal.NewFromInt(1)
		if in.Schedule != nil {
			multiplier = in.Schedule.Hours[localHour]
		}
		amount, err := HourlyCharge(in.ListRatePerDay, multiplier)
		if err != nil {
			return ChargeLine{}, err
		}
		return ChargeLine{
			WindowStart: windowStart.UTC(),
			WindowEnd:   windowEnd.UTC(),
			LocalHour:   localHour,
			Multiplier:  multiplier,
			Amount:      amount,
		}, nil
	}

	lines := make([]ChargeLine, 0)
	for n := 0; ; n++ {
		windowStart := in.PeriodStart.Add(time.Duration(n) * time.Hour)
		windowEnd := windowStart.Add(time.Hour)
		if windowEnd.After(in.PeriodEnd) || windowEnd.After(cutoff) {
			break
		}
		line, err := makeLine(windowStart)
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
	}
	if in.MinBillableHours > 0 && len(lines) < in.MinBillableHours {
		for len(lines) < in.MinBillableHours {
			n := len(lines)
			windowStart := in.PeriodStart.Add(time.Duration(n) * time.Hour)
			windowEnd := windowStart.Add(time.Hour)
			if windowEnd.After(in.PeriodEnd) {
				return nil, fmt.Errorf("%w: lease period is shorter than minimum billable hours", ErrInvalidInput)
			}
			line, err := makeLine(windowStart)
			if err != nil {
				return nil, err
			}
			lines = append(lines, line)
		}
	}
	return lines, nil
}
