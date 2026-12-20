package billing

import (
	"errors"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
)

func sumLineAmounts(t *testing.T, lines []ChargeLine, currency string) string {
	t.Helper()
	total, err := money.Zero(money.Currency(currency))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines {
		total, err = total.Add(line.Amount)
		if err != nil {
			t.Fatal(err)
		}
	}
	return total.ValueString()
}

func countLocalHours(lines []ChargeLine, pred func(int) bool) int {
	n := 0
	for _, line := range lines {
		if pred(line.LocalHour) {
			n++
		}
	}
	return n
}

func TestComputeHourlyChargesGoldenPerRegion(t *testing.T) {
	cat, err := pricing.NewDefaultCatalog()
	if err != nil {
		t.Fatalf("NewDefaultCatalog: %v", err)
	}
	cases := []struct {
		name       string
		regionID   string
		scheduleID string
		currency   string
		rate       string
		valley     string
		flat       string
		peak       string
		total      string
	}{
		{name: "cn-gd", regionID: "cn-gd", scheduleID: "tou-cn-gd-2026", currency: "CNY", rate: "69.00", valley: "1.73", flat: "2.73", peak: "2.88", total: "58.72"},
		{name: "cn-bj", regionID: "cn-bj", scheduleID: "tou-cn-bj-2026", currency: "CNY", rate: "69.00", valley: "1.73", flat: "2.73", peak: "2.88", total: "58.72"},
		{name: "us-east", regionID: "us-east", scheduleID: "tou-us-east-2026", currency: "USD", rate: "19.00", valley: "0.51", flat: "0.71", peak: "0.79", total: "16.08"},
		{name: "us-west", regionID: "us-west", scheduleID: "tou-us-west-2026", currency: "USD", rate: "8.00", valley: "0.22", flat: "0.30", peak: "0.33", total: "6.80"},
		{name: "sg", regionID: "sg", scheduleID: "tou-sg-2026", currency: "SGD", rate: "15.00", valley: "0.44", flat: "0.56", peak: "0.63", total: "13.04"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reg, err := region.DefaultRegistry().Get(tc.regionID)
			if err != nil {
				t.Fatalf("region %q not found: %v", tc.regionID, err)
			}
			loc, err := reg.Location()
			if err != nil {
				t.Fatal(err)
			}
			sched, err := cat.TOUScheduleByID(tc.scheduleID)
			if err != nil {
				t.Fatalf("TOUScheduleByID: %v", err)
			}
			start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
			end := start.AddDate(0, 0, 1)
			if end.Sub(start) != 24*time.Hour {
				t.Fatalf("expected a 24h local day, got %v", end.Sub(start))
			}
			lines, err := ComputeHourlyCharges(ComputeInput{
				PeriodStart:      start,
				PeriodEnd:        end,
				Now:              end,
				Location:         loc,
				ListRatePerDay:   money.MustParse(tc.rate, tc.currency),
				Schedule:         &sched,
				MinBillableHours: 0,
			})
			if err != nil {
				t.Fatalf("ComputeHourlyCharges: %v", err)
			}
			if len(lines) != 24 {
				t.Fatalf("lines = %d, want 24", len(lines))
			}
			for i, line := range lines {
				wantAmount := tc.valley
				if i >= 8 && i < 16 {
					wantAmount = tc.flat
				} else if i >= 16 {
					wantAmount = tc.peak
				}
				if line.LocalHour != i {
					t.Errorf("line %d local hour = %d, want %d", i, line.LocalHour, i)
				}
				if line.Amount.ValueString() != wantAmount {
					t.Errorf("line %d (%02d:00 local) amount = %s, want %s", i, line.LocalHour, line.Amount.ValueString(), wantAmount)
				}
				if !line.WindowStart.Equal(start.Add(time.Duration(i)*time.Hour)) ||
					!line.WindowEnd.Equal(start.Add(time.Duration(i+1)*time.Hour)) {
					t.Errorf("line %d window = %v..%v", i, line.WindowStart, line.WindowEnd)
				}
			}
			if got := sumLineAmounts(t, lines, tc.currency); got != tc.total {
				t.Fatalf("day total = %s, want %s", got, tc.total)
			}
		})
	}
}

func TestComputeHourlyChargesDSTUsEast(t *testing.T) {
	cat := pricing.DefaultCatalog()
	sched, err := cat.TOUScheduleByID("tou-us-east-2026")
	if err != nil {
		t.Fatal(err)
	}
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	rate := money.MustParse("19.00", "USD")

	// Spring forward: 2026-03-08 is a 23-hour local day (02:00 -> 03:00).
	springStart := time.Date(2026, 3, 8, 0, 0, 0, 0, loc)
	springEnd := springStart.AddDate(0, 0, 1)
	if springEnd.Sub(springStart) != 23*time.Hour {
		t.Fatalf("spring forward day duration = %v, want 23h", springEnd.Sub(springStart))
	}
	springLines, err := ComputeHourlyCharges(ComputeInput{
		PeriodStart: springStart, PeriodEnd: springEnd, Now: springEnd,
		Location: loc, ListRatePerDay: rate, Schedule: &sched,
	})
	if err != nil {
		t.Fatalf("spring ComputeHourlyCharges: %v", err)
	}
	if len(springLines) != 23 {
		t.Fatalf("spring lines = %d, want 23", len(springLines))
	}
	wantSpringHours := []int{0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23}
	for i, line := range springLines {
		if line.LocalHour != wantSpringHours[i] {
			t.Errorf("spring line %d local hour = %d, want %d", i, line.LocalHour, wantSpringHours[i])
		}
	}
	if got := countLocalHours(springLines, func(h int) bool { return h < 8 }); got != 7 {
		t.Errorf("spring valley hours = %d, want 7", got)
	}
	if got := sumLineAmounts(t, springLines, "USD"); got != "15.57" {
		t.Fatalf("spring day total = %s, want 15.57", got)
	}

	// Fall back: 2026-11-01 is a 25-hour local day (01:00-02:00 repeats).
	fallStart := time.Date(2026, 11, 1, 0, 0, 0, 0, loc)
	fallEnd := fallStart.AddDate(0, 0, 1)
	if fallEnd.Sub(fallStart) != 25*time.Hour {
		t.Fatalf("fall back day duration = %v, want 25h", fallEnd.Sub(fallStart))
	}
	fallLines, err := ComputeHourlyCharges(ComputeInput{
		PeriodStart: fallStart, PeriodEnd: fallEnd, Now: fallEnd,
		Location: loc, ListRatePerDay: rate, Schedule: &sched,
	})
	if err != nil {
		t.Fatalf("fall ComputeHourlyCharges: %v", err)
	}
	if len(fallLines) != 25 {
		t.Fatalf("fall lines = %d, want 25", len(fallLines))
	}
	wantFallHours := []int{0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23}
	for i, line := range fallLines {
		if line.LocalHour != wantFallHours[i] {
			t.Errorf("fall line %d local hour = %d, want %d", i, line.LocalHour, wantFallHours[i])
		}
	}
	if got := countLocalHours(fallLines, func(h int) bool { return h < 8 }); got != 9 {
		t.Errorf("fall valley hours = %d, want 9", got)
	}
	if got := sumLineAmounts(t, fallLines, "USD"); got != "16.59" {
		t.Fatalf("fall day total = %s, want 16.59", got)
	}
}

func TestComputeHourlyChargesMinimumBillableHours(t *testing.T) {
	cat := pricing.DefaultCatalog()
	sched, err := cat.TOUScheduleByID("tou-cn-gd-2026")
	if err != nil {
		t.Fatal(err)
	}
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	end := start.AddDate(0, 0, 1)
	rate := money.MustParse("69.00", "CNY")

	// Under one completed hour with no minimum: nothing billable yet.
	lines, err := ComputeHourlyCharges(ComputeInput{
		PeriodStart: start, PeriodEnd: end, Now: start.Add(30 * time.Minute),
		Location: loc, ListRatePerDay: rate, Schedule: &sched, MinBillableHours: 0,
	})
	if err != nil {
		t.Fatalf("ComputeHourlyCharges no-min: %v", err)
	}
	if len(lines) != 0 {
		t.Fatalf("no-min lines = %d, want 0", len(lines))
	}

	// On cancel with min_billable_hours=1: one hour at the first hour's TOU rate.
	lines, err = ComputeHourlyCharges(ComputeInput{
		PeriodStart: start, PeriodEnd: end, Now: start.Add(30 * time.Minute),
		Location: loc, ListRatePerDay: rate, Schedule: &sched, MinBillableHours: 1,
	})
	if err != nil {
		t.Fatalf("ComputeHourlyCharges min: %v", err)
	}
	if len(lines) != 1 {
		t.Fatalf("min lines = %d, want 1", len(lines))
	}
	line := lines[0]
	if !line.WindowStart.Equal(start) || !line.WindowEnd.Equal(start.Add(time.Hour)) ||
		line.LocalHour != 0 || line.Amount.ValueString() != "1.73" ||
		!line.Multiplier.Equal(decimal.RequireFromString("0.60")) {
		t.Fatalf("minimum billable line = %+v", line)
	}

	// Two completed hours already exceed the minimum: no extra synthetic hour.
	lines, err = ComputeHourlyCharges(ComputeInput{
		PeriodStart: start, PeriodEnd: end, Now: start.Add(2*time.Hour + 15*time.Minute),
		Location: loc, ListRatePerDay: rate, Schedule: &sched, MinBillableHours: 1,
	})
	if err != nil {
		t.Fatalf("ComputeHourlyCharges 2h: %v", err)
	}
	if len(lines) != 2 || lines[0].Amount.ValueString() != "1.73" || lines[1].Amount.ValueString() != "1.73" {
		t.Fatalf("2h lines = %+v", lines)
	}
}

func TestComputeHourlyChargesTOUDisabledAndValidation(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	end := start.Add(time.Hour)
	rate := money.MustParse("69.00", "CNY")

	// Nil schedule means TOU disabled: list/24 rounded to minor units.
	lines, err := ComputeHourlyCharges(ComputeInput{
		PeriodStart: start, PeriodEnd: end, Now: end, Location: loc,
		ListRatePerDay: rate, Schedule: nil,
	})
	if err != nil {
		t.Fatalf("ComputeHourlyCharges disabled TOU: %v", err)
	}
	if len(lines) != 1 || lines[0].Amount.ValueString() != "2.88" ||
		!lines[0].Multiplier.Equal(decimal.NewFromInt(1)) {
		t.Fatalf("disabled TOU lines = %+v", lines)
	}

	badInputs := []struct {
		name string
		in   ComputeInput
	}{
		{"zero period start", ComputeInput{PeriodEnd: end, Now: end, Location: loc, ListRatePerDay: rate}},
		{"zero period end", ComputeInput{PeriodStart: start, Now: end, Location: loc, ListRatePerDay: rate}},
		{"end before start", ComputeInput{PeriodStart: start, PeriodEnd: start.Add(-time.Hour), Now: end, Location: loc, ListRatePerDay: rate}},
		{"nil location", ComputeInput{PeriodStart: start, PeriodEnd: end, Now: end, ListRatePerDay: rate}},
		{"zero now", ComputeInput{PeriodStart: start, PeriodEnd: end, Location: loc, ListRatePerDay: rate}},
		{"zero rate", ComputeInput{PeriodStart: start, PeriodEnd: end, Now: end, Location: loc, ListRatePerDay: money.MustParse("0", "CNY")}},
		{"negative rate", ComputeInput{PeriodStart: start, PeriodEnd: end, Now: end, Location: loc, ListRatePerDay: money.MustParse("-1", "CNY")}},
		{"invalid rate", ComputeInput{PeriodStart: start, PeriodEnd: end, Now: end, Location: loc}},
		{"negative minimum", ComputeInput{PeriodStart: start, PeriodEnd: end, Now: end, Location: loc, ListRatePerDay: rate, MinBillableHours: -1}},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ComputeHourlyCharges(tc.in); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("error = %v, want ErrInvalidInput", err)
			}
		})
	}
}

func TestHourlyChargeRejectsInvalidMultiplier(t *testing.T) {
	rate := money.MustParse("69.00", "CNY")
	for _, mult := range []decimal.Decimal{
		decimal.Zero,
		decimal.RequireFromString("-0.5"),
		decimal.RequireFromString("1.01"),
	} {
		if _, err := HourlyCharge(rate, mult); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("HourlyCharge(mult=%s) error = %v, want ErrInvalidInput", mult, err)
		}
	}
	if _, err := HourlyCharge(money.Amount{}, decimal.NewFromInt(1)); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("HourlyCharge(invalid amount) error = %v, want ErrInvalidInput", err)
	}
}

// TestHourlyChargeRetentionRateRounding pins the v1.2 C-1 suspended-retention
// arithmetic: the retention rate is passed as a per-DAY rate (like the rental
// list rate) and divided by 24 per hour, rounded to the currency's minor
// units (half away from zero). 13.80 CNY / 24 = 0.575 -> 0.58, so two
// completed suspended hours bill 1.16 — NOT the naive 0.575*2 = 1.15.
func TestHourlyChargeRetentionRateRounding(t *testing.T) {
	retentionDay := money.MustParse("13.80", "CNY")
	one, err := HourlyCharge(retentionDay, decimal.NewFromInt(1))
	if err != nil {
		t.Fatalf("HourlyCharge: %v", err)
	}
	if one.ValueString() != "0.58" {
		t.Fatalf("HourlyCharge(13.80/day) = %s, want 0.58 (0.575 rounds half away from zero)", one.ValueString())
	}
	two, err := one.Add(one)
	if err != nil {
		t.Fatal(err)
	}
	if two.ValueString() != "1.16" {
		t.Fatalf("two suspended hours = %s, want 1.16 (per-hour rounding, not 0.575*2=1.15)", two.ValueString())
	}
}
