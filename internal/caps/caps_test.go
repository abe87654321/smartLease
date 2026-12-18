package caps

import (
	"errors"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
)

func cny(t *testing.T, s string) money.Amount {
	t.Helper()
	a, err := money.Parse(s, "CNY")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestMonthWindowUsesRegionLocalMonth(t *testing.T) {
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	// 2026-12-31 20:00 UTC is 2027-01-01 04:00 in Asia/Shanghai.
	now := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)
	start, end := MonthWindow(now, shanghai)
	wantStart := time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC) // 2027-01-01 00:00 +08
	wantEnd := time.Date(2027, 1, 31, 16, 0, 0, 0, time.UTC)    // 2027-02-01 00:00 +08
	if !start.Equal(wantStart) || !end.Equal(wantEnd) {
		t.Fatalf("MonthWindow = [%v, %v), want [%v, %v)", start, end, wantStart, wantEnd)
	}

	newYork, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	// 2026-03-01 05:00 UTC is 2026-03-01 00:00 EST (UTC-5); March window.
	start, end = MonthWindow(time.Date(2026, 3, 1, 5, 0, 0, 0, time.UTC), newYork)
	if !start.Equal(time.Date(2026, 3, 1, 5, 0, 0, 0, time.UTC)) ||
		!end.Equal(time.Date(2026, 4, 1, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("NY March window = [%v, %v)", start, end)
	}
	// 2026-11-01 04:00 UTC is 2026-11-01 00:00 EDT (UTC-4); October window ends there.
	start, end = MonthWindow(time.Date(2026, 10, 15, 12, 0, 0, 0, time.UTC), newYork)
	if !start.Equal(time.Date(2026, 10, 1, 4, 0, 0, 0, time.UTC)) ||
		!end.Equal(time.Date(2026, 11, 1, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("NY October window = [%v, %v)", start, end)
	}
}

func TestEvaluateBoundariesAndErrors(t *testing.T) {
	limits := Limits{
		SpendPerLeaseMax:    cny(t, "200.00"),
		SpendPerMonthMax:    cny(t, "300.00"),
		MaxConcurrentLeases: 2,
	}
	baseState := State{
		MonthToDate:     cny(t, "100.00"),
		ActiveLeases:    1,
		WalletAvailable: cny(t, "500.00"),
	}

	// Exact cap equality is allowed.
	res, err := Evaluate(limits, cny(t, "200.00"), State{
		MonthToDate: cny(t, "100.00"), ActiveLeases: 1, WalletAvailable: cny(t, "200.00"),
	})
	if err != nil {
		t.Fatalf("Evaluate at exact boundaries: %v", err)
	}
	if res.MonthToDateAfter.ValueString() != "300.00" {
		t.Fatalf("MonthToDateAfter = %s, want 300.00", res.MonthToDateAfter.ValueString())
	}

	cases := []struct {
		name  string
		hold  string
		state State
		want  error
	}{
		{"over per-lease cap", "200.01", baseState, ErrOverPerLeaseCap},
		{"over monthly cap", "200.00", State{MonthToDate: cny(t, "100.01"), ActiveLeases: 1, WalletAvailable: cny(t, "500.00")}, ErrOverMonthlyCap},
		{"at max concurrent leases", "10.00", State{MonthToDate: cny(t, "0"), ActiveLeases: 2, WalletAvailable: cny(t, "500.00")}, ErrMaxConcurrentLeases},
		{"insufficient available balance", "50.00", State{MonthToDate: cny(t, "0"), ActiveLeases: 0, WalletAvailable: cny(t, "49.99")}, ErrInsufficientBalance},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Evaluate(limits, cny(t, tc.hold), tc.state)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Evaluate err = %v, want %v", err, tc.want)
			}
		})
	}

	// Ordering per IMPLEMENTATION.md §6.5: per-lease -> monthly -> concurrent
	// -> wallet balance. A hold that violates all returns the per-lease error.
	_, err = Evaluate(Limits{
		SpendPerLeaseMax:    cny(t, "10"),
		SpendPerMonthMax:    cny(t, "10"),
		MaxConcurrentLeases: 0,
	}, cny(t, "20"), State{MonthToDate: cny(t, "100"), ActiveLeases: 5, WalletAvailable: cny(t, "0")})
	if !errors.Is(err, ErrOverPerLeaseCap) {
		t.Fatalf("ordering err = %v, want ErrOverPerLeaseCap", err)
	}

	// MaxConcurrentLeases=0 rejects any new hold.
	if _, err := Evaluate(Limits{
		SpendPerLeaseMax:    cny(t, "200"),
		SpendPerMonthMax:    cny(t, "300"),
		MaxConcurrentLeases: 0,
	}, cny(t, "10"), State{MonthToDate: cny(t, "0"), ActiveLeases: 0, WalletAvailable: cny(t, "100")}); !errors.Is(err, ErrMaxConcurrentLeases) {
		t.Fatalf("max concurrent 0 err = %v, want ErrMaxConcurrentLeases", err)
	}
	// A zero hold still fails when month-to-date already exceeds the cap.
	if _, err := Evaluate(limits, cny(t, "0"), State{MonthToDate: cny(t, "300.01"), ActiveLeases: 0, WalletAvailable: cny(t, "100")}); !errors.Is(err, ErrOverMonthlyCap) {
		t.Fatalf("zero hold with over-cap mtd err = %v, want ErrOverMonthlyCap", err)
	}

	// Currency mismatches and negative values are rejected.
	usd := money.MustParse("10.00", "USD")
	if _, err := Evaluate(limits, usd, baseState); err == nil {
		t.Fatal("cross-currency hold accepted")
	}
	if _, err := Evaluate(limits, cny(t, "-1"), baseState); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("negative hold err = %v, want ErrInvalidInput", err)
	}
	badLimits := limits
	badLimits.MaxConcurrentLeases = -1
	if _, err := Evaluate(badLimits, cny(t, "10"), baseState); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("negative concurrent limit err = %v, want ErrInvalidInput", err)
	}
	if _, err := Evaluate(limits, cny(t, "10"), State{MonthToDate: cny(t, "0"), ActiveLeases: -1, WalletAvailable: cny(t, "100")}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("negative active leases err = %v, want ErrInvalidInput", err)
	}
}

func TestLimitsFromPolicy(t *testing.T) {
	p := policy.Policy{
		Agent: "ag_1", Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "3000.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
	}
	limits, err := LimitsFromPolicy(p)
	if err != nil {
		t.Fatalf("LimitsFromPolicy: %v", err)
	}
	if limits.SpendPerLeaseMax.ValueString() != "200.00" ||
		limits.SpendPerMonthMax.ValueString() != "3000.00" ||
		limits.MaxConcurrentLeases != 2 {
		t.Fatalf("limits = %+v", limits)
	}
	p.Caps.SpendPerLeaseMax = "-1"
	if _, err := LimitsFromPolicy(p); err == nil {
		t.Fatal("invalid policy accepted")
	}
}
