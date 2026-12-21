package lease

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/pricing"
)

// newSlotUnitTestService builds a Service with a stub TxBeginner (unit tests
// never Begin a transaction) and the default catalog + a fixed platform
// signer, mirroring TestTransitionInputValidation.
func newSlotUnitTestService(t *testing.T, minSlotHours int, now time.Time) *Service {
	t.Helper()
	signer, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(stubBeginner{}, pricing.DefaultCatalog(), signer, Config{
		AppBaseURL:   "https://app.ql.example/",
		Now:          func() time.Time { return now },
		MinSlotHours: minSlotHours,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

// TestValidatePeriodDaySlotSplit pins the B3-05 boundary taxonomy: exactly
// one of period_days / period_hours; a slot is whole-hour, hour-aligned,
// strictly in the future and within [minSlotHours, 168]. Boundary failures
// are ErrInvalidInput (400 INVALID_INPUT at the API), never NO_CAPACITY —
// the calendar is only consulted by the separate create/sign pre-check.
func TestValidatePeriodDaySlotSplit(t *testing.T) {
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	svc := newSlotUnitTestService(t, 0, now) // MinSlotHours 0 -> default 4

	cases := []struct {
		name        string
		periodDays  int
		start       time.Time
		periodHours int
		wantErr     bool
	}{
		{"day-based one day", 1, time.Time{}, 0, false},
		{"missing period", 0, time.Time{}, 0, true},
		{"both set", 1, now.Add(2 * time.Hour), 4, true},
		{"slot default minimum ok", 0, now.Add(4 * time.Hour), 4, false},
		{"slot below default minimum", 0, now.Add(2 * time.Hour), 3, true},
		{"slot above max", 0, now.Add(7 * 24 * time.Hour), 169, true},
		{"slot at max ok", 0, now.Add(7 * 24 * time.Hour), 168, false},
		{"slot without start", 0, time.Time{}, 4, true},
		{"slot start not hour aligned", 0, now.Add(2*time.Hour + 30*time.Minute), 4, true},
		{"slot start in the past", 0, now.Add(-time.Hour), 4, true},
		{"slot start now (not future)", 0, now, 4, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := svc.validatePeriod(tc.periodDays, tc.start, tc.periodHours)
			if tc.wantErr && !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("validatePeriod err = %v, want ErrInvalidInput", err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("validatePeriod err = %v, want nil", err)
			}
		})
	}
}

// TestValidatePeriodConfiguredMinimum pins the server-configurable minimum
// slot length (DESIGN §9.3: default 4 h, LEASE_MIN_SLOT_HOURS).
func TestValidatePeriodConfiguredMinimum(t *testing.T) {
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	svc := newSlotUnitTestService(t, 2, now)
	// The configured minimum (2 h) admits a 2-hour slot at an aligned start.
	if err := svc.validatePeriod(0, now.Truncate(time.Hour).Add(2*time.Hour), 2); err != nil {
		t.Fatalf("aligned 2h slot with MinSlotHours=2 err = %v, want nil", err)
	}
	if err := svc.validatePeriod(0, now.Add(2*time.Hour), 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("1h slot with MinSlotHours=2 err = %v, want ErrInvalidInput", err)
	}
}

// TestPeriodDaysForStore pins the stored day figure: the request's
// period_days for day-based leases, ceil(period_hours/24) for slots.
func TestPeriodDaysForStore(t *testing.T) {
	cases := []struct {
		in   CreateInput
		want int
	}{
		{CreateInput{PeriodDays: 3}, 3},
		{CreateInput{PeriodHours: 4}, 1},
		{CreateInput{PeriodHours: 24}, 1},
		{CreateInput{PeriodHours: 25}, 2},
		{CreateInput{PeriodHours: 168}, 7},
	}
	for _, tc := range cases {
		if got := periodDaysForStore(tc.in); got != tc.want {
			t.Errorf("periodDaysForStore(days=%d hours=%d) = %d, want %d", tc.in.PeriodDays, tc.in.PeriodHours, got, tc.want)
		}
	}
}

// TestRenewalPeriodEndSlot pins the renewal period end: a slot lease is
// extended by EXACTLY the slot length in hours (UTC, no calendar-day math);
// a day-based lease keeps the region-local calendar-day extension.
func TestRenewalPeriodEndSlot(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	end := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)

	slot := renewalPeriodEnd(end, 1, 5, loc)
	if !slot.Equal(end.Add(5 * time.Hour)) {
		t.Fatalf("slot renewal end = %v, want %v (period_end + 5h)", slot, end.Add(5*time.Hour))
	}
	// 25 hours crosses midnight: still exactly +25h, no day math.
	slot25 := renewalPeriodEnd(end, 2, 25, loc)
	if !slot25.Equal(end.Add(25 * time.Hour)) {
		t.Fatalf("25h slot renewal end = %v, want %v", slot25, end.Add(25*time.Hour))
	}
	// Day-based: region-local calendar days (unchanged behaviour).
	day := renewalPeriodEnd(end, 2, 0, loc)
	if !day.Equal(end.In(loc).AddDate(0, 0, 2).UTC()) {
		t.Fatalf("day-based renewal end = %v, want %v", day, end.In(loc).AddDate(0, 0, 2).UTC())
	}
}

// TestEvaluateRenewalShortSlot pins the renewal decision for a slot lease:
// the renewal extends by the SAME slot length — RenewPeriodDays =
// ceil(hours/24) (satisfies every >= 1 check) and Hold = the pro-rated list
// rate (pricing.SlotHold), never policy/snapshot days.
func TestEvaluateRenewalShortSlot(t *testing.T) {
	in := renewalBaseInput(t)
	in.SlotHours = 4
	d, err := EvaluateRenewal(in)
	if err != nil {
		t.Fatalf("EvaluateRenewal slot: %v", err)
	}
	if d.Action != RenewalActionRenewAuto || d.RenewPeriodDays != 1 {
		t.Fatalf("slot renewal = %+v, want renew_auto / 1 day (ceil(4/24))", d)
	}
	if d.Hold.ValueString() != "11.50" || d.Hold.Currency() != "CNY" {
		t.Fatalf("slot renewal hold = %s, want 11.50 CNY (69.00 x 4/24)", d.Hold)
	}

	// A 48-hour slot: the pro-rated hold (138.00) exceeds the
	// MaxCostPerRenewal (80.00), so the decision falls back to
	// needs_confirmation — the max-cost gate sees the proration, not
	// rate x ceil days.
	in48 := renewalBaseInput(t)
	in48.SlotHours = 48
	d48, err := EvaluateRenewal(in48)
	if err != nil {
		t.Fatalf("EvaluateRenewal 48h slot: %v", err)
	}
	if d48.RenewPeriodDays != 2 {
		t.Fatalf("48h slot renewal days = %d, want 2 (ceil(48/24))", d48.RenewPeriodDays)
	}
	if d48.Hold.ValueString() != "138.00" {
		t.Fatalf("48h slot renewal hold = %s, want 138.00 CNY (69.00 x 48/24)", d48.Hold)
	}
	if d48.Action != RenewalActionNeedsConfirmation || d48.ReasonCode != ReasonMaxCostExceeded {
		t.Fatalf("48h slot renewal = %+v, want needs_confirmation/MAX_COST_EXCEEDED", d48)
	}

	// Day-based input is untouched: rate x days.
	day := renewalBaseInput(t)
	dDay, err := EvaluateRenewal(day)
	if err != nil {
		t.Fatalf("EvaluateRenewal day-based: %v", err)
	}
	if dDay.RenewPeriodDays != 1 || dDay.Hold.ValueString() != "69.00" || dDay.Hold.Currency() != "CNY" {
		t.Fatalf("day-based renewal = %+v, want 1 day / 69.00 CNY", dDay)
	}
}
