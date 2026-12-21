package contract

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/money"
)

// TestCeilPeriodDays pins the slot-hours -> calendar-days mapping stored in
// leases.period_days, the contract term and the confirmation subject:
// ceil(hours/24), always >= 1, so every pre-existing period_days >= 1 check
// and consumer is untouched for slot leases.
func TestCeilPeriodDays(t *testing.T) {
	cases := []struct {
		hours int
		want  int
	}{
		{1, 1}, {4, 1}, {23, 1}, {24, 1}, {25, 2},
		{47, 2}, {48, 2}, {49, 3}, {167, 7}, {168, 7},
	}
	for _, tc := range cases {
		if got := CeilPeriodDays(tc.hours); got != tc.want {
			t.Errorf("CeilPeriodDays(%d) = %d, want %d", tc.hours, got, tc.want)
		}
	}
}

// TestShortSlotContractSpec13 pins the B3-05 lease-contract/1.3 term:
//   - a slot build targets 1.3 and carries term.period_hours exactly;
//   - only 1.3 may carry period_hours > 0 (1.1/1.2 reject it);
//   - a 1.3 slot pins the window: hour-aligned UTC start and
//     period_days == ceil(period_hours/24);
//   - a day-based 1.3 body omits the key and is byte-identical to a 1.2 body
//     except for spec_version (A0 freeze: stored 1.1/1.2 stay untouched).
func TestShortSlotContractSpec13(t *testing.T) {
	// --- a valid 5-hour slot build ------------------------------------------
	in := exampleInput(t)
	in.Term.Start = time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC) // 22:00 +08:00
	in.Term.PeriodHours = 5
	in.Term.PeriodDays = CeilPeriodDays(5)
	in.Pricing.PrepayHold = money.MustParse("14.38", "CNY") // 69.00 x 5/24
	c, err := Build(in)
	if err != nil {
		t.Fatalf("Build slot: %v", err)
	}
	if c.SpecVersion != SpecVersion {
		t.Fatalf("slot build spec_version = %q, want %q", c.SpecVersion, SpecVersion)
	}
	if SpecVersion != "lease-contract/1.3" {
		t.Fatalf("SpecVersion = %q, want lease-contract/1.3", SpecVersion)
	}
	if c.Term.PeriodHours != 5 || c.Term.PeriodDays != 1 {
		t.Fatalf("slot term = %+v, want period_hours 5 / period_days 1", c.Term)
	}
	if c.Term.Start != "2026-12-18T22:00:00+08:00" {
		t.Fatalf("slot term.start = %q, want 2026-12-18T22:00:00+08:00", c.Term.Start)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("slot Validate: %v", err)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"period_hours":5`)) {
		t.Fatalf("slot body must emit term.period_hours: %s", raw)
	}

	// --- a day-based build targets 1.3 WITHOUT the key -----------------------
	cDay, err := Build(exampleInput(t))
	if err != nil {
		t.Fatalf("Build day-based: %v", err)
	}
	if cDay.SpecVersion != "lease-contract/1.3" || cDay.Term.PeriodHours != 0 {
		t.Fatalf("day-based build = %q period_hours %d, want 1.3 / 0", cDay.SpecVersion, cDay.Term.PeriodHours)
	}
	rawDay, err := json.Marshal(cDay)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawDay, []byte(`"period_hours"`)) {
		t.Fatalf("day-based 1.3 body must omit term.period_hours (omitempty): %s", rawDay)
	}
	// The day-based 1.3 body is a 1.2 body with only spec_version changed:
	// stored 1.2 bodies keep their signed meaning and bytes.
	c12 := cDay
	c12.SpecVersion = SpecVersionV12
	if err := c12.Validate(); err != nil {
		t.Fatalf("stored 1.2 (day-based) Validate: %v", err)
	}
	raw12, err := json.Marshal(c12)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.Replace(rawDay, []byte(`"spec_version":"lease-contract/1.3"`), []byte(`"spec_version":"lease-contract/1.2"`), 1), raw12) {
		t.Fatalf("day-based 1.3 body is not a 1.2 body plus spec_version:\n1.3 %s\n1.2 %s", rawDay, raw12)
	}

	// --- only 1.3 may carry period_hours > 0 ---------------------------------
	// Isolated from the 1.2-terms checks: day-based bodies (no 1.2+ terms
	// violations) that merely carry period_hours are rejected on 1.1/1.2.
	v11 := cDay
	v11.SpecVersion = SpecVersionV11
	v11.Term.PeriodHours = 5
	if err := v11.Validate(); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("1.1 with period_hours Validate = %v, want ErrInvalidContract", err)
	}
	v12 := c
	v12.SpecVersion = SpecVersionV12
	if err := v12.Validate(); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("1.2 with period_hours Validate = %v, want ErrInvalidContract", err)
	}

	// --- the 1.3 validator pins the slot window exactly -----------------------
	badDays := c
	badDays.Term.PeriodDays = 2 // ceil(5/24) is 1
	if err := badDays.Validate(); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("slot with period_days != ceil Validate = %v, want ErrInvalidContract", err)
	}
	badStart := c
	badStart.Term.Start = "2026-12-18T22:30:00+08:00" // 14:30 UTC: not hour-aligned
	if err := badStart.Validate(); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("slot with minute start Validate = %v, want ErrInvalidContract", err)
	}
	// A 1.3 body WITHOUT period_hours is the day-based form: accepted.
	day13 := c
	day13.Term.PeriodHours = 0
	day13.Term.PeriodDays = 1
	day13.Term.Start = "2026-12-18T22:00:00+08:00"
	if err := day13.Validate(); err != nil {
		t.Fatalf("day-based 1.3 Validate: %v", err)
	}
}

// TestBuildShortSlotRejectsInvalidInputs pins the build-time re-check: a
// tampered or mis-built body can never reach Validate as a 1.3 slot.
func TestBuildShortSlotRejectsInvalidInputs(t *testing.T) {
	// period_days must equal ceil(period_hours/24).
	mismatch := exampleInput(t)
	mismatch.Term.PeriodHours = 5
	mismatch.Term.PeriodDays = 2
	if _, err := Build(mismatch); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("Build slot days mismatch err = %v, want ErrInvalidContract", err)
	}
	// the slot start must be hour-aligned (UTC).
	minutes := exampleInput(t)
	minutes.Term.Start = time.Date(2026, 12, 18, 14, 30, 0, 0, time.UTC)
	minutes.Term.PeriodHours = 5
	minutes.Term.PeriodDays = CeilPeriodDays(5)
	if _, err := Build(minutes); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("Build slot minute start err = %v, want ErrInvalidContract", err)
	}
	// a slot without the ceil day figure is mis-built even if days < ceil.
	zero := exampleInput(t)
	zero.Term.PeriodHours = 5
	zero.Term.PeriodDays = 0
	if _, err := Build(zero); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("Build slot period_days=0 err = %v, want ErrInvalidContract", err)
	}
}
