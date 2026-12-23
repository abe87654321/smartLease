package account

import (
	"errors"
	"testing"
	"time"
)

func TestStatementMonthsForAvailabilityCutoffAndOpeningMonth(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	opened := time.Date(2026, 9, 15, 4, 0, 0, 0, time.UTC) // Sep 15 12:00 local
	// Dec 1 00:59 local: November is not yet available (appears at 01:00).
	before := time.Date(2026, 12, 1, 0, 59, 0, 0, loc)
	if got := statementMonthsFor(opened, before, loc); len(got) != 1 || got[0] != "2026-10" {
		t.Fatalf("00:59 local months = %v, want [2026-10]", got)
	}
	// Dec 1 01:00 local: November appears; newest first.
	at := time.Date(2026, 12, 1, 1, 0, 0, 0, loc)
	if got := statementMonthsFor(opened, at, loc); len(got) != 2 || got[0] != "2026-11" || got[1] != "2026-10" {
		t.Fatalf("01:00 local months = %v, want [2026-11 2026-10]", got)
	}
	// The opening month itself is never a full statement month.
	if got := statementMonthsFor(opened, time.Date(2026, 10, 1, 2, 0, 0, 0, loc), loc); len(got) != 0 {
		t.Fatalf("before first full month = %v, want none", got)
	}
	// A month before the opening row is never listed.
	if got := statementMonthsFor(opened, time.Date(2027, 2, 2, 0, 0, 0, 0, loc), loc); len(got) != 4 ||
		got[0] != "2027-01" || got[len(got)-1] != "2026-10" {
		t.Fatalf("later months = %v, want 2027-01..2026-10", got)
	}
}

func TestResolveMonthLocalBoundariesAndDST(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 4, 2, 0, 0, 0, 0, time.UTC)
	s := &Service{now: func() time.Time { return now }}

	label, from, to, err := s.resolveMonth("2026-03", ny)
	if err != nil {
		t.Fatalf("resolveMonth March: %v", err)
	}
	if label != "2026-03" ||
		!from.Equal(time.Date(2026, 3, 1, 5, 0, 0, 0, time.UTC)) ||
		!to.Equal(time.Date(2026, 4, 1, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("March window = %s %v..%v", label, from, to)
	}
	// November 2026 ends DST (EDT -4 -> EST -5): 30*24+1 = 721 hours.
	_, from, to, err = s.resolveMonth("2026-11", ny)
	if err != nil {
		t.Fatalf("resolveMonth November: %v", err)
	}
	wantFrom := time.Date(2026, 11, 1, 4, 0, 0, 0, time.UTC)
	wantTo := time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC)
	if !from.Equal(wantFrom) || !to.Equal(wantTo) || to.Sub(from) != 721*time.Hour {
		t.Fatalf("November window = %v..%v (%s), want %v..%v (721h)", from, to, to.Sub(from), wantFrom, wantTo)
	}
	// Empty month = current month in the region timezone (now is Apr 2 UTC =
	// Apr 1 20:00 in New York).
	label, from, to, err = s.resolveMonth("", ny)
	if err != nil || label != "2026-04" ||
		!from.Equal(time.Date(2026, 4, 1, 4, 0, 0, 0, time.UTC)) ||
		!to.Equal(time.Date(2026, 5, 1, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("empty month = %q %v..%v err=%v", label, from, to, err)
	}
	for _, bad := range []string{"2026-13", "2026-1", "2026-00", "not-a-month", "2026-12-01"} {
		if _, _, _, err := s.resolveMonth(bad, ny); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("resolveMonth(%q) err = %v, want ErrInvalidInput", bad, err)
		}
	}
}
