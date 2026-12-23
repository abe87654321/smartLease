package account

import (
	"errors"
	"testing"
	"time"
)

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
