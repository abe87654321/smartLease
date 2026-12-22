package lease

import (
	"testing"
	"time"
)

// TestSignedLeaseExpiredForTimers pins the pure boundary predicate behind
// the signed-expired lease sweep (B5-LEASE-EXPIRE):
//   - short slots (period_hours > 0) expire at period_start (B3-05);
//   - day-based leases (period_hours = 0 / NULL) expire at period_end, so a
//     late pickup before period_end remains valid;
//   - a missing period_end fails closed (never swept).
func TestSignedLeaseExpiredForTimers(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name        string
		periodHours int32
		start       time.Time
		end         time.Time
		want        bool
	}{
		{"slot before start", 4, now.Add(time.Hour), now.Add(5 * time.Hour), false},
		{"slot at start boundary", 4, now, now.Add(4 * time.Hour), true},
		{"slot after start", 4, now.Add(-time.Hour), now.Add(3 * time.Hour), true},
		{"slot expires at start even before period_end", 4, now.Add(-time.Minute), now.Add(24 * time.Hour), true},
		{"day before period_end", 0, now.Add(-23 * time.Hour), now.Add(time.Second), false},
		{"day one second before period_end", 0, now.Add(-24*time.Hour + time.Second), now.Add(time.Second), false},
		{"day at period_end boundary", 0, now.Add(-24 * time.Hour), now, true},
		{"day after period_end", 0, now.Add(-25 * time.Hour), now.Add(-time.Hour), true},
		{"day missing period_end fails closed", 0, now.Add(-24 * time.Hour), time.Time{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := signedLeaseExpiredForTimers(tc.periodHours, tc.start, tc.end, now); got != tc.want {
				t.Fatalf("signedLeaseExpiredForTimers(%d, %v, %v, %v) = %v, want %v",
					tc.periodHours, tc.start, tc.end, now, got, tc.want)
			}
		})
	}
}
