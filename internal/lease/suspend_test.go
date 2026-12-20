package lease

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// TestSuspensionExpired pins the resume deadline boundary (B0-06 ruling): a
// suspension whose release deadline has been reached or passed is expired —
// the lease can no longer be resumed, only settled and terminated by the
// release worker (B0-07). A missing window is not expired (defensive: a
// suspended lease always has one).
func TestSuspensionExpired(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		at    time.Time
		valid bool
		want  bool
	}{
		{"no window", time.Time{}, false, false},
		{"before release", now.Add(48 * time.Hour), true, false},
		{"at release", now, true, true},
		{"after release", now.Add(-time.Hour), true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := suspensionExpired(now, pgtype.Timestamptz{Time: tc.at, Valid: tc.valid})
			if got != tc.want {
				t.Fatalf("suspensionExpired(now, %v) = %v, want %v", tc.at, got, tc.want)
			}
		})
	}
}
