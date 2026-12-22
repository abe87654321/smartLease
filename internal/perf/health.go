package perf

import "time"

// Health is one deployment's present health state (the deployment_health
// row). A deployment with no row yet is treated as up by the caller (the
// store maps an absent row to Health{Up: true}); the scoring layer keeps the
// "not yet known" flag and does not rank it until observed.
type Health struct {
	Up        bool
	Misses    int
	Hits      int
	ChangedAt time.Time
	CheckedAt time.Time
}

// NextHealth applies one health check result to prev
// (docs/PERFORMANCE-BILLBOARD-BUILD.md §5.5):
//   - two missed health checks in a row make a deployment down;
//   - its last two chat checks both failing (http_5xx, timeout,
//     broken_stream, connect_error) make it down even if health answers;
//   - it comes up after two good health checks in a row, provided its latest
//     chat check did not fail that way;
//   - changed_at moves only when up changes (or when the first row is
//     observed).
func NextHealth(prev Health, good bool, lastChatFailed bool, lastTwoChatFailed bool, now time.Time) Health {
	now = now.UTC()
	next := prev
	if next.ChangedAt.IsZero() {
		next.ChangedAt = now // first observation of this row
	}
	wasUp := next.Up
	if good {
		next.Hits++
		next.Misses = 0
	} else {
		next.Misses++
		next.Hits = 0
	}
	switch {
	case lastTwoChatFailed:
		next.Up = false
	case !good && next.Misses >= 2:
		next.Up = false
	case good && !next.Up && next.Hits >= 2 && !lastChatFailed:
		next.Up = true
	}
	if next.Up != wasUp {
		next.ChangedAt = now
	}
	next.CheckedAt = now
	return next
}
