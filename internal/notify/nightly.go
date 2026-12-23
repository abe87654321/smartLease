package notify

import "time"

// DefaultNightlyHour is the default local hour at/after which the nightly
// summary is delivered (23 = 23:00 local region time).
const DefaultNightlyHour = 23

// NightlyDate returns the wallet's local date key (YYYY-MM-DD) for now and
// whether the nightly summary is due. A delivery is due only at or after
// hour (0..23) in the region timezone; an out-of-range hour falls back to
// DefaultNightlyHour. A nil location uses UTC.
func NightlyDate(now time.Time, loc *time.Location, hour int) (dateKey string, due bool) {
	if loc == nil {
		loc = time.UTC
	}
	if hour < 0 || hour > 23 {
		hour = DefaultNightlyHour
	}
	local := now.In(loc)
	return local.Format("2006-01-02"), local.Hour() >= hour
}
