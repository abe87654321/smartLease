package reports

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var relativeDurationPattern = regexp.MustCompile(`^([0-9]{1,4})([mhdw])$`)

type window struct {
	From time.Time
	To   time.Time
	Loc  *time.Location
}

// clockBounds holds the window bounds that follow the clock; a zero time marks
// a bound that is fixed (given by the caller, or a local month start).
type clockBounds struct {
	From time.Time
	To   time.Time
}

// clockBoundsFor reports which bounds of w, resolved from the same raw values,
// follow the clock: to when it was omitted, and from when it is relative to
// such a to.
func clockBoundsFor(typ Type, w window, fromRaw, toRaw string) clockBounds {
	if strings.TrimSpace(toRaw) != "" {
		return clockBounds{}
	}
	b := clockBounds{To: w.To}
	fromRaw = strings.TrimSpace(fromRaw)
	if relativeDurationPattern.MatchString(fromRaw) || (fromRaw == "" && isTrailingType(typ)) {
		b.From = w.From
	}
	return b
}

// resolveWindow parses optional from/to values into a UTC-bounded window shown
// in the wallet's local timezone. Empty values apply report-type defaults:
// month-to-date for summary/usage/cost and trailing 7 days for
// performance/sla/anomalies. from accepts RFC 3339 or a relative duration like
// 24h/7d/2w (anchored at to or now).
func resolveWindow(typ Type, now time.Time, loc *time.Location, fromRaw, toRaw string) (window, error) {
	now = now.UTC()
	if loc == nil {
		loc = time.UTC
	}
	fromRaw = strings.TrimSpace(fromRaw)
	toRaw = strings.TrimSpace(toRaw)

	to := now
	if toRaw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, toRaw)
		if err != nil {
			return window{}, fmt.Errorf("%w: invalid to timestamp", ErrInvalidWindow)
		}
		to = parsed.UTC()
	}

	var from time.Time
	switch {
	case fromRaw == "":
		if toRaw == "" {
			from = defaultMonthStart(typ, now, loc)
			if isTrailingType(typ) {
				from = to.Add(-7 * 24 * time.Hour)
			}
		} else if isTrailingType(typ) {
			from = to.Add(-7 * 24 * time.Hour)
		} else {
			from = monthStartIn(to.In(loc), loc)
		}
	case relativeDurationPattern.MatchString(fromRaw):
		d, err := parseRelativeDuration(fromRaw)
		if err != nil {
			return window{}, err
		}
		from = to.Add(-d)
	default:
		parsed, err := time.Parse(time.RFC3339Nano, fromRaw)
		if err != nil {
			return window{}, fmt.Errorf("%w: invalid from timestamp", ErrInvalidWindow)
		}
		from = parsed.UTC()
	}
	if !from.Before(to) {
		return window{}, fmt.Errorf("%w: from must be before to", ErrInvalidWindow)
	}
	return window{From: from.UTC(), To: to.UTC(), Loc: loc}, nil
}

func isTrailingType(typ Type) bool {
	switch typ {
	case TypePerformance, TypeSLA, TypeAnomalies:
		return true
	default:
		return false
	}
}

func monthStartIn(local time.Time, loc *time.Location) time.Time {
	start := time.Date(local.Year(), local.Month(), 1, 0, 0, 0, 0, loc)
	return start.UTC()
}

func defaultMonthStart(typ Type, now time.Time, loc *time.Location) time.Time {
	if isTrailingType(typ) {
		return now.UTC().Add(-7 * 24 * time.Hour)
	}
	return monthStartIn(now.In(loc), loc)
}

func parseRelativeDuration(raw string) (time.Duration, error) {
	m := relativeDurationPattern.FindStringSubmatch(raw)
	if m == nil {
		return 0, fmt.Errorf("%w: invalid relative duration %q", ErrInvalidWindow, raw)
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%w: relative duration must be positive", ErrInvalidWindow)
	}
	switch m[2] {
	case "m":
		return time.Duration(n) * time.Minute, nil
	case "h":
		return time.Duration(n) * time.Hour, nil
	case "d":
		return time.Duration(n) * 24 * time.Hour, nil
	case "w":
		return time.Duration(n) * 7 * 24 * time.Hour, nil
	default:
		return 0, fmt.Errorf("%w: invalid relative duration unit", ErrInvalidWindow)
	}
}
