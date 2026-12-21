package db

import (
	"strconv"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/lessor"
)

// TestNormalizeWallClockDriverForm pins the B3-04 fix round 2 read-path
// contract: the Postgres driver returns the weekly wall-clock columns as
// 'HH24:MI:SS', while the lessor predicate only accepts 'HH:MM'
// (parseWallClock rejects a seconds component), so the row conversion must
// strip the seconds BEFORE the predicate ever sees the string.
func TestNormalizeWallClockDriverForm(t *testing.T) {
	cases := []struct{ in, want string }{
		{"22:00:00", "22:00"}, // driver form (HH24:MI:SS)
		{"09:15:00", "09:15"},
		{"23:59:59", "23:59"},
		{"22:00", "22:00"}, // stored/wire form passes through
		{"00:30", "00:30"},
		{"22", "22"}, // no colon: untouched (garbage fails downstream, not here)
		{"", ""},
	}
	for _, tc := range cases {
		if got := normalizeWallClock(tc.in); got != tc.want {
			t.Errorf("normalizeWallClock(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestCalendarWindowsFromNodeRowsDriverWallClockForm feeds the driver's
// 'HH24:MI:SS' form through CalendarWindowsFromNodeRows and the §6.15
// admission predicate (weeklyOccurrences path): the normalized 'HH:MM'
// string must expand the weekly window so the occurrence is sellable and
// the rest of the day is not (step 5). If the normalization regressed,
// parseWallClock would reject the seconds and the window would expand to
// ZERO occurrences -> no_capacity: a fail-closed miss, never a wrong
// window.
func TestCalendarWindowsFromNodeRowsDriverWallClockForm(t *testing.T) {
	// 2026-12-18 09:00 UTC = 17:00 Asia/Shanghai; the occurrence is 22:00-
	// 23:00 local that same day.
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	weekday := day.Weekday()

	row := ListNodeCalendarWindowsRow{
		ID: "w_driver_form", NodeID: "n_driver_form", OwnerID: "o_driver_form",
		Kind: lessor.CalendarKindWeekly, Weekday: strconv.Itoa(int(weekday)),
		StartLocal: "22:00:00", EndLocal: "23:00:00", // the driver's HH24:MI:SS
		Status: lessor.CalendarStatusDeclared, MinLeadHours: 0,
	}
	windows := CalendarWindowsFromNodeRows([]ListNodeCalendarWindowsRow{row})
	if len(windows) != 1 {
		t.Fatalf("windows = %+v, want 1", windows)
	}
	w := windows[0]
	if w.Weekday == nil || *w.Weekday != int(weekday) {
		t.Fatalf("weekday = %v, want %d", w.Weekday, weekday)
	}
	if w.StartLocal == nil || *w.StartLocal != "22:00" {
		t.Fatalf("StartLocal = %v, want 22:00 (driver seconds must be stripped)", w.StartLocal)
	}
	if w.EndLocal == nil || *w.EndLocal != "23:00" {
		t.Fatalf("EndLocal = %v, want 23:00 (driver seconds must be stripped)", w.EndLocal)
	}

	in := lessor.AdmissionInput{NodeExists: true, OwnerID: "o_driver_form", TimeZone: "Asia/Shanghai", Windows: windows}
	occStart, occEnd := day.Add(22*time.Hour), day.Add(23*time.Hour)
	if got := lessor.EvaluateAdmission(in, occStart, occEnd, now); got != lessor.AdmissionAllowed {
		t.Fatalf("admission inside the occurrence = %v, want allowed", got)
	}
	if got := lessor.EvaluateAdmission(in, day.Add(9*time.Hour), day.Add(10*time.Hour), now); got != lessor.AdmissionNoCapacity {
		t.Fatalf("admission outside the occurrence = %v, want no_capacity", got)
	}
}

// TestWindowReputationEvent pins the B3-06 transition -> fixed-reputation-
// event mapping (DECISIONS B3-06): the PRE-transition status decides —
// a self_use window that reaches 'active' without a completed drain is a
// no_show (−5), one that starts from 'drained' earned its lead_time (+1);
// the mirror at the end ('active' end = lead_time, never-active cancel =
// no_show, drained-never-started = nothing). Every other transition
// (draining start, drain completion — accuracy is recorded separately)
// records nothing.
func TestWindowReputationEvent(t *testing.T) {
	cases := []struct {
		event    string
		prev     string
		wantKind string
		wantSuf  string
		wantRec  bool
	}{
		// node.self_use_started (-> active)
		{event: "node.self_use_started", prev: "drained", wantKind: lessor.ReputationKindLeadTime, wantSuf: "-started", wantRec: true},
		{event: "node.self_use_started", prev: "declared", wantKind: lessor.ReputationKindNoShow, wantSuf: "", wantRec: true},
		{event: "node.self_use_started", prev: "draining", wantKind: lessor.ReputationKindNoShow, wantSuf: "", wantRec: true},
		{event: "node.self_use_started", prev: "active", wantRec: false}, // already active: guarded UPDATE is a no-op
		{event: "node.self_use_started", prev: "cancelled", wantRec: false},
		// node.self_use_ended (-> cancelled)
		{event: "node.self_use_ended", prev: "active", wantKind: lessor.ReputationKindLeadTime, wantSuf: "-ended", wantRec: true},
		{event: "node.self_use_ended", prev: "declared", wantKind: lessor.ReputationKindNoShow, wantSuf: "", wantRec: true},
		{event: "node.self_use_ended", prev: "draining", wantKind: lessor.ReputationKindNoShow, wantSuf: "", wantRec: true},
		{event: "node.self_use_ended", prev: "drained", wantRec: false}, // drained but never started: nothing
		{event: "node.self_use_ended", prev: "cancelled", wantRec: false},
		// the other transitions record nothing
		{event: "node.self_use_draining", prev: "declared", wantRec: false},
		{event: "node.drain_completed", prev: "draining", wantRec: false},
	}
	for _, c := range cases {
		kind, suf, rec := windowReputationEvent(c.event, c.prev)
		if rec != c.wantRec || kind != c.wantKind || suf != c.wantSuf {
			t.Fatalf("windowReputationEvent(%s, %s) = (%s, %q, %v), want (%s, %q, %v)",
				c.event, c.prev, kind, suf, rec, c.wantKind, c.wantSuf, c.wantRec)
		}
	}
}
