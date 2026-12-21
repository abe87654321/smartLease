package lessor

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// tzUTC / tzNY are the admission fixtures: UTC keeps the table cases trivial;
// America/New_York pins the DST-safe weekly expansion (wall-clock semantics).
var (
	tzUTC = time.UTC
	tzNY  = mustZone("America/New_York")
)

func mustZone(name string) *time.Location {
	loc, err := time.LoadLocation(name)
	if err != nil {
		panic("unknown zone " + name)
	}
	return loc
}

// TestValidateCalendarDeclare pins the fast-path field validation: kinds,
// 1 h granularity, future ad-hoc starts, the default 24 h lead and the
// per-row override.
func TestValidateCalendarDeclare(t *testing.T) {
	wd3 := 3
	wd9 := 9
	lead0 := 0
	leadNeg := -1
	hour := testNow.Truncate(time.Hour)
	cases := []struct {
		name     string
		in       DeclareParams
		wantErr  error
		wantKind string
	}{
		{
			name:     "weekly valid defaults",
			in:       DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "09:00", EndLocal: "17:00"},
			wantKind: "weekly",
		},
		{
			name:     "weekly with lead override",
			in:       DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "00:00", EndLocal: "01:00", MinLeadHours: &lead0},
			wantKind: "weekly",
		},
		{
			name:     "self_use valid",
			in:       DeclareParams{Kind: "self_use", StartsAt: hour.Add(48 * time.Hour), EndsAt: hour.Add(72 * time.Hour)},
			wantKind: "self_use",
		},
		{
			name:     "sold valid",
			in:       DeclareParams{Kind: "sold", StartsAt: hour.Add(24 * time.Hour), EndsAt: hour.Add(25 * time.Hour)},
			wantKind: "sold",
		},
		{name: "bad kind", in: DeclareParams{Kind: "holiday"}, wantErr: ErrCalendarInvalid},
		{name: "empty kind", in: DeclareParams{Kind: "  "}, wantErr: ErrCalendarInvalid},
		{name: "weekly missing weekday", in: DeclareParams{Kind: "weekly", StartLocal: "09:00", EndLocal: "17:00"}, wantErr: ErrCalendarInvalid},
		{name: "weekly weekday out of range", in: DeclareParams{Kind: "weekly", Weekday: &wd9, StartLocal: "09:00", EndLocal: "17:00"}, wantErr: ErrCalendarInvalid},
		{name: "weekly missing start_local", in: DeclareParams{Kind: "weekly", Weekday: &wd3, EndLocal: "17:00"}, wantErr: ErrCalendarInvalid},
		{name: "weekly missing end_local", in: DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "09:00"}, wantErr: ErrCalendarInvalid},
		{name: "weekly minutes not zero", in: DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "09:30", EndLocal: "17:00"}, wantErr: ErrCalendarInvalid},
		{name: "weekly end minutes not zero", in: DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "09:00", EndLocal: "17:15"}, wantErr: ErrCalendarInvalid},
		{name: "weekly zero length", in: DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "09:00", EndLocal: "09:00"}, wantErr: ErrCalendarInvalid},
		{name: "weekly crosses midnight", in: DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "22:00", EndLocal: "06:00"}, wantErr: ErrCalendarInvalid},
		{name: "weekly end before start", in: DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "17:00", EndLocal: "09:00"}, wantErr: ErrCalendarInvalid},
		{name: "weekly seconds component", in: DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "09:00:00", EndLocal: "17:00"}, wantErr: ErrCalendarInvalid},
		{name: "weekly non-zero seconds", in: DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "09:00:30", EndLocal: "17:00"}, wantErr: ErrCalendarInvalid},
		{name: "weekly end seconds component", in: DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "09:00", EndLocal: "17:00:00"}, wantErr: ErrCalendarInvalid},
		{name: "weekly valid night window", in: DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "22:00", EndLocal: "23:00"}, wantKind: "weekly"},
		{name: "weekly bad hour", in: DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "24:00", EndLocal: "17:00"}, wantErr: ErrCalendarInvalid},
		{name: "weekly bad wall clock", in: DeclareParams{Kind: "weekly", Weekday: &wd3, StartLocal: "9:00", EndLocal: "17:00"}, wantErr: ErrCalendarInvalid},
		{name: "self_use missing starts", in: DeclareParams{Kind: "self_use", EndsAt: hour.Add(48 * time.Hour)}, wantErr: ErrCalendarInvalid},
		{name: "self_use missing ends", in: DeclareParams{Kind: "self_use", StartsAt: hour.Add(48 * time.Hour)}, wantErr: ErrCalendarInvalid},
		{name: "self_use not hour aligned", in: DeclareParams{Kind: "self_use", StartsAt: hour.Add(30 * time.Minute), EndsAt: hour.Add(48 * time.Hour)}, wantErr: ErrCalendarInvalid},
		{name: "self_use ends before starts", in: DeclareParams{Kind: "self_use", StartsAt: hour.Add(48 * time.Hour), EndsAt: hour.Add(24 * time.Hour)}, wantErr: ErrCalendarInvalid},
		{name: "self_use equal bounds", in: DeclareParams{Kind: "self_use", StartsAt: hour.Add(48 * time.Hour), EndsAt: hour.Add(48 * time.Hour)}, wantErr: ErrCalendarInvalid},
		{name: "self_use start in the past", in: DeclareParams{Kind: "self_use", StartsAt: hour.Add(-time.Hour), EndsAt: hour.Add(24 * time.Hour)}, wantErr: ErrCalendarInvalid},
		{name: "negative lead", in: DeclareParams{Kind: "sold", StartsAt: hour.Add(48 * time.Hour), EndsAt: hour.Add(49 * time.Hour), MinLeadHours: &leadNeg}, wantErr: ErrCalendarInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, err := ValidateCalendarDeclare(tc.in, testNow)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if w.Kind != tc.wantKind {
				t.Errorf("kind = %q, want %q", w.Kind, tc.wantKind)
			}
			if w.Status != CalendarStatusDeclared {
				t.Errorf("status = %q, want declared", w.Status)
			}
			if tc.in.MinLeadHours == nil && w.MinLeadHours != DefaultMinLeadHours {
				t.Errorf("min_lead_hours = %d, want default %d", w.MinLeadHours, DefaultMinLeadHours)
			}
			if tc.in.MinLeadHours != nil && w.MinLeadHours != *tc.in.MinLeadHours {
				t.Errorf("min_lead_hours = %d, want %d", w.MinLeadHours, *tc.in.MinLeadHours)
			}
			if tc.wantKind == "weekly" {
				if w.Weekday == nil || w.StartLocal == nil || w.EndLocal == nil {
					t.Fatalf("weekly fields missing: %+v", w)
				}
				if !w.StartsAt.IsZero() || !w.EndsAt.IsZero() {
					t.Errorf("weekly must not carry UTC bounds: %+v", w)
				}
			} else {
				if w.Weekday != nil || w.StartLocal != nil || w.EndLocal != nil {
					t.Fatalf("ad-hoc must not carry weekly fields: %+v", w)
				}
				if !w.StartsAt.After(testNow) || !w.EndsAt.After(w.StartsAt) {
					t.Errorf("ad-hoc bounds wrong: %+v", w)
				}
				if w.StartsAt.Location().String() != "UTC" || w.EndsAt.Location().String() != "UTC" {
					t.Errorf("ad-hoc bounds must be UTC: %+v", w)
				}
			}
		})
	}
}

// admissionInput builds the §6.15 input for a plain, sellable, non-retiring
// owned node in UTC; individual cases flip the fields they exercise.
func admissionInput(windows ...CalendarWindow) AdmissionInput {
	return AdmissionInput{
		NodeExists: true,
		OwnerID:    "u_1",
		TimeZone:   "UTC",
		Windows:    windows,
	}
}

func weeklyWindow(weekday int, startLocal, endLocal string, lead int) CalendarWindow {
	wd := weekday
	sl, el := startLocal, endLocal
	return CalendarWindow{
		Kind: CalendarKindWeekly, Status: CalendarStatusDeclared,
		Weekday: &wd, StartLocal: &sl, EndLocal: &el, MinLeadHours: lead,
	}
}

func adHocWindow(kind, status string, start, end time.Time, lead int) CalendarWindow {
	return CalendarWindow{
		Kind: kind, Status: status, StartsAt: start, EndsAt: end, MinLeadHours: lead,
	}
}

// TestEvaluateAdmission pins the shared §6.15 predicate and its FIXED ORDER:
// existence/disabled/retiring -> no_capacity; self_use -> drain -> lead ->
// sellable coverage. Platform nodes short-circuit to allowed after step 1.
func TestEvaluateAdmission(t *testing.T) {
	// testNow is Sunday 2026-12-20 12:00 UTC.
	weekStart := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC) // Wednesday 09:00
	weekEnd := time.Date(2026, 12, 23, 17, 0, 0, 0, time.UTC)  // Wednesday 17:00
	monStart := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)  // Monday 00:00
	monEnd := time.Date(2026, 12, 21, 1, 0, 0, 0, time.UTC)    // Monday 01:00
	soldStart := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC) // Friday 00:00
	soldEnd := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)  // Friday 12:00
	selfStart := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC) // Monday 00:00
	selfEnd := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)  // Monday 12:00
	drainingStart := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	drainingEnd := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	shortLeadSoldStart := time.Date(2026, 12, 21, 6, 0, 0, 0, time.UTC) // 18 h out
	shortLeadSoldEnd := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name  string
		in    AdmissionInput
		start time.Time
		end   time.Time
		now   time.Time
		want  AdmissionOutcome
	}{
		{
			name: "zero start",
			in:   admissionInput(), start: time.Time{}, end: weekStart.Add(time.Hour), now: testNow,
			want: AdmissionNoCapacity,
		},
		{
			name: "end not after start",
			in:   admissionInput(), start: weekStart, end: weekStart, now: testNow,
			want: AdmissionNoCapacity,
		},
		{
			name: "missing node",
			in:   AdmissionInput{TimeZone: "UTC"}, start: weekStart, end: weekStart.Add(time.Hour), now: testNow,
			want: AdmissionNoCapacity,
		},
		{
			name:  "disabled node",
			in:    AdmissionInput{NodeExists: true, NodeDisabled: true, OwnerID: "u_1", TimeZone: "UTC"},
			start: weekStart, end: weekStart.Add(time.Hour), now: testNow,
			want: AdmissionNoCapacity,
		},
		{
			name:  "retiring node",
			in:    AdmissionInput{NodeExists: true, NodeRetiring: true, OwnerID: "u_1", TimeZone: "UTC"},
			start: weekStart, end: weekStart.Add(time.Hour), now: testNow,
			want: AdmissionNoCapacity,
		},
		{
			name:  "disabled wins over platform",
			in:    AdmissionInput{NodeExists: true, NodeDisabled: true},
			start: weekStart, end: weekStart.Add(time.Hour), now: testNow,
			want: AdmissionNoCapacity,
		},
		{
			name:  "platform node always allowed",
			in:    AdmissionInput{NodeExists: true},
			start: weekStart, end: weekStart.Add(time.Hour), now: testNow,
			want: AdmissionAllowed,
		},
		{
			name:  "unknown timezone fails closed",
			in:    AdmissionInput{NodeExists: true, OwnerID: "u_1", TimeZone: "Mars/Olympus"},
			start: weekStart, end: weekStart.Add(time.Hour), now: testNow,
			want: AdmissionNoCapacity,
		},
		{
			name:  "owned node with no calendar is unsellable",
			in:    admissionInput(),
			start: weekStart, end: weekEnd, now: testNow,
			want: AdmissionNoCapacity,
		},
		{
			name:  "self_use overlap",
			in:    admissionInput(weeklyWindow(3, "09:00", "17:00", 24), adHocWindow(CalendarKindSelfUse, CalendarStatusDeclared, selfStart, selfEnd, 24)),
			start: selfStart.Add(time.Hour), end: selfStart.Add(2 * time.Hour), now: testNow,
			want: AdmissionSelfUse,
		},
		{
			name:  "cancelled self_use does not block",
			in:    admissionInput(weeklyWindow(3, "09:00", "17:00", 24), adHocWindow(CalendarKindSelfUse, CalendarStatusCancelled, selfStart, selfEnd, 24)),
			start: weekStart, end: weekEnd, now: testNow,
			want: AdmissionAllowed,
		},
		{
			name:  "draining window",
			in:    admissionInput(adHocWindow(CalendarKindSelfUse, CalendarStatusDraining, drainingStart, drainingEnd, 24)),
			start: drainingStart.Add(time.Hour), end: drainingStart.Add(2 * time.Hour), now: testNow,
			want: AdmissionDrain,
		},
		{
			name:  "drained window",
			in:    admissionInput(adHocWindow(CalendarKindSelfUse, CalendarStatusDrained, drainingStart, drainingEnd, 24)),
			start: drainingStart.Add(time.Hour), end: drainingStart.Add(2 * time.Hour), now: testNow,
			want: AdmissionDrain,
		},
		{
			name:  "ad-hoc window inside the lead boundary",
			in:    admissionInput(adHocWindow(CalendarKindSold, CalendarStatusDeclared, shortLeadSoldStart, shortLeadSoldEnd, 24)),
			start: shortLeadSoldStart, end: shortLeadSoldStart.Add(time.Hour), now: testNow,
			want: AdmissionLead,
		},
		{
			name:  "weekly window inside the lead boundary",
			in:    admissionInput(weeklyWindow(1, "00:00", "01:00", 24)),
			start: monStart.Add(-30 * time.Minute), end: monEnd.Add(30 * time.Minute), now: testNow,
			want: AdmissionLead,
		},
		{
			name:  "lead window that the request does not overlap",
			in:    admissionInput(adHocWindow(CalendarKindSold, CalendarStatusDeclared, shortLeadSoldStart, shortLeadSoldEnd, 24)),
			start: weekStart, end: weekStart.Add(time.Hour), now: testNow,
			want: AdmissionNoCapacity, // no sellable coverage for Wednesday
		},
		{
			name:  "zero lead never locks",
			in:    admissionInput(adHocWindow(CalendarKindSold, CalendarStatusDeclared, shortLeadSoldStart, shortLeadSoldEnd, 0)),
			start: shortLeadSoldStart, end: shortLeadSoldStart.Add(time.Hour), now: testNow,
			want: AdmissionAllowed, // sold window covers the request
		},
		{
			name:  "weekly coverage allowed",
			in:    admissionInput(weeklyWindow(3, "09:00", "17:00", 24)),
			start: weekStart, end: weekEnd, now: testNow,
			want: AdmissionAllowed,
		},
		{
			name:  "sold coverage allowed",
			in:    admissionInput(adHocWindow(CalendarKindSold, CalendarStatusDeclared, soldStart, soldEnd, 24)),
			start: soldStart, end: soldStart.Add(time.Hour), now: testNow,
			want: AdmissionAllowed,
		},
		{
			name:  "weekly gap is not coverage",
			in:    admissionInput(weeklyWindow(3, "09:00", "10:00", 24)),
			start: weekStart, end: weekEnd, now: testNow,
			want: AdmissionNoCapacity,
		},
		{
			name:  "request beyond a sold window",
			in:    admissionInput(adHocWindow(CalendarKindSold, CalendarStatusDeclared, soldStart, soldEnd, 24)),
			start: soldEnd.Add(time.Hour), end: soldEnd.Add(2 * time.Hour), now: testNow,
			want: AdmissionNoCapacity,
		},
		{
			name: "self_use wins over drain",
			in: admissionInput(
				adHocWindow(CalendarKindSelfUse, CalendarStatusDeclared, selfStart, selfEnd, 24),
				adHocWindow(CalendarKindSelfUse, CalendarStatusDraining, drainingStart, drainingEnd, 24),
			),
			// Both windows overlap this span: the predicate order is
			// self_use (step 2) before drain (step 3).
			start: selfStart.Add(time.Hour), end: selfStart.Add(2 * time.Hour), now: testNow,
			want: AdmissionSelfUse,
		},
		{
			name: "drain wins over lead",
			in: admissionInput(
				adHocWindow(CalendarKindSelfUse, CalendarStatusDraining, drainingStart, drainingEnd, 24),
				adHocWindow(CalendarKindSold, CalendarStatusDeclared, shortLeadSoldStart, shortLeadSoldEnd, 24),
			),
			start: drainingStart.Add(time.Hour), end: drainingStart.Add(2 * time.Hour), now: testNow,
			want: AdmissionDrain,
		},
		{
			name:  "active self_use is not a drain and not sellable",
			in:    admissionInput(adHocWindow(CalendarKindSelfUse, CalendarStatusActive, selfStart, selfEnd, 24)),
			start: selfStart.Add(time.Hour), end: selfStart.Add(2 * time.Hour), now: testNow,
			want: AdmissionSelfUse,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateAdmission(tc.in, tc.start, tc.end, tc.now)
			if got != tc.want {
				t.Fatalf("outcome = %s, want %s", got, tc.want)
			}
		})
	}
}

// TestWeeklyExpansionDST pins the node-local wall-clock semantics across the
// 2026 fall-back (America/New_York, first Sunday of November): the same
// Friday 12:00-13:00 local window starts at 16:00 UTC before the transition
// and at 17:00 UTC after it.
func TestWeeklyExpansionDST(t *testing.T) {
	w := weeklyWindow(5, "12:00", "13:00", 24)
	loc := tzNY
	spanStart := time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC)
	spanEnd := time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC)
	ivs := weeklyOccurrences(w, loc, spanStart, spanEnd)
	if len(ivs) != 3 { // Oct 30, Nov 6, Nov 13
		t.Fatalf("occurrences = %d, want 3: %v", len(ivs), ivs)
	}
	want := map[string]bool{
		time.Date(2026, 10, 30, 16, 0, 0, 0, time.UTC).Format(time.RFC3339): false, // EDT: UTC-4
		time.Date(2026, 11, 6, 17, 0, 0, 0, time.UTC).Format(time.RFC3339):  false, // EST: UTC-5
		time.Date(2026, 11, 13, 17, 0, 0, 0, time.UTC).Format(time.RFC3339): false,
	}
	for _, iv := range ivs {
		if _, ok := want[iv[0].Format(time.RFC3339)]; !ok {
			t.Fatalf("unexpected occurrence %v", iv[0])
		}
		want[iv[0].Format(time.RFC3339)] = true
	}
	for k, seen := range want {
		if !seen {
			t.Fatalf("missing occurrence %s", k)
		}
	}
}

// TestWindowLocked pins the lead-boundary cancellation lock: only 'declared'
// windows lock, a zero lead never locks, and a past ad-hoc window locks.
func TestWindowLocked(t *testing.T) {
	cases := []struct {
		name   string
		w      CalendarWindow
		now    time.Time
		loc    *time.Location
		locked bool
	}{
		{
			name: "ad-hoc outside lead",
			w:    adHocWindow(CalendarKindSelfUse, CalendarStatusDeclared, testNow.Add(48*time.Hour), testNow.Add(72*time.Hour), 24),
			now:  testNow, loc: tzUTC, locked: false,
		},
		{
			name: "ad-hoc inside lead",
			w:    adHocWindow(CalendarKindSelfUse, CalendarStatusDeclared, testNow.Add(12*time.Hour), testNow.Add(36*time.Hour), 24),
			now:  testNow, loc: tzUTC, locked: true,
		},
		{
			name: "past ad-hoc window locks",
			w:    adHocWindow(CalendarKindSelfUse, CalendarStatusDeclared, testNow.Add(-24*time.Hour), testNow.Add(time.Hour), 24),
			now:  testNow, loc: tzUTC, locked: true,
		},
		{
			name: "zero lead never locks",
			w:    adHocWindow(CalendarKindSelfUse, CalendarStatusDeclared, testNow.Add(time.Hour), testNow.Add(2*time.Hour), 0),
			now:  testNow, loc: tzUTC, locked: false,
		},
		{
			name: "draining window locks",
			w:    adHocWindow(CalendarKindSelfUse, CalendarStatusDraining, testNow.Add(48*time.Hour), testNow.Add(72*time.Hour), 24),
			now:  testNow, loc: tzUTC, locked: true,
		},
		{
			name: "cancelled window locks",
			w:    adHocWindow(CalendarKindSelfUse, CalendarStatusCancelled, testNow.Add(48*time.Hour), testNow.Add(72*time.Hour), 24),
			now:  testNow, loc: tzUTC, locked: true,
		},
		{
			name: "weekly next occurrence inside lead",
			w:    weeklyWindow(1, "00:00", "01:00", 24), // Monday 00:00, 12 h out
			now:  testNow, loc: tzUTC, locked: true,
		},
		{
			name: "weekly next occurrence outside lead",
			w:    weeklyWindow(3, "09:00", "17:00", 24), // Wednesday 09:00, ~3.75 days out
			now:  testNow, loc: tzUTC, locked: false,
		},
		{
			name: "weekly zero lead",
			w:    weeklyWindow(1, "00:00", "01:00", 0),
			now:  testNow, loc: tzUTC, locked: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.w.Locked(tc.now, tc.loc); got != tc.locked {
				t.Fatalf("Locked = %v, want %v", got, tc.locked)
			}
		})
	}
}

// TestUsageCovered pins the undeclared-self-use predicate: use inside ANY
// non-cancelled self_use window (the whole drain lifecycle authorizes owner
// use), a DECLARED weekly occurrence or a DECLARED sold interval is covered;
// anything else is not.
func TestUsageCovered(t *testing.T) {
	self := adHocWindow(CalendarKindSelfUse, CalendarStatusDeclared, testNow, testNow.Add(12*time.Hour), 24)
	selfActive := self
	selfActive.Status = CalendarStatusActive
	selfCancelled := self
	selfCancelled.Status = CalendarStatusCancelled
	weekly := weeklyWindow(3, "09:00", "17:00", 24)
	weeklyCancelled := weekly
	weeklyCancelled.Status = CalendarStatusCancelled
	sold := adHocWindow(CalendarKindSold, CalendarStatusDeclared, testNow.Add(24*time.Hour), testNow.Add(36*time.Hour), 24)
	soldCancelled := sold
	soldCancelled.Status = CalendarStatusCancelled
	weekStart := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)

	cases := []struct {
		name    string
		windows []CalendarWindow
		start   time.Time
		end     time.Time
		covered bool
	}{
		{name: "declared self_use", windows: []CalendarWindow{self}, start: testNow.Add(time.Hour), end: testNow.Add(2 * time.Hour), covered: true},
		{name: "active self_use", windows: []CalendarWindow{selfActive}, start: testNow.Add(time.Hour), end: testNow.Add(2 * time.Hour), covered: true},
		{name: "cancelled self_use only", windows: []CalendarWindow{selfCancelled}, start: testNow.Add(time.Hour), end: testNow.Add(2 * time.Hour), covered: false},
		{name: "weekly occurrence", windows: []CalendarWindow{weekly}, start: weekStart, end: weekStart.Add(time.Hour), covered: true},
		{name: "weekly gap", windows: []CalendarWindow{weekly}, start: weekStart.Add(8 * time.Hour), end: weekStart.Add(9 * time.Hour), covered: false},
		{name: "cancelled weekly", windows: []CalendarWindow{weeklyCancelled}, start: weekStart, end: weekStart.Add(time.Hour), covered: false},
		{name: "declared sold", windows: []CalendarWindow{sold}, start: sold.StartsAt.Add(time.Hour), end: sold.StartsAt.Add(2 * time.Hour), covered: true},
		{name: "cancelled sold", windows: []CalendarWindow{soldCancelled}, start: sold.StartsAt.Add(time.Hour), end: sold.StartsAt.Add(2 * time.Hour), covered: false},
		{name: "no windows", windows: nil, start: testNow, end: testNow.Add(time.Hour), covered: false},
		{name: "window that misses", windows: []CalendarWindow{self}, start: testNow.Add(12 * time.Hour), end: testNow.Add(13 * time.Hour), covered: false},
		{name: "window straddling the batch edge", windows: []CalendarWindow{self}, start: testNow.Add(11 * time.Hour), end: testNow.Add(13 * time.Hour), covered: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := UsageCovered(tc.windows, tzUTC, tc.start, tc.end); got != tc.covered {
				t.Fatalf("covered = %v, want %v", got, tc.covered)
			}
		})
	}
}

// TestRunCalendarDrain pins one tick of the calendar.drain worker: the three
// guarded scans each move their due windows exactly once (idempotent
// no-ops report ok=false and add nothing), and the configured drain lead is
// passed to the due-window scan.
func TestRunCalendarDrain(t *testing.T) {
	t.Run("transitions counted once", func(t *testing.T) {
		due := []CalendarWindow{
			adHocWindow(CalendarKindSelfUse, CalendarStatusDeclared, testNow.Add(30*time.Minute), testNow.Add(90*time.Minute), 24),
			adHocWindow(CalendarKindSelfUse, CalendarStatusDeclared, testNow.Add(45*time.Minute), testNow.Add(105*time.Minute), 24),
		}
		store := &fakeLessorStore{
			drainDue:        due,
			markDrainingOK:  true,
			markActiveOK:    true,
			markCancelledOK: true,
		}
		cat := &fakeLessorCatalog{}
		svc := newTestService(t, store, cat)
		res, err := svc.RunCalendarDrain(context.Background())
		if err != nil {
			t.Fatalf("RunCalendarDrain: %v", err)
		}
		if res.Draining != 2 || res.Started != 0 || res.Ended != 0 {
			t.Fatalf("result = %+v, want draining=2 only", res)
		}
		if store.lastDrainLead != DefaultDrainLead {
			t.Fatalf("drain lead = %v, want default %v", store.lastDrainLead, DefaultDrainLead)
		}
	})
	t.Run("configured lead propagates", func(t *testing.T) {
		store := &fakeLessorStore{}
		cat := &fakeLessorCatalog{}
		svc, err := NewService(store, Config{
			Now:       func() time.Time { return testNow },
			Catalog:   cat,
			DrainLead: 30 * time.Minute,
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		if _, err := svc.RunCalendarDrain(context.Background()); err != nil {
			t.Fatalf("RunCalendarDrain: %v", err)
		}
		if store.lastDrainLead != 30*time.Minute {
			t.Fatalf("drain lead = %v, want 30m", store.lastDrainLead)
		}
	})
	t.Run("idempotent no-op adds nothing", func(t *testing.T) {
		store := &fakeLessorStore{
			drainDue:       []CalendarWindow{adHocWindow(CalendarKindSelfUse, CalendarStatusDeclared, testNow, testNow.Add(time.Hour), 24)},
			markDrainingOK: false, // a concurrent tick already moved the window
		}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		res, err := svc.RunCalendarDrain(context.Background())
		if err != nil {
			t.Fatalf("RunCalendarDrain: %v", err)
		}
		if res.Draining != 0 {
			t.Fatalf("draining = %d, want 0 for a no-op tick", res.Draining)
		}
	})
	t.Run("scan error propagates", func(t *testing.T) {
		// markErr is only reached after a successful scan; use a store that
		// fails inside the first scan instead.
		svc, err := NewService(&scanFailStore{}, Config{
			Now:     func() time.Time { return testNow },
			Catalog: &fakeLessorCatalog{},
		})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		if _, err := svc.RunCalendarDrain(context.Background()); err == nil {
			t.Fatal("expected a scan error")
		}
	})
}

// scanFailStore fails the first drain scan (ListDueDrainWindows).
type scanFailStore struct {
	fakeLessorStore
}

func (scanFailStore) ListDueDrainWindows(context.Context, time.Time, time.Duration) ([]CalendarWindow, error) {
	return nil, errors.New("boom")
}

// TestDeclareCalendarWindow pins the service fast path: actor resolution,
// the field validation BEFORE the store is touched, the newID prefix, and
// the store params carrying the acting wallet/agent/owner.
func TestDeclareCalendarWindow(t *testing.T) {
	ctx := context.Background()
	wd := 3
	t.Run("actor error passes through", func(t *testing.T) {
		store := &fakeLessorStore{actorErr: ErrAgentNotFound}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.DeclareCalendarWindow(ctx, "ag_1", DeclareParams{Kind: "weekly", Weekday: &wd, StartLocal: "09:00", EndLocal: "17:00"}); !errors.Is(err, ErrAgentNotFound) {
			t.Fatalf("err = %v, want ErrAgentNotFound", err)
		}
		if store.declareCalled {
			t.Fatal("store must not be called when the actor is missing")
		}
	})
	t.Run("empty node id is invalid", func(t *testing.T) {
		store := &fakeLessorStore{actor: ActorContext{AgentID: "ag_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"}}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.DeclareCalendarWindow(ctx, "ag_1", DeclareParams{NodeID: " ", Kind: "weekly", Weekday: &wd, StartLocal: "09:00", EndLocal: "17:00"}); !errors.Is(err, ErrCalendarInvalid) {
			t.Fatalf("err = %v, want ErrCalendarInvalid", err)
		}
		if store.declareCalled {
			t.Fatal("store must not be called on invalid input")
		}
	})
	t.Run("invalid kind is invalid before the store", func(t *testing.T) {
		store := &fakeLessorStore{actor: ActorContext{AgentID: "ag_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"}}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.DeclareCalendarWindow(ctx, "ag_1", DeclareParams{NodeID: "nd_1", Kind: "holiday"}); !errors.Is(err, ErrCalendarInvalid) {
			t.Fatalf("err = %v, want ErrCalendarInvalid", err)
		}
		if store.declareCalled {
			t.Fatal("store must not be called on invalid input")
		}
	})
	t.Run("happy path", func(t *testing.T) {
		store := &fakeLessorStore{actor: ActorContext{AgentID: "ag_1", WalletID: "w_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"}}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		w, err := svc.DeclareCalendarWindow(ctx, "ag_1", DeclareParams{
			NodeID: "nd_1", Kind: "weekly", Weekday: &wd, StartLocal: "09:00", EndLocal: "17:00",
		})
		if err != nil {
			t.Fatalf("DeclareCalendarWindow: %v", err)
		}
		if !strings.HasPrefix(w.ID, "na") {
			t.Fatalf("window id %q must be prefixed 'na'", w.ID)
		}
		p := store.declareParams
		if p.OwnerID != "u_1" || p.ProfileRegion != "cn-gd" || p.WalletID != "w_1" || p.AgentID != "ag_1" {
			t.Fatalf("store params = %+v, want actor context", p)
		}
		if p.Window.OwnerID != "u_1" || p.Window.NodeID != "nd_1" || p.Window.Kind != CalendarKindWeekly {
			t.Fatalf("store window = %+v", p.Window)
		}
		if !p.Now.Equal(testNow) {
			t.Fatalf("store now = %v, want %v", p.Now, testNow)
		}
	})
	t.Run("store rejection passes through", func(t *testing.T) {
		store := &fakeLessorStore{
			actor:      ActorContext{AgentID: "ag_1", WalletID: "w_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"},
			declareErr: ErrCalendarOverlap,
		}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.DeclareCalendarWindow(ctx, "ag_1", DeclareParams{
			NodeID: "nd_1", Kind: "weekly", Weekday: &wd, StartLocal: "09:00", EndLocal: "17:00",
		}); !errors.Is(err, ErrCalendarOverlap) {
			t.Fatalf("err = %v, want ErrCalendarOverlap", err)
		}
	})
}

// TestCancelCalendarWindow pins the cancel fast path: the no-oracle sentinel
// for an empty id (before the store), store error pass-through, and the
// happy path.
func TestCancelCalendarWindow(t *testing.T) {
	ctx := context.Background()
	t.Run("empty window id is a no-oracle 404 sentinel", func(t *testing.T) {
		store := &fakeLessorStore{actor: ActorContext{AgentID: "ag_1", AgentStatus: "active"}}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.CancelCalendarWindow(ctx, "ag_1", "  "); !errors.Is(err, ErrCalendarWindowNotFound) {
			t.Fatalf("err = %v, want ErrCalendarWindowNotFound", err)
		}
		if store.cancelCalled {
			t.Fatal("store must not be called for an empty window id")
		}
	})
	t.Run("actor error passes through", func(t *testing.T) {
		store := &fakeLessorStore{actorErr: ErrAgentNotFound}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.CancelCalendarWindow(ctx, "ag_1", "na_1"); !errors.Is(err, ErrAgentNotFound) {
			t.Fatalf("err = %v, want ErrAgentNotFound", err)
		}
	})
	t.Run("locked window passes through", func(t *testing.T) {
		store := &fakeLessorStore{
			actor:     ActorContext{AgentID: "ag_1", WalletID: "w_1", UserID: "u_1", AgentStatus: "active"},
			cancelErr: ErrCalendarLocked,
		}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.CancelCalendarWindow(ctx, "ag_1", "na_1"); !errors.Is(err, ErrCalendarLocked) {
			t.Fatalf("err = %v, want ErrCalendarLocked", err)
		}
		if store.cancelParams.OwnerID != "u_1" || store.cancelParams.WalletID != "w_1" || store.cancelParams.AgentID != "ag_1" {
			t.Fatalf("cancel params = %+v, want actor context", store.cancelParams)
		}
	})
	t.Run("happy path returns the cancelled window", func(t *testing.T) {
		w := adHocWindow(CalendarKindSelfUse, CalendarStatusDeclared, testNow.Add(48*time.Hour), testNow.Add(72*time.Hour), 24)
		w.ID = "na_1"
		store := &fakeLessorStore{
			actor:           ActorContext{AgentID: "ag_1", WalletID: "w_1", UserID: "u_1", AgentStatus: "active"},
			calendarWindows: []CalendarWindow{w},
		}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		got, err := svc.CancelCalendarWindow(ctx, "ag_1", "na_1")
		if err != nil {
			t.Fatalf("CancelCalendarWindow: %v", err)
		}
		if got.Status != CalendarStatusCancelled {
			t.Fatalf("status = %q, want cancelled", got.Status)
		}
	})
	t.Run("unknown window is a no-oracle 404 sentinel", func(t *testing.T) {
		store := &fakeLessorStore{actor: ActorContext{AgentID: "ag_1", WalletID: "w_1", UserID: "u_1", AgentStatus: "active"}}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.CancelCalendarWindow(ctx, "ag_1", "na_missing"); !errors.Is(err, ErrCalendarWindowNotFound) {
			t.Fatalf("err = %v, want ErrCalendarWindowNotFound", err)
		}
	})
}

// TestListCalendarWindows pins the owner-only read: the store is called with
// the acting owner (never the agent id) and errors pass through.
func TestListCalendarWindows(t *testing.T) {
	ctx := context.Background()
	store := &fakeLessorStore{actor: ActorContext{AgentID: "ag_1", UserID: "u_1", AgentStatus: "active"}}
	svc := newTestService(t, store, &fakeLessorCatalog{})
	if _, err := svc.ListCalendarWindows(ctx, "ag_1"); err != nil {
		t.Fatalf("ListCalendarWindows: %v", err)
	}
	if store.listCalledOwner != "u_1" {
		t.Fatalf("store owner = %q, want u_1", store.listCalledOwner)
	}
	store2 := &fakeLessorStore{actor: ActorContext{AgentID: "ag_1", UserID: "u_1", AgentStatus: "active"}, listCalendarErr: errors.New("db")}
	svc2 := newTestService(t, store2, &fakeLessorCatalog{})
	if _, err := svc2.ListCalendarWindows(ctx, "ag_1"); err == nil || err.Error() != "db" {
		t.Fatalf("err = %v, want the store error", err)
	}
}

// TestAdmissionCheck pins the service wrapper: the store's admission state is
// evaluated with the service clock, and store errors surface unchanged with a
// fail-closed outcome.
func TestAdmissionCheck(t *testing.T) {
	ctx := context.Background()
	t.Run("platform node allowed", func(t *testing.T) {
		store := &fakeLessorStore{admission: AdmissionInput{NodeExists: true}}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		out, err := svc.AdmissionCheck(ctx, "nd_1", testNow, testNow.Add(time.Hour))
		if err != nil {
			t.Fatalf("AdmissionCheck: %v", err)
		}
		if out != AdmissionAllowed {
			t.Fatalf("outcome = %s, want allowed", out)
		}
	})
	t.Run("self_use outcome", func(t *testing.T) {
		w := adHocWindow(CalendarKindSelfUse, CalendarStatusDeclared, testNow, testNow.Add(12*time.Hour), 24)
		store := &fakeLessorStore{admission: admissionInput(w)}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		out, err := svc.AdmissionCheck(ctx, "nd_1", testNow.Add(time.Hour), testNow.Add(2*time.Hour))
		if err != nil {
			t.Fatalf("AdmissionCheck: %v", err)
		}
		if out != AdmissionSelfUse {
			t.Fatalf("outcome = %s, want self_use", out)
		}
	})
	t.Run("store error is fail-closed", func(t *testing.T) {
		store := &fakeLessorStore{admissionErr: errors.New("db down")}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		out, err := svc.AdmissionCheck(ctx, "nd_1", testNow, testNow.Add(time.Hour))
		if err == nil || err.Error() != "db down" {
			t.Fatalf("err = %v, want the store error", err)
		}
		if out != AdmissionNoCapacity {
			t.Fatalf("outcome = %s, want no_capacity (fail closed)", out)
		}
	})
}

// TestWeeklyOccurrencesRejectsUnnormalizedDriverForm (B3-04 fix round 2):
// the Postgres driver returns weekly wall clocks as 'HH24:MI:SS' and the db
// layer (normalizeWallClock) strips the seconds BEFORE the predicate sees
// them. If an un-normalized form ever reaches weeklyOccurrences or
// nextWeeklyOccurrence (the windowLocked / lead path), parseWallClock
// rejects it and the window expands to ZERO occurrences: a fail-closed miss
// (no_capacity), never a silently wrong window.
func TestWeeklyOccurrencesRejectsUnnormalizedDriverForm(t *testing.T) {
	weekday := 5
	startLocal := "22:00:00" // the driver's un-normalized form
	endLocal := "23:00:00"
	w := CalendarWindow{
		Kind: CalendarKindWeekly, Status: CalendarStatusDeclared,
		Weekday: &weekday, StartLocal: &startLocal, EndLocal: &endLocal,
	}
	spanStart := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	spanEnd := spanStart.Add(48 * time.Hour)
	if ivs := weeklyOccurrences(w, time.UTC, spanStart, spanEnd); len(ivs) != 0 {
		t.Fatalf("un-normalized driver form expanded to %d occurrences, want 0 (parseWallClock rejects seconds)", len(ivs))
	}
	if s := nextWeeklyOccurrence(w, time.UTC, spanStart); !s.IsZero() {
		t.Fatalf("nextWeeklyOccurrence (windowLocked/lead path) = %v, want zero (rejected)", s)
	}
}
