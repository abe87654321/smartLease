// Sale calendar, admission and self-use drain (v1.2 Tier 3, B3-04 —
// DESIGN.md §9.3/§10.1, IMPLEMENTATION.md §6.15).
//
// The owner declares availability on their own nodes:
//   - kind 'weekly'   recurring sellable window (weekday 0..6, 0 = Sunday,
//     node-local wall-clock start/end, 1 h granularity)
//   - kind 'self_use' ad-hoc self-use window (exact UTC, 1 h granularity) —
//     blocks sale and triggers the drain handshake
//   - kind 'sold'     ad-hoc one-shot sale window (exact UTC, 1 h granularity)
//
// Rules (decision B, DECISIONS B3-01):
//   - windows are 1 h aligned; a self_use/sold window may not overlap another
//     self_use/sold window of the same node (a weekly window may underlap
//     ad-hoc windows — the ad-hoc one wins at admission);
//   - minimum lead time default 24 h, per-row min_lead_hours: a window may
//     only be created while >= its lead time is left, and is LOCKED (no
//     cancel) once inside its lead boundary — no silent change under a
//     renter's feet;
//   - owner-only writes; cross-owner access is a 404 no-oracle (hard rule:
//     existence is never revealed); window node region == profile region
//     (hard rule 10), re-checked under the node row lock.
//
// Admission is a deterministic shared predicate (lease scheduling, renewal,
// token session creation, the future B4 router):
//
//	AdmissionCheck(nodeID, [start, end), now) -> allowed | self_use |
//	drain | lead | no_capacity
//
// Platform nodes (owner_id NULL, no calendar) always return allowed —
// today's admission path is unchanged. Every rejection maps to 409
// NO_CAPACITY at the API layer (DECISIONS B3-01 fix round 1, Q2).
package lessor

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Calendar kinds (node_availability.kind).
const (
	CalendarKindWeekly  = "weekly"
	CalendarKindSelfUse = "self_use"
	CalendarKindSold    = "sold"
)

// Window statuses (node_availability.status). self_use windows walk
// declared -> draining -> drained -> active -> cancelled; weekly and sold
// windows stay 'declared' until cancelled.
const (
	CalendarStatusDeclared  = "declared"
	CalendarStatusDraining  = "draining"
	CalendarStatusDrained   = "drained"
	CalendarStatusActive    = "active"
	CalendarStatusCancelled = "cancelled"
)

const (
	// DefaultMinLeadHours is the default per-window minimum lead time
	// (decision B: 24 h, configurable per row).
	DefaultMinLeadHours = 24
	// DefaultDrainLead is the default self-use drain lead (DECISIONS B3-01:
	// 15 min, configurable server-side).
	DefaultDrainLead = 15 * time.Minute
	// maxCalendarSpanDays bounds the day-by-day weekly expansion. Lease
	// periods and session TTLs are far below this; a request beyond it is
	// treated as unsellable (fail closed, deterministic).
	maxCalendarSpanDays = 3660
)

var (
	// ErrCalendarWindowNotFound is the no-oracle sentinel for calendar
	// writes that reference a window: unknown id, cross-owner window, or a
	// window whose node is invisible to the actor. Every case maps to the
	// same 404 (existence is never revealed).
	ErrCalendarWindowNotFound = errors.New("lessor: calendar window not found")
	// ErrCalendarOverlap is returned when a new self_use/sold window
	// overlaps another non-cancelled self_use/sold window of the node.
	// Maps to 409.
	ErrCalendarOverlap = errors.New("lessor: calendar windows overlap")
	// ErrCalendarLead is returned when a window is created with less than
	// its minimum lead time remaining. Maps to 409.
	ErrCalendarLead = errors.New("lessor: window does not satisfy its minimum lead time")
	// ErrCalendarLocked is returned when a window is cancelled inside its
	// lead boundary (or in a state that no longer allows cancellation).
	// Maps to 409 — no silent change under a renter's feet.
	ErrCalendarLocked = errors.New("lessor: calendar window is locked")
	// ErrCalendarInvalid is returned for malformed calendar fields (bad
	// kind, missing kind fields, sub-hour granularity). Maps to 400.
	ErrCalendarInvalid = errors.New("lessor: invalid calendar window")
)

// CalendarWindow is one node_availability row. Ad-hoc windows (self_use,
// sold) carry StartsAt/EndsAt (UTC); weekly windows carry Weekday (0..6,
// 0 = Sunday) plus StartLocal/EndLocal node-local wall-clock "HH:MM"
// strings (1 h aligned).
type CalendarWindow struct {
	ID           string
	NodeID       string
	OwnerID      string
	Kind         string
	Weekday      *int
	StartLocal   *string
	EndLocal     *string
	StartsAt     time.Time
	EndsAt       time.Time
	Status       string
	MinLeadHours int
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// isAdHoc reports whether the window is an ad-hoc (exact UTC) window.
func (w CalendarWindow) isAdHoc() bool {
	return w.Kind == CalendarKindSelfUse || w.Kind == CalendarKindSold
}

// IsAdHoc reports whether the window is an ad-hoc (exact UTC) window
// (self_use or sold) as opposed to a recurring weekly window.
func (w CalendarWindow) IsAdHoc() bool {
	return w.isAdHoc()
}

// NextStart returns the window's next start at or after now: ad-hoc windows
// return StartsAt (zero when unset); weekly windows return the start of the
// next occurrence at or after now in the node-local zone.
func (w CalendarWindow) NextStart(now time.Time, loc *time.Location) time.Time {
	return w.nextStart(now, loc)
}

// LeadDuration returns the window's minimum lead as a duration.
func (w CalendarWindow) LeadDuration() time.Duration {
	return w.leadDuration()
}

// OverlapsInterval reports whether the window intersects [start, end).
func (w CalendarWindow) OverlapsInterval(loc *time.Location, start, end time.Time) bool {
	return w.overlapsInterval(loc, start, end)
}

// Locked reports whether the window is inside (or past) its lead boundary and
// therefore no longer cancellable (a non-declared window is always locked).
func (w CalendarWindow) Locked(now time.Time, loc *time.Location) bool {
	return w.windowLocked(now, loc)
}

// WeekdayText renders the weekday for the database (the empty string when unset).
func (w CalendarWindow) WeekdayText() string {
	if w.Weekday == nil {
		return ""
	}
	return strconv.Itoa(*w.Weekday)
}

// StartLocalText / EndLocalText render the weekly wall-clock fields for the
// database (the empty string when unset; ad-hoc windows carry none).
func (w CalendarWindow) StartLocalText() string {
	if w.StartLocal == nil {
		return ""
	}
	return *w.StartLocal
}

func (w CalendarWindow) EndLocalText() string {
	if w.EndLocal == nil {
		return ""
	}
	return *w.EndLocal
}

// AdmissionInputFromNodeRow maps a node admission context (the shared fields
// of the lock-free and FOR UPDATE query variants) plus the node's
// non-cancelled windows to the §6.15 admission input.
func AdmissionInputFromNodeRow(nodeExists bool, status, ownerID, timezone string, retiring bool, windows []CalendarWindow) AdmissionInput {
	return AdmissionInput{
		NodeExists:   nodeExists,
		NodeDisabled: status == NodeStatusDisabled,
		NodeRetiring: retiring,
		OwnerID:      ownerID,
		TimeZone:     timezone,
		Windows:      windows,
	}
}

// NodeStatusDisabled is the nodes.status value that fails §6.15 admission
// (duplicated as a constant here: internal/lessor must not import
// internal/nodes).
const NodeStatusDisabled = "disabled"

// leadDuration returns the window's minimum lead as a duration.
func (w CalendarWindow) leadDuration() time.Duration {
	if w.MinLeadHours <= 0 {
		return 0
	}
	return time.Duration(w.MinLeadHours) * time.Hour
}

// nextStart returns the window's next start at or after now: ad-hoc windows
// return StartsAt (zero when unset); weekly windows return the start of the
// next occurrence at or after now.
func (w CalendarWindow) nextStart(now time.Time, loc *time.Location) time.Time {
	if w.isAdHoc() {
		return w.StartsAt
	}
	return nextWeeklyOccurrence(w, loc, now)
}

// overlapsInterval reports whether the window intersects [start, end):
// ad-hoc windows compare their UTC interval; weekly windows compare the
// occurrences that intersect the interval (node-local wall clock).
func (w CalendarWindow) overlapsInterval(loc *time.Location, start, end time.Time) bool {
	if w.isAdHoc() {
		return !w.StartsAt.IsZero() && w.StartsAt.Before(end) && start.Before(w.EndsAt)
	}
	return len(weeklyOccurrences(w, loc, start, end)) > 0
}

// windowLocked reports whether the window is inside (or past) its lead
// boundary and therefore no longer cancellable. A non-declared window is
// always locked (only 'declared' windows may be cancelled).
func (w CalendarWindow) windowLocked(now time.Time, loc *time.Location) bool {
	if w.Status != CalendarStatusDeclared {
		return true
	}
	lead := w.leadDuration()
	if lead <= 0 {
		return false
	}
	s := w.nextStart(now, loc)
	if s.IsZero() {
		return true
	}
	return !s.After(now.Add(lead))
}

// parseWallClock parses a "HH:MM" wall-clock string — the stored weekly
// window format. A third component (seconds) is REJECTED, not tolerated:
// weekly windows are 1 h aligned, the validation layer only ever writes
// "HH:00", and silently dropping seconds would let a non-hour-aligned window
// be stored that the 1 h alignment invariant says cannot exist.
func parseWallClock(s string) (hour, minute int, err error) {
	s = strings.TrimSpace(s)
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("%w: wall clock %q must be HH:MM (seconds are not allowed)", ErrCalendarInvalid, s)
	}
	vals := make([]int, len(parts))
	for i, p := range parts {
		if len(p) != 2 {
			return 0, 0, fmt.Errorf("%w: wall clock %q must be HH:MM", ErrCalendarInvalid, s)
		}
		c0, c1 := p[0], p[1]
		if c0 < '0' || c0 > '9' || c1 < '0' || c1 > '9' {
			return 0, 0, fmt.Errorf("%w: wall clock %q must be HH:MM", ErrCalendarInvalid, s)
		}
		v := int(c0-'0')*10 + int(c1-'0')
		if i == 0 && v > 23 {
			return 0, 0, fmt.Errorf("%w: wall clock %q has an invalid hour", ErrCalendarInvalid, s)
		}
		if i == 1 && v > 59 {
			return 0, 0, fmt.Errorf("%w: wall clock %q has an invalid minute", ErrCalendarInvalid, s)
		}
		vals[i] = v
	}
	return vals[0], vals[1], nil
}

// isHourAligned reports whether t sits exactly on an hour boundary.
func isHourAligned(t time.Time) bool {
	return t.Minute() == 0 && t.Second() == 0 && t.Nanosecond() == 0
}

// weeklyOccurrences returns the UTC intervals of every occurrence of a
// weekly window that intersects [spanStart, spanEnd), expanded in the
// node's local timezone (wall-clock semantics, DST-safe via time.Date).
// Weekly windows never cross midnight: ValidateCalendarDeclare rejects
// start_local >= end_local, so every occurrence fits inside one local day
// (the `!e.After(s)` guard below is defense in depth against rows written
// before that validation existed).
func weeklyOccurrences(w CalendarWindow, loc *time.Location, spanStart, spanEnd time.Time) [][2]time.Time {
	if w.Weekday == nil || w.StartLocal == nil || w.EndLocal == nil {
		return nil
	}
	h1, m1, err := parseWallClock(*w.StartLocal)
	if err != nil {
		return nil
	}
	h2, m2, err := parseWallClock(*w.EndLocal)
	if err != nil {
		return nil
	}
	out := make([][2]time.Time, 0, 4)
	days := 0
	for day := localMidnight(loc, spanStart); !day.After(localMidnight(loc, spanEnd)); day = day.AddDate(0, 0, 1) {
		if days >= maxCalendarSpanDays+1 {
			return out
		}
		days++
		if int(day.Weekday()) != *w.Weekday {
			continue
		}
		s := time.Date(day.Year(), day.Month(), day.Day(), h1, m1, 0, 0, loc).UTC()
		e := time.Date(day.Year(), day.Month(), day.Day(), h2, m2, 0, 0, loc).UTC()
		if !e.After(s) {
			continue
		}
		if e.After(spanStart) && s.Before(spanEnd) {
			out = append(out, [2]time.Time{s, e})
		}
	}
	return out
}

// nextWeeklyOccurrence returns the start of the first occurrence of a
// weekly window at or after now (always within 7 days).
func nextWeeklyOccurrence(w CalendarWindow, loc *time.Location, now time.Time) time.Time {
	if w.Weekday == nil || w.StartLocal == nil || w.EndLocal == nil {
		return time.Time{}
	}
	h1, m1, err := parseWallClock(*w.StartLocal)
	if err != nil {
		return time.Time{}
	}
	for i := 0; i < 7; i++ {
		day := localMidnight(loc, now).AddDate(0, 0, i)
		if int(day.Weekday()) != *w.Weekday {
			continue
		}
		s := time.Date(day.Year(), day.Month(), day.Day(), h1, m1, 0, 0, loc).UTC()
		if !s.Before(now) {
			return s
		}
	}
	return time.Time{}
}

func localMidnight(loc *time.Location, t time.Time) time.Time {
	local := t.In(loc)
	return time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc)
}

// coversSellable reports whether the whole interval [start, end) is covered
// by declared sellable windows: 'sold' ad-hoc intervals plus the weekly
// occurrences that intersect the interval (ad-hoc windows win at admission,
// so self_use windows never count as sellable).
func coversSellable(windows []CalendarWindow, loc *time.Location, start, end time.Time) bool {
	if start.IsZero() || end.IsZero() || !end.After(start) {
		return false
	}
	if end.Sub(start) > maxCalendarSpanDays*24*time.Hour {
		return false
	}
	ivs := make([][2]time.Time, 0, len(windows))
	for i := range windows {
		w := &windows[i]
		if w.Status != CalendarStatusDeclared {
			continue
		}
		switch w.Kind {
		case CalendarKindSold:
			if w.StartsAt.IsZero() || w.EndsAt.IsZero() {
				continue
			}
			ivs = append(ivs, [2]time.Time{w.StartsAt, w.EndsAt})
		case CalendarKindWeekly:
			ivs = append(ivs, weeklyOccurrences(*w, loc, start, end)...)
		}
	}
	sort.Slice(ivs, func(i, j int) bool {
		if !ivs[i][0].Equal(ivs[j][0]) {
			return ivs[i][0].Before(ivs[j][0])
		}
		return ivs[i][1].Before(ivs[j][1])
	})
	cur := start
	for _, iv := range ivs {
		if iv[0].After(cur) {
			return false // gap before the next sellable interval
		}
		if iv[1].After(cur) {
			cur = iv[1]
		}
		if !cur.Before(end) {
			return true
		}
	}
	return !cur.Before(end)
}

// UsageCovered reports whether the runtime-usage interval [start, end)
// overlaps any window that authorizes use on the node: a self_use window (any
// non-cancelled status — the whole declared lifecycle authorizes owner use),
// a DECLARED weekly occurrence, or a declared sold interval. This is the
// undeclared-self-use predicate (§6.15): owner runtime use outside ANY
// declared window is a reputation violation (a violation is handled by
// reputation/admin, never by the calendar).
func UsageCovered(windows []CalendarWindow, loc *time.Location, start, end time.Time) bool {
	for i := range windows {
		w := &windows[i]
		if w.Status == CalendarStatusCancelled {
			continue
		}
		switch w.Kind {
		case CalendarKindSelfUse:
			if !w.StartsAt.IsZero() && w.StartsAt.Before(end) && start.Before(w.EndsAt) {
				return true
			}
		case CalendarKindWeekly:
			if w.Status == CalendarStatusDeclared && len(weeklyOccurrences(*w, loc, start, end)) > 0 {
				return true
			}
		case CalendarKindSold:
			if w.Status == CalendarStatusDeclared && !w.StartsAt.IsZero() && w.StartsAt.Before(end) && start.Before(w.EndsAt) {
				return true
			}
		}
	}
	return false
}

// AdmissionOutcome is the deterministic result of the shared admission
// predicate (§6.15). Every outcome other than Allowed maps to 409
// NO_CAPACITY on the lease and session paths (DECISIONS B3-01 fix round 1,
// Q2); renewal treats them as a HARD 409 (never pending_confirmation).
type AdmissionOutcome string

const (
	// AdmissionAllowed means the node may serve the window.
	AdmissionAllowed AdmissionOutcome = "allowed"
	// AdmissionSelfUse: a declared or active self-use window overlaps the
	// request (owner use scheduled or in progress).
	AdmissionSelfUse AdmissionOutcome = "self_use"
	// AdmissionDrain: a draining/drained window overlaps the request (the
	// in-flight drain handshake).
	AdmissionDrain AdmissionOutcome = "drain"
	// AdmissionLead: the request overlaps a window whose next start is
	// inside the window's minimum-lead boundary (the window is locking —
	// no new sales start inside its lead).
	AdmissionLead AdmissionOutcome = "lead"
	// AdmissionNoCapacity: the node is missing/disabled/retiring, has no
	// declared sellable window covering the request, or no calendar at all.
	AdmissionNoCapacity AdmissionOutcome = "no_capacity"
)

// AdmissionInput is the database-fetched admission state for one node. The
// callers (lessor service, node heartbeat, renewal, session creation) load
// it through internal/db.AdmissionContext so the predicate itself stays
// pure and unit-testable.
type AdmissionInput struct {
	NodeExists   bool
	NodeDisabled bool
	NodeRetiring bool
	// OwnerID is the node owner ("" = platform node: today's admission
	// path, always allowed).
	OwnerID  string
	TimeZone string // IANA zone of the node region (weekly expansion)
	Windows  []CalendarWindow
}

// EvaluateAdmission applies the §6.15 predicate in its fixed order:
//  1. node exists, not disabled, not retiring -> otherwise no_capacity
//  2. any self_use window in 'declared' or 'active' status overlapping
//     [start, end) -> self_use
//  3. any window in 'draining'/'drained' overlapping -> drain (only self_use
//     windows walk the drain lifecycle, so this is the in-flight handshake:
//     it is checked AFTER step 2 because a declared/active self_use window
//     outranks its own drain state at admission)
//  4. any window starting within its min_lead_hours of now that overlaps ->
//     lead
//  5. the window must fit a declared sellable window (weekly coverage or a
//     sold ad-hoc window) -> otherwise no_capacity
//
// A platform node (OwnerID "") short-circuits to allowed after step 1:
// platform nodes have no calendar and keep today's admission behaviour.
func EvaluateAdmission(in AdmissionInput, start, end, now time.Time) AdmissionOutcome {
	if start.IsZero() || end.IsZero() || !end.After(start) {
		return AdmissionNoCapacity
	}
	if !in.NodeExists || in.NodeDisabled || in.NodeRetiring {
		return AdmissionNoCapacity
	}
	if in.OwnerID == "" {
		return AdmissionAllowed
	}
	loc, err := time.LoadLocation(in.TimeZone)
	if err != nil {
		return AdmissionNoCapacity // fail closed on an unknown region zone
	}
	windows := in.Windows
	for i := range windows {
		w := &windows[i]
		// Step 2 covers the owner-use states that are NOT the in-flight
		// drain handshake: a 'declared' window (owner use scheduled) and an
		// 'active' window (owner use in progress). Draining/drained windows
		// fall through to step 3 — only they can reach those statuses.
		if w.Kind == CalendarKindSelfUse &&
			(w.Status == CalendarStatusDeclared || w.Status == CalendarStatusActive) &&
			w.overlapsInterval(loc, start, end) {
			return AdmissionSelfUse
		}
	}
	for i := range windows {
		w := &windows[i]
		if (w.Status == CalendarStatusDraining || w.Status == CalendarStatusDrained) &&
			w.overlapsInterval(loc, start, end) {
			return AdmissionDrain
		}
	}
	for i := range windows {
		w := &windows[i]
		if w.Status == CalendarStatusCancelled {
			continue
		}
		lead := w.leadDuration()
		if lead <= 0 {
			continue
		}
		s := w.nextStart(now, loc)
		if s.IsZero() {
			continue
		}
		if !s.Before(now) && !s.After(now.Add(lead)) && w.overlapsInterval(loc, start, end) {
			return AdmissionLead
		}
	}
	if !coversSellable(windows, loc, start, end) {
		return AdmissionNoCapacity
	}
	return AdmissionAllowed
}

// ValidateCalendarDeclare is the service-level (fast-path) field validation
// of a calendar declaration. It returns the normalised window fields. The
// overlap/lead checks are re-run authoritatively by the store under the node
// row lock (the node's region timezone comes from the database, never from
// the client — hard rule 10).
func ValidateCalendarDeclare(in DeclareParams, now time.Time) (CalendarWindow, error) {
	kind := strings.TrimSpace(in.Kind)
	switch kind {
	case CalendarKindWeekly, CalendarKindSelfUse, CalendarKindSold:
	default:
		return CalendarWindow{}, fmt.Errorf("%w: kind must be weekly, self_use or sold", ErrCalendarInvalid)
	}
	lead := DefaultMinLeadHours
	if in.MinLeadHours != nil {
		if *in.MinLeadHours < 0 {
			return CalendarWindow{}, fmt.Errorf("%w: min_lead_hours must be >= 0", ErrCalendarInvalid)
		}
		lead = *in.MinLeadHours
	}
	w := CalendarWindow{
		Kind:         kind,
		Status:       CalendarStatusDeclared,
		MinLeadHours: lead,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	switch kind {
	case CalendarKindWeekly:
		if in.Weekday == nil || *in.Weekday < 0 || *in.Weekday > 6 {
			return CalendarWindow{}, fmt.Errorf("%w: weekday 0..6 is required for a weekly window", ErrCalendarInvalid)
		}
		if strings.TrimSpace(in.StartLocal) == "" || strings.TrimSpace(in.EndLocal) == "" {
			return CalendarWindow{}, fmt.Errorf("%w: start_local and end_local are required for a weekly window", ErrCalendarInvalid)
		}
		h1, m1, err := parseWallClock(in.StartLocal)
		if err != nil {
			return CalendarWindow{}, err
		}
		h2, m2, err := parseWallClock(in.EndLocal)
		if err != nil {
			return CalendarWindow{}, err
		}
		if m1 != 0 || m2 != 0 {
			return CalendarWindow{}, fmt.Errorf("%w: weekly windows are 1 h aligned (minutes must be 00)", ErrCalendarInvalid)
		}
		// Midnight-crossing windows (end before start, e.g. 22:00 -> 06:00)
		// are rejected: weeklyOccurrences expands each occurrence within a
		// single local day, so such a window would expand to ZERO occurrences
		// — a silently dead window (never sellable, never covering). The
		// window must be a proper same-day interval: start < end.
		if !(h1 < h2) {
			return CalendarWindow{}, fmt.Errorf("%w: weekly windows must not cross midnight (start_local must be before end_local)", ErrCalendarInvalid)
		}
		startLocal := fmt.Sprintf("%02d:00", h1)
		endLocal := fmt.Sprintf("%02d:00", h2)
		wd := *in.Weekday
		w.Weekday = &wd
		w.StartLocal = &startLocal
		w.EndLocal = &endLocal
	case CalendarKindSelfUse, CalendarKindSold:
		if in.StartsAt.IsZero() || in.EndsAt.IsZero() {
			return CalendarWindow{}, fmt.Errorf("%w: starts_at and ends_at are required for %s windows", ErrCalendarInvalid, kind)
		}
		if !isHourAligned(in.StartsAt) || !isHourAligned(in.EndsAt) {
			return CalendarWindow{}, fmt.Errorf("%w: %s windows are 1 h aligned (UTC hour boundary)", ErrCalendarInvalid, kind)
		}
		if !in.EndsAt.After(in.StartsAt) {
			return CalendarWindow{}, fmt.Errorf("%w: ends_at must be after starts_at", ErrCalendarInvalid)
		}
		if !in.StartsAt.After(now) {
			return CalendarWindow{}, fmt.Errorf("%w: %s windows must start in the future", ErrCalendarInvalid, kind)
		}
		w.StartsAt = in.StartsAt.UTC()
		w.EndsAt = in.EndsAt.UTC()
	}
	return w, nil
}

// DeclareParams is one calendar declaration (service level).
type DeclareParams struct {
	NodeID  string
	Kind    string
	Weekday *int
	// StartLocal / EndLocal are node-local wall-clock "HH:MM" (weekly).
	StartLocal string
	EndLocal   string
	// StartsAt / EndsAt are exact UTC (ad-hoc).
	StartsAt time.Time
	EndsAt   time.Time
	// MinLeadHours is the per-row minimum lead time; nil = default 24 h.
	MinLeadHours *int
}

// CalendarWriteParams is passed to Store.DeclareCalendarWindow atomically.
// The acting wallet + agent scope the lessor.calendar.declared event and
// the audit row; the node predicates (owner, region, retiring) and the
// authoritative overlap/lead checks are re-run under the node row lock
// inside the transaction (the region timezone is fetched from the database
// there — hard rule 10).
type CalendarWriteParams struct {
	Window        CalendarWindow
	OwnerID       string
	ProfileRegion string
	WalletID      string
	AgentID       string
	Now           time.Time
}

// CalendarCancelParams is passed to Store.CancelCalendarWindow atomically.
type CalendarCancelParams struct {
	WindowID string
	OwnerID  string
	WalletID string
	AgentID  string
	Now      time.Time
}

// DrainTickResult reports the windows moved by one calendar.drain tick.
type DrainTickResult struct {
	// Draining counts declared -> draining transitions this tick.
	Draining int
	// Started counts draining/drained -> active transitions this tick.
	Started int
	// Ended counts active -> cancelled transitions this tick.
	Ended int
}

// UndeclaredSelfUseDelta is the fixed reputation delta of one undeclared
// self-use occurrence: a 'violation' lessor_reputation_events row with this
// exact decimal delta (B3-06 recomputes the rolling score from the rows).
const UndeclaredSelfUseDelta = "-10"

// DeclareCalendarWindow declares one availability window on the acting
// agent's own node. Fast path: actor resolution + field validation; the
// store transaction locks the node row and re-checks every predicate
// (owner, region, overlap, lead) authoritatively — a concurrent declare or
// an owner flip is seen under the lock, and every failed predicate is the
// same no-oracle 404 or the matching 409.
func (s *Service) DeclareCalendarWindow(ctx context.Context, agentID string, in DeclareParams) (CalendarWindow, error) {
	actor, err := s.actor(ctx, agentID)
	if err != nil {
		return CalendarWindow{}, err
	}
	if strings.TrimSpace(in.NodeID) == "" {
		return CalendarWindow{}, fmt.Errorf("%w: node_id is required", ErrCalendarInvalid)
	}
	now := s.now().UTC()
	w, err := ValidateCalendarDeclare(in, now)
	if err != nil {
		return CalendarWindow{}, err
	}
	id, err := s.newID("na")
	if err != nil {
		return CalendarWindow{}, err
	}
	w.ID = id
	w.NodeID = strings.TrimSpace(in.NodeID)
	w.OwnerID = actor.UserID
	return s.store.DeclareCalendarWindow(ctx, CalendarWriteParams{
		Window:        w,
		OwnerID:       actor.UserID,
		ProfileRegion: actor.RegionID,
		WalletID:      actor.WalletID,
		AgentID:       actor.AgentID,
		Now:           now,
	})
}

// CancelCalendarWindow cancels one declared window of the acting agent's
// owner. Cancellation is refused inside the window's lead boundary (no
// silent change under a renter's feet) and in every non-declared state; the
// check runs under the window row lock in the store transaction.
func (s *Service) CancelCalendarWindow(ctx context.Context, agentID, windowID string) (CalendarWindow, error) {
	actor, err := s.actor(ctx, agentID)
	if err != nil {
		return CalendarWindow{}, err
	}
	if strings.TrimSpace(windowID) == "" {
		return CalendarWindow{}, ErrCalendarWindowNotFound
	}
	return s.store.CancelCalendarWindow(ctx, CalendarCancelParams{
		WindowID: strings.TrimSpace(windowID),
		OwnerID:  actor.UserID,
		WalletID: actor.WalletID,
		AgentID:  actor.AgentID,
		Now:      s.now().UTC(),
	})
}

// ListCalendarWindows returns the acting owner's non-cancelled windows
// across all their nodes (owner-only read; cross-owner rows are simply
// absent — the query is owner-scoped, no oracle).
func (s *Service) ListCalendarWindows(ctx context.Context, agentID string) ([]CalendarWindow, error) {
	actor, err := s.actor(ctx, agentID)
	if err != nil {
		return nil, err
	}
	return s.store.ListCalendarWindows(ctx, actor.UserID)
}

// AdmissionCheck is the shared §6.15 admission predicate for one node. It
// loads the node's admission state (existence, disabled, retiring, owner,
// region timezone, non-cancelled windows) through the store and evaluates
// it deterministically. Callers: the B4 router (later), lessor-side reads,
// and the unit/int test suites. The lease heartbeat, renewal and session
// paths load the same state through internal/db.AdmissionContext inside
// their own transactions and evaluate it with EvaluateAdmission.
func (s *Service) AdmissionCheck(ctx context.Context, nodeID string, start, end time.Time) (AdmissionOutcome, error) {
	in, err := s.store.AdmissionContext(ctx, nodeID, s.now().UTC())
	if err != nil {
		return AdmissionNoCapacity, err
	}
	return EvaluateAdmission(in, start, end, s.now().UTC()), nil
}

// RunCalendarDrain is one tick of the 'calendar.drain' worker (advisory
// lock worker:calendar.drain, §6.15): declared self_use windows due for
// drain (starts_at - drain_lead <= now) flip to 'draining' (one winner;
// reruns are no-ops); windows past starts_at flip to 'active'
// (node.self_use_started); windows past ends_at flip to 'cancelled'
// (node.self_use_ended, node back to sale). Every transition is a guarded
// UPDATE with its event + audit row in the store transaction —
// idempotent throughout.
func (s *Service) RunCalendarDrain(ctx context.Context) (DrainTickResult, error) {
	now := s.now().UTC()
	res := DrainTickResult{}

	due, err := s.store.ListDueDrainWindows(ctx, now, s.drainLead)
	if err != nil {
		return DrainTickResult{}, err
	}
	for i := range due {
		ok, err := s.store.MarkWindowDraining(ctx, due[i].ID, now)
		if err != nil {
			return DrainTickResult{}, err
		}
		if ok {
			res.Draining++
		}
	}
	starting, err := s.store.ListSelfUseStarting(ctx, now)
	if err != nil {
		return DrainTickResult{}, err
	}
	for i := range starting {
		ok, err := s.store.MarkSelfUseActive(ctx, starting[i].ID, now)
		if err != nil {
			return DrainTickResult{}, err
		}
		if ok {
			res.Started++
		}
	}
	ending, err := s.store.ListSelfUseEnding(ctx, now)
	if err != nil {
		return DrainTickResult{}, err
	}
	for i := range ending {
		ok, err := s.store.MarkSelfUseCancelled(ctx, ending[i].ID, now)
		if err != nil {
			return DrainTickResult{}, err
		}
		if ok {
			res.Ended++
		}
	}
	return res, nil
}
