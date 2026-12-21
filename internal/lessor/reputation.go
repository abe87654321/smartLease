// Lessor reputation: fixed-weight supply events + the rolling 30-day
// recompute (v1.2 Tier 3, B3-06 — DESIGN §9.3, IMPLEMENTATION §6.15,
// DECISIONS B3-01 fix round 1).
//
// Event model (the fixed server-side weights, written to `delta` at record
// time; the worker recomputes the score from the rows, never from any
// cached total):
//
//	kind        weight   objective input
//	lead_time    +1      a self_use window started/ended at its declared time
//	accuracy     +1      the declared drain completed (drain_complete report)
//	no_show      −5      a self_use window reached active without a completed
//	                   drain, or was cancelled without ever going active
//	violation    −10     undeclared self-use (B3-04, per usage batch) or an
//	                   admin dispute (B3-09 wires the console route)
//
// Recompute (worker 'lessor.reputation', from scratch per tick):
//
//	raw           = Σ delta of the owner's events with created_at >= now−30d
//	reputation    = MIN(100, MAX(0, raw))  → lessor_profiles.reputation_score
//	uptime_pct    = 100 × available_seconds ÷ declared_seconds over the same
//	                window; NULL when no declared sellable seconds
//
// Declared sellable seconds = the union, per owned node, of the node's
// 'declared' weekly occurrences (node-local wall clock, DST-safe) and
// 'declared' sold intervals, clipped to the window; available seconds = the
// declared coverage that is neither offline (platform probe model, below)
// nor inside a no_show window's declared interval. The tier (A/B/C/D/E) is
// derived read-time (ReputationTier) and never stored. Reputation is a B4
// ranking input only: it never changes money, the revenue share or
// admission.
package lessor

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shopspring/decimal"
)

// Reputation event kinds (lessor_reputation_events.kind, migration 0024).
const (
	ReputationKindLeadTime  = "lead_time"
	ReputationKindAccuracy  = "accuracy"
	ReputationKindNoShow    = "no_show"
	ReputationKindViolation = "violation"
)

// ReputationWindow is the rolling recompute window: the trailing 30 days on
// the worker-tick clock (DECISIONS B3-01 fix round 1).
const ReputationWindow = 30 * 24 * time.Hour

// OfflineTailBound bounds how long a trailing down probe — a down sample with
// no successor sample in the fetch range — is assumed to persist: 5 minutes
// (the client-probe skew bound). A down sample WITH a successor covers [at,
// successor) — the node was observed down until the next probe proved
// otherwise (DECISIONS B3-06).
const OfflineTailBound = 5 * time.Minute

// MaxDisputeNoteLen bounds the admin dispute note (audited, hard rule 7).
const MaxDisputeNoteLen = 512

var (
	// ErrInvalidReputation is returned for an unknown reputation event kind
	// or an unparseable raw sum.
	ErrInvalidReputation = errors.New("lessor: invalid reputation input")
	// ErrInvalidDispute is returned for malformed dispute parameters.
	ErrInvalidDispute = errors.New("lessor: invalid dispute parameters")
)

// reputationDeltas pins the fixed server-side weights (DECISIONS B3-01 fix
// round 1). The `delta` column of every row carries the weight of its kind,
// written at record time — the score is a plain sum of the rows.
var reputationDeltas = map[string]string{
	ReputationKindLeadTime:  "1",
	ReputationKindAccuracy:  "1",
	ReputationKindNoShow:    "-5",
	ReputationKindViolation: "-10",
}

// ReputationDelta returns the fixed weight of one reputation event kind
// (the value written to `delta` at record time).
func ReputationDelta(kind string) (string, error) {
	d, ok := reputationDeltas[kind]
	if !ok {
		return "", fmt.Errorf("%w: unknown reputation kind %q", ErrInvalidReputation, kind)
	}
	return d, nil
}

var (
	decimalZero     = decimal.Zero
	decimalMaxScore = decimal.NewFromInt(100)
)

// ClampReputationScore clamps an exact decimal raw sum to 0..100
// (reputation_score = MIN(100, MAX(0, raw)) — DECISIONS B3-01 fix round 1).
// It returns the EXACT clamped decimal string (what the store writes to the
// numeric column — never a float) and its float64 approximation (the
// Profile column type).
func ClampReputationScore(raw string) (exact string, approx float64, err error) {
	v, perr := decimal.NewFromString(strings.TrimSpace(raw))
	if perr != nil {
		return "", 0, fmt.Errorf("%w: raw score %q: %v", ErrInvalidReputation, raw, perr)
	}
	if v.LessThan(decimalZero) {
		v = decimalZero
	}
	if v.GreaterThan(decimalMaxScore) {
		v = decimalMaxScore
	}
	return v.String(), v.InexactFloat64(), nil
}

// Interval is a half-open [Start, End) UTC interval. All endpoints sit on
// microsecond boundaries (windows are 1 h aligned; probe samples are
// microsecond-truncated), so every length computed below is exact in
// microseconds.
type Interval struct {
	Start time.Time
	End   time.Time
}

// unionIntervals sorts and merges half-open intervals into a disjoint,
// sorted set (empty intervals dropped; touching intervals merge — the
// length of the union is unchanged by merging [a,b) and [b,c) into [a,c)).
func unionIntervals(ivs []Interval) []Interval {
	cleaned := make([]Interval, 0, len(ivs))
	for _, iv := range ivs {
		if iv.End.After(iv.Start) {
			cleaned = append(cleaned, iv)
		}
	}
	if len(cleaned) == 0 {
		return nil
	}
	sort.Slice(cleaned, func(i, j int) bool {
		if !cleaned[i].Start.Equal(cleaned[j].Start) {
			return cleaned[i].Start.Before(cleaned[j].Start)
		}
		return cleaned[i].End.Before(cleaned[j].End)
	})
	out := []Interval{cleaned[0]}
	for _, iv := range cleaned[1:] {
		last := &out[len(out)-1]
		if !iv.Start.After(last.End) {
			if iv.End.After(last.End) {
				last.End = iv.End
			}
		} else {
			out = append(out, iv)
		}
	}
	return out
}

// unionLengthMicros returns the total length of a disjoint sorted interval
// set, in whole microseconds.
func unionLengthMicros(ivs []Interval) int64 {
	var total int64
	for _, iv := range ivs {
		total += iv.End.Sub(iv.Start).Microseconds()
	}
	return total
}

// clipIntervals clips every interval to [lo, hi) and drops the empties.
func clipIntervals(ivs []Interval, lo, hi time.Time) []Interval {
	out := make([]Interval, 0, len(ivs))
	for _, iv := range ivs {
		s, e := iv.Start, iv.End
		if s.Before(lo) {
			s = lo
		}
		if e.After(hi) {
			e = hi
		}
		if e.After(s) {
			out = append(out, Interval{Start: s, End: e})
		}
	}
	return out
}

// intersectionMicros returns the total length of the intersection of two
// disjoint sorted interval sets, in whole microseconds (two-pointer sweep).
func intersectionMicros(a, b []Interval) int64 {
	var total int64
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		s := a[i].Start
		if b[j].Start.After(s) {
			s = b[j].Start
		}
		e := a[i].End
		if b[j].End.Before(e) {
			e = b[j].End
		}
		if e.After(s) {
			total += e.Sub(s).Microseconds()
		}
		if a[i].End.Before(b[j].End) {
			i++
		} else {
			j++
		}
	}
	return total
}

// ProbeSample is one platform probe sample on a lease, with its successor
// sample time on the SAME lease (zero = none in the fetch range — the SQL
// LEAD partition carries it).
type ProbeSample struct {
	LeaseID string
	At      time.Time
	Up      bool
	NextAt  time.Time
}

// OfflineIntervals converts per-lease platform probe samples into the
// node's offline coverage clipped to [cutoff, now): a down sample at T
// covers [T, E) where E = min(next sample on the same lease, T +
// OfflineTailBound) — the next probe (any state) is the moment the node was
// observed again, and the 5 m tail bound (the client-probe skew bound) caps
// how long a down sample may persist when no successor is closer (incl. the
// last sample in range). Up samples only serve as coverage ends. Samples
// from the node's concurrent leases are UNIONED (overlapping down intervals
// merge — they are never double-subtracted, and a node observed down by any
// of its leases counts as offline for those seconds).
func OfflineIntervals(samples []ProbeSample, cutoff, now time.Time) []Interval {
	out := make([]Interval, 0, len(samples))
	for i := range samples {
		s := &samples[i]
		if s.Up {
			continue
		}
		end := s.At.Add(OfflineTailBound)
		if !s.NextAt.IsZero() && s.NextAt.Before(end) {
			end = s.NextAt
		}
		iv := Interval{Start: s.At, End: end}
		if clipped := clipIntervals([]Interval{iv}, cutoff, now); len(clipped) > 0 {
			out = append(out, clipped[0])
		}
	}
	return unionIntervals(out)
}

// ReputationNode is one owned node for the recompute: its id plus the region
// IANA timezone (the weekly wall-clock expansion zone, hard rule 10).
type ReputationNode struct {
	ID       string
	TimeZone string
}

// UptimeInput is one owner's recompute input over the window [Cutoff, Now).
type UptimeInput struct {
	Cutoff time.Time
	Now    time.Time
	// Nodes are the owner's nodes (id + region IANA zone).
	Nodes []ReputationNode
	// Windows are the owner's non-cancelled calendar windows (every kind;
	// SellableCoverage filters to the declared sellable ones, grouped per
	// node — a node's coverage comes from its OWN windows only).
	Windows []CalendarWindow
	// NoShowWindows are the self_use windows that recorded a no_show event
	// in the window — their declared interval [starts_at, ends_at) blocks
	// availability (the "no_show drain" of the DECISIONS formula).
	NoShowWindows []CalendarWindow
	// Offline is the node's offline coverage (the platform probe model).
	Offline map[string][]Interval
}

// UptimeOutput is the recompute's uptime half (exact microseconds plus the
// rounded 0..100 percentage).
type UptimeOutput struct {
	DeclaredMicros  int64
	AvailableMicros int64
	// UptimePct is 100 × available ÷ declared rounded half-up to 4 decimals;
	// nil when DeclaredMicros == 0 (NULL — no uptime claim without history).
	UptimePct *float64
}

// SellableCoverage returns one node's declared sellable coverage over
// [cutoff, now): the union of the node's 'declared' weekly occurrences
// (node-local wall clock, DST-safe) and 'declared' sold intervals, clipped
// to the window. A node whose region timezone cannot be loaded contributes
// only its sold intervals (fail closed: an unexpandable weekly window is
// never claimed as sellable).
func SellableCoverage(windows []CalendarWindow, timeZone string, cutoff, now time.Time) []Interval {
	if !now.After(cutoff) {
		return nil
	}
	var out []Interval
	loc, locErr := time.LoadLocation(timeZone)
	for i := range windows {
		w := &windows[i]
		if w.Status != CalendarStatusDeclared {
			continue
		}
		switch w.Kind {
		case CalendarKindWeekly:
			if locErr != nil {
				continue
			}
			for _, occ := range weeklyOccurrences(*w, loc, cutoff, now) {
				out = append(out, Interval{Start: occ[0], End: occ[1]})
			}
		case CalendarKindSold:
			if w.StartsAt.IsZero() || w.EndsAt.IsZero() {
				continue
			}
			out = append(out, Interval{Start: w.StartsAt, End: w.EndsAt})
		}
	}
	return unionIntervals(clipIntervals(out, cutoff, now))
}

// ComputeUptime applies the DECISIONS B3-01 fix round 1 uptime formula over
// the recompute window:
//
//	declared  = Σ_node |coverage_node|        (expanded weekly + sold, unioned)
//	available = Σ_node |coverage_node \ (offline_node ∪ no_show_node)|
//	uptime_pct = 100 × available ÷ declared (nil when declared == 0)
//
// The math is pure and exact (integer microseconds); only the final ratio is
// rounded (half-up, 4 decimals — a display/ranking figure, never money).
func ComputeUptime(in UptimeInput) UptimeOutput {
	var out UptimeOutput
	if !in.Now.After(in.Cutoff) {
		return out
	}
	noShowByNode := make(map[string][]Interval)
	for _, w := range in.NoShowWindows {
		if w.StartsAt.IsZero() || w.EndsAt.IsZero() {
			continue
		}
		noShowByNode[w.NodeID] = append(noShowByNode[w.NodeID], Interval{Start: w.StartsAt, End: w.EndsAt})
	}
	// Windows are grouped per node: a node's declared coverage comes from
	// ITS OWN windows only (a window on another node is not sellable
	// coverage for this one).
	windowsByNode := make(map[string][]CalendarWindow)
	for i := range in.Windows {
		w := &in.Windows[i]
		windowsByNode[w.NodeID] = append(windowsByNode[w.NodeID], *w)
	}
	for _, n := range in.Nodes {
		coverage := SellableCoverage(windowsByNode[n.ID], n.TimeZone, in.Cutoff, in.Now)
		declared := unionLengthMicros(coverage)
		if declared == 0 {
			continue
		}
		out.DeclaredMicros += declared
		var blockers []Interval
		if offs := in.Offline[n.ID]; len(offs) > 0 {
			blockers = append(blockers, clipIntervals(offs, in.Cutoff, in.Now)...)
		}
		if ns := noShowByNode[n.ID]; len(ns) > 0 {
			blockers = append(blockers, clipIntervals(ns, in.Cutoff, in.Now)...)
		}
		blocked := intersectionMicros(coverage, unionIntervals(blockers))
		if blocked > declared {
			blocked = declared // defensive: the intersection cannot exceed the set
		}
		out.AvailableMicros += declared - blocked
	}
	if out.DeclaredMicros == 0 {
		return out
	}
	pct := decimal.NewFromInt(out.AvailableMicros).
		Mul(decimal.NewFromInt(100)).
		DivRound(decimal.NewFromInt(out.DeclaredMicros), 4)
	f := pct.InexactFloat64()
	out.UptimePct = &f
	return out
}

// ReputationState is the recomputed reputation of one owner (B3-06).
type ReputationState struct {
	// RawDelta is the exact pre-clamp window sum (decimal string).
	RawDelta string
	// Score is the clamped 0..100 reputation score (no events → 0: no
	// history = no reputation).
	Score float64
	// UptimePct is the 0..100 uptime; nil = NULL (no declared sellable
	// seconds in the window).
	UptimePct *float64
	// Updated reports whether the profile row was written (false on an
	// idempotent no-change rerun, or when the profile vanished mid-tick).
	Updated bool
}

// ReputationTickResult reports one lessor.reputation worker tick.
type ReputationTickResult struct {
	// Owners counts the profile rows scanned.
	Owners int
	// Updated counts the profile rows actually written (no-change reruns
	// and per-owner failures are excluded).
	Updated int
}

// ReputationChanged reports whether the recomputed values differ from the
// stored ones: the guarded write runs only on a change, so an idempotent
// rerun commits without touching the row (no updated_at churn, DECISIONS
// B3-06 "guarded UPDATE").
func ReputationChanged(storedScore, storedUptime *float64, newScore, newUptime *float64) bool {
	newS := 0.0
	if newScore != nil {
		newS = *newScore
	}
	storedS := -1.0
	if storedScore != nil {
		storedS = *storedScore
	}
	if storedS != newS {
		return true
	}
	if newUptime == nil {
		return storedUptime != nil
	}
	return storedUptime == nil || *storedUptime != *newUptime
}

// DisputeParams records one admin dispute as a 'violation' reputation event
// (B3-06; the B3-09 owner console / admin route calls RecordDispute — agent
// credentials can never reach this path, hard rule 3).
type DisputeParams struct {
	// AdminID is the ACTING ADMIN (a user with the admin role) — the audit
	// row's principal (B3-09: the audit records who acted, never the
	// affected owner; the owner stays in the payload digest). Required.
	AdminID string
	// OwnerID is the disputed lessor (a user with a profile).
	OwnerID string
	// NodeID scopes the dispute to one node ("" = the owner as a whole).
	NodeID string
	// RefID is the server-generated dispute reference — the dedupe key (one
	// violation row per ref, never double-counted on a rerun).
	RefID string
	// Note is the server/admin-built dispute note (audited; agent-supplied
	// text must never reach it — hard rule 7).
	Note string
	// Now is the record time (UTC); the service sets it.
	Now time.Time
}

// RecordDispute records one admin dispute: a deduped 'violation'
// (−10) reputation event + the server-built audit row, committed in one
// store transaction. ok=false when the ref was already recorded.
func (s *Service) RecordDispute(ctx context.Context, params DisputeParams) (bool, error) {
	params.AdminID = strings.TrimSpace(params.AdminID)
	params.OwnerID = strings.TrimSpace(params.OwnerID)
	params.NodeID = strings.TrimSpace(params.NodeID)
	params.RefID = strings.TrimSpace(params.RefID)
	if params.AdminID == "" {
		return false, fmt.Errorf("%w: admin_id is required (the audit row's principal is the acting admin)", ErrInvalidDispute)
	}
	if params.OwnerID == "" || params.RefID == "" {
		return false, fmt.Errorf("%w: owner_id and ref_id are required", ErrInvalidDispute)
	}
	if len(params.Note) > MaxDisputeNoteLen {
		return false, fmt.Errorf("%w: note exceeds %d characters", ErrInvalidDispute, MaxDisputeNoteLen)
	}
	params.Now = s.now().UTC()
	return s.store.RecordDispute(ctx, params)
}

// RunLessorReputation is one tick of the 'lessor.reputation' worker
// (IMPLEMENTATION §6.15, advisory lock worker:lessor.reputation): every
// lessor profile is recomputed FROM SCRATCH over the trailing 30-day window
// on the worker-tick clock — raw = Σ delta of the in-window events,
// reputation_score = clamp(raw, 0..100), uptime_pct per the DECISIONS
// formula (NULL when no declared sellable seconds). Deterministic and
// idempotent: the same events + windows + samples + clock yield the same
// two columns, and a no-change rerun writes nothing. A per-owner failure is
// reported (joined) without poisoning the healthy owners.
func (s *Service) RunLessorReputation(ctx context.Context) (ReputationTickResult, error) {
	owners, err := s.store.ListLessorProfileOwners(ctx)
	if err != nil {
		return ReputationTickResult{}, err
	}
	now := s.now().UTC()
	res := ReputationTickResult{Owners: len(owners)}
	var failures []error
	for _, ownerID := range owners {
		state, err := s.store.RecomputeLessorReputation(ctx, ownerID, now)
		if err != nil {
			failures = append(failures, fmt.Errorf("owner %s: %w", ownerID, err))
			continue
		}
		if state.Updated {
			res.Updated++
		}
	}
	return res, errors.Join(failures...)
}

// UptimeText renders a recomputed uptime for the guarded write: "" encodes
// NULL (no declared sellable seconds), otherwise the 4-decimal value (an
// exact round-trip of the DivRound result — a 4-decimal decimal always
// formats back from its float64 approximation with 4 decimals).
func UptimeText(pct *float64) string {
	if pct == nil {
		return ""
	}
	return strconv.FormatFloat(*pct, 'f', 4, 64)
}
