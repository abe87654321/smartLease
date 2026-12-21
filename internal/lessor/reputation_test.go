package lessor

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestReputationDelta pins the fixed server-side weights (DECISIONS B3-01
// fix round 1): the value written to `delta` at record time, per kind.
func TestReputationDelta(t *testing.T) {
	cases := []struct {
		kind string
		want string
		err  error
	}{
		{kind: ReputationKindLeadTime, want: "1"},
		{kind: ReputationKindAccuracy, want: "1"},
		{kind: ReputationKindNoShow, want: "-5"},
		{kind: ReputationKindViolation, want: "-10"},
		{kind: "bogus", err: ErrInvalidReputation},
		{kind: "", err: ErrInvalidReputation},
	}
	for _, c := range cases {
		t.Run(c.kind, func(t *testing.T) {
			got, err := ReputationDelta(c.kind)
			if c.err != nil {
				if !errors.Is(err, c.err) {
					t.Fatalf("ReputationDelta(%q) err = %v, want %v", c.kind, err, c.err)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("ReputationDelta(%q) = %q, %v; want %q", c.kind, got, err, c.want)
			}
		})
	}
}

// TestClampReputationScore pins reputation_score = MIN(100, MAX(0, raw)) on
// the exact decimal (the store writes the returned string, never a float).
func TestClampReputationScore(t *testing.T) {
	cases := []struct {
		raw     string
		want    string
		wantF   float64
		wantErr bool
	}{
		{raw: "0", want: "0", wantF: 0},
		{raw: "5", want: "5", wantF: 5},
		{raw: "99.25", want: "99.25", wantF: 99.25},
		{raw: "100", want: "100", wantF: 100},
		{raw: "142.5", want: "100", wantF: 100},
		{raw: "-5", want: "0", wantF: 0},
		{raw: "-100", want: "0", wantF: 0},
		{raw: " 7 ", want: "7", wantF: 7},
		{raw: "garbage", wantErr: true},
		{raw: "", wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.raw, func(t *testing.T) {
			got, gotF, err := ClampReputationScore(c.raw)
			if c.wantErr {
				if !errors.Is(err, ErrInvalidReputation) {
					t.Fatalf("ClampReputationScore(%q) err = %v, want %v", c.raw, err, ErrInvalidReputation)
				}
				return
			}
			if err != nil || got != c.want || gotF != c.wantF {
				t.Fatalf("ClampReputationScore(%q) = %q, %v, %v; want %q, %v", c.raw, got, gotF, err, c.want, c.wantF)
			}
		})
	}
}

// TestUnionIntervals pins the disjoint-merge algebra the uptime math builds
// on: overlap and touching intervals merge, unsorted input is sorted,
// empty intervals are dropped.
func TestUnionIntervals(t *testing.T) {
	h := time.Hour
	iv := func(min, max int) Interval {
		return Interval{Start: repNow.Add(time.Duration(min) * time.Minute), End: repNow.Add(time.Duration(max) * time.Minute)}
	}
	cases := []struct {
		name string
		in   []Interval
		want []Interval
	}{
		{name: "empty", in: nil, want: nil},
		{name: "empties dropped", in: []Interval{{Start: repNow, End: repNow}}, want: nil},
		{
			name: "overlap merges",
			in:   []Interval{iv(0, 60), iv(30, 90)},
			want: []Interval{iv(0, 90)},
		},
		{
			name: "touching merges",
			in:   []Interval{iv(0, 60), iv(60, 120)},
			want: []Interval{iv(0, 120)},
		},
		{
			name: "nested contained",
			in:   []Interval{iv(0, 120), iv(30, 60)},
			want: []Interval{iv(0, 120)},
		},
		{
			name: "disjoint stays",
			in:   []Interval{iv(0, 30), iv(90, 120)},
			want: []Interval{iv(0, 30), iv(90, 120)},
		},
		{
			name: "unsorted input",
			in:   []Interval{iv(90, 120), iv(0, 30), iv(20, 60)},
			want: []Interval{iv(0, 60), iv(90, 120)},
		},
		{
			name: "chain merges",
			in:   []Interval{iv(10, 40), iv(0, 20), iv(30, 60)},
			want: []Interval{iv(0, 60)},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := unionIntervals(c.in)
			if len(got) != len(c.want) {
				t.Fatalf("union = %v, want %v", got, c.want)
			}
			for i := range c.want {
				if !got[i].Start.Equal(c.want[i].Start) || !got[i].End.Equal(c.want[i].End) {
					t.Fatalf("union[%d] = [%s, %s), want [%s, %s)", i, got[i].Start, got[i].End, c.want[i].Start, c.want[i].End)
				}
			}
			if c.want != nil {
				for i := 1; i < len(got); i++ {
					if !got[i-1].End.Before(got[i].Start) {
						t.Fatalf("union not disjoint: %v", got)
					}
				}
			}
			_ = h
		})
	}
}

// TestIntersectionMicros pins the two-pointer sweep: total overlap of two
// disjoint sorted sets in exact microseconds.
func TestIntersectionMicros(t *testing.T) {
	iv := func(min, max int) Interval {
		return Interval{Start: repNow.Add(time.Duration(min) * time.Minute), End: repNow.Add(time.Duration(max) * time.Minute)}
	}
	cases := []struct {
		name string
		a, b []Interval
		want int64
	}{
		{name: "disjoint", a: []Interval{iv(0, 30)}, b: []Interval{iv(30, 60)}, want: 0},
		{name: "partial", a: []Interval{iv(0, 60)}, b: []Interval{iv(30, 90)}, want: 30 * 60 * 1000000},
		{name: "contained", a: []Interval{iv(0, 120)}, b: []Interval{iv(30, 60)}, want: 30 * 60 * 1000000},
		{
			name: "two pieces",
			a:    []Interval{iv(0, 60), iv(90, 120)},
			b:    []Interval{iv(30, 100)},
			want: 30*60*1000000 + 10*60*1000000,
		},
		{name: "empty", a: nil, b: []Interval{iv(0, 60)}, want: 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := intersectionMicros(c.a, c.b); got != c.want {
				t.Fatalf("intersection = %d µs, want %d", got, c.want)
			}
		})
	}
}

// TestClipIntervals pins the window clip (the 30-day recompute boundary):
// intervals are clipped to [lo, hi) and empties dropped.
func TestClipIntervals(t *testing.T) {
	m := time.Minute
	cutoff, now := repNow, repNow.Add(3*time.Hour)
	iv := func(min, max int) Interval {
		return Interval{Start: repNow.Add(time.Duration(min) * m), End: repNow.Add(time.Duration(max) * m)}
	}
	cases := []struct {
		name string
		in   []Interval
		want []Interval
	}{
		{name: "inside", in: []Interval{iv(30, 60)}, want: []Interval{iv(30, 60)}},
		{name: "extends before", in: []Interval{iv(-60, 30)}, want: []Interval{iv(0, 30)}},
		{name: "extends after", in: []Interval{iv(60, 240)}, want: []Interval{iv(60, 180)}},
		{name: "spans window", in: []Interval{iv(-60, 300)}, want: []Interval{iv(0, 180)}},
		{name: "outside before", in: []Interval{iv(-120, -30)}, want: nil},
		{name: "outside after", in: []Interval{iv(180, 240)}, want: nil},
		{name: "touches boundary", in: []Interval{iv(-30, 0)}, want: nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := clipIntervals(c.in, cutoff, now)
			if len(got) != len(c.want) {
				t.Fatalf("clip = %v, want %v", got, c.want)
			}
			for i := range c.want {
				if !got[i].Start.Equal(c.want[i].Start) || !got[i].End.Equal(c.want[i].End) {
					t.Fatalf("clip[%d] = [%s, %s), want [%s, %s)", i, got[i].Start, got[i].End, c.want[i].Start, c.want[i].End)
				}
			}
		})
	}
}

// TestOfflineIntervals pins the platform-probe offline model (DECISIONS
// B3-06): a down sample at T covers [T, min(next sample on the same lease,
// T + 5 m)); up samples only end coverage; the result is the per-node union
// clipped to the window.
func TestOfflineIntervals(t *testing.T) {
	m := time.Minute
	cutoff, now := repNow, repNow.Add(time.Hour)
	cov := func(min, max int) Interval {
		return Interval{Start: repNow.Add(time.Duration(min) * m), End: repNow.Add(time.Duration(max) * m)}
	}
	cases := []struct {
		name    string
		samples []ProbeSample
		want    []Interval
	}{
		{
			name: "down then up (1 m cadence): covers until the next probe",
			samples: []ProbeSample{
				{LeaseID: "l1", At: repNow.Add(10 * m), Up: false, NextAt: repNow.Add(11 * m)},
				{LeaseID: "l1", At: repNow.Add(11 * m), Up: true, NextAt: repNow.Add(12 * m)},
			},
			want: []Interval{cov(10, 11)},
		},
		{
			name: "down chain merges across consecutive downs",
			samples: []ProbeSample{
				{LeaseID: "l1", At: repNow.Add(10 * m), Up: false, NextAt: repNow.Add(11 * m)},
				{LeaseID: "l1", At: repNow.Add(11 * m), Up: false, NextAt: repNow.Add(12 * m)},
				{LeaseID: "l1", At: repNow.Add(12 * m), Up: true, NextAt: repNow.Add(13 * m)},
			},
			want: []Interval{cov(10, 12)},
		},
		{
			name: "trailing down bounded by the 5 m tail",
			samples: []ProbeSample{
				{LeaseID: "l1", At: repNow.Add(50 * m), Up: false, NextAt: time.Time{}},
			},
			want: []Interval{cov(50, 55)},
		},
		{
			name: "far successor still capped at the tail bound",
			samples: []ProbeSample{
				{LeaseID: "l1", At: repNow.Add(10 * m), Up: false, NextAt: repNow.Add(40 * m)},
			},
			want: []Interval{cov(10, 15)},
		},
		{
			name: "up sample alone: no coverage",
			samples: []ProbeSample{
				{LeaseID: "l1", At: repNow.Add(10 * m), Up: true, NextAt: repNow.Add(20 * m)},
			},
			want: nil,
		},
		{
			name: "clipped to the window ends",
			samples: []ProbeSample{
				{LeaseID: "l1", At: cutoff.Add(-1 * m), Up: false, NextAt: repNow.Add(2 * m)},
				{LeaseID: "l1", At: repNow.Add(58 * m), Up: false, NextAt: time.Time{}},
			},
			// first: [cutoff−1m, +2m) clipped to [0, +2m); second: trailing
			// down capped at the 5 m tail ([+58m, +63m)) clipped to [+58m, now)
			want: []Interval{cov(0, 2), cov(58, 60)},
		},
		{
			name: "concurrent leases union (overlap merged, not double-counted)",
			samples: []ProbeSample{
				{LeaseID: "l1", At: repNow.Add(10 * m), Up: false, NextAt: repNow.Add(25 * m)},
				{LeaseID: "l2", At: repNow.Add(12 * m), Up: false, NextAt: repNow.Add(30 * m)},
			},
			// [10m, 15m) ∪ [12m, 17m) = [10m, 17m)
			want: []Interval{cov(10, 17)},
		},
		{
			name:    "no samples: no coverage",
			samples: nil,
			want:    nil,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := OfflineIntervals(c.samples, cutoff, now)
			if len(got) != len(c.want) {
				t.Fatalf("offline = %v, want %v", got, c.want)
			}
			for i := range c.want {
				if !got[i].Start.Equal(c.want[i].Start) || !got[i].End.Equal(c.want[i].End) {
					t.Fatalf("offline[%d] = [%s, %s), want [%s, %s)", i, got[i].Start, got[i].End, c.want[i].Start, c.want[i].End)
				}
			}
		})
	}
}

func weekWindow(weekday int, startLocal, endLocal string) CalendarWindow {
	wd, s, e := weekday, startLocal, endLocal
	return CalendarWindow{
		ID: "wq_1", Kind: CalendarKindWeekly, Status: CalendarStatusDeclared,
		Weekday: &wd, StartLocal: &s, EndLocal: &e,
	}
}

// TestSellableCoverage pins the declared sellable set: the node's 'declared'
// weekly occurrences (node-local wall clock, DST-safe) ∪ 'declared' sold
// intervals, clipped to the window; cancelled windows and self_use never
// count; an unloadable timezone drops weekly (fail closed) but keeps sold.
func TestSellableCoverage(t *testing.T) {
	iv := func(min, max int) Interval {
		return Interval{Start: repNow.Add(time.Duration(min) * time.Minute), End: repNow.Add(time.Duration(max) * time.Minute)}
	}
	// The span is 3 days (Sunday..Wednesday): the Sunday (weekday 0) and
	// Monday (weekday 1) weekly fixtures each have exactly ONE occurrence
	// inside it (the next Sunday, +7 days, is outside).
	spanStart, spanEnd := repNow, repNow.Add(3*24*time.Hour)
	sold := CalendarWindow{
		ID: "ws_1", Kind: CalendarKindSold, Status: CalendarStatusDeclared,
		StartsAt: repNow.Add(2 * time.Hour), EndsAt: repNow.Add(6 * time.Hour),
	}
	// repNow = Saturday 2026-12-20 00:00 UTC. A Monday (weekday 1) window at
	// 09:00–17:00 local in UTC lands inside the span once.
	utcMonday := weekWindow(1, "09:00", "17:00")
	utcMonday.ID = "wq_utc"

	t.Run("weekly expands in the node zone", func(t *testing.T) {
		// Monday 09:00–17:00 UTC = repNow + 1d09h .. +1d17h (repNow is a
		// SUNDAY 00:00 UTC).
		got := SellableCoverage([]CalendarWindow{utcMonday}, "UTC", spanStart, spanEnd)
		want := []Interval{{Start: repNow.Add(33 * time.Hour), End: repNow.Add(41 * time.Hour)}}
		if len(got) != 1 || !got[0].Start.Equal(want[0].Start) || !got[0].End.Equal(want[0].End) {
			t.Fatalf("coverage = %v, want %v", got, want)
		}
	})

	t.Run("weekly is wall-clock DST-safe", func(t *testing.T) {
		// Span 2026-10-26..2026-11-09 crosses the US DST end (2026-11-01
		// 02:00 local): a 09:00–10:00 local Monday is 13:00 UTC before the
		// switch and 14:00 UTC after.
		wd, s, e := 1, "09:00", "10:00"
		w := CalendarWindow{ID: "wq_ny", Kind: CalendarKindWeekly, Status: CalendarStatusDeclared,
			Weekday: &wd, StartLocal: &s, EndLocal: &e}
		if _, err := time.LoadLocation("America/New_York"); err != nil {
			t.Skipf("zone not available: %v", err)
		}
		lo, hi := time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
		got := SellableCoverage([]CalendarWindow{w}, "America/New_York", lo, hi)
		want := []Interval{
			{Start: time.Date(2026, 10, 26, 13, 0, 0, 0, time.UTC), End: time.Date(2026, 10, 26, 14, 0, 0, 0, time.UTC)},
			{Start: time.Date(2026, 11, 2, 14, 0, 0, 0, time.UTC), End: time.Date(2026, 11, 2, 15, 0, 0, 0, time.UTC)},
		}
		if len(got) != len(want) {
			t.Fatalf("coverage = %v, want %v", got, want)
		}
		for i := range want {
			if !got[i].Start.Equal(want[i].Start) || !got[i].End.Equal(want[i].End) {
				t.Fatalf("coverage[%d] = [%s, %s), want [%s, %s)", i, got[i].Start, got[i].End, want[i].Start, want[i].End)
			}
		}
	})

	t.Run("sold is exact UTC", func(t *testing.T) {
		got := SellableCoverage([]CalendarWindow{sold}, "UTC", spanStart, spanEnd)
		want := []Interval{iv(120, 360)}
		if len(got) != 1 || !got[0].Start.Equal(want[0].Start) || !got[0].End.Equal(want[0].End) {
			t.Fatalf("coverage = %v, want %v", got, want)
		}
	})

	t.Run("union merges weekly and sold", func(t *testing.T) {
		// Sunday (weekday 0, repNow's own weekday) 00:00–02:00 UTC touches
		// the sold 2h–6h window: the union is one 0h–6h block.
		sun := weekWindow(0, "00:00", "02:00")
		sun.ID = "wq_sun"
		got := SellableCoverage([]CalendarWindow{sun, sold}, "UTC", spanStart, spanEnd)
		want := []Interval{iv(0, 360)}
		if len(got) != 1 || !got[0].Start.Equal(want[0].Start) || !got[0].End.Equal(want[0].End) {
			t.Fatalf("coverage = %v, want %v", got, want)
		}
	})

	t.Run("cancelled and self_use never cover", func(t *testing.T) {
		cancelled := sold
		cancelled.Status = CalendarStatusCancelled
		selfUse := CalendarWindow{ID: "wu_1", Kind: CalendarKindSelfUse, Status: CalendarStatusActive,
			StartsAt: repNow, EndsAt: repNow.Add(time.Hour)}
		if got := SellableCoverage([]CalendarWindow{cancelled, selfUse}, "UTC", spanStart, spanEnd); got != nil {
			t.Fatalf("coverage = %v, want nil", got)
		}
	})

	t.Run("unloadable zone drops weekly, keeps sold", func(t *testing.T) {
		got := SellableCoverage([]CalendarWindow{utcMonday, sold}, "Not/AZone", spanStart, spanEnd)
		want := []Interval{iv(120, 360)}
		if len(got) != 1 || !got[0].Start.Equal(want[0].Start) || !got[0].End.Equal(want[0].End) {
			t.Fatalf("coverage = %v, want %v", got, want)
		}
	})

	t.Run("clipped to the window", func(t *testing.T) {
		// The sold window starts before the span: only [spanStart, 6h) counts.
		early := sold
		early.StartsAt = repNow.Add(-3 * time.Hour)
		got := SellableCoverage([]CalendarWindow{early}, "UTC", spanStart, spanEnd)
		want := []Interval{iv(0, 360)}
		if len(got) != 1 || !got[0].Start.Equal(want[0].Start) || !got[0].End.Equal(want[0].End) {
			t.Fatalf("coverage = %v, want %v", got, want)
		}
	})

	t.Run("degenerate span is empty", func(t *testing.T) {
		if got := SellableCoverage([]CalendarWindow{sold}, "UTC", repNow, repNow); got != nil {
			t.Fatalf("coverage = %v, want nil", got)
		}
	})
}

// TestComputeUptime pins the DECISIONS B3-06 formula:
//
//	declared  = Σ_node |coverage_node|
//	available = Σ_node |coverage_node \ (offline_node ∪ no_show_node)|
//	uptime    = 100 × available ÷ declared (4 dp, nil when declared = 0)
func TestComputeUptime(t *testing.T) {
	m := time.Minute
	cutoff, now := repNow, repNow.Add(24*time.Hour)
	node := ReputationNode{ID: "nd_1", TimeZone: "UTC"}
	daySold := func() []CalendarWindow {
		return []CalendarWindow{{ID: "ws_d", NodeID: "nd_1", Kind: CalendarKindSold, Status: CalendarStatusDeclared,
			StartsAt: cutoff, EndsAt: now}}
	}
	iv := func(min, max int) Interval {
		return Interval{Start: cutoff.Add(time.Duration(min) * m), End: cutoff.Add(time.Duration(max) * m)}
	}
	pct := func(f float64) *float64 { return &f }
	offline := func(min, max int) map[string][]Interval {
		return map[string][]Interval{"nd_1": {iv(min, max)}}
	}
	noShow := func(min, max int) []CalendarWindow {
		return []CalendarWindow{{ID: "wu_ns", NodeID: "nd_1", Kind: CalendarKindSelfUse,
			StartsAt: cutoff.Add(time.Duration(min) * m), EndsAt: cutoff.Add(time.Duration(max) * m)}}
	}

	cases := []struct {
		name    string
		in      UptimeInput
		wantDec int64
		wantAv  int64
		wantPct *float64
	}{
		{
			name:    "no nodes: no declared seconds",
			in:      UptimeInput{Cutoff: cutoff, Now: now, Windows: daySold()},
			wantDec: 0, wantAv: 0, wantPct: nil,
		},
		{
			name:    "no windows: no declared seconds",
			in:      UptimeInput{Cutoff: cutoff, Now: now, Nodes: []ReputationNode{node}},
			wantDec: 0, wantAv: 0, wantPct: nil,
		},
		{
			name: "fully available declared day",
			in: UptimeInput{
				Cutoff: cutoff, Now: now, Nodes: []ReputationNode{node},
				Windows: daySold(),
			},
			wantDec: 86400000000, wantAv: 86400000000, wantPct: pct(100),
		},
		{
			name: "half the day offline",
			in: UptimeInput{
				Cutoff: cutoff, Now: now, Nodes: []ReputationNode{node},
				Windows: daySold(), Offline: offline(0, 720),
			},
			wantDec: 86400000000, wantAv: 43200000000, wantPct: pct(50),
		},
		{
			name: "offline before the declared is not subtracted",
			in: UptimeInput{
				Cutoff: cutoff, Now: now, Nodes: []ReputationNode{node},
				Windows: []CalendarWindow{{ID: "ws_p", NodeID: "nd_1", Kind: CalendarKindSold, Status: CalendarStatusDeclared,
					StartsAt: cutoff.Add(12 * time.Hour), EndsAt: now}},
				// The node was offline during [0h, 12h) — a time it was not
				// declared sellable: the intersection with the coverage is
				// empty, so nothing is subtracted.
				Offline: offline(0, 720),
			},
			wantDec: 43200000000, wantAv: 43200000000, wantPct: pct(100),
		},
		{
			name: "no_show window blocks its declared interval",
			in: UptimeInput{
				Cutoff: cutoff, Now: now, Nodes: []ReputationNode{node},
				Windows: daySold(), NoShowWindows: noShow(0, 360),
			},
			wantDec: 86400000000, wantAv: 64800000000, wantPct: pct(75),
		},
		{
			name: "offline and no_show overlap once (union)",
			in: UptimeInput{
				Cutoff: cutoff, Now: now, Nodes: []ReputationNode{node},
				Windows: daySold(), Offline: offline(360, 720), NoShowWindows: noShow(540, 900),
			},
			// blocked = [6h,10h) ∪ [9h,15h) = [6h,15h) = 9 h
			wantDec: 86400000000, wantAv: 86400000000 - 9*3600000000, wantPct: pct(62.5),
		},
		{
			name: "no_show on another node does not block",
			in: UptimeInput{
				Cutoff: cutoff, Now: now, Nodes: []ReputationNode{node},
				Windows: daySold(),
				NoShowWindows: []CalendarWindow{{ID: "wu_x", NodeID: "nd_other", Kind: CalendarKindSelfUse,
					StartsAt: cutoff, EndsAt: now}},
			},
			wantDec: 86400000000, wantAv: 86400000000, wantPct: pct(100),
		},
		{
			name: "4-decimal half-up rounding",
			in: UptimeInput{
				Cutoff: cutoff, Now: now, Nodes: []ReputationNode{node},
				Windows: []CalendarWindow{{ID: "ws_r", NodeID: "nd_1", Kind: CalendarKindSold, Status: CalendarStatusDeclared,
					StartsAt: cutoff, EndsAt: cutoff.Add(8 * time.Hour)}},
				Offline: offline(0, 1),
			},
			// 100 × (8h − 1m) ÷ 8h = 99.791666… → 99.7917
			wantDec: 28800000000, wantAv: 28740000000, wantPct: pct(99.7917),
		},
		{
			name: "windows outside the window are clipped",
			in: UptimeInput{
				Cutoff: cutoff, Now: now, Nodes: []ReputationNode{node},
				Windows: []CalendarWindow{{ID: "ws_c", NodeID: "nd_1", Kind: CalendarKindSold, Status: CalendarStatusDeclared,
					StartsAt: cutoff.Add(-6 * time.Hour), EndsAt: now.Add(6 * time.Hour)}},
			},
			wantDec: 86400000000, wantAv: 86400000000, wantPct: pct(100),
		},
		{
			name: "two nodes sum independently",
			in: UptimeInput{
				Cutoff: cutoff, Now: now,
				Nodes: []ReputationNode{node, {ID: "nd_2", TimeZone: "UTC"}},
				Windows: []CalendarWindow{
					{ID: "ws_a", NodeID: "nd_1", Kind: CalendarKindSold, Status: CalendarStatusDeclared,
						StartsAt: cutoff, EndsAt: now},
					{ID: "ws_b", NodeID: "nd_2", Kind: CalendarKindSold, Status: CalendarStatusDeclared,
						StartsAt: cutoff, EndsAt: cutoff.Add(12 * time.Hour)},
				},
				Offline: map[string][]Interval{"nd_2": {iv(0, 360)}},
			},
			// declared = 24h + 12h = 36h; available = 24h + (12h − 6h offline) = 30h
			wantDec: 129600000000, wantAv: 108000000000, wantPct: pct(83.3333),
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ComputeUptime(c.in)
			if got.DeclaredMicros != c.wantDec {
				t.Fatalf("declared = %d µs, want %d", got.DeclaredMicros, c.wantDec)
			}
			if got.AvailableMicros != c.wantAv {
				t.Fatalf("available = %d µs, want %d", got.AvailableMicros, c.wantAv)
			}
			if (got.UptimePct == nil) != (c.wantPct == nil) {
				t.Fatalf("uptime = %v, want %v", got.UptimePct, c.wantPct)
			}
			if c.wantPct != nil && *got.UptimePct != *c.wantPct {
				t.Fatalf("uptime = %v, want %v", *got.UptimePct, *c.wantPct)
			}
		})
	}
}

// TestReputationChanged pins the guarded no-change recheck: a rerun writes
// nothing only when both stored values equal the recomputed ones (NULL and
// 0 are distinct).
func TestReputationChanged(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	cases := []struct {
		name        string
		storedScore *float64
		storedUp    *float64
		newScore    *float64
		newUp       *float64
		want        bool
	}{
		{name: "fresh profile (both NULL)", storedScore: nil, storedUp: nil, newScore: f(0), newUp: nil, want: true},
		{name: "no-change rerun (score 0, uptime NULL)", storedScore: f(0), storedUp: nil, newScore: f(0), newUp: nil, want: false},
		{name: "no-change rerun (both set)", storedScore: f(5), storedUp: f(80.5), newScore: f(5), newUp: f(80.5), want: false},
		{name: "score changed", storedScore: f(5), storedUp: f(80.5), newScore: f(6), newUp: f(80.5), want: true},
		{name: "uptime set for the first time", storedScore: f(0), storedUp: nil, newScore: f(0), newUp: f(100), want: true},
		{name: "uptime fell back to NULL", storedScore: f(0), storedUp: f(100), newScore: f(0), newUp: nil, want: true},
		{name: "uptime changed", storedScore: f(0), storedUp: f(50), newScore: f(0), newUp: f(50.0001), want: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ReputationChanged(c.storedScore, c.storedUp, c.newScore, c.newUp); got != c.want {
				t.Fatalf("changed = %v, want %v", got, c.want)
			}
		})
	}
}

// TestUptimeText pins the guarded-write encoding: "" = NULL, otherwise the
// 4-decimal value (exact round-trip of the DivRound result).
func TestUptimeText(t *testing.T) {
	cases := []struct {
		in   *float64
		want string
	}{
		{in: nil, want: ""},
		{in: ptr(0), want: "0.0000"},
		{in: ptr(100), want: "100.0000"},
		{in: ptr(33.3333), want: "33.3333"},
		{in: ptr(99.7917), want: "99.7917"},
	}
	for _, c := range cases {
		if got := UptimeText(c.in); got != c.want {
			t.Fatalf("UptimeText(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func ptr(v float64) *float64 { return &v }

// repNow is a SUNDAY 00:00 UTC so the weekly-expansion fixtures can name
// weekdays unambiguously (the testNow of the package is a different instant
// and is owned by the other suites).
var repNow = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

// fakeReputationStore is a minimal lessor.Store for the worker-tick unit
// tests: every method either returns zero values or the canned recompute
// results the test installs.
type fakeReputationStore struct {
	owners    []string
	ownersErr error
	// recompute results keyed by owner ("ok" value, or err).
	recompute map[string]struct {
		state ReputationState
		err   error
	}
	recomputed []string
	disputeOK  bool
	disputeErr error
	disputes   []DisputeParams
}

func (f *fakeReputationStore) GetLessorActorContext(context.Context, string) (ActorContext, error) {
	return ActorContext{}, errors.New("not implemented")
}
func (f *fakeReputationStore) ApplyOnboarding(context.Context, ApplyParams) error {
	return errors.New("not implemented")
}
func (f *fakeReputationStore) ApproveOnboarding(context.Context, ApproveParams) (ApproveResult, error) {
	return ApproveResult{}, errors.New("not implemented")
}
func (f *fakeReputationStore) GetProfile(context.Context, string) (Profile, error) {
	return Profile{}, errors.New("not implemented")
}
func (f *fakeReputationStore) HasLessorRole(context.Context, string) (bool, error) {
	return false, errors.New("not implemented")
}
func (f *fakeReputationStore) UpdateProfile(context.Context, UpdateProfileParams) (Profile, error) {
	return Profile{}, errors.New("not implemented")
}
func (f *fakeReputationStore) GetNode(context.Context, string, time.Time) (OwnerNode, error) {
	return OwnerNode{}, errors.New("not implemented")
}
func (f *fakeReputationStore) AssignNode(context.Context, AssignNodeParams) (OwnerNode, error) {
	return OwnerNode{}, errors.New("not implemented")
}
func (f *fakeReputationStore) ListOwnerNodes(context.Context, string, time.Time) ([]OwnerNode, error) {
	return nil, nil
}
func (f *fakeReputationStore) ListOwnerAccounts(context.Context, string) ([]OwnerAccount, error) {
	return nil, nil
}
func (f *fakeReputationStore) ListOwnerRevenueByMonth(context.Context, string) ([]OwnerRevenueMonth, error) {
	return nil, nil
}
func (f *fakeReputationStore) ListOwnerActiveNodeClasses(context.Context, string, string, time.Time) ([]string, error) {
	return nil, nil
}
func (f *fakeReputationStore) DeclareCalendarWindow(context.Context, CalendarWriteParams) (CalendarWindow, error) {
	return CalendarWindow{}, errors.New("not implemented")
}
func (f *fakeReputationStore) CancelCalendarWindow(context.Context, CalendarCancelParams) (CalendarWindow, error) {
	return CalendarWindow{}, errors.New("not implemented")
}
func (f *fakeReputationStore) ListCalendarWindows(context.Context, string) ([]CalendarWindow, error) {
	return nil, nil
}
func (f *fakeReputationStore) AdmissionContext(context.Context, string, time.Time) (AdmissionInput, error) {
	return AdmissionInput{}, errors.New("not implemented")
}
func (f *fakeReputationStore) ListDueDrainWindows(context.Context, time.Time, time.Duration) ([]CalendarWindow, error) {
	return nil, nil
}
func (f *fakeReputationStore) MarkWindowDraining(context.Context, string, time.Time) (bool, error) {
	return false, nil
}
func (f *fakeReputationStore) ListSelfUseStarting(context.Context, time.Time) ([]CalendarWindow, error) {
	return nil, nil
}
func (f *fakeReputationStore) MarkSelfUseActive(context.Context, string, time.Time) (bool, error) {
	return false, nil
}
func (f *fakeReputationStore) ListSelfUseEnding(context.Context, time.Time) ([]CalendarWindow, error) {
	return nil, nil
}
func (f *fakeReputationStore) MarkSelfUseCancelled(context.Context, string, time.Time) (bool, error) {
	return false, nil
}
func (f *fakeReputationStore) ReportDrainComplete(context.Context, string, time.Time) (bool, error) {
	return false, nil
}
func (f *fakeReputationStore) ListLessorProfileOwners(context.Context) ([]string, error) {
	return f.owners, f.ownersErr
}
func (f *fakeReputationStore) RecomputeLessorReputation(_ context.Context, ownerID string, _ time.Time) (ReputationState, error) {
	f.recomputed = append(f.recomputed, ownerID)
	r, ok := f.recompute[ownerID]
	if !ok {
		return ReputationState{}, nil
	}
	return r.state, r.err
}
func (f *fakeReputationStore) RecordDispute(_ context.Context, p DisputeParams) (bool, error) {
	if f.disputeErr != nil {
		return false, f.disputeErr
	}
	f.disputes = append(f.disputes, p)
	return f.disputeOK, nil
}
func (f *fakeReputationStore) RequestRetirement(context.Context, RetireParams) (Retirement, error) {
	return Retirement{}, nil
}
func (f *fakeReputationStore) ListDueRetirements(context.Context, time.Time) ([]Retirement, error) {
	return nil, nil
}
func (f *fakeReputationStore) RetireNode(context.Context, string, time.Time) (RetiredNodeResult, bool, error) {
	return RetiredNodeResult{}, false, nil
}
func (f *fakeReputationStore) HasAdminRole(context.Context, string) (bool, error) {
	return false, nil
}
func (f *fakeReputationStore) GetOwnerWalletByRegion(context.Context, string, string) (string, error) {
	return "", nil
}
func (f *fakeReputationStore) GetRegionCurrency(context.Context, string) (string, error) {
	return "", nil
}
func (f *fakeReputationStore) DenyOnboarding(context.Context, DenyParams) error {
	return nil
}
func (f *fakeReputationStore) SuspendLessor(context.Context, SuspendLessorParams) error {
	return nil
}
func (f *fakeReputationStore) ShortenRetirement(context.Context, ShortenRetirementParams) (Retirement, error) {
	return Retirement{}, nil
}
func (f *fakeReputationStore) ListPendingOnboardings(context.Context) ([]PendingOnboarding, error) {
	return nil, nil
}
func (f *fakeReputationStore) ListAdminLessorProfiles(context.Context) ([]AdminLessor, error) {
	return nil, nil
}
func (f *fakeReputationStore) ListAdminRetirements(context.Context) ([]AdminRetirement, error) {
	return nil, nil
}

// TestRunLessorReputationTicksEveryOwner pins the worker tick: every
// profile is recomputed, an owner whose recompute fails is joined into the
// error without poisoning the healthy owners (no retry, no skip), and the
// Updated count reflects only the owners that wrote.
var errBoom = errors.New("boom")

func TestRunLessorReputationTicksEveryOwner(t *testing.T) {
	store := &fakeReputationStore{
		owners: []string{"u_a", "u_b", "u_c"},
		recompute: map[string]struct {
			state ReputationState
			err   error
		}{
			"u_a": {state: ReputationState{RawDelta: "3", Score: 3, Updated: true}},
			"u_b": {err: errBoom},
			"u_c": {state: ReputationState{RawDelta: "0", Score: 0}}, // no-change rerun
		},
	}
	svc, err := NewService(store, Config{Catalog: &fakeLessorCatalog{}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.RunLessorReputation(context.Background())
	if err == nil || !errors.Is(err, errBoom) {
		t.Fatalf("err = %v, want the joined per-owner error", err)
	}
	if res.Owners != 3 || res.Updated != 1 {
		t.Fatalf("result = %+v, want Owners=3 Updated=1", res)
	}
	if len(store.recomputed) != 3 {
		t.Fatalf("recomputed = %v, want all three owners attempted", store.recomputed)
	}

	// A failing owner list fails the whole tick (no partial result).
	store2 := &fakeReputationStore{ownersErr: errors.New("db down")}
	svc2, _ := NewService(store2, Config{Catalog: &fakeLessorCatalog{}})
	if _, err := svc2.RunLessorReputation(context.Background()); err == nil || err.Error() != "db down" {
		t.Fatalf("owner-list err = %v, want the store error", err)
	}
}

// TestRecordDisputeValidatesAndForwards pins the admin-dispute boundary:
// required fields + the note bound at the service (server-built text only —
// hard rule 7), the tick clock stamp, and the store hand-off.
func TestRecordDisputeValidatesAndForwards(t *testing.T) {
	base := func() *fakeReputationStore {
		return &fakeReputationStore{disputeOK: true}
	}
	svcFor := func(t *testing.T, store *fakeReputationStore) *Service {
		t.Helper()
		svc, err := NewService(store, Config{Catalog: &fakeLessorCatalog{}, Now: func() time.Time { return repNow }})
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}

	t.Run("missing admin, owner or ref rejected", func(t *testing.T) {
		svc := svcFor(t, base())
		for _, p := range []DisputeParams{
			{AdminID: "a_1", NodeID: "nd_1", RefID: "d_1"},   // no owner
			{AdminID: "a_1", OwnerID: "u_1", NodeID: "nd_1"}, // no ref
			{OwnerID: "u_1", NodeID: "nd_1", RefID: "d_1"},   // no acting admin
			{AdminID: " ", OwnerID: "u_1", RefID: "d_1"},     // blank admin
		} {
			if _, err := svc.RecordDispute(context.Background(), p); !errors.Is(err, ErrInvalidDispute) {
				t.Fatalf("RecordDispute(%+v) err = %v, want ErrInvalidDispute", p, err)
			}
		}
	})

	t.Run("oversized note rejected", func(t *testing.T) {
		svc := svcFor(t, base())
		note := make([]byte, MaxDisputeNoteLen+1)
		for i := range note {
			note[i] = 'x'
		}
		if _, err := svc.RecordDispute(context.Background(), DisputeParams{AdminID: "a_1", OwnerID: "u_1", RefID: "d_1", Note: string(note)}); !errors.Is(err, ErrInvalidDispute) {
			t.Fatalf("err = %v, want ErrInvalidDispute", err)
		}
	})

	t.Run("valid dispute stamps the clock and reaches the store", func(t *testing.T) {
		store := base()
		svc := svcFor(t, store)
		ok, err := svc.RecordDispute(context.Background(), DisputeParams{AdminID: "a_1", OwnerID: "u_1", NodeID: "nd_1", RefID: "d_1", Note: "admin note"})
		if err != nil || !ok {
			t.Fatalf("ok = %v, err = %v", ok, err)
		}
		if len(store.disputes) != 1 || store.disputes[0].Now != repNow || store.disputes[0].AdminID != "a_1" {
			t.Fatalf("store saw %+v, want one dispute stamped at the tick clock with the acting admin bound", store.disputes)
		}
	})

	t.Run("store errors propagate", func(t *testing.T) {
		store := base()
		store.disputeErr = errors.New("db down")
		svc := svcFor(t, store)
		if _, err := svc.RecordDispute(context.Background(), DisputeParams{AdminID: "a_1", OwnerID: "u_1", RefID: "d_1"}); err == nil || err.Error() != "db down" {
			t.Fatalf("err = %v, want the store error", err)
		}
	})
}
