package perf

import (
	"math"
	"math/rand/v2"
	"testing"
	"time"
)

func TestFailureLowerBound(t *testing.T) {
	for _, tc := range []struct {
		failures, checks int
		gated            bool
	}{
		{0, 288, false}, {6, 288, false}, {7, 288, true},
		{4, 168, false}, {5, 168, true}, {2, 72, false}, {3, 72, true},
	} {
		if got := FailureLowerBound(tc.failures, tc.checks) > 0.01; got != tc.gated {
			t.Errorf("%d of %d: gated = %v (bound %.4f), want %v", tc.failures, tc.checks, got, FailureLowerBound(tc.failures, tc.checks), tc.gated)
		}
	}
}

// day makes one simulated day: 288 rounds, a shared time-of-day effect, a
// slow drift per provider, and random noise.
func day(rng *rand.Rand, medians []float64) []Series {
	out := make([]Series, len(medians))
	for k, m := range medians {
		out[k] = Series{}
		drift := rng.NormFloat64() * 0.05
		for r := 0; r < 288; r++ {
			if r%12 == 0 && r > 0 {
				drift = 0.6*drift + rng.NormFloat64()*0.04
			}
			shared := 0.15 * math.Sin(float64(r/12)/24*2*math.Pi)
			out[k][int64(r*300)] = m * math.Exp(shared+drift+rng.NormFloat64()*0.25)
		}
	}
	return out
}

func TestTieRule(t *testing.T) {
	const days = 100
	run := func(medians []float64) (single, right int) {
		rng := rand.New(rand.NewPCG(7, 7))
		for d := 0; d < days; d++ {
			ranks, _ := Ranks(day(rng, medians), 3600, 0.05, uint64(d))
			first := 0
			for _, r := range ranks {
				if r == 1 {
					first++
				}
			}
			if first == 1 {
				single++
				if ranks[0] == 1 {
					right++
				}
			}
		}
		return single, right
	}
	if single, _ := run([]float64{10, 10, 10, 10, 10}); single > 3 {
		t.Errorf("identical providers: single winner on %d of %d days, want at most 3", single, days)
	}
	single, right := run([]float64{8, 10, 10, 10, 10})
	if right < 95 || single != right {
		t.Errorf("20%% faster: right %d, single %d of %d days", right, single, days)
	}
	single, right = run([]float64{9, 10, 10, 10, 10})
	t.Logf("10%% faster: single %d right %d", single, right)
}

func TestFailedRoundsAndDeterminism(t *testing.T) {
	a, b := Series{}, Series{}
	for r := int64(0); r < 288; r++ {
		a[r*300], b[r*300] = 8, 10
	}
	for r := int64(0); r < 3; r++ {
		a[r*300], b[r*300] = Failed, Failed
	}
	a[1200] = Failed
	p := ComparePair(a, b, 3600, 0.05, 1, 2)
	if !p.Beats(0.05) || p.Reverse().Beats(0.05) || math.IsNaN(p.Gap) {
		t.Fatalf("pair = %+v", p)
	}
	if q := ComparePair(a, b, 3600, 0.05, 1, 2); q != p {
		t.Fatalf("not deterministic: %+v %+v", p, q)
	}
	if got := ComparePair(Series{}, b, 3600, 0.05, 1, 2); got.Beats(0.05) || got.Reverse().Beats(0.05) {
		t.Fatal("no shared rounds must be a tie")
	}
}

func TestNextLeader(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	hold := 15 * time.Minute
	s, why := NextLeader(LeaderState{}, []string{"a", "b"}, false, t0, hold)
	if s.Leader != "a" || why != LeaderFirst {
		t.Fatal(s, why)
	}
	if s, why = NextLeader(s, []string{"b", "a"}, true, t0, hold); s.Leader != "a" || why != LeaderUnchanged {
		t.Fatal("a tie must not replace the leader", s, why)
	}
	s, why = NextLeader(s, []string{"b"}, true, t0, hold)
	if s.Leader != "a" || s.Challenger != "b" || why != LeaderUnchanged {
		t.Fatal(s, why)
	}
	if s, why = NextLeader(s, []string{"b"}, true, t0.Add(14*time.Minute), hold); s.Leader != "a" || why != LeaderUnchanged {
		t.Fatal(s, why)
	}
	if s, why = NextLeader(s, []string{"b"}, true, t0.Add(15*time.Minute), hold); s.Leader != "b" || why != LeaderOvertaken {
		t.Fatal(s, why)
	}
	if s, why = NextLeader(s, []string{"a"}, false, t0.Add(16*time.Minute), hold); s.Leader != "a" || why != LeaderUnavailable {
		t.Fatal(s, why)
	}
	if s, why = NextLeader(s, nil, false, t0, hold); s.Leader != "" || why != LeaderNone {
		t.Fatal(s, why)
	}
}

func BenchmarkRanks10(b *testing.B) {
	rng := rand.New(rand.NewPCG(1, 1))
	s := day(rng, []float64{10, 10, 10, 10, 10, 10, 10, 10, 10, 10})
	for b.Loop() {
		Ranks(s, 3600, 0.05, 1)
	}
}
