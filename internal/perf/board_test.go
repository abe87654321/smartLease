package perf

import (
	"math"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/routelog"
)

func okSample(round time.Time, dep string, totalMS, firstMS int64) InputSample {
	tokens := int64(100)
	return InputSample{
		RoundAt: round, StartedAt: round, RequestType: "chat", DeploymentID: dep,
		Outcome: "ok", TotalMS: &totalMS, FirstTokenMS: &firstMS, TokensOut: &tokens,
	}
}

func failSample(round time.Time, dep, outcome string) InputSample {
	return InputSample{RoundAt: round, StartedAt: round, RequestType: "chat", DeploymentID: dep, Outcome: outcome}
}

func makeOffer(id, name, price string, samples []InputSample, up bool) BoardInputOffer {
	return BoardInputOffer{
		OfferID: id, RegionID: "cn-gd", RecipeID: "rc-12", Model: "m", ProviderName: name, PriceAmount: price,
		Deployments: []BoardInputDeployment{{
			DeploymentID: "pd_" + id, NodeClass: "l40s-48g", HealthKnown: true, Up: up, Sellable: true, Samples: samples,
		}},
	}
}

func steadySamples(dep string, n int, totalMS int64) []InputSample {
	base := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	out := make([]InputSample, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, okSample(base.Add(time.Duration(i)*5*time.Minute), dep, totalMS, 100))
	}
	return out
}

func boardInput(offers ...BoardInputOffer) BoardInput {
	return BoardInput{
		Region: "cn-gd", RecipeID: "rc-12", Model: "m", RequestType: "chat",
		Now:      time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC),
		Settings: DefaultSettings, PriceAmount: "1.00", PriceCurrency: "CNY", Offers: offers,
	}
}

func TestRanksTransitivityRule(t *testing.T) {
	mk := func(v float64) Series {
		s := Series{}
		for r := int64(0); r < 100; r++ {
			s[r*3600] = v
		}
		return s
	}
	ranks, _ := Ranks([]Series{mk(93), mk(97), mk(100)}, 3600, 0.05, 1)
	want := []int{1, 1, 2}
	for i := range want {
		if ranks[i] != want[i] {
			t.Fatalf("ranks = %v, want %v (A ties B, B ties C, A beats C)", ranks, want)
		}
	}
}

func TestBuildBoardGateStates(t *testing.T) {
	nowSamples := func() []InputSample { return steadySamples("pd_a", 80, 1000) }

	t.Run("ranked", func(t *testing.T) {
		b := BuildBoard(boardInput(makeOffer("of_a", "A", "1.00", nowSamples(), true)))
		if b.Offers[0].State != "ranked" || b.Offers[0].Status != "up" {
			t.Fatalf("offer = %+v, want ranked/up", b.Offers[0])
		}
	})

	t.Run("unavailable down", func(t *testing.T) {
		b := BuildBoard(boardInput(makeOffer("of_a", "A", "1.00", nowSamples(), false)))
		if b.Offers[0].State != "unavailable" || b.Offers[0].Status != "down" {
			t.Fatalf("offer = %+v, want unavailable/down", b.Offers[0])
		}
	})

	t.Run("measuring fewer than min rounds", func(t *testing.T) {
		samples := steadySamples("pd_a", 10, 1000)
		b := BuildBoard(boardInput(makeOffer("of_a", "A", "1.00", samples, true)))
		if b.Offers[0].State != "measuring" {
			t.Fatalf("offer state = %q, want measuring", b.Offers[0].State)
		}
	})

	t.Run("failing_checks", func(t *testing.T) {
		samples := steadySamples("pd_a", 100, 1000)
		base := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
		for i := 0; i < 5; i++ {
			samples[i] = failSample(base.Add(time.Duration(i*10)*5*time.Minute), "pd_a", "http_5xx")
		}
		// Rebuild to keep unique rounds and enough counted checks.
		samples = steadySamples("pd_a", 120, 1000)
		for i := 0; i < 10; i++ {
			samples[i] = failSample(base.Add(time.Duration(i)*5*time.Minute), "pd_a", "http_5xx")
		}
		b := BuildBoard(boardInput(makeOffer("of_a", "A", "1.00", samples, true)))
		if b.Offers[0].State != "failing_checks" {
			t.Fatalf("offer state = %q, want failing_checks (failures=%d checks=%d)", b.Offers[0].State, b.Offers[0].Failures, b.Offers[0].Checks)
		}
	})

	t.Run("model_check_failed", func(t *testing.T) {
		in := boardInput(makeOffer("of_a", "A", "1.00", nowSamples(), true))
		in.Settings.RequireModelCheck = true
		b := BuildBoard(in)
		if b.Offers[0].State != "model_check_failed" {
			t.Fatalf("offer state = %q, want model_check_failed", b.Offers[0].State)
		}
	})
}

func TestBuildBoardBestSetPriceThenSlowCase(t *testing.T) {
	// A/B/D share the same typical 1000ms and all tie on answer_time.
	// C has a higher price and is removed by price.
	// B's slow case is 1050ms (within 10% of A's 1000ms); D's is 1200ms (kept out).
	base := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	mk := func(dep string, slowMS int64) []InputSample {
		out := make([]InputSample, 0, 100)
		for i := 0; i < 100; i++ {
			ms := int64(1000)
			if i >= 90 {
				ms = slowMS
			}
			out = append(out, okSample(base.Add(time.Duration(i)*5*time.Minute), dep, ms, 100))
		}
		return out
	}
	in := boardInput(
		makeOffer("of_a", "A", "1.00", mk("pd_of_a", 1000), true),
		makeOffer("of_b", "B", "1.00", mk("pd_of_b", 1050), true),
		makeOffer("of_c", "C", "2.00", mk("pd_of_c", 1000), true),
		makeOffer("of_d", "D", "1.00", mk("pd_of_d", 1200), true),
	)
	b := BuildBoard(in)
	got := map[string]bool{}
	for _, id := range b.Best {
		got[id] = true
	}
	if !got["of_a"] || !got["of_b"] || got["of_c"] || got["of_d"] {
		t.Fatalf("best = %v, want [of_a of_b]", b.Best)
	}
}

func TestBuildBoardOutageReplacesLeaderImmediately(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	in := boardInput(
		makeOffer("of_a", "A", "1.00", steadySamples("pd_of_a", 80, 1000), false),
		makeOffer("of_b", "B", "1.00", steadySamples("pd_of_b", 80, 1000), true),
	)
	in.Now = t0
	in.PrevLeader = LeaderState{Leader: "of_a"}
	b := BuildBoard(in)
	if b.Leader != "of_b" {
		t.Fatalf("leader = %q, want of_b replaced immediately", b.Leader)
	}
}

func TestBuildBoardOvertakeNeedsFifteenMinutes(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	buildAt := func(at time.Time, prev LeaderState) Board {
		in := boardInput(
			makeOffer("of_a", "A", "1.00", steadySamples("pd_of_a", 80, 1100), true),
			makeOffer("of_b", "B", "1.00", steadySamples("pd_of_b", 80, 1000), true),
		)
		in.Now = at
		in.PrevLeader = prev
		return BuildBoard(in)
	}
	b1 := buildAt(t0, LeaderState{Leader: "of_a"})
	if b1.Leader != "of_a" || b1.NextLeader.Challenger != "of_b" {
		t.Fatalf("first run leader/challenger = %q/%q, want of_a/of_b", b1.Leader, b1.NextLeader.Challenger)
	}
	b2 := buildAt(t0.Add(14*time.Minute), b1.NextLeader)
	if b2.Leader != "of_a" {
		t.Fatalf("leader at 14m = %q, want of_a", b2.Leader)
	}
	b3 := buildAt(t0.Add(15*time.Minute), b2.NextLeader)
	if b3.Leader != "of_b" {
		t.Fatalf("leader at 15m = %q, want of_b", b3.Leader)
	}
}

func TestDiffBoardsFirstLeaderAndEveryChangeHasReason(t *testing.T) {
	in := boardInput(
		makeOffer("of_a", "A", "1.00", steadySamples("pd_of_a", 80, 1000), true),
		makeOffer("of_b", "B", "1.00", steadySamples("pd_of_b", 80, 1000), true),
	)
	next := BuildBoard(in)
	first := DiffBoards(nil, next)
	if len(first) != 1 || first[0].Code != "first_leader" {
		t.Fatalf("first diff = %+v, want only first_leader", first)
	}
	if _, err := routelog.RenderReason(first[0].Kind, first[0].Code, first[0].Params); err != nil {
		t.Fatalf("first_leader reason: %v", err)
	}

	// Settings change + leader change + status change + rank change.
	in2 := in
	in2.PriceAmount = "1.00"
	in2.Settings = DefaultSettings
	in2.Settings.Version = "2026-12-2"
	in2.Settings.LeaderHold = 15 * time.Minute
	in2.Now = in.Now.Add(time.Minute)
	in2.PrevLeader = next.NextLeader
	in2.Offers = []BoardInputOffer{
		makeOffer("of_a", "A", "1.00", steadySamples("pd_of_a", 80, 1000), false),
		makeOffer("of_b", "B", "1.00", steadySamples("pd_of_b", 80, 1000), true),
	}
	next2 := BuildBoard(in2)
	changes := DiffBoards(&next, next2)
	if len(changes) == 0 {
		t.Fatal("expected changes")
	}
	for _, ch := range changes {
		if _, err := routelog.RenderReason(ch.Kind, ch.Code, ch.Params); err != nil {
			t.Fatalf("change %s/%s has invalid reason: %v (%+v)", ch.Kind, ch.Code, err, ch.Params)
		}
	}
	_ = math.Inf(1)
}
