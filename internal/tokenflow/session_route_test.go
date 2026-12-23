package tokenflow

import (
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/perf"
)

func routeTestBoard() *sessionBoardInfo {
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	t80, t90, s100, s120 := int64(7900), int64(9000), int64(10000), int64(12000)
	offers := []perf.BoardOffer{
		{
			OfferID: "of_prev", Platform: false, OwnerID: "u_b", ProviderName: "Lessor B",
			Deployments: []string{"pd_prev"}, State: "ranked", Status: "up", StatusSince: now.Add(-time.Hour),
			Ranks: map[string]int{"answer_time": 2}, Rounds: 288, Checks: 288, Failures: 2,
			TypicalMS: &t90, SlowCaseMS: &s120,
		},
		{
			OfferID: "of_cur", Platform: true, Deployments: []string{"pd_cur"}, State: "ranked", Status: "up",
			StatusSince: now.Add(-time.Hour), Ranks: map[string]int{"answer_time": 1}, Rounds: 288, Checks: 288,
			TypicalMS: &t80, SlowCaseMS: &s100,
		},
	}
	board := &perf.Board{
		Region: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash", RequestType: "chat",
		ComputedAt: now, Leader: "of_cur", Best: []string{"of_cur"}, Offers: offers,
		Pairs: []perf.PairView{{A: "of_prev", B: "of_cur", Rounds: 288, GapPct: "-5.00", LoPct: "-6.00", HiPct: "-4.00"}},
	}
	info := newSessionBoardInfo()
	info.snapshotID = 42
	info.body = board
	for _, o := range offers {
		info.offers[o.OfferID] = o
	}
	info.down["pd_prev"] = false
	return info
}

func TestBuildSessionTrailSpecCodes(t *testing.T) {
	sel := RouteProviderView{Text: "Platform", Untrusted: false}
	base := func() sessionTrailInput {
		return sessionTrailInput{
			boardInfo: routeTestBoard(), requestType: "chat", strategy: "fastest",
			previousOfferID: "of_prev", previousDeployment: "pd_prev", prevOfferAdmitted: true,
			selectedOfferID: "of_cur", selectedProvider: sel, snapshotID: 42, agentID: "ag_1",
		}
	}
	t.Run("first session", func(t *testing.T) {
		in := base()
		in.previousOfferID = ""
		spec := buildSessionTrailSpec(in)
		if spec.kind != "provider_selected" || spec.code != "first_session" || spec.actorKind != "system" ||
			spec.params["strategy"] != "fastest" || spec.params["to"] != "Platform" || spec.snapshotID != 42 {
			t.Fatalf("first_session spec = %+v", spec)
		}
		in.requestedOffer = "of_cur"
		spec = buildSessionTrailSpec(in)
		if spec.actorKind != "agent" || spec.actorID != "ag_1" {
			t.Fatalf("requested first_session actor = %+v", spec)
		}
	})
	t.Run("same offer logs nothing", func(t *testing.T) {
		in := base()
		in.selectedOfferID = "of_prev"
		if spec := buildSessionTrailSpec(in); spec != nil {
			t.Fatalf("same offer spec = %+v, want nil", spec)
		}
	})
	t.Run("requested wins priority", func(t *testing.T) {
		in := base()
		in.requestedOffer = "of_cur"
		in.boardInfo.down["pd_prev"] = true
		in.pinnedSource = "saved"
		spec := buildSessionTrailSpec(in)
		if spec.code != "requested" || spec.actorKind != "agent" || spec.actorID != "ag_1" ||
			spec.params["from"] != "Lessor B" || spec.params["to"] != "Platform" || spec.toProvider.Text != "Platform" {
			t.Fatalf("requested spec = %+v", spec)
		}
	})
	t.Run("choice applied", func(t *testing.T) {
		in := base()
		in.pinnedSource = "saved"
		spec := buildSessionTrailSpec(in)
		if spec.code != "choice_applied" || spec.actorKind != "system" || spec.params["from"] != "Lessor B" {
			t.Fatalf("choice_applied spec = %+v", spec)
		}
	})
	t.Run("previous down", func(t *testing.T) {
		in := base()
		in.boardInfo.down["pd_prev"] = true
		in.boardInfo.downSince["pd_prev"] = time.Date(2026, 12, 20, 4, 59, 0, 0, time.UTC)
		spec := buildSessionTrailSpec(in)
		if spec.code != "previous_down" || spec.params["since"] != "04:59 UTC" ||
			spec.params["from"] != "Lessor B" || spec.params["to"] != "Platform" {
			t.Fatalf("previous_down spec = %+v", spec)
		}
	})
	t.Run("previous unavailable", func(t *testing.T) {
		in := base()
		in.prevOfferAdmitted = false
		spec := buildSessionTrailSpec(in)
		if spec.code != "previous_unavailable" {
			t.Fatalf("previous_unavailable spec = %+v", spec)
		}
	})
	t.Run("previous failing", func(t *testing.T) {
		in := base()
		info := routeTestBoard()
		o := info.offers["of_prev"]
		o.State, o.Failures, o.Checks = "failing_checks", 7, 288
		info.offers["of_prev"] = o
		in.boardInfo = info
		spec := buildSessionTrailSpec(in)
		if spec.code != "previous_failing" || spec.params["failures"] != "7" || spec.params["checks"] != "288" {
			t.Fatalf("previous_failing spec = %+v", spec)
		}
	})
	t.Run("better provider", func(t *testing.T) {
		in := base()
		spec := buildSessionTrailSpec(in)
		if spec.code != "better_provider" || spec.params["to_seconds"] != "7.9" || spec.params["from_seconds"] != "9.0" ||
			spec.params["rounds"] != "288" || spec.params["request_type"] != "chat" {
			t.Fatalf("better_provider spec = %+v", spec)
		}
	})
	t.Run("better tie break", func(t *testing.T) {
		in := base()
		info := routeTestBoard()
		prev := info.offers["of_prev"]
		cur := info.offers["of_cur"]
		prev.Ranks = map[string]int{"answer_time": 1}
		cur.Ranks = map[string]int{"answer_time": 1}
		info.offers["of_prev"], info.offers["of_cur"] = prev, cur
		in.boardInfo = info
		spec := buildSessionTrailSpec(in)
		if spec.code != "better_tie_break" || spec.params["tie_break"] != "better slow case" {
			t.Fatalf("better_tie_break spec = %+v", spec)
		}
	})
	t.Run("strategy order fallback", func(t *testing.T) {
		in := base()
		in.strategy = "best_value"
		info := routeTestBoard()
		prev := info.offers["of_prev"]
		cur := info.offers["of_cur"]
		prev.Ranks = map[string]int{"answer_time": 1}
		cur.Ranks = map[string]int{"answer_time": 1}
		info.offers["of_prev"], info.offers["of_cur"] = prev, cur
		info.body.Best = []string{"of_prev", "of_cur"}
		in.boardInfo = info
		spec := buildSessionTrailSpec(in)
		if spec.code != "strategy_order" || spec.params["strategy"] != "best_value" {
			t.Fatalf("strategy_order spec = %+v", spec)
		}
	})
}
