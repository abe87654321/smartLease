package router

import (
	"errors"
	"testing"

	"github.com/ql/compute-lease/internal/lessor"
)

func fastestStore() *fakeStore {
	return &fakeStore{
		usage:        UsagePrice{Per1MOut: moneyAmount("1000.000000")},
		benchCalls:   map[string]int{},
		profileCalls: map[string]int{},
	}
}

func TestParseStrategyFastestAndPinned(t *testing.T) {
	if got, err := ParseStrategy("fastest"); err != nil || got != StrategyFastest {
		t.Fatalf("ParseStrategy(fastest) = %q, %v", got, err)
	}
	if got, err := ParseStrategy("pinned"); err == nil || !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ParseStrategy(pinned) = %q, %v; want ErrInvalidInput", got, err)
	}
}

func TestSelectFastestBoardOrder(t *testing.T) {
	cands := func(ids ...string) []Candidate {
		out := make([]Candidate, 0, len(ids))
		for _, id := range ids {
			out = append(out, baseCandidate(id, "nc", ""))
		}
		return out
	}
	store := fastestStore()
	svc := testRouter(t, store)

	cases := []struct {
		name  string
		cands []Candidate
		board *BoardView
		key   string
		want  string
	}{
		{
			name:  "not down outranks tier zero preferred",
			cands: cands("pd_a", "pd_b"),
			board: &BoardView{
				SnapshotID: 1,
				Tier:       map[string]int{"pd_a": 0, "pd_b": 0},
				Down:       map[string]bool{"pd_a": true},
				Preferred:  map[string]bool{"pd_a": true},
			},
			want: "pd_b",
		},
		{
			name:  "ranked before unranked",
			cands: cands("pd_u", "pd_r"),
			board: &BoardView{
				SnapshotID: 1,
				Tier:       map[string]int{"pd_r": 2},
			},
			want: "pd_r",
		},
		{
			name:  "lower tier wins before preferred",
			cands: cands("pd_a", "pd_b"),
			board: &BoardView{
				SnapshotID: 1,
				Tier:       map[string]int{"pd_a": 0, "pd_b": 1},
				Preferred:  map[string]bool{"pd_b": true},
			},
			want: "pd_a",
		},
		{
			name:  "preferred wins within tier zero",
			cands: cands("pd_a", "pd_b"),
			board: &BoardView{
				SnapshotID: 1,
				Tier:       map[string]int{"pd_a": 0, "pd_b": 0},
				Preferred:  map[string]bool{"pd_b": true},
			},
			want: "pd_b",
		},
		{
			name:  "not busy before spread",
			cands: cands("pd_a", "pd_b"),
			board: &BoardView{
				SnapshotID: 1,
				Tier:       map[string]int{"pd_a": 0, "pd_b": 0},
				Busy:       map[string]bool{"pd_a": true},
			},
			want: "pd_b",
		},
		{
			name:  "board nil uses spread then deployment id",
			cands: cands("pd_b", "pd_a"),
			board: nil,
			want:  "pd_a",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := baseInput(StrategyFastest, tc.cands...)
			in.Board = tc.board
			in.SpreadKey = tc.key
			res := mustSelect(t, svc, in)
			if res.DeploymentID != tc.want {
				t.Fatalf("winner = %q, want %q", res.DeploymentID, tc.want)
			}
			if tc.board == nil {
				found := false
				for _, r := range res.Reasons {
					if r.Text == "live ranking unavailable" {
						found = true
					}
				}
				if !found {
					t.Fatalf("Board nil reasons = %+v, want live ranking unavailable", res.Reasons)
				}
			}
		})
	}

	// Spread is deterministic and key-dependent; both input orders pick the
	// same winner, and the winner matches the spread hash order.
	board := &BoardView{SnapshotID: 2, Tier: map[string]int{"pd_a": 0, "pd_b": 0}}
	for _, order := range [][]Candidate{cands("pd_a", "pd_b"), cands("pd_b", "pd_a")} {
		in := baseInput(StrategyFastest, order...)
		in.Board = board
		in.SpreadKey = "contract-1"
		res := mustSelect(t, svc, in)
		want := "pd_a"
		if spreadHash("contract-1", "pd_b") < spreadHash("contract-1", "pd_a") {
			want = "pd_b"
		}
		if res.DeploymentID != want {
			t.Fatalf("spread winner = %q, want %q", res.DeploymentID, want)
		}
	}

	// Pinned applies the same fastest order over the candidates it is given.
	pinned := baseInput(StrategyPinned, cands("pd_a", "pd_b")...)
	pinned.Board = &BoardView{
		SnapshotID: 3,
		Tier:       map[string]int{"pd_a": 1, "pd_b": 0},
	}
	if res := mustSelect(t, svc, pinned); res.DeploymentID != "pd_b" {
		t.Fatalf("pinned winner = %q, want pd_b (tier order)", res.DeploymentID)
	}
	// Board nil on pinned adds the same live-ranking reason.
	pinned.Board = nil
	if res := mustSelect(t, svc, pinned); len(res.Reasons) == 0 || res.Reasons[0].Text != "live ranking unavailable" {
		t.Fatalf("pinned Board nil reasons = %+v", res.Reasons)
	}
}

func TestSelectFastestProviderFieldsAndAdmittedIDs(t *testing.T) {
	store := fastestStore()
	store.profile = map[string]*LessorProfile{
		"u_owner": profileOf("Acme GPU", "100", "100"),
	}
	owned := baseCandidate("pd_a", "nc", "u_owner")
	owned.Windows = []lessor.CalendarWindow{coveringWindow()}
	platform := baseCandidate("pd_b", "nc", "")
	in := baseInput(StrategyFastest, owned, platform)
	in.Board = &BoardView{SnapshotID: 4, Tier: map[string]int{"pd_a": 0, "pd_b": 1}}
	res := mustSelect(t, testRouter(t, store), in)
	if res.DeploymentID != "pd_a" || res.ProviderName != "Acme GPU" || !res.ProviderUntrusted {
		t.Fatalf("owned winner = %+v, want Acme GPU untrusted", res)
	}
	if len(res.AdmittedDeploymentIDs) != 2 {
		t.Fatalf("admitted ids = %v, want both", res.AdmittedDeploymentIDs)
	}

	platformIn := baseInput(StrategyFastest, platform)
	platformIn.Board = &BoardView{SnapshotID: 4, Tier: map[string]int{"pd_b": 0}}
	pres := mustSelect(t, testRouter(t, store), platformIn)
	if pres.ProviderName != "Platform" || pres.ProviderUntrusted {
		t.Fatalf("platform winner provider = %q untrusted=%v", pres.ProviderName, pres.ProviderUntrusted)
	}
}
