package perf

import "time"

// LeaderState is what one board remembers between runs.
type LeaderState struct {
	Leader          string    // offer shown as recommended, "" = none
	Challenger      string    // offer trying to take over, "" = none
	ChallengerSince time.Time // when it started to qualify
}

// LeaderReason is the reason code written to board_changes.
type LeaderReason string

const (
	LeaderUnchanged   LeaderReason = ""
	LeaderFirst       LeaderReason = "first_leader"
	LeaderOvertaken   LeaderReason = "overtaken"
	LeaderUnavailable LeaderReason = "leader_unavailable"
	LeaderNone        LeaderReason = "no_ranked_offer"
)

// NextLeader applies the 15-minute hold. best lists the offers that qualify
// for the lead now, in a fixed order. leaderUsable is false when the present
// leader is down, draining, or failed a gate: then the change is immediate.
func NextLeader(s LeaderState, best []string, leaderUsable bool, now time.Time, hold time.Duration) (LeaderState, LeaderReason) {
	if len(best) == 0 {
		if s.Leader == "" || leaderUsable {
			return LeaderState{Leader: s.Leader}, LeaderUnchanged
		}
		return LeaderState{}, LeaderNone
	}
	if s.Leader == "" {
		return LeaderState{Leader: best[0]}, LeaderFirst
	}
	if !leaderUsable {
		return LeaderState{Leader: best[0]}, LeaderUnavailable
	}
	for _, id := range best {
		if id == s.Leader { // still among the best: a tie never replaces it
			return LeaderState{Leader: s.Leader}, LeaderUnchanged
		}
	}
	challenger := best[0]
	for _, id := range best {
		if id == s.Challenger {
			challenger = id
		}
	}
	if challenger != s.Challenger {
		return LeaderState{Leader: s.Leader, Challenger: challenger, ChallengerSince: now}, LeaderUnchanged
	}
	if now.Sub(s.ChallengerSince) < hold {
		return s, LeaderUnchanged
	}
	return LeaderState{Leader: challenger}, LeaderOvertaken
}
