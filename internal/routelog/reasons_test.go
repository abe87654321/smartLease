package routelog

import "testing"

func TestRenderReasonBoardCodesGolden(t *testing.T) {
	cases := []struct {
		kind, code string
		params     map[string]string
		want       string
	}{
		{"leader_changed", "first_leader", map[string]string{"to": "Lessor A"}, "Lessor A is the first recommended provider on this board."},
		{"leader_changed", "overtaken", map[string]string{"to": "Lessor B", "from": "Lessor A", "hold_minutes": "15", "to_seconds": "7.9", "from_seconds": "9.2"}, "Lessor B replaced Lessor A. It stayed ahead for 15 minutes. Typical answer 7.9 s, against 9.2 s."},
		{"leader_changed", "leader_unavailable", map[string]string{"to": "Lessor B", "from": "Lessor A", "status_text": "down"}, "Lessor B replaced Lessor A at once because Lessor A was down."},
		{"leader_changed", "no_ranked_offer", map[string]string{"from": "Lessor A", "status_text": "down"}, "No provider is recommended now. Lessor A was down, and no other provider is ranked."},
		{"rank_changed", "measured_gap", map[string]string{"offer": "Lessor A", "from": "2", "to": "1", "seconds": "8.0", "rounds": "288"}, "Lessor A moved from rank 2 to rank 1. Typical answer 8.0 s over 288 checks."},
		{"status_changed", "health_missed", map[string]string{"offer": "Lessor A", "misses": "2"}, "Lessor A is down. 2 health checks in a row had no answer."},
		{"status_changed", "checks_failed", map[string]string{"offer": "Lessor A", "n": "2"}, "Lessor A is down. Its last 2 chat checks failed."},
		{"status_changed", "slower_than_usual", map[string]string{"offer": "Lessor A", "seconds": "11.2"}, "Lessor A is slower than usual. Three checks in a row took longer than its normal slow case of 11.2 s."},
		{"status_changed", "draining", map[string]string{"offer": "Lessor A"}, "Lessor A is not taking new sessions."},
		{"status_changed", "recovered", map[string]string{"offer": "Lessor A"}, "Lessor A is up again."},
		{"offer_added", "new_offer", map[string]string{"offer": "Lessor A", "min_rounds": "72"}, "Lessor A joined. It is ranked after 72 checks."},
		{"offer_removed", "no_deployment", map[string]string{"offer": "Lessor A"}, "Lessor A left. It has no active deployment for this variant."},
		{"offer_gated", "failing_checks", map[string]string{"offer": "Lessor A", "failures": "7", "checks": "288"}, "Lessor A is no longer ranked. 7 of 288 checks failed. We require 99% success."},
		{"offer_gated", "model_check_failed", map[string]string{"offer": "Lessor A"}, "Lessor A is no longer ranked. Its model check did not pass."},
		{"offer_gated", "too_few_checks", map[string]string{"offer": "Lessor A", "rounds": "10", "min_rounds": "72"}, "Lessor A is no longer ranked. It has 10 recent checks and needs 72."},
		{"offer_ungated", "gate_passed", map[string]string{"offer": "Lessor A"}, "Lessor A is ranked again."},
		{"settings_changed", "new_settings", map[string]string{"from": "2026-12-1", "to": "2026-12-2"}, "Ranking settings changed from version 2026-12-1 to 2026-12-2."},
	}
	for _, tc := range cases {
		got, err := RenderReason(tc.kind, tc.code, tc.params)
		if err != nil || got != tc.want {
			t.Errorf("%s/%s = %q, %v; want %q", tc.kind, tc.code, got, err, tc.want)
		}
	}
}

func TestRenderReasonRouteCodesGolden(t *testing.T) {
	cases := []struct {
		kind, code string
		params     map[string]string
		want       string
	}{
		{"preference_changed", "pinned_by_request", map[string]string{"to": "Lessor B", "to_rank_text": "ranked 2 of 3"}, "Choice changed to always use Lessor B. At that time it was ranked 2 of 3."},
		{"preference_changed", "auto_by_request", map[string]string{"request_type": "chat"}, "Choice changed to always use the best provider for chat."},
		{"lock_changed", "locked_by_owner", map[string]string{}, "The owner locked this choice. Agents can no longer change it."},
		{"lock_changed", "unlocked_by_owner", map[string]string{}, "The owner unlocked this choice. Agents can change it again."},
		{"provider_selected", "first_session", map[string]string{"to": "Lessor A", "strategy": "cheapest"}, `First session for this contract. Lessor A was selected by the rule "cheapest".`},
		{"provider_changed", "requested", map[string]string{"from": "Lessor A", "to": "Lessor B"}, "Changed from Lessor A to Lessor B because this session asked for Lessor B."},
		{"provider_changed", "choice_applied", map[string]string{"from": "Lessor A", "to": "Lessor B"}, "Changed from Lessor A to Lessor B because the saved choice is Lessor B."},
		{"provider_changed", "previous_down", map[string]string{"from": "Lessor A", "to": "Lessor B", "since": "06:04 UTC"}, "Changed from Lessor A to Lessor B because Lessor A was down since 06:04 UTC."},
		{"provider_changed", "previous_unavailable", map[string]string{"from": "Lessor A", "to": "Lessor B"}, "Changed from Lessor A to Lessor B because Lessor A could not accept this session."},
		{"provider_changed", "previous_failing", map[string]string{"from": "Lessor A", "to": "Lessor B", "failures": "7", "checks": "288"}, "Changed from Lessor A to Lessor B because Lessor A failed 7 of 288 checks."},
		{"provider_changed", "better_provider", map[string]string{"from": "Lessor A", "to": "Lessor B", "request_type": "chat", "to_seconds": "7.9", "from_seconds": "9.2", "rounds": "288"}, "Changed from Lessor A to Lessor B. Lessor B finished a typical chat answer in 7.9 s, against 9.2 s, over 288 shared checks."},
		{"provider_changed", "better_tie_break", map[string]string{"from": "Lessor A", "to": "Lessor B", "tie_break": "lower price"}, "Changed from Lessor A to Lessor B. Answer times were too close to call. Lessor B had the lower price."},
		{"provider_changed", "strategy_order", map[string]string{"from": "Lessor A", "to": "Lessor B", "strategy": "strongest"}, `Changed from Lessor A to Lessor B by the rule "strongest".`},
		{"switch_refused", "choice_locked", map[string]string{"to": "Lessor B"}, "A change to Lessor B was refused because the owner locked the choice."},
		{"switch_refused", "pinned_unavailable", map[string]string{"to": "Lessor B"}, "No session was opened. Lessor B could not accept it, and the saved choice says to stop."},
	}
	for _, tc := range cases {
		got, err := RenderReason(tc.kind, tc.code, tc.params)
		if err != nil || got != tc.want {
			t.Errorf("%s/%s = %q, %v; want %q", tc.kind, tc.code, got, err, tc.want)
		}
	}
}

func TestRenderReasonStrict(t *testing.T) {
	if _, err := RenderReason("leader_changed", "bogus", map[string]string{"to": "A"}); err == nil {
		t.Fatal("unknown code accepted")
	}
	if _, err := RenderReason("leader_changed", "first_leader", nil); err == nil {
		t.Fatal("missing parameter accepted")
	}
	if _, err := RenderReason("leader_changed", "first_leader", map[string]string{"to": "A", "extra": "x"}); err == nil {
		t.Fatal("unused parameter accepted")
	}
}
