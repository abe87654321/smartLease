// Package routelog implements the append-only provider-change audit trail
// (docs/PERFORMANCE-BILLBOARD-BUILD.md §7).
package routelog

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

type reasonTemplate struct {
	kind     string
	code     string
	template string
}

var boardReasons = []reasonTemplate{
	{"leader_changed", "first_leader", "{to} is the first recommended provider on this board."},
	{"leader_changed", "overtaken", "{to} replaced {from}. It stayed ahead for {hold_minutes} minutes. Typical answer {to_seconds} s, against {from_seconds} s."},
	{"leader_changed", "leader_unavailable", "{to} replaced {from} at once because {from} was {status_text}."},
	{"leader_changed", "no_ranked_offer", "No provider is recommended now. {from} was {status_text}, and no other provider is ranked."},
	{"rank_changed", "measured_gap", "{offer} moved from rank {from} to rank {to}. Typical answer {seconds} s over {rounds} checks."},
	{"status_changed", "health_missed", "{offer} is down. {misses} health checks in a row had no answer."},
	{"status_changed", "checks_failed", "{offer} is down. Its last {n} chat checks failed."},
	{"status_changed", "slower_than_usual", "{offer} is slower than usual. Three checks in a row took longer than its normal slow case of {seconds} s."},
	{"status_changed", "draining", "{offer} is not taking new sessions."},
	{"status_changed", "recovered", "{offer} is up again."},
	{"offer_added", "new_offer", "{offer} joined. It is ranked after {min_rounds} checks."},
	{"offer_removed", "no_deployment", "{offer} left. It has no active deployment for this variant."},
	{"offer_gated", "failing_checks", "{offer} is no longer ranked. {failures} of {checks} checks failed. We require 99% success."},
	{"offer_gated", "model_check_failed", "{offer} is no longer ranked. Its model check did not pass."},
	{"offer_gated", "too_few_checks", "{offer} is no longer ranked. It has {rounds} recent checks and needs {min_rounds}."},
	{"offer_ungated", "gate_passed", "{offer} is ranked again."},
	{"settings_changed", "new_settings", "Ranking settings changed from version {from} to {to}."},
}

var routeReasons = []reasonTemplate{
	{"preference_changed", "pinned_by_request", "Choice changed to always use {to}. At that time it was {to_rank_text}."},
	{"preference_changed", "auto_by_request", "Choice changed to always use the best provider for {request_type}."},
	{"lock_changed", "locked_by_owner", "The owner locked this choice. Agents can no longer change it."},
	{"lock_changed", "unlocked_by_owner", "The owner unlocked this choice. Agents can change it again."},
	{"provider_selected", "first_session", `First session for this contract. {to} was selected by the rule "{strategy}".`},
	{"provider_changed", "requested", "Changed from {from} to {to} because this session asked for {to}."},
	{"provider_changed", "choice_applied", "Changed from {from} to {to} because the saved choice is {to}."},
	{"provider_changed", "previous_down", "Changed from {from} to {to} because {from} was down since {since}."},
	{"provider_changed", "previous_unavailable", "Changed from {from} to {to} because {from} could not accept this session."},
	{"provider_changed", "previous_failing", "Changed from {from} to {to} because {from} failed {failures} of {checks} checks."},
	{"provider_changed", "better_provider", "Changed from {from} to {to}. {to} finished a typical {request_type} answer in {to_seconds} s, against {from_seconds} s, over {rounds} shared checks."},
	{"provider_changed", "better_tie_break", "Changed from {from} to {to}. Answer times were too close to call. {to} had the {tie_break}."},
	{"provider_changed", "strategy_order", `Changed from {from} to {to} by the rule "{strategy}".`},
	{"switch_refused", "choice_locked", "A change to {to} was refused because the owner locked the choice."},
	{"switch_refused", "pinned_unavailable", "No session was opened. {to} could not accept it, and the saved choice says to stop."},
}

// OfferReasonKind is the kind used for the read-only per-row offer reasons
// on the market board (B5-09). They are not written to board_changes.
const OfferReasonKind = "offer"

var offerReasons = []reasonTemplate{
	{OfferReasonKind, "leads", "Finishes a typical {request_type} answer in {seconds} s, about {gap}% sooner than {next}. Based on {rounds} rounds."},
	{OfferReasonKind, "tied", "Too close to call with {other}. The measured gap is {gap}%."},
	{OfferReasonKind, "behind", "Takes {seconds} s for a typical {request_type} answer, about {gap}% longer than {leader}."},
	{OfferReasonKind, "measuring", "Still measuring: {rounds} of {min_rounds} rounds."},
	{OfferReasonKind, "failing_checks", "{failures} of {checks} checks failed. We require 99% success."},
	{OfferReasonKind, "slower_than_usual", "Slower than usual since {since}."},
	{OfferReasonKind, "down", "Down since {since}."},
	{OfferReasonKind, "draining", "Not taking new sessions."},
	{OfferReasonKind, "not_model_checked", "The model check has not run yet."},
}

var allReasons = append(append(append([]reasonTemplate{}, boardReasons...), routeReasons...), offerReasons...)

var reasonPlaceholder = regexp.MustCompile(`\{([a-z0-9_]+)\}`)

// RenderReason builds the server reason text from the strict kind/code
// template table. An unknown pair, a missing parameter, or a parameter the
// template does not use is an error.
func RenderReason(kind, code string, params map[string]string) (string, error) {
	var tmpl string
	found := false
	for _, r := range allReasons {
		if r.kind == kind && r.code == code {
			tmpl = r.template
			found = true
			break
		}
	}
	if !found {
		return "", fmt.Errorf("routelog: unknown reason %s/%s", kind, code)
	}
	used := map[string]bool{}
	for _, m := range reasonPlaceholder.FindAllStringSubmatch(tmpl, -1) {
		used[m[1]] = true
	}
	for name := range used {
		if strings.TrimSpace(params[name]) == "" {
			return "", fmt.Errorf("routelog: reason %s/%s missing parameter %q", kind, code, name)
		}
	}
	var extra []string
	for name := range params {
		if !used[name] {
			extra = append(extra, name)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		return "", fmt.Errorf("routelog: reason %s/%s does not use parameter %s", kind, code, strings.Join(extra, ","))
	}
	text := reasonPlaceholder.ReplaceAllStringFunc(tmpl, func(token string) string {
		name := token[1 : len(token)-1]
		return params[name]
	})
	return text, nil
}
