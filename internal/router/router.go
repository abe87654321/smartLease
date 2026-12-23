package router

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/lessor"
)

// Strategy is the session routing strategy (DESIGN.md §0.4 Tier 4, decision
// D2: session-sticky — the strategy is chosen at session creation and the
// session's deployment never changes for its TTL).
type Strategy string

const (
	// StrategyCheapest is the default: the lowest TOU-adjusted per-1k
	// output price wins (ties break on the deployment id).
	StrategyCheapest Strategy = "cheapest"
	// StrategyStrongest ranks by benchmark throughput: lexicographic
	// (−decode_tok_s, ttft_ms); a candidate with no fresh benchmark degrades
	// to the END of the ranking (never above a benchmarked candidate).
	StrategyStrongest Strategy = "strongest"
	// StrategyBestValue is the weighted composite (Config.Weights) with
	// relative decode_max and proportional exact-rational redistribution of
	// missing terms.
	StrategyBestValue Strategy = "best_value"
	// StrategyFastest follows the live billboard snapshot: not down, ranked
	// before unranked, lower tier, Preferred first within the best set, not
	// busy, spread, deployment id (B5-12). With no snapshot it falls back to
	// spread + deployment id and reports "live ranking unavailable".
	StrategyFastest Strategy = "fastest"
	// StrategyPinned applies the same order over a filtered candidate set
	// (one provider offer). It is never accepted from a request.
	StrategyPinned Strategy = "pinned"
)

// ParseStrategy normalizes a raw strategy request value: empty selects the
// default (cheapest); unknown values are an input error (400 at the route —
// never a capacity condition).
func ParseStrategy(raw string) (Strategy, error) {
	switch s := Strategy(strings.TrimSpace(raw)); s {
	case "":
		return StrategyCheapest, nil
	case StrategyCheapest, StrategyStrongest, StrategyBestValue, StrategyFastest:
		return s, nil
	default:
		return "", fmt.Errorf("%w: unknown strategy %q", ErrInvalidInput, raw)
	}
}

// nodes.trust values (migration 0005).
const (
	TrustPlatform  = "platform"
	TrustCommunity = "community"
)

// DataClassConfidential is the §9.3 data class that a community node never
// serves. The gate is ADMISSION (never a ranking term), so a confidential
// workload can never land on a community node through any strategy.
const DataClassConfidential = "confidential"

// LessorProfileActive is the only lessor_profiles.status that admits the
// owner's nodes to routing (B4-03 ruling — mirrors lessor.ProfileActive; the
// router stays free of the lessor import, so the constant lives here).
const LessorProfileActive = "active"

// contractKindPlan mirrors tokencontract.KindPlan (the router stays free of
// the tokencontract import).
const contractKindPlan = "plan"

var (
	// ErrNoCapacity is the router's single capacity sentinel: either there
	// were no candidates or none passed admission. The caller splits it into
	// the 503/409 API response (it knows whether the candidate list was
	// empty before the transaction — B1's 503 pin, B3-04's 409 semantics).
	ErrNoCapacity = errors.New("router: no admitted deployment")
	// ErrPlanNotServiceable mirrors the session path's plan predicate on the
	// locked plan_quotas row (expired/refunded/throttled). The session
	// handler checks the row first, so this is defensive for standalone
	// router use (and the unit tests' pin).
	ErrPlanNotServiceable = errors.New("router: plan is not serviceable")
	// ErrInvalidInput is returned for malformed SelectInput or corrupt
	// ranking data (e.g. a TOU multiplier outside (0,1] — server
	// misconfiguration, fail closed like billing.HourlyCharge).
	ErrInvalidInput = errors.New("router: invalid input")
)

// PlanState is the plan serviceability state for a plan-kind selection (the
// session path mirrors it on the locked plan_quotas row; flow kinds ignore
// it).
type PlanState struct {
	ExpiresAt time.Time
	Refunded  bool
	Throttled bool
}

// Serviceable reports the B4-02 plan predicate: not expired, not refunded
// and NOT throttled — the deliberate B4 behaviour change over B2 (B2
// admitted sessions for a throttled hard_stop plan and 429'd them at the
// gateway per request; from B4-02 a throttled plan rejects session creation
// itself).
func (p PlanState) Serviceable(now time.Time) bool {
	return !p.Refunded && !p.Throttled && p.ExpiresAt.After(now)
}

// Candidate is one active pool deployment with its ADMISSION state, loaded
// by the caller. The session-creation transaction reads this under the node
// row lock (the §6.15 gate is authoritative at commit time); unit tests
// pass it directly.
type Candidate struct {
	DeploymentID string
	NodeID       string
	// NodeClass keys the benchmark lookup (B4-04).
	NodeClass string
	// Workload match. The lister already filtered, but the router re-checks
	// (admission invariants are re-asserted, never trusted).
	RegionID string
	RecipeID string
	Model    string
	// Trust is nodes.trust (platform | community).
	Trust string
	// NodeStatus is nodes.status ('disabled' fails admission).
	NodeStatus string
	// Retiring is the B3-07 retirement predicate (a notice/retiring row with
	// a future effective time).
	Retiring bool
	// OwnerID is the node owner ("" = platform node).
	OwnerID string
	// Timezone is the node region's IANA zone (§6.15 weekly expansion).
	Timezone string
	// Windows is the node's non-cancelled calendar windows.
	Windows []lessor.CalendarWindow
}

// BoardView is the billboard snapshot the user sees (B5-12). nil means no
// fresh snapshot (none or stale).
type BoardView struct {
	SnapshotID int64
	Tier       map[string]int  // deployment id -> 0 best set, 1.. rank, absent = unranked
	Down       map[string]bool // deployment id -> down
	Busy       map[string]bool // deployment id -> refused a request as too busy in the last 5 minutes
	Preferred  map[string]bool // deployment id -> belongs to the contract's previous offer
}

// SelectInput requests one deployment selection.
type SelectInput struct {
	Region   string
	RecipeID string
	Model    string
	Strategy Strategy
	// ContractKind is the token contract kind ("flow" | "plan"); plan
	// inputs must carry PlanState.
	ContractKind string
	PlanState    PlanState
	// DataClass is the contract's data class ("" = not set: today's token
	// contracts carry none — the §9.3 gate is live and pinned either way).
	DataClass string
	// CtxIn is the contract's input context (the benchmark ctx bound: only
	// records measured with ctx_in <= CtxIn qualify).
	CtxIn int
	// UsagePriceRef is the contract's pinned usage price reference ("" = no
	// price data: the price term degrades).
	UsagePriceRef string
	// Now is the selection time; WindowEnd is the session window end
	// (admission evaluates [Now, WindowEnd)).
	Now       time.Time
	WindowEnd time.Time
	// RegionLocation is the contract region's IANA zone (TOU hour
	// selection — the same source the billing multiplier uses).
	RegionLocation *time.Location
	// SpreadKey gives equal candidates a repeatable but key-dependent order
	// so equal offers share the load ("" keeps the deployment-id order; the
	// session path passes the contract id so one contract stays sticky).
	SpreadKey string
	// Board is the billboard snapshot the user sees. nil = none or stale.
	Board *BoardView
	// Candidates are the active pool deployments in ANY order (the router
	// sorts by deployment id; the deterministic order is its own).
	Candidates []Candidate
}

// ScoreComponent is one ranked deployment's exact-decimal score snapshot
// (the result carries the top-3 in rank order). Score is an exact decimal
// string ("" when the score's basis is missing); Terms carries the raw
// present terms. The snapshot is stored additively on the token session
// (migration 0029) for later comparison reports (B4-03).
type ScoreComponent struct {
	DeploymentID string            `json:"deployment_id"`
	Score        string            `json:"score"`
	Terms        map[string]string `json:"terms,omitempty"`
}

// Reason is a server-built note on the selection (hard rule 7: templates
// only, no instructions, no agent text). When LessorName is set (the node
// owner's lessor display name — agent-supplied) Untrusted MUST be true.
type Reason struct {
	Text       string `json:"text"`
	LessorName string `json:"lessor_display_name,omitempty"`
	Untrusted  bool   `json:"untrusted,omitempty"`
}

// SelectResult is the selection.
type SelectResult struct {
	DeploymentID string
	Strategy     Strategy
	// ScoreComponents is the top-3 of the final ranking (rank order).
	ScoreComponents []ScoreComponent
	// Reasons explains the winner's degradations (empty when fully scored).
	Reasons []Reason
	// ProviderName is the selected offer's provider display label (Platform
	// or a lessor display name; agent-supplied when ProviderUntrusted).
	ProviderName      string
	ProviderUntrusted bool
	// AdmittedDeploymentIDs lists the deployments that passed admission for
	// this selection (used by the session route trail to detect a previous
	// offer that could not accept the session). Server-internal only.
	AdmittedDeploymentIDs []string
}

// Select admits (then ranks) the candidates per §6.18. See the package doc
// for the admission order and the strategy semantics.
func (s *Service) Select(ctx context.Context, in SelectInput) (SelectResult, error) {
	if err := selectInputOK(&in); err != nil {
		return SelectResult{}, err
	}
	// Deterministic candidate order regardless of the caller's: the
	// tie-break (and the caller's lock order) key off the deployment id.
	cands := append([]Candidate(nil), in.Candidates...)
	sort.Slice(cands, func(i, j int) bool { return cands[i].DeploymentID < cands[j].DeploymentID })

	// Plan serviceability is a REQUEST-level rejection (the session handler
	// enforces it on the locked plan_quotas row first; this mirror keeps the
	// router correct standalone).
	if in.ContractKind == contractKindPlan && !in.PlanState.Serviceable(in.Now) {
		return SelectResult{}, ErrPlanNotServiceable
	}

	admitted := make([]Candidate, 0, len(cands))
	// B4-03 (DECISIONS B4-03): an owned node is a routing candidate only
	// while its owner's lessor profile exists and is ACTIVE — suspended /
	// pending / rejected owners have no sellable supply. The profile read is
	// a plain (unlocked) read at Select time: the session transaction locks
	// the node rows, not the profile row, so a concurrent status flip is
	// observed at the NEXT session creation, never mid-session (D2 sticky).
	// A store error or a missing profile fails closed: the owner's nodes are
	// excluded and the result stays generic (no oracle about other owners).
	// Platform nodes (owner "") are unaffected and never read a profile.
	profileCache := make(map[string]*LessorProfile, len(cands))
	for i := range cands {
		if cands[i].admits(in) && s.admissionLessorActive(ctx, cands[i], profileCache) {
			admitted = append(admitted, cands[i])
		}
	}
	if len(admitted) == 0 {
		return SelectResult{}, ErrNoCapacity
	}
	return s.rank(ctx, in, admitted, profileCache)
}

// admissionLessorActive applies the B4-03 owner gate after the §6.18 filter:
// a platform node (owner "") always passes; an owned node passes only when
// the owner's profile exists and its Status is LessorProfileActive (a
// missing profile or a store error excludes — fail closed, no oracle). The
// lookup is memoised per Select: admission and the ranking terms share one
// store call per owner.
func (s *Service) admissionLessorActive(ctx context.Context, c Candidate, cache map[string]*LessorProfile) bool {
	if c.OwnerID == "" {
		return true
	}
	p, ok := cache[c.OwnerID]
	if !ok {
		p = s.lessorProfile(ctx, c.OwnerID) // nil on missing profile or store error
		cache[c.OwnerID] = p
	}
	return p != nil && p.Status == LessorProfileActive
}

func selectInputOK(in *SelectInput) error {
	if in.Region == "" || in.RecipeID == "" || in.Model == "" {
		return fmt.Errorf("%w: region, recipe and model are required", ErrInvalidInput)
	}
	if in.Now.IsZero() || in.WindowEnd.IsZero() || !in.WindowEnd.After(in.Now) {
		return fmt.Errorf("%w: now and a positive session window are required", ErrInvalidInput)
	}
	if in.RegionLocation == nil {
		return fmt.Errorf("%w: the region location is required", ErrInvalidInput)
	}
	if in.Strategy == "" {
		in.Strategy = StrategyCheapest
	}
	switch in.Strategy {
	case StrategyCheapest, StrategyStrongest, StrategyBestValue, StrategyFastest, StrategyPinned:
	default:
		return fmt.Errorf("%w: unknown strategy %q", ErrInvalidInput, in.Strategy)
	}
	return nil
}

// admits applies the §6.18 admission filter in order: region/recipe/model
// exact (hard rule 10), not retiring (B3-07), the §9.3 confidential gate
// (admission, never a ranking term), then the shared §6.15 calendar
// predicate (allowed only — the platform short-circuit and the fail-closed
// unknown-zone semantics stay B3-04's, inside EvaluateAdmission).
func (c *Candidate) admits(in SelectInput) bool {
	if c.RegionID != in.Region || c.RecipeID != in.RecipeID || c.Model != in.Model {
		return false
	}
	if c.Retiring {
		return false
	}
	if in.DataClass == DataClassConfidential && c.Trust == TrustCommunity {
		return false
	}
	return lessor.EvaluateAdmission(
		lessor.AdmissionInputFromNodeRow(true, c.NodeStatus, c.OwnerID, c.Timezone, c.Retiring, c.Windows),
		in.Now, in.WindowEnd, in.Now,
	) == lessor.AdmissionAllowed
}
