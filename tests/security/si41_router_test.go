package security

// SI-41 (IMPLEMENTATION.md §7): the B4-02 strategy router selects a token
// session's deployment with ADMISSION BEFORE RANKING, in exact decimal
// (never float), deterministically, without leaking an oracle, and without
// ever re-routing a session:
//
//   (a) admission precedes ranking: the §6.18 filter (region/recipe/model
//       exact — hard rule 10 — not retiring, the §9.3 confidential gate as
//       ADMISSION never a ranking term, then the shared §6.15 calendar
//       predicate) runs over the locked candidates and the rank function
//       receives ONLY the admitted set; an empty admitted set is the
//       single ErrNoCapacity sentinel;
//   (b) deterministic: candidates are sorted by deployment id ascending
//       (the SAME order the session transaction locks the node rows in),
//       every strategy's comparator ends on the deployment-id tie-break,
//       and the selection is independent of the caller's candidate order;
//   (c) the 503/409 split lives at the handler boundary: an EMPTY pool
//       (pre-transaction lister) is 503 NO_CAPACITY, while candidates-
//       existed-but-none-admitted (and all-node-rows-vanished-under-lock)
//       is 409 NO_CAPACITY (ErrCalendarNoCapacity); a THROTTLED plan
//       (the deliberate B4 behaviour change over B2's admit-and-429)
//       rejects session creation with 409 INVALID_STATE_TRANSITION;
//   (d) sticky: a session's deployment is written exactly once (the
//       INSERT) and no statement in the repository re-routes it — every
//       token_sessions UPDATE sets revoked_at only; the route.selected
//       event and the session-row snapshot carry deployment + strategy +
//       exact-decimal scores, NEVER key material (hard rule 6);
//   (e) the route stays agent-authenticated with Idempotency-Key (hard
//       rule 9) BEFORE the body is read, the strategy is an input error
//       (400) never a capacity condition (no oracle about strategies),
//       and the weights/freshness are SERVER-OWNED: parsed at the entry
//       points only (env → configFromEnv → normalizeConfig defaults),
//       never accepted from the request;
//   (f) exact decimal only: no float in the router package, scores are
//       decimal.StringFixed / exact big.Rat composites, and a reason that
//       names the lessor (agent-supplied) always carries untrusted=true
//       (hard rule 7).

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/router"
)

// si41Read reads a repository file (si39Read's job, local alias).
func si41Read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// si41Cand is an admitting platform candidate (no owner → §6.15 short
// circuit to allowed; no ranking data anywhere).
func si41Cand(id string) router.Candidate {
	return router.Candidate{
		DeploymentID: id, NodeID: "nd-" + id, NodeClass: "gpu.a",
		RegionID: "cn-gd", RecipeID: "rc-1", Model: "m-1",
		Trust: router.TrustPlatform, NodeStatus: "active",
		OwnerID: "", Timezone: "Asia/Shanghai",
	}
}

func si41Input(cands ...router.Candidate) router.SelectInput {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	return router.SelectInput{
		Region: "cn-gd", RecipeID: "rc-1", Model: "m-1",
		Now: now, WindowEnd: now.Add(time.Hour), RegionLocation: time.UTC,
		Candidates: cands,
	}
}

// routerStoreNoop is the all-missing ranking store: every term degrades
// (a missing term never fails an admitted session — the pins are about
// selection, not data).
type routerStoreNoop struct{}

func (routerStoreNoop) UsagePrice(context.Context, string) (router.UsagePrice, error) {
	return router.UsagePrice{}, nil
}
func (routerStoreNoop) TOUSchedule(context.Context, string, time.Time) (*router.TOUSchedule, error) {
	return nil, nil
}
func (routerStoreNoop) Benchmarks(context.Context, string, string) ([]router.Benchmark, error) {
	return nil, nil
}
func (routerStoreNoop) LessorProfile(context.Context, string) (*router.LessorProfile, error) {
	return nil, nil
}

// si41Router builds a router over the all-missing store.
func si41Router(t *testing.T) *router.Service {
	t.Helper()
	svc, err := router.New(routerStoreNoop{}, router.Config{
		Weights:            router.DefaultBestValueWeights,
		BenchmarkFreshness: router.DefaultBenchmarkFreshness,
	})
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}
	return svc
}

// SI-41(a): admission before ranking.
func TestSec_SI41_AdmissionBeforeRanking(t *testing.T) {
	src := si41Read(t, "internal/router/router.go")
	body := si40Flat(si35FuncBody(src, "func (s *Service) Select("))
	if body == "" {
		t.Fatal("router.go: Select missing")
	}
	// The admission filter runs, then the B4-03 owner gate, then the
	// empty-admitted exit, then the rank call — in that order.
	admitIdx := strings.Index(body, "cands[i].admits(in)")
	gateIdx := strings.Index(body, "s.admissionLessorActive(ctx, cands[i], profileCache)")
	emptyIdx := strings.Index(body, "len(admitted) == 0")
	rankIdx := strings.Index(body, "s.rank(ctx, in, admitted, profileCache)")
	if admitIdx < 0 || gateIdx < 0 || emptyIdx < 0 || rankIdx < 0 ||
		admitIdx > gateIdx || gateIdx > emptyIdx || emptyIdx > rankIdx {
		t.Fatalf("Select order wrong: admits=%d lessor-gate=%d empty-check=%d rank=%d", admitIdx, gateIdx, emptyIdx, rankIdx)
	}
	// The B4-03 owner gate: a platform node (owner "") always passes and
	// never reads a profile; an owned node passes ONLY with a non-nil
	// profile whose status is active — a missing profile or a store error
	// EXCLUDES (fail closed, no oracle), and the lookup is memoised per
	// Select (one store call per owner, shared with the ranking terms).
	gateBody := si40Flat(si35FuncBody(src, "func (s *Service) admissionLessorActive("))
	for _, frag := range []string{
		`if c.OwnerID == "" { return true }`,
		"p = s.lessorProfile(ctx, c.OwnerID)",
		"cache[c.OwnerID] = p",
		"return p != nil && p.Status == LessorProfileActive",
	} {
		if !strings.Contains(gateBody, frag) {
			t.Errorf("admissionLessorActive missing %q", frag)
		}
	}
	// The admission gate constant mirrors lessor.ProfileActive (the router
	// stays free of the lessor import).
	if !strings.Contains(src, "LessorProfileActive = \"active\"") {
		t.Error("router.go: LessorProfileActive must pin the active status")
	}
	// The admission predicate itself: region/recipe/model exact (hard rule
	// 10), not retiring, the §9.3 confidential gate as ADMISSION, then the
	// shared §6.15 calendar predicate (allowed only).
	admitsBody := si40Flat(si35FuncBody(src, "func (c *Candidate) admits("))
	for _, frag := range []string{
		"c.RegionID != in.Region || c.RecipeID != in.RecipeID || c.Model != in.Model",
		"if c.Retiring { return false }",
		"in.DataClass == DataClassConfidential && c.Trust == TrustCommunity",
		"lessor.EvaluateAdmission(",
		"== lessor.AdmissionAllowed",
	} {
		if !strings.Contains(admitsBody, frag) {
			t.Errorf("admits missing %q", frag)
		}
	}
	// The rank function receives ONLY the admitted set, plus the per-Select
	// owner-profile memo populated by the B4-03 admission gate (so ranking
	// reuses the gate's store reads — no second call per owner).
	score := si41Read(t, "internal/router/score.go")
	if !strings.Contains(score, "func (s *Service) rank(ctx context.Context, in SelectInput, admitted []Candidate, profileCache map[string]*LessorProfile)") {
		t.Error("score.go: rank must take the admitted set + the admission memo, not the raw candidates")
	}
}

// SI-41(a2, B4-03 ruling): an owned node is a routing candidate only while
// its owner's lessor profile exists and is active — suspended/pending/
// rejected owners have no sellable supply, and a missing profile or a store
// error fails closed (excluded). The result stays the generic
// ErrNoCapacity (no oracle about which owner was the problem), and platform
// nodes are never affected (they never read a profile).
type si41ProfileStore struct {
	profile *router.LessorProfile
	err     error
	calls   int
}

func (s *si41ProfileStore) UsagePrice(context.Context, string) (router.UsagePrice, error) {
	return router.UsagePrice{}, nil
}
func (s *si41ProfileStore) TOUSchedule(context.Context, string, time.Time) (*router.TOUSchedule, error) {
	return nil, nil
}
func (s *si41ProfileStore) Benchmarks(context.Context, string, string) ([]router.Benchmark, error) {
	return nil, nil
}
func (s *si41ProfileStore) LessorProfile(_ context.Context, _ string) (*router.LessorProfile, error) {
	s.calls++
	return s.profile, s.err
}

func TestSec_SI41_LessorActiveAdmissionGate(t *testing.T) {
	ctx := context.Background()
	owned := si41Cand("pd_c")
	owned.OwnerID = "u_c"
	owned.Trust = router.TrustCommunity
	// An owned node needs a sellable calendar window to pass the §6.15
	// predicate (the platform short-circuit does not apply to it).
	owned.Windows = []lessor.CalendarWindow{lessor.CalendarWindow{
		Kind: lessor.CalendarKindSold, Status: lessor.CalendarStatusDeclared,
		MinLeadHours: 0, StartsAt: time.Date(2026, 12, 20, 23, 0, 0, 0, time.UTC),
		EndsAt: time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC),
	}}
	newSvc := func(st *si41ProfileStore) *router.Service {
		svc, err := router.New(st, router.Config{
			Weights:            router.DefaultBestValueWeights,
			BenchmarkFreshness: router.DefaultBenchmarkFreshness,
		})
		if err != nil {
			t.Fatalf("router.New: %v", err)
		}
		return svc
	}
	active := &router.LessorProfile{DisplayName: "Acme", Status: router.LessorProfileActive}
	for name, tc := range map[string]struct {
		store    *si41ProfileStore
		wantErr  error
		wantID   string
		wantCall int
	}{
		"active owner admits": {
			store:  &si41ProfileStore{profile: active},
			wantID: "pd_c", wantCall: 1,
		},
		"suspended owner is excluded (generic, fail closed)": {
			store:   &si41ProfileStore{profile: &router.LessorProfile{DisplayName: "Acme", Status: "suspended"}},
			wantErr: router.ErrNoCapacity, wantCall: 1,
		},
		"pending owner is excluded": {
			store:   &si41ProfileStore{profile: &router.LessorProfile{Status: "pending"}},
			wantErr: router.ErrNoCapacity, wantCall: 1,
		},
		"rejected owner is excluded": {
			store:   &si41ProfileStore{profile: &router.LessorProfile{Status: "rejected"}},
			wantErr: router.ErrNoCapacity, wantCall: 1,
		},
		"missing profile fails closed (excluded, not degraded)": {
			store:   &si41ProfileStore{},
			wantErr: router.ErrNoCapacity, wantCall: 1,
		},
		"profile store error fails closed (excluded, not degraded)": {
			store:   &si41ProfileStore{err: errors.New("boom")},
			wantErr: router.ErrNoCapacity, wantCall: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			st := tc.store
			_, err := newSvc(st).Select(ctx, si41Input(owned))
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v (the generic sentinel — no oracle)", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("err = %v, want success", err)
			}
			if st.calls != tc.wantCall {
				t.Fatalf("profile calls = %d, want %d (one store call per owner per Select)", st.calls, tc.wantCall)
			}
		})
	}
	// Platform nodes never read a profile: the gate is a no-op for owner "".
	st := &si41ProfileStore{}
	if _, err := newSvc(st).Select(ctx, si41Input(si41Cand("pd_p"))); err != nil {
		t.Fatalf("platform node: err = %v, want a normal selection", err)
	}
	if st.calls != 0 {
		t.Fatalf("platform node profile calls = %d, want 0", st.calls)
	}
}

// SI-41(b): determinism — the deployment-id order is the sort order, the
// lock order and every comparator's tie-break; the winner does not depend
// on the caller's candidate order.
func TestSec_SI41_DeterministicOrderAndTieBreak(t *testing.T) {
	routerSrc := si41Read(t, "internal/router/router.go")
	body := si40Flat(si35FuncBody(routerSrc, "func (s *Service) Select("))
	if !strings.Contains(body, "sort.Slice(cands, func(i, j int) bool { return cands[i].DeploymentID < cands[j].DeploymentID })") {
		t.Error("Select must sort candidates by deployment id ascending")
	}
	score := si41Read(t, "internal/router/score.go")
	cheapest := si35FuncBody(score, "func lessCheapest(")
	strongest := si35FuncBody(score, "func lessStrongest(")
	if !strings.Contains(cheapest, "return a.cand.DeploymentID < b.cand.DeploymentID") {
		t.Error("lessCheapest must end on the deployment-id tie-break")
	}
	if !strings.Contains(strongest, "return a.cand.DeploymentID < b.cand.DeploymentID") {
		t.Error("lessStrongest must end on the deployment-id tie-break")
	}
	// B5-12: the billboard comparator ends on the deployment-id tie-break
	// and reports the degraded live-ranking reason when Board is nil.
	fastest := si35FuncBody(score, "func lessFastest(")
	if !strings.Contains(fastest, "return aID < bID") || !strings.Contains(fastest, "if board == nil") {
		t.Error("lessFastest must order by spread then deployment id with no board and end on the deployment-id tie-break")
	}
	if !strings.Contains(score, "return scored[i].cand.DeploymentID < scored[j].cand.DeploymentID") {
		t.Error("the best_value sort must end on the deployment-id tie-break")
	}
	// The session transaction locks the node rows in the SAME deployment-id
	// order (the lock order IS the router's deterministic order).
	sessions := si41Read(t, "internal/tokenflow/sessions.go")
	lockSort := strings.Index(sessions, "sort.Slice(deployments, func(i, j int) bool { return deployments[i].ID < deployments[j].ID })")
	lockCall := strings.Index(sessions, "q.GetNodeAdmissionContextForUpdate(")
	if lockSort < 0 || lockCall < 0 || lockSort > lockCall {
		t.Error("sessions.go: candidates must be sorted by deployment id BEFORE the node-row lock loop")
	}

	// Runtime: the winner is independent of the input order, for every
	// strategy (all terms missing → the id tie-break decides).
	rtr := si41Router(t)
	ctx := context.Background()
	for _, strategy := range []router.Strategy{router.StrategyCheapest, router.StrategyStrongest, router.StrategyBestValue, router.StrategyFastest, router.StrategyPinned} {
		for _, order := range [][]router.Candidate{
			{si41Cand("pd_b"), si41Cand("pd_a"), si41Cand("pd_c")},
			{si41Cand("pd_c"), si41Cand("pd_a"), si41Cand("pd_b")},
		} {
			in := si41Input(order...)
			in.Strategy = strategy
			res, err := rtr.Select(ctx, in)
			if err != nil {
				t.Fatalf("strategy %s: Select: %v", strategy, err)
			}
			if res.DeploymentID != "pd_a" {
				t.Fatalf("strategy %s order %v: winner = %q, want pd_a (the id tie-break)", strategy, order, res.DeploymentID)
			}
		}
	}
}

// SI-41(c): the single ErrNoCapacity sentinel + the 503/409 split at the
// boundary, and the B4 throttled-plan rejection.
func TestSec_SI41_CapacitySplitAndThrottledPlan(t *testing.T) {
	sessions := si41Read(t, "internal/tokenflow/sessions.go")
	body := si35FuncBody(sessions, "func (s *Service) CreateSession(")
	// Empty pool (pre-transaction lister) → ErrNoCapacity (503 at the
	// handler).
	emptyPool := strings.Index(body, "len(deployments) == 0")
	noCap := strings.Index(body, "return SessionResult{}, ErrNoCapacity")
	if emptyPool < 0 || noCap < 0 || emptyPool > noCap {
		t.Error("sessions.go: the empty pool must exit with ErrNoCapacity (503)")
	}
	// Candidates existed but the router admits none → ErrCalendarNoCapacity
	// (409) — the handler splits the ONE router sentinel.
	// The pinned/requested branch maps the same router sentinel to the
	// B5-12 pinned_unavailable refusal (ErrPinnedUnavailable, 409 at the API)
	// without opening a session.
	rtrErr := strings.Index(body, "case errors.Is(err, router.ErrNoCapacity):")
	if rtrErr < 0 || !strings.Contains(body[rtrErr:rtrErr+120], "return ErrCalendarNoCapacity") {
		t.Error("sessions.go: router.ErrNoCapacity must map to ErrCalendarNoCapacity (409)")
	}
	pinErr := strings.Index(body, "if errors.Is(err, router.ErrNoCapacity) {")
	if pinErr < 0 || !strings.Contains(body[pinErr:pinErr+160], "pinnedUnavailable = true") ||
		!strings.Contains(body, "return SessionResult{}, ErrPinnedUnavailable") {
		t.Error("sessions.go: the pinned/requested branch must map router.ErrNoCapacity to pinned_unavailable (409 NO_CAPACITY)")
	}
	// All node rows vanished under the lock → also the 409 (a deployment
	// DID exist when listed).
	vanished := strings.Index(body, "len(cands) == 0")
	if vanished < 0 || !strings.Contains(body[vanished:vanished+120], "ErrCalendarNoCapacity") {
		t.Error("sessions.go: all-vanished candidates must exit with ErrCalendarNoCapacity (409, not the 503)")
	}
	// The handler mapping: 503 for the empty pool, 409 for the calendar
	// refusal, 409 INVALID_STATE_TRANSITION for a not-serviceable plan
	// (throttled included — the deliberate B4 change).
	handler := si41Read(t, "cmd/api/tokenflow.go")
	mapBody := si35FuncBody(handler, "func writeTokenFlowSessionError(")
	planCase := strings.Index(mapBody, "errors.Is(err, tokenflow.ErrPlanNotServiceable)")
	planMap := strings.Index(mapBody[planCase:], "apierr.CodeInvalidStateTransition")
	calCase := strings.Index(mapBody, "errors.Is(err, tokenflow.ErrCalendarNoCapacity)")
	calMap := strings.Index(mapBody[calCase:], "http.StatusConflict")
	noCapCase := strings.Index(mapBody, "errors.Is(err, tokenflow.ErrNoCapacity)")
	if planCase < 0 || planMap < 0 ||
		calCase < 0 || calMap < 0 ||
		noCapCase < 0 || !strings.Contains(mapBody[noCapCase:noCapCase+200], "apierr.CodeNoCapacity") {
		t.Error("handler: the 503/409 split and the throttled-plan 409 mapping must stay pinned")
	}

	// Runtime: the router's SINGLE sentinel — empty and none-admitted are
	// indistinguishable at the router (the split is the boundary's job).
	rtr := si41Router(t)
	ctx := context.Background()
	if _, err := rtr.Select(ctx, si41Input()); !errors.Is(err, router.ErrNoCapacity) {
		t.Fatalf("empty candidates: err = %v, want ErrNoCapacity", err)
	}
	dead := si41Cand("pd_a")
	dead.Retiring = true
	if _, err := rtr.Select(ctx, si41Input(dead)); !errors.Is(err, router.ErrNoCapacity) {
		t.Fatalf("none admitted: err = %v, want the SAME ErrNoCapacity sentinel", err)
	}
	// The B4 plan predicate: throttled (and expired/refunded) is not
	// serviceable — relative to the selection's own clock (in.Now).
	in := si41Input(si41Cand("pd_a"))
	in.ContractKind = "plan"
	for name, state := range map[string]router.PlanState{
		"throttled": {ExpiresAt: in.Now.Add(time.Hour), Throttled: true},
		"expired":   {ExpiresAt: in.Now.Add(-time.Hour)},
		"refunded":  {ExpiresAt: in.Now.Add(time.Hour), Refunded: true},
	} {
		in.PlanState = state
		if _, err := rtr.Select(ctx, in); !errors.Is(err, router.ErrPlanNotServiceable) {
			t.Fatalf("%s plan: err = %v, want ErrPlanNotServiceable", name, err)
		}
	}
	// ...and a healthy plan is serviceable (the predicate is not
	// over-broad).
	in.PlanState = router.PlanState{ExpiresAt: in.Now.Add(time.Hour)}
	if _, err := rtr.Select(ctx, in); err != nil {
		t.Fatalf("healthy plan: err = %v, want a normal selection", err)
	}
}

// SI-41(d): sticky — the deployment is written once and never re-routed;
// the routing evidence (event + snapshot) carries no key material.
func TestSec_SI41_StickyDeploymentNoReroute(t *testing.T) {
	// Every UPDATE of token_sessions in the whole repository sets revoked_at
	// only: a session's deployment is immutable after the INSERT.
	entries, err := os.ReadDir(filepath.Join("..", "..", "db", "queries"))
	if err != nil {
		t.Fatalf("read db/queries: %v", err)
	}
	updated := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		src, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		for _, section := range strings.Split(string(src), "-- name:") {
			if !strings.Contains(section, "UPDATE token_sessions") {
				continue
			}
			updated++
			if !strings.Contains(section, "SET revoked_at") {
				t.Errorf("%s: token_sessions UPDATE without SET revoked_at: %q", e.Name(), section[:min(len(section), 120)])
			}
			if strings.Contains(section, "deployment_id =") {
				t.Errorf("%s: a token_sessions UPDATE assigns deployment_id — a session must stay sticky", e.Name())
			}
		}
	}
	if updated == 0 {
		t.Fatal("no UPDATE token_sessions statements found (the pin found nothing to check)")
	}

	// The route.selected event payload: deployment + strategy (+ ids),
	// never key material.
	sessions := si41Read(t, "internal/tokenflow/sessions.go")
	i := strings.Index(sessions, "route.selected (B4-02)")
	j := strings.Index(sessions, "Type:      EventRouteSelected,")
	if i < 0 || j < 0 || i > j {
		t.Fatal("sessions.go: the route.selected event block is missing")
	}
	seg := sessions[i:j]
	for _, tag := range []string{`json:"session_id"`, `json:"contract_id"`, `json:"deployment_id"`, `json:"strategy"`} {
		if !strings.Contains(seg, tag) {
			t.Errorf("route.selected payload missing %s", tag)
		}
	}
	for _, leak := range []string{"gen.Plaintext", "gen.Hash", "SessionKey", "session_key"} {
		if strings.Contains(seg, leak) {
			t.Errorf("route.selected block references %q — the event must carry no key material", leak)
		}
	}
}

// SI-41(e): the route stays agent-authenticated with Idempotency-Key before
// the body is read, the strategy is a 400 input error (no oracle), and the
// routing config is server-owned (entry points only, never the request).
func TestSec_SI41_RouteAuthAndServerOwnedConfig(t *testing.T) {
	handler := si41Read(t, "cmd/api/tokenflow.go")
	body := si35FuncBody(handler, "func (s *apiServer) CreateTokenSession(")
	flat := si40Flat(body)
	authIdx := strings.Index(flat, "auth.PrincipalFromContext(")
	scopeIdx := strings.Index(flat, `hasScope(p.Scopes, "lease")`)
	idemIdx := strings.Index(flat, "params.IdempotencyKey")
	bodyIdx := strings.Index(flat, "io.ReadAll(")
	if authIdx < 0 || scopeIdx < 0 || idemIdx < 0 || bodyIdx < 0 ||
		authIdx > scopeIdx || scopeIdx > idemIdx || idemIdx > bodyIdx {
		t.Fatalf("CreateTokenSession gate order wrong: auth=%d scope=%d idempotency=%d body=%d",
			authIdx, scopeIdx, idemIdx, bodyIdx)
	}
	if !strings.Contains(flat, "apierr.CodeIdempotencyKeyRequired") {
		t.Error("the Idempotency-Key requirement (hard rule 9) is missing")
	}
	// The unknown strategy is an INPUT error → 400, never a capacity code.
	errMap := si40Flat(si35FuncBody(handler, "func writeTokenFlowSessionError("))
	inCase := strings.Index(errMap, "errors.Is(err, tokenflow.ErrInvalidInput)")
	inMap := strings.Index(errMap[inCase:], "badRequest(")
	if inCase < 0 || inMap < 0 {
		t.Error("an unknown strategy must map to a 400 input error (SI-30's parse gate)")
	}

	// Server-owned config: parsed at the entry point, defaults in
	// normalizeConfig, and NEVER a request field.
	main := si41Read(t, "cmd/api/main.go")
	cfgBody := si35FuncBody(main, "func configFromEnv(")
	for _, frag := range []string{
		`os.Getenv("ROUTER_BEST_VALUE_WEIGHTS")`,
		"len(parts) != 4",
		"v.IsNegative()",
		"sum.Equal(decimal.NewFromInt(1))",
		`os.Getenv("BENCHMARK_FRESHNESS_DAYS")`,
	} {
		if !strings.Contains(cfgBody, frag) {
			t.Errorf("configFromEnv missing router env pin %q", frag)
		}
	}
	server := si41Read(t, "cmd/api/server.go")
	normBody := si35FuncBody(server, "func normalizeConfig(")
	if !strings.Contains(normBody, "router.DefaultBestValueWeights") ||
		!strings.Contains(normBody, "router.DefaultBenchmarkFreshness") {
		t.Error("normalizeConfig must apply the B4-01 router defaults")
	}
	// The create request exposes the strategy and NOTHING else of the
	// routing config (weights/freshness are server-owned).
	gen := si41Read(t, "api/api.gen.go")
	i := strings.Index(gen, "type TokenSessionCreateRequest struct")
	if i < 0 {
		t.Fatal("api.gen.go: TokenSessionCreateRequest missing")
	}
	reqClose := strings.Index(gen[i:], "\n}")
	if reqClose < 0 {
		t.Fatal("api.gen.go: TokenSessionCreateRequest struct body unreadable")
	}
	req := gen[i : i+reqClose]
	if !strings.Contains(req, "Strategy *TokenSessionCreateRequestStrategy") {
		t.Error("TokenSessionCreateRequest must carry the optional strategy")
	}
	for _, leak := range []string{"Weights", "Freshness", "weights"} {
		if strings.Contains(req, leak) {
			t.Errorf("TokenSessionCreateRequest exposes %q — routing config is server-owned", leak)
		}
	}
	// Runtime: the parse gate (empty → the default, unknown → input error).
	if s, err := router.ParseStrategy(""); err != nil || s != router.StrategyCheapest {
		t.Fatalf("ParseStrategy(\"\") = %q, %v; want cheapest", s, err)
	}
	if s, err := router.ParseStrategy("fastest"); err != nil || s != router.StrategyFastest {
		t.Fatalf("ParseStrategy(\"fastest\") = %q, %v; want fastest", s, err)
	}
	// B5-12: pinned is a server-only strategy and is never accepted from a
	// request; unknown values remain input errors.
	for _, raw := range []string{"pinned", "unknown"} {
		if _, err := router.ParseStrategy(raw); !errors.Is(err, router.ErrInvalidInput) {
			t.Fatalf("ParseStrategy(%q) err = %v, want ErrInvalidInput", raw, err)
		}
	}
	// The request enum must carry fastest and never pinned.
	reqEnum := si41Read(t, "api/openapi.yaml")
	startReq := strings.Index(reqEnum, "    TokenSessionCreateRequest:")
	if startReq < 0 {
		t.Fatal("openapi.yaml: TokenSessionCreateRequest missing")
	}
	endReq := strings.Index(reqEnum[startReq:], "\n    TokenSessionResponse:")
	if endReq < 0 {
		t.Fatal("openapi.yaml: TokenSessionCreateRequest boundary unreadable")
	}
	reqBody := reqEnum[startReq : startReq+endReq]
	if !strings.Contains(reqBody, "enum: [cheapest, best_value, strongest, fastest]") {
		t.Error("TokenSessionCreateRequest strategy enum must accept fastest and never pinned")
	}
}

// SI-41(f): exact decimal only — no float in the router, scores are
// StringFixed / big.Rat, and a lessor-named reason is always untrusted.
func TestSec_SI41_RankingExactDecimalNoFloats(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join("..", "..", "internal", "router"))
	if err != nil {
		t.Fatalf("read internal/router: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		src, err := os.ReadFile(filepath.Join("..", "..", "internal", "router", e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		for _, f := range []string{"float32", "float64"} {
			if strings.Contains(string(src), f) {
				t.Errorf("%s: %s in the router — ranking and scores are exact decimal (hard rule 1)", e.Name(), f)
			}
		}
	}
	score := si41Read(t, "internal/router/score.go")
	for _, frag := range []string{
		"compositeDisplayPlaces = 10",
		"priceDisplayPlaces = 6",
		"sc.price.StringFixed(priceDisplayPlaces)",
		"s.cfg.Weights[i].Rat()",
		"return val.Quo(val, sum)",
	} {
		if !strings.Contains(score, frag) {
			t.Errorf("score.go missing exact-decimal pin %q", frag)
		}
	}
	// Hard rule 7: a reason that names the lessor (agent-supplied text)
	// always carries Untrusted.
	reasons := si35FuncBody(score, "func selectionReasons(")
	nameIdx := strings.Index(reasons, "LessorName: w.profile.DisplayName")
	if nameIdx < 0 {
		t.Fatal("selectionReasons: the lessor-named reason is missing")
	}
	if !strings.Contains(reasons[nameIdx:nameIdx+80], "Untrusted:  true") {
		t.Error("the lessor-named reason must carry Untrusted: true (hard rule 7)")
	}
}
