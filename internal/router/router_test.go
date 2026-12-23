package router

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/money"
)

// Unit tests for the B4-02 strategy router: admission-before-ranking, the
// exact-decimal strategy formulas (no float anywhere), the deterministic
// deployment-id tie-break, the missing-data degradation rules and the single
// ErrNoCapacity sentinel. The SI-41 security pins (tests/security) build on
// these semantics.

var fixedNow = time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)

// fakeStore is an in-memory ranking Store.
type fakeStore struct {
	usage        UsagePrice
	usageErr     error
	tou          *TOUSchedule
	touErr       error
	bench        map[string][]Benchmark
	benchErr     error
	profile      map[string]*LessorProfile
	profileErr   error
	usageCalls   int
	touCalls     int
	benchCalls   map[string]int
	profileCalls map[string]int
}

func (f *fakeStore) UsagePrice(_ context.Context, _ string) (UsagePrice, error) {
	f.usageCalls++
	if f.usageErr != nil {
		return UsagePrice{}, f.usageErr
	}
	return f.usage, nil
}
func (f *fakeStore) TOUSchedule(_ context.Context, _ string, _ time.Time) (*TOUSchedule, error) {
	f.touCalls++
	if f.touErr != nil {
		return nil, f.touErr
	}
	return f.tou, nil
}
func (f *fakeStore) Benchmarks(_ context.Context, nodeClass, recipeID string) ([]Benchmark, error) {
	key := nodeClass + "\x00" + recipeID
	f.benchCalls[key]++
	if f.benchErr != nil {
		return nil, f.benchErr
	}
	return f.bench[key], nil
}
func (f *fakeStore) LessorProfile(_ context.Context, ownerID string) (*LessorProfile, error) {
	f.profileCalls[ownerID]++
	if f.profileErr != nil {
		return nil, f.profileErr
	}
	p, ok := f.profile[ownerID]
	if !ok {
		return nil, nil
	}
	return p, nil
}

func dec(s string) decimal.Decimal { return decimal.RequireFromString(s) }

func moneyAmount(s string) money.Amount {
	a, err := money.Parse(s, "CNY")
	if err != nil {
		panic(err)
	}
	return a
}

func testRouter(t *testing.T, store Store) *Service {
	t.Helper()
	svc, err := New(store, Config{Weights: DefaultBestValueWeights, BenchmarkFreshness: DefaultBenchmarkFreshness})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return svc
}

func baseCandidate(id, nodeClass, owner string) Candidate {
	trust := TrustPlatform
	if owner != "" {
		trust = TrustCommunity
	}
	return Candidate{
		DeploymentID: id, NodeID: "nd_" + id, NodeClass: nodeClass,
		RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
		Trust: trust, NodeStatus: "active", OwnerID: owner,
		Timezone: "Asia/Shanghai",
	}
}

// coveringWindow is a declared sold window covering the base session window
// ([fixedNow, fixedNow+1h)) with zero lead: an owned node with it is
// sellable.
func coveringWindow() lessor.CalendarWindow {
	return lessor.CalendarWindow{
		Kind: lessor.CalendarKindSold, Status: lessor.CalendarStatusDeclared,
		MinLeadHours: 0, StartsAt: fixedNow.Add(-time.Hour), EndsAt: fixedNow.Add(2 * time.Hour),
	}
}

func baseInput(strategy Strategy, cands ...Candidate) SelectInput {
	return SelectInput{
		Region: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
		Strategy: strategy, ContractKind: "flow",
		CtxIn: 300000, UsagePriceRef: "usage-ref",
		Now: fixedNow, WindowEnd: fixedNow.Add(time.Hour),
		RegionLocation: time.UTC,
		Candidates:     cands,
	}
}

func bench(id, nodeClass, recipeID string, ctxIn int, decode, ttft string, measured time.Time) Benchmark {
	return Benchmark{
		ID: id, CtxIn: ctxIn,
		DecodeTokS: dec(decode), TtftMs: dec(ttft), MeasuredAt: measured,
	}
}

func profileOf(name, rep, up string) *LessorProfile {
	// B4-03: an owned node is a routing candidate only while its owner's
	// profile is ACTIVE, so the test fixtures are active by default.
	p := &LessorProfile{DisplayName: name, Status: LessorProfileActive}
	if rep != "" {
		r := dec(rep)
		p.Reputation = &r
	}
	if up != "" {
		u := dec(up)
		p.Uptime = &u
	}
	return p
}

func mustSelect(t *testing.T, s *Service, in SelectInput) SelectResult {
	t.Helper()
	res, err := s.Select(context.Background(), in)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	return res
}

func TestParseStrategy(t *testing.T) {
	for name, tc := range map[string]struct {
		raw     string
		want    Strategy
		wantErr bool
	}{
		"empty defaults to cheapest": {raw: "", want: StrategyCheapest},
		"cheapest":                   {raw: "cheapest", want: StrategyCheapest},
		"best_value":                 {raw: "best_value", want: StrategyBestValue},
		"strongest":                  {raw: "strongest", want: StrategyStrongest},
		"fastest":                    {raw: "fastest", want: StrategyFastest},
		"pinned is not accepted":     {raw: "pinned", wantErr: true},
		"surrounding whitespace":     {raw: "  strongest  ", want: StrategyStrongest},
		"unknown":                    {raw: "random", wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseStrategy(tc.raw)
			if tc.wantErr {
				if err == nil || !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("err = %v, want ErrInvalidInput", err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("ParseStrategy(%q) = %q, %v; want %q", tc.raw, got, err, tc.want)
			}
		})
	}
}

func TestValidateConfig(t *testing.T) {
	if err := ValidateConfig(Config{Weights: DefaultBestValueWeights, BenchmarkFreshness: DefaultBenchmarkFreshness}); err != nil {
		t.Fatalf("default config: %v", err)
	}
	bad := Config{Weights: DefaultBestValueWeights, BenchmarkFreshness: DefaultBenchmarkFreshness}
	bad.Weights[0] = dec("0.40")
	bad.Weights[1] = dec("0.35")
	bad.Weights[2] = dec("0.15")
	bad.Weights[3] = dec("0.09") // sum 0.99
	if err := ValidateConfig(bad); err == nil {
		t.Fatal("weights summing to 0.99 accepted, want error")
	}
	neg := Config{Weights: DefaultBestValueWeights, BenchmarkFreshness: DefaultBenchmarkFreshness}
	neg.Weights[0] = dec("-0.40")
	neg.Weights[1] = dec("1.40") // sum still 1
	if err := ValidateConfig(neg); err == nil {
		t.Fatal("negative weight accepted, want error")
	}
	zeroFresh := Config{Weights: DefaultBestValueWeights, BenchmarkFreshness: 0}
	if err := ValidateConfig(zeroFresh); err == nil {
		t.Fatal("zero freshness accepted, want error")
	}
}

func TestNewRequiresStore(t *testing.T) {
	if _, err := New(nil, Config{Weights: DefaultBestValueWeights, BenchmarkFreshness: DefaultBenchmarkFreshness}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("err = %v, want ErrInvalidInput", err)
	}
}

func TestSelectInputValidation(t *testing.T) {
	s := testRouter(t, &fakeStore{})
	base := baseInput(StrategyCheapest, baseCandidate("pd_1", "nc_1", ""))
	cases := map[string]func(*SelectInput){
		"missing region":  func(in *SelectInput) { in.Region = "" },
		"missing recipe":  func(in *SelectInput) { in.RecipeID = "" },
		"missing model":   func(in *SelectInput) { in.Model = "" },
		"zero now":        func(in *SelectInput) { in.Now = time.Time{} },
		"zero window end": func(in *SelectInput) { in.WindowEnd = time.Time{} },
		"zero window":     func(in *SelectInput) { in.WindowEnd = in.Now },
		"nil location":    func(in *SelectInput) { in.RegionLocation = nil },
		"unknown strategy": func(in *SelectInput) {
			in.Strategy = "bogus"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := base
			mutate(&in)
			if _, err := s.Select(context.Background(), in); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("err = %v, want ErrInvalidInput", err)
			}
		})
	}
}

// TestSelectAdmission pins the §6.18 admission filter in order: admission is
// ADMISSION (never ranking) — a non-admitted candidate is never ranked,
// whatever it would have scored.
func TestSelectAdmission(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		mutate  func(*SelectInput)
		cands   []Candidate
		wantErr error
		wantID  string
	}{
		"empty candidates": {
			cands:   nil,
			wantErr: ErrNoCapacity,
		},
		"platform node admitted without a calendar": {
			cands:  []Candidate{baseCandidate("pd_1", "nc_1", "")},
			wantID: "pd_1",
		},
		"region mismatch excluded": {
			cands: func() []Candidate {
				c := baseCandidate("pd_1", "nc_1", "")
				c.RegionID = "us-east"
				return []Candidate{c}
			}(),
			wantErr: ErrNoCapacity,
		},
		"recipe mismatch excluded": {
			cands: func() []Candidate {
				c := baseCandidate("pd_1", "nc_1", "")
				c.RecipeID = "rc-99"
				return []Candidate{c}
			}(),
			wantErr: ErrNoCapacity,
		},
		"model mismatch excluded": {
			cands: func() []Candidate {
				c := baseCandidate("pd_1", "nc_1", "")
				c.Model = "Other-Model"
				return []Candidate{c}
			}(),
			wantErr: ErrNoCapacity,
		},
		"retiring node excluded": {
			cands: func() []Candidate {
				c := baseCandidate("pd_1", "nc_1", "")
				c.Retiring = true
				return []Candidate{c}
			}(),
			wantErr: ErrNoCapacity,
		},
		"disabled node excluded": {
			cands: func() []Candidate {
				c := baseCandidate("pd_1", "nc_1", "")
				c.NodeStatus = "disabled"
				return []Candidate{c}
			}(),
			wantErr: ErrNoCapacity,
		},
		"confidential data class excludes community node": {
			cands: []Candidate{
				func() Candidate {
					c := baseCandidate("pd_c", "nc_c", "u_c")
					c.Windows = []lessor.CalendarWindow{coveringWindow()}
					return c
				}(),
				baseCandidate("pd_p", "nc_p", ""),
			},
			mutate: func(in *SelectInput) { in.DataClass = DataClassConfidential },
			wantID: "pd_p",
		},
		"non-confidential data class admits community node": {
			cands: []Candidate{
				func() Candidate {
					c := baseCandidate("pd_c", "nc_c", "u_c")
					c.Windows = []lessor.CalendarWindow{coveringWindow()}
					return c
				}(),
				baseCandidate("pd_p", "nc_p", ""),
			},
			mutate: func(in *SelectInput) { in.DataClass = "internal" },
			wantID: "pd_c",
		},
		"self_use window overlapping the session window excludes": {
			cands: []Candidate{
				func() Candidate {
					c := baseCandidate("pd_1", "nc_1", "u_1")
					c.Windows = []lessor.CalendarWindow{{
						Kind: lessor.CalendarKindSelfUse, Status: lessor.CalendarStatusActive,
						StartsAt: fixedNow.Add(-10 * time.Minute), EndsAt: fixedNow.Add(30 * time.Minute),
					}}
					return c
				}(),
			},
			wantErr: ErrNoCapacity,
		},
		"declared self_use window outranks its drain state": {
			cands: []Candidate{
				func() Candidate {
					c := baseCandidate("pd_1", "nc_1", "u_1")
					c.Windows = []lessor.CalendarWindow{{
						Kind: lessor.CalendarKindSelfUse, Status: lessor.CalendarStatusDeclared,
						StartsAt: fixedNow.Add(-10 * time.Minute), EndsAt: fixedNow.Add(30 * time.Minute),
					}}
					return c
				}(),
			},
			wantErr: ErrNoCapacity,
		},
		"draining window excludes": {
			cands: []Candidate{
				func() Candidate {
					c := baseCandidate("pd_1", "nc_1", "u_1")
					c.Windows = []lessor.CalendarWindow{{
						Kind: lessor.CalendarKindSelfUse, Status: lessor.CalendarStatusDraining,
						StartsAt: fixedNow.Add(-10 * time.Minute), EndsAt: fixedNow.Add(30 * time.Minute),
					}}
					return c
				}(),
			},
			wantErr: ErrNoCapacity,
		},
		"lead window excludes": {
			cands: []Candidate{
				func() Candidate {
					c := baseCandidate("pd_1", "nc_1", "u_1")
					c.Windows = []lessor.CalendarWindow{{
						Kind: lessor.CalendarKindSold, Status: lessor.CalendarStatusDeclared,
						MinLeadHours: 1,
						StartsAt:     fixedNow.Add(30 * time.Minute), EndsAt: fixedNow.Add(3 * time.Hour),
					}}
					return c
				}(),
			},
			wantErr: ErrNoCapacity,
		},
		"owned node without a calendar is not sellable": {
			cands:   []Candidate{baseCandidate("pd_1", "nc_1", "u_1")},
			wantErr: ErrNoCapacity,
		},
		"sold coverage admits": {
			cands: []Candidate{
				func() Candidate {
					c := baseCandidate("pd_1", "nc_1", "u_1")
					c.Windows = []lessor.CalendarWindow{coveringWindow()}
					return c
				}(),
			},
			wantID: "pd_1",
		},
		"session window past the coverage excludes": {
			cands: []Candidate{
				func() Candidate {
					c := baseCandidate("pd_1", "nc_1", "u_1")
					c.Windows = []lessor.CalendarWindow{{
						Kind: lessor.CalendarKindSold, Status: lessor.CalendarStatusDeclared,
						StartsAt: fixedNow.Add(-time.Hour), EndsAt: fixedNow.Add(30 * time.Minute),
					}}
					return c
				}(),
			},
			wantErr: ErrNoCapacity,
		},
		"unknown region zone fails closed": {
			cands: []Candidate{
				func() Candidate {
					c := baseCandidate("pd_1", "nc_1", "u_1")
					c.Timezone = "Not/AZone"
					c.Windows = []lessor.CalendarWindow{coveringWindow()}
					return c
				}(),
			},
			wantErr: ErrNoCapacity,
		},
		"throttled plan is not serviceable (deliberate B4 change)": {
			cands: []Candidate{baseCandidate("pd_1", "nc_1", "")},
			mutate: func(in *SelectInput) {
				in.ContractKind = contractKindPlan
				in.PlanState = PlanState{ExpiresAt: fixedNow.AddDate(0, 0, 30), Throttled: true}
			},
			wantErr: ErrPlanNotServiceable,
		},
		"expired plan is not serviceable": {
			cands: []Candidate{baseCandidate("pd_1", "nc_1", "")},
			mutate: func(in *SelectInput) {
				in.ContractKind = contractKindPlan
				in.PlanState = PlanState{ExpiresAt: fixedNow.Add(-time.Hour)}
			},
			wantErr: ErrPlanNotServiceable,
		},
		"refunded plan is not serviceable": {
			cands: []Candidate{baseCandidate("pd_1", "nc_1", "")},
			mutate: func(in *SelectInput) {
				in.ContractKind = contractKindPlan
				in.PlanState = PlanState{ExpiresAt: fixedNow.AddDate(0, 0, 30), Refunded: true}
			},
			wantErr: ErrPlanNotServiceable,
		},
		"serviceable plan admits": {
			cands: []Candidate{baseCandidate("pd_1", "nc_1", "")},
			mutate: func(in *SelectInput) {
				in.ContractKind = contractKindPlan
				in.PlanState = PlanState{ExpiresAt: fixedNow.AddDate(0, 0, 30)}
			},
			wantID: "pd_1",
		},
		"flow kind ignores the plan state": {
			cands: []Candidate{baseCandidate("pd_1", "nc_1", "")},
			mutate: func(in *SelectInput) {
				in.PlanState = PlanState{ExpiresAt: fixedNow.Add(-time.Hour), Throttled: true}
			},
			wantID: "pd_1",
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := &fakeStore{
				benchCalls:   map[string]int{},
				profileCalls: map[string]int{},
			}
			// B4-03: owned candidates need an ACTIVE owner profile to be
			// routing candidates — the table exercises the OTHER admission
			// rules, so the owners get active profiles by default.
			store.profile = map[string]*LessorProfile{
				"u_1": profileOf("Owner 1", "", ""),
				"u_c": profileOf("Owner C", "", ""),
			}
			in := baseInput(StrategyCheapest, tc.cands...)
			if tc.mutate != nil {
				tc.mutate(&in)
			}
			res, err := testRouter(t, store).Select(ctx, in)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v, want success", err)
			}
			if res.DeploymentID != tc.wantID {
				t.Fatalf("deployment = %q, want %q", res.DeploymentID, tc.wantID)
			}
		})
	}
}

// TestSelectCheapest pins the cheapest strategy: lowest TOU-adjusted per-1k
// output price (the billing multiplier math, rounded 6 places), the
// deployment-id tie-break, and the price degradation.
func TestSelectCheapest(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		store    *fakeStore
		cands    []Candidate
		inMutate func(*SelectInput)
		wantErr  error
		wantIDs  []string // rank order (top-3)
		wantTop  string   // top score string
		wantRes  []Reason
	}{
		"TOU-adjusted price wins and is rounded to 6 places": {
			store: &fakeStore{
				usage: UsagePrice{Per1MOut: moneyAmount("2.000000")},
				tou:   &TOUSchedule{Hours: [24]decimal.Decimal{dec("0.50")}}, // hour 0 only
			},
			cands: []Candidate{baseCandidate("pd_1", "nc_1", "")},
			inMutate: func(in *SelectInput) {
				in.Now = time.Date(2026, 12, 20, 0, 30, 0, 0, time.UTC)
				in.WindowEnd = in.Now.Add(time.Hour)
			},
			wantIDs: []string{"pd_1"},
			wantTop: "0.001000", // 2.000000 * 0.50 / 1000, rounded 6
		},
		"no TOU schedule is multiplier 1": {
			store:   &fakeStore{usage: UsagePrice{Per1MOut: moneyAmount("2.000000")}},
			cands:   []Candidate{baseCandidate("pd_1", "nc_1", "")},
			wantIDs: []string{"pd_1"},
			wantTop: "0.002000",
		},
		"TOU store error degrades to multiplier 1": {
			store: &fakeStore{
				usage:  UsagePrice{Per1MOut: moneyAmount("2.000000")},
				touErr: errors.New("boom"),
			},
			cands:   []Candidate{baseCandidate("pd_1", "nc_1", "")},
			wantIDs: []string{"pd_1"},
			wantTop: "0.002000",
		},
		"corrupt TOU multiplier fails closed": {
			store: &fakeStore{
				usage: UsagePrice{Per1MOut: moneyAmount("2.000000")},
				tou:   &TOUSchedule{Hours: [24]decimal.Decimal{dec("0")}},
			},
			cands:   []Candidate{baseCandidate("pd_1", "nc_1", "")},
			wantErr: ErrInvalidInput,
		},
		"no usage price degrades to the id tie-break": {
			store:   &fakeStore{usageErr: errors.New("unknown ref")},
			cands:   []Candidate{baseCandidate("pd_b", "nc_1", ""), baseCandidate("pd_a", "nc_2", "")},
			wantIDs: []string{"pd_a", "pd_b"},
			wantRes: []Reason{{Text: "no pricing data for the contract's pinned usage price"}},
		},
		"empty usage price ref degrades without a store call": {
			store: &fakeStore{usage: UsagePrice{Per1MOut: moneyAmount("2.000000")}},
			cands: []Candidate{baseCandidate("pd_b", "nc_1", ""), baseCandidate("pd_a", "nc_2", "")},
			inMutate: func(in *SelectInput) {
				in.UsagePriceRef = ""
			},
			wantIDs: []string{"pd_a", "pd_b"},
			wantRes: []Reason{{Text: "no pricing data for the contract's pinned usage price"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := tc.store
			if store.benchCalls == nil {
				store.benchCalls = map[string]int{}
			}
			if store.profileCalls == nil {
				store.profileCalls = map[string]int{}
			}
			in := baseInput(StrategyCheapest, tc.cands...)
			if tc.inMutate != nil {
				tc.inMutate(&in)
			}
			res, err := testRouter(t, store).Select(ctx, in)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if len(res.ScoreComponents) != len(tc.wantIDs) {
				t.Fatalf("components = %v, want %d entries", res.ScoreComponents, len(tc.wantIDs))
			}
			for i, id := range tc.wantIDs {
				if res.ScoreComponents[i].DeploymentID != id {
					t.Fatalf("rank %d = %q, want %q (order %v)", i, res.ScoreComponents[i].DeploymentID, id, tc.wantIDs)
				}
			}
			if res.DeploymentID != tc.wantIDs[0] {
				t.Fatalf("deployment = %q, want %q", res.DeploymentID, tc.wantIDs[0])
			}
			if tc.wantTop != "" && res.ScoreComponents[0].Score != tc.wantTop {
				t.Fatalf("top score = %q, want %q", res.ScoreComponents[0].Score, tc.wantTop)
			}
			if len(tc.wantRes) == 0 && len(res.Reasons) != 0 {
				t.Fatalf("reasons = %v, want none", res.Reasons)
			}
			if len(tc.wantRes) > 0 && !reflect.DeepEqual(res.Reasons, tc.wantRes) {
				t.Fatalf("reasons = %v, want %v", res.Reasons, tc.wantRes)
			}
			if in.UsagePriceRef == "" && store.usageCalls != 0 {
				t.Fatalf("empty ref must not call the usage store (calls=%d)", store.usageCalls)
			}
		})
	}

	// Tie-break: identical shared price (one price per request) -> the
	// deployment id ascending (B1's first-id behaviour recovered).
	store := &fakeStore{
		usage:        UsagePrice{Per1MOut: moneyAmount("1000.000000")},
		benchCalls:   map[string]int{},
		profileCalls: map[string]int{},
	}
	in := baseInput(StrategyCheapest,
		baseCandidate("pd_z", "nc_z", ""),
		baseCandidate("pd_a", "nc_a", ""),
		baseCandidate("pd_m", "nc_m", ""),
	)
	res := mustSelect(t, testRouter(t, store), in)
	if res.DeploymentID != "pd_a" {
		t.Fatalf("tie-break deployment = %q, want pd_a (id ascending)", res.DeploymentID)
	}
	if res.ScoreComponents[0].Score != "1.000000" {
		t.Fatalf("tie score = %q, want 1.000000", res.ScoreComponents[0].Score)
	}
}

// TestSelectStrongest pins the strongest strategy: lexicographic
// (−decode_tok_s, ttft_ms), the no-fresh-benchmark degradation to the END,
// the freshness + context bounds, and the freshest-record pick.
func TestSelectStrongest(t *testing.T) {
	ctx := context.Background()
	fresh := fixedNow.Add(-10 * 24 * time.Hour)
	stale := fixedNow.Add(-100 * 24 * time.Hour) // beyond the 90 d default
	for name, tc := range map[string]struct {
		bench   map[string][]Benchmark
		bErr    error
		cands   []Candidate
		wantIDs []string
		wantRes []Reason
	}{
		"decode descending then ttft ascending": {
			bench: map[string][]Benchmark{
				"nc_a\x00rc-12": {bench("b_a1", "nc_a", "rc-12", 200000, "100", "50", fresh)},
				"nc_b\x00rc-12": {bench("b_b1", "nc_b", "rc-12", 200000, "200", "100", fresh)},
			},
			cands:   []Candidate{baseCandidate("pd_a", "nc_a", ""), baseCandidate("pd_b", "nc_b", "")},
			wantIDs: []string{"pd_b", "pd_a"},
		},
		"equal decode: lower ttft wins": {
			bench: map[string][]Benchmark{
				"nc_a\x00rc-12": {bench("b_a1", "nc_a", "rc-12", 200000, "100", "50", fresh)},
				"nc_b\x00rc-12": {bench("b_b1", "nc_b", "rc-12", 200000, "100", "40", fresh)},
			},
			cands:   []Candidate{baseCandidate("pd_a", "nc_a", ""), baseCandidate("pd_b", "nc_b", "")},
			wantIDs: []string{"pd_b", "pd_a"},
		},
		"no-fresh-benchmark degrades to the end": {
			bench: map[string][]Benchmark{
				"nc_b\x00rc-12": {bench("b_b1", "nc_b", "rc-12", 200000, "200", "100", fresh)},
			},
			cands: []Candidate{
				baseCandidate("pd_a", "nc_a", ""), // no benchmark at all
				baseCandidate("pd_b", "nc_b", ""),
			},
			wantIDs: []string{"pd_b", "pd_a"},
			wantRes: []Reason{}, // winner pd_b has a benchmark: no degradation note
		},
		"all candidates without benchmarks: id order + note": {
			bench:   map[string][]Benchmark{},
			cands:   []Candidate{baseCandidate("pd_b", "nc_b", ""), baseCandidate("pd_a", "nc_a", "")},
			wantIDs: []string{"pd_a", "pd_b"},
			wantRes: []Reason{{Text: "no fresh benchmark for the selected deployment; ranked by deployment id"}},
		},
		"stale benchmark (beyond 90 d) is not fresh": {
			bench: map[string][]Benchmark{
				"nc_a\x00rc-12": {bench("b_a1", "nc_a", "rc-12", 200000, "999", "10", stale)},
			},
			cands: []Candidate{
				baseCandidate("pd_b", "nc_b", ""),
				baseCandidate("pd_a", "nc_a", ""),
			},
			wantIDs: []string{"pd_a", "pd_b"},
			wantRes: []Reason{{Text: "no fresh benchmark for the selected deployment; ranked by deployment id"}},
		},
		"benchmark measured above the contract ctx is not admitted": {
			bench: map[string][]Benchmark{
				"nc_a\x00rc-12": {bench("b_a1", "nc_a", "rc-12", 400000, "999", "10", fresh)}, // ctx 400k > contract 300k
			},
			cands: []Candidate{
				baseCandidate("pd_b", "nc_b", ""),
				baseCandidate("pd_a", "nc_a", ""),
			},
			wantIDs: []string{"pd_a", "pd_b"},
			wantRes: []Reason{{Text: "no fresh benchmark for the selected deployment; ranked by deployment id"}},
		},
		"benchmark store error degrades to no benchmarks": {
			bench:   map[string][]Benchmark{},
			bErr:    errors.New("boom"),
			cands:   []Candidate{baseCandidate("pd_b", "nc_b", ""), baseCandidate("pd_a", "nc_a", "")},
			wantIDs: []string{"pd_a", "pd_b"},
			wantRes: []Reason{{Text: "no fresh benchmark for the selected deployment; ranked by deployment id"}},
		},
		"the FRESHEST record wins": {
			bench: map[string][]Benchmark{
				"nc_a\x00rc-12": {
					bench("b_a_old", "nc_a", "rc-12", 200000, "500", "10", fixedNow.Add(-80*24*time.Hour)),
					bench("b_a_new", "nc_a", "rc-12", 200000, "100", "50", fixedNow.Add(-5*24*time.Hour)),
				},
			},
			cands:   []Candidate{baseCandidate("pd_a", "nc_a", "")},
			wantIDs: []string{"pd_a"},
		},
		"measured_at tie breaks on the benchmark id": {
			bench: map[string][]Benchmark{
				"nc_a\x00rc-12": {
					bench("b_a2", "nc_a", "rc-12", 200000, "100", "90", fresh),
					bench("b_a1", "nc_a", "rc-12", 200000, "100", "10", fresh),
				},
			},
			cands:   []Candidate{baseCandidate("pd_a", "nc_a", "")},
			wantIDs: []string{"pd_a"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			store := &fakeStore{
				bench:        tc.bench,
				benchErr:     tc.bErr,
				benchCalls:   map[string]int{},
				profileCalls: map[string]int{},
			}
			res, err := testRouter(t, store).Select(ctx, baseInput(StrategyStrongest, tc.cands...))
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if len(res.ScoreComponents) != len(tc.wantIDs) {
				t.Fatalf("components = %v, want %d", res.ScoreComponents, len(tc.wantIDs))
			}
			for i, id := range tc.wantIDs {
				if res.ScoreComponents[i].DeploymentID != id {
					t.Fatalf("rank %d = %q, want %q", i, res.ScoreComponents[i].DeploymentID, id)
				}
			}
			if res.DeploymentID != tc.wantIDs[0] {
				t.Fatalf("deployment = %q, want %q", res.DeploymentID, tc.wantIDs[0])
			}
			// The result Reasons are never nil (the JSON snapshot
			// invariant), so a nil expectation means "no reasons".
			gotRes, wantRes := res.Reasons, tc.wantRes
			if gotRes == nil {
				gotRes = []Reason{}
			}
			if wantRes == nil {
				wantRes = []Reason{}
			}
			if !reflect.DeepEqual(gotRes, wantRes) {
				t.Fatalf("reasons = %v, want %v", gotRes, wantRes)
			}
		})
	}

	// The winner's component carries the raw benchmark terms; the degraded
	// one carries an empty score.
	store := &fakeStore{
		bench: map[string][]Benchmark{
			"nc_b\x00rc-12": {bench("b_b1", "nc_b", "rc-12", 200000, "200", "100", fresh)},
		},
		benchCalls:   map[string]int{},
		profileCalls: map[string]int{},
	}
	res := mustSelect(t, testRouter(t, store), baseInput(StrategyStrongest,
		baseCandidate("pd_a", "nc_a", ""), baseCandidate("pd_b", "nc_b", "")))
	if res.ScoreComponents[0].Score != "200" ||
		res.ScoreComponents[0].Terms["decode_tok_s"] != "200" ||
		res.ScoreComponents[0].Terms["ttft_ms"] != "100" {
		t.Fatalf("winner component = %+v, want decode 200 / ttft 100", res.ScoreComponents[0])
	}
	if res.ScoreComponents[1].Score != "" || len(res.ScoreComponents[1].Terms) != 0 {
		t.Fatalf("degraded component = %+v, want empty score and no terms", res.ScoreComponents[1])
	}

	// measured_at tie: the benchmark id picks the record — assert the
	// winner's TERMS come from b_a1 (ttft 10), not b_a2 (ttft 90): a tie
	// broken on the id must surface in the snapshot, not just the ranking.
	store = &fakeStore{
		bench: map[string][]Benchmark{
			"nc_a\x00rc-12": {
				bench("b_a2", "nc_a", "rc-12", 200000, "100", "90", fresh),
				bench("b_a1", "nc_a", "rc-12", 200000, "100", "10", fresh),
			},
		},
		benchCalls:   map[string]int{},
		profileCalls: map[string]int{},
	}
	res = mustSelect(t, testRouter(t, store), baseInput(StrategyStrongest, baseCandidate("pd_a", "nc_a", "")))
	if res.ScoreComponents[0].Terms["decode_tok_s"] != "100" || res.ScoreComponents[0].Terms["ttft_ms"] != "10" {
		t.Fatalf("measured_at tie: winner terms = %v, want decode 100 / ttft 10 (b_a1, the lower id)", res.ScoreComponents[0].Terms)
	}
}

// TestSelectBestValue pins the exact-rational composite: the pinned weights,
// the relative decode_max over the ADMITTED set, the proportional
// redistribution of missing terms (a thin candidate never inflates above a
// fully-scored one at equal present terms), reputation that never
// disqualifies, and the untrusted lessor-name marking.
func TestSelectBestValue(t *testing.T) {
	baseStore := func() *fakeStore {
		return &fakeStore{
			usage:        UsagePrice{Per1MOut: moneyAmount("1000.000000")}, // per-1k price 1.000000
			benchCalls:   map[string]int{},
			profileCalls: map[string]int{},
		}
	}
	fresh := fixedNow.Add(-10 * 24 * time.Hour)
	owned := func(id, nodeClass, owner string) Candidate {
		c := baseCandidate(id, nodeClass, owner)
		c.Windows = []lessor.CalendarWindow{coveringWindow()}
		return c
	}

	t.Run("exact composite with redistribution", func(t *testing.T) {
		store := baseStore()
		store.bench = map[string][]Benchmark{
			"nc_a\x00rc-12": {bench("b_a", "nc_a", "rc-12", 200000, "100", "50", fresh)},
			"nc_c\x00rc-12": {bench("b_c", "nc_c", "rc-12", 200000, "50", "100", fresh)},
		}
		store.profile = map[string]*LessorProfile{
			"u_a": profileOf("Acme GPUs", "100", "100"),
			"u_c": profileOf("Cada GPUs", "0", "0"), // reputation 0 is PRESENT (never disqualifies)
		}
		in := baseInput(StrategyBestValue,
			owned("pd_a", "nc_a", "u_a"),
			baseCandidate("pd_b", "nc_b", ""), // platform: price term only
			owned("pd_c", "nc_c", "u_c"),      // rep/uptime present at 0
			func() Candidate {
				c := baseCandidate("pd_z", "nc_z", "") // retiring: never ranked, its
				c.Retiring = true                      // decode 1000 must not set decode_max
				c.Windows = []lessor.CalendarWindow{coveringWindow()}
				return c
			}(),
		)
		store.bench["nc_z\x00rc-12"] = []Benchmark{bench("b_z", "nc_z", "rc-12", 200000, "1000", "10", fresh)}
		res := mustSelect(t, testRouter(t, store), in)

		wantRank := []struct {
			id    string
			score string
		}{
			// pd_a: 0.40*1 + 0.35*1 + 0.15*1 + 0.10*1 = 1.0
			{"pd_a", "1.0000000000"},
			// pd_b: price only, weight 0.40/0.40 = 1.0 -> 1.0 (redistributed,
			// NOT the zero-filled 0.40).
			{"pd_b", "1.0000000000"},
			// pd_c: 0.40*1 + 0.35*(50/100) + 0.15*0 + 0.10*0 = 0.575
			{"pd_c", "0.5750000000"},
		}
		if len(res.ScoreComponents) != len(wantRank) {
			t.Fatalf("components = %v, want %d", res.ScoreComponents, len(wantRank))
		}
		for i, w := range wantRank {
			if res.ScoreComponents[i].DeploymentID != w.id || res.ScoreComponents[i].Score != w.score {
				t.Fatalf("rank %d = %+v, want %s / %s", i, res.ScoreComponents[i], w.id, w.score)
			}
		}
		if res.DeploymentID != "pd_a" {
			t.Fatalf("deployment = %q, want pd_a (1.0 tie with pd_b -> id ascending)", res.DeploymentID)
		}
		// pd_c is ranked (reputation 0 never disqualifies), just last.
		// decode_max came from the ADMITTED set only (pd_z retiring's 1000
		// excluded): pd_a's decode term is 100/100, not 100/1000 — if the
		// retiring candidate had leaked into decode_max, pd_a's score would
		// be 0.40+0.035+0.15+0.10 = 0.685, not 1.0.
		// Winner reasons: the lessor name is agent-supplied -> untrusted.
		wantReasons := []Reason{{
			Text:       "reputation and uptime terms come from the node owner's lessor profile",
			LessorName: "Acme GPUs",
			Untrusted:  true,
		}}
		if !reflect.DeepEqual(res.Reasons, wantReasons) {
			t.Fatalf("reasons = %v, want %v", res.Reasons, wantReasons)
		}
		// The platform candidate never triggers a profile store call.
		if _, called := store.profileCalls[""]; called {
			t.Fatal("platform node (owner \"\") must never call the profile store")
		}
		if store.profileCalls["u_a"] != 1 || store.profileCalls["u_c"] != 1 {
			t.Fatalf("profile calls = %v, want u_a/u_c once each", store.profileCalls)
		}
	})

	t.Run("owned winner without a profile: fail-closed exclusion (B4-03)", func(t *testing.T) {
		// Ruling: an owned node whose owner has NO lessor profile is not a
		// routing candidate (pending review = no sellable supply). The
		// result is the generic NO_CAPACITY — no oracle about why.
		store := baseStore()
		store.bench = map[string][]Benchmark{
			"nc_a\x00rc-12": {bench("b_a", "nc_a", "rc-12", 200000, "100", "50", fresh)},
		}
		_, err := testRouter(t, store).Select(context.Background(), baseInput(StrategyBestValue,
			owned("pd_a", "nc_a", "u_a")))
		if !errors.Is(err, ErrNoCapacity) {
			t.Fatalf("err = %v, want ErrNoCapacity (owner without a profile is excluded)", err)
		}
		if store.profileCalls["u_a"] != 1 {
			t.Fatalf("profile calls = %v, want exactly 1 for u_a", store.profileCalls)
		}
	})

	t.Run("owned winner with an active profile lacking terms: missing-term reasons", func(t *testing.T) {
		store := baseStore()
		store.bench = map[string][]Benchmark{
			"nc_a\x00rc-12": {bench("b_a", "nc_a", "rc-12", 200000, "100", "50", fresh)},
		}
		store.profile = map[string]*LessorProfile{
			"u_a": profileOf("Acme GPUs", "", ""), // active: admitted, terms missing
		}
		res := mustSelect(t, testRouter(t, store), baseInput(StrategyBestValue,
			owned("pd_a", "nc_a", "u_a")))
		wantReasons := []Reason{
			{Text: "no lessor reputation data for the selected node's owner; the reputation term was omitted"},
			{Text: "no uptime data for the selected node's owner; the uptime term was omitted"},
		}
		if !reflect.DeepEqual(res.Reasons, wantReasons) {
			t.Fatalf("reasons = %v, want %v", res.Reasons, wantReasons)
		}
		// 0.40*1 + 0.35*1 over present weights 0.40+0.35 = 1.0
		if res.ScoreComponents[0].Score != "1.0000000000" {
			t.Fatalf("score = %q, want 1.0000000000", res.ScoreComponents[0].Score)
		}
	})

	t.Run("non-active owner profiles are not routing candidates (B4-03 ruling)", func(t *testing.T) {
		// suspended / pending / rejected owners have no sellable supply:
		// their nodes are excluded at admission (fail closed — a store
		// error excludes too). The platform node is never affected and
		// never triggers a profile read.
		for name, tc := range map[string]struct {
			profile    map[string]*LessorProfile
			profileErr error
			cands      []Candidate
			wantErr    error
			wantID     string
			wantCalls  map[string]int
		}{
			"suspended owner excluded": {
				profile: map[string]*LessorProfile{"u_a": {DisplayName: "Acme", Status: "suspended"}},
				cands:   []Candidate{owned("pd_a", "nc_a", "u_a")},
				wantErr: ErrNoCapacity,
			},
			"pending owner excluded": {
				profile: map[string]*LessorProfile{"u_a": {DisplayName: "Acme", Status: "pending"}},
				cands:   []Candidate{owned("pd_a", "nc_a", "u_a")},
				wantErr: ErrNoCapacity,
			},
			"rejected owner excluded": {
				profile: map[string]*LessorProfile{"u_a": {DisplayName: "Acme", Status: "rejected"}},
				cands:   []Candidate{owned("pd_a", "nc_a", "u_a")},
				wantErr: ErrNoCapacity,
			},
			"active owner admitted": {
				profile: map[string]*LessorProfile{"u_a": {DisplayName: "Acme", Status: LessorProfileActive}},
				cands:   []Candidate{owned("pd_a", "nc_a", "u_a")},
				wantID:  "pd_a",
			},
			"profile store error fails closed": {
				profile:    map[string]*LessorProfile{"u_a": {DisplayName: "Acme", Status: LessorProfileActive}},
				profileErr: errors.New("boom"),
				cands:      []Candidate{owned("pd_a", "nc_a", "u_a")},
				wantErr:    ErrNoCapacity,
			},
			"only the active owner's node is ranked": {
				profile: map[string]*LessorProfile{
					"u_a": {DisplayName: "Acme", Status: "suspended"},
					"u_c": {DisplayName: "Cada", Status: LessorProfileActive},
				},
				cands:  []Candidate{owned("pd_a", "nc_a", "u_a"), owned("pd_c", "nc_c", "u_c")},
				wantID: "pd_c",
			},
			"platform node unaffected by the gate": {
				profile: map[string]*LessorProfile{},
				cands:   []Candidate{baseCandidate("pd_b", "nc_b", ""), owned("pd_a", "nc_a", "u_a")},
				wantID:  "pd_b",
			},
			"two nodes of one owner: one profile call (memoised per Select)": {
				profile: map[string]*LessorProfile{"u_a": {DisplayName: "Acme", Status: LessorProfileActive}},
				cands:   []Candidate{owned("pd_a", "nc_a", "u_a"), owned("pd_a2", "nc_a", "u_a")},
				wantID:  "pd_a",
			},
		} {
			t.Run(name, func(t *testing.T) {
				store := baseStore()
				store.bench = map[string][]Benchmark{
					"nc_a\x00rc-12": {bench("b_a", "nc_a", "rc-12", 200000, "100", "50", fresh)},
					"nc_c\x00rc-12": {bench("b_c", "nc_c", "rc-12", 200000, "50", "100", fresh)},
				}
				store.profile = tc.profile
				store.profileErr = tc.profileErr
				res, err := testRouter(t, store).Select(context.Background(), baseInput(StrategyBestValue, tc.cands...))
				if tc.wantErr != nil {
					if !errors.Is(err, tc.wantErr) {
						t.Fatalf("err = %v, want %v", err, tc.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("err = %v, want success", err)
				}
				if res.DeploymentID != tc.wantID {
					t.Fatalf("deployment = %q, want %q", res.DeploymentID, tc.wantID)
				}
				if _, called := store.profileCalls[""]; called {
					t.Fatal("platform node (owner \"\") must never call the profile store")
				}
				if tc.wantCalls == nil {
					return
				}
				for owner, n := range tc.wantCalls {
					if store.profileCalls[owner] != n {
						t.Fatalf("profile calls = %v, want %v", store.profileCalls, tc.wantCalls)
					}
				}
			})
		}
		// The memo pin (the table returns early on wantErr/wantID checks):
		// two owned candidates of ONE owner share one store call per Select.
		store := baseStore()
		store.bench = map[string][]Benchmark{
			"nc_a\x00rc-12": {bench("b_a", "nc_a", "rc-12", 200000, "100", "50", fresh)},
		}
		store.profile = map[string]*LessorProfile{"u_a": {DisplayName: "Acme", Status: LessorProfileActive}}
		_, err := testRouter(t, store).Select(context.Background(), baseInput(StrategyBestValue,
			owned("pd_a", "nc_a", "u_a"), owned("pd_a2", "nc_a", "u_a")))
		if err != nil {
			t.Fatalf("err = %v", err)
		}
		if store.profileCalls["u_a"] != 1 {
			t.Fatalf("profile calls = %v, want u_a exactly once (admission + ranking share the memo)", store.profileCalls)
		}
	})

	t.Run("custom weights are honoured exactly", func(t *testing.T) {
		store := baseStore()
		svc, err := New(store, Config{
			Weights:            [4]decimal.Decimal{dec("1"), dec("0"), dec("0"), dec("0")},
			BenchmarkFreshness: DefaultBenchmarkFreshness,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		res := mustSelect(t, svc, baseInput(StrategyBestValue, baseCandidate("pd_1", "nc_1", "")))
		if res.ScoreComponents[0].Score != "1.0000000000" {
			t.Fatalf("score = %q, want 1.0000000000 (price weight 1)", res.ScoreComponents[0].Score)
		}
	})
}

// TestSelectDeterministic pins SI-41's determinism: a fixed input (clock,
// catalog, candidates) yields the identical selection across reruns —
// including the score snapshot and the reasons.
func TestSelectDeterministic(t *testing.T) {
	fresh := fixedNow.Add(-10 * 24 * time.Hour)
	newStore := func() *fakeStore {
		s := &fakeStore{
			usage:        UsagePrice{Per1MOut: moneyAmount("1000.000000")},
			benchCalls:   map[string]int{},
			profileCalls: map[string]int{},
		}
		s.bench = map[string][]Benchmark{
			"nc_a\x00rc-12": {bench("b_a", "nc_a", "rc-12", 200000, "100", "50", fresh)},
			"nc_b\x00rc-12": {bench("b_b", "nc_b", "rc-12", 200000, "200", "100", fresh)},
		}
		s.profile = map[string]*LessorProfile{
			"u_a": profileOf("Acme GPUs", "85.5000", "97.2500"),
		}
		return s
	}
	newCands := func() []Candidate {
		c := baseCandidate("pd_a", "nc_a", "u_a")
		c.Windows = []lessor.CalendarWindow{coveringWindow()}
		return []Candidate{
			baseCandidate("pd_b", "nc_b", ""),
			c,
			baseCandidate("pd_c", "nc_c", ""), // no benchmark
		}
	}

	var first SelectResult
	for i := 0; i < 3; i++ {
		in := baseInput(StrategyBestValue, newCands()...)
		res := mustSelect(t, testRouter(t, newStore()), in)
		if i == 0 {
			first = res
		} else if !reflect.DeepEqual(res, first) {
			t.Fatalf("rerun %d = %+v, want the identical result %+v", i, res, first)
		}
	}
	if first.DeploymentID != "pd_b" {
		t.Fatalf("deterministic fixture winner = %q, want pd_b (200 decode)", first.DeploymentID)
	}

	// The same holds for the cheapest and strongest strategies on a fixture
	// where they differ.
	cheapest := mustSelect(t, testRouter(t, newStore()), baseInput(StrategyCheapest, newCands()...))
	strongest := mustSelect(t, testRouter(t, newStore()), baseInput(StrategyStrongest, newCands()...))
	if strongest.DeploymentID != "pd_b" || cheapest.DeploymentID != "pd_a" {
		t.Fatalf("cheapest = %q strongest = %q, want pd_a / pd_b", cheapest.DeploymentID, strongest.DeploymentID)
	}
}

// TestSelectScoreSnapshotShape pins the JSON shape of the stored snapshot
// (the token session's score_components / reasons columns, migration 0029).
func TestSelectScoreSnapshotShape(t *testing.T) {
	fresh := fixedNow.Add(-10 * 24 * time.Hour)
	store := &fakeStore{
		usage:        UsagePrice{Per1MOut: moneyAmount("1000.000000")},
		bench:        map[string][]Benchmark{"nc_a\x00rc-12": {bench("b_a", "nc_a", "rc-12", 200000, "100", "50", fresh)}},
		benchCalls:   map[string]int{},
		profileCalls: map[string]int{},
	}
	res := mustSelect(t, testRouter(t, store), baseInput(StrategyBestValue, baseCandidate("pd_a", "nc_a", "")))
	comp := res.ScoreComponents[0]
	if comp.DeploymentID != "pd_a" || comp.Score == "" {
		t.Fatalf("component = %+v", comp)
	}
	for _, term := range []string{"price", "decode_tok_s", "ttft_ms"} {
		if _, ok := comp.Terms[term]; !ok {
			t.Fatalf("component terms %v missing %q", comp.Terms, term)
		}
	}
	if _, ok := comp.Terms["reputation"]; ok {
		t.Fatalf("platform candidate must not carry a reputation term: %v", comp.Terms)
	}
}

// TestRatString pins the display rendering (half-away-from-zero at 10
// places; display only — the ranking decision is the exact rational, so the
// rendering can never change the winner).
func TestRatString(t *testing.T) {
	cases := []struct {
		num, den int64
		want     string
	}{
		{1, 1, "1.0000000000"},
		{0, 1, "0.0000000000"},
		{1, 8, "0.1250000000"},
		{1, 3, "0.3333333333"},
		{2, 3, "0.6666666667"},
		{7, 15, "0.4666666667"},
		{1, 2, "0.5000000000"},
		{5, 1, "5.0000000000"},
		{8, 15, "0.5333333333"},
		{1, 6, "0.1666666667"},
		{5, 6, "0.8333333333"},
	}
	for _, tc := range cases {
		got := ratString(big.NewRat(tc.num, tc.den))
		if got != tc.want {
			t.Fatalf("ratString(%d/%d) = %q, want %q", tc.num, tc.den, got, tc.want)
		}
	}
}

// TestBestValuePriceTermScaleInvariant pins B5-01: the price term is
// price_min/price in (0, 1], so a shared price no longer dwarfs the other
// terms.
func TestBestValuePriceTermScaleInvariant(t *testing.T) {
	fresh := fixedNow.Add(-10 * 24 * time.Hour)
	store := &fakeStore{
		usage: UsagePrice{Per1MOut: moneyAmount("8.000000")}, // 0.008 per 1k
		bench: map[string][]Benchmark{
			"nc_platform\x00rc-12": {bench("b_platform", "nc_platform", "rc-12", 200000, "20", "50", fresh)},
			"nc_lessor\x00rc-12":   {bench("b_lessor", "nc_lessor", "rc-12", 200000, "100", "50", fresh)},
		},
		profile: map[string]*LessorProfile{
			"u_lessor": profileOf("Lessor", "100", "100"),
		},
		benchCalls:   map[string]int{},
		profileCalls: map[string]int{},
	}
	lessorCand := baseCandidate("pd_lessor", "nc_lessor", "u_lessor")
	lessorCand.Windows = []lessor.CalendarWindow{coveringWindow()}
	res := mustSelect(t, testRouter(t, store), baseInput(StrategyBestValue,
		baseCandidate("pd_platform", "nc_platform", ""),
		lessorCand,
	))
	if res.DeploymentID != "pd_lessor" {
		t.Fatalf("winner = %q, want pd_lessor (shared price must not dwarf decode/reputation/uptime)", res.DeploymentID)
	}
}

// TestSpreadKeySharesEqualCandidates pins B5-01: with a SpreadKey, equal
// candidates share the load deterministically across all three strategies.
func TestSpreadKeySharesEqualCandidates(t *testing.T) {
	for _, strategy := range []Strategy{StrategyCheapest, StrategyStrongest, StrategyBestValue} {
		t.Run(string(strategy), func(t *testing.T) {
			wins := map[string]int{}
			for i := 0; i < 200; i++ {
				store := &fakeStore{
					usage:        UsagePrice{Per1MOut: moneyAmount("1000.000000")},
					benchCalls:   map[string]int{},
					profileCalls: map[string]int{},
				}
				in := baseInput(strategy,
					baseCandidate("pd_b", "nc_a", ""),
					baseCandidate("pd_a", "nc_a", ""),
				)
				in.SpreadKey = fmt.Sprintf("contract-%d", i)
				res := mustSelect(t, testRouter(t, store), in)
				wins[res.DeploymentID]++
			}
			for _, id := range []string{"pd_a", "pd_b"} {
				if wins[id] < 70 || wins[id] > 130 {
					t.Fatalf("%s wins = %d, want between 70 and 130 (all %v)", id, wins[id], wins)
				}
			}
		})
	}
}

// TestSpreadKeySameWinnerAnyInputOrder pins B5-01: a fixed key gives the same
// winner regardless of the candidate order.
func TestSpreadKeySameWinnerAnyInputOrder(t *testing.T) {
	orders := [][]Candidate{
		{baseCandidate("pd_a", "nc_a", ""), baseCandidate("pd_b", "nc_a", ""), baseCandidate("pd_c", "nc_a", "")},
		{baseCandidate("pd_c", "nc_a", ""), baseCandidate("pd_a", "nc_a", ""), baseCandidate("pd_b", "nc_a", "")},
		{baseCandidate("pd_b", "nc_a", ""), baseCandidate("pd_c", "nc_a", ""), baseCandidate("pd_a", "nc_a", "")},
	}
	for _, strategy := range []Strategy{StrategyCheapest, StrategyStrongest, StrategyBestValue} {
		t.Run(string(strategy), func(t *testing.T) {
			newIn := func(cands []Candidate, key string) SelectInput {
				in := baseInput(strategy, cands...)
				in.SpreadKey = key
				return in
			}
			newStore := func() *fakeStore {
				return &fakeStore{
					usage:        UsagePrice{Per1MOut: moneyAmount("1000.000000")},
					benchCalls:   map[string]int{},
					profileCalls: map[string]int{},
				}
			}
			key := ""
			want := ""
			for i := 0; i < 200; i++ {
				k := fmt.Sprintf("contract-%d", i)
				got := mustSelect(t, testRouter(t, newStore()), newIn(orders[0], k)).DeploymentID
				if got != "pd_a" {
					key, want = k, got
					break
				}
			}
			if key == "" {
				t.Fatal("no spread key moved an equal candidate off the deployment-id order")
			}
			for oi, order := range orders {
				got := mustSelect(t, testRouter(t, newStore()), newIn(order, key)).DeploymentID
				if got != want {
					t.Fatalf("order %d with key %q: winner = %q, want %q", oi, key, got, want)
				}
			}
		})
	}
}
