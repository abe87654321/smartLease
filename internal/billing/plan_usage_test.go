package billing

import (
	"errors"
	"testing"
)

// B2-05 pure quota-drawdown arithmetic (IMPLEMENTATION.md §6.14): per bucket
// consumed = min(batch, remaining), overflow = batch − consumed. Tokens
// within the quota are never charged; the new remaining is never negative.

type planBucket [3]int64 // in, out, cache

func (b planBucket) add(o planBucket) planBucket {
	return planBucket{b[0] + o[0], b[1] + o[1], b[2] + o[2]}
}

// TestPlanDrawdown pins the per-bucket split against a table of batch/
// remaining pairs, including the fail-closed negative-input cases.
func TestPlanDrawdown(t *testing.T) {
	cases := []struct {
		name         string
		tokens       planBucket
		remaining    planBucket
		wantConsume  planBucket
		wantOverflow planBucket
		wantErr      error
	}{
		{"no overflow", planBucket{100, 50, 10}, planBucket{1_000_000, 100, 10}, planBucket{100, 50, 10}, planBucket{0, 0, 0}, nil},
		{"exact exhaustion per bucket", planBucket{100, 100, 100}, planBucket{100, 100, 100}, planBucket{100, 100, 100}, planBucket{0, 0, 0}, nil},
		{"partial per bucket", planBucket{1_500_000, 2_000_000, 500}, planBucket{1_000_000, 2_000_000, 1_000_000},
			planBucket{1_000_000, 2_000_000, 500}, planBucket{500_000, 0, 0}, nil},
		{"all overflow on exhausted quota", planBucket{10, 20, 30}, planBucket{0, 0, 0}, planBucket{0, 0, 0}, planBucket{10, 20, 30}, nil},
		{"zero batch", planBucket{0, 0, 0}, planBucket{7, 8, 9}, planBucket{0, 0, 0}, planBucket{0, 0, 0}, nil},
		{"negative batch fails closed", planBucket{-1, 0, 0}, planBucket{1, 1, 1}, planBucket{}, planBucket{}, ErrInvalidInput},
		{"negative out batch fails closed", planBucket{0, -1, 0}, planBucket{1, 1, 1}, planBucket{}, planBucket{}, ErrInvalidInput},
		{"negative cache batch fails closed", planBucket{0, 0, -1}, planBucket{1, 1, 1}, planBucket{}, planBucket{}, ErrInvalidInput},
		{"negative remaining fails closed", planBucket{0, 0, 0}, planBucket{1, -1, 1}, planBucket{}, planBucket{}, ErrInvalidInput},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := computePlanDrawdown(tc.tokens[0], tc.tokens[1], tc.tokens[2], tc.remaining[0], tc.remaining[1], tc.remaining[2])
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("computePlanDrawdown err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("computePlanDrawdown: %v", err)
			}
			gotConsume := planBucket{d.ConsumeIn, d.ConsumeOut, d.ConsumeCache}
			gotOverflow := planBucket{d.OverflowIn, d.OverflowOut, d.OverflowCache}
			if gotConsume != tc.wantConsume {
				t.Errorf("consume = %v, want %v", gotConsume, tc.wantConsume)
			}
			if gotOverflow != tc.wantOverflow {
				t.Errorf("overflow = %v, want %v", gotOverflow, tc.wantOverflow)
			}
			// Invariants: consumed + overflow == batch, new remaining >= 0.
			split := gotConsume.add(gotOverflow)
			if split != tc.tokens {
				t.Errorf("consume + overflow = %v, want batch %v", split, tc.tokens)
			}
			for i, name := range []string{"in", "out", "cache"} {
				if newRem := tc.remaining[i] - gotConsume[i]; newRem < 0 {
					t.Errorf("new remaining %s = %d, must not be negative", name, newRem)
				}
			}
		})
	}
}

// TestPlanDrawdownNewRemaining pins the post-drawdown counters the ingest
// transaction writes back to plan_quotas and the throttle decision reads.
func TestPlanDrawdownNewRemaining(t *testing.T) {
	d, err := computePlanDrawdown(1_500_000, 2_000_000, 500, 1_000_000, 2_000_000, 1_000_000)
	if err != nil {
		t.Fatalf("computePlanDrawdown: %v", err)
	}
	newIn, newOut, newCache := d.NewRemaining(1_000_000, 2_000_000, 1_000_000)
	if newIn != 0 || newOut != 0 || newCache != 999_500 {
		t.Fatalf("NewRemaining = %d/%d/%d, want 0/0/999500", newIn, newOut, newCache)
	}
}

// TestPlanDrawdownHasOverflow pins the overflow detection the policy switch
// keys on: any positive bucket overflow means the batch touched money or
// throttle logic.
func TestPlanDrawdownHasOverflow(t *testing.T) {
	cases := []struct {
		tokens    planBucket
		remaining planBucket
		want      bool
	}{
		{planBucket{1, 0, 0}, planBucket{1, 0, 0}, false},
		{planBucket{2, 0, 0}, planBucket{1, 0, 0}, true},
		{planBucket{0, 2, 0}, planBucket{0, 1, 0}, true},
		{planBucket{0, 0, 2}, planBucket{0, 0, 1}, true},
		{planBucket{0, 0, 0}, planBucket{0, 0, 0}, false},
	}
	for i, tc := range cases {
		d, err := computePlanDrawdown(tc.tokens[0], tc.tokens[1], tc.tokens[2], tc.remaining[0], tc.remaining[1], tc.remaining[2])
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if got := d.HasOverflow(); got != tc.want {
			t.Errorf("case %d: HasOverflow = %v, want %v (batch %v remaining %v)", i, got, tc.want, tc.tokens, tc.remaining)
		}
	}
}

// TestPlanQuotaExhausted pins the hard-stop throttle condition (IMPLEMENTATION
// §6.14, DESIGN §5.5): the plan is throttled only when the TOTAL remaining
// quota — all three buckets — reaches zero after the drawdown.
func TestPlanQuotaExhausted(t *testing.T) {
	cases := []struct {
		remaining planBucket
		want      bool
	}{
		{planBucket{0, 0, 0}, true},
		{planBucket{1, 0, 0}, false},
		{planBucket{0, 1, 0}, false},
		{planBucket{0, 0, 1}, false},
		{planBucket{5, 6, 7}, false},
	}
	for i, tc := range cases {
		if got := planQuotaExhausted(tc.remaining[0], tc.remaining[1], tc.remaining[2]); got != tc.want {
			t.Errorf("case %d: planQuotaExhausted(%v) = %v, want %v", i, tc.remaining, got, tc.want)
		}
	}
}

// TestPlanEventScopeKey pins the per-plan event dedupe scope (the same
// HasCapEvent/InsertEventIfAbsent pattern as the agent monthly cap scope,
// keyed per plan contract instead of per agent-month).
func TestPlanEventScopeKey(t *testing.T) {
	if got := planEventScopeKey("ct_plan_1"); got != "plan:ct_plan_1" {
		t.Fatalf("planEventScopeKey = %q, want plan:ct_plan_1", got)
	}
}
