// Package router is the B4-02 strategy router (IMPLEMENTATION.md §6.18,
// DESIGN.md §0.4 Tier 4, decision D2): it selects the pool deployment for a
// token session with ADMISSION BEFORE RANKING.
//
// Admission (never ranking): a candidate must be an active pool deployment in
// the contract's region with the exact signed recipe + model (hard rule 10),
// not retiring (B3-07), and its node must admit the session window under the
// shared §6.15 sale-calendar predicate (B3-04: allowed only — self_use,
// drain, lead and no_capacity all exclude). A confidential contract never
// admits a community node (DESIGN.md §9.3): trust is admission, never a
// ranking term. An OWNED node is admitted only while its owner's lessor
// profile exists and is ACTIVE (B4-03 ruling: suspended/pending/rejected
// owners have no sellable supply — their nodes are excluded, fail closed on
// a missing profile or store error; platform nodes are unaffected). Plan
// contracts additionally require a serviceable plan (not expired/refunded —
// B2-04 — and NOT throttled — the deliberate B4 behaviour change over B2's
// admit-and-429).
//
// Ranking (exact decimal, never float — SI-41): over the ADMITTED set only —
// cheapest = lowest TOU-adjusted per-1k output price; strongest =
// lexicographic (−decode_tok_s, ttft_ms) with no-fresh-benchmark candidates
// degraded to the end; best_value = the pinned weight composite
// (0.40/0.35/0.15/0.10, server config) with relative decode_max and
// proportional EXACT-RATIONAL redistribution of missing terms. Ties break on
// the deployment id ascending (deterministic — SI-41). Missing ranking data
// degrades per strategy: it never fails an admitted session, and the
// server-built reasons say so.
//
// The router is a pure service over a Store seam: the caller (the
// session-creation transaction) passes the already-locked candidate rows, so
// admission is authoritative at commit time and no extra query races exist.
// The package imports only the standard library, internal/money,
// internal/lessor (the pure §6.15 predicate) and shopspring/decimal +
// math/big — no database, no catalog.
package router

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
)

// Benchmark is one measured benchmark record for a node class + recipe pair
// (the B4-04 benchmarks table behind the Store seam; today's source is the
// in-memory pricing catalog, which B4-04 swaps behind this same seam).
type Benchmark struct {
	ID         string
	CtxIn      int
	DecodeTokS decimal.Decimal
	TtftMs     decimal.Decimal
	MeasuredAt time.Time
}

// UsagePrice is the contract-pinned token usage price. Only the per-1M output
// price participates in ranking (the cheapest / best_value price term).
type UsagePrice struct {
	Per1MOut money.Amount
}

// TOUSchedule is the region's time-of-use multipliers indexed by local hour
// (the billing schedule shape — the same multiplier math as
// billing.HourlyCharge).
type TOUSchedule struct {
	Hours [24]decimal.Decimal
}

// LessorProfile is the lessor ranking data for one node owner. The decimals
// are exact (never float — SI-41); a nil field means "no data" (the term is
// missing and its weight is redistributed proportionally — never zeroed,
// never disqualifying). Status is lessor_profiles.status (pending | active |
// suspended | rejected); it gates ADMISSION of the owner's nodes (B4-03
// ruling: only an ACTIVE profile's nodes are routing candidates —
// LessorProfileActive).
type LessorProfile struct {
	DisplayName string
	Status      string
	Reputation  *decimal.Decimal
	Uptime      *decimal.Decimal
}

// Store is the data seam for the router's ranking inputs. Admission state is
// never read from the Store, EXCEPT the owner gate: an owned candidate's
// admission depends on the owner's lessor profile (B4-03 ruling) — a store
// error or a missing profile there fails closed (the owner's nodes are
// excluded, the result stays generic). All other ranking reads NEVER fail a
// session: a store error or a missing record degrades the affected term.
type Store interface {
	// UsagePrice resolves the contract's pinned usage price reference.
	UsagePrice(ctx context.Context, refID string) (UsagePrice, error)
	// TOUSchedule returns the region's schedule valid at at; a nil schedule
	// means TOU is disabled for the region (multiplier 1).
	TOUSchedule(ctx context.Context, regionID string, at time.Time) (*TOUSchedule, error)
	// Benchmarks returns the measured benchmarks for one (node class,
	// recipe) pair in any order; the router picks the freshest admitted
	// record itself.
	Benchmarks(ctx context.Context, nodeClass, recipeID string) ([]Benchmark, error)
	// LessorProfile returns the owner's ranking profile. For an owned
	// candidate it is read during ADMISSION (B4-03): nil — missing profile
	// or store error — or a non-active Status excludes the owner's nodes;
	// for a surviving owner it carries the reputation/uptime terms (a nil
	// term is a missing weight, never zero). Platform nodes (owner "")
	// never reach this call.
	LessorProfile(ctx context.Context, ownerID string) (*LessorProfile, error)
}

// DefaultBestValueWeights is the pinned §6.18 best_value composite:
// 40 % price, 35 % decode throughput, 15 % lessor reputation, 10 % uptime.
// The term order (price, decode, reputation, uptime) is part of the config
// contract of ROUTER_BEST_VALUE_WEIGHTS.
var DefaultBestValueWeights = [4]decimal.Decimal{
	decimal.RequireFromString("0.40"),
	decimal.RequireFromString("0.35"),
	decimal.RequireFromString("0.15"),
	decimal.RequireFromString("0.10"),
}

// DefaultBenchmarkFreshness is the default benchmark staleness bound
// (BENCHMARK_FRESHNESS_DAYS: 90 days).
const DefaultBenchmarkFreshness = 90 * 24 * time.Hour

// Config carries the server-owned router settings. The defaults are applied
// at the composition root (cmd normalizeConfig): a zero value is never
// re-defaulted here.
type Config struct {
	// Weights are the best_value term weights (price, decode, reputation,
	// uptime): non-negative, summing to exactly 1.
	Weights [4]decimal.Decimal
	// BenchmarkFreshness bounds benchmark staleness: a record is fresh when
	// measured_at >= now - BenchmarkFreshness.
	BenchmarkFreshness time.Duration
}

// ValidateConfig checks the router config.
func ValidateConfig(cfg Config) error {
	var sum decimal.Decimal
	for i, w := range cfg.Weights {
		if w.IsNegative() {
			return fmt.Errorf("best_value weight %d must be non-negative (got %s)", i, w)
		}
		sum = sum.Add(w)
	}
	if !sum.Equal(decimal.NewFromInt(1)) {
		return fmt.Errorf("best_value weights must sum to exactly 1 (got %s)", sum)
	}
	if cfg.BenchmarkFreshness <= 0 {
		return errors.New("benchmark freshness must be positive")
	}
	return nil
}

// Service is a configured router.
type Service struct {
	store Store
	cfg   Config
}

// New builds a router service over the ranking Store seam.
func New(store Store, cfg Config) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrInvalidInput)
	}
	if err := ValidateConfig(cfg); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return &Service{store: store, cfg: cfg}, nil
}
