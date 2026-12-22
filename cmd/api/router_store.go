// routerCatalogStore adapts the pricing catalog (the contract-pinned usage
// prices, the region TOU schedules and the measured benchmarks) and the
// database (the lessor ranking profiles) to router.Store — the B4-02
// strategy router's ranking seam (IMPLEMENTATION.md §6.18).
//
// The router never reads ADMISSION state from this store: the session
// transaction passes the already-locked candidate node rows. Ranking reads
// here therefore NEVER fail a session: a missing record (or a store error
// other than a true data corruption) degrades the affected term, and the
// server-built reasons say so.
package main

import (
	"context"
	"errors"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/benchmarks"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/router"
)

type routerCatalogStore struct {
	catalog *pricing.Catalog
	store   *db.Store
}

// UsagePrice resolves the contract's pinned usage price reference (the price
// term of cheapest / best_value). An unknown reference degrades the term.
func (s *routerCatalogStore) UsagePrice(_ context.Context, refID string) (router.UsagePrice, error) {
	if refID == "" {
		return router.UsagePrice{}, nil // no pinned price: degraded price term
	}
	up, err := s.catalog.UsagePriceByID(refID)
	if err != nil {
		if errors.Is(err, pricing.ErrInvalidQuote) {
			return router.UsagePrice{}, nil // unknown ref: degraded term, not an error
		}
		return router.UsagePrice{}, err
	}
	return router.UsagePrice{Per1MOut: up.Per1MOut}, nil
}

// TOUSchedule returns the region schedule valid at at. A region without a
// schedule is TOU-disabled (multiplier 1): nil, nil — never an error.
func (s *routerCatalogStore) TOUSchedule(_ context.Context, regionID string, at time.Time) (*router.TOUSchedule, error) {
	tou, err := s.catalog.TOUSchedule(regionID, at)
	if err != nil {
		if errors.Is(err, pricing.ErrInvalidQuote) {
			return nil, nil
		}
		return nil, err
	}
	return &router.TOUSchedule{Hours: tou.Hours}, nil
}

// Benchmarks returns the measured benchmarks for one (node class, recipe)
// pair, in any order (the router picks the freshest admitted record itself).
// Since B5-02 the seam reads the platform seed benchmarks and the recorded
// PLATFORM benchmark records only: owner-submitted records are ignored until
// a real benchmark runner validates measurements (records stay stored and
// visible in GET /v1/catalog/benchmarks). A store error degrades the term to
// the seed rows only — a ranking read NEVER fails a session (the store.go
// contract), and the router's freshness gate applies to every row.
func (s *routerCatalogStore) Benchmarks(ctx context.Context, nodeClass, recipeID string) ([]router.Benchmark, error) {
	seed := s.catalog.Benchmarks()
	records, err := s.store.ListBenchmarkRecords(ctx)
	if err != nil {
		// Degraded, never failed: seed rows only (a DB outage must not
		// break session routing).
		return mergeRankingBenchmarks(seed, nil, nodeClass, recipeID), nil
	}
	return mergeRankingBenchmarks(seed, records, nodeClass, recipeID), nil
}

// mergeRankingBenchmarks is the pure ranking-input merge: matching seed rows
// and platform-sourced records, deduplicated by id (the seed row wins).
// Owner-submitted records are skipped — their figures are unverified
// (B5-02, replacing the B4-04 union rule until a real benchmark runner exists).
func mergeRankingBenchmarks(seed []pricing.Benchmark, records []benchmarks.Record, nodeClass, recipeID string) []router.Benchmark {
	seen := make(map[string]struct{})
	out := make([]router.Benchmark, 0, len(seed)+len(records))
	for _, b := range seed {
		if b.NodeClass != nodeClass || b.RecipeID != recipeID {
			continue
		}
		if _, dup := seen[b.ID]; dup {
			continue
		}
		seen[b.ID] = struct{}{}
		out = append(out, router.Benchmark{
			ID: b.ID, CtxIn: b.CtxIn,
			DecodeTokS: b.DecodeTokS, TtftMs: b.TtftMs, MeasuredAt: b.MeasuredAt,
		})
	}
	for _, rec := range records {
		if rec.Source == benchmarks.SourceOwner {
			continue
		}
		if rec.NodeClass != nodeClass || rec.RecipeID != recipeID {
			continue
		}
		if _, dup := seen[rec.ID]; dup {
			continue
		}
		seen[rec.ID] = struct{}{}
		out = append(out, router.Benchmark{
			ID: rec.ID, CtxIn: rec.CtxIn,
			DecodeTokS: rec.DecodeTokS, TtftMs: rec.TtftMs, MeasuredAt: rec.MeasuredAt,
		})
	}
	return out
}

// LessorProfile returns the owner's exact-decimal ranking profile, including
// its status (the B4-03 admission gate reads Status; the ranking terms read
// reputation/uptime). Platform nodes (empty owner) have no profile and never
// reach the database; a missing or unrenderable value is a missing term,
// never zero.
func (s *routerCatalogStore) LessorProfile(ctx context.Context, ownerID string) (*router.LessorProfile, error) {
	if ownerID == "" {
		return nil, nil
	}
	row, err := s.store.GetLessorProfileExact(ctx, ownerID)
	if err != nil || row == nil {
		return nil, err
	}
	p := &router.LessorProfile{DisplayName: row.DisplayName, Status: row.Status}
	// Exact decimal strings (hard rule 1: ranking decimals never pass
	// through a float); an unrenderable value leaves the term missing.
	if v, ok := db.NumericDecimalString(row.ReputationScore); ok {
		if r, err := decimal.NewFromString(v); err == nil {
			p.Reputation = &r
		}
	}
	if v, ok := db.NumericDecimalString(row.UptimePct); ok {
		if u, err := decimal.NewFromString(v); err == nil {
			p.Uptime = &u
		}
	}
	return p, nil
}
