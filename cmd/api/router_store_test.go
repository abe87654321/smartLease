package main

import (
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/benchmarks"
	"github.com/ql/compute-lease/internal/pricing"
)

func routerStoreDecimal(s string) decimal.Decimal {
	return decimal.RequireFromString(s)
}

func TestMergeRankingBenchmarks(t *testing.T) {
	measured := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	seedRow := pricing.Benchmark{
		ID: "bm_seed", NodeClass: "l40s-48g", RecipeID: "rc-12", CtxIn: 200000,
		EngineVersion: "v1", Method: "chat", DecodeTokS: routerStoreDecimal("50"),
		TtftMs: routerStoreDecimal("800"), MeasuredAt: measured.Add(-2 * time.Hour),
	}
	ownerRow := benchmarks.Record{
		ID: "bm_owner", NodeClass: "l40s-48g", RecipeID: "rc-12", CtxIn: 200000,
		DecodeTokS: routerStoreDecimal("999999"), TtftMs: routerStoreDecimal("1"),
		MeasuredAt: measured, Source: benchmarks.SourceOwner,
	}
	platformRow := benchmarks.Record{
		ID: "bm_platform", NodeClass: "l40s-48g", RecipeID: "rc-12", CtxIn: 200000,
		DecodeTokS: routerStoreDecimal("80"), TtftMs: routerStoreDecimal("500"),
		MeasuredAt: measured.Add(-time.Hour), Source: benchmarks.SourcePlatform,
	}
	otherClass := pricing.Benchmark{
		ID: "bm_other_class", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", CtxIn: 200000,
		EngineVersion: "v1", Method: "chat", DecodeTokS: routerStoreDecimal("70"),
		TtftMs: routerStoreDecimal("600"), MeasuredAt: measured,
	}
	otherRecipe := benchmarks.Record{
		ID: "bm_other_recipe", NodeClass: "l40s-48g", RecipeID: "rc-99", CtxIn: 200000,
		DecodeTokS: routerStoreDecimal("70"), TtftMs: routerStoreDecimal("600"),
		MeasuredAt: measured, Source: benchmarks.SourcePlatform,
	}

	t.Run("owner record with huge speed is ignored", func(t *testing.T) {
		got := mergeRankingBenchmarks(nil, []benchmarks.Record{ownerRow}, "l40s-48g", "rc-12")
		if len(got) != 0 {
			t.Fatalf("merge = %+v, want owner-submitted record ignored", got)
		}
	})

	t.Run("platform record is used", func(t *testing.T) {
		got := mergeRankingBenchmarks(nil, []benchmarks.Record{platformRow}, "l40s-48g", "rc-12")
		if len(got) != 1 || got[0].ID != "bm_platform" ||
			!got[0].DecodeTokS.Equal(routerStoreDecimal("80")) ||
			!got[0].TtftMs.Equal(routerStoreDecimal("500")) {
			t.Fatalf("merge = %+v, want the platform record", got)
		}
	})

	t.Run("seed rows are used and filtered by node class and recipe", func(t *testing.T) {
		got := mergeRankingBenchmarks(
			[]pricing.Benchmark{seedRow, otherClass}, []benchmarks.Record{otherRecipe},
			"l40s-48g", "rc-12",
		)
		if len(got) != 1 || got[0].ID != "bm_seed" ||
			!got[0].DecodeTokS.Equal(routerStoreDecimal("50")) ||
			!got[0].TtftMs.Equal(routerStoreDecimal("800")) ||
			!got[0].MeasuredAt.Equal(seedRow.MeasuredAt) {
			t.Fatalf("merge = %+v, want the matching seed row only", got)
		}
	})

	t.Run("duplicates by id appear once", func(t *testing.T) {
		dup := platformRow
		dup.ID = seedRow.ID
		got := mergeRankingBenchmarks(
			[]pricing.Benchmark{seedRow},
			[]benchmarks.Record{platformRow, dup, platformRow},
			"l40s-48g", "rc-12",
		)
		if len(got) != 2 {
			t.Fatalf("merge = %+v, want 2 rows (seed + platform)", got)
		}
		seen := map[string]int{}
		for _, b := range got {
			seen[b.ID]++
		}
		for id, n := range seen {
			if n != 1 {
				t.Fatalf("id %q appears %d times, want once", id, n)
			}
		}
	})
}
