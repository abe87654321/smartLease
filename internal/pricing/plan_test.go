package pricing_test

import (
	"errors"
	"testing"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
)

// PlanPrice tests (B2-04): the plan price is the server-computed exact sum
// quota/1M x per-1M usage price (in/out/cache), in the region's currency,
// from the catalog — the client can never set it. Values derive from the
// seed catalog: cn-gd DeepSeek-V4.1-Flash per-1M in/out/cache = 2.00/8.00/
// 0.50 CNY (scale 1.00), us-east = 0.15x USD, sg Qwen3-32B = 0.20x SGD.

func TestPlanPriceExactArithmetic(t *testing.T) {
	cat := pricing.DefaultCatalog()
	cases := []struct {
		name         string
		regionID     string
		model        string
		recipeID     string
		quotaIn      int64
		quotaOut     int64
		quotaCache   int64
		wantAmount   string
		wantCurrency string
	}{
		{
			name:     "design-scale quotas exact",
			regionID: "cn-gd", model: "DeepSeek-V4.1-Flash", recipeID: "rc-12",
			quotaIn: 200_000_000, quotaOut: 10_000_000, quotaCache: 40_000_000,
			wantAmount: "500.00", wantCurrency: "CNY", // 200x2.00 + 10x8.00 + 40x0.50
		},
		{
			name:     "one-million buckets, zero cache",
			regionID: "cn-gd", model: "DeepSeek-V4.1-Flash", recipeID: "rc-12",
			quotaIn: 1_000_000, quotaOut: 1_000_000, quotaCache: 0,
			wantAmount: "10.00", wantCurrency: "CNY",
		},
		{
			name:     "scaled region us-east",
			regionID: "us-east", model: "DeepSeek-V4.1-Flash", recipeID: "rc-12",
			quotaIn: 10_000_000, quotaOut: 1_000_000, quotaCache: 2_000_000,
			wantAmount: "4.35", wantCurrency: "USD", // 10x0.30 + 1x1.20 + 2x0.075
		},
		{
			name:     "sub-million quota rounds to 6 places half-away-from-zero",
			regionID: "sg", model: "Qwen3-32B", recipeID: "rc-20",
			// 1.234567 x 0.10 = 0.1234567 (7 places) + 1 x 0.30 = 0.30 ->
			// 0.4234567 -> 0.423457 at the numeric(20,6) storage precision.
			quotaIn: 1_234_567, quotaOut: 1_000_000, quotaCache: 0,
			wantAmount: "0.423457", wantCurrency: "SGD",
		},
		{
			name:     "boundary quota at 10^12 accepted",
			regionID: "cn-gd", model: "DeepSeek-V4.1-Flash", recipeID: "rc-12",
			quotaIn: 1_000_000_000_000, quotaOut: 1, quotaCache: 1,
			// 10^6 x 2.00 + 1e-6 x 8.00 + 1e-6 x 0.50 = 2000000.0000085
			// -> 2000000.000009 at the numeric(20,6) precision (half away).
			wantAmount: "2000000.000009", wantCurrency: "CNY",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := cat.PlanPrice(tc.regionID, tc.model, tc.recipeID, tc.quotaIn, tc.quotaOut, tc.quotaCache)
			if err != nil {
				t.Fatalf("PlanPrice: %v", err)
			}
			if got.ValueString() != tc.wantAmount {
				t.Fatalf("PlanPrice = %s %s, want %s %s", got.ValueString(), got.Currency(), tc.wantAmount, tc.wantCurrency)
			}
			if string(got.Currency()) != tc.wantCurrency {
				t.Fatalf("currency = %s, want %s", got.Currency(), tc.wantCurrency)
			}
		})
	}
}

func TestPlanPriceValidation(t *testing.T) {
	cat := pricing.DefaultCatalog()
	cases := []struct {
		name       string
		regionID   string
		model      string
		recipeID   string
		quotaIn    int64
		quotaOut   int64
		quotaCache int64
		want       error
	}{
		{"unknown region", "xx-nowhere", "DeepSeek-V4.1-Flash", "rc-12", 1_000_000, 1, 0, region.ErrUnknownRegion},
		{"no usage price for model", "cn-gd", "Nope-9000", "rc-12", 1_000_000, 1, 0, pricing.ErrInvalidQuote},
		{"unknown recipe", "cn-gd", "DeepSeek-V4.1-Flash", "rc-99", 1_000_000, 1, 0, pricing.ErrInvalidQuote},
		{"model does not match recipe", "cn-gd", "Qwen3-32B", "rc-12", 1_000_000, 1, 0, pricing.ErrInvalidQuote},
		{"zero input quota", "cn-gd", "DeepSeek-V4.1-Flash", "rc-12", 0, 1, 0, pricing.ErrInvalidQuote},
		{"negative output quota", "cn-gd", "DeepSeek-V4.1-Flash", "rc-12", 1, -1, 0, pricing.ErrInvalidQuote},
		{"negative cache quota", "cn-gd", "DeepSeek-V4.1-Flash", "rc-12", 1, 1, -1, pricing.ErrInvalidQuote},
		{"input quota above 10^12", "cn-gd", "DeepSeek-V4.1-Flash", "rc-12", 1_000_000_000_001, 1, 0, pricing.ErrInvalidQuote},
		{"cache quota above 10^12", "cn-gd", "DeepSeek-V4.1-Flash", "rc-12", 1, 1, 1_000_000_000_001, pricing.ErrInvalidQuote},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := cat.PlanPrice(tc.regionID, tc.model, tc.recipeID, tc.quotaIn, tc.quotaOut, tc.quotaCache)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestPlanBenchmark(t *testing.T) {
	cat := pricing.DefaultCatalog()
	// The benchmark backing the guarantee floors: it must exist, belong to
	// the recipe and be measured on a node class offered in the region.
	b, err := cat.PlanBenchmark("cn-gd", "rc-12", "bm-2026-12-dgxspark-dsv41f-fp8")
	if err != nil {
		t.Fatalf("PlanBenchmark: %v", err)
	}
	if b.DecodeTokS.String() != "52" || b.TtftMs.String() != "1500" || b.CtxIn != 300000 {
		t.Fatalf("benchmark = %+v, want decode 52 / ttft 1500 / ctx 300000", b)
	}
	cases := []struct {
		name        string
		regionID    string
		recipeID    string
		benchmarkID string
	}{
		{"unknown benchmark", "cn-gd", "rc-12", "bm-nope"},
		{"benchmark of another recipe", "cn-gd", "rc-12", "bm-2026-12-dgxspark-qwen3-32b-fp8"},
		// us-west offers l40s-48g only (seed list rates), so the dgx-spark
		// benchmark is not offered there.
		{"benchmark node class not offered in region", "us-west", "rc-12", "bm-2026-12-dgxspark-dsv41f-fp8"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := cat.PlanBenchmark(tc.regionID, tc.recipeID, tc.benchmarkID); err == nil {
				t.Fatal("want error, got nil")
			}
		})
	}
	// The us-east case: the l40s benchmark for rc-20 IS offered there.
	if _, err := cat.PlanBenchmark("us-east", "rc-20", "bm-2026-12-l40s-qwen3-32b-fp8"); err != nil {
		t.Fatalf("offered benchmark rejected: %v", err)
	}
}

func TestPlanPriceCurrencyIsRegionCurrency(t *testing.T) {
	cat := pricing.DefaultCatalog()
	got, err := cat.PlanPrice("cn-bj", "Qwen3-32B", "rc-20", 1_000_000, 1_000_000, 0)
	if err != nil {
		t.Fatalf("PlanPrice: %v", err)
	}
	if string(got.Currency()) != "CNY" {
		t.Fatalf("currency = %s, want CNY (region currency)", got.Currency())
	}
	// 1 x 0.50 + 1 x 1.50 = 2.00 CNY (cn-bj scale 1.00).
	if got.ValueString() != "2.00" {
		t.Fatalf("PlanPrice = %s, want 2.00", got.ValueString())
	}
	if err := got.CheckCurrency(money.Currency("CNY")); err != nil {
		t.Fatalf("CheckCurrency: %v", err)
	}
}
