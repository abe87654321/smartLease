package pricing

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/region"
)

var quoteNow = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

func mustDefaultQuoteCatalog(t *testing.T) *Catalog {
	t.Helper()
	cat, err := NewDefaultCatalog()
	if err != nil {
		t.Fatalf("NewDefaultCatalog: %v", err)
	}
	return cat
}

func TestQuoteLeaseListPriceTOUFitAndBenchmark(t *testing.T) {
	cat := mustDefaultQuoteCatalog(t)

	tests := []struct {
		name           string
		req            QuoteLeaseRequest
		wantCurrency   money.Currency
		wantListRate   string
		wantPrepay     string
		wantTOURef     string
		wantUsageRef   string
		wantRetention  string
		wantRequiredGB string
		wantAvailable  int
		wantBenchmark  string
		wantDecode     string
		wantTTFT       string
	}{
		{
			name:           "dgx deepseek cn-gd one day",
			req:            QuoteLeaseRequest{Region: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", PeriodDays: 1},
			wantCurrency:   "CNY",
			wantListRate:   "69.00",
			wantPrepay:     "69.00",
			wantTOURef:     "tou-cn-gd-2026",
			wantUsageRef:   "usage-cn-gd-dsv41f-2026-12",
			wantRetention:  "13.80",
			wantRequiredGB: "110",
			wantAvailable:  128,
			wantBenchmark:  "bm-2026-12-dgxspark-dsv41f-fp8",
			wantDecode:     "52",
			wantTTFT:       "1500",
		},
		{
			name:           "l40s qwen us-west three days",
			req:            QuoteLeaseRequest{Region: "us-west", NodeClass: "l40s-48g", RecipeID: "rc-20", PeriodDays: 3},
			wantCurrency:   "USD",
			wantListRate:   "8.00",
			wantPrepay:     "24.00",
			wantTOURef:     "tou-us-west-2026",
			wantUsageRef:   "usage-us-west-qwen3-32b-2026-12",
			wantRetention:  "1.60",
			wantRequiredGB: "40",
			wantAvailable:  48,
			wantBenchmark:  "bm-2026-12-l40s-qwen3-32b-fp8",
			wantDecode:     "64",
			wantTTFT:       "700",
		},
		{
			name:           "smaller ctx reduces required memory",
			req:            QuoteLeaseRequest{Region: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", PeriodDays: 1, CtxIn: 100000, CtxOut: 16384},
			wantCurrency:   "CNY",
			wantListRate:   "69.00",
			wantPrepay:     "69.00",
			wantTOURef:     "tou-cn-gd-2026",
			wantUsageRef:   "usage-cn-gd-dsv41f-2026-12",
			wantRetention:  "13.80",
			wantRequiredGB: "70",
			wantAvailable:  128,
			wantBenchmark:  "bm-2026-12-dgxspark-dsv41f-fp8",
			wantDecode:     "52",
			wantTTFT:       "1500",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q, err := cat.QuoteLease(tt.req, quoteNow)
			if err != nil {
				t.Fatalf("QuoteLease: %v", err)
			}
			if q.Region != tt.req.Region || q.Currency != tt.wantCurrency || q.NodeClass != tt.req.NodeClass ||
				q.RecipeID != tt.req.RecipeID || q.PeriodDays != tt.req.PeriodDays {
				t.Errorf("quote identity = %+v", q)
			}
			if q.ListRatePerDay.Currency() != tt.wantCurrency || q.ListRatePerDay.ValueString() != tt.wantListRate {
				t.Errorf("list_rate_per_day = %s, want %s %s", q.ListRatePerDay, tt.wantListRate, tt.wantCurrency)
			}
			if q.PrepayHold.Currency() != tt.wantCurrency || q.PrepayHold.ValueString() != tt.wantPrepay {
				t.Errorf("prepay_hold = %s, want %s %s", q.PrepayHold, tt.wantPrepay, tt.wantCurrency)
			}
			if q.TOUScheduleRef != tt.wantTOURef {
				t.Errorf("tou_schedule_ref = %q, want %q", q.TOUScheduleRef, tt.wantTOURef)
			}
			if q.UsagePriceRef != tt.wantUsageRef {
				t.Errorf("usage_price_ref = %q, want %q", q.UsagePriceRef, tt.wantUsageRef)
			}
			if q.RetentionRatePerDay.Currency() != tt.wantCurrency || q.RetentionRatePerDay.ValueString() != tt.wantRetention {
				t.Errorf("retention_rate_per_day = %s, want %s %s", q.RetentionRatePerDay, tt.wantRetention, tt.wantCurrency)
			}
			if q.SuspendReleaseHours != DefaultSuspendReleaseHours {
				t.Errorf("suspend_release_hours = %d, want %d", q.SuspendReleaseHours, DefaultSuspendReleaseHours)
			}
			if !q.Fit.Fits || q.Fit.AvailableMemoryGB != tt.wantAvailable ||
				!q.Fit.RequiredMemoryGB.Equal(decimal.RequireFromString(tt.wantRequiredGB)) {
				t.Errorf("fit = %+v, want fits required=%s available=%d", q.Fit, tt.wantRequiredGB, tt.wantAvailable)
			}
			if q.Benchmark.BenchmarkID != tt.wantBenchmark {
				t.Errorf("benchmark_id = %q, want %q", q.Benchmark.BenchmarkID, tt.wantBenchmark)
			}
			if !q.Benchmark.DecodeTokS.Equal(decimal.RequireFromString(tt.wantDecode)) ||
				!q.Benchmark.TtftMs.Equal(decimal.RequireFromString(tt.wantTTFT)) {
				t.Errorf("benchmark = %+v, want decode=%s ttft=%s", q.Benchmark, tt.wantDecode, tt.wantTTFT)
			}
			if !q.GeneratedAt.Equal(quoteNow) || q.GeneratedAt.Location() != time.UTC {
				t.Errorf("generated_at = %v, want %v UTC", q.GeneratedAt, quoteNow)
			}
		})
	}
}

func TestRetentionRatePerDay(t *testing.T) {
	cat := mustDefaultQuoteCatalog(t)

	tests := []struct {
		name         string
		regionID     string
		nodeClass    string
		wantValue    string
		wantCurrency money.Currency
	}{
		{"dgx cn-gd is 20% of the 69 list rate", "cn-gd", "dgx-spark-128g", "13.80", "CNY"},
		{"l40s us-west is 20% of the 8 list rate", "us-west", "l40s-48g", "1.60", "USD"},
		{"dgx sg scales to region minor units", "sg", "dgx-spark-128g", "3.00", "SGD"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := cat.RetentionRatePerDay(tt.regionID, tt.nodeClass)
			if err != nil {
				t.Fatalf("RetentionRatePerDay(%q, %q): %v", tt.regionID, tt.nodeClass, err)
			}
			if got.Currency() != tt.wantCurrency || got.ValueString() != tt.wantValue {
				t.Fatalf("retention rate = %s, want %s %s", got, tt.wantValue, tt.wantCurrency)
			}
			if !got.IsPositive() {
				t.Fatalf("retention rate %s must be positive", got)
			}
		})
	}

	if _, err := cat.RetentionRatePerDay("cn-gd", "no-such-class"); !errors.Is(err, ErrInvalidQuote) {
		t.Fatalf("unknown node class err = %v, want ErrInvalidQuote", err)
	}
	if _, err := cat.RetentionRatePerDay("no-such-region", "dgx-spark-128g"); err == nil {
		t.Fatal("unknown region err = nil, want error")
	}
	var nilCat *Catalog
	if _, err := nilCat.RetentionRatePerDay("cn-gd", "dgx-spark-128g"); !errors.Is(err, ErrInvalidQuote) {
		t.Fatalf("nil catalog err = %v, want ErrInvalidQuote", err)
	}
}

func assertFitError(t *testing.T, err error, wantRequired, wantAvailable string, wantOptions []string) *FitError {
	t.Helper()
	if !errors.Is(err, ErrWorkloadDoesNotFit) {
		t.Fatalf("error = %v, want ErrWorkloadDoesNotFit", err)
	}
	var fitErr *FitError
	if !errors.As(err, &fitErr) {
		t.Fatalf("error %v is not *FitError", err)
	}
	if !fitErr.RequiredMemoryGB.Equal(decimal.RequireFromString(wantRequired)) {
		t.Errorf("required = %s GB, want %s GB", fitErr.RequiredMemoryGB, wantRequired)
	}
	if !decimal.NewFromInt(int64(fitErr.AvailableMemoryGB)).Equal(decimal.RequireFromString(wantAvailable)) {
		t.Errorf("available = %d GB, want %s GB", fitErr.AvailableMemoryGB, wantAvailable)
	}
	if fitErr.Error() == "" || len(fitErr.RemediationOptions) == 0 {
		t.Errorf("fit error missing detail or remediation: %+v", fitErr)
	}
	joined := strings.Join(fitErr.RemediationOptions, " | ")
	for _, want := range wantOptions {
		if !strings.Contains(joined, want) {
			t.Errorf("remediation options %q missing %q", joined, want)
		}
	}
	return fitErr
}

func TestQuoteLeaseNoFitAndRemediation(t *testing.T) {
	cat := mustDefaultQuoteCatalog(t)

	t.Run("recipe memory exceeds node memory", func(t *testing.T) {
		_, err := cat.QuoteLease(QuoteLeaseRequest{Region: "cn-gd", NodeClass: "l40s-48g", RecipeID: "rc-12", PeriodDays: 1}, quoteNow)
		fitErr := assertFitError(t, err, "110", "48", []string{"dgx-spark-128g (128 GB)"})
		if !strings.Contains(fitErr.Error(), "110") || !strings.Contains(fitErr.Error(), "48") {
			t.Errorf("fit error detail = %q", fitErr.Error())
		}
	})

	t.Run("smaller context can fit when weights fit", func(t *testing.T) {
		_, err := cat.QuoteLease(QuoteLeaseRequest{Region: "cn-gd", NodeClass: "l40s-48g", RecipeID: "rc-13", PeriodDays: 1}, quoteNow)
		assertFitError(t, err, "68", "48", []string{"reduce ctx_in to <= 118181", "dgx-spark-128g (128 GB)"})
	})

	t.Run("ctx_in above recipe maximum", func(t *testing.T) {
		_, err := cat.QuoteLease(QuoteLeaseRequest{Region: "us-west", NodeClass: "l40s-48g", RecipeID: "rc-20", PeriodDays: 1, CtxIn: 40000}, quoteNow)
		assertFitError(t, err, "40.8828125", "48", []string{"reduce ctx_in to <= 32768"})
	})

	t.Run("ctx_out above recipe maximum", func(t *testing.T) {
		_, err := cat.QuoteLease(QuoteLeaseRequest{Region: "us-west", NodeClass: "l40s-48g", RecipeID: "rc-20", PeriodDays: 1, CtxOut: 9000}, quoteNow)
		assertFitError(t, err, "40", "48", []string{"reduce ctx_out to <= 8192"})
	})
}

func TestQuoteLeaseValidationAndNoBenchmark(t *testing.T) {
	cat := mustDefaultQuoteCatalog(t)

	tests := []struct {
		name    string
		req     QuoteLeaseRequest
		wantErr error
	}{
		{"zero period", QuoteLeaseRequest{Region: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", PeriodDays: 0}, ErrInvalidQuote},
		{"negative period", QuoteLeaseRequest{Region: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", PeriodDays: -1}, ErrInvalidQuote},
		{"unknown region", QuoteLeaseRequest{Region: "zz-nowhere", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", PeriodDays: 1}, region.ErrUnknownRegion},
		{"missing node class", QuoteLeaseRequest{Region: "cn-gd", RecipeID: "rc-12", PeriodDays: 1}, ErrInvalidQuote},
		{"missing recipe", QuoteLeaseRequest{Region: "cn-gd", NodeClass: "dgx-spark-128g", PeriodDays: 1}, ErrInvalidQuote},
		{"unknown node class", QuoteLeaseRequest{Region: "cn-gd", NodeClass: "nope", RecipeID: "rc-12", PeriodDays: 1}, ErrInvalidQuote},
		{"unknown recipe", QuoteLeaseRequest{Region: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-99", PeriodDays: 1}, ErrInvalidQuote},
		{"node class not offered in region", QuoteLeaseRequest{Region: "cn-bj", NodeClass: "l40s-48g", RecipeID: "rc-20", PeriodDays: 1}, ErrInvalidQuote},
		{"negative ctx_in", QuoteLeaseRequest{Region: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", PeriodDays: 1, CtxIn: -1}, ErrInvalidQuote},
		{"negative ctx_out", QuoteLeaseRequest{Region: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", PeriodDays: 1, CtxOut: -1}, ErrInvalidQuote},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := cat.QuoteLease(tt.req, quoteNow); !errors.Is(err, tt.wantErr) {
				t.Errorf("QuoteLease error = %v, want %v", err, tt.wantErr)
			}
		})
	}

	// rc-13 fits l40s memory at ctx_in 100000 but has no benchmark on l40s:
	// no benchmark -> no performance claim -> no quote.
	_, err := cat.QuoteLease(QuoteLeaseRequest{Region: "cn-gd", NodeClass: "l40s-48g", RecipeID: "rc-13", PeriodDays: 1, CtxIn: 100000}, quoteNow)
	if !errors.Is(err, ErrNoBenchmark) {
		t.Errorf("unbenchmarked fit error = %v, want ErrNoBenchmark", err)
	}
}

func TestQuoteDeployTOUEstimateAndSelection(t *testing.T) {
	cat := mustDefaultQuoteCatalog(t)

	tests := []struct {
		name          string
		req           QuoteDeployRequest
		wantNodeClass string
		wantRecipe    string
		wantCurrency  money.Currency
		wantEstimate  string
		wantPrepay    string
		wantBenchmark string
		wantDecode    string
		wantTTFT      string
		wantRequired  string
		wantAvailable int
	}{
		{
			name:          "deepseek cn-gd picks first benchmarked fitting recipe and node class",
			req:           QuoteDeployRequest{Region: "cn-gd", Model: "DeepSeek-V4.1-Flash", PeriodDays: 1},
			wantNodeClass: "dgx-spark-128g",
			wantRecipe:    "rc-12",
			wantCurrency:  "CNY",
			wantEstimate:  "58.65", // 69.00 * ((8*0.60 + 8*0.95 + 8*1.00) / 24)
			wantPrepay:    "69.00",
			wantBenchmark: "bm-2026-12-dgxspark-dsv41f-fp8",
			wantDecode:    "52",
			wantTTFT:      "1500",
			wantRequired:  "110",
			wantAvailable: 128,
		},
		{
			name:          "qwen us-west l40s two days",
			req:           QuoteDeployRequest{Region: "us-west", Model: "Qwen3-32B", PeriodDays: 2},
			wantNodeClass: "l40s-48g",
			wantRecipe:    "rc-20",
			wantCurrency:  "USD",
			wantEstimate:  "6.80", // 8.00 * ((8*0.65 + 8*0.90 + 8*1.00) / 24)
			wantPrepay:    "16.00",
			wantBenchmark: "bm-2026-12-l40s-qwen3-32b-fp8",
			wantDecode:    "64",
			wantTTFT:      "700",
			wantRequired:  "40",
			wantAvailable: 48,
		},
		{
			name:          "qwen cn-gd explicit node class",
			req:           QuoteDeployRequest{Region: "cn-gd", Model: "Qwen3-32B", NodeClass: "dgx-spark-128g", PeriodDays: 1},
			wantNodeClass: "dgx-spark-128g",
			wantRecipe:    "rc-20",
			wantCurrency:  "CNY",
			wantEstimate:  "58.65",
			wantPrepay:    "69.00",
			wantBenchmark: "bm-2026-12-dgxspark-qwen3-32b-fp8",
			wantDecode:    "78",
			wantTTFT:      "600",
			wantRequired:  "40",
			wantAvailable: 128,
		},
		{
			name:          "deepseek sg one day",
			req:           QuoteDeployRequest{Region: "sg", Model: "DeepSeek-V4.1-Flash", PeriodDays: 1},
			wantNodeClass: "dgx-spark-128g",
			wantRecipe:    "rc-12",
			wantCurrency:  "SGD",
			wantEstimate:  "13.00", // 15.00 * ((0.70 + 0.90 + 1.00) / 3)
			wantPrepay:    "15.00",
			wantBenchmark: "bm-2026-12-dgxspark-dsv41f-fp8",
			wantDecode:    "52",
			wantTTFT:      "1500",
			wantRequired:  "110",
			wantAvailable: 128,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q, err := cat.QuoteDeploy(tt.req, quoteNow)
			if err != nil {
				t.Fatalf("QuoteDeploy: %v", err)
			}
			if q.Region != tt.req.Region || q.Model != tt.req.Model || q.NodeClass != tt.wantNodeClass ||
				q.RecipeID != tt.wantRecipe || q.PeriodDays != tt.req.PeriodDays || q.Currency != tt.wantCurrency {
				t.Errorf("quote identity = %+v", q)
			}
			if q.EstimatedCostPerDay.Currency() != tt.wantCurrency || q.EstimatedCostPerDay.ValueString() != tt.wantEstimate {
				t.Errorf("estimated_cost_per_day = %s, want %s %s", q.EstimatedCostPerDay, tt.wantEstimate, tt.wantCurrency)
			}
			if q.PrepayHold.Currency() != tt.wantCurrency || q.PrepayHold.ValueString() != tt.wantPrepay {
				t.Errorf("prepay_hold = %s, want %s %s", q.PrepayHold, tt.wantPrepay, tt.wantCurrency)
			}
			if q.TOUScheduleRef != "tou-"+tt.req.Region+"-2026" {
				t.Errorf("tou_schedule_ref = %q, want tou-%s-2026", q.TOUScheduleRef, tt.req.Region)
			}
			if !q.Fit.Fits || q.Fit.AvailableMemoryGB != tt.wantAvailable ||
				!q.Fit.RequiredMemoryGB.Equal(decimal.RequireFromString(tt.wantRequired)) {
				t.Errorf("fit = %+v, want fits required=%s available=%d", q.Fit, tt.wantRequired, tt.wantAvailable)
			}
			if q.Benchmark.BenchmarkID != tt.wantBenchmark ||
				!q.Benchmark.DecodeTokS.Equal(decimal.RequireFromString(tt.wantDecode)) ||
				!q.Benchmark.TtftMs.Equal(decimal.RequireFromString(tt.wantTTFT)) {
				t.Errorf("benchmark = %+v, want id=%s decode=%s ttft=%s", q.Benchmark, tt.wantBenchmark, tt.wantDecode, tt.wantTTFT)
			}
		})
	}
}

// B0-02 (C-2): the fit check sizes per-card memory by tensor-parallel degree,
// one homogeneous (single-model) card group at a time: the smallest tp in
// {1,2,4,8,16,32} with tp <= that model's card count and required <= that
// group's per-card VRAM * tp. A class fits only if some single-model group
// fits; mixed or non-power-of-two card classes are never fitted on summed
// VRAM and fail closed (DESIGN.md §4.5).
func TestTensorParallelFitCheck(t *testing.T) {
	regions := region.DefaultRegistry()
	nodeCat, err := nodes.NewCatalog(regions, []nodes.NodeClass{
		{
			ID: "gaudi2-8x96g", MemoryGB: 768, Description: "8x Gaudi 2 over RoCE",
			Accelerators: []nodes.Accelerator{{Model: "gaudi2", Count: 8, VRAMGB: 96, PowerW: 400, Interconnect: "roce"}},
		},
		{
			ID: "a10g-3x16g", MemoryGB: 48, Description: "3x 16 GB cards (non-power-of-two count)",
			Accelerators: []nodes.Accelerator{{Model: "a10g", Count: 3, VRAMGB: 16, Interconnect: "pcie"}},
		},
		{
			ID: "mixed-4x", MemoryGB: 232, Description: "2x 100 GB + 2x 16 GB (mixed cards)",
			Accelerators: []nodes.Accelerator{
				{Model: "big", Count: 2, VRAMGB: 100, Interconnect: "pcie"},
				{Model: "small", Count: 2, VRAMGB: 16, Interconnect: "pcie"},
			},
		},
		{
			ID: "h200-33x96g", MemoryGB: 3168, Description: "33x 96 GB cards (tp capped at 32)",
			Accelerators: []nodes.Accelerator{{Model: "h200", Count: 33, VRAMGB: 96, Interconnect: "nvlink"}},
		},
	}, []nodes.Machine{
		{NodeClass: "gaudi2-8x96g", Region: "cn-gd", LocationClass: nodes.LocationSameCity, NodeTrust: nodes.TrustPlatform},
		{NodeClass: "a10g-3x16g", Region: "cn-gd", LocationClass: nodes.LocationSameCity, NodeTrust: nodes.TrustPlatform},
		{NodeClass: "mixed-4x", Region: "cn-gd", LocationClass: nodes.LocationSameCity, NodeTrust: nodes.TrustPlatform},
		{NodeClass: "h200-33x96g", Region: "cn-gd", LocationClass: nodes.LocationSameCity, NodeTrust: nodes.TrustPlatform},
	})
	if err != nil {
		t.Fatalf("nodes.NewCatalog: %v", err)
	}
	cat, err := NewCatalog(regions, nodeCat, SeedModels(), []Recipe{
		{RecipeID: "rc-150", Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm",
			EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
			CtxIn: 100000, CtxOut: 8192, WeightsGB: decimal.NewFromInt(100), KVPerTokenGB: decimal.RequireFromString("0.0005"), MemRequiredGB: decimal.NewFromInt(150)},
		{RecipeID: "rc-800", Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm",
			EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
			CtxIn: 500000, CtxOut: 8192, WeightsGB: decimal.NewFromInt(750), KVPerTokenGB: decimal.RequireFromString("0.0001"), MemRequiredGB: decimal.NewFromInt(800)},
		{RecipeID: "rc-48", Model: "Qwen3-32B", Quant: "fp8", Engine: "vllm",
			EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
			CtxIn: 40000, CtxOut: 8192, WeightsGB: decimal.NewFromInt(40), KVPerTokenGB: decimal.RequireFromString("0.0002"), MemRequiredGB: decimal.NewFromInt(48)},
		{RecipeID: "rc-300", Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm",
			EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
			CtxIn: 400000, CtxOut: 8192, WeightsGB: decimal.NewFromInt(100), KVPerTokenGB: decimal.RequireFromString("0.0005"), MemRequiredGB: decimal.NewFromInt(300)},
		{RecipeID: "rc-3072", Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm",
			EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
			CtxIn: 72000, CtxOut: 8192, WeightsGB: decimal.NewFromInt(3000), KVPerTokenGB: decimal.RequireFromString("0.001"), MemRequiredGB: decimal.NewFromInt(3072)},
		{RecipeID: "rc-3168", Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm",
			EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
			CtxIn: 168000, CtxOut: 8192, WeightsGB: decimal.NewFromInt(3000), KVPerTokenGB: decimal.RequireFromString("0.001"), MemRequiredGB: decimal.NewFromInt(3168)},
	}, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}

	tests := []struct {
		name         string
		nodeClass    string
		recipeID     string
		ctxIn        int
		wantFit      bool
		wantTP       int // on success: chosen degree; on failure: largest degree tried
		wantPerCard  string
		wantRequired string
		wantOptions  []string
	}{
		{
			name: "8x96g fits 150 GB at tp 2", nodeClass: "gaudi2-8x96g", recipeID: "rc-150", ctxIn: 100000,
			wantFit: true, wantTP: 2, wantPerCard: "96", wantRequired: "150",
		},
		{
			name: "8x96g fails closed on 800 GB", nodeClass: "gaudi2-8x96g", recipeID: "rc-800", ctxIn: 500000,
			wantFit: false, wantTP: 8, wantPerCard: "96", wantRequired: "800",
			wantOptions: []string{"reduce ctx_in to <= 180000"},
		},
		{
			name: "3-card class fails closed at 48 GB (tp 4 > 3)", nodeClass: "a10g-3x16g", recipeID: "rc-48", ctxIn: 40000,
			wantFit: false, wantTP: 2, wantPerCard: "16", wantRequired: "48",
			wantOptions: []string{"at least 48 GB"},
		},
		{
			name: "mixed 4-card class fits 150 GB at tp 2 on the 100 GB group", nodeClass: "mixed-4x", recipeID: "rc-150", ctxIn: 100000,
			wantFit: true, wantTP: 2, wantPerCard: "100", wantRequired: "150",
		},
		{
			name: "mixed 4-card class fits 200 GB at tp 2 (largest usable capacity)", nodeClass: "mixed-4x", recipeID: "rc-300", ctxIn: 200000,
			wantFit: true, wantTP: 2, wantPerCard: "100", wantRequired: "200",
		},
		{
			name: "mixed 4-card class fails closed on 300 GB (no homogeneous tp 4 group)", nodeClass: "mixed-4x", recipeID: "rc-300", ctxIn: 400000,
			wantFit: false, wantTP: 2, wantPerCard: "100", wantRequired: "300",
			wantOptions: []string{"reduce ctx_in to <= 200000"},
		},
		{
			name: "mixed 4-card class fails closed on 800 GB (tp tried 2, one per model)", nodeClass: "mixed-4x", recipeID: "rc-800", ctxIn: 500000,
			wantFit: false, wantTP: 2, wantPerCard: "100", wantRequired: "800",
			wantOptions: []string{"at least 800 GB"},
		},
		{
			name: "33-card class fits 3072 GB at tp 32 (33rd card unused)", nodeClass: "h200-33x96g", recipeID: "rc-3072", ctxIn: 72000,
			wantFit: true, wantTP: 32, wantPerCard: "96", wantRequired: "3072",
		},
		{
			name: "33-card class fails closed on 3168 GB (tp capped at 32)", nodeClass: "h200-33x96g", recipeID: "rc-3168", ctxIn: 168000,
			wantFit: false, wantTP: 32, wantPerCard: "96", wantRequired: "3168",
			wantOptions: []string{"reduce ctx_in to <= 72000"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nc, err := cat.NodeClass(tt.nodeClass)
			if err != nil {
				t.Fatalf("NodeClass(%s): %v", tt.nodeClass, err)
			}
			recipe, err := cat.Recipe(tt.recipeID)
			if err != nil {
				t.Fatalf("Recipe(%s): %v", tt.recipeID, err)
			}
			fit, fitErr := cat.evaluateFit("cn-gd", nc, recipe, tt.ctxIn, recipe.CtxOut)
			if tt.wantFit {
				if fitErr != nil {
					t.Fatalf("evaluateFit error = %v, want fit", fitErr)
				}
				if !fit.Fits || fit.TensorParallelDegree != tt.wantTP ||
					!fit.PerCardMemoryGB.Equal(decimal.RequireFromString(tt.wantPerCard)) ||
					!fit.RequiredMemoryGB.Equal(decimal.RequireFromString(tt.wantRequired)) ||
					fit.AvailableMemoryGB != nc.MemoryGB {
					t.Errorf("fit = %+v, want fits tp=%d perCard=%s required=%s available=%d",
						fit, tt.wantTP, tt.wantPerCard, tt.wantRequired, nc.MemoryGB)
				}
				return
			}
			if fitErr == nil {
				t.Fatalf("evaluateFit fit = %+v, want WORKLOAD_DOES_NOT_FIT", fit)
			}
			if !errors.Is(fitErr, ErrWorkloadDoesNotFit) {
				t.Fatalf("error = %v, want ErrWorkloadDoesNotFit", fitErr)
			}
			if fitErr.TensorParallelDegree != tt.wantTP ||
				!fitErr.RequiredMemoryGB.Equal(decimal.RequireFromString(tt.wantRequired)) ||
				fitErr.AvailableMemoryGB != nc.MemoryGB {
				t.Errorf("fit error = %+v, want tp-tried=%d required=%s available=%d",
					fitErr, tt.wantTP, tt.wantRequired, nc.MemoryGB)
			}
			joined := strings.Join(fitErr.RemediationOptions, " | ")
			for _, want := range tt.wantOptions {
				if !strings.Contains(joined, want) {
					t.Errorf("remediation options %q missing %q", joined, want)
				}
			}
		})
	}

	// The seed classes keep fitting at tp 1 (single-card classes).
	defCat := mustDefaultQuoteCatalog(t)
	for _, tc := range []struct {
		nodeClass, recipeID, wantRequired, wantPerCard string
	}{
		{"dgx-spark-128g", "rc-12", "110", "128"},
		{"l40s-48g", "rc-20", "40", "48"},
	} {
		t.Run("seed "+tc.nodeClass, func(t *testing.T) {
			nc, err := defCat.NodeClass(tc.nodeClass)
			if err != nil {
				t.Fatal(err)
			}
			recipe, err := defCat.Recipe(tc.recipeID)
			if err != nil {
				t.Fatal(err)
			}
			fit, fitErr := defCat.evaluateFit("cn-gd", nc, recipe, recipe.CtxIn, recipe.CtxOut)
			if fitErr != nil || !fit.Fits || fit.TensorParallelDegree != 1 ||
				!fit.PerCardMemoryGB.Equal(decimal.RequireFromString(tc.wantPerCard)) ||
				!fit.RequiredMemoryGB.Equal(decimal.RequireFromString(tc.wantRequired)) {
				t.Errorf("fit = %+v err = %v, want fits tp=1 perCard=%s required=%s", fit, fitErr, tc.wantPerCard, tc.wantRequired)
			}
		})
	}
}

// Regression (B0-02 fix round 1, security review): remediation alternatives
// must pass the same homogeneous-group TP fit check, not a total-memory
// comparison — a10g-3x16g totals 48 GB but can only ever use 32 GB (tp 2),
// so it must not be suggested for a 44 GB requirement.
func TestFitRemediationExcludesUnfittedAlternatives(t *testing.T) {
	regions := region.DefaultRegistry()
	nodeCat, err := nodes.NewCatalog(regions, []nodes.NodeClass{
		{
			ID: "t4-1x24g", MemoryGB: 24, Description: "1x 24 GB card",
			Accelerators: []nodes.Accelerator{{Model: "t4", Count: 1, VRAMGB: 24, Interconnect: "pcie"}},
		},
		{
			ID: "a10g-3x16g", MemoryGB: 48, Description: "3x 16 GB cards (non-power-of-two count)",
			Accelerators: []nodes.Accelerator{{Model: "a10g", Count: 3, VRAMGB: 16, Interconnect: "pcie"}},
		},
		{
			ID: "gaudi2-8x96g", MemoryGB: 768, Description: "8x Gaudi 2 over RoCE",
			Accelerators: []nodes.Accelerator{{Model: "gaudi2", Count: 8, VRAMGB: 96, PowerW: 400, Interconnect: "roce"}},
		},
	}, []nodes.Machine{
		{NodeClass: "t4-1x24g", Region: "cn-gd", LocationClass: nodes.LocationSameCity, NodeTrust: nodes.TrustPlatform},
		{NodeClass: "a10g-3x16g", Region: "cn-gd", LocationClass: nodes.LocationSameCity, NodeTrust: nodes.TrustPlatform},
		{NodeClass: "gaudi2-8x96g", Region: "cn-gd", LocationClass: nodes.LocationSameCity, NodeTrust: nodes.TrustPlatform},
	})
	if err != nil {
		t.Fatalf("nodes.NewCatalog: %v", err)
	}
	cat, err := NewCatalog(regions, nodeCat, SeedModels(), []Recipe{
		{RecipeID: "rc-44", Model: "Qwen3-32B", Quant: "fp8", Engine: "vllm",
			EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
			CtxIn: 40000, CtxOut: 8192, WeightsGB: decimal.NewFromInt(40), KVPerTokenGB: decimal.RequireFromString("0.0001"), MemRequiredGB: decimal.NewFromInt(44)},
	}, []Benchmark{
		{ID: "bm-a10g-qwen-rc44", NodeClass: "a10g-3x16g", RecipeID: "rc-44", CtxIn: 40000,
			EngineVersion: "0.11.0", Method: "vllm-bench-serving",
			DecodeTokS: decimal.NewFromInt(50), TtftMs: decimal.NewFromInt(900), MeasuredAt: quoteNow},
		{ID: "bm-gaudi2-qwen-rc44", NodeClass: "gaudi2-8x96g", RecipeID: "rc-44", CtxIn: 40000,
			EngineVersion: "0.11.0", Method: "vllm-bench-serving",
			DecodeTokS: decimal.NewFromInt(40), TtftMs: decimal.NewFromInt(1200), MeasuredAt: quoteNow},
	}, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}

	t4, err := cat.NodeClass("t4-1x24g")
	if err != nil {
		t.Fatalf("NodeClass(t4-1x24g): %v", err)
	}
	recipe, err := cat.Recipe("rc-44")
	if err != nil {
		t.Fatalf("Recipe(rc-44): %v", err)
	}
	fit, fitErr := cat.evaluateFit("cn-gd", t4, recipe, 40000, 8192)
	if fitErr == nil {
		t.Fatalf("evaluateFit fit = %+v, want WORKLOAD_DOES_NOT_FIT (24 GB < 44 GB required)", fit)
	}
	if !errors.Is(fitErr, ErrWorkloadDoesNotFit) {
		t.Fatalf("error = %v, want ErrWorkloadDoesNotFit", fitErr)
	}
	if fitErr.TensorParallelDegree != 1 || fitErr.UsableMemoryGB != 24 || fitErr.AvailableMemoryGB != 24 {
		t.Errorf("fit error = %+v, want tp-tried=1 usable=24 available=24", fitErr)
	}
	joined := strings.Join(fitErr.RemediationOptions, " | ")
	if !strings.Contains(joined, "use node class gaudi2-8x96g (768 GB)") {
		t.Errorf("remediation options %q missing benchmarked fitting alternative gaudi2-8x96g", joined)
	}
	if strings.Contains(joined, "a10g-3x16g") {
		t.Errorf("remediation options %q suggest a10g-3x16g, which totals 48 GB but can only use 32 GB at its max tp 2", joined)
	}
	if strings.Contains(joined, "reduce ctx_in") {
		t.Errorf("remediation options %q offer ctx reduction, but the 40 GB weights alone exceed the 24 GB usable", joined)
	}
}

func TestQuoteDeployNoFitValidationAndNoBenchmark(t *testing.T) {
	cat := mustDefaultQuoteCatalog(t)

	t.Run("explicit node class does not fit", func(t *testing.T) {
		_, err := cat.QuoteDeploy(QuoteDeployRequest{Region: "cn-gd", Model: "DeepSeek-V4.1-Flash", NodeClass: "l40s-48g", PeriodDays: 1}, quoteNow)
		assertFitError(t, err, "110", "48", []string{"dgx-spark-128g (128 GB)"})
	})

	t.Run("no fitting option in us-west", func(t *testing.T) {
		_, err := cat.QuoteDeploy(QuoteDeployRequest{Region: "us-west", Model: "DeepSeek-V4.1-Flash", PeriodDays: 1}, quoteNow)
		if !errors.Is(err, ErrWorkloadDoesNotFit) {
			t.Fatalf("error = %v, want ErrWorkloadDoesNotFit", err)
		}
		var fitErr *FitError
		if !errors.As(err, &fitErr) || len(fitErr.RemediationOptions) == 0 {
			t.Fatalf("error %v missing FitError remediation", err)
		}
	})

	t.Run("explicit unbenchmarked fit is rejected", func(t *testing.T) {
		_, err := cat.QuoteDeploy(QuoteDeployRequest{
			Region: "cn-gd", Model: "DeepSeek-V4.1-Flash", NodeClass: "l40s-48g", RecipeID: "rc-13",
			PeriodDays: 1, CtxIn: 100000,
		}, quoteNow)
		if !errors.Is(err, ErrNoBenchmark) {
			t.Errorf("error = %v, want ErrNoBenchmark", err)
		}
	})

	tests := []struct {
		name    string
		req     QuoteDeployRequest
		wantErr error
	}{
		{"zero period", QuoteDeployRequest{Region: "cn-gd", Model: "DeepSeek-V4.1-Flash", PeriodDays: 0}, ErrInvalidQuote},
		{"unknown region", QuoteDeployRequest{Region: "zz-nowhere", Model: "DeepSeek-V4.1-Flash", PeriodDays: 1}, region.ErrUnknownRegion},
		{"missing model", QuoteDeployRequest{Region: "cn-gd", PeriodDays: 1}, ErrInvalidQuote},
		{"unknown model", QuoteDeployRequest{Region: "cn-gd", Model: "NoSuchModel", PeriodDays: 1}, ErrInvalidQuote},
		{"unknown recipe", QuoteDeployRequest{Region: "cn-gd", Model: "DeepSeek-V4.1-Flash", RecipeID: "rc-99", PeriodDays: 1}, ErrInvalidQuote},
		{"recipe model mismatch", QuoteDeployRequest{Region: "cn-gd", Model: "DeepSeek-V4.1-Flash", RecipeID: "rc-20", PeriodDays: 1}, ErrInvalidQuote},
		{"unknown node class", QuoteDeployRequest{Region: "cn-gd", Model: "DeepSeek-V4.1-Flash", NodeClass: "nope", PeriodDays: 1}, ErrInvalidQuote},
		{"node class not offered", QuoteDeployRequest{Region: "cn-bj", Model: "Qwen3-32B", NodeClass: "l40s-48g", PeriodDays: 1}, ErrInvalidQuote},
		{"negative ctx_in", QuoteDeployRequest{Region: "cn-gd", Model: "DeepSeek-V4.1-Flash", PeriodDays: 1, CtxIn: -1}, ErrInvalidQuote},
		{"negative ctx_out", QuoteDeployRequest{Region: "cn-gd", Model: "DeepSeek-V4.1-Flash", PeriodDays: 1, CtxOut: -1}, ErrInvalidQuote},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := cat.QuoteDeploy(tt.req, quoteNow); !errors.Is(err, tt.wantErr) {
				t.Errorf("QuoteDeploy error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

// Every performance figure in a quote must trace to a seeded benchmark_id
// measured on the quoted node class and recipe.
func TestEveryQuotePerfNumberHasBenchmark(t *testing.T) {
	cat := mustDefaultQuoteCatalog(t)

	var checked int
	for _, reg := range cat.Regions() {
		for _, r := range SeedRecipes() {
			for _, m := range cat.nodeCatalog.Machines(reg.ID) {
				q, err := cat.QuoteLease(QuoteLeaseRequest{
					Region: reg.ID, NodeClass: m.NodeClass, RecipeID: r.RecipeID, PeriodDays: 1,
				}, quoteNow)
				if err != nil {
					continue
				}
				checked++
				checkQuoteBenchmark(t, cat, q.NodeClass, q.RecipeID, q.Benchmark)
			}
		}
		for _, model := range cat.Models() {
			q, err := cat.QuoteDeploy(QuoteDeployRequest{Region: reg.ID, Model: model.Model, PeriodDays: 1}, quoteNow)
			if err != nil {
				continue
			}
			checked++
			checkQuoteBenchmark(t, cat, q.NodeClass, q.RecipeID, q.Benchmark)
		}
	}
	if checked == 0 {
		t.Fatal("no quote succeeded; benchmark coverage check would be vacuous")
	}
}

func checkQuoteBenchmark(t *testing.T, cat *Catalog, nodeClass, recipeID string, ref BenchmarkRef) {
	t.Helper()
	if ref.BenchmarkID == "" {
		t.Errorf("quote %s/%s has performance figures without benchmark_id", nodeClass, recipeID)
		return
	}
	b, err := cat.Benchmark(ref.BenchmarkID)
	if err != nil {
		t.Errorf("quote cites unknown benchmark_id %q: %v", ref.BenchmarkID, err)
		return
	}
	if b.NodeClass != nodeClass || b.RecipeID != recipeID {
		t.Errorf("benchmark %s is for %s/%s, quote is for %s/%s", b.ID, b.NodeClass, b.RecipeID, nodeClass, recipeID)
	}
	if !b.DecodeTokS.Equal(ref.DecodeTokS) || !b.TtftMs.Equal(ref.TtftMs) {
		t.Errorf("quote perf numbers %+v do not match benchmark %s (%s tok/s, %s ms)", ref, b.ID, b.DecodeTokS, b.TtftMs)
	}
}

func TestTOUScheduleSelectionByValidFrom(t *testing.T) {
	regions := region.DefaultRegistry()
	validFromOld := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	validFromNew := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	oldHours := touHours("0.50", "0.50", "0.50")
	newHours := touHours("1.00", "1.00", "1.00")
	schedules := []TOUSchedule{
		{ID: "tou-cn-gd-2025", Region: "cn-gd", Hours: oldHours, ValidFrom: validFromOld},
		{ID: "tou-cn-gd-2027", Region: "cn-gd", Hours: newHours, ValidFrom: validFromNew},
	}
	rates := []ListRate{{Region: "cn-gd", NodeClass: "dgx-spark-128g", RatePerDay: money.MustParse("69.00", "CNY"), ValidFrom: validFromOld}}
	cat, err := NewCatalog(regions, nodes.DefaultCatalog(), SeedModels(), SeedRecipes(), SeedBenchmarks(), SeedUsagePrices(), schedules, rates)
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}

	// Before any schedule is valid -> no quote.
	if _, err := cat.QuoteDeploy(QuoteDeployRequest{Region: "cn-gd", Model: "Qwen3-32B", PeriodDays: 1}, validFromOld.Add(-time.Hour)); !errors.Is(err, ErrInvalidQuote) {
		t.Errorf("quote before schedule validity error = %v, want ErrInvalidQuote", err)
	}
	qOld, err := cat.QuoteDeploy(QuoteDeployRequest{Region: "cn-gd", Model: "Qwen3-32B", PeriodDays: 1}, time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("2025 quote: %v", err)
	}
	if qOld.EstimatedCostPerDay.ValueString() != "34.50" { // 69 * 0.5
		t.Errorf("2025 estimated_cost_per_day = %s, want 34.50", qOld.EstimatedCostPerDay)
	}
	qNew, err := cat.QuoteDeploy(QuoteDeployRequest{Region: "cn-gd", Model: "Qwen3-32B", PeriodDays: 1}, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("2026 quote: %v", err)
	}
	if qNew.EstimatedCostPerDay.ValueString() != "69.00" { // 69 * 1.0
		t.Errorf("2026 estimated_cost_per_day = %s, want 69.00", qNew.EstimatedCostPerDay)
	}

	// A zero time selects the latest schedule overall.
	latest, err := cat.TOUSchedule("cn-gd", time.Time{})
	if err != nil || latest.ID != "tou-cn-gd-2027" {
		t.Errorf("TOUSchedule(zero time) = %+v, %v; want tou-cn-gd-2027", latest, err)
	}
}

func TestQuoteDeployPrefersNoBenchmarkErrorOverFitError(t *testing.T) {
	var benchmarks []Benchmark
	for _, b := range SeedBenchmarks() {
		if b.ID == "bm-2026-12-l40s-qwen3-32b-fp8" {
			continue
		}
		benchmarks = append(benchmarks, b)
	}
	cat, err := NewCatalog(region.DefaultRegistry(), nodes.DefaultCatalog(), SeedModels(), SeedRecipes(), benchmarks, SeedUsagePrices(), SeedTOUSchedules(), SeedListRates())
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}

	// us-west offers only l40s; Qwen rc-20 fits memory but is unbenchmarked.
	if _, err := cat.QuoteDeploy(QuoteDeployRequest{Region: "us-west", Model: "Qwen3-32B", PeriodDays: 1}, quoteNow); !errors.Is(err, ErrNoBenchmark) {
		t.Errorf("all-fitting-unbenchmarked error = %v, want ErrNoBenchmark", err)
	}

	// cn-gd DeepSeek pinned to l40s at ctx_in 100000: rc-12 fails fit, rc-13
	// fits memory but is unbenchmarked on l40s -> report ErrNoBenchmark rather
	// than rc-12's fit error.
	_, err = cat.QuoteDeploy(QuoteDeployRequest{
		Region: "cn-gd", Model: "DeepSeek-V4.1-Flash", NodeClass: "l40s-48g", PeriodDays: 1, CtxIn: 100000,
	}, quoteNow)
	if !errors.Is(err, ErrNoBenchmark) {
		t.Errorf("mixed fit/no-benchmark error = %v, want ErrNoBenchmark", err)
	}
}

func TestTOUEstimateNeverExceedsListRate(t *testing.T) {
	for variant := 0; variant < 12; variant++ {
		var hours [24]decimal.Decimal
		for h := 0; h < 24; h++ {
			n := int64((h*37+variant*11)%100) + 1
			if variant == 11 {
				n = 100
			}
			hours[h] = decimal.NewFromInt(n).Div(decimal.NewFromInt(100))
		}
		schedules := []TOUSchedule{{
			ID: "tou-cn-gd-test", Region: "cn-gd", Hours: hours,
			ValidFrom: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		}}
		cat, err := NewCatalog(region.DefaultRegistry(), nodes.DefaultCatalog(), SeedModels(), SeedRecipes(), SeedBenchmarks(), SeedUsagePrices(), schedules, SeedListRates())
		if err != nil {
			t.Fatalf("variant %d: NewCatalog: %v", variant, err)
		}
		q, err := cat.QuoteDeploy(QuoteDeployRequest{Region: "cn-gd", Model: "DeepSeek-V4.1-Flash", PeriodDays: 1}, quoteNow)
		if err != nil {
			t.Fatalf("variant %d: QuoteDeploy: %v", variant, err)
		}
		rate, err := cat.ListRate("cn-gd", "dgx-spark-128g")
		if err != nil {
			t.Fatal(err)
		}
		if q.EstimatedCostPerDay.Decimal().GreaterThan(rate.RatePerDay.Decimal()) {
			t.Errorf("variant %d: estimated_cost_per_day %s exceeds list rate %s", variant, q.EstimatedCostPerDay, rate.RatePerDay)
		}
		if !q.EstimatedCostPerDay.IsPositive() {
			t.Errorf("variant %d: estimated_cost_per_day %s must be positive", variant, q.EstimatedCostPerDay)
		}
	}
}

func TestNewCatalogTOUAndListRateValidation(t *testing.T) {
	regions := region.DefaultRegistry()
	nodeCat := nodes.DefaultCatalog()
	baseTOU := SeedTOUSchedules()
	baseRates := SeedListRates()
	validFrom := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	build := func(tou []TOUSchedule, rates []ListRate) (*Catalog, error) {
		return NewCatalog(regions, nodeCat, SeedModels(), SeedRecipes(), SeedBenchmarks(), SeedUsagePrices(), tou, rates)
	}
	if _, err := build(baseTOU, baseRates); err != nil {
		t.Fatalf("valid seed catalogs rejected: %v", err)
	}

	tooHigh := touHours("0.50", "0.50", "0.50")
	tooHigh[5] = decimal.RequireFromString("1.20")
	zeroHour := touHours("0.50", "0.50", "0.50")
	zeroHour[3] = decimal.Zero
	negativeHour := touHours("0.50", "0.50", "0.50")
	negativeHour[3] = decimal.RequireFromString("-0.10")

	touTests := []struct {
		name string
		tou  TOUSchedule
	}{
		{"bad id", TOUSchedule{ID: "TOU BAD", Region: "cn-gd", Hours: touHours("0.50", "0.50", "0.50"), ValidFrom: validFrom}},
		{"unknown region", TOUSchedule{ID: "tou-zz-2026", Region: "zz-nowhere", Hours: touHours("0.50", "0.50", "0.50"), ValidFrom: validFrom}},
		{"zero hour multiplier", TOUSchedule{ID: "tou-cn-gd-extra", Region: "cn-gd", Hours: zeroHour, ValidFrom: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}},
		{"negative hour multiplier", TOUSchedule{ID: "tou-cn-gd-extra", Region: "cn-gd", Hours: negativeHour, ValidFrom: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}},
		{"multiplier above list price bound", TOUSchedule{ID: "tou-cn-gd-extra", Region: "cn-gd", Hours: tooHigh, ValidFrom: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}},
		{"missing valid_from", TOUSchedule{ID: "tou-cn-gd-extra", Region: "cn-gd", Hours: touHours("0.50", "0.50", "0.50")}},
		{"duplicate id", baseTOU[0]},
		{"duplicate region and valid_from", TOUSchedule{ID: "tou-cn-gd-dup", Region: baseTOU[0].Region, Hours: baseTOU[0].Hours, ValidFrom: baseTOU[0].ValidFrom}},
	}
	for _, tt := range touTests {
		t.Run("tou/"+tt.name, func(t *testing.T) {
			tou := append(append([]TOUSchedule(nil), baseTOU...), tt.tou)
			if _, err := build(tou, baseRates); err == nil {
				t.Fatal("NewCatalog accepted invalid TOU schedule")
			}
		})
	}

	rateTests := []struct {
		name string
		rate ListRate
	}{
		{"unknown region", ListRate{Region: "zz-nowhere", NodeClass: "dgx-spark-128g", RatePerDay: money.MustParse("1.00", "CNY"), ValidFrom: validFrom}},
		{"unknown node class", ListRate{Region: "cn-gd", NodeClass: "nope", RatePerDay: money.MustParse("1.00", "CNY"), ValidFrom: validFrom}},
		{"node class not offered in region", ListRate{Region: "us-west", NodeClass: "dgx-spark-128g", RatePerDay: money.MustParse("1.00", "USD"), ValidFrom: validFrom}},
		{"currency mismatch", ListRate{Region: "cn-gd", NodeClass: "dgx-spark-128g", RatePerDay: money.MustParse("1.00", "USD"), ValidFrom: validFrom}},
		{"zero rate", ListRate{Region: "cn-gd", NodeClass: "dgx-spark-128g", RatePerDay: money.MustParse("0.00", "CNY"), ValidFrom: validFrom}},
		{"negative rate", ListRate{Region: "cn-gd", NodeClass: "dgx-spark-128g", RatePerDay: money.MustParse("-1.00", "CNY"), ValidFrom: validFrom}},
		{"missing valid_from", ListRate{Region: "cn-gd", NodeClass: "dgx-spark-128g", RatePerDay: money.MustParse("1.00", "CNY")}},
		{"duplicate region and node class", baseRates[0]},
	}
	for _, tt := range rateTests {
		t.Run("rate/"+tt.name, func(t *testing.T) {
			rates := append(append([]ListRate(nil), baseRates...), tt.rate)
			if _, err := build(baseTOU, rates); err == nil {
				t.Fatal("NewCatalog accepted invalid list rate")
			}
		})
	}

	// Recipe memory must decompose into weights + KV cache at its rated context.
	badRecipes := SeedRecipes()
	badRecipes[0].MemRequiredGB = decimal.NewFromInt(111)
	if _, err := NewCatalog(regions, nodeCat, SeedModels(), badRecipes, SeedBenchmarks(), SeedUsagePrices(), baseTOU, baseRates); err == nil {
		t.Fatal("NewCatalog accepted recipe whose mem_required_gb does not match weights + KV cache")
	}
}

func TestSeedTOUSchedules(t *testing.T) {
	schedules := SeedTOUSchedules()
	if len(schedules) != 5 {
		t.Fatalf("SeedTOUSchedules() = %d, want 5", len(schedules))
	}
	want := map[string]string{
		"cn-gd": "tou-cn-gd-2026", "cn-bj": "tou-cn-bj-2026",
		"us-east": "tou-us-east-2026", "us-west": "tou-us-west-2026",
		"sg": "tou-sg-2026",
	}
	seen := map[string]bool{}
	for _, s := range schedules {
		if want[s.Region] != s.ID {
			t.Errorf("schedule for %s has id %q, want %q", s.Region, s.ID, want[s.Region])
		}
		seen[s.Region] = true
		for hour, mult := range s.Hours {
			if !mult.IsPositive() || mult.GreaterThan(decimal.NewFromInt(1)) {
				t.Errorf("%s hour %d multiplier %s outside (0,1] (list price must be upper bound)", s.ID, hour, mult)
			}
		}
		sum := decimal.Zero
		for _, mult := range s.Hours {
			sum = sum.Add(mult)
		}
		avg := sum.Div(decimal.NewFromInt(24))
		if avg.GreaterThan(decimal.NewFromInt(1)) {
			t.Errorf("%s average multiplier %s > 1", s.ID, avg)
		}
	}
	for reg := range want {
		if !seen[reg] {
			t.Errorf("no TOU schedule seeded for region %s", reg)
		}
	}
}
