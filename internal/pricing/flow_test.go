package pricing

import (
	"errors"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/region"
)

func TestValidateFlowWorkload(t *testing.T) {
	cat := DefaultCatalog()

	// Happy path: recipe defaults, benchmark cited for the first offered
	// node class in catalog order (dgx-spark-128g in cn-gd).
	wl, err := cat.ValidateFlowWorkload("cn-gd", "rc-12", "", 0, 0)
	if err != nil {
		t.Fatalf("ValidateFlowWorkload: %v", err)
	}
	if wl.Model != "DeepSeek-V4.1-Flash" || wl.Quant != "fp8" || wl.Engine != "vllm" ||
		wl.RecipeID != "rc-12" || wl.EngineImage != "vllm/vllm-openai" || wl.EngineVersion != "0.11.0" ||
		wl.CtxIn != 300000 || wl.CtxOut != 32768 || wl.BenchmarkID != "bm-2026-12-dgxspark-dsv41f-fp8" {
		t.Fatalf("workload = %+v", wl)
	}
	// Explicit model matching the recipe is accepted.
	if _, err := cat.ValidateFlowWorkload("cn-gd", "rc-12", "DeepSeek-V4.1-Flash", 0, 0); err != nil {
		t.Fatalf("matching model rejected: %v", err)
	}
	// A smaller context window is allowed (defaults only lower it, never raise it).
	wl, err = cat.ValidateFlowWorkload("cn-gd", "rc-12", "", 100000, 4096)
	if err != nil {
		t.Fatalf("reduced ctx rejected: %v", err)
	}
	if wl.CtxIn != 100000 || wl.CtxOut != 4096 {
		t.Fatalf("ctx = %d/%d, want 100000/4096", wl.CtxIn, wl.CtxOut)
	}

	cases := []struct {
		name    string
		region  string
		recipe  string
		model   string
		ctxIn   int
		ctxOut  int
		wantErr error
	}{
		{"unknown region", "zz-unknown", "rc-12", "", 0, 0, region.ErrUnknownRegion},
		{"unknown recipe", "cn-gd", "rc-nope", "", 0, 0, ErrInvalidQuote},
		{"model mismatch", "cn-gd", "rc-12", "Qwen3-32B", 0, 0, ErrInvalidQuote},
		{"ctx_in over recipe", "cn-gd", "rc-12", "", 400000, 0, ErrWorkloadDoesNotFit},
		{"ctx_out over recipe", "cn-gd", "rc-12", "", 0, 65536, ErrWorkloadDoesNotFit},
		// us-west offers l40s-48g only, which has no rc-12 benchmark:
		// no performance claim without a benchmark.
		{"no benchmark in region", "us-west", "rc-12", "", 0, 0, ErrNoBenchmark},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := cat.ValidateFlowWorkload(tc.region, tc.recipe, tc.model, tc.ctxIn, tc.ctxOut)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("error = %v, want %v", err, tc.wantErr)
			}
		})
	}

	// Fit failure carries remediation options.
	if _, err := cat.ValidateFlowWorkload("cn-gd", "rc-12", "", 400000, 0); err != nil {
		var fitErr *FitError
		if !errors.As(err, &fitErr) || fitErr.RemediationOptions[0] != "reduce ctx_in to <= 300000" {
			t.Fatalf("fit error = %#v, want ctx_in remediation", err)
		}
	}
	// Nil catalog fails closed.
	if _, err := (*Catalog)(nil).ValidateFlowWorkload("cn-gd", "rc-12", "", 0, 0); !errors.Is(err, ErrNotFound) {
		t.Fatalf("nil catalog error = %v, want ErrNotFound", err)
	}
}

func TestFlowUsagePriceRef(t *testing.T) {
	cat := DefaultCatalog()
	seed := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

	ref, err := cat.FlowUsagePriceRef("cn-gd", "DeepSeek-V4.1-Flash", seed.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("FlowUsagePriceRef: %v", err)
	}
	if ref != "usage-cn-gd-dsv41f-2026-12" {
		t.Fatalf("ref = %q", ref)
	}
	// Seed prices are valid from 2026-12-01; a clock before that fails closed.
	if _, err := cat.FlowUsagePriceRef("cn-gd", "DeepSeek-V4.1-Flash", seed.Add(-time.Hour)); !errors.Is(err, ErrInvalidQuote) {
		t.Fatalf("pre-valid_from error = %v, want ErrInvalidQuote", err)
	}
	// Unknown model in a known region.
	if _, err := cat.FlowUsagePriceRef("cn-gd", "Nope-1", time.Now()); !errors.Is(err, ErrInvalidQuote) {
		t.Fatalf("unknown model error = %v, want ErrInvalidQuote", err)
	}
	// Unknown region.
	if _, err := cat.FlowUsagePriceRef("zz-nowhere", "DeepSeek-V4.1-Flash", time.Now()); !errors.Is(err, region.ErrUnknownRegion) {
		t.Fatalf("unknown region error = %v, want ErrUnknownRegion", err)
	}
	// Nil catalog fails closed.
	if _, err := (*Catalog)(nil).FlowUsagePriceRef("cn-gd", "DeepSeek-V4.1-Flash", time.Now()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("nil catalog error = %v, want ErrNotFound", err)
	}
}
