package pricing_test

import (
	"errors"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
)

func TestUsagePriceByIDPinsContractPrice(t *testing.T) {
	cat, err := pricing.NewDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	price, err := cat.UsagePriceByID("usage-cn-gd-dsv41f-2026-12")
	if err != nil {
		t.Fatalf("UsagePriceByID: %v", err)
	}
	if price.Region != "cn-gd" || price.Model != "DeepSeek-V4.1-Flash" ||
		price.Per1MIn.ValueString() != "2.00" || price.Per1MOut.ValueString() != "8.00" ||
		price.Per1MCache.ValueString() != "0.50" {
		t.Fatalf("usage price = %+v", price)
	}
	if !price.ValidFrom.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("valid_from = %v", price.ValidFrom)
	}
	if _, err := cat.UsagePriceByID("usage-missing"); !errors.Is(err, pricing.ErrInvalidQuote) {
		t.Fatalf("unknown id error = %v", err)
	}
	if _, err := (*pricing.Catalog)(nil).UsagePriceByID("usage-cn-gd-dsv41f-2026-12"); !errors.Is(err, pricing.ErrInvalidQuote) {
		t.Fatalf("nil catalog error = %v", err)
	}

	// A pinned usage price for another region/model is still returned by ID;
	// billing cross-checks it against the signed contract/lease.
	cat2, err := pricing.NewCatalog(region.DefaultRegistry(), nodes.DefaultCatalog(),
		pricing.SeedModels(), pricing.SeedRecipes(), pricing.SeedBenchmarks(),
		[]pricing.UsagePrice{{
			ID: "usage-custom", Region: "us-east", Model: "Qwen3-32B",
			Per1MIn: money.MustParse("0.10", "USD"), Per1MOut: money.MustParse("0.20", "USD"),
			Per1MCache: money.MustParse("0.05", "USD"),
			ValidFrom:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.FixedZone("EST", -5*3600)),
		}}, pricing.SeedTOUSchedules(), pricing.SeedListRates())
	if err != nil {
		t.Fatal(err)
	}
	custom, err := cat2.UsagePriceByID("usage-custom")
	if err != nil {
		t.Fatal(err)
	}
	if !custom.ValidFrom.Equal(time.Date(2026, 12, 1, 5, 0, 0, 0, time.UTC)) {
		t.Fatalf("usage valid_from not normalized to UTC: %v", custom.ValidFrom)
	}
}
