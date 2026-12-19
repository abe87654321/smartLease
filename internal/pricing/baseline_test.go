package pricing

import (
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/region"
)

func TestDefaultCatalogBaselinePrices(t *testing.T) {
	cat, err := NewDefaultCatalog()
	if err != nil {
		t.Fatalf("NewDefaultCatalog: %v", err)
	}
	regions := cat.Regions()
	models := cat.Models()
	for _, reg := range regions {
		for _, m := range models {
			bp, ok := cat.BaselinePrice(reg.ID, m.Model)
			if !ok {
				t.Fatalf("BaselinePrice(%s, %s) missing", reg.ID, m.Model)
			}
			if bp.Region != reg.ID || bp.Model != m.Model {
				t.Errorf("BaselinePrice(%s, %s) = %+v", reg.ID, m.Model, bp)
			}
			if bp.Per1MIn.Currency() != reg.Currency || bp.Per1MOut.Currency() != reg.Currency || bp.Per1MCache.Currency() != reg.Currency {
				t.Errorf("BaselinePrice(%s, %s) currency mismatch: %+v", reg.ID, m.Model, bp)
			}
			if !bp.Per1MIn.IsPositive() || !bp.Per1MOut.IsPositive() || !bp.Per1MCache.IsPositive() {
				t.Errorf("BaselinePrice(%s, %s) has non-positive prices: %+v", reg.ID, m.Model, bp)
			}
			if bp.Source == "" {
				t.Errorf("BaselinePrice(%s, %s) missing source", reg.ID, m.Model)
			}
			asOf, err := time.Parse("2006-01-02", bp.AsOf)
			if err != nil || asOf.IsZero() {
				t.Errorf("BaselinePrice(%s, %s) bad as_of %q: %v", reg.ID, m.Model, bp.AsOf, err)
			}
		}
	}
	if _, ok := cat.BaselinePrice("cn-gd", "no-such-model"); ok {
		t.Error("BaselinePrice returned ok for unknown model")
	}
	if _, ok := cat.BaselinePrice("zz-nowhere", "DeepSeek-V4.1-Flash"); ok {
		t.Error("BaselinePrice returned ok for unknown region")
	}
	var nilCat *Catalog
	if _, ok := nilCat.BaselinePrice("cn-gd", "DeepSeek-V4.1-Flash"); ok {
		t.Error("nil catalog BaselinePrice returned ok")
	}
}

// Catalogs without any seeded baseline regions must still build; unmatched
// baseline seed entries are simply omitted.
func TestBaselineSeedsToleratesCustomCatalog(t *testing.T) {
	regions, err := region.NewRegistry(region.Region{
		ID: "eu-test", Currency: "EUR", Timezone: "UTC", Jurisdiction: "DE", Enabled: true,
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	cat, err := NewCatalog(regions, nodes.DefaultCatalog(), SeedModels(), SeedRecipes(), SeedBenchmarks(), nil, nil, nil)
	if err != nil {
		t.Fatalf("NewCatalog: %v", err)
	}
	if bp, ok := cat.BaselinePrice("eu-test", "DeepSeek-V4.1-Flash"); ok {
		t.Fatalf("BaselinePrice on custom catalog = %+v, want absent", bp)
	}
}
