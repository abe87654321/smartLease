package pricing

import (
	"errors"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/region"
)

func TestDefaultCatalogSeed(t *testing.T) {
	cat, err := NewDefaultCatalog()
	if err != nil {
		t.Fatalf("NewDefaultCatalog: %v", err)
	}

	models := cat.Models()
	if len(models) != 2 {
		t.Fatalf("Models() = %d, want 2: %+v", len(models), models)
	}
	if models[0].Model != "DeepSeek-V4.1-Flash" || models[1].Model != "Qwen3-32B" {
		t.Errorf("Models() = %+v", models)
	}

	recipes, err := cat.Recipes("")
	if err != nil {
		t.Fatalf("Recipes(\"\"): %v", err)
	}
	if len(recipes) != 3 {
		t.Fatalf("Recipes(\"\") = %d, want 3: %+v", len(recipes), recipes)
	}
	for i := 1; i < len(recipes); i++ {
		if recipes[i-1].RecipeID >= recipes[i].RecipeID {
			t.Errorf("Recipes not sorted: %q >= %q", recipes[i-1].RecipeID, recipes[i].RecipeID)
		}
	}
	if recipes[0].RecipeID != "rc-12" || !recipes[0].MemRequiredGB.Equal(decimal.NewFromInt(110)) {
		t.Errorf("rc-12 = %+v", recipes[0])
	}
	// B0-05 (C-4): every recipe pins its engine image and version; the
	// engine field stays the engine family.
	for _, r := range recipes {
		if r.EngineImage != "vllm/vllm-openai" || r.EngineVersion != "0.11.0" || r.Engine != "vllm" {
			t.Errorf("recipe %s engine pin = image %q version %q family %q, want vllm/vllm-openai/0.11.0/vllm",
				r.RecipeID, r.EngineImage, r.EngineVersion, r.Engine)
		}
	}

	benchmarks := cat.Benchmarks()
	if len(benchmarks) != 4 {
		t.Fatalf("Benchmarks() = %d, want 4: %+v", len(benchmarks), benchmarks)
	}
	seenBench := map[string]bool{}
	benchByRecipe := map[string]int{}
	for _, b := range benchmarks {
		if seenBench[b.ID] {
			t.Errorf("duplicate benchmark id %q", b.ID)
		}
		seenBench[b.ID] = true
		benchByRecipe[b.RecipeID]++
		if _, err := cat.NodeClass(b.NodeClass); err != nil {
			t.Errorf("benchmark %s references unknown node class %q: %v", b.ID, b.NodeClass, err)
		}
		recipe, err := cat.Recipe(b.RecipeID)
		if err != nil {
			t.Errorf("benchmark %s references unknown recipe %q: %v", b.ID, b.RecipeID, err)
			continue
		}
		if b.CtxIn != recipe.CtxIn {
			t.Errorf("benchmark %s ctx_in = %d, recipe ctx_in = %d", b.ID, b.CtxIn, recipe.CtxIn)
		}
		if !b.DecodeTokS.IsPositive() || !b.TtftMs.IsPositive() {
			t.Errorf("benchmark %s has non-positive performance figures: %+v", b.ID, b)
		}
		if b.MeasuredAt.IsZero() || b.MeasuredAt.Location() != time.UTC {
			t.Errorf("benchmark %s measured_at = %v, want UTC", b.ID, b.MeasuredAt)
		}
		// B0-05 (C-4): every benchmark pins the recipe's engine version and
		// its measurement method (DESIGN.md §4.5).
		if b.EngineVersion == "" || b.Method == "" {
			t.Errorf("benchmark %s missing engine_version or method: %+v", b.ID, b)
		}
		if b.EngineVersion != recipe.EngineVersion {
			t.Errorf("benchmark %s engine_version %q does not match recipe %q engine_version %q",
				b.ID, b.EngineVersion, recipe.RecipeID, recipe.EngineVersion)
		}
		if b.EngineVersion != "0.11.0" || b.Method != "vllm-bench-serving" {
			t.Errorf("benchmark %s engine pin = %q/%q, want 0.11.0/vllm-bench-serving", b.ID, b.EngineVersion, b.Method)
		}
	}
	// Every seeded recipe must have a measured benchmark: no unmeasured claims.
	for _, r := range recipes {
		if benchByRecipe[r.RecipeID] == 0 {
			t.Errorf("recipe %s has no benchmark", r.RecipeID)
		}
	}

	if b, ok := benchFor(benchmarks, "dgx-spark-128g", "rc-12"); !ok {
		t.Error("missing benchmark for dgx-spark-128g/rc-12")
	} else if !b.DecodeTokS.Equal(decimal.NewFromInt(52)) {
		t.Errorf("dgx-spark-128g/rc-12 decode_tok_s = %s, want 52", b.DecodeTokS)
	}

	// Token-market prices must exist for every seeded region/model and use the
	// region's currency (no cross-currency price rows).
	regions := cat.Regions()
	if len(regions) != 5 {
		t.Fatalf("Regions() = %d, want 5", len(regions))
	}
	entries, err := cat.TokenMarket("")
	if err != nil {
		t.Fatalf("TokenMarket(\"\"): %v", err)
	}
	if len(entries) != len(regions)*len(models) {
		t.Fatalf("TokenMarket(\"\") = %d entries, want %d", len(entries), len(regions)*len(models))
	}
	for i := 1; i < len(entries); i++ {
		prev, cur := entries[i-1], entries[i]
		if prev.Region > cur.Region || (prev.Region == cur.Region && prev.Model >= cur.Model) {
			t.Errorf("TokenMarket not sorted: %+v before %+v", prev, cur)
		}
	}
	for _, reg := range regions {
		got, err := cat.TokenMarket(reg.ID)
		if err != nil {
			t.Fatalf("TokenMarket(%s): %v", reg.ID, err)
		}
		if len(got) != len(models) {
			t.Errorf("TokenMarket(%s) = %d entries, want %d", reg.ID, len(got), len(models))
		}
		for _, e := range got {
			if e.Region != reg.ID {
				t.Errorf("entry %+v leaked into region %s", e, reg.ID)
			}
			for _, amt := range []money.Amount{e.Per1MIn, e.Per1MOut, e.Per1MCache} {
				if err := reg.CheckAmount(amt); err != nil {
					t.Errorf("TokenMarket(%s) %s amount %s: %v", reg.ID, e.Model, amt, err)
				}
			}
		}
	}
}

func benchFor(benchmarks []Benchmark, nodeClass, recipeID string) (Benchmark, bool) {
	for _, b := range benchmarks {
		if b.NodeClass == nodeClass && b.RecipeID == recipeID {
			return b, true
		}
	}
	return Benchmark{}, false
}

func TestCatalogRegionFiltering(t *testing.T) {
	cat, err := NewDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}

	machines, err := cat.Machines("us-west")
	if err != nil {
		t.Fatalf("Machines(us-west): %v", err)
	}
	if len(machines) != 1 || machines[0].NodeClass != "l40s-48g" || machines[0].MemoryGB != 48 ||
		machines[0].Region != "us-west" || machines[0].LocationClass != nodes.LocationSameRegion ||
		machines[0].NodeTrust != nodes.TrustPlatform {
		t.Fatalf("Machines(us-west) = %+v", machines)
	}
	cnGD, err := cat.Machines("cn-gd")
	if err != nil {
		t.Fatalf("Machines(cn-gd): %v", err)
	}
	if len(cnGD) != 2 || cnGD[0].Description == "" || cnGD[1].Description == "" {
		t.Fatalf("Machines(cn-gd) = %+v", cnGD)
	}

	// us-west only offers l40s-48g, which is only benchmarked for rc-20.
	usWestRecipes, err := cat.Recipes("us-west")
	if err != nil {
		t.Fatalf("Recipes(us-west): %v", err)
	}
	if len(usWestRecipes) != 1 || usWestRecipes[0].RecipeID != "rc-20" {
		t.Fatalf("Recipes(us-west) = %+v, want only rc-20", usWestRecipes)
	}
	cnGDRecipes, err := cat.Recipes("cn-gd")
	if err != nil {
		t.Fatalf("Recipes(cn-gd): %v", err)
	}
	if len(cnGDRecipes) != 3 {
		t.Fatalf("Recipes(cn-gd) = %+v, want all 3", cnGDRecipes)
	}

	for _, fn := range []struct {
		name string
		call func(string) error
	}{
		{"Machines", func(r string) error { _, err := cat.Machines(r); return err }},
		{"Recipes", func(r string) error { _, err := cat.Recipes(r); return err }},
		{"TokenMarket", func(r string) error { _, err := cat.TokenMarket(r); return err }},
	} {
		if err := fn.call("zz-nowhere"); !errors.Is(err, region.ErrUnknownRegion) {
			t.Errorf("%s(unknown region) error = %v, want ErrUnknownRegion", fn.name, err)
		}
	}
}

func TestNewCatalogValidation(t *testing.T) {
	regions := region.DefaultRegistry()
	nodeCatalog := nodes.DefaultCatalog()
	validModel := Model{Model: "m1", DisplayName: "Model One", ContextIn: 1000, ContextOut: 100}
	validRecipe := Recipe{
		RecipeID: "rc-1", Model: "m1", Quant: "fp8", Engine: "vllm",
		EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
		CtxIn: 1000, CtxOut: 100,
		WeightsGB: decimal.NewFromInt(8), KVPerTokenGB: decimal.RequireFromString("0.002"),
		MemRequiredGB: decimal.NewFromInt(10),
	}
	validBench := Benchmark{
		ID: "bm-1", NodeClass: "dgx-spark-128g", RecipeID: "rc-1", CtxIn: 1000,
		EngineVersion: "0.11.0", Method: "vllm-bench-serving",
		DecodeTokS: decimal.NewFromInt(10), TtftMs: decimal.NewFromInt(100),
		MeasuredAt: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC),
	}
	validUsage := UsagePrice{
		ID: "usage-test", Region: "cn-gd", Model: "m1",
		Per1MIn: money.MustParse("1.00", "CNY"), Per1MOut: money.MustParse("2.00", "CNY"),
		Per1MCache: money.MustParse("0.10", "CNY"),
		ValidFrom:  time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	}
	tests := []struct {
		name       string
		nodeCat    *nodes.Catalog
		models     []Model
		recipes    []Recipe
		benchmarks []Benchmark
		usage      []UsagePrice
	}{
		{name: "nil node catalog", nodeCat: nil, models: []Model{validModel}},
		{name: "empty model name", models: []Model{{Model: ""}}},
		{name: "duplicate model", models: []Model{validModel, validModel}},
		{
			name:    "recipe unknown model",
			models:  []Model{validModel},
			recipes: []Recipe{{RecipeID: "rc-1", Model: "missing", Quant: "fp8", Engine: "vllm", EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0", CtxIn: 1000, CtxOut: 100, MemRequiredGB: decimal.NewFromInt(10)}},
		},
		{
			name:    "recipe non-positive memory",
			models:  []Model{validModel},
			recipes: []Recipe{{RecipeID: "rc-1", Model: "m1", Quant: "fp8", Engine: "vllm", EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0", CtxIn: 1000, CtxOut: 100, MemRequiredGB: decimal.Zero}},
		},
		{
			name:    "recipe missing engine",
			models:  []Model{validModel},
			recipes: []Recipe{{RecipeID: "rc-1", Model: "m1", Quant: "fp8", CtxIn: 1000, CtxOut: 100, MemRequiredGB: decimal.NewFromInt(10)}},
		},
		{
			name:    "recipe missing engine image",
			models:  []Model{validModel},
			recipes: []Recipe{{RecipeID: "rc-1", Model: "m1", Quant: "fp8", Engine: "vllm", EngineVersion: "0.11.0", CtxIn: 1000, CtxOut: 100, MemRequiredGB: decimal.NewFromInt(10)}},
		},
		{
			name:    "recipe missing engine version",
			models:  []Model{validModel},
			recipes: []Recipe{{RecipeID: "rc-1", Model: "m1", Quant: "fp8", Engine: "vllm", EngineImage: "vllm/vllm-openai", CtxIn: 1000, CtxOut: 100, MemRequiredGB: decimal.NewFromInt(10)}},
		},
		{
			name:    "duplicate recipe",
			models:  []Model{validModel},
			recipes: []Recipe{validRecipe, validRecipe},
		},
		{
			name:       "benchmark unknown node class",
			models:     []Model{validModel},
			recipes:    []Recipe{validRecipe},
			benchmarks: []Benchmark{{ID: "bm-1", NodeClass: "missing", RecipeID: "rc-1", CtxIn: 1000, EngineVersion: "0.11.0", Method: "vllm-bench-serving", DecodeTokS: decimal.NewFromInt(10), TtftMs: decimal.NewFromInt(100), MeasuredAt: validBench.MeasuredAt}},
		},
		{
			name:       "benchmark unknown recipe",
			models:     []Model{validModel},
			recipes:    []Recipe{validRecipe},
			benchmarks: []Benchmark{{ID: "bm-1", NodeClass: "dgx-spark-128g", RecipeID: "missing", CtxIn: 1000, EngineVersion: "0.11.0", Method: "vllm-bench-serving", DecodeTokS: decimal.NewFromInt(10), TtftMs: decimal.NewFromInt(100), MeasuredAt: validBench.MeasuredAt}},
		},
		{
			name:       "benchmark duplicate id",
			models:     []Model{validModel},
			recipes:    []Recipe{validRecipe},
			benchmarks: []Benchmark{validBench, validBench},
		},
		{
			name:       "benchmark ctx mismatch",
			models:     []Model{validModel},
			recipes:    []Recipe{validRecipe},
			benchmarks: []Benchmark{{ID: "bm-1", NodeClass: "dgx-spark-128g", RecipeID: "rc-1", CtxIn: 999, EngineVersion: "0.11.0", Method: "vllm-bench-serving", DecodeTokS: decimal.NewFromInt(10), TtftMs: decimal.NewFromInt(100), MeasuredAt: validBench.MeasuredAt}},
		},
		{
			name:       "benchmark missing method",
			models:     []Model{validModel},
			recipes:    []Recipe{validRecipe},
			benchmarks: []Benchmark{{ID: "bm-1", NodeClass: "dgx-spark-128g", RecipeID: "rc-1", CtxIn: 1000, EngineVersion: "0.11.0", DecodeTokS: decimal.NewFromInt(10), TtftMs: decimal.NewFromInt(100), MeasuredAt: validBench.MeasuredAt}},
		},
		{
			name:       "benchmark missing engine version",
			models:     []Model{validModel},
			recipes:    []Recipe{validRecipe},
			benchmarks: []Benchmark{{ID: "bm-1", NodeClass: "dgx-spark-128g", RecipeID: "rc-1", CtxIn: 1000, Method: "vllm-bench-serving", DecodeTokS: decimal.NewFromInt(10), TtftMs: decimal.NewFromInt(100), MeasuredAt: validBench.MeasuredAt}},
		},
		{
			name:       "benchmark engine version mismatch",
			models:     []Model{validModel},
			recipes:    []Recipe{validRecipe},
			benchmarks: []Benchmark{{ID: "bm-1", NodeClass: "dgx-spark-128g", RecipeID: "rc-1", CtxIn: 1000, EngineVersion: "0.10.0", Method: "vllm-bench-serving", DecodeTokS: decimal.NewFromInt(10), TtftMs: decimal.NewFromInt(100), MeasuredAt: validBench.MeasuredAt}},
		},
		{
			name:       "benchmark non-positive decode",
			models:     []Model{validModel},
			recipes:    []Recipe{validRecipe},
			benchmarks: []Benchmark{{ID: "bm-1", NodeClass: "dgx-spark-128g", RecipeID: "rc-1", CtxIn: 1000, EngineVersion: "0.11.0", Method: "vllm-bench-serving", DecodeTokS: decimal.Zero, TtftMs: decimal.NewFromInt(100), MeasuredAt: validBench.MeasuredAt}},
		},
		{
			name:       "benchmark missing measured_at",
			models:     []Model{validModel},
			recipes:    []Recipe{validRecipe},
			benchmarks: []Benchmark{{ID: "bm-1", NodeClass: "dgx-spark-128g", RecipeID: "rc-1", CtxIn: 1000, EngineVersion: "0.11.0", Method: "vllm-bench-serving", DecodeTokS: decimal.NewFromInt(10), TtftMs: decimal.NewFromInt(100)}},
		},
		{
			name:   "usage unknown region",
			models: []Model{validModel},
			usage: []UsagePrice{{
				ID: "usage-test", Region: "zz-nowhere", Model: "m1",
				Per1MIn: money.MustParse("1.00", "CNY"), Per1MOut: money.MustParse("2.00", "CNY"),
				Per1MCache: money.MustParse("0.10", "CNY"), ValidFrom: validUsage.ValidFrom,
			}},
		},
		{
			name:   "usage unknown model",
			models: []Model{validModel},
			usage:  []UsagePrice{{ID: "usage-test", Region: "cn-gd", Model: "missing", Per1MIn: validUsage.Per1MIn, Per1MOut: validUsage.Per1MOut, Per1MCache: validUsage.Per1MCache, ValidFrom: validUsage.ValidFrom}},
		},
		{
			name:   "usage currency mismatch",
			models: []Model{validModel},
			usage: []UsagePrice{{
				ID: "usage-test", Region: "cn-gd", Model: "m1",
				Per1MIn: money.MustParse("1.00", "USD"), Per1MOut: validUsage.Per1MOut, Per1MCache: validUsage.Per1MCache, ValidFrom: validUsage.ValidFrom,
			}},
		},
		{
			name:   "usage negative price",
			models: []Model{validModel},
			usage: []UsagePrice{{
				ID: "usage-test", Region: "cn-gd", Model: "m1",
				Per1MIn: money.MustParse("-1.00", "CNY"), Per1MOut: validUsage.Per1MOut, Per1MCache: validUsage.Per1MCache, ValidFrom: validUsage.ValidFrom,
			}},
		},
		{
			name:   "usage duplicate region and model",
			models: []Model{validModel},
			usage:  []UsagePrice{validUsage, validUsage},
		},
		{
			name:   "usage missing valid_from",
			models: []Model{validModel},
			usage:  []UsagePrice{{ID: "usage-test", Region: "cn-gd", Model: "m1", Per1MIn: validUsage.Per1MIn, Per1MOut: validUsage.Per1MOut, Per1MCache: validUsage.Per1MCache}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nodeCat := tt.nodeCat
			if nodeCat == nil && tt.name != "nil node catalog" {
				nodeCat = nodeCatalog
			}
			if _, err := NewCatalog(regions, nodeCat, tt.models, tt.recipes, tt.benchmarks, tt.usage, nil, nil); err == nil {
				t.Fatal("NewCatalog succeeded, want validation error")
			}
		})
	}

	cat, err := NewCatalog(regions, nodeCatalog, []Model{validModel}, []Recipe{validRecipe}, []Benchmark{validBench}, []UsagePrice{validUsage}, nil, nil)
	if err != nil {
		t.Fatalf("NewCatalog(valid): %v", err)
	}
	if got, err := cat.Recipe("rc-1"); err != nil || got.Model != "m1" {
		t.Fatalf("Recipe(rc-1) = %+v, %v", got, err)
	}
	if _, err := cat.Recipe("missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Recipe(missing) error = %v, want ErrNotFound", err)
	}
	if _, err := cat.Benchmark("bm-1"); err != nil {
		t.Fatalf("Benchmark(bm-1): %v", err)
	}
	if _, err := cat.Benchmark("missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Benchmark(missing) error = %v, want ErrNotFound", err)
	}
}
