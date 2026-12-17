// Package pricing owns the pricing and catalog seed data (models, deployment
// recipes, benchmarks, usage prices) and, in later tasks, time-of-use
// schedules and the quote engine. Money and prices are exact decimals; this
// package never uses binary floating point (SI-1).
package pricing

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/region"
)

var (
	// ErrInvalidModel is returned for a malformed model definition.
	ErrInvalidModel = errors.New("invalid model")
	// ErrInvalidRecipe is returned for a malformed recipe definition.
	ErrInvalidRecipe = errors.New("invalid recipe")
	// ErrInvalidBenchmark is returned for a malformed benchmark definition.
	ErrInvalidBenchmark = errors.New("invalid benchmark")
	// ErrInvalidUsagePrice is returned for a malformed usage price.
	ErrInvalidUsagePrice = errors.New("invalid usage price")
	// ErrInvalidCatalog is returned when the catalog cannot be built.
	ErrInvalidCatalog = errors.New("invalid catalog")
	// ErrNotFound is returned when a catalog lookup misses.
	ErrNotFound = errors.New("not found")
)

var idPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// Model describes a deployable model.
type Model struct {
	Model       string
	DisplayName string
	ContextIn   int
	ContextOut  int
	Description string
}

// Validate checks the model definition.
func (m Model) Validate() error {
	if m.Model == "" {
		return fmt.Errorf("%w: model name is required", ErrInvalidModel)
	}
	if m.ContextIn < 0 || m.ContextOut < 0 {
		return fmt.Errorf("%w: %q context must not be negative", ErrInvalidModel, m.Model)
	}
	return nil
}

// Recipe is a deployment recipe: model + quant + engine + parameters.
type Recipe struct {
	RecipeID      string
	Model         string
	Quant         string
	Engine        string
	CtxIn         int
	CtxOut        int
	MemRequiredGB decimal.Decimal
}

// Validate checks the recipe fields.
func (r Recipe) Validate() error {
	if !idPattern.MatchString(r.RecipeID) {
		return fmt.Errorf("%w: bad recipe_id %q", ErrInvalidRecipe, r.RecipeID)
	}
	if r.Model == "" || r.Quant == "" || r.Engine == "" {
		return fmt.Errorf("%w: %q requires model, quant and engine", ErrInvalidRecipe, r.RecipeID)
	}
	if r.CtxIn <= 0 || r.CtxOut <= 0 {
		return fmt.Errorf("%w: %q context must be positive", ErrInvalidRecipe, r.RecipeID)
	}
	if !r.MemRequiredGB.IsPositive() {
		return fmt.Errorf("%w: %q mem_required_gb must be positive", ErrInvalidRecipe, r.RecipeID)
	}
	return nil
}

// Benchmark is a measured performance result for a node class, recipe and
// context length. Every performance figure a quote reports must cite one.
type Benchmark struct {
	ID         string
	NodeClass  string
	RecipeID   string
	CtxIn      int
	DecodeTokS decimal.Decimal
	TtftMs     decimal.Decimal
	MeasuredAt time.Time
}

// Validate checks the benchmark fields independent of catalog references.
func (b Benchmark) Validate() error {
	if !idPattern.MatchString(b.ID) {
		return fmt.Errorf("%w: bad benchmark_id %q", ErrInvalidBenchmark, b.ID)
	}
	if b.NodeClass == "" || b.RecipeID == "" {
		return fmt.Errorf("%w: %q requires node_class and recipe_id", ErrInvalidBenchmark, b.ID)
	}
	if b.CtxIn <= 0 {
		return fmt.Errorf("%w: %q ctx_in must be positive", ErrInvalidBenchmark, b.ID)
	}
	if !b.DecodeTokS.IsPositive() || !b.TtftMs.IsPositive() {
		return fmt.Errorf("%w: %q performance figures must be positive", ErrInvalidBenchmark, b.ID)
	}
	if b.MeasuredAt.IsZero() {
		return fmt.Errorf("%w: %q measured_at is required", ErrInvalidBenchmark, b.ID)
	}
	return nil
}

// UsagePrice is a versioned per-1M-token price for one region and model.
// Currency must match the region's currency.
type UsagePrice struct {
	ID         string
	Region     string
	Model      string
	Per1MIn    money.Amount
	Per1MOut   money.Amount
	Per1MCache money.Amount
	ValidFrom  time.Time
}

// MachineView joins a machine offering with its node-class memory.
type MachineView struct {
	NodeClass     string
	Region        string
	LocationClass nodes.LocationClass
	NodeTrust     nodes.Trust
	MemoryGB      int
	Description   string
}

// Catalog is an immutable lookup table of catalog seed data.
type Catalog struct {
	regions     *region.Registry
	nodeCatalog *nodes.Catalog
	models      map[string]Model
	recipes     map[string]Recipe
	benchmarks  map[string]Benchmark
	usage       []UsagePrice
}

// SeedModels returns the illustrative development seed of models.
func SeedModels() []Model {
	return []Model{
		{
			Model:       "DeepSeek-V4.1-Flash",
			DisplayName: "DeepSeek V4.1 Flash",
			ContextIn:   300000,
			ContextOut:  32768,
			Description: "Reasoning and coding model (workload from DESIGN.md §4.1)",
		},
		{
			Model:       "Qwen3-32B",
			DisplayName: "Qwen3 32B",
			ContextIn:   131072,
			ContextOut:  8192,
			Description: "Compact open-weight model",
		},
	}
}

// SeedRecipes returns the illustrative development seed of deployment recipes.
func SeedRecipes() []Recipe {
	return []Recipe{
		{
			RecipeID:      "rc-12",
			Model:         "DeepSeek-V4.1-Flash",
			Quant:         "fp8",
			Engine:        "vllm",
			CtxIn:         300000,
			CtxOut:        32768,
			MemRequiredGB: decimal.NewFromInt(110),
		},
		{
			RecipeID:      "rc-13",
			Model:         "DeepSeek-V4.1-Flash",
			Quant:         "int4",
			Engine:        "vllm",
			CtxIn:         300000,
			CtxOut:        32768,
			MemRequiredGB: decimal.NewFromInt(68),
		},
		{
			RecipeID:      "rc-20",
			Model:         "Qwen3-32B",
			Quant:         "fp8",
			Engine:        "vllm",
			CtxIn:         32768,
			CtxOut:        8192,
			MemRequiredGB: decimal.NewFromInt(40),
		},
	}
}

// SeedBenchmarks returns the illustrative development seed of measured
// benchmarks. Every seeded recipe has at least one benchmark.
func SeedBenchmarks() []Benchmark {
	measuredAt := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	return []Benchmark{
		{
			ID:         "bm-2026-12-dgxspark-dsv41f-fp8",
			NodeClass:  "dgx-spark-128g",
			RecipeID:   "rc-12",
			CtxIn:      300000,
			DecodeTokS: decimal.NewFromInt(52),
			TtftMs:     decimal.NewFromInt(1500),
			MeasuredAt: measuredAt,
		},
		{
			ID:         "bm-2026-12-dgxspark-dsv41f-int4",
			NodeClass:  "dgx-spark-128g",
			RecipeID:   "rc-13",
			CtxIn:      300000,
			DecodeTokS: decimal.NewFromInt(61),
			TtftMs:     decimal.NewFromInt(1350),
			MeasuredAt: measuredAt,
		},
		{
			ID:         "bm-2026-12-dgxspark-qwen3-32b-fp8",
			NodeClass:  "dgx-spark-128g",
			RecipeID:   "rc-20",
			CtxIn:      32768,
			DecodeTokS: decimal.NewFromInt(78),
			TtftMs:     decimal.NewFromInt(600),
			MeasuredAt: measuredAt,
		},
		{
			ID:         "bm-2026-12-l40s-qwen3-32b-fp8",
			NodeClass:  "l40s-48g",
			RecipeID:   "rc-20",
			CtxIn:      32768,
			DecodeTokS: decimal.NewFromInt(64),
			TtftMs:     decimal.NewFromInt(700),
			MeasuredAt: measuredAt,
		},
	}
}

// SeedUsagePrices returns the illustrative development seed of per-1M-token
// usage prices. These are placeholders (not launch pricing) until the owner
// confirms regional price schedules (IMPLEMENTATION.md §12.3).
func SeedUsagePrices() []UsagePrice {
	regions := []struct {
		id       string
		currency string
	}{
		{"cn-gd", "CNY"},
		{"cn-bj", "CNY"},
		{"us-east", "USD"},
		{"us-west", "USD"},
		{"sg", "SGD"},
	}
	prices := map[string]struct{ in, out, cache string }{
		"DeepSeek-V4.1-Flash": {"2.00", "8.00", "0.50"},
		"Qwen3-32B":           {"0.50", "1.50", "0.10"},
	}
	// Per-region multipliers keep the seed plausibly local; values are
	// illustrative only.
	regionScale := map[string]string{
		"cn-gd": "1.00", "cn-bj": "1.00", "us-east": "0.15", "us-west": "0.15", "sg": "0.20",
	}
	validFrom := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var out []UsagePrice
	modelSlugs := map[string]string{
		"DeepSeek-V4.1-Flash": "dsv41f",
		"Qwen3-32B":           "qwen3-32b",
	}
	for _, reg := range regions {
		scale := decimal.RequireFromString(regionScale[reg.id])
		for _, model := range []string{"DeepSeek-V4.1-Flash", "Qwen3-32B"} {
			p := prices[model]
			parse := func(s string) money.Amount {
				d := decimal.RequireFromString(s).Mul(scale)
				amt, err := money.FromDecimal(d, money.Currency(reg.currency))
				if err != nil {
					panic(err)
				}
				return amt
			}
			out = append(out, UsagePrice{
				ID:         "usage-" + reg.id + "-" + modelSlugs[model] + "-2026-12",
				Region:     reg.id,
				Model:      model,
				Per1MIn:    parse(p.in),
				Per1MOut:   parse(p.out),
				Per1MCache: parse(p.cache),
				ValidFrom:  validFrom,
			})
		}
	}
	return out
}

// NewCatalog validates the catalog seed data against the region registry and
// node catalog (defaults when nil) and cross-checks all references.
func NewCatalog(regions *region.Registry, nodeCatalog *nodes.Catalog, models []Model, recipes []Recipe, benchmarks []Benchmark, usage []UsagePrice) (*Catalog, error) {
	if regions == nil {
		regions = region.DefaultRegistry()
	}
	if nodeCatalog == nil {
		return nil, fmt.Errorf("%w: node catalog is required", ErrInvalidCatalog)
	}

	modelByID := make(map[string]Model, len(models))
	for _, m := range models {
		if err := m.Validate(); err != nil {
			return nil, err
		}
		if _, exists := modelByID[m.Model]; exists {
			return nil, fmt.Errorf("%w: duplicate model %q", ErrInvalidModel, m.Model)
		}
		modelByID[m.Model] = m
	}

	recipeByID := make(map[string]Recipe, len(recipes))
	for _, r := range recipes {
		if err := r.Validate(); err != nil {
			return nil, err
		}
		if _, exists := recipeByID[r.RecipeID]; exists {
			return nil, fmt.Errorf("%w: duplicate recipe %q", ErrInvalidRecipe, r.RecipeID)
		}
		if _, ok := modelByID[r.Model]; !ok {
			return nil, fmt.Errorf("%w: recipe %q references unknown model %q", ErrInvalidRecipe, r.RecipeID, r.Model)
		}
		recipeByID[r.RecipeID] = r
	}

	benchByID := make(map[string]Benchmark, len(benchmarks))
	benchKey := make(map[string]struct{}, len(benchmarks))
	for _, b := range benchmarks {
		if err := b.Validate(); err != nil {
			return nil, err
		}
		if _, exists := benchByID[b.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate benchmark_id %q", ErrInvalidBenchmark, b.ID)
		}
		if _, err := nodeCatalog.NodeClass(b.NodeClass); err != nil {
			return nil, fmt.Errorf("%w: benchmark %q references unknown node class %q", ErrInvalidBenchmark, b.ID, b.NodeClass)
		}
		recipe, ok := recipeByID[b.RecipeID]
		if !ok {
			return nil, fmt.Errorf("%w: benchmark %q references unknown recipe %q", ErrInvalidBenchmark, b.ID, b.RecipeID)
		}
		if b.CtxIn != recipe.CtxIn {
			return nil, fmt.Errorf("%w: benchmark %q ctx_in %d does not match recipe %q ctx_in %d", ErrInvalidBenchmark, b.ID, b.CtxIn, recipe.RecipeID, recipe.CtxIn)
		}
		key := b.NodeClass + "\x00" + b.RecipeID + "\x00" + fmt.Sprint(b.CtxIn)
		if _, dup := benchKey[key]; dup {
			return nil, fmt.Errorf("%w: duplicate benchmark for %s/%s at ctx %d", ErrInvalidBenchmark, b.NodeClass, b.RecipeID, b.CtxIn)
		}
		benchKey[key] = struct{}{}
		b.MeasuredAt = b.MeasuredAt.UTC()
		benchByID[b.ID] = b
	}

	usageSeenID := make(map[string]struct{}, len(usage))
	usageSeenRegionModel := make(map[string]struct{}, len(usage))
	for _, u := range usage {
		if !idPattern.MatchString(u.ID) {
			return nil, fmt.Errorf("%w: bad id %q", ErrInvalidUsagePrice, u.ID)
		}
		reg, err := regions.Get(u.Region)
		if err != nil {
			return nil, fmt.Errorf("%w: %q: %v", ErrInvalidUsagePrice, u.ID, err)
		}
		if _, ok := modelByID[u.Model]; !ok {
			return nil, fmt.Errorf("%w: %q references unknown model %q", ErrInvalidUsagePrice, u.ID, u.Model)
		}
		for _, amt := range []money.Amount{u.Per1MIn, u.Per1MOut, u.Per1MCache} {
			if err := reg.CheckAmount(amt); err != nil {
				return nil, fmt.Errorf("%w: %q: %v", ErrInvalidUsagePrice, u.ID, err)
			}
			if amt.IsNegative() {
				return nil, fmt.Errorf("%w: %q prices must not be negative", ErrInvalidUsagePrice, u.ID)
			}
		}
		if u.ValidFrom.IsZero() {
			return nil, fmt.Errorf("%w: %q valid_from is required", ErrInvalidUsagePrice, u.ID)
		}
		if _, dup := usageSeenID[u.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate id %q", ErrInvalidUsagePrice, u.ID)
		}
		usageSeenID[u.ID] = struct{}{}
		key := u.Region + "\x00" + u.Model
		if _, dup := usageSeenRegionModel[key]; dup {
			return nil, fmt.Errorf("%w: duplicate usage price for %s/%s", ErrInvalidUsagePrice, u.Region, u.Model)
		}
		usageSeenRegionModel[key] = struct{}{}
	}
	sortedUsage := append([]UsagePrice(nil), usage...)
	sort.Slice(sortedUsage, func(i, j int) bool {
		if sortedUsage[i].Region != sortedUsage[j].Region {
			return sortedUsage[i].Region < sortedUsage[j].Region
		}
		return sortedUsage[i].Model < sortedUsage[j].Model
	})

	return &Catalog{
		regions:     regions,
		nodeCatalog: nodeCatalog,
		models:      modelByID,
		recipes:     recipeByID,
		benchmarks:  benchByID,
		usage:       sortedUsage,
	}, nil
}

// NewDefaultCatalog builds the catalog from the built-in seed data.
func NewDefaultCatalog() (*Catalog, error) {
	return NewCatalog(region.DefaultRegistry(), nodes.DefaultCatalog(), SeedModels(), SeedRecipes(), SeedBenchmarks(), SeedUsagePrices())
}

// DefaultCatalog builds the seed catalog and panics if the seed is invalid.
func DefaultCatalog() *Catalog {
	cat, err := NewDefaultCatalog()
	if err != nil {
		panic(fmt.Sprintf("invalid default pricing catalog: %v", err))
	}
	return cat
}

// Regions returns all registered regions (catalog seed is validated against
// them).
func (c *Catalog) Regions() []region.Region {
	if c == nil {
		return nil
	}
	return c.regions.All()
}

// Models returns all models sorted by model name.
func (c *Catalog) Models() []Model {
	if c == nil {
		return nil
	}
	out := make([]Model, 0, len(c.models))
	for _, m := range c.models {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Model < out[j].Model })
	return out
}

// Machines returns machine offerings joined with node-class memory. An empty
// regionID returns all regions.
func (c *Catalog) Machines(regionID string) ([]MachineView, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: pricing catalog is nil", ErrNotFound)
	}
	if regionID != "" {
		if _, err := c.regions.Get(regionID); err != nil {
			return nil, err
		}
	}
	machines := c.nodeCatalog.Machines(regionID)
	out := make([]MachineView, 0, len(machines))
	for _, m := range machines {
		nc, err := c.nodeCatalog.NodeClass(m.NodeClass)
		if err != nil {
			return nil, err
		}
		desc := m.Description
		if desc == "" {
			desc = nc.Description
		}
		out = append(out, MachineView{
			NodeClass:     m.NodeClass,
			Region:        m.Region,
			LocationClass: m.LocationClass,
			NodeTrust:     m.NodeTrust,
			MemoryGB:      nc.MemoryGB,
			Description:   desc,
		})
	}
	return out, nil
}

// NodeClass looks up a node class known to the node catalog.
func (c *Catalog) NodeClass(id string) (nodes.NodeClass, error) {
	if c == nil {
		return nodes.NodeClass{}, fmt.Errorf("%w: node class %q", ErrNotFound, id)
	}
	return c.nodeCatalog.NodeClass(id)
}

// Recipes returns recipes sorted by recipe_id. With a non-empty regionID it
// returns only recipes benchmarked on a node class offered in that region.
func (c *Catalog) Recipes(regionID string) ([]Recipe, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: pricing catalog is nil", ErrNotFound)
	}
	if regionID != "" {
		if _, err := c.regions.Get(regionID); err != nil {
			return nil, err
		}
	}
	allowed := make(map[string]struct{}, len(c.recipes))
	if regionID == "" {
		for id := range c.recipes {
			allowed[id] = struct{}{}
		}
	} else {
		offered := make(map[string]struct{})
		for _, m := range c.nodeCatalog.Machines(regionID) {
			offered[m.NodeClass] = struct{}{}
		}
		for _, b := range c.benchmarks {
			if _, ok := offered[b.NodeClass]; ok {
				allowed[b.RecipeID] = struct{}{}
			}
		}
	}
	out := make([]Recipe, 0, len(allowed))
	for id := range allowed {
		if r, ok := c.recipes[id]; ok {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RecipeID < out[j].RecipeID })
	return out, nil
}

// Recipe looks up a recipe by ID.
func (c *Catalog) Recipe(id string) (Recipe, error) {
	if c == nil {
		return Recipe{}, fmt.Errorf("%w: recipe %q", ErrNotFound, id)
	}
	r, ok := c.recipes[id]
	if !ok {
		return Recipe{}, fmt.Errorf("%w: recipe %q", ErrNotFound, id)
	}
	return r, nil
}

// Benchmarks returns all measured benchmarks sorted by benchmark_id.
func (c *Catalog) Benchmarks() []Benchmark {
	if c == nil {
		return nil
	}
	out := make([]Benchmark, 0, len(c.benchmarks))
	for _, b := range c.benchmarks {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Benchmark looks up a benchmark by ID.
func (c *Catalog) Benchmark(id string) (Benchmark, error) {
	if c == nil {
		return Benchmark{}, fmt.Errorf("%w: benchmark %q", ErrNotFound, id)
	}
	b, ok := c.benchmarks[id]
	if !ok {
		return Benchmark{}, fmt.Errorf("%w: benchmark %q", ErrNotFound, id)
	}
	return b, nil
}

// TokenMarket returns usage prices sorted by region then model. With a
// non-empty regionID it returns only that region's prices.
func (c *Catalog) TokenMarket(regionID string) ([]UsagePrice, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: pricing catalog is nil", ErrNotFound)
	}
	if regionID != "" {
		if _, err := c.regions.Get(regionID); err != nil {
			return nil, err
		}
	}
	out := make([]UsagePrice, 0, len(c.usage))
	for _, u := range c.usage {
		if regionID != "" && u.Region != regionID {
			continue
		}
		out = append(out, u)
	}
	return out, nil
}
