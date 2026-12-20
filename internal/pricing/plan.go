// Plan pricing for kind-plan token contracts (IMPLEMENTATION.md §6.13,
// DESIGN.md §4.1, B2). The plan price is SERVER-COMPUTED: the exact sum of
// the signed quotas at the catalog's per-1M usage prices for the contract's
// region + model. The client can never set it — it is signed into the plan
// term, so tampering fails the JCS hash and both signatures. Money is exact
// decimal; this package never uses binary floating point (SI-1).
package pricing

import (
	"fmt"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
)

const (
	// maxPlanQuotaTokens bounds one signed plan quota bucket (mirrors the
	// tokencontract plan term, IMPLEMENTATION.md §6.13).
	maxPlanQuotaTokens int64 = 1_000_000_000_000 // 10^12
	// moneyPlaces is the numeric(20,6) storage precision of every money
	// column; the signed plan price is rounded to it so the price signed in
	// at create always equals the amount charged at purchase.
	moneyPlaces = 6
)

// PlanPrice returns the server-computed plan price for regionID + model:
//
//	price = quota_in/1M x per_1m_in + quota_out/1M x per_1m_out
//	        + quota_cache/1M x per_1m_cache
//
// with exact decimals from the catalog usage price for the region and model
// (the same price a flow contract would pin via FlowUsagePriceRef), in the
// region's currency. recipeID is validated against model so the price always
// belongs to the workload being contracted. The quota bounds mirror the
// signed plan term (in/out > 0, cache >= 0, each <= 10^12). The exact sum is
// rounded half-away-from-zero to the numeric(20,6) storage precision (6
// decimal places) and must fit that precision; anything else fails closed.
func (c *Catalog) PlanPrice(regionID, model, recipeID string, quotaIn, quotaOut, quotaCache int64) (money.Amount, error) {
	if c == nil {
		return money.Amount{}, fmt.Errorf("%w: pricing catalog is nil", ErrNotFound)
	}
	reg, err := c.regions.Get(regionID)
	if err != nil {
		return money.Amount{}, err
	}
	recipe, err := c.Recipe(recipeID)
	if err != nil {
		return money.Amount{}, fmt.Errorf("%w: unknown recipe %q", ErrInvalidQuote, recipeID)
	}
	if recipe.Model != model {
		return money.Amount{}, fmt.Errorf("%w: recipe %q is for model %q, not %q", ErrInvalidQuote, recipeID, recipe.Model, model)
	}
	for _, term := range []struct {
		name     string
		quota    int64
		positive bool
	}{
		{"quota_in", quotaIn, true},
		{"quota_out", quotaOut, true},
		{"quota_cache", quotaCache, false},
	} {
		if term.positive && term.quota <= 0 {
			return money.Amount{}, fmt.Errorf("%w: %s must be positive", ErrInvalidQuote, term.name)
		}
		if !term.positive && term.quota < 0 {
			return money.Amount{}, fmt.Errorf("%w: %s must be non-negative", ErrInvalidQuote, term.name)
		}
		if term.quota > maxPlanQuotaTokens {
			return money.Amount{}, fmt.Errorf("%w: %s must be <= 10^12", ErrInvalidQuote, term.name)
		}
	}
	u, ok := c.usageFor(regionID, model)
	if !ok {
		return money.Amount{}, fmt.Errorf("%w: no usage price for model %q in region %q", ErrInvalidQuote, model, regionID)
	}
	oneMillion := decimal.NewFromInt(1_000_000)
	sum := decimal.Zero
	for _, term := range []struct {
		name  string
		quota int64
		price money.Amount
	}{
		{"per_1m_in", quotaIn, u.Per1MIn},
		{"per_1m_out", quotaOut, u.Per1MOut},
		{"per_1m_cache", quotaCache, u.Per1MCache},
	} {
		if term.quota == 0 {
			continue
		}
		// quota/1M is exact (division by 10^6); the product and the sum are
		// exact decimals, rounded to the storage precision only once at the end.
		sum = sum.Add(term.price.Decimal().Mul(decimal.NewFromInt(term.quota).Div(oneMillion)))
	}
	rounded := sum.Round(moneyPlaces)
	amount, err := money.FromDecimal(rounded, money.Currency(reg.Currency))
	if err != nil {
		return money.Amount{}, err
	}
	// Fail closed on amounts that would not fit the numeric(20,6) money
	// columns (at most 14 integer digits, 6 fractional digits).
	if _, err := money.Parse(amount.ValueString(), string(reg.Currency)); err != nil {
		return money.Amount{}, fmt.Errorf("%w: plan price does not fit numeric(20,6): %v", ErrInvalidQuote, err)
	}
	return amount, nil
}

// PlanBenchmark returns the benchmark that backs a plan's throughput-guarantee
// floors for regionID + recipe: the benchmark must exist, belong to the
// recipe and be measured on a node class offered in the region (DESIGN.md
// §4.5 — the guarantee floor never exceeds quoted performance). The caller
// uses DecodeTokS / TtftMs / CtxIn for the signed guarantee fields.
func (c *Catalog) PlanBenchmark(regionID, recipeID, benchmarkID string) (Benchmark, error) {
	if c == nil {
		return Benchmark{}, fmt.Errorf("%w: pricing catalog is nil", ErrNotFound)
	}
	if _, err := c.regions.Get(regionID); err != nil {
		return Benchmark{}, err
	}
	b, err := c.Benchmark(benchmarkID)
	if err != nil {
		return Benchmark{}, fmt.Errorf("%w: %v", ErrInvalidBenchmark, err)
	}
	if recipeID != "" && b.RecipeID != recipeID {
		return Benchmark{}, fmt.Errorf("%w: benchmark %q is for recipe %q, not %q", ErrInvalidBenchmark, benchmarkID, b.RecipeID, recipeID)
	}
	for _, m := range c.nodeCatalog.Machines(regionID) {
		if m.NodeClass == b.NodeClass {
			return b, nil
		}
	}
	return Benchmark{}, fmt.Errorf("%w: benchmark %q node class %q is not offered in region %q", ErrInvalidBenchmark, benchmarkID, b.NodeClass, regionID)
}
