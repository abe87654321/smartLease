// Flow workload and usage-price validation for token contracts
// (IMPLEMENTATION.md §6.11, DESIGN.md §4.1). A flow token contract pins the
// validated workload (model, recipe, engine image + version, context,
// benchmark citation) and a versioned per-1M-token usage price into its
// signed body, so a session can never drift to another model, recipe,
// benchmark or price.
package pricing

import (
	"fmt"
	"strings"
	"time"
)

// FlowWorkload is the validated workload pinned into a flow token contract
// (DESIGN.md §4.1): the recipe's model/quant/engine and engine image +
// version, the effective context window (recipe defaults when 0) and the
// benchmark that backs the performance claim.
type FlowWorkload struct {
	Model         string
	Quant         string
	Engine        string
	RecipeID      string
	EngineImage   string
	EngineVersion string
	CtxIn         int
	CtxOut        int
	BenchmarkID   string
}

// ValidateFlowWorkload validates a flow workload against the catalog:
// the region must be registered, the recipe must exist, the model (when
// provided) must match the recipe's model, the context window must not exceed
// the recipe's limits, and the recipe must be benchmarked on a node class
// offered in the region — no performance claim without a benchmark
// (DESIGN.md §4.5). ctxIn/ctxOut of 0 default to the recipe's rated
// values. The benchmark is cited for the first offered node class in catalog
// order, which is deterministic (machines are sorted by region then node
// class); B1 pool deployments pin the same recipe, so the citation is stable
// for the contract's life.
func (c *Catalog) ValidateFlowWorkload(regionID, recipeID, model string, ctxIn, ctxOut int) (FlowWorkload, error) {
	if c == nil {
		return FlowWorkload{}, fmt.Errorf("%w: pricing catalog is nil", ErrNotFound)
	}
	if _, err := c.regions.Get(regionID); err != nil {
		return FlowWorkload{}, err
	}
	recipe, err := c.Recipe(recipeID)
	if err != nil {
		return FlowWorkload{}, fmt.Errorf("%w: unknown recipe %q", ErrInvalidQuote, recipeID)
	}
	if model != "" && recipe.Model != model {
		return FlowWorkload{}, fmt.Errorf("%w: recipe %q is for model %q, not %q", ErrInvalidQuote, recipeID, recipe.Model, model)
	}
	if ctxIn == 0 {
		ctxIn = recipe.CtxIn
	}
	if ctxOut == 0 {
		ctxOut = recipe.CtxOut
	}
	if ctxIn <= 0 || ctxOut <= 0 {
		return FlowWorkload{}, fmt.Errorf("%w: ctx_in and ctx_out must be positive", ErrInvalidQuote)
	}
	if ctxIn > recipe.CtxIn || ctxOut > recipe.CtxOut {
		var reasons, options []string
		if ctxIn > recipe.CtxIn {
			reasons = append(reasons, fmt.Sprintf("ctx_in %d exceeds recipe %s maximum %d", ctxIn, recipe.RecipeID, recipe.CtxIn))
			options = append(options, fmt.Sprintf("reduce ctx_in to <= %d", recipe.CtxIn))
		}
		if ctxOut > recipe.CtxOut {
			reasons = append(reasons, fmt.Sprintf("ctx_out %d exceeds recipe %s maximum %d", ctxOut, recipe.RecipeID, recipe.CtxOut))
			options = append(options, fmt.Sprintf("reduce ctx_out to <= %d", recipe.CtxOut))
		}
		return FlowWorkload{}, &FitError{
			RecipeID:           recipe.RecipeID,
			Reason:             strings.Join(reasons, "; "),
			RemediationOptions: options,
		}
	}
	for _, m := range c.nodeCatalog.Machines(regionID) {
		if b, ok := c.benchmarkFor(m.NodeClass, recipe.RecipeID); ok {
			return FlowWorkload{
				Model:         recipe.Model,
				Quant:         recipe.Quant,
				Engine:        recipe.Engine,
				RecipeID:      recipe.RecipeID,
				EngineImage:   recipe.EngineImage,
				EngineVersion: recipe.EngineVersion,
				CtxIn:         ctxIn,
				CtxOut:        ctxOut,
				BenchmarkID:   b.ID,
			}, nil
		}
	}
	return FlowWorkload{}, fmt.Errorf("%w: no benchmark for recipe %q on any node class offered in region %q",
		ErrNoBenchmark, recipeID, regionID)
}

// FlowUsagePriceRef returns the ID of the versioned usage price for regionID +
// model that is valid at now (valid_from <= now). A flow contract pins this
// reference into the signed body; billing later honors it via UsagePriceByID
// (IMPLEMENTATION.md §6.12). A catalog holds at most one usage price per
// (region, model), so the "latest valid" selection is deterministic.
func (c *Catalog) FlowUsagePriceRef(regionID, model string, now time.Time) (string, error) {
	if c == nil {
		return "", fmt.Errorf("%w: pricing catalog is nil", ErrNotFound)
	}
	if _, err := c.regions.Get(regionID); err != nil {
		return "", err
	}
	u, ok := c.usageFor(regionID, model)
	if !ok {
		return "", fmt.Errorf("%w: no usage price for model %q in region %q", ErrInvalidQuote, model, regionID)
	}
	if now.IsZero() || !u.ValidFrom.After(now) {
		return u.ID, nil
	}
	return "", fmt.Errorf("%w: usage price %s for %s/%s is not valid until %s",
		ErrInvalidQuote, u.ID, regionID, model, u.ValidFrom.Format(time.RFC3339))
}
