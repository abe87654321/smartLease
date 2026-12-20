package main

import (
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
)

// pricingRecipeResolver adapts the pricing catalog to nodes.RecipeResolver so
// pool deployments validate against the catalog (DESIGN.md §4.1) without
// internal/nodes importing internal/pricing (pricing imports nodes for node
// classes, so the composition root wires the adapter).
type pricingRecipeResolver struct {
	cat *pricing.Catalog
}

func (p pricingRecipeResolver) Recipe(id string) (nodes.RecipeSpec, error) {
	r, err := p.cat.Recipe(id)
	if err != nil {
		return nodes.RecipeSpec{}, err
	}
	return nodes.RecipeSpec{
		Model:         r.Model,
		Quant:         r.Quant,
		Engine:        r.Engine,
		EngineImage:   r.EngineImage,
		EngineVersion: r.EngineVersion,
		CtxIn:         r.CtxIn,
		CtxOut:        r.CtxOut,
	}, nil
}
