package main

import (
	"context"

	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/tokenflow"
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

// nodeDeploymentLister adapts *nodes.Service to tokenflow.DeploymentLister so
// session resolution (B1-07) admits deployments through the same deterministic
// query the nodes service exposes, without tokenflow importing nodes.
type nodeDeploymentLister struct {
	svc *nodes.Service
}

func (n nodeDeploymentLister) ListActivePoolDeployments(ctx context.Context, regionID, recipeID, model string) ([]tokenflow.PoolDeploymentRef, error) {
	deps, err := n.svc.ListActivePoolDeployments(ctx, regionID, recipeID, model)
	if err != nil {
		return nil, err
	}
	out := make([]tokenflow.PoolDeploymentRef, 0, len(deps))
	for _, d := range deps {
		out = append(out, tokenflow.PoolDeploymentRef{
			ID: d.ID, NodeID: d.NodeID, RegionID: d.RegionID, RecipeID: d.RecipeID, Model: d.Model,
			// B4-02: the node class feeds the router's benchmark term
			// (strongest / best_value ranking).
			NodeClass: d.NodeClass,
		})
	}
	return out, nil
}
