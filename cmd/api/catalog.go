package main

import (
	"errors"
	"net/http"
	"strings"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/region"
)

func regionQueryValue(p *api.RegionQuery) (string, error) {
	if p == nil {
		return "", nil
	}
	v := strings.TrimSpace(string(*p))
	if v == "" {
		return "", errors.New("region must not be empty")
	}
	return v, nil
}

func writeCatalogRegionError(w http.ResponseWriter, err error) {
	if errors.Is(err, region.ErrUnknownRegion) {
		apierr.WriteError(w, badRequest(err.Error()))
		return
	}
	apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
}

func apiMoney(a money.Amount) api.Money {
	return api.Money{Amount: a.ValueString(), Currency: string(a.Currency())}
}

func decimalFloat32(d decimal.Decimal) float32 {
	f, _ := d.Float64()
	return float32(f)
}

// ListCatalogModels implements GET /v1/catalog/models.
func (s *apiServer) ListCatalogModels(w http.ResponseWriter, _ *http.Request) {
	models := s.catalog.Models()
	out := make([]api.Model, 0, len(models))
	for _, m := range models {
		item := api.Model{Model: m.Model}
		if m.DisplayName != "" {
			display := m.DisplayName
			item.DisplayName = &display
		}
		if m.ContextIn > 0 {
			in := m.ContextIn
			item.ContextIn = &in
		}
		if m.ContextOut > 0 {
			outCtx := m.ContextOut
			item.ContextOut = &outCtx
		}
		if m.Description != "" {
			desc := m.Description
			item.Description = &desc
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, api.CatalogModelsResponse{SpecVersion: api.N11, Models: out})
}

// ListCatalogMachines implements GET /v1/catalog/machines.
func (s *apiServer) ListCatalogMachines(w http.ResponseWriter, r *http.Request, params api.ListCatalogMachinesParams) {
	regionID, err := regionQueryValue(params.Region)
	if err != nil {
		apierr.WriteError(w, badRequest(err.Error()))
		return
	}
	machines, err := s.catalog.Machines(regionID)
	if err != nil {
		writeCatalogRegionError(w, err)
		return
	}
	var freeCounts map[string]int
	if s.nodes != nil {
		freeCounts, err = s.nodes.FreeCounts(r.Context())
		if err != nil {
			apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
			return
		}
	}
	out := make([]api.Machine, 0, len(machines))
	for _, m := range machines {
		loc := api.MachineLocationClass(m.LocationClass)
		trust := api.MachineNodeTrust(m.NodeTrust)
		regionID := m.Region
		memory := m.MemoryGB
		item := api.Machine{
			NodeClass:     m.NodeClass,
			Region:        &regionID,
			LocationClass: &loc,
			NodeTrust:     &trust,
			MemoryGb:      &memory,
		}
		if len(m.Accelerators) > 0 {
			accelerators := make([]api.MachineAccelerator, 0, len(m.Accelerators))
			for _, a := range m.Accelerators {
				power := a.PowerW
				accelerators = append(accelerators, api.MachineAccelerator{
					Model:         a.Model,
					Count:         a.Count,
					VramGbPerCard: a.VRAMGB,
					PowerW:        &power,
					Interconnect:  a.Interconnect,
				})
			}
			item.Accelerators = &accelerators
		}
		if m.Description != "" {
			desc := m.Description
			item.Description = &desc
		}
		if freeCounts != nil {
			free := freeCounts[nodes.FreeCountKey(m.Region, m.NodeClass)]
			item.FreeCount = &free
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, api.CatalogMachinesResponse{SpecVersion: api.N11, Machines: out})
}

// ListCatalogRecipes implements GET /v1/catalog/recipes.
func (s *apiServer) ListCatalogRecipes(w http.ResponseWriter, _ *http.Request, params api.ListCatalogRecipesParams) {
	regionID, err := regionQueryValue(params.Region)
	if err != nil {
		apierr.WriteError(w, badRequest(err.Error()))
		return
	}
	recipes, err := s.catalog.Recipes(regionID)
	if err != nil {
		writeCatalogRegionError(w, err)
		return
	}
	out := make([]api.Recipe, 0, len(recipes))
	for _, r := range recipes {
		ctxIn := r.CtxIn
		ctxOut := r.CtxOut
		mem := decimalFloat32(r.MemRequiredGB)
		engineImage := r.EngineImage
		engineVersion := r.EngineVersion
		out = append(out, api.Recipe{
			RecipeId:      r.RecipeID,
			Model:         r.Model,
			Quant:         r.Quant,
			Engine:        r.Engine,
			EngineImage:   &engineImage,
			EngineVersion: &engineVersion,
			CtxIn:         &ctxIn,
			CtxOut:        &ctxOut,
			MemRequiredGb: &mem,
		})
	}
	writeJSON(w, http.StatusOK, api.CatalogRecipesResponse{SpecVersion: api.N11, Recipes: out})
}

// ListCatalogBenchmarks implements GET /v1/catalog/benchmarks.
func (s *apiServer) ListCatalogBenchmarks(w http.ResponseWriter, _ *http.Request) {
	benchmarks := s.catalog.Benchmarks()
	out := make([]api.Benchmark, 0, len(benchmarks))
	for _, b := range benchmarks {
		engineVersion := b.EngineVersion
		method := b.Method
		out = append(out, api.Benchmark{
			BenchmarkId:   b.ID,
			NodeClass:     b.NodeClass,
			RecipeId:      b.RecipeID,
			EngineVersion: &engineVersion,
			Method:        &method,
			CtxIn:         b.CtxIn,
			DecodeTokS:    decimalFloat32(b.DecodeTokS),
			TtftMs:        decimalFloat32(b.TtftMs),
			MeasuredAt:    b.MeasuredAt,
		})
	}
	writeJSON(w, http.StatusOK, api.CatalogBenchmarksResponse{SpecVersion: api.N11, Benchmarks: out})
}

// GetTokenMarketCatalog implements GET /v1/token-market/catalog.
func (s *apiServer) GetTokenMarketCatalog(w http.ResponseWriter, _ *http.Request, params api.GetTokenMarketCatalogParams) {
	regionID, err := regionQueryValue(params.Region)
	if err != nil {
		apierr.WriteError(w, badRequest(err.Error()))
		return
	}
	prices, err := s.catalog.TokenMarket(regionID)
	if err != nil {
		writeCatalogRegionError(w, err)
		return
	}
	out := make([]api.TokenMarketItem, 0, len(prices))
	for _, u := range prices {
		reg := u.Region
		cache := apiMoney(u.Per1MCache)
		out = append(out, api.TokenMarketItem{
			Model:      u.Model,
			Region:     &reg,
			Per1mIn:    apiMoney(u.Per1MIn),
			Per1mOut:   apiMoney(u.Per1MOut),
			Per1mCache: &cache,
		})
	}
	writeJSON(w, http.StatusOK, api.TokenMarketCatalogResponse{SpecVersion: api.N11, Items: out})
}
