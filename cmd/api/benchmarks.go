// C-6 user-run benchmarks (B4-04, DESIGN.md §0.4, IMPLEMENTATION.md §6.20):
// POST /v1/benchmarks/run (signed + Idempotency-Key) and the merged
// benchmark catalog listing (platform seed + recorded owner submissions).
package main

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/benchmarks"
	"github.com/ql/compute-lease/internal/pricing"
)

// benchmarkService is the contract the API layer needs from the benchmarks
// package (implemented by *benchmarks.Service; an interface so handler tests
// can stub it — the same pattern as lessorService).
type benchmarkService interface {
	Submit(ctx context.Context, cat benchmarks.Catalog, in benchmarks.SubmitInput) (benchmarks.Result, error)
	ListRecords(ctx context.Context) ([]benchmarks.Record, error)
}

// benchmarkCatalog adapts *pricing.Catalog to benchmarks.Catalog. It lives
// in the composition root: internal/benchmarks must not import
// internal/pricing (pricing -> nodes -> db, and internal/db implements
// benchmarks.Store — importing pricing from benchmarks would cycle; the
// lessorCatalog precedent).
type benchmarkCatalog struct {
	cat *pricing.Catalog
}

// Recipe returns the catalog recipe (any miss is a 400-family invalid
// input at the service — the platform never reveals which recipes exist
// beyond the public catalog read).
func (c benchmarkCatalog) Recipe(id string) (benchmarks.Recipe, error) {
	r, err := c.cat.Recipe(id)
	if err != nil {
		return benchmarks.Recipe{}, benchmarks.ErrInvalidInput
	}
	return benchmarks.Recipe{
		RecipeID:      r.RecipeID,
		Model:         r.Model,
		Quant:         r.Quant,
		Engine:        r.Engine,
		EngineImage:   r.EngineImage,
		EngineVersion: r.EngineVersion,
		CtxIn:         r.CtxIn,
		MemRequiredGB: r.MemRequiredGB,
	}, nil
}

// NodeClassKnown reports whether the node class is a catalog machine class.
func (c benchmarkCatalog) NodeClassKnown(nodeClass string) bool {
	_, err := c.cat.NodeClass(nodeClass)
	return err == nil
}

// CatalogMethods returns the measurement methods the platform's own
// (seed) benchmarks use — the catalog-valid method allow-list (the
// platform only recognises methodologies it measures with itself).
func (c benchmarkCatalog) CatalogMethods() map[string]struct{} {
	methods := map[string]struct{}{}
	for _, b := range c.cat.Benchmarks() {
		methods[b.Method] = struct{}{}
	}
	return methods
}

// RunBenchmark implements POST /v1/benchmarks/run (C-6). Gate order:
// principal -> scope -> Idempotency-Key (the idempotency middleware
// already enforces the key on every /v1 write; the check here is defence
// in depth) -> body -> service. The consent gate (owner node = the owner's
// wallet; platform node = any agent in the region; region-scoped to the
// wallet) is inside the service; every no-oracle case is the SAME 404.
func (s *apiServer) RunBenchmark(w http.ResponseWriter, r *http.Request, params api.RunBenchmarkParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if !hasScope(p.Scopes, "lease") {
		apierr.WriteError(w, apierr.New(apierr.CodeForbiddenScope, "agent token lacks the lease scope"))
		return
	}
	if strings.TrimSpace(string(params.IdempotencyKey)) == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	if s.benchmarks == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req api.BenchmarkRunRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	res, err := s.benchmarks.Submit(r.Context(), benchmarkCatalog{cat: s.catalog}, benchmarks.SubmitInput{
		AgentID:    p.AgentID,
		WalletID:   p.WalletID,
		NodeID:     req.NodeId,
		NodeClass:  req.NodeClass,
		RecipeID:   req.RecipeId,
		Method:     req.Method,
		CtxIn:      req.CtxIn,
		DecodeTokS: req.DecodeTokS,
		TtftMs:     req.TtftMs,
	})
	if err != nil {
		apierr.Write(w, mapBenchmarkError(err))
		return
	}
	resp := api.BenchmarkRunResponse{
		SpecVersion:  api.N11,
		SubmissionId: res.Submission.ID,
	}
	if res.Rejected {
		resp.Status = "rejected"
		reason := api.BenchmarkRunResponseRejectReason(res.Submission.RejectReason)
		resp.RejectReason = &reason
	} else {
		resp.Status = "recorded"
		record := benchmarkRecordToAPI(*res.Record)
		resp.Benchmark = &record
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}

// mapBenchmarkError maps benchmarks sentinels to API errors. Every detail is
// a SERVER-FIXED string (never the sentinel text or request data — the 400
// detail carries no field names, and the no-oracle cases (unknown node,
// foreign/cross-region node, foreign wallet) are the SAME 404 with a generic
// detail — the lessor mapLessorError pattern).
func mapBenchmarkError(err error) apierr.Error {
	switch {
	case errors.Is(err, benchmarks.ErrInvalidInput):
		return badRequest("invalid benchmark submission")
	case errors.Is(err, benchmarks.ErrNodeNotFound),
		errors.Is(err, benchmarks.ErrWalletNotFound):
		e := apierr.New(apierr.CodeInternal, "not found")
		e.HTTP = http.StatusNotFound
		return e
	default:
		return apierr.New(apierr.CodeInternal, apierr.InternalDetail)
	}
}

// benchmarkRecordToAPI renders an immutable benchmark record as the
// additive catalog Benchmark shape (source + node_id present).
func benchmarkRecordToAPI(rec benchmarks.Record) api.Benchmark {
	src := api.BenchmarkSource(rec.Source)
	out := api.Benchmark{
		BenchmarkId:   rec.ID,
		NodeClass:     rec.NodeClass,
		RecipeId:      rec.RecipeID,
		EngineVersion: &rec.EngineVersion,
		Method:        &rec.Method,
		CtxIn:         rec.CtxIn,
		DecodeTokS:    decimalFloat32(rec.DecodeTokS),
		TtftMs:        decimalFloat32(rec.TtftMs),
		MeasuredAt:    rec.MeasuredAt,
		Source:        &src,
	}
	if rec.NodeID != "" {
		nodeID := rec.NodeID
		out.NodeId = &nodeID
	}
	return out
}

// mergedCatalogBenchmarks is the C-6 catalog read: the platform seed
// benchmarks (source=platform, no node) merged with the recorded
// user-run records (agent submissions are source=owner, node_id cited). Deterministic
// order: benchmark id ascending. Seed ids and minted ids never collide
// (different shapes), but a duplicate id still loses to the seed row.
func (s *apiServer) mergedCatalogBenchmarks(ctx context.Context) ([]api.Benchmark, error) {
	seen := make(map[string]struct{}, len(s.catalog.Benchmarks()))
	out := make([]api.Benchmark, 0)
	for _, b := range s.catalog.Benchmarks() {
		src := api.BenchmarkSource(benchmarks.SourcePlatform)
		out = append(out, api.Benchmark{
			BenchmarkId:   b.ID,
			NodeClass:     b.NodeClass,
			RecipeId:      b.RecipeID,
			EngineVersion: &b.EngineVersion,
			Method:        &b.Method,
			CtxIn:         b.CtxIn,
			DecodeTokS:    decimalFloat32(b.DecodeTokS),
			TtftMs:        decimalFloat32(b.TtftMs),
			MeasuredAt:    b.MeasuredAt,
			Source:        &src,
		})
		seen[b.ID] = struct{}{}
	}
	if s.benchmarks != nil {
		records, err := s.benchmarks.ListRecords(ctx)
		if err != nil {
			return nil, err
		}
		for _, rec := range records {
			if _, dup := seen[rec.ID]; dup {
				continue
			}
			out = append(out, benchmarkRecordToAPI(rec))
			seen[rec.ID] = struct{}{}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BenchmarkId < out[j].BenchmarkId })
	return out, nil
}

// ListCatalogBenchmarks implements GET /v1/catalog/benchmarks (public).
// Since C-6 the list merges the platform seed benchmarks with the
// recorded user-run benchmark records; every row carries the additive
// source (platform | owner) and node_id citations (agent submissions are
// source=owner since the B4 review fix).
func (s *apiServer) ListCatalogBenchmarks(w http.ResponseWriter, r *http.Request) {
	out, err := s.mergedCatalogBenchmarks(r.Context())
	if err != nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	writeJSON(w, http.StatusOK, api.CatalogBenchmarksResponse{SpecVersion: api.N11, Benchmarks: out})
}
