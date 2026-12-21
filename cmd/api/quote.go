package main

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
)

// intPtr0 dereferences a pointer-to-int, treating nil as 0.
func intPtr0(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// intPtr returns a pointer to v when v > 0, else nil (the additive
// B3-05 period_hours field: 0/omitted = day-based lease).
func intPtr(v int) *int {
	if v <= 0 {
		return nil
	}
	return &v
}

func writeQuoteError(w http.ResponseWriter, err error) {
	var fitErr *pricing.FitError
	switch {
	case errors.As(err, &fitErr):
		apierr.WriteError(w, apierr.New(apierr.CodeWorkloadDoesNotFit, fitErr.Error(), fitErr.RemediationOptions...))
	case errors.Is(err, region.ErrUnknownRegion):
		apierr.WriteError(w, badRequest(err.Error()))
	case errors.Is(err, pricing.ErrInvalidQuote), errors.Is(err, pricing.ErrNoBenchmark):
		apierr.WriteError(w, badRequest(err.Error()))
	default:
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	}
}

func toAPIQuoteFit(f pricing.FitResult) api.QuoteFit {
	required := decimalFloat32(f.RequiredMemoryGB)
	available := float32(f.AvailableMemoryGB)
	usable := float32(f.UsableMemoryGB)
	degree := f.TensorParallelDegree
	out := api.QuoteFit{
		Fits:                 f.Fits,
		RequiredMemoryGb:     &required,
		AvailableMemoryGb:    &available,
		UsableMemoryGb:       &usable,
		TensorParallelDegree: &degree,
	}
	if f.Remediation != "" {
		rem := f.Remediation
		out.Remediation = &rem
	}
	return out
}

func toAPIQuoteBenchmark(b pricing.BenchmarkRef) api.QuoteBenchmark {
	return api.QuoteBenchmark{
		BenchmarkId: b.BenchmarkID,
		DecodeTokS:  decimalFloat32(b.DecodeTokS),
		TtftMs:      decimalFloat32(b.TtftMs),
	}
}

// QuoteDeploy implements POST /v1/quotes/deploy.
func (s *apiServer) QuoteDeploy(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req api.QuoteDeployRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	if req.PeriodDays < 1 {
		apierr.WriteError(w, badRequest("period_days must be at least 1"))
		return
	}
	if req.CtxIn != nil && *req.CtxIn < 1 {
		apierr.WriteError(w, badRequest("ctx_in must be at least 1"))
		return
	}
	if req.CtxOut != nil && *req.CtxOut < 1 {
		apierr.WriteError(w, badRequest("ctx_out must be at least 1"))
		return
	}
	qReq := pricing.QuoteDeployRequest{
		Region:     req.Region,
		Model:      req.Model,
		PeriodDays: req.PeriodDays,
	}
	if req.NodeClass != nil {
		qReq.NodeClass = *req.NodeClass
	}
	if req.RecipeId != nil {
		qReq.RecipeID = *req.RecipeId
	}
	if req.CtxIn != nil {
		qReq.CtxIn = *req.CtxIn
	}
	if req.CtxOut != nil {
		qReq.CtxOut = *req.CtxOut
	}
	q, err := s.catalog.QuoteDeploy(qReq, s.clock())
	if err != nil {
		writeQuoteError(w, err)
		return
	}
	nodeClass := q.NodeClass
	out := api.DeployQuote{
		SpecVersion:         api.N11,
		Region:              q.Region,
		Model:               q.Model,
		NodeClass:           &nodeClass,
		RecipeId:            q.RecipeID,
		PeriodDays:          q.PeriodDays,
		Currency:            string(q.Currency),
		EstimatedCostPerDay: apiMoney(q.EstimatedCostPerDay),
		PrepayHold:          apiMoney(q.PrepayHold),
		Fit:                 toAPIQuoteFit(q.Fit),
		Benchmark:           toAPIQuoteBenchmark(q.Benchmark),
	}
	if q.TOUScheduleRef != "" {
		ref := q.TOUScheduleRef
		out.TouScheduleRef = &ref
	}
	writeJSON(w, http.StatusOK, out)
}

// QuoteLease implements POST /v1/quotes/lease.
func (s *apiServer) QuoteLease(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req api.QuoteLeaseRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	// Exactly one of period_days (day-based) and period_hours (B3-05 short
	// slot, with start) is required. A slot below the configured minimum is
	// a 400 boundary error, never a calendar oracle.
	if req.PeriodHours != nil && *req.PeriodHours > 0 {
		if intPtr0(req.PeriodDays) != 0 {
			apierr.WriteError(w, badRequest("period_days and period_hours are mutually exclusive"))
			return
		}
		if req.Start == nil {
			apierr.WriteError(w, badRequest("start is required with period_hours"))
			return
		}
		if *req.PeriodHours < s.minSlotHours {
			apierr.WriteError(w, badRequest(fmt.Sprintf("period_hours must be at least %d (minimum slot length)", s.minSlotHours)))
			return
		}
	} else if intPtr0(req.PeriodDays) < 1 {
		apierr.WriteError(w, badRequest("period_days must be at least 1"))
		return
	}
	if req.CtxIn != nil && *req.CtxIn < 1 {
		apierr.WriteError(w, badRequest("ctx_in must be at least 1"))
		return
	}
	if req.CtxOut != nil && *req.CtxOut < 1 {
		apierr.WriteError(w, badRequest("ctx_out must be at least 1"))
		return
	}
	qReq := pricing.QuoteLeaseRequest{
		Region:      req.Region,
		NodeClass:   req.NodeClass,
		RecipeID:    req.RecipeId,
		PeriodDays:  intPtr0(req.PeriodDays),
		PeriodHours: intPtr0(req.PeriodHours),
	}
	if req.CtxIn != nil {
		qReq.CtxIn = *req.CtxIn
	}
	if req.CtxOut != nil {
		qReq.CtxOut = *req.CtxOut
	}
	q, err := s.catalog.QuoteLease(qReq, s.clock())
	if err != nil {
		writeQuoteError(w, err)
		return
	}
	out := api.LeaseQuote{
		SpecVersion:    api.N11,
		Region:         q.Region,
		Currency:       string(q.Currency),
		NodeClass:      q.NodeClass,
		RecipeId:       q.RecipeID,
		PeriodDays:     q.PeriodDays,
		PeriodHours:    intPtr(q.PeriodHours),
		ListRatePerDay: apiMoney(q.ListRatePerDay),
		PrepayHold:     apiMoney(q.PrepayHold),
		Fit:            toAPIQuoteFit(q.Fit),
		Benchmark:      toAPIQuoteBenchmark(q.Benchmark),
	}
	if q.TOUScheduleRef != "" {
		ref := q.TOUScheduleRef
		out.TouScheduleRef = &ref
	}
	if q.UsagePriceRef != "" {
		ref := q.UsagePriceRef
		out.UsagePriceRef = &ref
	}
	if !q.GeneratedAt.IsZero() {
		ts := q.GeneratedAt
		out.GeneratedAt = &ts
	}
	if s.nodes != nil {
		counts, err := s.nodes.FreeCounts(r.Context())
		if err != nil {
			apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
			return
		}
		free := counts[nodes.FreeCountKey(q.Region, q.NodeClass)]
		out.FreeCount = &free
	}
	writeJSON(w, http.StatusOK, out)
}
