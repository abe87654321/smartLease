package main

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/reports"
)

type reportService interface {
	Generate(ctx context.Context, q reports.Query) (reports.Report, error)
}

func reportFormat(format string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" {
		f = "json"
	}
	if f != "json" && f != "md" {
		return "", errors.New("format must be json or md")
	}
	return f, nil
}

func etagMatches(ifNoneMatch, etag string) bool {
	if strings.TrimSpace(ifNoneMatch) == "" {
		return false
	}
	for _, part := range strings.Split(ifNoneMatch, ",") {
		tag := strings.TrimSpace(part)
		if tag == "*" {
			return true
		}
		tag = strings.TrimPrefix(tag, "W/")
		if tag == etag {
			return true
		}
	}
	return false
}

// serveReport renders one wallet-scoped report as JSON (default) or Markdown,
// sets a content ETag and honours If-None-Match with 304. groupBy is "" for
// every report but usage/cost (B3-08: ?group_by=lessor); the service
// validates the combination (unknown values and non-usage/cost types are 400).
// region and model are "" for every report but the B4-03 comparison report
// (?region= optional — must equal the wallet's region when set; ?model=
// required).
func (s *apiServer) serveReport(w http.ResponseWriter, r *http.Request, reportType, from, to, format, groupBy, region, model string) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.reports == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	typ, err := reports.ParseType(reportType)
	if err != nil {
		apierr.WriteError(w, badRequest("unknown report type"))
		return
	}
	format, err = reportFormat(format)
	if err != nil {
		apierr.WriteError(w, badRequest(err.Error()))
		return
	}
	report, err := s.reports.Generate(r.Context(), reports.Query{
		WalletID: p.WalletID, Type: typ, From: from, To: to, GroupBy: groupBy,
		Region: region, Model: model,
	})
	if err != nil {
		switch {
		case errors.Is(err, reports.ErrInvalidWindow):
			// The detail describes the CALLER's window (RFC 3339 parse
			// failures, reversed bounds) — echoing it is safe and useful.
			apierr.WriteError(w, badRequest(err.Error()))
		case errors.Is(err, reports.ErrInvalidInput):
			// The wrapped detail is server-internal (catalog/TOU/ledger
			// validation) and must never be surfaced (no internal-value
			// leak) — the code says invalid input, the detail stays
			// generic.
			apierr.WriteError(w, badRequest("invalid report input"))
		case errors.Is(err, reports.ErrRegionMismatch):
			// Hard rule 10: generic detail — the wallet's region is not
			// disclosed (no oracle).
			apierr.WriteError(w, apierr.New(apierr.CodeRegionMismatch, "the region does not match the wallet's region"))
		case errors.Is(err, reports.ErrUnsupportedType):
			apierr.WriteError(w, badRequest("unknown report type"))
		case errors.Is(err, reports.ErrWalletNotFound):
			e := apierr.New(apierr.CodeInternal, "wallet not found")
			e.HTTP = http.StatusNotFound
			apierr.Write(w, e)
		default:
			apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		}
		return
	}
	etag := report.ETag(format)
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "private, no-cache")
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if format == "md" {
		md, err := reports.RenderMarkdown(report)
		if err != nil {
			apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(md)
		return
	}
	refs := make(map[string]string, len(report.SourceRefs))
	for k, v := range report.SourceRefs {
		refs[k] = v
	}
	writeJSON(w, http.StatusOK, api.ReportResponse{
		SpecVersion: api.N11,
		ReportType:  api.ReportResponseReportType(report.Type),
		GeneratedAt: report.GeneratedAt.UTC(),
		Region:      report.Region,
		Currency:    report.Currency,
		Data:        report.Data,
		SourceRefs:  &refs,
	})
}

// GetReportSummary implements GET /v1/reports/summary.
func (s *apiServer) GetReportSummary(w http.ResponseWriter, r *http.Request, params api.GetReportSummaryParams) {
	format := ""
	if params.Format != nil {
		format = string(*params.Format)
	}
	s.serveReport(w, r, string(reports.TypeSummary), "", "", format, "", "", "")
}

// GetReportUsage implements GET /v1/reports/usage.
func (s *apiServer) GetReportUsage(w http.ResponseWriter, r *http.Request, params api.GetReportUsageParams) {
	s.serveReport(w, r, string(reports.TypeUsage), derefString(params.From), derefString(params.To), derefFormat(params.Format), derefFormat(params.GroupBy), "", "")
}

// GetReportCost implements GET /v1/reports/cost.
func (s *apiServer) GetReportCost(w http.ResponseWriter, r *http.Request, params api.GetReportCostParams) {
	s.serveReport(w, r, string(reports.TypeCost), derefString(params.From), derefString(params.To), derefFormat(params.Format), derefFormat(params.GroupBy), "", "")
}

// GetReportPerformance implements GET /v1/reports/performance.
func (s *apiServer) GetReportPerformance(w http.ResponseWriter, r *http.Request, params api.GetReportPerformanceParams) {
	s.serveReport(w, r, string(reports.TypePerformance), derefString(params.From), derefString(params.To), derefFormat(params.Format), "", "", "")
}

// GetReportSLA implements GET /v1/reports/sla.
func (s *apiServer) GetReportSLA(w http.ResponseWriter, r *http.Request, params api.GetReportSLAParams) {
	s.serveReport(w, r, string(reports.TypeSLA), derefString(params.From), derefString(params.To), derefFormat(params.Format), "", "", "")
}

// GetReportAnomalies implements GET /v1/reports/anomalies.
func (s *apiServer) GetReportAnomalies(w http.ResponseWriter, r *http.Request, params api.GetReportAnomaliesParams) {
	s.serveReport(w, r, string(reports.TypeAnomalies), derefString(params.From), derefString(params.To), derefFormat(params.Format), "", "", "")
}

// GetReportComparison implements GET /v1/reports/comparison (B4-03,
// IMPLEMENTATION §6.19): the wallet's cost_per_1k_tokens (C-3) + effective
// per-1k price for one model against the official-API baseline (C-7 market
// data — cited, stale/missing omitted with a note) and the region's
// alternative offerings. ?region= is optional (must equal the wallet's
// region when set — 422 REGION_MISMATCH, generic); ?model= is required
// (400 when missing).
func (s *apiServer) GetReportComparison(w http.ResponseWriter, r *http.Request, params api.GetReportComparisonParams) {
	region := ""
	if params.Region != nil {
		region = string(*params.Region)
	}
	s.serveReport(w, r, string(reports.TypeComparison), "", "", derefFormat(params.Format), "", region, string(params.Model))
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func derefFormat[T ~string](p *T) string {
	if p == nil {
		return ""
	}
	return string(*p)
}
