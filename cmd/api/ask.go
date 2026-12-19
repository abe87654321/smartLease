package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/reports"
)

// reportAskService is the read-only reports/ask capability.
type reportAskService interface {
	Ask(ctx context.Context, walletID, question string) (reports.AskAnswer, error)
}

// AskReport implements POST /v1/reports/ask. It answers only from the
// authenticated principal's wallet-scoped reports and always marks the answer
// generated+untrusted with source-referenced figures.
func (s *apiServer) AskReport(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.ask == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req api.ReportAskRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	ans, err := s.ask.Ask(r.Context(), p.WalletID, req.Q)
	if err != nil {
		switch {
		case errors.Is(err, reports.ErrInvalidInput), errors.Is(err, reports.ErrInvalidWindow):
			apierr.WriteError(w, badRequest(err.Error()))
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
	figures := make([]api.ReportAskFigure, 0, len(ans.Figures))
	for _, fig := range ans.Figures {
		figures = append(figures, api.ReportAskFigure{
			Key: fig.Key, ReportType: string(fig.ReportType), Value: fig.Value, SourceRef: fig.SourceRef,
		})
	}
	refs := make(map[string]string, len(ans.SourceRefs))
	for k, v := range ans.SourceRefs {
		refs[k] = v
	}
	// Hard rule: reports/ask answers are always generated and untrusted.
	generated, untrusted := true, true
	noteGenerated := true
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.ReportAskResponse{
		SpecVersion: api.N11,
		Question:    ans.Question,
		Answer:      ans.Answer,
		Generated:   generated,
		Untrusted:   untrusted,
		Figures:     figures,
		SourceRefs:  refs,
		Model:       ans.Model,
		GeneratedAt: ans.GeneratedAt.UTC(),
		Note: api.Note{
			Untrusted: true,
			Generated: &noteGenerated,
			Text:      reports.AskNoteText,
		},
	})
}
