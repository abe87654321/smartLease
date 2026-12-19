package main

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/audit"
	"github.com/ql/compute-lease/internal/auth"
)

// auditService is the subset of internal/audit.Service used by HTTP handlers.
type auditService interface {
	List(ctx context.Context, q audit.Query) (audit.Page, error)
}

// ListAudit implements GET /v1/audit.
func (s *apiServer) ListAudit(w http.ResponseWriter, r *http.Request, params api.ListAuditParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.audit == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	q := audit.Query{WalletID: p.WalletID}
	if params.Since != nil {
		q.Since = string(*params.Since)
	}
	if params.Agent != nil {
		q.AgentID = string(*params.Agent)
	}
	if params.After != nil {
		q.AfterID = int64(*params.After)
	}
	if params.Limit != nil {
		limit := int(*params.Limit)
		if limit < 1 || limit > audit.MaxLimit {
			apierr.WriteError(w, badRequest("limit must be between 1 and 100"))
			return
		}
		q.Limit = limit
	}
	page, err := s.audit.List(r.Context(), q)
	if err != nil {
		switch {
		case errors.Is(err, audit.ErrInvalidWallet),
			errors.Is(err, audit.ErrInvalidSince),
			errors.Is(err, audit.ErrInvalidCursor),
			errors.Is(err, audit.ErrInvalidLimit),
			errors.Is(err, audit.ErrInvalidAgent),
			errors.Is(err, audit.ErrInvalidInput):
			apierr.WriteError(w, badRequest(err.Error()))
		default:
			apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		}
		return
	}
	out := api.AuditResponse{
		SpecVersion: api.N11,
		Entries:     make([]api.AuditEntry, 0, len(page.Entries)),
		NextCursor:  page.NextCursor,
		HasMore:     page.HasMore,
	}
	for _, entry := range page.Entries {
		item := api.AuditEntry{
			SpecVersion: api.N11,
			Id:          entry.ID,
			Action:      entry.Action,
			CreatedAt:   entry.CreatedAt.UTC(),
		}
		if entry.AgentID != "" {
			v := entry.AgentID
			item.AgentId = &v
		}
		if len(entry.ParamsDigest) > 0 {
			v := hex.EncodeToString(entry.ParamsDigest)
			item.ParamsDigest = &v
		}
		if entry.Result != "" {
			v := entry.Result
			item.Result = &v
		}
		if entry.LedgerSeq != nil {
			v := *entry.LedgerSeq
			item.LedgerSeq = &v
		}
		out.Entries = append(out.Entries, item)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}
