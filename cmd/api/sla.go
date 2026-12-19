package main

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/sla"
)

type slaService interface {
	RecordClientProbe(ctx context.Context, in sla.ClientProbeInput) (sla.ProbeRecord, error)
}

// CreateSlaProbe implements POST /v1/sla/probes.
func (s *apiServer) CreateSlaProbe(w http.ResponseWriter, r *http.Request, params api.CreateSlaProbeParams) {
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
	if s.sla == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req api.SlaProbeRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	leaseID := strings.TrimSpace(req.LeaseId)
	if leaseID == "" {
		apierr.WriteError(w, badRequest("lease_id is required"))
		return
	}
	var rtt *decimal.Decimal
	if req.RttMs != nil {
		raw := strings.TrimSpace(*req.RttMs)
		if raw == "" {
			apierr.WriteError(w, badRequest("rtt_ms must be a decimal string"))
			return
		}
		v, err := decimal.NewFromString(raw)
		if err != nil {
			apierr.WriteError(w, badRequest("rtt_ms must be a decimal string"))
			return
		}
		if v.IsNegative() {
			apierr.WriteError(w, badRequest("rtt_ms must not be negative"))
			return
		}
		rtt = &v
	}
	var at time.Time
	if req.At != nil {
		at = *req.At
	}
	rec, err := s.sla.RecordClientProbe(r.Context(), sla.ClientProbeInput{
		AgentID: p.AgentID, WalletID: p.WalletID, LeaseID: leaseID,
		At: at, Up: req.Up, RTTMs: rtt,
	})
	if err != nil {
		writeSLAError(w, err)
		return
	}
	resp := api.SlaProbeResponse{
		SpecVersion: api.N11,
		LeaseId:     rec.LeaseID,
		At:          rec.At.UTC(),
		Source:      rec.Source,
		Up:          rec.Up,
		Inserted:    rec.Inserted,
		SlaStatus:   rec.SLAStatus,
	}
	if rec.RTTMs != nil {
		v := rec.RTTMs.String()
		resp.RttMs = &v
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, resp)
}

func writeSLAError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sla.ErrProbeClockSkew), errors.Is(err, sla.ErrInvalidRTT):
		apierr.WriteError(w, badRequest(err.Error()))
	case errors.Is(err, sla.ErrInvalidInput):
		apierr.WriteError(w, badRequest("invalid SLA probe request"))
	case errors.Is(err, sla.ErrLeaseNotFound):
		e := apierr.New(apierr.CodeInternal, "lease not found")
		e.HTTP = http.StatusNotFound
		apierr.Write(w, e)
	case errors.Is(err, sla.ErrLeaseNotProbeable):
		apierr.WriteError(w, apierr.New(apierr.CodeInvalidStateTransition, "lease is not active or expiring"))
	case errors.Is(err, region.ErrRegionMismatch), errors.Is(err, money.ErrCurrencyMismatch):
		apierr.WriteError(w, apierr.New(apierr.CodeRegionMismatch, "lease region or currency does not match the wallet"))
	default:
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	}
}
