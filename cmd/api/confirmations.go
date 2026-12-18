package main

import (
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/auth"
)

// GetConfirmation implements GET /v1/confirmations/{id}.
func (s *apiServer) GetConfirmation(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	conf, err := s.approvals.Confirmation(r.Context(), id)
	if err != nil {
		apierr.Write(w, mapConfirmationError(err))
		return
	}
	if conf.AgentID != p.AgentID {
		apierr.Write(w, mapConfirmationError(approval.ErrConfirmationNotFound))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, confirmationResponse(conf, s.appBaseURL))
}

// ApproveConfirmation implements POST /v1/confirmations/{id}/approve.
// Agent credentials alone can never approve: a human_token bound to this
// exact confirmation is required (SI-3/SI-16).
func (s *apiServer) ApproveConfirmation(w http.ResponseWriter, r *http.Request, id string, params api.ApproveConfirmationParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if strings.TrimSpace(string(params.IdempotencyKey)) == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		apierr.WriteError(w, badRequest("invalid request body"))
		return
	}
	if strings.TrimSpace(string(body)) == "" {
		apierr.Write(w, humanApprovalRequired("agent credentials cannot approve confirmations"))
		return
	}
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	var req api.ConfirmationApproveRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	if strings.TrimSpace(req.HumanToken) == "" {
		apierr.Write(w, humanApprovalRequired("agent credentials cannot approve confirmations"))
		return
	}
	conf, err := s.approvals.ConsumeHumanToken(r.Context(), id, p.AgentID, req.HumanToken)
	if err != nil {
		apierr.Write(w, mapConfirmationError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, confirmationResponse(conf, s.appBaseURL))
}

func confirmationResponse(conf approval.Confirmation, appBaseURL string) api.ConfirmationResponse {
	resp := api.ConfirmationResponse{
		SpecVersion:    api.N11,
		ConfirmationId: conf.ID,
		Kind:           api.ConfirmationResponseKind(conf.Kind),
		Status:         api.ConfirmationResponseStatus(conf.Status),
		Deadline:       conf.Deadline,
		CreatedAt:      conf.CreatedAt,
	}
	if !conf.ApprovedAt.IsZero() {
		t := conf.ApprovedAt
		resp.ApprovedAt = &t
	}
	if strings.TrimSpace(appBaseURL) != "" {
		uri := strings.TrimRight(appBaseURL, "/") + "/confirm/" + conf.ID
		resp.VerificationUri = &uri
	}
	return resp
}

func mapConfirmationError(err error) apierr.Error {
	switch {
	case errors.Is(err, approval.ErrConfirmationNotFound):
		e := apierr.New(apierr.CodeInternal, "confirmation not found")
		e.HTTP = http.StatusNotFound
		return e
	case errors.Is(err, approval.ErrConfirmationForbidden):
		e := apierr.New(apierr.CodeForbiddenScope, "confirmation is not available for this agent")
		e.HTTP = http.StatusForbidden
		return e
	case errors.Is(err, approval.ErrConfirmationExpired), errors.Is(err, approval.ErrHumanTokenExpired):
		return apierr.New(apierr.CodeConfirmationExpired, "confirmation or human token has expired")
	case errors.Is(err, approval.ErrConfirmationMismatch),
		errors.Is(err, approval.ErrHumanTokenInvalid),
		errors.Is(err, approval.ErrHumanTokenUsed):
		return humanApprovalRequired("human_token is required and must be bound to this exact confirmation")
	case errors.Is(err, approval.ErrConfirmationNotPending):
		return apierr.New(apierr.CodeInvalidStateTransition, "confirmation is no longer pending")
	default:
		return apierr.New(apierr.CodeInternal, apierr.InternalDetail)
	}
}
