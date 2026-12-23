// B5-11 contract route choice and append-only route trail
// (docs/PERFORMANCE-BILLBOARD-BUILD.md §7/§8.1): the three agent-facing
// routes on /v1/token-contracts/{id}. Only the owner web page (B5-14) can
// lock a choice; no request field here can set owner_locked, and the
// generated request schema has no lock field (decodeJSON rejects unknown
// fields).
package main

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/routelog"
	"github.com/ql/compute-lease/internal/tokenflow"
)

type routeChoiceService interface {
	GetRoutePreference(ctx context.Context, in tokenflow.GetInput) (tokenflow.PreferenceView, error)
	SetRoutePreference(ctx context.Context, in tokenflow.SetPreferenceInput) (tokenflow.PreferenceView, error)
	ListRouteChanges(ctx context.Context, in tokenflow.RouteChangesInput) (tokenflow.RouteChangesResult, error)
}

func routePreferenceToAPI(v tokenflow.PreferenceView) api.RoutePreferenceResponse {
	resp := api.RoutePreferenceResponse{
		SpecVersion: api.N11,
		ContractId:  v.ContractID,
		Mode:        api.RoutePreferenceResponseMode(v.Mode),
		Fallback:    api.RoutePreferenceResponseFallback(v.Fallback),
		RequestType: api.RoutePreferenceResponseRequestType(v.RequestType),
		OwnerLocked: v.OwnerLocked,
		Version:     v.Version,
	}
	if v.OfferID != "" {
		offer := v.OfferID
		resp.OfferId = &offer
	}
	if v.SetByKind != "" {
		kind := api.RoutePreferenceResponseSetByKind(v.SetByKind)
		resp.SetByKind = &kind
	}
	if v.SetByID != "" {
		setBy := v.SetByID
		resp.SetById = &setBy
	}
	if !v.UpdatedAt.IsZero() {
		at := v.UpdatedAt
		resp.UpdatedAt = &at
	}
	return resp
}

func writeRouteChoiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, tokenflow.ErrContractNotFound):
		e := apierr.New(apierr.CodeInternal, "not found")
		e.HTTP = http.StatusNotFound
		apierr.Write(w, e)
	case errors.Is(err, tokenflow.ErrPreferenceLocked):
		apierr.WriteError(w, apierr.New(apierr.CodeHumanApprovalRequired,
			"route choice is locked by the owner; only the owner web page can change it"))
	case errors.Is(err, tokenflow.ErrPreferenceVersionConflict):
		apierr.WriteError(w, apierr.New(apierr.CodeInvalidStateTransition,
			"route preference version conflict; re-read and retry with the current version"))
	case errors.Is(err, tokenflow.ErrOfferNotForContract):
		apierr.WriteError(w, badRequest("offer does not match this contract's variant; a new contract is needed"))
	case errors.Is(err, tokenflow.ErrInvalidInput):
		apierr.WriteError(w, badRequest("invalid route preference request"))
	case errors.Is(err, tokenflow.ErrContractInvalid):
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	default:
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	}
}

// GetRoutePreference implements GET /v1/token-contracts/{id}/route-preference.
func (s *apiServer) GetRoutePreference(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if !hasScope(p.Scopes, "lease") {
		apierr.WriteError(w, apierr.New(apierr.CodeForbiddenScope, "agent token lacks the lease scope"))
		return
	}
	contractID := strings.TrimSpace(id)
	if contractID == "" {
		apierr.WriteError(w, badRequest("contract id is required"))
		return
	}
	if s.routeChoice == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	res, err := s.routeChoice.GetRoutePreference(r.Context(), tokenflow.GetInput{
		ContractID: contractID, AgentID: p.AgentID, WalletID: p.WalletID,
	})
	if err != nil {
		writeRouteChoiceError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, routePreferenceToAPI(res))
}

// PutRoutePreference implements PUT /v1/token-contracts/{id}/route-preference.
func (s *apiServer) PutRoutePreference(w http.ResponseWriter, r *http.Request, id string, params api.PutRoutePreferenceParams) {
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
	contractID := strings.TrimSpace(id)
	if contractID == "" {
		apierr.WriteError(w, badRequest("contract id is required"))
		return
	}
	if s.routeChoice == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req api.RoutePreferenceUpdateRequest
	if err := decodeJSON(r, &req); err != nil {
		// Unknown fields (including any lock field such as owner_locked or
		// locked) are rejected here with a server-fixed 400.
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	in := tokenflow.SetPreferenceInput{
		ContractID:      contractID,
		AgentID:         p.AgentID,
		WalletID:        p.WalletID,
		Mode:            string(req.Mode),
		ExpectedVersion: req.ExpectedVersion,
	}
	if req.OfferId != nil {
		in.OfferID = *req.OfferId
	}
	if req.Fallback != nil {
		in.Fallback = string(*req.Fallback)
	}
	if req.RequestType != nil {
		in.RequestType = string(*req.RequestType)
	}
	if req.Note != nil {
		in.Note = *req.Note
	}
	res, err := s.routeChoice.SetRoutePreference(r.Context(), in)
	if err != nil {
		writeRouteChoiceError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, routePreferenceToAPI(res))
}

func routeOfferRefToAPI(v *tokenflow.RouteOfferRefView) *api.RouteOfferRef {
	if v == nil || v.OfferID == "" {
		return nil
	}
	out := &api.RouteOfferRef{OfferId: v.OfferID}
	if v.Provider != nil {
		out.Provider = &api.Note{Untrusted: v.Provider.Untrusted, Text: v.Provider.Text}
	}
	return out
}

// routePreferenceToSnapshot converts a stored preference snapshot to the
// wire shape (route_preferences minus bookkeeping columns).
func routePreferenceToSnapshot(v *routelog.Preference) *api.RoutePreference {
	if v == nil {
		return nil
	}
	out := &api.RoutePreference{
		Mode:        api.RoutePreferenceMode(v.Mode),
		Fallback:    api.RoutePreferenceFallback(v.Fallback),
		RequestType: api.RoutePreferenceRequestType(v.RequestType),
		OwnerLocked: v.OwnerLocked,
	}
	if v.OfferID != "" {
		offer := v.OfferID
		out.OfferId = &offer
	}
	return out
}

// ListRouteChanges implements GET /v1/token-contracts/{id}/route-changes.
func (s *apiServer) ListRouteChanges(w http.ResponseWriter, r *http.Request, id string, params api.ListRouteChangesParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if !hasScope(p.Scopes, "lease") {
		apierr.WriteError(w, apierr.New(apierr.CodeForbiddenScope, "agent token lacks the lease scope"))
		return
	}
	contractID := strings.TrimSpace(id)
	if contractID == "" {
		apierr.WriteError(w, badRequest("contract id is required"))
		return
	}
	if s.routeChoice == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	in := tokenflow.RouteChangesInput{
		ContractID: contractID, AgentID: p.AgentID, WalletID: p.WalletID,
	}
	if params.Before != nil {
		in.Before = *params.Before
	}
	if params.Limit != nil {
		in.Limit = *params.Limit
	}
	res, err := s.routeChoice.ListRouteChanges(r.Context(), in)
	if err != nil {
		writeRouteChoiceError(w, err)
		return
	}
	changes := make([]api.RouteChange, 0, len(res.Changes))
	for _, c := range res.Changes {
		changes = append(changes, routeChangeToAPI(c))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.RouteChangesResponse{
		SpecVersion: api.N11,
		ContractId:  contractID,
		Changes:     changes,
		NextBefore:  res.NextBefore,
		HasMore:     res.HasMore,
	})
}

// routeChangeToAPI maps one route_changes trail view to the API shape.
func routeChangeToAPI(c tokenflow.RouteChangeView) api.RouteChange {
	item := api.RouteChange{
		Id:   "rc_" + strconv.FormatInt(c.ID, 10),
		At:   c.At,
		Kind: c.Kind,
		Actor: api.RouteActor{
			Kind: api.RouteActorKind(c.Actor.Kind),
		},
		From:   routeOfferRefToAPI(c.From),
		To:     routeOfferRefToAPI(c.To),
		Before: routePreferenceToSnapshot(c.Before),
		After:  routePreferenceToSnapshot(c.After),
		Reason: api.RouteReason{
			Code:      c.Reason.Code,
			Text:      c.Reason.Text,
			Params:    c.Reason.Params,
			Untrusted: c.Reason.Untrusted,
		},
	}
	if c.Actor.ID != "" {
		actorID := c.Actor.ID
		item.Actor.Id = &actorID
	}
	if item.Reason.Params == nil {
		item.Reason.Params = map[string]string{}
	}
	if c.Note != "" {
		item.Note = &api.Note{Untrusted: true, Text: c.Note}
	}
	if c.SessionID != "" {
		sid := c.SessionID
		item.SessionId = &sid
	}
	if c.SnapshotID > 0 {
		snap := c.SnapshotID
		item.BoardSnapshotId = &snap
	}
	return item
}
