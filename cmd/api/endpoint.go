package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/endpointkeys"
)

type endpointService interface {
	CreateKey(ctx context.Context, in endpointkeys.CreateInput) (endpointkeys.CreateResult, error)
	GetEndpoint(ctx context.Context, in endpointkeys.GetInput) (endpointkeys.Endpoint, error)
	RevokeKey(ctx context.Context, in endpointkeys.RevokeInput) (endpointkeys.RevokeResult, error)
}

func apiEndpointKeyInfo(k endpointkeys.Key) api.EndpointKeyInfo {
	info := api.EndpointKeyInfo{
		KeyId:     k.ID,
		Last4:     k.Last4,
		Status:    k.Status,
		CreatedAt: k.CreatedAt,
		ExpiresAt: k.ExpiresAt,
		RevokedAt: k.RevokedAt,
	}
	if len(k.IPAllow) > 0 {
		ips := make([]string, len(k.IPAllow))
		for i, p := range k.IPAllow {
			ips[i] = p.String()
		}
		info.IpAllow = &ips
	}
	return info
}

// GetLeaseEndpoint implements GET /v1/leases/{id}/endpoint.
func (s *apiServer) GetLeaseEndpoint(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	leaseID := strings.TrimSpace(id)
	if leaseID == "" {
		apierr.WriteError(w, badRequest("lease id is required"))
		return
	}
	if s.endpoints == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	endpoint, err := s.endpoints.GetEndpoint(r.Context(), endpointkeys.GetInput{
		LeaseID: leaseID, AgentID: p.AgentID, WalletID: p.WalletID,
	})
	if err != nil {
		writeEndpointError(w, err)
		return
	}
	keys := make([]api.EndpointKeyInfo, 0, len(endpoint.Keys))
	for _, k := range endpoint.Keys {
		keys = append(keys, apiEndpointKeyInfo(k))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.EndpointResponse{
		SpecVersion: api.N11,
		LeaseId:     endpoint.LeaseID,
		Url:         endpoint.URL,
		Model:       endpoint.Model,
		Status:      endpoint.Status,
		Keys:        keys,
	})
}

// CreateLeaseEndpointKey implements POST /v1/leases/{id}/endpoint/keys. The
// plaintext api_key is returned once; the idempotency middleware redacts it
// before persisting the response.
func (s *apiServer) CreateLeaseEndpointKey(w http.ResponseWriter, r *http.Request, id string, params api.CreateLeaseEndpointKeyParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if !hasScope(p.Scopes, "lease") {
		apierr.WriteError(w, apierr.New(apierr.CodeForbiddenScope, "agent token lacks the lease scope"))
		return
	}
	leaseID := strings.TrimSpace(id)
	if leaseID == "" {
		apierr.WriteError(w, badRequest("lease id is required"))
		return
	}
	if strings.TrimSpace(string(params.IdempotencyKey)) == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	if s.endpoints == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		apierr.WriteError(w, badRequest("request body too large or unreadable"))
		return
	}
	var req api.CreateEndpointKeyRequest
	if len(bytes.TrimSpace(raw)) > 0 {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if err := decodeJSON(r, &req); err != nil {
			apierr.WriteError(w, badRequest("invalid JSON request body"))
			return
		}
	}
	in := endpointkeys.CreateInput{
		LeaseID:   leaseID,
		AgentID:   p.AgentID,
		WalletID:  p.WalletID,
		ExpiresAt: req.ExpiresAt,
	}
	if req.OverlapSeconds != nil {
		secs := *req.OverlapSeconds
		if secs < 0 || secs > int(endpointkeys.MaxOverlap/time.Second) {
			apierr.WriteError(w, badRequest("overlap_seconds must be between 0 and 86400"))
			return
		}
		d := time.Duration(secs) * time.Second
		in.Overlap = &d
	}
	if req.IpAllow != nil && len(*req.IpAllow) > 0 {
		// Audit M1: behind frp the gateway sees only frpc's loopback address,
		// so an allow-list cannot be enforced yet. Reject it explicitly rather
		// than storing metadata that gives users false protection.
		e := apierr.New(apierr.CodeInternal, "ip_allow is not enforced yet and is rejected",
			"remove ip_allow from this request; IP allow-lists will be accepted after node gateway client-IP forwarding is enabled")
		e.HTTP = http.StatusBadRequest
		apierr.Write(w, e)
		return
	}
	res, err := s.endpoints.CreateKey(r.Context(), in)
	if err != nil {
		writeEndpointError(w, err)
		return
	}
	resp := api.EndpointKeyCreatedResponse{
		SpecVersion: api.N11,
		LeaseId:     res.Key.LeaseID,
		KeyId:       res.Key.ID,
		ApiKey:      res.APIKey,
		Last4:       res.Key.Last4,
		Status:      res.Key.Status,
		CreatedAt:   res.Key.CreatedAt,
		ExpiresAt:   res.Key.ExpiresAt,
		Url:         res.URL,
		Model:       res.Model,
		LeaseStatus: res.LeaseStatus,
	}
	if len(res.Key.IPAllow) > 0 {
		ips := make([]string, len(res.Key.IPAllow))
		for i, pfx := range res.Key.IPAllow {
			ips[i] = pfx.String()
		}
		resp.IpAllow = &ips
	}
	if len(res.RotatedKeyIDs) > 0 {
		ids := append([]string(nil), res.RotatedKeyIDs...)
		resp.RotatedKeyIds = &ids
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, resp)
}

// RevokeLeaseEndpointKey implements DELETE /v1/leases/{id}/endpoint/keys/{key_id}.
func (s *apiServer) RevokeLeaseEndpointKey(w http.ResponseWriter, r *http.Request, id string, keyID string, params api.RevokeLeaseEndpointKeyParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if !hasScope(p.Scopes, "lease") {
		apierr.WriteError(w, apierr.New(apierr.CodeForbiddenScope, "agent token lacks the lease scope"))
		return
	}
	leaseID := strings.TrimSpace(id)
	keyID = strings.TrimSpace(keyID)
	if leaseID == "" || keyID == "" {
		apierr.WriteError(w, badRequest("lease id and key id are required"))
		return
	}
	if strings.TrimSpace(string(params.IdempotencyKey)) == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	if s.endpoints == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	if _, err := s.endpoints.RevokeKey(r.Context(), endpointkeys.RevokeInput{
		LeaseID: leaseID, KeyID: keyID, AgentID: p.AgentID, WalletID: p.WalletID,
	}); err != nil {
		writeEndpointError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func writeEndpointError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, endpointkeys.ErrIPAllowUnsupported):
		e := apierr.New(apierr.CodeInternal, "ip_allow is not enforced yet and is rejected",
			"remove ip_allow from this request; IP allow-lists will be accepted after node gateway client-IP forwarding is enabled")
		e.HTTP = http.StatusBadRequest
		apierr.Write(w, e)
	case errors.Is(err, endpointkeys.ErrInvalidInput):
		apierr.WriteError(w, badRequest("invalid endpoint key request"))
	case errors.Is(err, endpointkeys.ErrLeaseNotFound):
		e := apierr.New(apierr.CodeInternal, "lease not found")
		e.HTTP = http.StatusNotFound
		apierr.Write(w, e)
	case errors.Is(err, endpointkeys.ErrKeyNotFound):
		e := apierr.New(apierr.CodeInternal, "endpoint key not found")
		e.HTTP = http.StatusNotFound
		apierr.Write(w, e)
	case errors.Is(err, endpointkeys.ErrAgentNotActive):
		apierr.WriteError(w, apierr.New(apierr.CodeAgentFrozen, "agent is not active"))
	case errors.Is(err, endpointkeys.ErrLeaseNotActive):
		apierr.WriteError(w, apierr.New(apierr.CodeInvalidStateTransition, "lease is not in a state that accepts endpoint keys"))
	default:
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	}
}
