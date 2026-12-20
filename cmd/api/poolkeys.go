package main

// Contract-scoped pool key routes (B1-05, IMPLEMENTATION.md §6.11):
// POST/GET /v1/token-contracts/{id}/keys and
// DELETE /v1/token-contracts/{id}/keys/{key_id}. They serve the same
// *endpointkeys.Service as the lease endpoint key routes, scoped to signed
// flow token contracts. The create route is show-once: the plaintext api_key
// is redacted from persisted idempotency responses.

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
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/region"
)

// poolKeyService is the contract-scoped pool key operations. It is satisfied
// by the same *endpointkeys.Service that serves the lease endpoint key routes.
type poolKeyService interface {
	CreatePoolKey(ctx context.Context, in endpointkeys.PoolKeyCreateInput) (endpointkeys.PoolKeyCreateResult, error)
	ListPoolKeys(ctx context.Context, in endpointkeys.ListPoolKeysInput) (endpointkeys.PoolKeyList, error)
	RevokePoolKey(ctx context.Context, in endpointkeys.RevokePoolKeyInput) (endpointkeys.PoolKeyRevokeResult, error)
}

func apiPoolKeyInfo(k endpointkeys.PoolKey) api.PoolKeyInfo {
	return api.PoolKeyInfo{
		KeyId:     k.ID,
		Last4:     k.Last4,
		ScopeKind: api.PoolKeyInfoScopeKind(k.ScopeKind),
		Status:    k.Status,
		CreatedAt: k.CreatedAt,
		ExpiresAt: k.ExpiresAt,
		RevokedAt: k.RevokedAt,
	}
}

// CreateTokenContractPoolKey implements POST /v1/token-contracts/{id}/keys.
// The plaintext api_key is returned once; the idempotency middleware redacts
// it before persisting the response.
func (s *apiServer) CreateTokenContractPoolKey(w http.ResponseWriter, r *http.Request, id string, params api.CreateTokenContractPoolKeyParams) {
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
	if strings.TrimSpace(string(params.IdempotencyKey)) == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	if s.poolkeys == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		apierr.WriteError(w, badRequest("request body too large or unreadable"))
		return
	}
	var req api.PoolKeyCreateRequest
	if len(bytes.TrimSpace(raw)) > 0 {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if err := decodeJSON(r, &req); err != nil {
			apierr.WriteError(w, badRequest("invalid JSON request body"))
			return
		}
	}
	in := endpointkeys.PoolKeyCreateInput{
		ContractID: contractID,
		AgentID:    p.AgentID,
		WalletID:   p.WalletID,
		ExpiresAt:  req.ExpiresAt,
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
	res, err := s.poolkeys.CreatePoolKey(r.Context(), in)
	if err != nil {
		writePoolKeyError(w, err)
		return
	}
	overlap := int(res.OverlapSeconds)
	resp := api.PoolKeyIssuedResponse{
		SpecVersion:    api.N11,
		KeyId:          res.KeyID,
		ContractId:     res.ContractID,
		ScopeKind:      api.PoolKeyIssuedResponseScopeKind(res.ScopeKind),
		ApiKey:         res.APIKey,
		Last4:          res.Last4,
		Region:         res.Region,
		CreatedAt:      res.CreatedAt,
		ExpiresAt:      res.ExpiresAt,
		OverlapSeconds: &overlap,
	}
	if len(res.RotatedKeyIDs) > 0 {
		ids := append([]string(nil), res.RotatedKeyIDs...)
		resp.RotatedKeyIds = &ids
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, resp)
}

// ListTokenContractPoolKeys implements GET /v1/token-contracts/{id}/keys.
// Metadata only: no plaintext key or hash material leaves the API.
func (s *apiServer) ListTokenContractPoolKeys(w http.ResponseWriter, r *http.Request, id string) {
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
	if s.poolkeys == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	list, err := s.poolkeys.ListPoolKeys(r.Context(), endpointkeys.ListPoolKeysInput{
		ContractID: contractID, AgentID: p.AgentID, WalletID: p.WalletID,
	})
	if err != nil {
		writePoolKeyError(w, err)
		return
	}
	keys := make([]api.PoolKeyInfo, 0, len(list.Keys))
	for _, k := range list.Keys {
		keys = append(keys, apiPoolKeyInfo(k))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.PoolKeyListResponse{
		SpecVersion: api.N11,
		ContractId:  list.ContractID,
		ScopeKind:   api.PoolKeyListResponseScopeKind(list.ScopeKind),
		Region:      list.Region,
		Keys:        keys,
	})
}

// RevokeTokenContractPoolKey implements DELETE /v1/token-contracts/{id}/keys/{key_id}.
func (s *apiServer) RevokeTokenContractPoolKey(w http.ResponseWriter, r *http.Request, id string, keyID string, params api.RevokeTokenContractPoolKeyParams) {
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
	keyID = strings.TrimSpace(keyID)
	if contractID == "" || keyID == "" {
		apierr.WriteError(w, badRequest("contract id and key id are required"))
		return
	}
	if strings.TrimSpace(string(params.IdempotencyKey)) == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	if s.poolkeys == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	if _, err := s.poolkeys.RevokePoolKey(r.Context(), endpointkeys.RevokePoolKeyInput{
		ContractID: contractID, KeyID: keyID, AgentID: p.AgentID, WalletID: p.WalletID,
	}); err != nil {
		writePoolKeyError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// writePoolKeyError maps pool key service errors to API errors. Unknown
// contract/key ids and foreign ownership collapse into a single 404 (no
// existence oracle); ErrPoolContractInvalid is a server integrity failure
// and stays 500.
func writePoolKeyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, endpointkeys.ErrInvalidInput):
		apierr.WriteError(w, badRequest("invalid pool key request"))
	case errors.Is(err, endpointkeys.ErrPoolContractNotFound),
		errors.Is(err, endpointkeys.ErrPoolKeyNotFound):
		e := apierr.New(apierr.CodeInternal, "pool key contract or key not found")
		e.HTTP = http.StatusNotFound
		apierr.Write(w, e)
	case errors.Is(err, endpointkeys.ErrPoolContractUnsigned),
		errors.Is(err, endpointkeys.ErrPoolContractKind),
		errors.Is(err, endpointkeys.ErrPoolContractNotServiceable):
		apierr.WriteError(w, apierr.New(apierr.CodeInvalidStateTransition, "token contract is not in a state that accepts pool keys"))
	case errors.Is(err, endpointkeys.ErrAgentNotActive):
		apierr.WriteError(w, apierr.New(apierr.CodeAgentFrozen, "agent is not active"))
	case errors.Is(err, region.ErrRegionMismatch), errors.Is(err, money.ErrCurrencyMismatch):
		apierr.WriteError(w, apierr.New(apierr.CodeRegionMismatch, "token contract region or currency does not match the wallet"))
	default:
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	}
}
