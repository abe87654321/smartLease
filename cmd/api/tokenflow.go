package main

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

type tokenflowService interface {
	CreateFlow(ctx context.Context, in tokenflow.CreateInput) (tokenflow.CreateResult, error)
	Sign(ctx context.Context, in tokenflow.SignInput) (tokenflow.SignResult, error)
	Get(ctx context.Context, in tokenflow.GetInput) (tokenflow.Detail, error)
}

type tokenContractAPIResponse struct {
	SpecVersion  string                      `json:"spec_version"`
	ContractID   string                      `json:"contract_id"`
	Kind         string                      `json:"kind"`
	State        string                      `json:"state"`
	Contract     tokencontract.TokenContract `json:"contract"`
	ContractHash string                      `json:"contract_hash"`
	LedgerSeq    int64                       `json:"ledger_seq,omitempty"`
}

// CreateTokenContract implements POST /v1/token-contracts.
func (s *apiServer) CreateTokenContract(w http.ResponseWriter, r *http.Request, params api.CreateTokenContractParams) {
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
	if s.tokenflow == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req api.TokenContractCreateRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	if string(req.Kind) != "flow" {
		apierr.WriteError(w, badRequest("kind must be \"flow\" in B1"))
		return
	}
	regionID := strings.TrimSpace(req.Region)
	recipeID := strings.TrimSpace(req.RecipeId)
	model := ""
	if req.Model != nil {
		model = strings.TrimSpace(*req.Model)
	}
	if regionID == "" || recipeID == "" {
		apierr.WriteError(w, badRequest("region and recipe_id are required"))
		return
	}
	res, err := s.tokenflow.CreateFlow(r.Context(), tokenflow.CreateInput{
		AgentID:  p.AgentID,
		WalletID: p.WalletID,
		Region:   regionID,
		RecipeID: recipeID,
		Model:    model,
	})
	if err != nil {
		writeTokenFlowError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, tokenContractAPIResponse{
		SpecVersion:  string(api.N11),
		ContractID:   res.ContractID,
		Kind:         res.Contract.Kind,
		State:        res.State,
		Contract:     res.Contract,
		ContractHash: res.ContractHash,
	})
}

// SignTokenContract implements POST /v1/token-contracts/{id}/sign.
func (s *apiServer) SignTokenContract(w http.ResponseWriter, r *http.Request, id string, params api.SignTokenContractParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	contractID := strings.TrimSpace(id)
	if contractID == "" {
		apierr.WriteError(w, badRequest("contract id is required"))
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
	if s.tokenflow == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req api.TokenContractSignRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	lesseeSig := strings.TrimSpace(req.LesseeSig)
	if lesseeSig == "" {
		apierr.WriteError(w, badRequest("lessee_sig is required"))
		return
	}
	res, err := s.tokenflow.Sign(r.Context(), tokenflow.SignInput{
		ContractID: contractID,
		AgentID:    p.AgentID,
		WalletID:   p.WalletID,
		LesseeSig:  lesseeSig,
	})
	if err != nil {
		writeTokenFlowError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, tokenContractAPIResponse{
		SpecVersion:  string(api.N11),
		ContractID:   res.ContractID,
		Kind:         res.Contract.Kind,
		State:        res.State,
		Contract:     res.Contract,
		ContractHash: res.ContractHash,
		LedgerSeq:    res.LedgerSeq,
	})
}

// GetTokenContract implements GET /v1/token-contracts/{id}.
func (s *apiServer) GetTokenContract(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	contractID := strings.TrimSpace(id)
	if contractID == "" {
		apierr.WriteError(w, badRequest("contract id is required"))
		return
	}
	if !hasScope(p.Scopes, "lease") {
		apierr.WriteError(w, apierr.New(apierr.CodeForbiddenScope, "agent token lacks the lease scope"))
		return
	}
	if s.tokenflow == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	res, err := s.tokenflow.Get(r.Context(), tokenflow.GetInput{
		ContractID: contractID,
		AgentID:    p.AgentID,
		WalletID:   p.WalletID,
	})
	if err != nil {
		writeTokenFlowError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, tokenContractAPIResponse{
		SpecVersion:  string(api.N11),
		ContractID:   res.ContractID,
		Kind:         res.Kind,
		State:        res.State,
		Contract:     res.Contract,
		ContractHash: res.ContractHash,
		LedgerSeq:    res.LedgerSeq,
	})
}

func writeTokenFlowError(w http.ResponseWriter, err error) {
	var fitErr *pricing.FitError
	switch {
	case errors.As(err, &fitErr):
		apierr.WriteError(w, apierr.New(apierr.CodeWorkloadDoesNotFit, fitErr.Error(), fitErr.RemediationOptions...))
	case errors.Is(err, tokenflow.ErrAgentNotActive):
		apierr.WriteError(w, apierr.New(apierr.CodeAgentFrozen, "agent is not active"))
	case errors.Is(err, region.ErrRegionMismatch), errors.Is(err, money.ErrCurrencyMismatch):
		apierr.WriteError(w, apierr.New(apierr.CodeRegionMismatch, "token contract region or currency does not match the wallet"))
	case errors.Is(err, region.ErrUnknownRegion),
		errors.Is(err, pricing.ErrInvalidQuote),
		errors.Is(err, pricing.ErrNoBenchmark),
		errors.Is(err, tokenflow.ErrInvalidInput):
		apierr.WriteError(w, badRequest(err.Error()))
	case errors.Is(err, tokenflow.ErrContractNotFound):
		e := apierr.New(apierr.CodeInternal, "token contract not found")
		e.HTTP = http.StatusNotFound
		apierr.Write(w, e)
	case errors.Is(err, tokenflow.ErrInvalidStateTransition):
		apierr.WriteError(w, apierr.New(apierr.CodeInvalidStateTransition, "token contract is not in the required state"))
	case errors.Is(err, tokenflow.ErrInvalidSignature):
		apierr.WriteError(w, apierr.New(apierr.CodeContractSignatureInvalid, "lessee signature does not verify over the contract hash"))
	case errors.Is(err, tokenflow.ErrContractInvalid):
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	default:
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	}
}
