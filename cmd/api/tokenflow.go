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
	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

type tokenflowService interface {
	CreateFlow(ctx context.Context, in tokenflow.CreateInput) (tokenflow.CreateResult, error)
	CreatePlan(ctx context.Context, in tokenflow.PlanCreateInput) (tokenflow.CreateResult, error)
	Sign(ctx context.Context, in tokenflow.SignInput) (tokenflow.SignResult, error)
	Get(ctx context.Context, in tokenflow.GetInput) (tokenflow.Detail, error)
	CreateSession(ctx context.Context, in tokenflow.SessionInput) (tokenflow.SessionResult, error)
}

type tokenContractAPIResponse struct {
	SpecVersion  string                      `json:"spec_version"`
	ContractID   string                      `json:"contract_id"`
	Kind         string                      `json:"kind"`
	State        string                      `json:"state"`
	Contract     tokencontract.TokenContract `json:"contract"`
	ContractHash string                      `json:"contract_hash"`
	LedgerSeq    int64                       `json:"ledger_seq,omitempty"`
	// PlanState is the purchased plan state (B2-04): present only for a
	// signed kind-plan contract, absent for drafts and flow contracts.
	PlanState *tokenflow.PlanState `json:"plan_state,omitempty"`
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
	kind := string(req.Kind)
	if kind != "flow" && kind != "plan" {
		apierr.WriteError(w, badRequest("kind must be \"flow\" or \"plan\""))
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
	var (
		res tokenflow.CreateResult
		err error
	)
	if kind == "flow" {
		res, err = s.tokenflow.CreateFlow(r.Context(), tokenflow.CreateInput{
			AgentID:  p.AgentID,
			WalletID: p.WalletID,
			Region:   regionID,
			RecipeID: recipeID,
			Model:    model,
		})
	} else {
		// Plan (B2-04): the plan term is required; the price is never a
		// client field — the service computes it from the catalog.
		if req.QuotaIn == nil || req.QuotaOut == nil || req.QuotaCache == nil ||
			req.ValidDays == nil || req.MaxConcurrency == nil || req.MaxContext == nil ||
			req.OverflowPolicy == nil {
			apierr.WriteError(w, badRequest("quota_in, quota_out, quota_cache, valid_days, max_concurrency, max_context and overflow_policy are required for kind=plan"))
			return
		}
		benchmarkID := ""
		if req.BenchmarkId != nil {
			benchmarkID = strings.TrimSpace(*req.BenchmarkId)
		}
		res, err = s.tokenflow.CreatePlan(r.Context(), tokenflow.PlanCreateInput{
			AgentID:        p.AgentID,
			WalletID:       p.WalletID,
			Region:         regionID,
			RecipeID:       recipeID,
			Model:          model,
			QuotaIn:        *req.QuotaIn,
			QuotaOut:       *req.QuotaOut,
			QuotaCache:     *req.QuotaCache,
			ValidDays:      *req.ValidDays,
			MaxConcurrency: *req.MaxConcurrency,
			MaxContext:     *req.MaxContext,
			OverflowPolicy: string(*req.OverflowPolicy),
			BenchmarkID:    benchmarkID,
		})
	}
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
		PlanState:    res.PlanState,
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
		PlanState:    res.PlanState,
	})
}

// CreateTokenSession implements POST /v1/token/sessions. The session key is
// shown once: the plaintext is returned only in the 201 response; the
// idempotency middleware redacts session_key before persisting the response
// (tokenflow.RedactSessionResponse), and the database stores the hash only.
func (s *apiServer) CreateTokenSession(w http.ResponseWriter, r *http.Request, params api.CreateTokenSessionParams) {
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
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		apierr.WriteError(w, badRequest("request body too large or unreadable"))
		return
	}
	var req api.TokenSessionCreateRequest
	if len(bytes.TrimSpace(raw)) > 0 {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if err := decodeJSON(r, &req); err != nil {
			apierr.WriteError(w, badRequest("invalid JSON request body"))
			return
		}
	}
	// B5-06 aiming: the deployment_id field is probe-only. Checked here,
	// before any pool-key lookup or service call, so a non-probe agent gets
	// 403 FORBIDDEN_SCOPE without learning whether anything exists.
	var targetDeploymentID string
	if req.DeploymentId != nil {
		if _, allowed := s.perfProbeAgentIDs[p.AgentID]; !allowed {
			apierr.WriteError(w, apierr.New(apierr.CodeForbiddenScope, "agent token may not target a deployment"))
			return
		}
		targetDeploymentID = strings.TrimSpace(*req.DeploymentId)
	}
	poolKey := strings.TrimSpace(req.PoolKey)
	if poolKey == "" {
		apierr.WriteError(w, badRequest("pool_key is required"))
		return
	}
	var ttl *time.Duration
	if req.TtlSeconds != nil {
		secs := *req.TtlSeconds
		if secs < int(tokenflow.MinSessionTTL/time.Second) || secs > int(tokenflow.MaxSessionTTL/time.Second) {
			apierr.WriteError(w, badRequest("ttl_seconds must be between 60 and 86400"))
			return
		}
		d := time.Duration(secs) * time.Second
		ttl = &d
	}
	// B4-02: the client's routing strategy (absent = the server default,
	// resolved to "cheapest" by the router's parse gate — an unknown value
	// is a 400 INVALID_INPUT, never a capacity condition).
	var strategy string
	if req.Strategy != nil {
		strategy = string(*req.Strategy)
	}
	var offerID, fallback string
	if req.OfferId != nil {
		trimmed := strings.TrimSpace(*req.OfferId)
		if trimmed == "" || len(trimmed) > 64 {
			apierr.WriteError(w, badRequest("offer_id must be 1..64 characters"))
			return
		}
		offerID = trimmed
	}
	if req.Fallback != nil {
		fallback = strings.TrimSpace(string(*req.Fallback))
	}
	res, err := s.tokenflow.CreateSession(r.Context(), tokenflow.SessionInput{
		AgentID:      p.AgentID,
		WalletID:     p.WalletID,
		PoolKey:      poolKey,
		Strategy:     strategy,
		OfferID:      offerID,
		Fallback:     fallback,
		TTL:          ttl,
		DeploymentID: targetDeploymentID,
	})
	if err != nil {
		writeTokenFlowSessionError(w, err)
		return
	}
	// B4-02: the routing outcome. The router never returns nil slices for a
	// successful selection, so the response mirrors the session-row JSON
	// invariant: [] rather than null. No key material in any of it.
	scoreComponents := make([]api.RouterScoreComponent, 0, len(res.ScoreComponents))
	for _, c := range res.ScoreComponents {
		ac := api.RouterScoreComponent{DeploymentId: c.DeploymentID, Score: c.Score}
		if len(c.Terms) > 0 {
			terms := make(map[string]string, len(c.Terms))
			for k, v := range c.Terms {
				terms[k] = v
			}
			ac.Terms = &terms
		}
		scoreComponents = append(scoreComponents, ac)
	}
	reasons := make([]api.RouterReason, 0, len(res.Reasons))
	for _, rs := range res.Reasons {
		ar := api.RouterReason{Text: rs.Text}
		if rs.LessorName != "" {
			name := rs.LessorName
			untrusted := rs.Untrusted // hard rule 7: agent-supplied, always labelled
			ar.LessorDisplayName = &name
			ar.Untrusted = &untrusted
		}
		reasons = append(reasons, ar)
	}
	respStrategy := api.TokenSessionResponseStrategy(res.Strategy)
	var boardSnapshotID *int64
	if res.BoardSnapshotID > 0 {
		snap := res.BoardSnapshotID
		boardSnapshotID = &snap
	}
	var change *api.RouteChange
	if res.Change != nil {
		c := routeChangeToAPI(*res.Change)
		change = &c
	}
	provider := api.Note{Text: res.Provider.Text, Untrusted: res.Provider.Untrusted}
	respOfferID := res.OfferID
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, api.TokenSessionResponse{
		SpecVersion:       api.N11,
		SessionId:         res.SessionID,
		ContractId:        res.ContractID,
		NodeUrl:           res.NodeURL,
		SessionKey:        res.SessionKey,
		Model:             res.Model,
		ExpiresAt:         res.ExpiresAt,
		SessionTtlSeconds: int(res.TTLSeconds),
		Strategy:          &respStrategy,
		ScoreComponents:   &scoreComponents,
		Reasons:           &reasons,
		OfferId:           &respOfferID,
		Provider:          &provider,
		BoardSnapshotId:   boardSnapshotID,
		Change:            change,
	})
}

// writeTokenFlowSessionError maps session resolution service errors to API
// errors. Unknown, revoked, expired and foreign pool keys collapse into one
// 401 (no existence oracle); no active deployment is 503 NO_CAPACITY; a plan
// at/over its signed max_concurrency is 409 NO_CAPACITY (B2-01 ruling 6: a
// concurrency conflict the client can retry, unlike missing capacity); an
// expired/refunded plan is 409 INVALID_STATE_TRANSITION; an admission
// invariant violation (a deployment admitted from another region) is a
// contract integrity failure, 500.
func writeTokenFlowSessionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, tokenflow.ErrInvalidInput):
		apierr.WriteError(w, badRequest("invalid token session request"))
	case errors.Is(err, endpointkeys.ErrPoolKeyNotFound):
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "pool key rejected"))
	case errors.Is(err, endpointkeys.ErrAgentNotActive):
		apierr.WriteError(w, apierr.New(apierr.CodeAgentFrozen, "agent is not active"))
	case errors.Is(err, tokenflow.ErrPreferenceLocked):
		apierr.WriteError(w, apierr.New(apierr.CodeHumanApprovalRequired, "route choice is locked by the owner; only the owner web page can change it"))
	case errors.Is(err, tokenflow.ErrPinnedUnavailable):
		e := apierr.New(apierr.CodeNoCapacity, "no session was opened: the pinned or requested offer could not accept it and the saved choice says to stop", "choose another provider or change the route preference")
		e.HTTP = http.StatusConflict
		apierr.Write(w, e)
	case errors.Is(err, tokenflow.ErrSessionContractKind):
		apierr.WriteError(w, apierr.New(apierr.CodeInvalidStateTransition, "token contract kind does not support token sessions"))
	case errors.Is(err, tokenflow.ErrPlanConcurrentLimitExceeded):
		e := apierr.New(apierr.CodeNoCapacity, "plan max_concurrency reached; no session created", "wait for a session to expire or revoke one and retry")
		e.HTTP = http.StatusConflict
		apierr.Write(w, e)
	case errors.Is(err, tokenflow.ErrPlanNotServiceable):
		// B4-02: the throttle rejection joins expired/refunded at creation
		// (409 INVALID_STATE_TRANSITION); existing sessions of a throttled
		// plan keep B2's per-request gateway 429 CAP_REACHED.
		apierr.WriteError(w, apierr.New(apierr.CodeInvalidStateTransition, "plan is expired, refunded or throttled; no new sessions"))
	case errors.Is(err, tokenflow.ErrCalendarNoCapacity):
		// B3-04 (§6.15, Q2): deployments exist but no node admits the
		// session window under the sale-calendar gate — a HARD 409, never a
		// 503 retry (the calendar is the reason, not transient capacity).
		e := apierr.New(apierr.CodeNoCapacity, "no node can serve the session window under its sale calendar",
			"wait for the self-use window to end or ask the owner to cancel it")
		e.HTTP = http.StatusConflict
		apierr.Write(w, e)
	case errors.Is(err, tokenflow.ErrNoCapacity):
		apierr.WriteError(w, apierr.New(apierr.CodeNoCapacity, "no active pool deployment for the contract workload", "retry later or raise the workload to the platform"))
	case errors.Is(err, region.ErrRegionMismatch), errors.Is(err, money.ErrCurrencyMismatch):
		apierr.WriteError(w, apierr.New(apierr.CodeRegionMismatch, "token contract region or currency does not match the wallet"))
	case errors.Is(err, endpointkeys.ErrPoolContractInvalid),
		errors.Is(err, tokenflow.ErrContractInvalid):
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	default:
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	}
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
	case errors.Is(err, caps.ErrOverPerLeaseCap):
		apierr.WriteError(w, apierr.New(apierr.CodeOverPerLeaseCap, "plan purchase exceeds the per-lease spend cap", "reduce the plan quotas or request a higher cap via a new human-approved policy"))
	case errors.Is(err, caps.ErrOverMonthlyCap):
		apierr.WriteError(w, apierr.New(apierr.CodeOverMonthlyCap, "plan purchase would exceed the monthly spend cap", "reduce the plan quotas or wait for the billing month to reset"))
	case errors.Is(err, caps.ErrInsufficientBalance):
		apierr.WriteError(w, apierr.New(apierr.CodeInsufficientBalance, "insufficient wallet balance for the plan purchase", "top up the wallet and retry"))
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
