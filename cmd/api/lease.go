package main

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
)

type leaseService interface {
	Create(ctx context.Context, in lease.CreateInput) (lease.CreateResult, error)
	Sign(ctx context.Context, in lease.SignInput) (lease.SignResult, error)
	List(ctx context.Context, in lease.ListInput) ([]lease.Summary, error)
	Get(ctx context.Context, in lease.LeaseInput) (lease.Detail, error)
	GetContract(ctx context.Context, in lease.LeaseInput) (lease.ContractResult, error)
	RequestRenewal(ctx context.Context, leaseID, agentID string) (lease.RenewalResult, error)
	Renew(ctx context.Context, in lease.RenewInput) (lease.RenewalResult, error)
	Cancel(ctx context.Context, in lease.CancelInput) (lease.CancelResult, error)
	Suspend(ctx context.Context, leaseID, agentID string) (lease.TransitionResult, error)
	Resume(ctx context.Context, leaseID, agentID string) (lease.TransitionResult, error)
	RequestMigration(ctx context.Context, leaseID, agentID string) (lease.TransitionResult, error)
	DeployStatus(ctx context.Context, in lease.DeployInput) (lease.DeployStatus, error)
	TriggerDeploy(ctx context.Context, in lease.DeployInput) (lease.DeployStatus, error)
}

type leaseAPIResponse struct {
	SpecVersion  string            `json:"spec_version"`
	LeaseID      string            `json:"lease_id"`
	State        string            `json:"state"`
	Contract     contract.Contract `json:"contract"`
	ContractHash string            `json:"contract_hash"`
	HoldID       string            `json:"hold_id,omitempty"`
	LedgerSeq    int64             `json:"ledger_seq,omitempty"`
}

func parseAPIMoney(m api.Money) (money.Amount, error) {
	return money.Parse(m.Amount, m.Currency)
}

func hasScope(scopes []string, want string) bool {
	for _, scope := range scopes {
		if scope == want {
			return true
		}
	}
	return false
}

func renewalFromRequest(req *api.LeaseRenewalRequest) (*lease.RenewalOverride, error) {
	if req == nil {
		return nil, nil
	}
	ov := &lease.RenewalOverride{}
	if req.Mode != nil {
		v := string(*req.Mode)
		ov.Mode = &v
	}
	if req.RenewPeriodDays != nil {
		v := *req.RenewPeriodDays
		ov.RenewPeriodDays = &v
	}
	if req.MaxCostPerRenewal != nil {
		a, err := parseAPIMoney(*req.MaxCostPerRenewal)
		if err != nil {
			return nil, err
		}
		ov.MaxCostPerRenewal = &a
	}
	if req.IfLastPeriodActualCostPerDayLe != nil {
		a, err := parseAPIMoney(*req.IfLastPeriodActualCostPerDayLe)
		if err != nil {
			return nil, err
		}
		ov.IfLastPeriodActualCostPerDayLe = &a
	}
	if req.IfSlaRolling7dGe != nil {
		v := *req.IfSlaRolling7dGe
		ov.IfSLARolling7dGe = &v
	}
	if req.StopAfter != nil {
		v := req.StopAfter.Time.Format("2006-01-02")
		ov.StopAfter = &v
	}
	if req.NoticeHoursBeforeExpiry != nil {
		v := *req.NoticeHoursBeforeExpiry
		ov.NoticeHoursBeforeExpiry = &v
	}
	return ov, nil
}

// CreateLease implements POST /v1/leases.
func (s *apiServer) CreateLease(w http.ResponseWriter, r *http.Request, params api.CreateLeaseParams) {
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
	if s.leases == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req api.CreateLeaseRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	regionID := strings.TrimSpace(req.Region)
	nodeClass := strings.TrimSpace(req.NodeClass)
	recipeID := strings.TrimSpace(req.RecipeId)
	if regionID == "" || nodeClass == "" || recipeID == "" {
		apierr.WriteError(w, badRequest("region, node_class and recipe_id are required"))
		return
	}
	// Exactly one of period_days (day-based) and period_hours (B3-05 short
	// slot, with start) is required. Boundary failures are 400 INVALID_INPUT
	// (below-threshold is a client error, never a calendar oracle).
	isSlot := req.PeriodHours != nil && *req.PeriodHours > 0
	if isSlot {
		if intPtr0(req.PeriodDays) != 0 {
			apierr.WriteError(w, badRequest("period_days and period_hours are mutually exclusive"))
			return
		}
		if req.Start == nil {
			apierr.WriteError(w, badRequest("start is required with period_hours"))
			return
		}
	} else if intPtr0(req.PeriodDays) < 1 {
		apierr.WriteError(w, badRequest("period_days must be at least 1"))
		return
	}
	if req.CtxIn != nil && *req.CtxIn < 1 {
		apierr.WriteError(w, badRequest("ctx_in must be at least 1"))
		return
	}
	if req.CtxOut != nil && *req.CtxOut < 1 {
		apierr.WriteError(w, badRequest("ctx_out must be at least 1"))
		return
	}
	renewal, err := renewalFromRequest(req.Renewal)
	if err != nil {
		apierr.WriteError(w, badRequest("renewal money values must be valid typed Money"))
		return
	}
	in := lease.CreateInput{
		AgentID:    p.AgentID,
		Region:     regionID,
		NodeClass:  nodeClass,
		RecipeID:   recipeID,
		PeriodDays: intPtr0(req.PeriodDays),
		Renewal:    renewal,
	}
	if isSlot {
		in.PeriodHours = *req.PeriodHours
		in.Start = *req.Start
	}
	if req.CtxIn != nil {
		in.CtxIn = *req.CtxIn
	}
	if req.CtxOut != nil {
		in.CtxOut = *req.CtxOut
	}
	if req.ConfirmationId != nil {
		in.ConfirmationID = strings.TrimSpace(*req.ConfirmationId)
	}
	if req.HumanToken != nil {
		in.HumanToken = strings.TrimSpace(*req.HumanToken)
	}
	res, err := s.leases.Create(r.Context(), in)
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if res.Pending {
		writeJSON(w, http.StatusAccepted, api.PendingConfirmationResponse{
			SpecVersion:     api.N11,
			Status:          api.PendingConfirmation,
			ReasonCode:      res.ReasonCode,
			Note:            api.Note{Untrusted: false, Text: res.Note},
			ConfirmationId:  res.ConfirmationID,
			Qr:              res.QR,
			VerificationUri: res.VerificationURI,
			Deadline:        res.Deadline,
			RetryWith:       "GET /v1/confirmations/" + res.ConfirmationID,
		})
		return
	}
	writeJSON(w, http.StatusCreated, leaseAPIResponse{
		SpecVersion:  string(api.N11),
		LeaseID:      res.LeaseID,
		State:        res.State,
		Contract:     res.Contract,
		ContractHash: res.ContractHash,
	})
}

// SignLease implements POST /v1/leases/{id}/sign.
func (s *apiServer) SignLease(w http.ResponseWriter, r *http.Request, id string, params api.SignLeaseParams) {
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
	if !hasScope(p.Scopes, "lease") {
		apierr.WriteError(w, apierr.New(apierr.CodeForbiddenScope, "agent token lacks the lease scope"))
		return
	}
	if strings.TrimSpace(string(params.IdempotencyKey)) == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	if s.leases == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req api.SignLeaseRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	lesseeSig := strings.TrimSpace(req.LesseeSig)
	if lesseeSig == "" {
		apierr.WriteError(w, badRequest("lessee_sig is required"))
		return
	}
	res, err := s.leases.Sign(r.Context(), lease.SignInput{
		LeaseID:   leaseID,
		AgentID:   p.AgentID,
		LesseeSig: lesseeSig,
	})
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, leaseAPIResponse{
		SpecVersion:  string(api.N11),
		LeaseID:      res.LeaseID,
		State:        res.State,
		Contract:     res.Contract,
		ContractHash: res.ContractHash,
		HoldID:       res.HoldID,
		LedgerSeq:    res.LedgerSeq,
	})
}

func writeLeaseError(w http.ResponseWriter, err error) {
	var fitErr *pricing.FitError
	switch {
	case errors.As(err, &fitErr):
		apierr.WriteError(w, apierr.New(apierr.CodeWorkloadDoesNotFit, fitErr.Error(), fitErr.RemediationOptions...))
	case errors.Is(err, caps.ErrOverPerLeaseCap):
		apierr.WriteError(w, apierr.New(apierr.CodeOverPerLeaseCap, err.Error()))
	case errors.Is(err, caps.ErrOverMonthlyCap):
		apierr.WriteError(w, apierr.New(apierr.CodeOverMonthlyCap, err.Error()))
	case errors.Is(err, caps.ErrMaxConcurrentLeases):
		apierr.WriteError(w, apierr.New(apierr.CodeMaxConcurrentLeases, err.Error()))
	case errors.Is(err, caps.ErrInsufficientBalance), errors.Is(err, billing.ErrInsufficientBalance):
		apierr.WriteError(w, apierr.New(apierr.CodeInsufficientBalance, "insufficient available balance for the prepay hold",
			"top up the wallet with `butler wallet topup`", "reduce the lease period"))
	case errors.Is(err, caps.ErrAgentNotActive), errors.Is(err, lease.ErrAgentNotActive):
		apierr.WriteError(w, apierr.New(apierr.CodeAgentFrozen, "agent is not active"))
	case errors.Is(err, caps.ErrPolicyStale):
		apierr.WriteError(w, apierr.New(apierr.CodeInvalidStateTransition, "policy changed; retry the lease request with the current policy"))
	case errors.Is(err, region.ErrRegionMismatch):
		apierr.WriteError(w, apierr.New(apierr.CodeRegionMismatch, "lease region does not match the wallet region"))
	case errors.Is(err, money.ErrCurrencyMismatch):
		apierr.WriteError(w, apierr.New(apierr.CodeRegionMismatch, "lease currency does not match the wallet currency"))
	case errors.Is(err, region.ErrUnknownRegion),
		errors.Is(err, pricing.ErrInvalidQuote),
		errors.Is(err, pricing.ErrNoBenchmark),
		errors.Is(err, lease.ErrInvalidInput),
		errors.Is(err, contract.ErrInvalidContract),
		errors.Is(err, money.ErrInvalidAmount),
		errors.Is(err, money.ErrInvalidCurrency):
		apierr.WriteError(w, badRequest(err.Error()))
	case errors.Is(err, lease.ErrLeaseNotFound),
		errors.Is(err, lease.ErrContractNotFound),
		errors.Is(err, lease.ErrConfirmationNotFound):
		e := apierr.New(apierr.CodeInternal, "lease or confirmation not found")
		e.HTTP = http.StatusNotFound
		apierr.Write(w, e)
	case errors.Is(err, lease.ErrVersionConflict):
		apierr.WriteError(w, apierr.New(apierr.CodeInvalidStateTransition, "lease version is stale",
			"re-fetch the lease and retry with its current version"))
	case errors.Is(err, lease.ErrRenewalCalendarBlocked):
		// B3-04 (§6.15, Q2): a calendar collision on the renewal period is
		// a HARD 409 — never pending_confirmation.
		e := apierr.New(apierr.CodeNoCapacity, "the renewal period is blocked by the node's sale calendar",
			"wait for the self-use window to end or ask the owner to cancel it")
		e.HTTP = http.StatusConflict
		apierr.Write(w, e)
	case errors.Is(err, lease.ErrMigrationPlacementBlocked):
		e := apierr.New(apierr.CodeNoCapacity, "the offered migration target node is no longer available",
			"retry the request or wait for a new same-region migration offer")
		e.HTTP = http.StatusConflict
		apierr.Write(w, e)
	case errors.Is(err, lease.ErrSlotNoCapacity):
		// B3-05 (§6.15, Q2): no owned node admits the short-slot window —
		// HARD 409, never pending_confirmation, nothing written.
		e := apierr.New(apierr.CodeNoCapacity, "no sellable node admits the short-slot window on its sale calendar",
			"check the lessor's declared sale windows (length >= minimum slot) or retry for a different window")
		e.HTTP = http.StatusConflict
		apierr.Write(w, e)
	case errors.Is(err, lease.ErrRenewalDenied), errors.Is(err, billing.ErrLeaseNotActive):
		apierr.WriteError(w, apierr.New(apierr.CodeInvalidStateTransition, "lease is not in the required state"))
	case errors.Is(err, lease.ErrInvalidStateTransition):
		apierr.WriteError(w, apierr.New(apierr.CodeInvalidStateTransition, "lease is not in the required state"))
	case errors.Is(err, lease.ErrDraftExpired):
		apierr.WriteError(w, apierr.New(apierr.CodeDraftExpired, "draft lease has expired"))
	case errors.Is(err, lease.ErrConfirmationNotApproved),
		errors.Is(err, lease.ErrHumanTokenInvalid),
		errors.Is(err, lease.ErrHumanTokenUsed):
		apierr.WriteError(w, humanApprovalRequired("lease requires an approved human confirmation bound to this request"))
	case errors.Is(err, lease.ErrConfirmationExpired), errors.Is(err, lease.ErrHumanTokenExpired):
		apierr.WriteError(w, apierr.New(apierr.CodeConfirmationExpired, "confirmation or human token has expired"))
	case errors.Is(err, lease.ErrConfirmationMismatch):
		apierr.WriteError(w, apierr.New(apierr.CodeConfirmationMismatch, "confirmation does not match this lease request"))
	case errors.Is(err, lease.ErrInvalidSignature):
		apierr.WriteError(w, apierr.New(apierr.CodeContractSignatureInvalid, "lessee signature does not verify over the contract hash"))
	default:
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
	}
}
