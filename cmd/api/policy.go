package main

import (
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
)

// GetPolicy implements GET /v1/policy.
func (s *apiServer) GetPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	pol, err := s.policies.Get(r.Context(), p.AgentID)
	if err != nil {
		apierr.Write(w, mapPolicyError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.PolicyResponse{
		SpecVersion: api.N11,
		Policy:      policyToAPI(pol),
	})
}

// ProposePolicy implements POST /v1/policy/proposals.
func (s *apiServer) ProposePolicy(w http.ResponseWriter, r *http.Request, params api.ProposePolicyParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if strings.TrimSpace(string(params.IdempotencyKey)) == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req api.PolicyProposalRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	proposed, err := policyFromRequest(req)
	if err != nil {
		apierr.WriteError(w, mapPolicyError(err))
		return
	}
	res, err := s.policies.Propose(r.Context(), p.AgentID, proposed)
	if err != nil {
		apierr.Write(w, mapPolicyError(err))
		return
	}
	changes := make([]api.PolicyChange, 0, len(res.Changes))
	for _, c := range res.Changes {
		changes = append(changes, api.PolicyChange{Field: c.Field, Current: c.Current, Proposed: c.Proposed})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, api.PolicyProposalResponse{
		SpecVersion:     api.N11,
		ProposalId:      res.ProposalID,
		ConfirmationId:  res.ConfirmationID,
		Status:          api.PolicyProposalResponseStatusPending,
		ProposedPolicy:  policyToAPI(res.Policy),
		Changes:         changes,
		VerificationUri: s.appBaseURL + "/confirm/" + res.ConfirmationID,
		ExpiresAt:       res.ExpiresAt,
		PolicyBodyHash:  "sha256:" + hex.EncodeToString(res.BodyHash[:]),
	})
}

// ApprovePolicyProposal implements POST /v1/policy/proposals/{id}/approve.
// Agent credentials alone can never approve: a human_token bound to the
// proposal's confirmation is mandatory (SI-3).
func (s *apiServer) ApprovePolicyProposal(w http.ResponseWriter, r *http.Request, id string, params api.ApprovePolicyProposalParams) {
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
		apierr.Write(w, humanApprovalRequired("agent credentials cannot approve policy proposals"))
		return
	}
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	var req api.PolicyProposalApproveRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	if strings.TrimSpace(req.HumanToken) == "" {
		apierr.Write(w, humanApprovalRequired("agent credentials cannot approve policy proposals"))
		return
	}
	pol, err := s.policies.Approve(r.Context(), id, p.AgentID, req.HumanToken)
	if err != nil {
		apierr.Write(w, mapPolicyError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.PolicyResponse{
		SpecVersion: api.N11,
		Policy:      policyToAPI(pol),
	})
}

func humanApprovalRequired(detail string) apierr.Error {
	return apierr.New(apierr.CodeHumanApprovalRequired, detail, "open the /confirm link on the user's phone to approve")
}

func mapPolicyError(err error) apierr.Error {
	switch {
	case errors.Is(err, policy.ErrInvalidPolicy),
		errors.Is(err, money.ErrInvalidAmount),
		errors.Is(err, money.ErrInvalidCurrency),
		errors.Is(err, money.ErrCurrencyMismatch):
		return badRequest("invalid policy: " + err.Error())
	case errors.Is(err, policy.ErrHumanApprovalRequired),
		errors.Is(err, policy.ErrHumanTokenInvalid),
		errors.Is(err, policy.ErrHumanTokenUsed),
		errors.Is(err, policy.ErrConfirmationMismatch):
		return humanApprovalRequired("human_token is required and must be bound to this exact policy proposal")
	case errors.Is(err, policy.ErrHumanTokenExpired),
		errors.Is(err, policy.ErrConfirmationExpired),
		errors.Is(err, policy.ErrProposalExpired):
		return apierr.New(apierr.CodeConfirmationExpired, "confirmation or human token has expired")
	case errors.Is(err, policy.ErrProposalNotFound), errors.Is(err, policy.ErrNotFound):
		e := apierr.New(apierr.CodeInternal, "policy or proposal not found")
		e.HTTP = http.StatusNotFound
		return e
	case errors.Is(err, policy.ErrProposalStale), errors.Is(err, policy.ErrProposalNotPending):
		return apierr.New(apierr.CodeInvalidStateTransition, "policy proposal is no longer pending")
	case errors.Is(err, policy.ErrAgentNotActive):
		return apierr.New(apierr.CodeAgentFrozen, "agent is not active")
	default:
		return apierr.New(apierr.CodeInternal, apierr.InternalDetail)
	}
}

func policyToAPI(p policy.Policy) api.Policy {
	caps := api.Caps{
		MaxConcurrentLeases:    p.Caps.MaxConcurrentLeases,
		SpendPerLeaseMax:       apiMoneyString(p.Caps.SpendPerLeaseMax, p.Currency),
		SpendPerMonthMax:       apiMoneyString(p.Caps.SpendPerMonthMax, p.Currency),
		UsagePerLeasePerDayMax: apiMoneyString(p.Caps.UsagePerLeasePerDayMax, p.Currency),
	}
	renewal := api.PolicyRenewal{
		Mode:              api.PolicyRenewalMode(p.Renewal.Mode),
		RenewPeriodDays:   p.Renewal.RenewPeriodDays,
		MaxCostPerRenewal: apiMoneyString(p.Renewal.MaxCostPerRenewal, p.Currency),
	}
	if p.Renewal.IfLastPeriodActualCostPerDayLe != "" {
		m := apiMoneyString(p.Renewal.IfLastPeriodActualCostPerDayLe, p.Currency)
		renewal.IfLastPeriodActualCostPerDayLe = &m
	}
	if p.Renewal.IfSLARolling7dGe != "" {
		v := p.Renewal.IfSLARolling7dGe
		renewal.IfSlaRolling7dGe = &v
	}
	if p.Renewal.StopAfter != "" {
		if t, err := time.Parse("2006-01-02", p.Renewal.StopAfter); err == nil {
			d := openapi_types.Date{Time: t}
			renewal.StopAfter = &d
		}
	}
	out := api.Policy{
		Agent:    p.Agent,
		Version:  p.Version,
		Currency: p.Currency,
		Caps:     caps,
		Renewal:  renewal,
	}
	if p.Topup != nil {
		out.Topup = &api.PolicyTopup{
			Enabled:        p.Topup.Enabled,
			IfBalanceBelow: apiMoneyString(p.Topup.IfBalanceBelow, p.Currency),
			MaxTopup:       apiMoneyString(p.Topup.MaxTopup, p.Currency),
		}
	}
	if len(p.ConfirmRequired) > 0 {
		items := make([]api.PolicyConfirmRequired, 0, len(p.ConfirmRequired))
		for _, item := range p.ConfirmRequired {
			items = append(items, api.PolicyConfirmRequired(item))
		}
		out.ConfirmRequired = &items
	}
	if p.Notify != nil {
		out.Notify = &api.PolicyNotify{
			ChannelRef: p.Notify.ChannelRef,
			Events:     append([]string(nil), p.Notify.Events...),
		}
	}
	return out
}

func policyFromRequest(req api.PolicyProposalRequest) (policy.Policy, error) {
	var currency string
	take := func(m api.Money) (string, error) {
		a, err := money.Parse(m.Amount, m.Currency)
		if err != nil {
			return "", err
		}
		if currency == "" {
			currency = string(a.Currency())
		} else if currency != string(a.Currency()) {
			return "", money.ErrCurrencyMismatch
		}
		return a.ValueString(), nil
	}
	leaseMax, err := take(req.Caps.SpendPerLeaseMax)
	if err != nil {
		return policy.Policy{}, err
	}
	monthMax, err := take(req.Caps.SpendPerMonthMax)
	if err != nil {
		return policy.Policy{}, err
	}
	usageMax, err := take(req.Caps.UsagePerLeasePerDayMax)
	if err != nil {
		return policy.Policy{}, err
	}
	renewMax, err := take(req.Renewal.MaxCostPerRenewal)
	if err != nil {
		return policy.Policy{}, err
	}
	p := policy.Policy{
		Currency: currency,
		Caps: policy.Caps{
			SpendPerLeaseMax:       leaseMax,
			SpendPerMonthMax:       monthMax,
			UsagePerLeasePerDayMax: usageMax,
			MaxConcurrentLeases:    req.Caps.MaxConcurrentLeases,
		},
		Renewal: policy.Renewal{
			Mode:              string(req.Renewal.Mode),
			RenewPeriodDays:   req.Renewal.RenewPeriodDays,
			MaxCostPerRenewal: renewMax,
		},
	}
	if req.Renewal.IfLastPeriodActualCostPerDayLe != nil {
		v, err := take(*req.Renewal.IfLastPeriodActualCostPerDayLe)
		if err != nil {
			return policy.Policy{}, err
		}
		p.Renewal.IfLastPeriodActualCostPerDayLe = v
	}
	if req.Renewal.IfSlaRolling7dGe != nil {
		p.Renewal.IfSLARolling7dGe = *req.Renewal.IfSlaRolling7dGe
	}
	if req.Renewal.StopAfter != nil {
		p.Renewal.StopAfter = req.Renewal.StopAfter.Time.Format("2006-01-02")
	}
	if req.Topup != nil {
		below, err := take(req.Topup.IfBalanceBelow)
		if err != nil {
			return policy.Policy{}, err
		}
		maxTopup, err := take(req.Topup.MaxTopup)
		if err != nil {
			return policy.Policy{}, err
		}
		p.Topup = &policy.Topup{Enabled: req.Topup.Enabled, IfBalanceBelow: below, MaxTopup: maxTopup}
	}
	if req.ConfirmRequired != nil {
		for _, item := range *req.ConfirmRequired {
			p.ConfirmRequired = append(p.ConfirmRequired, string(item))
		}
	}
	if req.Notify != nil {
		p.Notify = &policy.Notify{
			ChannelRef: req.Notify.ChannelRef,
			Events:     append([]string(nil), req.Notify.Events...),
		}
	}
	return p, nil
}

func apiMoneyString(amount, currency string) api.Money {
	return api.Money{Amount: amount, Currency: currency}
}
