package main

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/money"
)

func timeOptional(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// timePtrUTC returns a UTC copy of p, or nil if p is nil.
func timePtrUTC(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	u := p.UTC()
	return &u
}

type leaseSummaryJSON struct {
	LeaseID      string     `json:"lease_id"`
	State        string     `json:"state"`
	Region       string     `json:"region"`
	NodeID       string     `json:"node_id,omitempty"`
	ContractID   string     `json:"contract_id,omitempty"`
	ContractHash string     `json:"contract_hash"`
	NodeClass    string     `json:"node_class,omitempty"`
	Model        string     `json:"model,omitempty"`
	RecipeID     string     `json:"recipe_id,omitempty"`
	PeriodStart  *time.Time `json:"period_start,omitempty"`
	PeriodEnd    *time.Time `json:"period_end,omitempty"`
	PeriodDays   int        `json:"period_days"`
	// B3-05: short-slot length in whole hours (omitted for day-based leases).
	PeriodHours      *int       `json:"period_hours,omitempty"`
	Version          int        `json:"version"`
	SLAStatus        string     `json:"sla_status,omitempty"`
	UsageThrottled   bool       `json:"usage_throttled,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	SuspendedAt      *time.Time `json:"suspended_at,omitempty"`
	SuspendReleaseAt *time.Time `json:"suspend_release_at,omitempty"`
}

// ListLeases implements GET /v1/leases.
func (s *apiServer) ListLeases(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.leases == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	rows, err := s.leases.List(r.Context(), lease.ListInput{AgentID: p.AgentID, WalletID: p.WalletID})
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	out := make([]leaseSummaryJSON, 0, len(rows))
	for _, row := range rows {
		out = append(out, leaseSummaryJSON{
			LeaseID:          row.LeaseID,
			State:            row.State,
			Region:           row.Region,
			NodeID:           row.NodeID,
			ContractID:       row.ContractID,
			ContractHash:     row.ContractHash,
			NodeClass:        row.NodeClass,
			Model:            row.Model,
			RecipeID:         row.RecipeID,
			PeriodStart:      timeOptional(row.PeriodStart),
			PeriodEnd:        timeOptional(row.PeriodEnd),
			PeriodDays:       row.PeriodDays,
			PeriodHours:      intPtr(row.PeriodHours),
			Version:          row.Version,
			SLAStatus:        row.SLAStatus,
			UsageThrottled:   row.UsageThrottled,
			CreatedAt:        row.CreatedAt.UTC(),
			SuspendedAt:      timeOptional(row.SuspendedAt),
			SuspendReleaseAt: timeOptional(row.SuspendReleaseAt),
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		SpecVersion string             `json:"spec_version"`
		Leases      []leaseSummaryJSON `json:"leases"`
	}{SpecVersion: string(api.N11), Leases: out})
}

// GetLease implements GET /v1/leases/{id}.
func (s *apiServer) GetLease(w http.ResponseWriter, r *http.Request, id string) {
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
	if s.leases == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	d, err := s.leases.Get(r.Context(), lease.LeaseInput{LeaseID: leaseID, AgentID: p.AgentID, WalletID: p.WalletID})
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, leaseDetailResponse(d))
}

func leaseDetailResponse(d lease.Detail) any {
	return struct {
		SpecVersion  string            `json:"spec_version"`
		LeaseID      string            `json:"lease_id"`
		State        string            `json:"state"`
		Region       string            `json:"region,omitempty"`
		AgentID      string            `json:"agent_id,omitempty"`
		WalletID     string            `json:"wallet_id,omitempty"`
		NodeID       string            `json:"node_id,omitempty"`
		ContractID   string            `json:"contract_id,omitempty"`
		Contract     contract.Contract `json:"contract"`
		ContractHash string            `json:"contract_hash"`
		NodeClass    string            `json:"node_class,omitempty"`
		Model        string            `json:"model,omitempty"`
		RecipeID     string            `json:"recipe_id,omitempty"`
		PeriodStart  *time.Time        `json:"period_start,omitempty"`
		PeriodEnd    *time.Time        `json:"period_end,omitempty"`
		PeriodDays   int               `json:"period_days"`
		// B3-05: short-slot length in whole hours (omitted for day-based
		// leases).
		PeriodHours      *int       `json:"period_hours,omitempty"`
		Version          int        `json:"version"`
		SLAStatus        string     `json:"sla_status,omitempty"`
		UsageThrottled   bool       `json:"usage_throttled,omitempty"`
		CreatedAt        time.Time  `json:"created_at"`
		SuspendedAt      *time.Time `json:"suspended_at,omitempty"`
		SuspendReleaseAt *time.Time `json:"suspend_release_at,omitempty"`
	}{
		SpecVersion: string(api.N11), LeaseID: d.LeaseID, State: d.State, Region: d.Region,
		AgentID: d.AgentID, WalletID: d.WalletID, NodeID: d.NodeID, ContractID: d.ContractID,
		Contract: d.Contract, ContractHash: d.ContractHash, NodeClass: d.NodeClass,
		Model: d.Model, RecipeID: d.RecipeID,
		PeriodStart: timeOptional(d.PeriodStart), PeriodEnd: timeOptional(d.PeriodEnd),
		PeriodDays: d.PeriodDays, PeriodHours: intPtr(d.PeriodHours), Version: d.Version, SLAStatus: d.SLAStatus,
		UsageThrottled: d.UsageThrottled, CreatedAt: d.CreatedAt.UTC(),
		SuspendedAt: timeOptional(d.SuspendedAt), SuspendReleaseAt: timeOptional(d.SuspendReleaseAt),
	}
}

// GetLeaseContract implements GET /v1/leases/{id}/contract.
func (s *apiServer) GetLeaseContract(w http.ResponseWriter, r *http.Request, id string) {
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
	if s.leases == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	res, err := s.leases.GetContract(r.Context(), lease.LeaseInput{LeaseID: leaseID, AgentID: p.AgentID, WalletID: p.WalletID})
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		SpecVersion  string            `json:"spec_version"`
		LeaseID      string            `json:"lease_id"`
		ContractID   string            `json:"contract_id"`
		ContractHash string            `json:"contract_hash"`
		Contract     contract.Contract `json:"contract"`
	}{
		SpecVersion: string(api.N11), LeaseID: res.LeaseID, ContractID: res.ContractID,
		ContractHash: res.ContractHash, Contract: res.Contract,
	})
}

type leaseRenewalJSON struct {
	SpecVersion     string       `json:"spec_version"`
	LeaseID         string       `json:"lease_id"`
	Action          string       `json:"action"`
	Mode            string       `json:"mode"`
	ReasonCode      string       `json:"reason_code,omitempty"`
	RenewPeriodDays int          `json:"renew_period_days"`
	Hold            money.Amount `json:"hold"`
	HoldID          string       `json:"hold_id,omitempty"`
	PeriodStart     time.Time    `json:"period_start"`
	PeriodEnd       time.Time    `json:"period_end"`
	ConfirmationID  string       `json:"confirmation_id,omitempty"`
	Note            *api.Note    `json:"note,omitempty"`
	LedgerSeq       int64        `json:"ledger_seq,omitempty"`
}

// RenewLease implements POST /v1/leases/{id}/renew.
func (s *apiServer) RenewLease(w http.ResponseWriter, r *http.Request, id string, params api.RenewLeaseParams) {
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
	if s.leases == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		apierr.WriteError(w, badRequest("request body too large or unreadable"))
		return
	}
	var req api.RenewLeaseRequest
	if len(bytes.TrimSpace(raw)) > 0 {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if err := decodeJSON(r, &req); err != nil {
			apierr.WriteError(w, badRequest("invalid JSON request body"))
			return
		}
	}
	var res lease.RenewalResult
	if req.ConfirmationId != nil && strings.TrimSpace(*req.ConfirmationId) != "" {
		humanToken := ""
		if req.HumanToken != nil {
			humanToken = strings.TrimSpace(*req.HumanToken)
		}
		res, err = s.leases.Renew(r.Context(), lease.RenewInput{
			LeaseID: leaseID, AgentID: p.AgentID,
			ConfirmationID: strings.TrimSpace(*req.ConfirmationId), HumanToken: humanToken,
		})
	} else {
		res, err = s.leases.RequestRenewal(r.Context(), leaseID, p.AgentID)
	}
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if res.Action == "pending_confirmation" {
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
	out := leaseRenewalJSON{
		SpecVersion: string(api.N11), LeaseID: res.LeaseID, Action: res.Action, Mode: res.Mode,
		ReasonCode: res.ReasonCode, RenewPeriodDays: res.RenewPeriodDays, Hold: res.Hold,
		HoldID: res.HoldID, PeriodStart: res.PeriodStart.UTC(), PeriodEnd: res.PeriodEnd.UTC(),
		ConfirmationID: res.ConfirmationID, LedgerSeq: res.LedgerSeq,
	}
	if res.Note != "" {
		out.Note = &api.Note{Untrusted: false, Text: res.Note}
	}
	writeJSON(w, http.StatusOK, out)
}

// CancelLease implements POST /v1/leases/{id}/cancel.
func (s *apiServer) CancelLease(w http.ResponseWriter, r *http.Request, id string, params api.CancelLeaseParams) {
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
	if s.leases == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	res, err := s.leases.Cancel(r.Context(), lease.CancelInput{
		LeaseID: leaseID, AgentID: p.AgentID, WalletID: p.WalletID,
	})
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		SpecVersion string       `json:"spec_version"`
		LeaseID     string       `json:"lease_id"`
		State       string       `json:"state"`
		Captured    money.Amount `json:"captured"`
		Released    money.Amount `json:"released"`
		LedgerSeq   int64        `json:"ledger_seq,omitempty"`
		Version     int          `json:"version"`
	}{
		SpecVersion: string(api.N11), LeaseID: res.LeaseID, State: string(res.State),
		Captured: res.Captured, Released: res.Released, LedgerSeq: res.LedgerSeq, Version: res.Version,
	})
}

// SuspendLease implements POST /v1/leases/{id}/suspend.
func (s *apiServer) SuspendLease(w http.ResponseWriter, r *http.Request, id string, params api.SuspendLeaseParams) {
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
	if s.leases == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	tr, err := s.leases.Suspend(r.Context(), leaseID, p.AgentID)
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	// The window timestamps come from the committed TransitionResult: state
	// and window were written in one transaction, so no post-commit re-fetch
	// is needed (a re-read could race a concurrent resume or release).
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		SpecVersion      string     `json:"spec_version"`
		LeaseID          string     `json:"lease_id"`
		State            string     `json:"state"`
		LedgerSeq        int64      `json:"ledger_seq,omitempty"`
		Version          int        `json:"version"`
		SuspendedAt      *time.Time `json:"suspended_at"`
		SuspendReleaseAt *time.Time `json:"suspend_release_at"`
	}{
		SpecVersion: string(api.N11), LeaseID: tr.LeaseID, State: string(tr.To),
		LedgerSeq: tr.LedgerSeq, Version: tr.Version,
		SuspendedAt: timePtrUTC(tr.SuspendedAt), SuspendReleaseAt: timePtrUTC(tr.SuspendReleaseAt),
	})
}

// ResumeLease implements POST /v1/leases/{id}/resume.
func (s *apiServer) ResumeLease(w http.ResponseWriter, r *http.Request, id string, params api.ResumeLeaseParams) {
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
	if s.leases == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	tr, err := s.leases.Resume(r.Context(), leaseID, p.AgentID)
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		SpecVersion string `json:"spec_version"`
		LeaseID     string `json:"lease_id"`
		State       string `json:"state"`
		LedgerSeq   int64  `json:"ledger_seq,omitempty"`
		Version     int    `json:"version"`
	}{
		SpecVersion: string(api.N11), LeaseID: tr.LeaseID, State: string(tr.To),
		LedgerSeq: tr.LedgerSeq, Version: tr.Version,
	})
}

// MigrateLease implements POST /v1/leases/{id}/migrate.
func (s *apiServer) MigrateLease(w http.ResponseWriter, r *http.Request, id string, params api.MigrateLeaseParams) {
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
	if s.leases == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	tr, err := s.leases.RequestMigration(r.Context(), leaseID, p.AgentID)
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, struct {
		SpecVersion      string `json:"spec_version"`
		LeaseID          string `json:"lease_id"`
		State            string `json:"state"`
		MigrationOffered bool   `json:"migration_offered"`
		LedgerSeq        int64  `json:"ledger_seq,omitempty"`
		Version          int    `json:"version"`
	}{
		SpecVersion: string(api.N11), LeaseID: tr.LeaseID, State: string(tr.To),
		MigrationOffered: true, LedgerSeq: tr.LedgerSeq, Version: tr.Version,
	})
}

type deployStageJSON struct {
	Stage string    `json:"stage"`
	At    time.Time `json:"at"`
}

type deployStatusJSON struct {
	SpecVersion string            `json:"spec_version"`
	LeaseID     string            `json:"lease_id"`
	LeaseState  string            `json:"lease_state"`
	Status      string            `json:"status"`
	NodeID      string            `json:"node_id,omitempty"`
	Stages      []deployStageJSON `json:"stages"`
}

func deployStatusResponse(st lease.DeployStatus) deployStatusJSON {
	stages := make([]deployStageJSON, 0, len(st.Stages))
	for _, s := range st.Stages {
		stages = append(stages, deployStageJSON{Stage: s.Stage, At: s.At.UTC()})
	}
	return deployStatusJSON{
		SpecVersion: string(api.N11), LeaseID: st.LeaseID, LeaseState: st.LeaseState,
		Status: st.Status, NodeID: st.NodeID, Stages: stages,
	}
}

// TriggerLeaseDeploy implements POST /v1/leases/{id}/deploy.
func (s *apiServer) TriggerLeaseDeploy(w http.ResponseWriter, r *http.Request, id string, params api.TriggerLeaseDeployParams) {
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
	if s.leases == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	st, err := s.leases.TriggerDeploy(r.Context(), lease.DeployInput{
		LeaseID: leaseID, AgentID: p.AgentID, WalletID: p.WalletID,
	})
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	status := http.StatusAccepted
	if st.Status == "ready" {
		status = http.StatusOK
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, deployStatusResponse(st))
}

// GetLeaseDeployStatus implements GET /v1/leases/{id}/deploy.
func (s *apiServer) GetLeaseDeployStatus(w http.ResponseWriter, r *http.Request, id string) {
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
	if s.leases == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	st, err := s.leases.DeployStatus(r.Context(), lease.DeployInput{
		LeaseID: leaseID, AgentID: p.AgentID, WalletID: p.WalletID,
	})
	if err != nil {
		writeLeaseError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, deployStatusResponse(st))
}
