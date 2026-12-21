package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
)

// lessorService is the contract the API layer needs from the lessor package
// (implemented by *lessor.Service; an interface so handler tests can stub it).
type lessorService interface {
	Apply(ctx context.Context, agentID, displayName, hardwareSummary string) (lessor.ApplicationResult, error)
	ApproveOnboarding(ctx context.Context, applicationID, agentID, humanToken string) (lessor.PublicProfile, error)
	GetPublicProfile(ctx context.Context, lessorID string) (lessor.PublicProfile, error)
	GetMyProfile(ctx context.Context, agentID string) (lessor.PublicProfile, error)
	UpdateProfile(ctx context.Context, agentID, displayName, hardwareSummary string) (lessor.PublicProfile, error)
	AssignNode(ctx context.Context, agentID, nodeID, claimCode string) (lessor.OwnerNode, error)
	RequestRetirement(ctx context.Context, agentID, nodeID string) (lessor.Retirement, error)
	ListNodesForOwner(ctx context.Context, agentID string) ([]lessor.OwnerNode, error)
	GetOwnerRevenue(ctx context.Context, agentID string) (lessor.OwnerRevenue, error)
	DeclareCalendarWindow(ctx context.Context, agentID string, in lessor.DeclareParams) (lessor.CalendarWindow, error)
	CancelCalendarWindow(ctx context.Context, agentID, windowID string) (lessor.CalendarWindow, error)
	ListCalendarWindows(ctx context.Context, agentID string) ([]lessor.CalendarWindow, error)

	// B3-09 owner console + audited admin actions (the human passkey surface;
	// agent credentials can never reach these — hard rule 3).
	ConsoleProfile(ctx context.Context, userID string) (lessor.PublicProfile, error)
	ConsoleNodes(ctx context.Context, userID string) ([]lessor.OwnerNode, error)
	ConsoleCalendar(ctx context.Context, userID string) ([]lessor.CalendarWindow, error)
	ConsoleRevenue(ctx context.Context, userID string) (lessor.OwnerRevenue, error)
	ConsoleDeclareWindow(ctx context.Context, userID string, in lessor.DeclareParams) (lessor.CalendarWindow, error)
	ConsoleCancelWindow(ctx context.Context, userID, windowID string) (lessor.CalendarWindow, error)
	ConsoleRetireNode(ctx context.Context, userID, nodeID string) (lessor.Retirement, error)
	ConsoleRequestPayout(ctx context.Context, userID string, in lessor.PayoutRequest) (lessor.PayoutRecord, error)
	// RegionCurrency returns the region's settlement currency (the payout
	// currency binding, B3-09 fix round 1 — the console derives an absent
	// form currency from the profile region).
	RegionCurrency(ctx context.Context, regionID string) (string, error)
	AdminHasRole(ctx context.Context, adminID string) (bool, error)
	AdminDenyOnboarding(ctx context.Context, adminID, confirmationID string) error
	AdminSuspendLessor(ctx context.Context, adminID, lessorUserID string) error
	AdminShortenRetirement(ctx context.Context, adminID, nodeID string, days int) (lessor.Retirement, error)
	AdminRecordDispute(ctx context.Context, adminID string, params lessor.DisputeParams) (bool, error)
	AdminListOnboardings(ctx context.Context, adminID string) ([]lessor.PendingOnboarding, error)
	AdminListLessors(ctx context.Context, adminID string) ([]lessor.AdminLessor, error)
	AdminListRetirements(ctx context.Context, adminID string) ([]lessor.AdminRetirement, error)
}

// lessorCatalog adapts *pricing.Catalog to lessor.Catalog. It lives in the
// composition root: internal/lessor must not import internal/pricing
// (pricing -> nodes -> db, and internal/db implements lessor.Store —
// importing pricing from lessor would cycle).
type lessorCatalog struct {
	cat *pricing.Catalog
}

// RunnableRecipes returns the region's catalog recipes benchmarked on at
// least one of the given node classes (deterministic order: recipe id — the
// catalog already returns region recipes sorted).
func (c lessorCatalog) RunnableRecipes(regionID string, nodeClasses []string) ([]lessor.RecipeRef, error) {
	recipes, err := c.cat.Recipes(regionID)
	if err != nil {
		return nil, err
	}
	benchByPair := make(map[string]struct{})
	for _, b := range c.cat.Benchmarks() {
		benchByPair[b.NodeClass+"\x00"+b.RecipeID] = struct{}{}
	}
	out := make([]lessor.RecipeRef, 0, len(recipes))
	for _, r := range recipes {
		runnable := false
		for _, nc := range nodeClasses {
			if _, ok := benchByPair[nc+"\x00"+r.RecipeID]; ok {
				runnable = true
				break
			}
		}
		if !runnable {
			continue
		}
		out = append(out, recipeRef(r))
	}
	return out, nil
}

// recipeRef mirrors pricing.Recipe into lessor.RecipeRef (the wire shape is
// built by the handlers from RecipeRef).
func recipeRef(r pricing.Recipe) lessor.RecipeRef {
	return lessor.RecipeRef{
		RecipeID:      r.RecipeID,
		Model:         r.Model,
		Quant:         r.Quant,
		Engine:        r.Engine,
		EngineImage:   r.EngineImage,
		EngineVersion: r.EngineVersion,
		CtxIn:         r.CtxIn,
		CtxOut:        r.CtxOut,
		MemRequiredGB: decimalFloat64(r.MemRequiredGB),
	}
}

// ListRate returns the platform list rate for the node class in the region.
// Any error is a catalog gap the caller skips.
func (c lessorCatalog) ListRate(regionID, nodeClass string) (money.Amount, time.Time, error) {
	lr, err := c.cat.ListRate(regionID, nodeClass)
	if err != nil {
		return money.Amount{}, time.Time{}, err
	}
	return lr.RatePerDay, lr.ValidFrom, nil
}

// TOUScheduleRef returns the active schedule id for the region at `at`.
func (c lessorCatalog) TOUScheduleRef(regionID string, at time.Time) (string, bool) {
	s, err := c.cat.TOUSchedule(regionID, at)
	if err != nil {
		return "", false
	}
	return s.ID, true
}

// OffersClass reports whether the region has a machine offering for the node
// class (the §9.3 community-node eligibility rule).
func (c lessorCatalog) OffersClass(regionID, nodeClass string) bool {
	machines, err := c.cat.Machines(regionID)
	if err != nil {
		return false
	}
	for _, m := range machines {
		if m.NodeClass == nodeClass {
			return true
		}
	}
	return false
}

// ApplyLessorOnboarding implements POST /v1/lessors/applications.
func (s *apiServer) ApplyLessorOnboarding(w http.ResponseWriter, r *http.Request, params api.ApplyLessorOnboardingParams) {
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
	var req api.LessorApplicationRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	summary := ""
	if req.HardwareSummary != nil {
		summary = *req.HardwareSummary
	}
	res, err := s.lessors.Apply(r.Context(), p.AgentID, req.DisplayName, summary)
	if err != nil {
		apierr.Write(w, mapLessorError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, api.LessorApplicationResponse{
		SpecVersion:     api.N11,
		ApplicationId:   res.ApplicationID,
		ConfirmationId:  res.ConfirmationID,
		Status:          api.LessorApplicationResponseStatusPending,
		VerificationUri: res.VerificationURI,
		ExpiresAt:       res.ExpiresAt,
	})
}

// ApproveLessorOnboarding implements POST /v1/lessors/applications/{id}/approve.
// Agent credentials alone can never approve onboarding: a human_token bound
// to this exact confirmation is mandatory (hard rule 3, SI-35).
func (s *apiServer) ApproveLessorOnboarding(w http.ResponseWriter, r *http.Request, id string, params api.ApproveLessorOnboardingParams) {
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
		apierr.Write(w, humanApprovalRequired("agent credentials cannot approve lessor onboarding"))
		return
	}
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	var req api.LessorOnboardingApproveRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	if strings.TrimSpace(req.HumanToken) == "" {
		apierr.Write(w, humanApprovalRequired("agent credentials cannot approve lessor onboarding"))
		return
	}
	// The returned profile is the derived public view built from the
	// COMMITTED approval transaction result (fix F5): no post-commit read
	// whose transient failure could turn an approved onboarding into an
	// error (the approval itself stays committed and is not rolled back).
	profile, err := s.lessors.ApproveOnboarding(r.Context(), id, p.AgentID, req.HumanToken)
	if err != nil {
		apierr.Write(w, mapLessorError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, lessorProfileToAPI(profile))
}

// GetLessorProfile implements GET /v1/lessors/{id} (public catalog read —
// the only signed-v1-exempt lessor route).
func (s *apiServer) GetLessorProfile(w http.ResponseWriter, r *http.Request, id string) {
	profile, err := s.lessors.GetPublicProfile(r.Context(), id)
	if err != nil {
		apierr.Write(w, mapLessorError(err))
		return
	}
	writeJSON(w, http.StatusOK, lessorProfileToAPI(profile))
}

// GetMyLessorProfile implements GET /v1/lessors/me.
func (s *apiServer) GetMyLessorProfile(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	profile, err := s.lessors.GetMyProfile(r.Context(), p.AgentID)
	if err != nil {
		apierr.Write(w, mapLessorError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, lessorProfileToAPI(profile))
}

// UpdateMyLessorProfile implements PUT /v1/lessors/me.
func (s *apiServer) UpdateMyLessorProfile(w http.ResponseWriter, r *http.Request, params api.UpdateMyLessorProfileParams) {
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
	var req api.LessorProfileUpdateRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	summary := ""
	if req.HardwareSummary != nil {
		summary = *req.HardwareSummary
	}
	profile, err := s.lessors.UpdateProfile(r.Context(), p.AgentID, req.DisplayName, summary)
	if err != nil {
		apierr.Write(w, mapLessorError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, lessorProfileToAPI(profile))
}

// ListMyLessorNodes implements GET /v1/lessors/nodes.
func (s *apiServer) ListMyLessorNodes(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	nodes, err := s.lessors.ListNodesForOwner(r.Context(), p.AgentID)
	if err != nil {
		apierr.Write(w, mapLessorError(err))
		return
	}
	items := make([]api.LessorNode, 0, len(nodes))
	for _, n := range nodes {
		items = append(items, lessorNodeToAPI(n))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.LessorNodesResponse{SpecVersion: api.N11, Nodes: items})
}

// ClaimLessorNode implements POST /v1/lessors/nodes/{node_id}/claim. The body
// carries the one-time claim code the node obtained over its mTLS control
// channel; a wrong code is the same 404 as an unknown node.
func (s *apiServer) ClaimLessorNode(w http.ResponseWriter, r *http.Request, nodeId string, params api.ClaimLessorNodeParams) {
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
	var req api.LessorNodeClaimRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	if strings.TrimSpace(req.ClaimCode) == "" {
		apierr.WriteError(w, badRequest("claim_code is required: run `nodeagent claim-code` on the node to get one"))
		return
	}
	node, err := s.lessors.AssignNode(r.Context(), p.AgentID, nodeId, req.ClaimCode)
	if err != nil {
		apierr.Write(w, mapLessorError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, lessorNodeToAPI(node))
}

// RetireLessorNode implements POST /v1/lessors/nodes/{node_id}/retire. The
// request carries no body: the server computes effective_at = now + the
// configured notice period (DESIGN section 9.3 — the owner never sets the
// effective time). The Idempotency-Key is re-checked (hard rule 9); the
// no-oracle predicates and the already-retiring 409 run under the node row
// lock in the store transaction (SI-38).
func (s *apiServer) RetireLessorNode(w http.ResponseWriter, r *http.Request, nodeId string, params api.RetireLessorNodeParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if strings.TrimSpace(string(params.IdempotencyKey)) == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	ret, err := s.lessors.RequestRetirement(r.Context(), p.AgentID, nodeId)
	if err != nil {
		apierr.Write(w, mapLessorError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, lessorRetirementToAPI(ret))
}

// GetMyLessorRevenue implements GET /v1/lessors/me/revenue.
func (s *apiServer) GetMyLessorRevenue(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	revenue, err := s.lessors.GetOwnerRevenue(r.Context(), p.AgentID)
	if err != nil {
		apierr.Write(w, mapLessorError(err))
		return
	}
	accounts := make([]api.LessorAccount, 0, len(revenue.Accounts))
	for _, a := range revenue.Accounts {
		accounts = append(accounts, api.LessorAccount{
			Region:    a.RegionID,
			Currency:  a.Currency,
			Balance:   a.Balance,
			UpdatedAt: a.UpdatedAt,
		})
	}
	months := make([]api.LessorRevenueMonth, 0, len(revenue.Months))
	for _, m := range revenue.Months {
		months = append(months, api.LessorRevenueMonth{
			Region:   m.RegionID,
			Currency: m.Currency,
			Month:    m.Month,
			Accrued:  m.Accrued,
			Reversed: m.Reversed,
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.LessorRevenueResponse{
		SpecVersion: api.N11,
		LessorId:    revenue.LessorID,
		Accounts:    accounts,
		Months:      months,
	})
}

// ListLessorCalendar implements GET /v1/lessors/calendar (owner-only read;
// cross-owner rows are simply absent — no oracle).
func (s *apiServer) ListLessorCalendar(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	windows, err := s.lessors.ListCalendarWindows(r.Context(), p.AgentID)
	if err != nil {
		apierr.Write(w, mapLessorError(err))
		return
	}
	items := make([]api.LessorCalendarWindow, 0, len(windows))
	for i := range windows {
		items = append(items, lessorCalendarWindowToAPI(windows[i]))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.LessorCalendarListResponse{SpecVersion: api.N11, Windows: items})
}

// DeclareLessorCalendarWindow implements POST /v1/lessors/calendar. The
// write re-checks Idempotency-Key (hard rule 9) and the authoritative
// overlap/lead/owner/region predicates run under the node row lock in the
// store transaction (SI-36).
func (s *apiServer) DeclareLessorCalendarWindow(w http.ResponseWriter, r *http.Request, params api.DeclareLessorCalendarWindowParams) {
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
	var req api.LessorCalendarDeclareRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.WriteError(w, badRequest("invalid JSON request body"))
		return
	}
	in := lessor.DeclareParams{NodeID: req.NodeId, Kind: string(req.Kind)}
	if req.Weekday != nil {
		wd := *req.Weekday
		in.Weekday = &wd
	}
	if req.StartLocal != nil {
		in.StartLocal = *req.StartLocal
	}
	if req.EndLocal != nil {
		in.EndLocal = *req.EndLocal
	}
	if req.StartsAt != nil {
		in.StartsAt = *req.StartsAt
	}
	if req.EndsAt != nil {
		in.EndsAt = *req.EndsAt
	}
	in.MinLeadHours = req.MinLeadHours
	window, err := s.lessors.DeclareCalendarWindow(r.Context(), p.AgentID, in)
	if err != nil {
		apierr.Write(w, mapLessorError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, api.LessorCalendarResponse{SpecVersion: api.N11, Window: lessorCalendarWindowToAPI(window)})
}

// CancelLessorCalendarWindow implements POST /v1/lessors/calendar/{id}/cancel.
// Only a declared window outside its lead boundary cancels (409 otherwise);
// unknown and cross-owner windows are the same 404 (no oracle).
func (s *apiServer) CancelLessorCalendarWindow(w http.ResponseWriter, r *http.Request, windowId string, params api.CancelLessorCalendarWindowParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if strings.TrimSpace(string(params.IdempotencyKey)) == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	window, err := s.lessors.CancelCalendarWindow(r.Context(), p.AgentID, windowId)
	if err != nil {
		apierr.Write(w, mapLessorError(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.LessorCalendarResponse{SpecVersion: api.N11, Window: lessorCalendarWindowToAPI(window)})
}

// mapLessorError maps lessor sentinels to API errors. Every no-oracle case
// is the SAME 404 with a generic detail: unknown id, cross-owner access,
// wrong-kind confirmation and non-lessor reads are indistinguishable.
func mapLessorError(err error) apierr.Error {
	switch {
	case errors.Is(err, lessor.ErrInvalidProfile):
		return badRequest("invalid profile: " + err.Error())
	case errors.Is(err, lessor.ErrCalendarInvalid):
		return badRequest("invalid calendar window: " + err.Error())
	case errors.Is(err, lessor.ErrOnboardingNotFound),
		errors.Is(err, lessor.ErrProfileNotFound),
		errors.Is(err, lessor.ErrNodeNotFound),
		errors.Is(err, lessor.ErrRetirementNotFound),
		errors.Is(err, lessor.ErrCalendarWindowNotFound),
		errors.Is(err, lessor.ErrAgentNotFound):
		e := apierr.New(apierr.CodeInternal, "not found")
		e.HTTP = http.StatusNotFound
		return e
	case errors.Is(err, lessor.ErrHumanApprovalRequired),
		errors.Is(err, lessor.ErrHumanTokenInvalid),
		errors.Is(err, lessor.ErrHumanTokenUsed):
		return humanApprovalRequired("human_token is required and must be bound to this exact onboarding confirmation")
	case errors.Is(err, lessor.ErrOnboardingExpired),
		errors.Is(err, lessor.ErrHumanTokenExpired):
		return apierr.New(apierr.CodeConfirmationExpired, "onboarding confirmation or human token has expired")
	case errors.Is(err, lessor.ErrAlreadyLessor),
		errors.Is(err, lessor.ErrOnboardingNotPending),
		errors.Is(err, lessor.ErrProfileNotUpdatable):
		return apierr.New(apierr.CodeInvalidStateTransition, "the application or profile is not in a state that allows this operation")
	case errors.Is(err, lessor.ErrAlreadyRetiring):
		return apierr.New(apierr.CodeInvalidStateTransition, "a retirement is already in progress for this node")
	case errors.Is(err, lessor.ErrAgentNotActive):
		return apierr.New(apierr.CodeAgentFrozen, "agent is not active")
	case errors.Is(err, lessor.ErrNodeNotCommunityEligible):
		e := apierr.New(apierr.CodeNoCapacity, "the node's class is not offered for its region and it cannot be a community node")
		e.HTTP = http.StatusConflict
		return e
	// Calendar rejections (§6.15, DECISIONS B3-01 fix round 1 Q2): every
	// calendar refusal is 409 NO_CAPACITY — an overlap, a too-short lead
	// time and a locked window are all "the node cannot serve this".
	case errors.Is(err, lessor.ErrCalendarOverlap):
		e := apierr.New(apierr.CodeNoCapacity, "the window overlaps another declared self_use or sold window of the node")
		e.HTTP = http.StatusConflict
		return e
	case errors.Is(err, lessor.ErrCalendarLead):
		e := apierr.New(apierr.CodeNoCapacity, "the window does not satisfy its minimum lead time")
		e.HTTP = http.StatusConflict
		return e
	case errors.Is(err, lessor.ErrCalendarLocked):
		e := apierr.New(apierr.CodeNoCapacity, "the window is inside its lead boundary and can no longer be cancelled")
		e.HTTP = http.StatusConflict
		return e
	default:
		return apierr.New(apierr.CodeInternal, apierr.InternalDetail)
	}
}

// lessorProfileToAPI builds the wire profile. display_name and
// hardware_summary are agent-supplied: they ALWAYS carry untrusted: true
// (hard rule 7, SI-35) and are never rendered on approval pages.
func lessorProfileToAPI(p lessor.PublicProfile) api.LessorProfileResponse {
	out := api.LessorProfileResponse{
		SpecVersion:     api.N11,
		LessorId:        p.LessorID,
		UserId:          p.UserID,
		Region:          p.Region,
		Status:          api.LessorProfileResponseStatus(p.Status),
		DisplayName:     api.Note{Untrusted: true, Text: p.DisplayName},
		HardwareSummary: api.Note{Untrusted: true, Text: p.HardwareSummary},
		Recipes:         make([]api.Recipe, 0, len(p.Recipes)),
		CreatedAt:       p.CreatedAt,
		UpdatedAt:       p.UpdatedAt,
	}
	if p.ReputationScore != nil {
		v := float32(*p.ReputationScore)
		out.ReputationScore = &v
	}
	if p.UptimePct != nil {
		v := float32(*p.UptimePct)
		out.UptimePct = &v
	}
	if p.ReputationTier != nil {
		t := api.LessorProfileResponseReputationTier(*p.ReputationTier)
		out.ReputationTier = &t
	}
	for _, ref := range p.Recipes {
		out.Recipes = append(out.Recipes, recipeRefToAPI(ref))
	}
	if len(p.Price) > 0 {
		items := make([]api.LessorPriceItem, 0, len(p.Price))
		for _, pe := range p.Price {
			items = append(items, api.LessorPriceItem{
				NodeClass:  pe.NodeClass,
				RatePerDay: apiMoney(pe.RatePerDay),
				ValidFrom:  pe.ValidFrom,
			})
		}
		out.Price = &items
	}
	if p.TOUScheduleRef != "" {
		ref := p.TOUScheduleRef
		out.TouScheduleRef = &ref
	}
	return out
}

func recipeRefToAPI(ref lessor.RecipeRef) api.Recipe {
	ctxIn := ref.CtxIn
	ctxOut := ref.CtxOut
	mem := float32(ref.MemRequiredGB)
	engineImage := ref.EngineImage
	engineVersion := ref.EngineVersion
	return api.Recipe{
		RecipeId:      ref.RecipeID,
		Model:         ref.Model,
		Quant:         ref.Quant,
		Engine:        ref.Engine,
		EngineImage:   &engineImage,
		EngineVersion: &engineVersion,
		CtxIn:         &ctxIn,
		CtxOut:        &ctxOut,
		MemRequiredGb: &mem,
	}
}

func lessorNodeToAPI(n lessor.OwnerNode) api.LessorNode {
	return api.LessorNode{
		NodeId:        n.ID,
		RegionId:      n.RegionID,
		NodeClass:     n.NodeClass,
		LocationClass: n.LocationClass,
		Trust:         api.LessorNodeTrust(n.Trust),
		Status:        api.LessorNodeStatus(n.Status),
		Retiring:      n.Retiring,
	}
}

// lessorRetirementToAPI builds the wire retirement row: every field is
// server-computed (the effective time in particular — the owner never sets
// it), so there is no untrusted text (hard rule 7).
func lessorRetirementToAPI(ret lessor.Retirement) api.LessorRetirementResponse {
	return api.LessorRetirementResponse{
		SpecVersion: api.N11,
		NodeId:      ret.NodeID,
		RegionId:    ret.RegionID,
		NodeClass:   ret.NodeClass,
		Status:      api.LessorRetirementResponseStatus(ret.NodeStatus),
		Retiring:    true,
		AnnouncedAt: ret.AnnouncedAt,
		EffectiveAt: ret.EffectiveAt,
	}
}

// lessorCalendarWindowToAPI builds the wire window (server-built fields
// only — no instructions, hard rule 7).
func lessorCalendarWindowToAPI(w lessor.CalendarWindow) api.LessorCalendarWindow {
	out := api.LessorCalendarWindow{
		Id:           w.ID,
		NodeId:       w.NodeID,
		OwnerId:      w.OwnerID,
		Kind:         api.LessorCalendarWindowKind(w.Kind),
		Status:       api.LessorCalendarWindowStatus(w.Status),
		MinLeadHours: w.MinLeadHours,
		CreatedAt:    w.CreatedAt,
		UpdatedAt:    w.UpdatedAt,
	}
	if w.Weekday != nil {
		wd := *w.Weekday
		out.Weekday = &wd
	}
	if w.StartLocal != nil {
		s := *w.StartLocal
		out.StartLocal = &s
	}
	if w.EndLocal != nil {
		s := *w.EndLocal
		out.EndLocal = &s
	}
	if !w.StartsAt.IsZero() {
		s := w.StartsAt
		out.StartsAt = &s
	}
	if !w.EndsAt.IsZero() {
		s := w.EndsAt
		out.EndsAt = &s
	}
	return out
}

// decimalFloat64 converts a display decimal to float64 (sizes and
// multipliers only — never money; SI-1 covers amounts/prices).
func decimalFloat64(d decimal.Decimal) float64 {
	f, _ := d.Float64()
	return f
}
