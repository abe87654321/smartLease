package main

// Handler tests for the seven lessor routes (B3-03 fix round 1): fake
// lessorService + httptest through the REAL handler/middleware stack (auth
// signature middleware, idempotency middleware, rate limiter, param
// binding). They pin the mapLessorError status/code matrix, the no-store
// headers on private reads, the 201/200 wire shapes, the public route's
// no-principal behavior, the untrusted: true marking of agent-supplied
// text, the Idempotency-Key requirement on writes, and that the acting
// principal (never a client-supplied id) drives every service call.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/redact"
)

type lessorApplyCall struct {
	AgentID     string
	DisplayName string
	Summary     string
}

type lessorApproveCall struct {
	ApplicationID string
	AgentID       string
	Token         string
}

// fakeLessorService is a lessorService stub for handler tests. Identity is
// recorded from the arguments the handler passes (which come from the auth
// principal, never from the request body).
type fakeLessorService struct {
	mu sync.Mutex

	applyResult lessor.ApplicationResult
	applyErr    error
	applyCalls  []lessorApplyCall

	approveResult lessor.PublicProfile
	approveErr    error
	approveCalls  []lessorApproveCall

	publicProfile lessor.PublicProfile
	publicErr     error
	publicCalls   []string

	myProfile lessor.PublicProfile
	myErr     error
	myCalls   int

	updateResult lessor.PublicProfile
	updateErr    error
	updateCalls  []string

	node        lessor.OwnerNode
	nodeErr     error
	assignCalls []string

	nodes      []lessor.OwnerNode
	nodesErr   error
	nodesCalls int

	revenue      lessor.OwnerRevenue
	revenueErr   error
	revenueCalls int

	declareResult lessor.CalendarWindow
	declareErr    error
	declareCalls  []lessor.DeclareParams
	declareAgent  string

	cancelResult lessor.CalendarWindow
	cancelErr    error
	cancelCalls  []string

	calendar      []lessor.CalendarWindow
	calendarErr   error
	calendarCalls int

	retireResult lessor.Retirement
	retireErr    error
	retireCalls  []string

	adminRole bool
	adminErr  error
}

func (f *fakeLessorService) Apply(_ context.Context, agentID, displayName, hardwareSummary string) (lessor.ApplicationResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyCalls = append(f.applyCalls, lessorApplyCall{agentID, displayName, hardwareSummary})
	if f.applyErr != nil {
		return lessor.ApplicationResult{}, f.applyErr
	}
	return f.applyResult, nil
}

func (f *fakeLessorService) ApproveOnboarding(_ context.Context, applicationID, agentID, humanToken string) (lessor.PublicProfile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.approveCalls = append(f.approveCalls, lessorApproveCall{applicationID, agentID, humanToken})
	if f.approveErr != nil {
		return lessor.PublicProfile{}, f.approveErr
	}
	return f.approveResult, nil
}

func (f *fakeLessorService) GetPublicProfile(_ context.Context, lessorID string) (lessor.PublicProfile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.publicCalls = append(f.publicCalls, lessorID)
	if f.publicErr != nil {
		return lessor.PublicProfile{}, f.publicErr
	}
	return f.publicProfile, nil
}

func (f *fakeLessorService) GetMyProfile(_ context.Context, _ string) (lessor.PublicProfile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.myCalls++
	if f.myErr != nil {
		return lessor.PublicProfile{}, f.myErr
	}
	return f.myProfile, nil
}

func (f *fakeLessorService) UpdateProfile(_ context.Context, agentID, _, _ string) (lessor.PublicProfile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updateCalls = append(f.updateCalls, agentID)
	if f.updateErr != nil {
		return lessor.PublicProfile{}, f.updateErr
	}
	return f.updateResult, nil
}

func (f *fakeLessorService) AssignNode(_ context.Context, agentID, nodeID, claimCode string) (lessor.OwnerNode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.assignCalls = append(f.assignCalls, agentID+"|"+nodeID+"|"+claimCode)
	if f.nodeErr != nil {
		return lessor.OwnerNode{}, f.nodeErr
	}
	return f.node, nil
}

func (f *fakeLessorService) ListNodesForOwner(_ context.Context, _ string) ([]lessor.OwnerNode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nodesCalls++
	if f.nodesErr != nil {
		return nil, f.nodesErr
	}
	return f.nodes, nil
}

func (f *fakeLessorService) GetOwnerRevenue(_ context.Context, _ string) (lessor.OwnerRevenue, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revenueCalls++
	if f.revenueErr != nil {
		return lessor.OwnerRevenue{}, f.revenueErr
	}
	return f.revenue, nil
}

func (f *fakeLessorService) DeclareCalendarWindow(_ context.Context, agentID string, in lessor.DeclareParams) (lessor.CalendarWindow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.declareAgent = agentID
	f.declareCalls = append(f.declareCalls, in)
	if f.declareErr != nil {
		return lessor.CalendarWindow{}, f.declareErr
	}
	return f.declareResult, nil
}

func (f *fakeLessorService) CancelCalendarWindow(_ context.Context, agentID, windowID string) (lessor.CalendarWindow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancelCalls = append(f.cancelCalls, agentID+"|"+windowID)
	if f.cancelErr != nil {
		return lessor.CalendarWindow{}, f.cancelErr
	}
	return f.cancelResult, nil
}

func (f *fakeLessorService) ListCalendarWindows(_ context.Context, _ string) ([]lessor.CalendarWindow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calendarCalls++
	if f.calendarErr != nil {
		return nil, f.calendarErr
	}
	return f.calendar, nil
}

func (f *fakeLessorService) RequestRetirement(_ context.Context, agentID, nodeID string) (lessor.Retirement, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.retireCalls = append(f.retireCalls, agentID+"|"+nodeID)
	if f.retireErr != nil {
		return lessor.Retirement{}, f.retireErr
	}
	return f.retireResult, nil
}

// B3-09 owner console + audited admin actions. The /v1 API handlers never
// call these (they are the human passkey console surface); the fake returns
// the no-oracle not-found sentinels so a test that somehow reaches them
// fails loudly.
func (f *fakeLessorService) ConsoleProfile(context.Context, string) (lessor.PublicProfile, error) {
	return lessor.PublicProfile{}, lessor.ErrProfileNotFound
}
func (f *fakeLessorService) ConsoleNodes(context.Context, string) ([]lessor.OwnerNode, error) {
	return nil, lessor.ErrProfileNotFound
}
func (f *fakeLessorService) ConsoleCalendar(context.Context, string) ([]lessor.CalendarWindow, error) {
	return nil, lessor.ErrProfileNotFound
}
func (f *fakeLessorService) ConsoleRevenue(context.Context, string) (lessor.OwnerRevenue, error) {
	return lessor.OwnerRevenue{}, lessor.ErrProfileNotFound
}
func (f *fakeLessorService) ConsoleDeclareWindow(context.Context, string, lessor.DeclareParams) (lessor.CalendarWindow, error) {
	return lessor.CalendarWindow{}, lessor.ErrNodeNotFound
}
func (f *fakeLessorService) ConsoleCancelWindow(context.Context, string, string) (lessor.CalendarWindow, error) {
	return lessor.CalendarWindow{}, lessor.ErrCalendarWindowNotFound
}
func (f *fakeLessorService) ConsoleRetireNode(context.Context, string, string) (lessor.Retirement, error) {
	return lessor.Retirement{}, lessor.ErrRetirementNotFound
}
func (f *fakeLessorService) ConsoleRequestPayout(context.Context, string, lessor.PayoutRequest) (lessor.PayoutRecord, error) {
	return lessor.PayoutRecord{}, lessor.ErrProfileNotFound
}
func (f *fakeLessorService) RegionCurrency(context.Context, string) (string, error) {
	return "", lessor.ErrPayoutRegionMismatch
}
func (f *fakeLessorService) AdminHasRole(context.Context, string) (bool, error) {
	return f.adminRole, f.adminErr
}
func (f *fakeLessorService) AdminDenyOnboarding(context.Context, string, string) error {
	return lessor.ErrNotAdmin
}
func (f *fakeLessorService) AdminSuspendLessor(context.Context, string, string) error {
	return lessor.ErrNotAdmin
}
func (f *fakeLessorService) AdminShortenRetirement(context.Context, string, string, int) (lessor.Retirement, error) {
	return lessor.Retirement{}, lessor.ErrNotAdmin
}
func (f *fakeLessorService) AdminRecordDispute(context.Context, string, lessor.DisputeParams) (bool, error) {
	return false, lessor.ErrNotAdmin
}
func (f *fakeLessorService) AdminListOnboardings(context.Context, string) ([]lessor.PendingOnboarding, error) {
	return nil, lessor.ErrNotAdmin
}
func (f *fakeLessorService) AdminListLessors(context.Context, string) ([]lessor.AdminLessor, error) {
	return nil, lessor.ErrNotAdmin
}
func (f *fakeLessorService) AdminListRetirements(context.Context, string) ([]lessor.AdminRetirement, error) {
	return nil, lessor.ErrNotAdmin
}

type lessorTestEnv struct {
	handler http.Handler
	fake    *fakeLessorService
	priv    ed25519.PrivateKey
	token   string
	agent   string
	now     time.Time
}

func newLessorTestEnv(t *testing.T, fake *fakeLessorService, cfgMod func(*Config)) *lessorTestEnv {
	t.Helper()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authStore := newFakeAuthStore()
	const token = "qla_lessor_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	authStore.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_lessor", WalletID: "w_lessor",
		Scopes: []string{"read", "lease"}, ExpiresAt: now.Add(time.Hour),
		AgentPubkey: pub, AgentStatus: "active",
	}
	cfg := Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
		lessor:        fake,
	}
	if cfgMod != nil {
		cfgMod(&cfg)
	}
	h, err := newHandler(authStore, stubApprovalStore{}, stubPolicyStore{}, authStore, authStore, cfg)
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &lessorTestEnv{handler: h, fake: fake, priv: priv, token: token, agent: "ag_lessor", now: now}
}

// do sends a signed, bearer-authenticated request through the full stack.
func (e *lessorTestEnv) do(t *testing.T, method, path string, raw []byte, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sig := auth.SignRequest(e.priv, e.agent, "app.ql.example", method, path, raw, e.token, e.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	var body io.Reader
	if raw != nil {
		body = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, body)
	if raw != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("X-QL-Agent-Sig", sig)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Header(), rec.Body.Bytes()
}

// doNoSig sends a bearer-authenticated request WITHOUT the signature header
// (the signature middleware must reject it).
func (e *lessorTestEnv) doNoSig(t *testing.T, method, path string, raw []byte) (int, []byte) {
	t.Helper()
	var body io.Reader
	if raw != nil {
		body = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, body)
	req.Header.Set("Authorization", "Bearer "+e.token)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// doUnsigned sends a request with no auth headers at all (valid only for
// the public route; protected routes must 401).
func (e *lessorTestEnv) doUnsigned(t *testing.T, method, path string) (int, http.Header, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Header(), rec.Body.Bytes()
}

func errCodeOf(t *testing.T, body []byte) apierr.Code {
	t.Helper()
	var resp struct {
		Error struct {
			Code apierr.Code `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode error response: %v body=%s", err, body)
	}
	return resp.Error.Code
}

// TestMapLessorError pins the complete sentinel -> (status, code) matrix the
// seven lessor routes can produce (fix round 1, HIGH spec).
func TestMapLessorError(t *testing.T) {
	for _, tc := range []struct {
		err      error
		wantHTTP int
		wantCode apierr.Code
	}{
		{lessor.ErrInvalidProfile, http.StatusBadRequest, apierr.CodeInternal},
		// The no-oracle trio (plus the actor sentinel) is the SAME 404.
		{lessor.ErrOnboardingNotFound, http.StatusNotFound, apierr.CodeInternal},
		{lessor.ErrProfileNotFound, http.StatusNotFound, apierr.CodeInternal},
		{lessor.ErrNodeNotFound, http.StatusNotFound, apierr.CodeInternal},
		{lessor.ErrAgentNotFound, http.StatusNotFound, apierr.CodeInternal},
		// Human-approval / human-token errors: 403 while the token is the
		// problem, 410 when the confirmation or token has expired.
		{lessor.ErrHumanApprovalRequired, http.StatusForbidden, apierr.CodeHumanApprovalRequired},
		{lessor.ErrHumanTokenInvalid, http.StatusForbidden, apierr.CodeHumanApprovalRequired},
		{lessor.ErrHumanTokenUsed, http.StatusForbidden, apierr.CodeHumanApprovalRequired},
		{lessor.ErrOnboardingExpired, http.StatusGone, apierr.CodeConfirmationExpired},
		{lessor.ErrHumanTokenExpired, http.StatusGone, apierr.CodeConfirmationExpired},
		// Invalid state transitions: 409.
		{lessor.ErrAlreadyLessor, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{lessor.ErrOnboardingNotPending, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{lessor.ErrProfileNotUpdatable, http.StatusConflict, apierr.CodeInvalidStateTransition},
		// Frozen agent: 403 AGENT_FROZEN.
		{lessor.ErrAgentNotActive, http.StatusForbidden, apierr.CodeAgentFrozen},
		// The claim eligibility gap: 409 NO_CAPACITY (override of the
		// NO_CAPACITY default 503).
		{lessor.ErrNodeNotCommunityEligible, http.StatusConflict, apierr.CodeNoCapacity},
		// Calendar (B3-04, SI-36): invalid shape is 400, a missing window
		// joins the no-oracle 404 family, and every rejection is 409
		// NO_CAPACITY (Q2: a collision is never pending_confirmation).
		{lessor.ErrCalendarInvalid, http.StatusBadRequest, apierr.CodeInternal},
		{lessor.ErrCalendarWindowNotFound, http.StatusNotFound, apierr.CodeInternal},
		{lessor.ErrCalendarOverlap, http.StatusConflict, apierr.CodeNoCapacity},
		{lessor.ErrCalendarLead, http.StatusConflict, apierr.CodeNoCapacity},
		{lessor.ErrCalendarLocked, http.StatusConflict, apierr.CodeNoCapacity},
		// Retirement (B3-07, SI-38): unknown node, cross-owner, platform
		// node, region mismatch and already-retired are the SAME no-oracle
		// 404; an in-flight retirement is the typed 409.
		{lessor.ErrRetirementNotFound, http.StatusNotFound, apierr.CodeInternal},
		{lessor.ErrAlreadyRetiring, http.StatusConflict, apierr.CodeInvalidStateTransition},
		// Anything unexpected is a generic 500 (never a raw Go error).
		{errors.New("unexpected store failure"), http.StatusInternalServerError, apierr.CodeInternal},
	} {
		got := mapLessorError(tc.err)
		if got.HTTP != tc.wantHTTP || got.Code != tc.wantCode {
			t.Errorf("mapLessorError(%v) = %d/%s, want %d/%s", tc.err, got.HTTP, got.Code, tc.wantHTTP, tc.wantCode)
		}
	}
	// No-oracle: the detail never names the missing resource.
	for _, err := range []error{lessor.ErrOnboardingNotFound, lessor.ErrProfileNotFound, lessor.ErrNodeNotFound, lessor.ErrCalendarWindowNotFound} {
		if e := mapLessorError(err); e.Detail != "not found" {
			t.Errorf("mapLessorError(%v).Detail = %q, want the generic %q", err, e.Detail, "not found")
		}
	}
}

// TestLessorApplyHandler pins POST /v1/lessors/applications: 201 shape,
// no-store, principal-derived identity, Idempotency-Key, error matrix.
func TestLessorApplyHandler(t *testing.T) {
	fake := &fakeLessorService{
		applyResult: lessor.ApplicationResult{
			ApplicationID:   "lo_TESTAPP0001",
			ConfirmationID:  "lo_TESTAPP0001",
			VerificationURI: "https://app.ql.example/confirm/lo_TESTAPP0001",
			ExpiresAt:       time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC),
		},
	}
	e := newLessorTestEnv(t, fake, nil)

	status, hdr, body := e.do(t, http.MethodPost, "/v1/lessors/applications",
		[]byte(`{"display_name":"GPU farm","hardware_summary":"4x RTX"}`),
		map[string]string{"Idempotency-Key": "ag_lessor:apply-1"})
	if status != http.StatusCreated {
		t.Fatalf("status=%d body=%s, want 201", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", hdr.Get("Cache-Control"))
	}
	var resp api.LessorApplicationResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if resp.SpecVersion != api.N11 || resp.ApplicationId != "lo_TESTAPP0001" ||
		resp.ConfirmationId != resp.ApplicationId ||
		resp.Status != api.LessorApplicationResponseStatusPending ||
		resp.VerificationUri != "https://app.ql.example/confirm/lo_TESTAPP0001" ||
		resp.ExpiresAt.IsZero() {
		t.Fatalf("response = %+v", resp)
	}
	// Identity is principal-derived: the service saw the authenticated
	// agent (the request body carries no agent id at all).
	if len(fake.applyCalls) != 1 || fake.applyCalls[0].AgentID != "ag_lessor" ||
		fake.applyCalls[0].DisplayName != "GPU farm" || fake.applyCalls[0].Summary != "4x RTX" {
		t.Fatalf("apply calls = %+v", fake.applyCalls)
	}

	// Missing Idempotency-Key: 400 from the idempotency middleware
	// (hard rule 9); the handler re-checks as well.
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/applications",
		[]byte(`{"display_name":"x"}`), nil)
	if status != http.StatusBadRequest || errCodeOf(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("missing idempotency key: status=%d body=%s, want 400 IDEMPOTENCY_KEY_REQUIRED", status, body)
	}

	// ErrAlreadyLessor: 409 INVALID_STATE_TRANSITION.
	fake.applyErr = lessor.ErrAlreadyLessor
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/applications",
		[]byte(`{"display_name":"x"}`), map[string]string{"Idempotency-Key": "ag_lessor:apply-2"})
	if status != http.StatusConflict || errCodeOf(t, body) != apierr.CodeInvalidStateTransition {
		t.Fatalf("already lessor: status=%d body=%s, want 409 INVALID_STATE_TRANSITION", status, body)
	}

	// ErrInvalidProfile (empty display name): 400.
	fake.applyErr = lessor.ErrInvalidProfile
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/applications",
		[]byte(`{"display_name":""}`), map[string]string{"Idempotency-Key": "ag_lessor:apply-3"})
	if status != http.StatusBadRequest {
		t.Fatalf("invalid profile: status=%d body=%s, want 400", status, body)
	}

	// An unexpected error is a generic 500 INTERNAL, never a raw error.
	fake.applyErr = errors.New("disk on fire")
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/applications",
		[]byte(`{"display_name":"x"}`), map[string]string{"Idempotency-Key": "ag_lessor:apply-4"})
	if status != http.StatusInternalServerError || errCodeOf(t, body) != apierr.CodeInternal {
		t.Fatalf("unexpected error: status=%d body=%s, want 500 INTERNAL", status, body)
	}
	if strings.Contains(string(body), "disk on fire") {
		t.Fatalf("raw error leaked to the client: %s", body)
	}
}

// TestLessorApproveHandler pins POST /v1/lessors/applications/{id}/approve:
// agent credentials alone can never approve (403 gate before the service),
// the human-token error matrix, the no-oracle 404, and the F5 property that
// the 200 body comes from the committed approval result (no post-commit
// GetMyProfile read).
func TestLessorApproveHandler(t *testing.T) {
	appID := "lo_TESTAPP0001"
	path := "/v1/lessors/applications/" + appID + "/approve"
	fake := &fakeLessorService{
		approveResult: lessor.PublicProfile{
			LessorID: "u_1", UserID: "u_1", DisplayName: "GPU farm",
			HardwareSummary: "4x RTX", Region: "cn-gd", Status: lessor.ProfileActive,
			Recipes:        []lessor.RecipeRef{{RecipeID: "r_1"}},
			Price:          []lessor.PriceEntry{{NodeClass: "dgx-spark-128g", RatePerDay: money.MustParse("69.00", "CNY")}},
			TOUScheduleRef: "tou_cn_gd_v1",
			CreatedAt:      time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
			UpdatedAt:      time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
		},
	}
	e := newLessorTestEnv(t, fake, nil)

	// Agent credentials with an empty human_token: 403 BEFORE the service.
	status, _, body := e.do(t, http.MethodPost, path, []byte(`{}`),
		map[string]string{"Idempotency-Key": "ag_lessor:appr-1"})
	if status != http.StatusForbidden || errCodeOf(t, body) != apierr.CodeHumanApprovalRequired {
		t.Fatalf("empty token: status=%d body=%s, want 403 HUMAN_APPROVAL_REQUIRED", status, body)
	}
	if len(fake.approveCalls) != 0 || fake.myCalls != 0 {
		t.Fatal("service reached for agent credentials without a human token")
	}

	// No body at all: the same 403 gate.
	status, _, body = e.do(t, http.MethodPost, path, nil,
		map[string]string{"Idempotency-Key": "ag_lessor:appr-2"})
	if status != http.StatusForbidden || errCodeOf(t, body) != apierr.CodeHumanApprovalRequired {
		t.Fatalf("empty body: status=%d body=%s, want 403 HUMAN_APPROVAL_REQUIRED", status, body)
	}

	// Human-token error matrix through the service.
	matrix := []struct {
		err      error
		wantHTTP int
		wantCode apierr.Code
	}{
		{lessor.ErrHumanTokenInvalid, http.StatusForbidden, apierr.CodeHumanApprovalRequired},
		{lessor.ErrHumanTokenUsed, http.StatusForbidden, apierr.CodeHumanApprovalRequired},
		{lessor.ErrOnboardingExpired, http.StatusGone, apierr.CodeConfirmationExpired},
		{lessor.ErrHumanTokenExpired, http.StatusGone, apierr.CodeConfirmationExpired},
		{lessor.ErrOnboardingNotPending, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{lessor.ErrAgentNotActive, http.StatusForbidden, apierr.CodeAgentFrozen},
	}
	for i, tc := range matrix {
		// A fresh Idempotency-Key per entry: the same key + same body would
		// replay the first entry's stored response (SI-13).
		key := fmt.Sprintf("ag_lessor:appr-matrix-%d", i)
		fake.approveErr = tc.err
		status, _, body = e.do(t, http.MethodPost, path, []byte(`{"human_token":"qht_test"}`),
			map[string]string{"Idempotency-Key": key})
		if status != tc.wantHTTP || errCodeOf(t, body) != tc.wantCode {
			t.Fatalf("%v: status=%d body=%s, want %d/%s", tc.err, status, body, tc.wantHTTP, tc.wantCode)
		}
	}
	fake.approveErr = nil

	// Unknown application: no-oracle 404 — the detail never names the id.
	fake.approveErr = lessor.ErrOnboardingNotFound
	status, _, body = e.do(t, http.MethodPost, path, []byte(`{"human_token":"qht_test"}`),
		map[string]string{"Idempotency-Key": "ag_lessor:appr-404"})
	if status != http.StatusNotFound || errCodeOf(t, body) != apierr.CodeInternal {
		t.Fatalf("unknown app: status=%d body=%s, want 404", status, body)
	}
	if strings.Contains(string(body), appID) {
		t.Fatalf("no-oracle 404 leaked the application id: %s", body)
	}

	// Success: 200 with the derived public view, untrusted marking,
	// no-store, and NO post-commit GetMyProfile read (fix F5).
	fake.approveErr = nil
	status, hdr, body := e.do(t, http.MethodPost, path, []byte(`{"human_token":"qht_valid"}`),
		map[string]string{"Idempotency-Key": "ag_lessor:appr-ok"})
	if status != http.StatusOK {
		t.Fatalf("approve: status=%d body=%s, want 200", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", hdr.Get("Cache-Control"))
	}
	var resp api.LessorProfileResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if resp.SpecVersion != api.N11 || resp.LessorId != "u_1" || resp.UserId != "u_1" ||
		resp.Region != "cn-gd" || resp.Status != api.LessorProfileResponseStatusActive {
		t.Fatalf("response = %+v", resp)
	}
	if resp.DisplayName.Untrusted != true || resp.DisplayName.Text != "GPU farm" ||
		resp.HardwareSummary.Untrusted != true || resp.HardwareSummary.Text != "4x RTX" {
		t.Fatalf("untrusted marking = name %+v hw %+v, want untrusted:true + text", resp.DisplayName, resp.HardwareSummary)
	}
	if len(resp.Recipes) != 1 || resp.Recipes[0].RecipeId != "r_1" {
		t.Fatalf("recipes = %+v", resp.Recipes)
	}
	if resp.Price == nil || len(*resp.Price) != 1 || (*resp.Price)[0].RatePerDay.Amount != "69.00" {
		t.Fatalf("price = %+v, want one 69.00 entry", resp.Price)
	}
	if resp.TouScheduleRef == nil || *resp.TouScheduleRef != "tou_cn_gd_v1" {
		t.Fatalf("tou ref = %v, want tou_cn_gd_v1", resp.TouScheduleRef)
	}
	// The service saw the principal's agent + the path id + the token
	// (the recorded calls include the error-path attempts above).
	if len(fake.approveCalls) == 0 || fake.approveCalls[len(fake.approveCalls)-1] != (lessorApproveCall{appID, "ag_lessor", "qht_valid"}) {
		t.Fatalf("approve calls = %+v, want the success call last", fake.approveCalls)
	}
	// F5: the 200 body came from the committed approval result — the
	// handler performed no post-commit GetMyProfile read.
	if fake.myCalls != 0 {
		t.Fatalf("post-commit GetMyProfile calls = %d, want 0 (the approval result carries the profile)", fake.myCalls)
	}
}

// TestLessorPublicProfileHandler pins GET /v1/lessors/{id}: the only
// lessor route reachable without agent credentials — no principal is
// required, the response is public, and unknown ids are the no-oracle 404.
func TestLessorPublicProfileHandler(t *testing.T) {
	fake := &fakeLessorService{
		publicProfile: lessor.PublicProfile{
			LessorID: "u_pub", UserID: "u_pub", DisplayName: "Public farm",
			HardwareSummary: "hw", Region: "cn-gd", Status: lessor.ProfileActive,
			Recipes:   []lessor.RecipeRef{},
			CreatedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
			UpdatedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
		},
	}
	e := newLessorTestEnv(t, fake, nil)

	// No Authorization, no signature: the public route still serves.
	status, _, body := e.doUnsigned(t, http.MethodGet, "/v1/lessors/u_pub")
	if status != http.StatusOK {
		t.Fatalf("unsigned public read: status=%d body=%s, want 200", status, body)
	}
	var resp api.LessorProfileResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if resp.LessorId != "u_pub" || resp.DisplayName.Untrusted != true || resp.HardwareSummary.Untrusted != true {
		t.Fatalf("public profile = %+v, want untrusted agent text", resp)
	}
	if len(resp.Recipes) != 0 {
		t.Fatalf("recipes = %+v, want empty (no active nodes)", resp.Recipes)
	}
	if len(fake.publicCalls) != 1 || fake.publicCalls[0] != "u_pub" {
		t.Fatalf("public calls = %+v", fake.publicCalls)
	}

	// Unknown id: no-oracle 404.
	fake.publicErr = lessor.ErrProfileNotFound
	status, _, body = e.doUnsigned(t, http.MethodGet, "/v1/lessors/u_missing")
	if status != http.StatusNotFound || errCodeOf(t, body) != apierr.CodeInternal {
		t.Fatalf("unknown lessor: status=%d body=%s, want 404", status, body)
	}
}

// TestLessorGetMyProfileHandler pins GET /v1/lessors/me: no-store, the
// owner's own derived view, non-lessor 404, protected (unsigned 401).
func TestLessorGetMyProfileHandler(t *testing.T) {
	score := 92.5
	tier := "A" // derived read-time by the service; the fake returns it stored
	fake := &fakeLessorService{
		myProfile: lessor.PublicProfile{
			LessorID: "u_1", UserID: "u_1", DisplayName: "Mine", Region: "cn-gd",
			Status: lessor.ProfileActive, ReputationScore: &score, ReputationTier: &tier,
			Recipes:   []lessor.RecipeRef{},
			CreatedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
			UpdatedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
		},
	}
	e := newLessorTestEnv(t, fake, nil)

	status, hdr, body := e.do(t, http.MethodGet, "/v1/lessors/me", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", hdr.Get("Cache-Control"))
	}
	var resp api.LessorProfileResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if resp.LessorId != "u_1" || resp.DisplayName.Untrusted != true {
		t.Fatalf("response = %+v", resp)
	}
	if resp.ReputationScore == nil || *resp.ReputationScore != float32(score) ||
		resp.ReputationTier == nil || *resp.ReputationTier != api.A {
		scoreStr, tierStr := "<nil>", "<nil>"
		if resp.ReputationScore != nil {
			scoreStr = fmt.Sprintf("%v", *resp.ReputationScore)
		}
		if resp.ReputationTier != nil {
			tierStr = string(*resp.ReputationTier)
		}
		t.Fatalf("reputation = score %s tier %s, want 92.5 / A", scoreStr, tierStr)
	}
	if fake.myCalls != 1 {
		t.Fatalf("GetMyProfile calls = %d, want 1", fake.myCalls)
	}

	// Non-lessor: no-oracle 404.
	fake.myErr = lessor.ErrProfileNotFound
	status, _, body = e.do(t, http.MethodGet, "/v1/lessors/me", nil, nil)
	if status != http.StatusNotFound || errCodeOf(t, body) != apierr.CodeInternal {
		t.Fatalf("non-lessor: status=%d body=%s, want 404", status, body)
	}

	// Protected route: unsigned is 401 (the public matcher must not match
	// the reserved 'me' segment).
	status, _, body = e.doUnsigned(t, http.MethodGet, "/v1/lessors/me")
	if status != http.StatusUnauthorized || errCodeOf(t, body) != apierr.CodeUnauthenticated {
		t.Fatalf("unsigned: status=%d body=%s, want 401 UNAUTHENTICATED", status, body)
	}
}

// TestLessorRejectedStatusIsAValidEnum pins the B3-10 fix round 1 wire
// contract: `rejected` (the admin deny, migration 0027) is a VALID
// LessorProfileResponse.status — the owner's /me read returns it (the
// public read 404s it, pinned in internal/lessor) — and it serialises as
// the plain string "rejected".
func TestLessorRejectedStatusIsAValidEnum(t *testing.T) {
	p := lessor.PublicProfile{
		LessorID: "u_1", UserID: "u_1", DisplayName: "Denied farm", Region: "cn-gd",
		Status:    lessor.ProfileRejected,
		Recipes:   []lessor.RecipeRef{},
		CreatedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
		UpdatedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
	}
	got := lessorProfileToAPI(p)
	if got.Status != api.LessorProfileResponseStatusRejected {
		t.Fatalf("status = %q, want rejected", got.Status)
	}
	body, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(body), `"status":"rejected"`) {
		t.Fatalf("json = %s, want status rejected", body)
	}
}

// TestLessorUpdateProfileHandler pins PUT /v1/lessors/me: full-PUT 200
// shape, Idempotency-Key, the state/validation error matrix.
func TestLessorUpdateProfileHandler(t *testing.T) {
	fake := &fakeLessorService{
		updateResult: lessor.PublicProfile{
			LessorID: "u_1", UserID: "u_1", DisplayName: "Renamed farm",
			Region: "cn-gd", Status: lessor.ProfileActive, Recipes: []lessor.RecipeRef{},
			CreatedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
			UpdatedAt: time.Date(2026, 12, 20, 12, 30, 0, 0, time.UTC),
		},
	}
	e := newLessorTestEnv(t, fake, nil)

	// 200: the updated view, untrusted marking, no-store, empty
	// hardware_summary clears the field.
	status, hdr, body := e.do(t, http.MethodPut, "/v1/lessors/me",
		[]byte(`{"display_name":"Renamed farm"}`), map[string]string{"Idempotency-Key": "ag_lessor:upd-1"})
	if status != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", hdr.Get("Cache-Control"))
	}
	var resp api.LessorProfileResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if resp.DisplayName.Untrusted != true || resp.DisplayName.Text != "Renamed farm" ||
		resp.HardwareSummary.Untrusted != true || resp.HardwareSummary.Text != "" {
		t.Fatalf("profile = %+v, want updated untrusted fields", resp)
	}
	if len(fake.updateCalls) != 1 || fake.updateCalls[0] != "ag_lessor" {
		t.Fatalf("update calls = %+v", fake.updateCalls)
	}

	// Missing Idempotency-Key: 400.
	status, _, body = e.do(t, http.MethodPut, "/v1/lessors/me",
		[]byte(`{"display_name":"x"}`), nil)
	if status != http.StatusBadRequest || errCodeOf(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("missing key: status=%d body=%s, want 400 IDEMPOTENCY_KEY_REQUIRED", status, body)
	}

	// State + validation errors.
	updateMatrix := []struct {
		err      error
		wantHTTP int
		wantCode apierr.Code
	}{
		{lessor.ErrProfileNotUpdatable, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{lessor.ErrProfileNotFound, http.StatusNotFound, apierr.CodeInternal},
		{lessor.ErrInvalidProfile, http.StatusBadRequest, apierr.CodeInternal},
	}
	for i, tc := range updateMatrix {
		// A fresh Idempotency-Key per entry (same key + same body would
		// replay the first entry's stored response, SI-13).
		key := fmt.Sprintf("ag_lessor:upd-err-%d", i)
		fake.updateErr = tc.err
		status, _, body = e.do(t, http.MethodPut, "/v1/lessors/me",
			[]byte(`{"display_name":"x"}`), map[string]string{"Idempotency-Key": key})
		if status != tc.wantHTTP || errCodeOf(t, body) != tc.wantCode {
			t.Fatalf("%v: status=%d body=%s, want %d/%s", tc.err, status, body, tc.wantHTTP, tc.wantCode)
		}
	}
}

// TestLessorListNodesHandler pins GET /v1/lessors/nodes: owner-scoped node
// list shape, no-store, non-lessor 404.
func TestLessorListNodesHandler(t *testing.T) {
	fake := &fakeLessorService{
		nodes: []lessor.OwnerNode{
			{ID: "nd_1", OwnerID: "u_1", RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
				LocationClass: "same_city", Trust: lessor.TrustCommunity, Status: "available"},
		},
	}
	e := newLessorTestEnv(t, fake, nil)

	status, hdr, body := e.do(t, http.MethodGet, "/v1/lessors/nodes", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", hdr.Get("Cache-Control"))
	}
	var resp api.LessorNodesResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if resp.SpecVersion != api.N11 || len(resp.Nodes) != 1 {
		t.Fatalf("response = %+v", resp)
	}
	n := resp.Nodes[0]
	if n.NodeId != "nd_1" || n.RegionId != "cn-gd" || n.NodeClass != "dgx-spark-128g" ||
		n.LocationClass != "same_city" || n.Trust != api.LessorNodeTrustCommunity ||
		n.Status != api.LessorNodeStatusAvailable || n.Retiring {
		t.Fatalf("node = %+v", n)
	}

	// Non-lessor: no-oracle 404.
	fake.nodesErr = lessor.ErrProfileNotFound
	status, _, body = e.do(t, http.MethodGet, "/v1/lessors/nodes", nil, nil)
	if status != http.StatusNotFound || errCodeOf(t, body) != apierr.CodeInternal {
		t.Fatalf("non-lessor: status=%d body=%s, want 404", status, body)
	}
}

// TestLessorClaimNodeHandler pins POST /v1/lessors/nodes/{node_id}/claim:
// 201 node shape, no-oracle 404, the typed 409 NO_CAPACITY eligibility gap,
// Idempotency-Key, the required claim_code.
func TestLessorClaimNodeHandler(t *testing.T) {
	fake := &fakeLessorService{
		node: lessor.OwnerNode{
			ID: "nd_claim", OwnerID: "u_1", RegionID: "cn-gd",
			NodeClass: "dgx-spark-128g", LocationClass: "same_city",
			Trust: lessor.TrustCommunity, Status: "available",
		},
	}
	e := newLessorTestEnv(t, fake, nil)

	// The one-time claim code from the node travels in the body.
	claim := []byte(`{"claim_code":"qnc_test"}`)
	status, hdr, body := e.do(t, http.MethodPost, "/v1/lessors/nodes/nd_claim/claim", claim,
		map[string]string{"Idempotency-Key": "ag_lessor:claim-1"})
	if status != http.StatusCreated {
		t.Fatalf("status=%d body=%s, want 201", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", hdr.Get("Cache-Control"))
	}
	var node api.LessorNode
	if err := json.Unmarshal(body, &node); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if node.NodeId != "nd_claim" || node.Trust != api.LessorNodeTrustCommunity || node.Status != api.LessorNodeStatusAvailable {
		t.Fatalf("claimed node = %+v", node)
	}
	if len(fake.assignCalls) != 1 || fake.assignCalls[0] != "ag_lessor|nd_claim|qnc_test" {
		t.Fatalf("assign calls = %+v (identity must be principal-derived)", fake.assignCalls)
	}

	// A claim without a code never reaches the service: 400.
	for i, bad := range []string{``, `{}`, `{"claim_code":"  "}`, `{"claim_code":"qnc_test","owner_id":"u_2"}`} {
		status, _, body = e.do(t, http.MethodPost, "/v1/lessors/nodes/nd_claim/claim", []byte(bad),
			map[string]string{"Idempotency-Key": fmt.Sprintf("ag_lessor:claim-bad-%d", i)})
		if status != http.StatusBadRequest {
			t.Fatalf("claim body %q: status=%d body=%s, want 400", bad, status, body)
		}
	}
	if len(fake.assignCalls) != 1 {
		t.Fatalf("assign calls after bad bodies = %+v, want 1", fake.assignCalls)
	}

	// Missing Idempotency-Key: 400.
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/nodes/nd_claim/claim", claim, nil)
	if status != http.StatusBadRequest || errCodeOf(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("missing key: status=%d body=%s, want 400 IDEMPOTENCY_KEY_REQUIRED", status, body)
	}

	// No-oracle rejections: unknown / cross-owner / non-available (incl.
	// leased or pool-deployed, F4) / disabled / retiring / region mismatch
	// are all the SAME 404.
	fake.nodeErr = lessor.ErrNodeNotFound
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/nodes/nd_other/claim", claim,
		map[string]string{"Idempotency-Key": "ag_lessor:claim-404"})
	if status != http.StatusNotFound || errCodeOf(t, body) != apierr.CodeInternal {
		t.Fatalf("no-oracle claim: status=%d body=%s, want 404", status, body)
	}
	if strings.Contains(string(body), "nd_other") {
		t.Fatalf("no-oracle 404 leaked the node id: %s", body)
	}

	// The eligibility gap is typed: 409 NO_CAPACITY.
	fake.nodeErr = lessor.ErrNodeNotCommunityEligible
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/nodes/nd_unoffered/claim", claim,
		map[string]string{"Idempotency-Key": "ag_lessor:claim-409"})
	if status != http.StatusConflict || errCodeOf(t, body) != apierr.CodeNoCapacity {
		t.Fatalf("ineligible class: status=%d body=%s, want 409 NO_CAPACITY", status, body)
	}
}

// TestLessorRetireNodeHandler pins POST /v1/lessors/nodes/{node_id}/retire
// (B3-07, SI-38): the 201 wire shape with the server-computed effective_at,
// no-store, principal-derived identity, the no-body contract, the
// Idempotency-Key requirement, the no-oracle 404, and the typed 409 for an
// in-flight retirement.
func TestLessorRetireNodeHandler(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	fake := &fakeLessorService{
		retireResult: lessor.Retirement{
			NodeID: "nd_retire", OwnerID: "u_1", RegionID: "cn-gd",
			NodeClass: "dgx-spark-128g", Trust: lessor.TrustCommunity,
			NodeStatus: "available", Status: "notice",
			AnnouncedAt: now, EffectiveAt: now.Add(30 * 24 * time.Hour),
			CreatedAt: now, UpdatedAt: now,
		},
	}
	e := newLessorTestEnv(t, fake, nil)

	// The retirement request carries no body: the effective time is
	// server-computed, so the write is identified by path + key.
	status, hdr, body := e.do(t, http.MethodPost, "/v1/lessors/nodes/nd_retire/retire", nil,
		map[string]string{"Idempotency-Key": "ag_lessor:retire-1"})
	if status != http.StatusCreated {
		t.Fatalf("status=%d body=%s, want 201", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", hdr.Get("Cache-Control"))
	}
	var resp api.LessorRetirementResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if resp.SpecVersion != api.N11 || resp.NodeId != "nd_retire" || resp.RegionId != "cn-gd" ||
		resp.NodeClass != "dgx-spark-128g" || resp.Status != api.LessorRetirementResponseStatusAvailable ||
		!resp.Retiring || resp.AnnouncedAt.IsZero() || resp.EffectiveAt.IsZero() {
		t.Fatalf("response = %+v", resp)
	}
	// The notice window is server-computed: effective_at after
	// announced_at (the owner never sets it).
	if !resp.EffectiveAt.After(resp.AnnouncedAt) {
		t.Fatalf("effective_at %s must be after announced_at %s", resp.EffectiveAt, resp.AnnouncedAt)
	}
	// Identity is principal-derived, exactly like the claim.
	if len(fake.retireCalls) != 1 || fake.retireCalls[0] != "ag_lessor|nd_retire" {
		t.Fatalf("retire calls = %+v (identity must be principal-derived)", fake.retireCalls)
	}

	// Missing Idempotency-Key: 400.
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/nodes/nd_retire/retire", nil, nil)
	if status != http.StatusBadRequest || errCodeOf(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("missing key: status=%d body=%s, want 400 IDEMPOTENCY_KEY_REQUIRED", status, body)
	}

	// No-oracle rejection: unknown / cross-owner / platform / region
	// mismatch / already-retired are all the SAME 404, and the detail never
	// names the node.
	fake.retireErr = lessor.ErrRetirementNotFound
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/nodes/nd_missing/retire", nil,
		map[string]string{"Idempotency-Key": "ag_lessor:retire-404"})
	if status != http.StatusNotFound || errCodeOf(t, body) != apierr.CodeInternal {
		t.Fatalf("no-oracle retire: status=%d body=%s, want 404", status, body)
	}
	if strings.Contains(string(body), "nd_missing") {
		t.Fatalf("no-oracle 404 leaked the node id: %s", body)
	}

	// An in-flight retirement is the typed 409.
	fake.retireErr = lessor.ErrAlreadyRetiring
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/nodes/nd_retire/retire", nil,
		map[string]string{"Idempotency-Key": "ag_lessor:retire-409"})
	if status != http.StatusConflict || errCodeOf(t, body) != apierr.CodeInvalidStateTransition {
		t.Fatalf("already retiring: status=%d body=%s, want 409 INVALID_STATE_TRANSITION", status, body)
	}
}

// TestLessorRevenueHandler pins GET /v1/lessors/me/revenue: exact decimal
// strings (never floats), no-store, non-lessor 404.
func TestLessorRevenueHandler(t *testing.T) {
	createdAt := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	fake := &fakeLessorService{
		revenue: lessor.OwnerRevenue{
			LessorID: "u_1",
			Accounts: []lessor.OwnerAccount{
				{OwnerID: "u_1", RegionID: "cn-gd", Currency: "CNY", Balance: "1234.560000", UpdatedAt: createdAt},
			},
			Months: []lessor.OwnerRevenueMonth{
				{RegionID: "cn-gd", Currency: "CNY", Month: "2026-12", Accrued: "100.100000", Reversed: "0"},
			},
		},
	}
	e := newLessorTestEnv(t, fake, nil)

	status, hdr, body := e.do(t, http.MethodGet, "/v1/lessors/me/revenue", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", hdr.Get("Cache-Control"))
	}
	var resp api.LessorRevenueResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if resp.SpecVersion != api.N11 || resp.LessorId != "u_1" {
		t.Fatalf("response = %+v", resp)
	}
	if len(resp.Accounts) != 1 || resp.Accounts[0].Balance != "1234.560000" ||
		resp.Accounts[0].Currency != "CNY" || resp.Accounts[0].Region != "cn-gd" {
		t.Fatalf("accounts = %+v, want the exact decimal string", resp.Accounts)
	}
	if len(resp.Months) != 1 || resp.Months[0].Month != "2026-12" ||
		resp.Months[0].Accrued != "100.100000" || resp.Months[0].Reversed != "0" {
		t.Fatalf("months = %+v, want exact decimal sums", resp.Months)
	}
	if fake.revenueCalls != 1 {
		t.Fatalf("revenue calls = %d, want 1", fake.revenueCalls)
	}

	// Non-lessor: no-oracle 404.
	fake.revenueErr = lessor.ErrProfileNotFound
	status, _, body = e.do(t, http.MethodGet, "/v1/lessors/me/revenue", nil, nil)
	if status != http.StatusNotFound || errCodeOf(t, body) != apierr.CodeInternal {
		t.Fatalf("non-lessor: status=%d body=%s, want 404", status, body)
	}
}

// TestLessorRouteAuth pins the signature middleware on the lessor routes:
// every non-public route is 401 without credentials (UNAUTHENTICATED) or
// without a valid signature (INVALID_SIGNATURE), while the public profile
// read is the only exemption.
func TestLessorRouteAuth(t *testing.T) {
	fake := &fakeLessorService{}
	e := newLessorTestEnv(t, fake, nil)

	protected := []struct{ method, path string }{
		{http.MethodPost, "/v1/lessors/applications"},
		{http.MethodPost, "/v1/lessors/applications/lo_1/approve"},
		{http.MethodGet, "/v1/lessors/me"},
		{http.MethodPut, "/v1/lessors/me"},
		{http.MethodGet, "/v1/lessors/nodes"},
		{http.MethodPost, "/v1/lessors/nodes/n_1/claim"},
		{http.MethodPost, "/v1/lessors/nodes/n_1/retire"},
		{http.MethodGet, "/v1/lessors/me/revenue"},
		{http.MethodGet, "/v1/lessors/calendar"},
		{http.MethodPost, "/v1/lessors/calendar"},
		{http.MethodPost, "/v1/lessors/calendar/nw_1/cancel"},
	}
	for _, p := range protected {
		status, body := e.doNoSig(t, p.method, p.path, nil)
		if status != http.StatusUnauthorized || errCodeOf(t, body) != apierr.CodeInvalidSignature {
			t.Errorf("%s %s without signature: status=%d body=%s, want 401 INVALID_SIGNATURE", p.method, p.path, status, body)
		}
		status, _, body = e.doUnsigned(t, p.method, p.path)
		if status != http.StatusUnauthorized || errCodeOf(t, body) != apierr.CodeUnauthenticated {
			t.Errorf("%s %s unsigned: status=%d body=%s, want 401 UNAUTHENTICATED", p.method, p.path, status, body)
		}
	}
	if len(fake.applyCalls)+len(fake.approveCalls)+fake.myCalls+fake.revenueCalls+fake.nodesCalls+
		len(fake.declareCalls)+len(fake.cancelCalls)+fake.calendarCalls != 0 {
		t.Fatal("protected handlers reached without valid credentials")
	}

	// The public read is the single exemption.
	fake.publicProfile = lessor.PublicProfile{
		LessorID: "u_pub", UserID: "u_pub", DisplayName: "d",
		Region: "cn-gd", Status: lessor.ProfileActive, Recipes: []lessor.RecipeRef{},
	}
	status, _, body := e.doUnsigned(t, http.MethodGet, "/v1/lessors/u_pub")
	if status != http.StatusOK {
		t.Fatalf("public read unsigned: status=%d body=%s, want 200", status, body)
	}
}

// TestLessorRateLimited pins that the lessor routes sit behind the global
// per-peer rate limiter (429 RATE_LIMITED once the window is exhausted).
func TestLessorRateLimited(t *testing.T) {
	fake := &fakeLessorService{
		myProfile: lessor.PublicProfile{
			LessorID: "u_1", UserID: "u_1", Region: "cn-gd",
			Status: lessor.ProfileActive, Recipes: []lessor.RecipeRef{},
		},
	}
	e := newLessorTestEnv(t, fake, func(c *Config) { c.RateLimitPerMinute = 1 })

	status, _, body := e.do(t, http.MethodGet, "/v1/lessors/me", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("first request: status=%d body=%s, want 200", status, body)
	}
	status, hdr, body := e.do(t, http.MethodGet, "/v1/lessors/me", nil, nil)
	if status != http.StatusTooManyRequests || errCodeOf(t, body) != apierr.CodeRateLimited {
		t.Fatalf("second request: status=%d body=%s, want 429 RATE_LIMITED", status, body)
	}
	if hdr.Get("Retry-After") == "" {
		t.Errorf("429 without Retry-After header")
	}
}

// TestLessorListCalendarHandler pins GET /v1/lessors/calendar: the owner-only
// read (no-store), the server-built wire shape, and the no-oracle 404 for
// non-owners.
func TestLessorListCalendarHandler(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	fake := &fakeLessorService{
		calendar: []lessor.CalendarWindow{
			{ID: "nw_1", NodeID: "nd_1", OwnerID: "u_1", Kind: "weekly", Status: "declared",
				MinLeadHours: 24, CreatedAt: now, UpdatedAt: now},
			{ID: "nw_2", NodeID: "nd_1", OwnerID: "u_1", Kind: "self_use", Status: "draining",
				StartsAt: now.Add(48 * time.Hour), EndsAt: now.Add(72 * time.Hour),
				MinLeadHours: 24, CreatedAt: now, UpdatedAt: now},
		},
	}
	e := newLessorTestEnv(t, fake, nil)

	status, hdr, body := e.do(t, http.MethodGet, "/v1/lessors/calendar", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", hdr.Get("Cache-Control"))
	}
	var resp api.LessorCalendarListResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if resp.SpecVersion != api.N11 || len(resp.Windows) != 2 {
		t.Fatalf("response = %+v", resp)
	}
	w := resp.Windows[0]
	if w.Id != "nw_1" || w.NodeId != "nd_1" || w.OwnerId != "u_1" ||
		w.Kind != api.LessorCalendarWindowKindWeekly || w.Status != api.LessorCalendarWindowStatusDeclared ||
		w.MinLeadHours != 24 {
		t.Fatalf("weekly window = %+v", w)
	}
	if w.Weekday != nil || w.StartLocal != nil || w.EndLocal != nil || w.StartsAt != nil || w.EndsAt != nil {
		t.Fatalf("weekly window carries ad-hoc fields: %+v", w)
	}
	w2 := resp.Windows[1]
	if w2.Kind != api.LessorCalendarWindowKindSelfUse || w2.Status != api.LessorCalendarWindowStatusDraining ||
		w2.StartsAt == nil || w2.EndsAt == nil {
		t.Fatalf("self_use window = %+v", w2)
	}
	if fake.calendarCalls != 1 {
		t.Fatalf("calendar calls = %d, want 1", fake.calendarCalls)
	}

	// Non-lessor: the SAME no-oracle 404 as the other owner reads.
	fake.calendarErr = lessor.ErrProfileNotFound
	status, _, body = e.do(t, http.MethodGet, "/v1/lessors/calendar", nil, nil)
	if status != http.StatusNotFound || errCodeOf(t, body) != apierr.CodeInternal {
		t.Fatalf("non-lessor: status=%d body=%s, want 404", status, body)
	}
}

// TestLessorDeclareCalendarWindowHandler pins POST /v1/lessors/calendar: the
// 201 wire shape, no-store, principal-derived identity, the Idempotency-Key
// requirement, and the sentinel matrix (Q2: every calendar rejection is 409
// NO_CAPACITY).
func TestLessorDeclareCalendarWindowHandler(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	fake := &fakeLessorService{
		declareResult: lessor.CalendarWindow{
			ID: "nw_1", NodeID: "nd_1", OwnerID: "u_1", Kind: "self_use", Status: "declared",
			StartsAt: now.Add(48 * time.Hour), EndsAt: now.Add(72 * time.Hour),
			MinLeadHours: 24, CreatedAt: now, UpdatedAt: now,
		},
	}
	e := newLessorTestEnv(t, fake, nil)

	// Ad-hoc self_use window: 201 + no-store + the server-built shape.
	status, hdr, body := e.do(t, http.MethodPost, "/v1/lessors/calendar",
		[]byte(`{"node_id":"nd_1","kind":"self_use","starts_at":"2026-12-22T12:00:00Z","ends_at":"2026-12-24T12:00:00Z"}`),
		map[string]string{"Idempotency-Key": "ag_lessor:cal-decl-1"})
	if status != http.StatusCreated {
		t.Fatalf("status=%d body=%s, want 201", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", hdr.Get("Cache-Control"))
	}
	var resp api.LessorCalendarResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if resp.SpecVersion != api.N11 || resp.Window.Id != "nw_1" || resp.Window.NodeId != "nd_1" ||
		resp.Window.Kind != api.LessorCalendarWindowKindSelfUse || resp.Window.Status != api.LessorCalendarWindowStatusDeclared {
		t.Fatalf("response = %+v", resp)
	}
	if fake.declareAgent != e.agent || len(fake.declareCalls) != 1 ||
		fake.declareCalls[0].NodeID != "nd_1" || fake.declareCalls[0].Kind != "self_use" ||
		fake.declareCalls[0].StartsAt.UTC() != now.Add(48*time.Hour) {
		t.Fatalf("declare agent=%q calls=%+v, want the principal and the parsed window", fake.declareAgent, fake.declareCalls)
	}

	// Weekly window: weekday + wall-clock fields + per-row lead override.
	wd, lead := 3, 48
	fake.declareResult = lessor.CalendarWindow{
		ID: "nw_2", NodeID: "nd_1", OwnerID: "u_1", Kind: "weekly", Status: "declared",
		Weekday: &wd, MinLeadHours: lead, CreatedAt: now, UpdatedAt: now,
	}
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/calendar",
		[]byte(`{"node_id":"nd_1","kind":"weekly","weekday":3,"start_local":"09:00","end_local":"18:00","min_lead_hours":48}`),
		map[string]string{"Idempotency-Key": "ag_lessor:cal-decl-2"})
	if status != http.StatusCreated {
		t.Fatalf("weekly: status=%d body=%s, want 201", status, body)
	}
	call := fake.declareCalls[1]
	if call.Weekday == nil || *call.Weekday != 3 || call.StartLocal != "09:00" || call.EndLocal != "18:00" ||
		call.MinLeadHours == nil || *call.MinLeadHours != 48 {
		t.Fatalf("weekly call = %+v", call)
	}

	// Missing Idempotency-Key: 400 from the idempotency middleware.
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/calendar",
		[]byte(`{"node_id":"nd_1","kind":"weekly","weekday":1,"start_local":"09:00","end_local":"18:00"}`), nil)
	if status != http.StatusBadRequest || errCodeOf(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("no key: status=%d body=%s, want 400", status, body)
	}

	// The sentinel matrix (Q2: rejections are 409 NO_CAPACITY, never a
	// pending-confirmation state).
	fake.declareErr = lessor.ErrCalendarInvalid
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/calendar",
		[]byte(`{"node_id":"nd_1","kind":"weekly"}`), map[string]string{"Idempotency-Key": "ag_lessor:cal-decl-3"})
	if status != http.StatusBadRequest || errCodeOf(t, body) != apierr.CodeInternal {
		t.Fatalf("invalid: status=%d body=%s, want 400", status, body)
	}
	fake.declareErr = lessor.ErrNodeNotFound
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/calendar",
		[]byte(`{"node_id":"nd_missing","kind":"weekly","weekday":1,"start_local":"09:00","end_local":"18:00"}`),
		map[string]string{"Idempotency-Key": "ag_lessor:cal-decl-4"})
	if status != http.StatusNotFound || errCodeOf(t, body) != apierr.CodeInternal {
		t.Fatalf("no-oracle node: status=%d body=%s, want 404", status, body)
	}
	weeklyBody := []byte(`{"node_id":"nd_1","kind":"weekly","weekday":1,"start_local":"09:00","end_local":"18:00"}`)
	for i, sentinel := range []error{lessor.ErrCalendarOverlap, lessor.ErrCalendarLead} {
		fake.declareErr = sentinel
		status, _, body = e.do(t, http.MethodPost, "/v1/lessors/calendar", weeklyBody,
			map[string]string{"Idempotency-Key": fmt.Sprintf("ag_lessor:cal-decl-err-%d", i)})
		if status != http.StatusConflict || errCodeOf(t, body) != apierr.CodeNoCapacity {
			t.Fatalf("%v: status=%d body=%s, want 409 NO_CAPACITY", sentinel, status, body)
		}
	}
}

// TestLessorCancelCalendarWindowHandler pins
// POST /v1/lessors/calendar/{id}/cancel: the 200 wire shape, no-store, the
// Idempotency-Key requirement, the no-oracle 404, and the lead-boundary lock
// (409 NO_CAPACITY).
func TestLessorCancelCalendarWindowHandler(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	fake := &fakeLessorService{
		cancelResult: lessor.CalendarWindow{
			ID: "nw_1", NodeID: "nd_1", OwnerID: "u_1", Kind: "weekly", Status: "cancelled",
			MinLeadHours: 24, CreatedAt: now, UpdatedAt: now,
		},
	}
	e := newLessorTestEnv(t, fake, nil)

	status, hdr, body := e.do(t, http.MethodPost, "/v1/lessors/calendar/nw_1/cancel", nil,
		map[string]string{"Idempotency-Key": "ag_lessor:cal-cancel-1"})
	if status != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", status, body)
	}
	if hdr.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", hdr.Get("Cache-Control"))
	}
	var resp api.LessorCalendarResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if resp.Window.Id != "nw_1" || resp.Window.Status != api.LessorCalendarWindowStatusCancelled {
		t.Fatalf("response = %+v", resp)
	}
	if len(fake.cancelCalls) != 1 || fake.cancelCalls[0] != e.agent+"|nw_1" {
		t.Fatalf("cancel calls = %v, want the principal and the window", fake.cancelCalls)
	}

	// Missing Idempotency-Key: 400.
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/calendar/nw_1/cancel", nil, nil)
	if status != http.StatusBadRequest || errCodeOf(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("no key: status=%d body=%s, want 400", status, body)
	}

	// Unknown or cross-owner window: the SAME 404 (no oracle).
	fake.cancelErr = lessor.ErrCalendarWindowNotFound
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/calendar/nw_missing/cancel", nil,
		map[string]string{"Idempotency-Key": "ag_lessor:cal-cancel-2"})
	if status != http.StatusNotFound || errCodeOf(t, body) != apierr.CodeInternal {
		t.Fatalf("no-oracle: status=%d body=%s, want 404", status, body)
	}

	// Inside the lead boundary: 409 NO_CAPACITY (the window cannot move).
	fake.cancelErr = lessor.ErrCalendarLocked
	status, _, body = e.do(t, http.MethodPost, "/v1/lessors/calendar/nw_1/cancel", nil,
		map[string]string{"Idempotency-Key": "ag_lessor:cal-cancel-3"})
	if status != http.StatusConflict || errCodeOf(t, body) != apierr.CodeNoCapacity {
		t.Fatalf("locked: status=%d body=%s, want 409 NO_CAPACITY", status, body)
	}
}
