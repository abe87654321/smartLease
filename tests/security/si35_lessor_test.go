package security

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/idempotency"
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/money"
)

// si35LessorStore is a lessor.Store stub for service-level SI-35 pins.
type si35LessorStore struct {
	approveCalled bool
	profileErr    error
}

func (s *si35LessorStore) GetLessorActorContext(context.Context, string) (lessor.ActorContext, error) {
	return lessor.ActorContext{}, lessor.ErrAgentNotFound
}
func (s *si35LessorStore) ApplyOnboarding(context.Context, lessor.ApplyParams) error {
	return errors.New("not implemented")
}
func (s *si35LessorStore) ApproveOnboarding(context.Context, lessor.ApproveParams) (lessor.ApproveResult, error) {
	s.approveCalled = true
	return lessor.ApproveResult{}, lessor.ErrHumanTokenInvalid
}
func (s *si35LessorStore) GetProfile(context.Context, string) (lessor.Profile, error) {
	return lessor.Profile{}, s.profileErr
}
func (s *si35LessorStore) HasLessorRole(context.Context, string) (bool, error) {
	return false, nil
}
func (s *si35LessorStore) UpdateProfile(context.Context, lessor.UpdateProfileParams) (lessor.Profile, error) {
	return lessor.Profile{}, s.profileErr
}
func (s *si35LessorStore) GetNode(context.Context, string, time.Time) (lessor.OwnerNode, error) {
	return lessor.OwnerNode{}, lessor.ErrNodeNotFound
}
func (s *si35LessorStore) AssignNode(context.Context, lessor.AssignNodeParams) (lessor.OwnerNode, error) {
	return lessor.OwnerNode{}, lessor.ErrNodeNotFound
}
func (s *si35LessorStore) ListOwnerNodes(context.Context, string, time.Time) ([]lessor.OwnerNode, error) {
	return nil, nil
}
func (s *si35LessorStore) ListOwnerAccounts(context.Context, string) ([]lessor.OwnerAccount, error) {
	return nil, nil
}
func (s *si35LessorStore) ListOwnerRevenueByMonth(context.Context, string) ([]lessor.OwnerRevenueMonth, error) {
	return nil, nil
}
func (s *si35LessorStore) ListOwnerActiveNodeClasses(context.Context, string, string, time.Time) ([]string, error) {
	return nil, nil
}
func (s *si35LessorStore) DeclareCalendarWindow(context.Context, lessor.CalendarWriteParams) (lessor.CalendarWindow, error) {
	return lessor.CalendarWindow{}, errors.New("not implemented")
}
func (s *si35LessorStore) CancelCalendarWindow(context.Context, lessor.CalendarCancelParams) (lessor.CalendarWindow, error) {
	return lessor.CalendarWindow{}, errors.New("not implemented")
}
func (s *si35LessorStore) ListCalendarWindows(context.Context, string) ([]lessor.CalendarWindow, error) {
	return nil, nil
}
func (s *si35LessorStore) AdmissionContext(context.Context, string, time.Time) (lessor.AdmissionInput, error) {
	return lessor.AdmissionInput{}, nil
}
func (s *si35LessorStore) ListDueDrainWindows(context.Context, time.Time, time.Duration) ([]lessor.CalendarWindow, error) {
	return nil, nil
}
func (s *si35LessorStore) MarkWindowDraining(context.Context, string, time.Time) (bool, error) {
	return false, nil
}
func (s *si35LessorStore) ListSelfUseStarting(context.Context, time.Time) ([]lessor.CalendarWindow, error) {
	return nil, nil
}
func (s *si35LessorStore) MarkSelfUseActive(context.Context, string, time.Time) (bool, error) {
	return false, nil
}
func (s *si35LessorStore) ListSelfUseEnding(context.Context, time.Time) ([]lessor.CalendarWindow, error) {
	return nil, nil
}
func (s *si35LessorStore) MarkSelfUseCancelled(context.Context, string, time.Time) (bool, error) {
	return false, nil
}
func (s *si35LessorStore) ReportDrainComplete(context.Context, string, time.Time) (bool, error) {
	return false, nil
}
func (s *si35LessorStore) ListLessorProfileOwners(context.Context) ([]string, error) {
	return nil, nil
}
func (s *si35LessorStore) RecomputeLessorReputation(context.Context, string, time.Time) (lessor.ReputationState, error) {
	return lessor.ReputationState{}, nil
}
func (s *si35LessorStore) RecordDispute(context.Context, lessor.DisputeParams) (bool, error) {
	return false, nil
}
func (s *si35LessorStore) RequestRetirement(context.Context, lessor.RetireParams) (lessor.Retirement, error) {
	return lessor.Retirement{}, nil
}
func (s *si35LessorStore) ListDueRetirements(context.Context, time.Time) ([]lessor.Retirement, error) {
	return nil, nil
}
func (s *si35LessorStore) RetireNode(context.Context, string, time.Time) (lessor.RetiredNodeResult, bool, error) {
	return lessor.RetiredNodeResult{}, false, nil
}
func (s *si35LessorStore) HasAdminRole(context.Context, string) (bool, error) {
	return false, nil
}
func (s *si35LessorStore) GetOwnerWalletByRegion(context.Context, string, string) (string, error) {
	return "", nil
}
func (s *si35LessorStore) GetRegionCurrency(context.Context, string) (string, error) {
	return "", nil
}
func (s *si35LessorStore) DenyOnboarding(context.Context, lessor.DenyParams) error {
	return errors.New("not implemented")
}
func (s *si35LessorStore) SuspendLessor(context.Context, lessor.SuspendLessorParams) error {
	return errors.New("not implemented")
}
func (s *si35LessorStore) ShortenRetirement(context.Context, lessor.ShortenRetirementParams) (lessor.Retirement, error) {
	return lessor.Retirement{}, errors.New("not implemented")
}
func (s *si35LessorStore) ListPendingOnboardings(context.Context) ([]lessor.PendingOnboarding, error) {
	return nil, nil
}
func (s *si35LessorStore) ListAdminLessorProfiles(context.Context) ([]lessor.AdminLessor, error) {
	return nil, nil
}
func (s *si35LessorStore) ListAdminRetirements(context.Context) ([]lessor.AdminRetirement, error) {
	return nil, nil
}

type si35LessorCatalog struct{}

func (si35LessorCatalog) RunnableRecipes(string, []string) ([]lessor.RecipeRef, error) {
	return nil, nil
}
func (si35LessorCatalog) ListRate(string, string) (money.Amount, time.Time, error) {
	return money.Amount{}, time.Time{}, errors.New("no list rate")
}
func (si35LessorCatalog) TOUScheduleRef(string, time.Time) (string, bool) { return "", false }
func (si35LessorCatalog) OffersClass(string, string) bool                 { return false }

// si35FuncBody extracts one function body from Go source (up to the next
// top-level func), for source-level security pins in the style of SI-3.
func si35FuncBody(src, signature string) string {
	i := strings.Index(src, signature)
	if i < 0 {
		return ""
	}
	rest := src[i:]
	if j := strings.Index(rest, "\nfunc "); j >= 0 {
		return rest[:j]
	}
	return rest
}

// SI-35 (a): lessor route security pin. Every lessor operation is protected
// by the global bearerAuth+agentSignature security, with exactly ONE
// exception: the public catalog read GET /v1/lessors/{id}, which must carry
// an explicit empty security list. Reserved lessor sub-paths (applications,
// me, nodes, me/revenue) stay protected.
func TestSec_SI35_LessorRouteSecurityPinned(t *testing.T) {
	swagger, err := api.GetSpec()
	if err != nil {
		t.Fatalf("api.GetSpec: %v", err)
	}
	// The fallback security (used by every operation that does not set its
	// own) must require BOTH the bearer token and the agent signature.
	global := swagger.Security
	if len(global) == 0 {
		t.Fatal("global OpenAPI security is empty; protected lessor routes would be public")
	}
	hasBearer, hasSig := false, false
	for _, req := range global {
		if _, ok := req["bearerAuth"]; ok {
			hasBearer = true
		}
		if _, ok := req["agentSignature"]; ok {
			hasSig = true
		}
	}
	if !hasBearer || !hasSig {
		t.Fatalf("global security = %+v, want bearerAuth+agentSignature", global)
	}

	lookup := func(path string, method string) *openapi3.Operation {
		t.Helper()
		item := swagger.Paths.Find(path)
		if item == nil {
			t.Fatalf("OpenAPI missing %s", path)
		}
		switch method {
		case "POST":
			if item.Post == nil {
				t.Fatalf("OpenAPI missing POST %s", path)
			}
			return item.Post
		case "GET":
			if item.Get == nil {
				t.Fatalf("OpenAPI missing GET %s", path)
			}
			return item.Get
		case "PUT":
			if item.Put == nil {
				t.Fatalf("OpenAPI missing PUT %s", path)
			}
			return item.Put
		}
		t.Fatalf("unknown method %s", method)
		return nil
	}
	protected := []struct {
		path   string
		method string
	}{
		{"/v1/lessors/applications", "POST"},
		{"/v1/lessors/applications/{id}/approve", "POST"},
		{"/v1/lessors/me", "GET"},
		{"/v1/lessors/me", "PUT"},
		{"/v1/lessors/nodes", "GET"},
		{"/v1/lessors/nodes/{node_id}/claim", "POST"},
		{"/v1/lessors/me/revenue", "GET"},
		{"/v1/lessors/calendar", "GET"},
		{"/v1/lessors/calendar", "POST"},
		{"/v1/lessors/calendar/{window_id}/cancel", "POST"},
	}
	for _, p := range protected {
		op := lookup(p.path, p.method)
		if op.Security != nil && len(*op.Security) == 0 {
			t.Fatalf("%s %s must not be public (explicit empty security)", p.method, p.path)
		}
	}

	// The single public lessor route: GET /v1/lessors/{id} with an explicit
	// empty security list.
	pub := swagger.Paths.Find("/v1/lessors/{id}")
	if pub == nil {
		t.Fatal("OpenAPI missing GET /v1/lessors/{id}")
	}
	if pub.Get == nil {
		t.Fatal("GET /v1/lessors/{id} missing")
	}
	if pub.Get.Security == nil || len(*pub.Get.Security) != 0 {
		t.Fatalf("GET /v1/lessors/{id} security = %+v, want explicit empty list", pub.Get.Security)
	}
	if pub.Post != nil || pub.Put != nil || pub.Delete != nil {
		t.Fatal("/v1/lessors/{id} must only define GET")
	}
}

// SI-35 (b): agent credentials can never approve lessor onboarding. The
// handler rejects an empty human_token with 403 HUMAN_APPROVAL_REQUIRED
// BEFORE invoking the service, and the service itself rejects a missing
// token before touching the store (defense in depth for non-HTTP callers).
func TestSec_SI35_ApproveOnboardingRequiresHumanToken(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "lessor.go"))
	if err != nil {
		t.Fatalf("read cmd/api/lessor.go: %v", err)
	}
	text := string(src)

	body := si35FuncBody(text, "func (s *apiServer) ApproveLessorOnboarding(")
	if body == "" {
		t.Fatal("cmd/api/lessor.go: ApproveLessorOnboarding handler missing")
	}
	for _, want := range []string{
		"humanApprovalRequired(",
		"s.lessors.ApproveOnboarding(",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("ApproveLessorOnboarding handler missing guard %q", want)
		}
	}
	// The human-approval rejection must come BEFORE the service approve call
	// (SI-3 style: the 403 gate precedes the store transaction).
	idxGate := strings.Index(body, "humanApprovalRequired(")
	idxSvc := strings.Index(body, "s.lessors.ApproveOnboarding(")
	if idxGate < 0 || idxSvc < 0 || idxGate > idxSvc {
		t.Errorf("ApproveLessorOnboarding must call humanApprovalRequired before s.lessors.ApproveOnboarding (gate at %d, service at %d)", idxGate, idxSvc)
	}
	// Every lessor write route validates the Idempotency-Key header
	// (hard rule 9; the middleware enforces it, so the handler re-checks
	// as belt-and-suspenders for handler-level tests).
	if got := strings.Count(text, "Idempotency-Key header is required"); got != 7 {
		t.Errorf("lessor write handlers with Idempotency-Key check = %d, want 7 (apply, approve, update, claim, retire, calendar declare, calendar cancel)", got)
	}

	// Service level: a missing human token is rejected before the store.
	store := &si35LessorStore{}
	svc, err := lessor.NewService(store, lessor.Config{
		Now:     func() time.Time { return time.Now() },
		Catalog: si35LessorCatalog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"", "   "} {
		if _, err := svc.ApproveOnboarding(context.Background(), "lo_1", "ag_1", token); !errors.Is(err, lessor.ErrHumanApprovalRequired) {
			t.Fatalf("ApproveOnboarding(token=%q) err = %v, want ErrHumanApprovalRequired", token, err)
		}
	}
	if store.approveCalled {
		t.Fatal("store.ApproveOnboarding called without a human token")
	}
}

// SI-35 (c): no-oracle reads. Unknown lessor ids, cross-owner node claims
// and non-lessor revenue/profile reads all fail with the same 404: the
// handler maps every no-oracle sentinel to http.StatusNotFound, and the
// sentinels are distinct so a future handler cannot accidentally leak a
// different status for one of them.
func TestSec_SI35_NoOracleReads(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "lessor.go"))
	if err != nil {
		t.Fatalf("read cmd/api/lessor.go: %v", err)
	}
	text := string(src)
	body := si35FuncBody(text, "func mapLessorError(")
	if body == "" {
		t.Fatal("cmd/api/lessor.go: mapLessorError missing")
	}
	for _, want := range []string{
		"lessor.ErrOnboardingNotFound",
		"lessor.ErrProfileNotFound",
		"lessor.ErrNodeNotFound",
		"http.StatusNotFound",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("mapLessorError missing no-oracle pin %q", want)
		}
	}
	if errors.Is(lessor.ErrProfileNotFound, lessor.ErrNodeNotFound) ||
		errors.Is(lessor.ErrOnboardingNotFound, lessor.ErrProfileNotFound) ||
		errors.Is(lessor.ErrNodeNotFound, lessor.ErrOnboardingNotFound) {
		t.Fatal("no-oracle sentinels must be distinct errors")
	}

	// Service level: the reads fail with the no-oracle sentinels (which the
	// handler maps to the same 404 — existence is never revealed).
	store := &si35LessorStore{profileErr: lessor.ErrProfileNotFound}
	svc, err := lessor.NewService(store, lessor.Config{
		Now:     func() time.Time { return time.Now() },
		Catalog: si35LessorCatalog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GetPublicProfile(context.Background(), "u_unknown"); !errors.Is(err, lessor.ErrProfileNotFound) {
		t.Fatalf("GetPublicProfile(unknown) err = %v, want ErrProfileNotFound", err)
	}
	if _, err := svc.GetOwnerRevenue(context.Background(), "ag_1"); !errors.Is(err, lessor.ErrAgentNotFound) {
		// Non-lessor with a resolvable actor would be ErrProfileNotFound;
		// an unresolvable actor is the same no-oracle 404 family.
		t.Fatalf("GetOwnerRevenue err = %v, want no-oracle sentinel", err)
	}
}

// SI-35 (d): hard rule 7/8 — agent-supplied profile text. Public profile
// output carries display_name and hardware_summary in Note objects with
// untrusted: true, the public route reads no agent principal, and the
// onboarding confirmation subject contains ONLY server-built fields
// (the agent text is never hashed into or rendered from the subject).
func TestSec_SI35_UntrustedMarkingAndServerBuiltSubject(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "lessor.go"))
	if err != nil {
		t.Fatalf("read cmd/api/lessor.go: %v", err)
	}
	text := string(src)

	// The public route must not require an agent principal.
	pubBody := si35FuncBody(text, "func (s *apiServer) GetLessorProfile(")
	if pubBody == "" {
		t.Fatal("GetLessorProfile handler missing")
	}
	if strings.Contains(pubBody, "PrincipalFromContext") {
		t.Error("GET /v1/lessors/{id} must not require an agent principal (public route)")
	}

	// Agent-supplied fields are always untrusted in the wire output.
	mapper := si35FuncBody(text, "func lessorProfileToAPI(")
	if mapper == "" {
		t.Fatal("lessorProfileToAPI missing")
	}
	for _, want := range []string{
		"api.Note{Untrusted: true, Text: p.DisplayName}",
		"api.Note{Untrusted: true, Text: p.HardwareSummary}",
	} {
		if !strings.Contains(mapper, want) {
			t.Errorf("lessorProfileToAPI missing untrusted marking %q", want)
		}
	}

	// Private lessor reads are no-store (they carry owner-scoped data).
	for _, sig := range []string{
		"func (s *apiServer) GetMyLessorProfile(",
		"func (s *apiServer) GetMyLessorRevenue(",
		"func (s *apiServer) ListMyLessorNodes(",
	} {
		body := si35FuncBody(text, sig)
		if body == "" {
			t.Fatalf("handler %s missing", sig)
		}
		if !strings.Contains(body, `w.Header().Set("Cache-Control", "no-store")`) {
			t.Errorf("private read %s must set Cache-Control: no-store", sig)
		}
	}

	// The onboarding subject is server-built: exactly the six pinned fields,
	// never the agent-supplied display name or hardware summary (hard rule 8).
	subject, _, err := lessor.BuildOnboardingSubject("lo_si35", "ag_si35", "u_si35", "cn-gd")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(subject, &m); err != nil {
		t.Fatalf("subject is not JSON: %v", err)
	}
	wantKeys := map[string]bool{
		"action": true, "agent_id": true, "application_id": true,
		"region": true, "user_id": true, "verification_path": true,
	}
	if len(m) != len(wantKeys) {
		t.Fatalf("subject has %d fields, want exactly %d: %v", len(m), len(wantKeys), m)
	}
	for k := range m {
		if !wantKeys[k] {
			t.Fatalf("subject contains non-server field %q: %v", k, m)
		}
	}
}

// SI-35 (e): the four lessor write routes go through the full security stack
// in the same composition as the production API (cmd/api/server.go: the
// signature middleware wraps the idempotency middleware, which wraps the
// routes): an unsigned request is rejected 401 INVALID_SIGNATURE before any
// idempotency handling, a signed write requires the per-agent
// Idempotency-Key (400 IDEMPOTENCY_KEY_REQUIRED), a byte-identical replay
// returns the stored response without re-execution, and a key reused for a
// different body or path is rejected 409 IDEMPOTENCY_KEY_REUSED (SI-4,
// SI-13, hard rule 9).
func TestSec_SI35_LessorWriteRouteSecurityStack(t *testing.T) {
	now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	f := newSI04Fixture(t, now)
	idemMW, err := idempotency.New(newSI13IdemStore(), idempotency.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	var calls int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"spec_version": "1.1", "ok": true, "path": r.URL.Path, "agent": f.agent,
		})
	})
	h := f.mw.Wrap(idemMW.Wrap(next))

	writes := []struct {
		method string
		path   string
		body   []byte
	}{
		{http.MethodPost, "/v1/lessors/applications", []byte(`{"display_name":"Farm","hardware_summary":"hw"}`)},
		{http.MethodPost, "/v1/lessors/applications/lo_1/approve", []byte(`{"human_token":"qht_si35"}`)},
		{http.MethodPut, "/v1/lessors/me", []byte(`{"display_name":"Farm 2"}`)},
		{http.MethodPost, "/v1/lessors/nodes/n_1/claim", nil},
	}
	for _, wt := range writes {
		t.Run(wt.method+" "+wt.path, func(t *testing.T) {
			// Unsigned: the signature middleware rejects before the
			// idempotency layer; the handler is never reached.
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, f.requestWithSig(wt.method, wt.path, wt.body, ""))
			if rec.Code != http.StatusUnauthorized || si04ErrCode(t, rec) != apierr.CodeInvalidSignature {
				t.Fatalf("unsigned: status=%d body=%s, want 401 INVALID_SIGNATURE", rec.Code, rec.Body.String())
			}

			// Signed without an Idempotency-Key: 400 (hard rule 9).
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, f.signedRequest(f.priv, f.agent, wt.method, wt.path, wt.body, now.Unix()))
			if rec.Code != http.StatusBadRequest || si04ErrCode(t, rec) != apierr.CodeIdempotencyKeyRequired {
				t.Fatalf("signed without key: status=%d body=%s, want 400 IDEMPOTENCY_KEY_REQUIRED",
					rec.Code, rec.Body.String())
			}

			// Signed + key: the write passes the stack and executes.
			key := f.agent + ":" + wt.path + ":1"
			req := f.signedRequest(f.priv, f.agent, wt.method, wt.path, wt.body, now.Unix())
			req.Header.Set("Idempotency-Key", key)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("signed with key: status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			first := rec.Body.String()
			before := atomic.LoadInt64(&calls)

			// Byte-identical replay: the stored response is returned and the
			// handler is NOT re-executed.
			req = f.signedRequest(f.priv, f.agent, wt.method, wt.path, wt.body, now.Unix())
			req.Header.Set("Idempotency-Key", key)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || rec.Body.String() != first {
				t.Fatalf("replay: status=%d body=%s, want the original %s", rec.Code, rec.Body.String(), first)
			}
			if atomic.LoadInt64(&calls) != before {
				t.Fatal("replay re-executed the handler")
			}

			// Key reuse with a different request: 409, no re-execution. The
			// request hash binds method + path + canonical body.
			var reuseReq *http.Request
			if wt.body != nil {
				reuseReq = f.signedRequest(f.priv, f.agent, wt.method, wt.path, []byte(`{"different":true}`), now.Unix())
			} else {
				// The claim write carries no body: reuse the key on a
				// different path (a different method+path is also a
				// different request).
				reuseReq = f.signedRequest(f.priv, f.agent, http.MethodPut, "/v1/lessors/me", []byte(`{"display_name":"x"}`), now.Unix())
			}
			reuseReq.Header.Set("Idempotency-Key", key)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, reuseReq)
			if rec.Code != http.StatusConflict || si04ErrCode(t, rec) != apierr.CodeIdempotencyKeyReused {
				t.Fatalf("key reuse: status=%d body=%s, want 409 IDEMPOTENCY_KEY_REUSED",
					rec.Code, rec.Body.String())
			}
			if atomic.LoadInt64(&calls) != before {
				t.Fatal("key reuse re-executed the handler")
			}
		})
	}
}
