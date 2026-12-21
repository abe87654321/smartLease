package security

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/ql/compute-lease/api"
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
func (s *si35LessorStore) ApproveOnboarding(context.Context, lessor.ApproveParams) (lessor.Profile, error) {
	s.approveCalled = true
	return lessor.Profile{}, lessor.ErrHumanTokenInvalid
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
	if got := strings.Count(text, "Idempotency-Key header is required"); got != 4 {
		t.Errorf("lessor write handlers with Idempotency-Key check = %d, want 4 (apply, approve, update, claim)", got)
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
