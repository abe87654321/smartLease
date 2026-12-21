package security

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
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
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/nodeagent/gateway"
)

// si36LessorStore is a lessor.Store stub for SI-36 service-level pins.
type si36LessorStore struct {
	actor         lessor.ActorContext
	declareCalled bool
	cancelCalled  bool
	admission     lessor.AdmissionInput
	admissionErr  error
}

func (s *si36LessorStore) GetLessorActorContext(_ context.Context, _ string) (lessor.ActorContext, error) {
	if s.actor.AgentID == "" {
		return lessor.ActorContext{}, lessor.ErrAgentNotFound
	}
	return s.actor, nil
}
func (s *si36LessorStore) ApplyOnboarding(context.Context, lessor.ApplyParams) error {
	return errors.New("not implemented")
}
func (s *si36LessorStore) ApproveOnboarding(context.Context, lessor.ApproveParams) (lessor.ApproveResult, error) {
	return lessor.ApproveResult{}, errors.New("not implemented")
}
func (s *si36LessorStore) GetProfile(context.Context, string) (lessor.Profile, error) {
	return lessor.Profile{}, errors.New("not implemented")
}
func (s *si36LessorStore) HasLessorRole(context.Context, string) (bool, error) { return false, nil }
func (s *si36LessorStore) UpdateProfile(context.Context, lessor.UpdateProfileParams) (lessor.Profile, error) {
	return lessor.Profile{}, errors.New("not implemented")
}
func (s *si36LessorStore) GetNode(context.Context, string, time.Time) (lessor.OwnerNode, error) {
	return lessor.OwnerNode{}, lessor.ErrNodeNotFound
}
func (s *si36LessorStore) AssignNode(context.Context, lessor.AssignNodeParams) (lessor.OwnerNode, error) {
	return lessor.OwnerNode{}, lessor.ErrNodeNotFound
}
func (s *si36LessorStore) ListOwnerNodes(context.Context, string, time.Time) ([]lessor.OwnerNode, error) {
	return nil, nil
}
func (s *si36LessorStore) ListOwnerAccounts(context.Context, string) ([]lessor.OwnerAccount, error) {
	return nil, nil
}
func (s *si36LessorStore) ListOwnerRevenueByMonth(context.Context, string) ([]lessor.OwnerRevenueMonth, error) {
	return nil, nil
}
func (s *si36LessorStore) ListOwnerActiveNodeClasses(context.Context, string, string, time.Time) ([]string, error) {
	return nil, nil
}
func (s *si36LessorStore) DeclareCalendarWindow(context.Context, lessor.CalendarWriteParams) (lessor.CalendarWindow, error) {
	s.declareCalled = true
	return lessor.CalendarWindow{}, errors.New("not implemented")
}
func (s *si36LessorStore) CancelCalendarWindow(context.Context, lessor.CalendarCancelParams) (lessor.CalendarWindow, error) {
	s.cancelCalled = true
	return lessor.CalendarWindow{}, lessor.ErrCalendarWindowNotFound
}
func (s *si36LessorStore) ListCalendarWindows(context.Context, string) ([]lessor.CalendarWindow, error) {
	return nil, nil
}
func (s *si36LessorStore) AdmissionContext(_ context.Context, _ string, _ time.Time) (lessor.AdmissionInput, error) {
	return s.admission, s.admissionErr
}
func (s *si36LessorStore) ListDueDrainWindows(context.Context, time.Time, time.Duration) ([]lessor.CalendarWindow, error) {
	return nil, nil
}
func (s *si36LessorStore) MarkWindowDraining(context.Context, string, time.Time) (bool, error) {
	return false, nil
}
func (s *si36LessorStore) ListSelfUseStarting(context.Context, time.Time) ([]lessor.CalendarWindow, error) {
	return nil, nil
}
func (s *si36LessorStore) MarkSelfUseActive(context.Context, string, time.Time) (bool, error) {
	return false, nil
}
func (s *si36LessorStore) ListSelfUseEnding(context.Context, time.Time) ([]lessor.CalendarWindow, error) {
	return nil, nil
}
func (s *si36LessorStore) MarkSelfUseCancelled(context.Context, string, time.Time) (bool, error) {
	return false, nil
}
func (s *si36LessorStore) ReportDrainComplete(context.Context, string, time.Time) (bool, error) {
	return false, nil
}
func (s *si36LessorStore) ListLessorProfileOwners(context.Context) ([]string, error) {
	return nil, nil
}
func (s *si36LessorStore) RecomputeLessorReputation(context.Context, string, time.Time) (lessor.ReputationState, error) {
	return lessor.ReputationState{}, nil
}
func (s *si36LessorStore) RecordDispute(context.Context, lessor.DisputeParams) (bool, error) {
	return false, nil
}
func (s *si36LessorStore) RequestRetirement(context.Context, lessor.RetireParams) (lessor.Retirement, error) {
	return lessor.Retirement{}, nil
}
func (s *si36LessorStore) ListDueRetirements(context.Context, time.Time) ([]lessor.Retirement, error) {
	return nil, nil
}
func (s *si36LessorStore) RetireNode(context.Context, string, time.Time) (lessor.RetiredNodeResult, bool, error) {
	return lessor.RetiredNodeResult{}, false, nil
}
func (s *si36LessorStore) HasAdminRole(context.Context, string) (bool, error) {
	return false, nil
}
func (s *si36LessorStore) GetOwnerWalletByRegion(context.Context, string, string) (string, error) {
	return "", nil
}
func (s *si36LessorStore) GetRegionCurrency(context.Context, string) (string, error) {
	return "", nil
}
func (s *si36LessorStore) DenyOnboarding(context.Context, lessor.DenyParams) error {
	return errors.New("not implemented")
}
func (s *si36LessorStore) SuspendLessor(context.Context, lessor.SuspendLessorParams) error {
	return errors.New("not implemented")
}
func (s *si36LessorStore) ShortenRetirement(context.Context, lessor.ShortenRetirementParams) (lessor.Retirement, error) {
	return lessor.Retirement{}, errors.New("not implemented")
}
func (s *si36LessorStore) ListPendingOnboardings(context.Context) ([]lessor.PendingOnboarding, error) {
	return nil, nil
}
func (s *si36LessorStore) ListAdminLessorProfiles(context.Context) ([]lessor.AdminLessor, error) {
	return nil, nil
}
func (s *si36LessorStore) ListAdminRetirements(context.Context) ([]lessor.AdminRetirement, error) {
	return nil, nil
}

// si36EnumValues returns the string enum of one schema property, in order.
func si36EnumValues(t *testing.T, schema *openapi3.Schema, prop string) []string {
	t.Helper()
	ref, ok := schema.Properties[prop]
	if !ok || ref.Value == nil {
		t.Fatalf("schema property %q missing", prop)
	}
	out := make([]string, 0, len(ref.Value.Enum))
	for _, v := range ref.Value.Enum {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("property %q enum value %v is not a string", prop, v)
		}
		out = append(out, s)
	}
	return out
}

// si36SameCaseBlock returns the switch-case block (up to the next case)
// that contains marker within src, for same-clause source pins.
func si36SameCaseBlock(src, marker string) string {
	i := strings.Index(src, marker)
	if i < 0 {
		return ""
	}
	start := strings.LastIndex(src[:i], "\n\tcase ")
	if start < 0 {
		start = 0
	}
	rest := src[i:]
	end := strings.Index(rest, "\n\tcase ")
	if end >= 0 {
		end += i
	} else {
		end = len(src)
	}
	return src[start:end]
}

// SI-36 (a): the calendar routes are never public. All three operations
// inherit the global bearerAuth+agentSignature security, the two writes
// declare the Idempotency-Key header parameter (hard rule 9) and the
// window schema fixes the kind/status vocabulary (weekly|self_use|sold;
// declared -> draining -> drained -> active -> cancelled).
func TestSec_SI36_CalendarRoutesProtected(t *testing.T) {
	swagger, err := api.GetSpec()
	if err != nil {
		t.Fatalf("api.GetSpec: %v", err)
	}
	lookup := func(path, method string) *openapi3.Operation {
		t.Helper()
		item := swagger.Paths.Find(path)
		if item == nil {
			t.Fatalf("OpenAPI missing %s", path)
		}
		switch method {
		case "GET":
			if item.Get == nil {
				t.Fatalf("OpenAPI missing GET %s", path)
			}
			return item.Get
		case "POST":
			if item.Post == nil {
				t.Fatalf("OpenAPI missing POST %s", path)
			}
			return item.Post
		}
		t.Fatalf("unknown method %s", method)
		return nil
	}
	routes := []struct {
		path   string
		method string
	}{
		{"/v1/lessors/calendar", "GET"},
		{"/v1/lessors/calendar", "POST"},
		{"/v1/lessors/calendar/{window_id}/cancel", "POST"},
	}
	for _, rt := range routes {
		op := lookup(rt.path, rt.method)
		if op.Security != nil && len(*op.Security) == 0 {
			t.Fatalf("%s %s must not be public (explicit empty security)", rt.method, rt.path)
		}
	}
	// The writes carry the Idempotency-Key parameter and the documented
	// status codes (declare 201, cancel 200).
	declare := lookup("/v1/lessors/calendar", "POST")
	cancel := lookup("/v1/lessors/calendar/{window_id}/cancel", "POST")
	if declare.RequestBody == nil || declare.RequestBody.Value == nil || !declare.RequestBody.Value.Required {
		t.Fatal("POST /v1/lessors/calendar must require a request body")
	}
	for name, op := range map[string]*openapi3.Operation{"declare": declare, "cancel": cancel} {
		hasKey := false
		for _, p := range op.Parameters {
			if p.Value != nil && p.Value.Name == "Idempotency-Key" {
				hasKey = true
			}
		}
		if !hasKey {
			t.Fatalf("%s must declare the Idempotency-Key header parameter (hard rule 9)", name)
		}
	}
	if declare.Responses == nil || declare.Responses.Map()["201"] == nil {
		t.Fatal("POST /v1/lessors/calendar must document 201")
	}
	if cancel.Responses == nil || cancel.Responses.Map()["200"] == nil {
		t.Fatal("POST /v1/lessors/calendar/{window_id}/cancel must document 200")
	}

	schemaRef, ok := swagger.Components.Schemas["LessorCalendarWindow"]
	if !ok || schemaRef.Value == nil {
		t.Fatal("OpenAPI missing LessorCalendarWindow schema")
	}
	schema := schemaRef.Value
	kind := si36EnumValues(t, schema, "kind")
	if len(kind) != 3 || kind[0] != "weekly" || kind[1] != "self_use" || kind[2] != "sold" {
		t.Fatalf("window kind enum = %v, want [weekly self_use sold]", kind)
	}
	status := si36EnumValues(t, schema, "status")
	wantStatus := []string{"declared", "draining", "drained", "active", "cancelled"}
	if len(status) != len(wantStatus) {
		t.Fatalf("window status enum = %v, want %v", status, wantStatus)
	}
	for _, w := range wantStatus {
		found := false
		for _, s := range status {
			if s == w {
				found = true
			}
		}
		if !found {
			t.Fatalf("window status enum %v missing %q", status, w)
		}
	}
}

// SI-36 (b): calendar access is no-oracle and every calendar refusal is a
// 409 NO_CAPACITY (Q2). Unknown and cross-owner windows sit in the SAME
// 404 case as unknown nodes; overlap/lead/locked map to 409; the service
// rejects malformed input before the store is touched; and the store's
// declare/cancel transactions re-check owner AND region (hard rule 10)
// under the row lock.
func TestSec_SI36_CalendarNoOracleAndMapping(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "lessor.go"))
	if err != nil {
		t.Fatalf("read cmd/api/lessor.go: %v", err)
	}
	text := string(src)
	body := si35FuncBody(text, "func mapLessorError(")
	if body == "" {
		t.Fatal("cmd/api/lessor.go: mapLessorError missing")
	}
	// Unknown and cross-owner windows are the same 404 family as unknown
	// nodes: the same case clause, the same StatusNotFound.
	fourOhFour := si36SameCaseBlock(body, "lessor.ErrCalendarWindowNotFound")
	if fourOhFour == "" {
		t.Fatal("mapLessorError does not map lessor.ErrCalendarWindowNotFound")
	}
	for _, want := range []string{"lessor.ErrNodeNotFound", "http.StatusNotFound"} {
		if !strings.Contains(fourOhFour, want) {
			t.Errorf("the 404 case containing ErrCalendarWindowNotFound is missing %q (no-oracle 404 family broken)", want)
		}
	}
	// Every calendar rejection is a 409 NO_CAPACITY — an overlap, a
	// too-short lead and a locked window all mean "the node cannot serve".
	for _, sentinel := range []string{"lessor.ErrCalendarOverlap", "lessor.ErrCalendarLead", "lessor.ErrCalendarLocked"} {
		block := si36SameCaseBlock(body, sentinel)
		if block == "" {
			t.Fatalf("mapLessorError does not map %s", sentinel)
		}
		for _, want := range []string{"apierr.CodeNoCapacity", "http.StatusConflict"} {
			if !strings.Contains(block, want) {
				t.Errorf("%s must map to 409 NO_CAPACITY (missing %q in its case)", sentinel, want)
			}
		}
	}

	// Service fast path: malformed input is rejected BEFORE the store is
	// touched, and an empty window id is already the no-oracle sentinel.
	store := &si36LessorStore{actor: lessor.ActorContext{AgentID: "ag_1", UserID: "u_1", AgentStatus: "active"}}
	svc, err := lessor.NewService(store, lessor.Config{
		Now:     func() time.Time { return time.Now() },
		Catalog: si35LessorCatalog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CancelCalendarWindow(context.Background(), "ag_1", "  "); !errors.Is(err, lessor.ErrCalendarWindowNotFound) {
		t.Fatalf("cancel empty id err = %v, want ErrCalendarWindowNotFound (no-oracle 404)", err)
	}
	if store.cancelCalled {
		t.Fatal("store.CancelCalendarWindow called for an empty window id")
	}
	if _, err := svc.DeclareCalendarWindow(context.Background(), "ag_1", lessor.DeclareParams{Kind: "weekly", StartLocal: "09:00", EndLocal: "17:00"}); !errors.Is(err, lessor.ErrCalendarInvalid) {
		t.Fatalf("declare empty node err = %v, want ErrCalendarInvalid", err)
	}
	if store.declareCalled {
		t.Fatal("store.DeclareCalendarWindow called for invalid input")
	}

	// Region + owner predicate (hard rule 10, no oracle): the declare
	// transaction compares the locked node row against the acting owner AND
	// the profile region; any mismatch is the no-oracle node sentinel.
	dbSrc, err := os.ReadFile(filepath.Join("..", "..", "internal", "db", "lessor.go"))
	if err != nil {
		t.Fatalf("read internal/db/lessor.go: %v", err)
	}
	dbText := string(dbSrc)
	dbDeclare := si35FuncBody(dbText, "func (s *Store) DeclareCalendarWindow(")
	if dbDeclare == "" {
		t.Fatal("internal/db/lessor.go: Store.DeclareCalendarWindow missing")
	}
	for _, want := range []string{
		"!node.OwnerID.Valid",
		"node.OwnerID.String != params.OwnerID",
		"node.RegionID != params.ProfileRegion",
		"node.Retiring",
		"lessor.ErrNodeNotFound",
	} {
		if !strings.Contains(dbDeclare, want) {
			t.Errorf("Store.DeclareCalendarWindow missing owner/region/retiring pin %q", want)
		}
	}
	// The cancel transaction re-checks the owner of the locked window row;
	// a cross-owner window is the same no-oracle sentinel as an unknown one.
	dbCancel := si35FuncBody(dbText, "func (s *Store) CancelCalendarWindow(")
	if dbCancel == "" {
		t.Fatal("internal/db/lessor.go: Store.CancelCalendarWindow missing")
	}
	for _, want := range []string{
		"row.OwnerID != params.OwnerID",
		"lessor.ErrCalendarWindowNotFound",
	} {
		if !strings.Contains(dbCancel, want) {
			t.Errorf("Store.CancelCalendarWindow missing owner pin %q", want)
		}
	}
}

// SI-36 (c): the §6.15 admission predicate is fail-closed and strictly
// ordered. A platform node short-circuits to allowed after the health
// checks; disabled/retiring/missing nodes and an unknown region zone are
// never sellable; and the fixed outcome order is self_use -> drain ->
// lead -> no_capacity. A store failure surfaces with a no_capacity
// outcome (fail closed), never an allowed one.
func TestSec_SI36_AdmissionFailsClosedAndOrdered(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	w := func(kind, status string, start, end time.Time, lead int) lessor.CalendarWindow {
		return lessor.CalendarWindow{Kind: kind, Status: status, StartsAt: start, EndsAt: end, MinLeadHours: lead}
	}
	self := w(lessor.CalendarKindSelfUse, lessor.CalendarStatusDeclared, now.Add(24*time.Hour), now.Add(48*time.Hour), 24)
	draining := w(lessor.CalendarKindSelfUse, lessor.CalendarStatusDraining, now.Add(24*time.Hour), now.Add(48*time.Hour), 24)
	leadSold := w(lessor.CalendarKindSold, lessor.CalendarStatusDeclared, now.Add(12*time.Hour), now.Add(36*time.Hour), 24)
	futureSold := w(lessor.CalendarKindSold, lessor.CalendarStatusDeclared, now.Add(50*time.Hour), now.Add(60*time.Hour), 0)
	reqStart, reqEnd := now.Add(30*time.Hour), now.Add(36*time.Hour)

	cases := []struct {
		name string
		in   lessor.AdmissionInput
		want lessor.AdmissionOutcome
	}{
		{"self_use outranks drain and lead",
			lessor.AdmissionInput{NodeExists: true, OwnerID: "u_1", TimeZone: "UTC", Windows: []lessor.CalendarWindow{self, draining, leadSold}},
			lessor.AdmissionSelfUse},
		{"drain outranks lead",
			lessor.AdmissionInput{NodeExists: true, OwnerID: "u_1", TimeZone: "UTC", Windows: []lessor.CalendarWindow{draining, leadSold}},
			lessor.AdmissionDrain},
		{"lead outranks no_capacity",
			lessor.AdmissionInput{NodeExists: true, OwnerID: "u_1", TimeZone: "UTC", Windows: []lessor.CalendarWindow{leadSold}},
			lessor.AdmissionLead},
		{"no overlapping window is not coverage",
			lessor.AdmissionInput{NodeExists: true, OwnerID: "u_1", TimeZone: "UTC", Windows: []lessor.CalendarWindow{futureSold}},
			lessor.AdmissionNoCapacity},
		{"owned node without a calendar is unsellable",
			lessor.AdmissionInput{NodeExists: true, OwnerID: "u_1", TimeZone: "UTC"},
			lessor.AdmissionNoCapacity},
		{"platform node short-circuits to allowed",
			lessor.AdmissionInput{NodeExists: true},
			lessor.AdmissionAllowed},
		{"disabled wins over platform",
			lessor.AdmissionInput{NodeExists: true, NodeDisabled: true},
			lessor.AdmissionNoCapacity},
		{"retiring is unsellable",
			lessor.AdmissionInput{NodeExists: true, NodeRetiring: true, OwnerID: "u_1", TimeZone: "UTC"},
			lessor.AdmissionNoCapacity},
		{"missing node is unsellable",
			lessor.AdmissionInput{TimeZone: "UTC"},
			lessor.AdmissionNoCapacity},
		{"unknown region zone fails closed",
			lessor.AdmissionInput{NodeExists: true, OwnerID: "u_1", TimeZone: "Mars/Olympus"},
			lessor.AdmissionNoCapacity},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := lessor.EvaluateAdmission(tc.in, reqStart, reqEnd, now); got != tc.want {
				t.Fatalf("outcome = %s, want %s", got, tc.want)
			}
		})
	}

	// The service wrapper fails closed: a store error surfaces unchanged
	// with a no_capacity outcome — never an allowed one.
	store := &si36LessorStore{
		actor:        lessor.ActorContext{AgentID: "ag_1", UserID: "u_1", AgentStatus: "active"},
		admissionErr: errors.New("db down"),
	}
	svc, err := lessor.NewService(store, lessor.Config{
		Now:     func() time.Time { return now },
		Catalog: si35LessorCatalog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := svc.AdmissionCheck(context.Background(), "nd_1", reqStart, reqEnd)
	if err == nil || err.Error() != "db down" {
		t.Fatalf("AdmissionCheck err = %v, want the store error", err)
	}
	if out != lessor.AdmissionNoCapacity {
		t.Fatalf("store-error outcome = %s, want no_capacity (fail closed)", out)
	}

	// A calendar collision on the explicit renewal period is a HARD 409 —
	// never pending_confirmation: the API maps the dedicated renewal error
	// to 409 NO_CAPACITY.
	leaseSrc, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "lease.go"))
	if err != nil {
		t.Fatalf("read cmd/api/lease.go: %v", err)
	}
	renewalCase := si36SameCaseBlock(string(leaseSrc), "lease.ErrRenewalCalendarBlocked")
	if renewalCase == "" {
		t.Fatal("cmd/api/lease.go does not map lease.ErrRenewalCalendarBlocked")
	}
	for _, want := range []string{"apierr.CodeNoCapacity", "http.StatusConflict"} {
		if !strings.Contains(renewalCase, want) {
			t.Errorf("ErrRenewalCalendarBlocked must map to 409 NO_CAPACITY (missing %q)", want)
		}
	}
	// B3-04 fix round 1: the renewal JOB never skips a calendar block. The
	// block is a DENIAL that the evaluator resolves by moving the lease to
	// expiring (calendarDeniedExpiring) — if ErrRenewalCalendarBlocked ever
	// escaped the evaluator, the job would have to fail loudly instead of
	// silently leaving the lease active past period_end. And the gate sits
	// INSIDE the decision switch: renewing decisions are gated, the expire
	// branch never is (a self-use window must not block a non-extension).
	renewalSrc, err := os.ReadFile(filepath.Join("..", "..", "internal", "lease", "renewal.go"))
	if err != nil {
		t.Fatalf("read internal/lease/renewal.go: %v", err)
	}
	jobBody := si35FuncBody(string(renewalSrc), "func isSkippableLeaseJobError(")
	if jobBody == "" {
		t.Fatal("isSkippableLeaseJobError not found in renewal.go")
	}
	if strings.Contains(jobBody, "ErrRenewalCalendarBlocked") {
		t.Error("isSkippableLeaseJobError must NOT include ErrRenewalCalendarBlocked (a calendar block is a denial, not a skip)")
	}
	if !strings.Contains(string(renewalSrc), "func calendarDeniedExpiring(") {
		t.Error("calendarDeniedExpiring missing: a blocked renewal must move the lease to expiring, not escape as an error")
	}
	switchBody := si35FuncBody(string(renewalSrc), "func (s *Service) applyRenewalDecision(")
	if switchBody == "" {
		t.Fatal("applyRenewalDecision not found in renewal.go")
	}
	if !strings.Contains(switchBody, "renewalCalendarGate(") {
		t.Error("applyRenewalDecision must run the §6.15 calendar gate for renewing decisions")
	}
	expireCase := si36SameCaseBlock(switchBody, "case RenewalActionExpire:")
	if strings.Contains(expireCase, "renewalCalendarGate(") || strings.Contains(expireCase, "calendarDeniedExpiring(") {
		t.Error("the expire branch must never run the calendar gate (a self-use window must not block the expiry of a lease that is not being extended)")
	}
}

// SI-36 (d): the gateway self-use drain gate. While draining, EVERY valid
// key (lease or pool) is refused 503 NODE_DRAINING before slot, upstream
// and metering — no new work starts and nothing is metered for a refused
// request. Invalid keys keep the generic 401 (the drain is not an
// existence oracle). The gate reads the flag once per request AFTER
// authorization, so an in-flight request that passed auth before the flip
// finishes and is metered: the drain never cuts in-flight work.
func TestSec_SI36_DrainRefusesWithoutMetering(t *testing.T) {
	var upstreamCalls int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&upstreamCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"x","usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`)
	}))
	defer upstream.Close()

	cert := secTestCert(t, "si36gw")
	sink := &secGatewaySink{}
	gw, err := gateway.New(gateway.Config{
		NodeID:      "nd_drain",
		UpstreamURL: upstream.URL,
		TLSConfig:   &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{cert.Raw}}}},
		Sink:        sink,
	})
	if err != nil {
		t.Fatalf("gateway.New: %v", err)
	}
	const token = "qlk_cn-gd_drain_key_123456"
	sum := sha256.Sum256([]byte(token))
	if err := gw.SetKeyHashes("ls_drain", [][]byte{sum[:]}); err != nil {
		t.Fatalf("SetKeyHashes: %v", err)
	}
	do := func(auth string) (int, string) {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"x","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Content-Type", "application/json")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		gw.ServeHTTP(rec, req)
		var e apierr.Response
		code := ""
		if rec.Code != http.StatusOK {
			_ = json.Unmarshal(rec.Body.Bytes(), &e)
			code = string(e.Error.Code)
		}
		return rec.Code, code
	}

	// Pre-drain: proxied and metered.
	if code, _ := do("Bearer " + token); code != http.StatusOK {
		t.Fatalf("pre-drain status=%d, want 200", code)
	}
	if atomic.LoadInt64(&upstreamCalls) != 1 || len(sink.batches) != 1 {
		t.Fatalf("pre-drain upstream=%d batches=%d, want 1/1", upstreamCalls, len(sink.batches))
	}

	// Draining: the valid key is refused 503 NODE_DRAINING — no upstream
	// call, no usage batch.
	gw.SetDraining(true)
	code, errCode := do("Bearer " + token)
	if code != http.StatusServiceUnavailable || errCode != string(apierr.CodeNodeDraining) {
		t.Fatalf("draining status=%d code=%s, want 503 NODE_DRAINING", code, errCode)
	}
	if atomic.LoadInt64(&upstreamCalls) != 1 || len(sink.batches) != 1 {
		t.Fatalf("draining request reached upstream/sink: calls=%d batches=%d",
			atomic.LoadInt64(&upstreamCalls), len(sink.batches))
	}

	// The drain is not an existence oracle: an invalid key keeps the
	// generic 401, not the 503.
	if code, _ := do("Bearer qlk_cn-gd_wrong_key_123456"); code != http.StatusUnauthorized {
		t.Fatalf("invalid key while draining status=%d, want 401 (no oracle)", code)
	}

	// Post-drain: sale resumes and metering continues.
	gw.SetDraining(false)
	if code, _ := do("Bearer " + token); code != http.StatusOK {
		t.Fatalf("post-drain status=%d, want 200", code)
	}
	if atomic.LoadInt64(&upstreamCalls) != 2 || len(sink.batches) != 2 {
		t.Fatalf("post-drain upstream=%d batches=%d, want 2/2", upstreamCalls, len(sink.batches))
	}

	// Source pin: the gate is read once per request AFTER authorization —
	// the drain never cuts in-flight work, and the 503 is written by the
	// same handler pass.
	gwSrc, err := os.ReadFile(filepath.Join("..", "..", "nodeagent", "gateway", "gateway.go"))
	if err != nil {
		t.Fatalf("read nodeagent/gateway/gateway.go: %v", err)
	}
	handler := si35FuncBody(string(gwSrc), "func (g *Gateway) ServeHTTP(")
	iAuth := strings.Index(handler, "g.authorize(")
	iGate := strings.Index(handler, "draining := g.draining")
	iDrain := strings.Index(handler, "apierr.CodeNodeDraining")
	if iAuth < 0 || iGate < 0 || iDrain < 0 || !(iAuth < iGate && iGate < iDrain) {
		t.Fatalf("drain gate must be read after authorization and answer before slot/upstream (auth@%d gate@%d error@%d)",
			iAuth, iGate, iDrain)
	}
}

// SI-36 (e): the drain-complete control route is strict. Identity comes
// only from the verified mTLS client certificate; the body carries NO
// fields (the window is resolved server-side from the node's active
// drain), so any field — node_id, window_id, anything — is rejected 400
// before the backend is reached, and a late/duplicate report is the
// idempotent no-active-drain ack, never an error.
func TestSec_SI36_DrainCompleteStrictBody(t *testing.T) {
	known := secTestCert(t, "si36known")
	fp := func(c *x509.Certificate) string {
		s := sha256.Sum256(c.Raw)
		return "sha256:" + hex.EncodeToString(s[:])
	}
	backend := &secNodeBackend{nodesByFP: map[string]nodes.Node{
		fp(known): {ID: "nd_drain", CertFp: fp(known), Status: nodes.NodeStatusAvailable},
	}}
	handler, err := nodes.NewControlHandler(backend)
	if err != nil {
		t.Fatal(err)
	}

	// No verified cert: 401, the backend is never called.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/drain-complete", []byte(`{}`), nil, false))
	if rec.Code != http.StatusUnauthorized || backend.calls != 0 {
		t.Fatalf("no cert status=%d calls=%d, want 401/0", rec.Code, backend.calls)
	}

	// No body and an empty-object body are the valid ack; identity is the
	// certificate.
	empty := httptest.NewRecorder()
	handler.ServeHTTP(empty, secNodeRequest(http.MethodPost, "/node/v1/drain-complete", nil, known, true))
	if empty.Code != http.StatusOK || backend.lastNode != "nd_drain" {
		t.Fatalf("no body status=%d node=%q, want 200/nd_drain", empty.Code, backend.lastNode)
	}
	obj := httptest.NewRecorder()
	handler.ServeHTTP(obj, secNodeRequest(http.MethodPost, "/node/v1/drain-complete", []byte(`{}`), known, true))
	if obj.Code != http.StatusOK {
		t.Fatalf("{} body status=%d body=%s, want 200", obj.Code, obj.Body.String())
	}
	var res nodes.DrainCompleteResult
	if err := json.Unmarshal(obj.Body.Bytes(), &res); err != nil ||
		res.NodeID != "nd_drain" || res.Status != nodes.DrainCompleteStatusNoActiveDrain {
		t.Fatalf("drain-complete response = %+v err=%v, want the no_active_drain ack for nd_drain", res, err)
	}

	// Any body field is rejected before the backend is reached: the node
	// can never steer the report to another node or window.
	for name, body := range map[string][]byte{
		"window field": []byte(`{"window_id":"na_other"}`),
		"node field":   []byte(`{"node_id":"nd_other"}`),
		"garbage":      []byte(`not json`),
	} {
		before := backend.calls
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, secNodeRequest(http.MethodPost, "/node/v1/drain-complete", body, known, true))
		if rec.Code != http.StatusBadRequest || backend.calls != before {
			t.Fatalf("%s status=%d calls=%d, want 400/no backend call", name, rec.Code, backend.calls)
		}
	}
}

// SI-36 (e): the §6.15 calendar's two remaining enforcement points.
// (1) The heartbeat lease-pickup skip loop is BOUNDED (maxCalendarSkipLeases)
// and deterministic (each calendar-blocked signed lease joins the exclusion
// set); the gate runs ONLY for owned nodes (platform nodes keep today's
// behaviour), and a blocked lease is skipped, never an error.
// (2) Undeclared self-use records are owner-gated (platform nodes never
// record), deduped (Has before Insert), and fail OPEN on an unknown region
// zone — an uncheckable calendar must never mint a false violation.
func TestSec_SI36_PickupLoopBoundedAndUndeclaredSelfUseSound(t *testing.T) {
	regSrc, err := os.ReadFile(filepath.Join("..", "..", "internal", "nodes", "registry.go"))
	if err != nil {
		t.Fatalf("read internal/nodes/registry.go: %v", err)
	}
	body := si35FuncBody(string(regSrc), "func (s *Service) heartbeatOnce(")
	if body == "" {
		t.Fatal("heartbeatOnce not found in registry.go")
	}
	if !strings.Contains(body, "maxCalendarSkipLeases") {
		t.Error("the pickup skip loop must be bounded by maxCalendarSkipLeases (a flooded tick must terminate)")
	}
	loop := si36SameCaseBlock(body, "for skipped := 0; ; skipped++ {")
	if loop == "" {
		// si36SameCaseBlock is switch-oriented; fall back to the whole body.
		loop = body
	}
	if !strings.Contains(loop, "excluded = append(excluded, leaseRow.ID)") {
		t.Error("a calendar-blocked lease must join the exclusion set (deterministic skip across ticks)")
	}
	if !strings.Contains(loop, "OwnerID.Valid") || !strings.Contains(loop, "admissionContextForTx(") {
		t.Error("the pickup admission gate must run for owned nodes (admissionContextForTx under the node lock)")
	}
	if !strings.Contains(body, "FindSignedLeaseExcludingForUpdate(") {
		t.Error("pickup must use the exclusion-aware query (FindSignedLeaseExcludingForUpdate)")
	}

	usageSrc, err := os.ReadFile(filepath.Join("..", "..", "internal", "nodes", "usage.go"))
	if err != nil {
		t.Fatalf("read internal/nodes/usage.go: %v", err)
	}
	reportBody := si35FuncBody(string(usageSrc), "func (s *Service) ReportUsageBatch(")
	if reportBody == "" {
		t.Fatal("ReportUsageBatch not found in usage.go")
	}
	if !strings.Contains(reportBody, "nodeRow.OwnerID.Valid") || !strings.Contains(reportBody, "recordUndeclaredSelfUse(") {
		t.Error("undeclared self-use must be owner-gated (nodeRow.OwnerID.Valid) — platform nodes never record")
	}
	recBody := si35FuncBody(string(usageSrc), "func (s *Service) recordUndeclaredSelfUse(")
	if recBody == "" {
		t.Fatal("recordUndeclaredSelfUse not found in usage.go")
	}
	if !strings.Contains(recBody, "time.LoadLocation(") || !strings.Contains(recBody, "HasUndeclaredSelfUseViolation(") ||
		!strings.Contains(recBody, "InsertUndeclaredSelfUseViolation(") {
		t.Error("recordUndeclaredSelfUse must read the zone, dedupe (Has) and insert the violation row")
	}
	hasIdx := strings.Index(recBody, "HasUndeclaredSelfUseViolation(")
	insIdx := strings.Index(recBody, "InsertUndeclaredSelfUseViolation(")
	if hasIdx < 0 || insIdx < 0 || hasIdx > insIdx {
		t.Error("the dedupe check (HasUndeclaredSelfUseViolation) must run BEFORE the violation insert — a replay must never double-count")
	}
	// The unknown-zone branch fails OPEN for the REPUTATION record: the zone
	// is read before the dedupe check, and its error path returns nil (no
	// violation) — an uncheckable calendar must never mint a false positive.
	loadIdx := strings.Index(recBody, "time.LoadLocation(")
	if loadIdx < 0 || loadIdx > hasIdx {
		t.Error("recordUndeclaredSelfUse must resolve the region zone (time.LoadLocation) before recording")
	} else if !strings.Contains(recBody[loadIdx:hasIdx], "return nil") {
		t.Error("an unknown region zone must fail open (return nil, no violation) — the admission gate stays the fail-closed authority")
	}
}
