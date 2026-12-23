package approval

// B3-09 console handler tests: the owner console is owner-scoped and
// session+CSRF gated; the admin console is role-gated (fail closed before
// any data read) and every action runs behind a passkey step-up with the
// acting admin bound. No secrets ever reach a console view (hard rule 8).

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/tests/testauth"
)

// fakeConsoleData is a recording ConsoleData for handler tests.
type fakeConsoleData struct {
	hasAdmin     map[string]bool
	profileErr   error
	nodes        []ConsoleNode
	nodesErr     error
	declareErr   error
	declareIn    ConsoleDeclareInput
	declareCalls int
	payoutErr    error
	payoutIn     ConsolePayoutInput
	payoutCalls  int
	retireErr    error
	retired      string

	adminDenyErr     error
	adminDenyCalls   [2]string
	adminSuspendErr  error
	adminSuspendCall [2]string
	adminShortenErr  error
	adminShortenCall [3]any
	adminDisputeErr  error
	adminDisputeIn   ConsoleDisputeInput

	adminMaintenanceErr  error
	adminMaintenanceCall [5]any // adminID, regionID, startsAt, endsAt
}

func newFakeConsoleData() *fakeConsoleData {
	return &fakeConsoleData{hasAdmin: map[string]bool{}}
}

func (f *fakeConsoleData) ConsoleProfile(context.Context, string) (ConsoleProfile, error) {
	if f.profileErr != nil {
		return ConsoleProfile{}, f.profileErr
	}
	return ConsoleProfile{LessorID: "u_1", DisplayName: "owner <b>name</b>", HardwareSummary: "gpu x2", Region: "cn-gd", Status: "active"}, nil
}
func (f *fakeConsoleData) ConsoleNodes(_ context.Context, _ string) ([]ConsoleNode, error) {
	return f.nodes, f.nodesErr
}
func (f *fakeConsoleData) ConsoleCalendar(context.Context, string) ([]ConsoleWindow, error) {
	return []ConsoleWindow{{ID: "na_1", NodeID: "nd_1", Kind: "self_use", StartsAt: time.Now(), EndsAt: time.Now(), Status: "declared"}}, nil
}
func (f *fakeConsoleData) ConsoleRevenue(context.Context, string) (ConsoleRevenue, error) {
	return ConsoleRevenue{LessorID: "u_1", Accounts: []ConsoleAccount{{RegionID: "cn-gd", Currency: "CNY", Balance: "10.00"}}, Months: []ConsoleRevenueMonth{{RegionID: "cn-gd", Currency: "CNY", Month: "2026-12", Accrued: "10.00", Reversed: "0"}}}, nil
}
func (f *fakeConsoleData) ConsoleDeclareWindow(_ context.Context, _ string, in ConsoleDeclareInput) (ConsoleWindow, error) {
	f.declareCalls++
	f.declareIn = in
	return ConsoleWindow{}, f.declareErr
}
func (f *fakeConsoleData) ConsoleCancelWindow(_ context.Context, _ string, _ string) (ConsoleWindow, error) {
	return ConsoleWindow{}, nil
}
func (f *fakeConsoleData) ConsoleRetireNode(_ context.Context, _ string, nodeID string) (ConsoleRetirement, error) {
	f.retired = nodeID
	return ConsoleRetirement{}, f.retireErr
}
func (f *fakeConsoleData) ConsoleRequestPayout(_ context.Context, _ string, in ConsolePayoutInput) (ConsolePayout, error) {
	f.payoutCalls++
	f.payoutIn = in
	return ConsolePayout{}, f.payoutErr
}
func (f *fakeConsoleData) AdminHasRole(_ context.Context, adminID string) (bool, error) {
	return f.hasAdmin[adminID], nil
}
func (f *fakeConsoleData) AdminListOnboardings(context.Context, string) ([]ConsoleOnboarding, error) {
	return []ConsoleOnboarding{{ConfirmationID: "cf_1", AgentID: "ag_1", AgentDisplayName: "agent <script>", AgentKeyFP: "ed25519:aa", UserID: "u_9", RegionID: "cn-gd", CreatedAt: time.Now(), Deadline: time.Now()}}, nil
}
func (f *fakeConsoleData) AdminListLessors(context.Context, string) ([]ConsoleLessor, error) {
	return []ConsoleLessor{{UserID: "u_1", DisplayName: "lessor name", RegionID: "cn-gd", Status: "active"}}, nil
}
func (f *fakeConsoleData) AdminListRetirements(context.Context, string) ([]ConsoleRetirement, error) {
	return []ConsoleRetirement{{NodeID: "nd_9", OwnerID: "u_1", RegionID: "cn-gd", NodeClass: "gpu", NodeStatus: "available", Status: "notice", AnnouncedAt: time.Now(), EffectiveAt: time.Now()}}, nil
}
func (f *fakeConsoleData) AdminDenyOnboarding(_ context.Context, adminID, confirmationID string) error {
	f.adminDenyCalls[0] = adminID
	f.adminDenyCalls[1] = confirmationID
	return f.adminDenyErr
}
func (f *fakeConsoleData) AdminSuspendLessor(_ context.Context, adminID, lessorUserID string) error {
	f.adminSuspendCall[0] = adminID
	f.adminSuspendCall[1] = lessorUserID
	return f.adminSuspendErr
}
func (f *fakeConsoleData) AdminShortenRetirement(_ context.Context, adminID, nodeID string, days int) (ConsoleRetirement, error) {
	f.adminShortenCall[0] = adminID
	f.adminShortenCall[1] = nodeID
	f.adminShortenCall[2] = days
	return ConsoleRetirement{}, f.adminShortenErr
}
func (f *fakeConsoleData) AdminRecordDispute(_ context.Context, _ string, in ConsoleDisputeInput) error {
	f.adminDisputeIn = in
	return f.adminDisputeErr
}
func (f *fakeConsoleData) AdminScheduleMaintenance(_ context.Context, adminID, regionID string, startsAt, endsAt time.Time) error {
	f.adminMaintenanceCall[0] = adminID
	f.adminMaintenanceCall[1] = regionID
	f.adminMaintenanceCall[2] = startsAt
	f.adminMaintenanceCall[3] = endsAt
	return f.adminMaintenanceErr
}

// newConsoleTestHandler builds a handler with the console wired (or not)
// plus a browser holding a signed-in session for userID ("": anonymous).
// The console data must be set BEFORE the mux is registered (the console
// routes register only when the backend is present).
func newConsoleTestHandler(t *testing.T, now *time.Time, userID string, cd ConsoleData) (*Handler, *Service, *testBrowser) {
	t.Helper()
	store := newFakeApprovalStore()
	svc := newTestService(t, store, now)
	codec, err := NewSessionCodec([]byte(testSessionSecret), func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(HandlerConfig{Service: svc, Codec: codec, SecureCookies: false})
	if err != nil {
		t.Fatal(err)
	}
	if cd != nil {
		h.SetConsoleData(cd)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	b := &testBrowser{t: t, mux: mux, codec: codec}
	if userID != "" {
		sess, err := codec.New()
		if err != nil {
			t.Fatal(err)
		}
		sess.UserID = userID
		cookie, err := codec.Encode(sess)
		if err != nil {
			t.Fatal(err)
		}
		b.cookie = cookie
		b.csrf = sess.CSRF
	}
	return h, svc, b
}

// TestOwnerConsolePagesPinsScopingAndStatuses pins: anonymous -> 401,
// non-lessor -> 404, and a healthy owner page renders server data with the
// agent-supplied display name HTML-escaped and labelled (hard rule 8).
func TestOwnerConsolePagesPinsScopingAndStatuses(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	cd := newFakeConsoleData()
	_, _, anon := newConsoleTestHandler(t, &now, "", cd)

	// Anonymous: every owner page is a 401 sign-in message.
	for _, path := range []string{"/owner", "/owner/nodes", "/owner/calendar", "/owner/revenue"} {
		rec := anon.request(http.MethodGet, path, nil, "", false)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s anonymous status=%d, want 401", path, rec.Code)
		}
	}

	// Non-lessor: every owner page is a 404 (no oracle).
	cd.profileErr = ErrConsoleNotFound
	_, _, nonLessor := newConsoleTestHandler(t, &now, "u_nolease", cd)
	for _, path := range []string{"/owner", "/owner/nodes", "/owner/calendar", "/owner/revenue"} {
		rec := nonLessor.request(http.MethodGet, path, nil, "", false)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s non-lessor status=%d, want 404", path, rec.Code)
		}
	}

	// Healthy owner: pages render; the agent-supplied name is escaped and
	// labelled as untrusted (hard rule 8).
	cd2 := newFakeConsoleData()
	_, _, owner := newConsoleTestHandler(t, &now, "u_1", cd2)
	rec := owner.request(http.MethodGet, "/owner", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /owner status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"owner &lt;b&gt;name&lt;/b&gt;", // escaped agent text
		"untrusted text",                // the label
		"cn-gd", "active",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("GET /owner body missing %q", want)
		}
	}
	if strings.Contains(body, "owner <b>name</b>") {
		t.Error("agent-supplied display name rendered unescaped")
	}
	for _, path := range []string{"/owner/nodes", "/owner/calendar", "/owner/revenue"} {
		if rec := owner.request(http.MethodGet, path, nil, "", false); rec.Code != http.StatusOK {
			t.Errorf("GET %s status=%d body=%s, want 200", path, rec.Code, rec.Body.String())
		}
	}
}

// TestOwnerCalendarNodeErrorsAreNotSwallowed pins: a ConsoleNodes failure on
// the /owner/calendar page surfaces exactly like the ConsoleCalendar failure
// below it — ErrConsoleNotFound is the no-oracle 404, any other error is the
// 500 server error — never a 200 page with a silently empty node list.
func TestOwnerCalendarNodeErrorsAreNotSwallowed(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"not found is no-oracle 404", ErrConsoleNotFound, http.StatusNotFound},
		{"server error is 500", errors.New("console nodes unavailable"), http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cd := newFakeConsoleData()
			cd.nodesErr = tc.err
			_, _, owner := newConsoleTestHandler(t, &now, "u_1", cd)
			rec := owner.request(http.MethodGet, "/owner/calendar", nil, "", false)
			if rec.Code != tc.want {
				t.Fatalf("GET /owner/calendar status=%d body=%s, want %d", rec.Code, rec.Body.String(), tc.want)
			}
		})
	}

	// The healthy path still renders with the node list.
	cd := newFakeConsoleData()
	cd.nodes = []ConsoleNode{{ID: "nd_1", Status: "available"}}
	_, _, owner := newConsoleTestHandler(t, &now, "u_1", cd)
	if rec := owner.request(http.MethodGet, "/owner/calendar", nil, "", false); rec.Code != http.StatusOK {
		t.Fatalf("GET /owner/calendar status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
}

// TestOwnerConsoleWritesRequireCSRFAndScopeToSession pins: every owner POST
// needs the session CSRF, and the acting user is the session user (never a
// form field — the owner cannot impersonate another owner).
func TestOwnerConsoleWritesRequireCSRFAndScopeToSession(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	cd := newFakeConsoleData()
	cd.nodes = []ConsoleNode{{ID: "nd_1", Status: "available"}}
	_, _, owner := newConsoleTestHandler(t, &now, "u_1", cd)

	// No CSRF -> 403 and no backend call.
	values := url.Values{"node_id": {"nd_1"}}
	rec := owner.request(http.MethodPost, "/owner/retire", strings.NewReader(values.Encode()), "application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /owner/retire without CSRF status=%d, want 403", rec.Code)
	}
	if cd.retired != "" {
		t.Fatal("retire reached the backend without CSRF")
	}

	// With CSRF -> the backend sees the session user and the target.
	rec = postForm(t, owner, "/owner/retire", url.Values{"node_id": {"nd_1"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /owner/retire status=%d body=%s, want 303", rec.Code, rec.Body.String())
	}
	if cd.retired != "nd_1" {
		t.Fatalf("retire target = %q, want nd_1", cd.retired)
	}

	// Declare: the parsed input is forwarded verbatim.
	rec = postForm(t, owner, "/owner/calendar/declare", url.Values{
		"node_id": {"nd_1"}, "kind": {"self_use"},
		"starts_at": {"2026-12-25T09:00:00Z"}, "ends_at": {"2026-12-26T09:00:00Z"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("declare status=%d body=%s, want 303", rec.Code, rec.Body.String())
	}
	if cd.declareIn.NodeID != "nd_1" || cd.declareIn.Kind != "self_use" ||
		cd.declareIn.StartsAt.UTC().Format("2006-01-02T15:04:05Z") != "2026-12-25T09:00:00Z" {
		t.Fatalf("declare input = %+v", cd.declareIn)
	}

	// Bad declare input -> 400, no backend call.
	cd.declareCalls = 0
	rec = postForm(t, owner, "/owner/calendar/declare", url.Values{"node_id": {"nd_1"}, "kind": {"bogus"}})
	if rec.Code != http.StatusBadRequest || cd.declareCalls != 0 {
		t.Fatalf("bad declare status=%d calls=%d, want 400/0", rec.Code, cd.declareCalls)
	}

	// Payout: a form without the server-issued key is rejected 400; a valid
	// one forwards the exact fields.
	rec = postForm(t, owner, "/owner/revenue/payout", url.Values{"currency": {"CNY"}, "amount": {"1.00"}})
	if rec.Code != http.StatusBadRequest || cd.payoutCalls != 0 {
		t.Fatalf("payout without key status=%d calls=%d, want 400/0", rec.Code, cd.payoutCalls)
	}
	rec = postForm(t, owner, "/owner/revenue/payout", url.Values{"currency": {"CNY"}, "amount": {"1.00"}, "payout_idem": {"co_1"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("payout status=%d body=%s, want 303", rec.Code, rec.Body.String())
	}
	if cd.payoutIn.Currency != "CNY" || cd.payoutIn.Amount != "1.00" || cd.payoutIn.IdempotencyKey != "co_1" {
		t.Fatalf("payout input = %+v", cd.payoutIn)
	}
}

// TestOwnerWriteHandlersFailClosedWithoutConsoleBackend pins the defensive
// nil-backend guard (B3-09 fix round 1): every owner WRITE handler answers
// 404 when the console backend is absent — it never dereferences the absent
// backend, and no write reaches it.
func TestOwnerWriteHandlersFailClosedWithoutConsoleBackend(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	cd := newFakeConsoleData()
	h, _, owner := newConsoleTestHandler(t, &now, "u_1", cd)
	h.console = nil // defensive: the backend is gone after route registration

	cases := []struct {
		path   string
		values url.Values
	}{
		{"/owner/retire", url.Values{"node_id": {"nd_1"}}},
		{"/owner/calendar/declare", url.Values{
			"node_id": {"nd_1"}, "kind": {"self_use"},
			"starts_at": {"2026-12-25T09:00:00Z"}, "ends_at": {"2026-12-26T09:00:00Z"},
		}},
		{"/owner/calendar/cancel", url.Values{"window_id": {"na_1"}}},
		{"/owner/revenue/payout", url.Values{"currency": {"CNY"}, "amount": {"1.00"}, "payout_idem": {"co_1"}}},
	}
	for _, tc := range cases {
		if rec := postForm(t, owner, tc.path, tc.values); rec.Code != http.StatusNotFound {
			t.Errorf("POST %s without backend status=%d body=%s, want 404", tc.path, rec.Code, rec.Body.String())
		}
	}
	if cd.retired != "" || cd.declareCalls != 0 || cd.payoutCalls != 0 {
		t.Fatalf("a write reached the absent backend: retired=%q declare=%d payout=%d", cd.retired, cd.declareCalls, cd.payoutCalls)
	}
}

// TestOwnerPayoutMismatchSurfaces422 pins the region-currency binding status
// (B3-09 fix round 1): a mismatch (or an unresolvable region) is a 422
// (the API's REGION_MISMATCH status), never a 500 and never a row.
func TestOwnerPayoutMismatchSurfaces422(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	cd := newFakeConsoleData()
	cd.payoutErr = ErrConsoleMismatch
	_, _, owner := newConsoleTestHandler(t, &now, "u_1", cd)
	rec := postForm(t, owner, "/owner/revenue/payout",
		url.Values{"currency": {"USD"}, "amount": {"1.00"}, "payout_idem": {"co_1"}})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("payout mismatch status=%d body=%s, want 422", rec.Code, rec.Body.String())
	}
}

// TestAdminConsoleGatesPinsFailClosedRoleAndNoOracles pins: a non-admin
// session gets 403 on the admin home and on every step-up BEFORE any data
// read (fail closed); a signed-out visitor never reaches the backend; and a
// handler without console data serves 404 for the admin routes.
func TestAdminConsoleGatesPinsFailClosedRoleAndNoOracles(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)

	// Non-admin: 403 home, 403 begin, no data read and no assertion.
	cd := newFakeConsoleData()
	_, _, admin := newConsoleTestHandler(t, &now, "u_noadmin", cd)
	if rec := admin.request(http.MethodGet, "/admin", nil, "", false); rec.Code != http.StatusForbidden {
		t.Fatalf("GET /admin non-admin status=%d, want 403", rec.Code)
	}
	rec := admin.request(http.MethodPost, "/admin/deny/begin",
		strings.NewReader(url.Values{"confirmation_id": {"cf_1"}}.Encode()),
		"application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /admin/deny/begin non-admin status=%d, want 403", rec.Code)
	}
	if cd.adminDenyCalls[0] != "" || cd.adminDenyCalls[1] != "" {
		t.Fatal("deny ran for a non-admin")
	}

	// Malformed target: a well-authorized admin whose begin body is missing
	// the action fields gets 400 BEFORE the passkey step-up.
	cd2 := newFakeConsoleData()
	cd2.hasAdmin["u_admin"] = true
	_, _, okAdmin := newConsoleTestHandler(t, &now, "u_admin", cd2)
	rec = okAdmin.request(http.MethodPost, "/admin/deny/begin", strings.NewReader(""), "application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("deny/begin empty target status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	rec = okAdmin.request(http.MethodPost, "/admin/shorten/begin",
		strings.NewReader(url.Values{"node_id": {"nd_1"}, "days": {"nope"}}.Encode()),
		"application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("shorten/begin bad days status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	// Out-of-bounds days (0..365 whole days) are refused at BEGIN too (B3-09
	// fix round 1) — an invalid target never burns a passkey assertion.
	for _, days := range []string{"366", "-1"} {
		rec = okAdmin.request(http.MethodPost, "/admin/shorten/begin",
			strings.NewReader(url.Values{"node_id": {"nd_1"}, "days": {days}}.Encode()),
			"application/x-www-form-urlencoded", true)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("shorten/begin days=%s status=%d body=%s, want 400", days, rec.Code, rec.Body.String())
		}
	}
	// And nothing was bound: a finish right after the refused begins is a
	// 400 (no ceremony in progress) — the step-up was never started.
	rec = okAdmin.request(http.MethodPost, "/admin/shorten/finish",
		bytes.NewReader([]byte(`{}`)), "application/json", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("shorten/finish after refused begins status=%d body=%s, want 400 (no step-up burned)", rec.Code, rec.Body.String())
	}
	rec = okAdmin.request(http.MethodPost, "/admin/dispute/begin",
		strings.NewReader(url.Values{"owner_id": {"u_1"}}.Encode()),
		"application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("dispute/begin missing ref status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}

	// finish without a ceremony -> 400 and no action runs.
	rec = okAdmin.request(http.MethodPost, "/admin/suspend/finish",
		bytes.NewReader([]byte(`{}`)), "application/json", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("suspend/finish without ceremony status=%d, want 400", rec.Code)
	}
	if cd2.adminSuspendCall[0] != "" || cd2.adminSuspendCall[1] != "" {
		t.Fatal("suspend ran without a passkey ceremony")
	}

	// No console data wired: the admin routes are simply absent (404).
	_, _, noConsole := newConsoleTestHandler(t, &now, "u_admin", nil)
	if rec := noConsole.request(http.MethodGet, "/admin", nil, "", false); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /admin without console status=%d, want 404", rec.Code)
	}
}

// TestAdminConsoleStepUpRunsBoundAction pins the full passkey step-up: begin
// validates and binds the target to the ceremony, finish re-verifies the
// ceremony (kind/user/action) and runs EXACTLY the bound action with the
// acting admin as the principal; a swapped action on finish is refused.
func TestAdminConsoleMaintenanceActionValidateAndDispatch(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	cd := newFakeConsoleData()
	// Non-admin begin is refused before any data read/assertion (fail closed).
	_, _, nonAdmin := newConsoleTestHandler(t, &now, "u_noadmin", cd)
	rec := nonAdmin.request(http.MethodPost, "/admin/maintenance/begin",
		strings.NewReader(url.Values{
			"region_id": {"cn-gd"}, "starts_at": {"2026-12-27T18:00:00Z"}, "ends_at": {"2026-12-27T20:00:00Z"},
		}.Encode()), "application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin maintenance/begin status=%d body=%s, want 403", rec.Code, rec.Body.String())
	}
	if cd.adminMaintenanceCall[0] != nil {
		t.Fatal("maintenance ran for a non-admin")
	}

	// A well-authorized admin still needs CSRF for maintenance/begin.
	adminCD := newFakeConsoleData()
	adminCD.hasAdmin["u_admin"] = true
	_, _, adminBrowser := newConsoleTestHandler(t, &now, "u_admin", adminCD)
	csrfForm := url.Values{
		"region_id": {"cn-gd"}, "starts_at": {"2026-12-27T18:00:00Z"}, "ends_at": {"2026-12-27T20:00:00Z"},
	}
	rec = adminBrowser.request(http.MethodPost, "/admin/maintenance/begin",
		strings.NewReader(csrfForm.Encode()), "application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("maintenance/begin without CSRF status=%d body=%s, want 403", rec.Code, rec.Body.String())
	}
	if adminCD.adminMaintenanceCall[0] != nil {
		t.Fatal("maintenance ran without CSRF")
	}

	form := url.Values{
		"region_id": {"cn-gd"}, "starts_at": {"2026-12-27T18:00:00Z"}, "ends_at": {"2026-12-27T20:00:00Z"},
	}
	req := httptest.NewRequest(http.MethodPost, "/admin/maintenance/begin", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := req.ParseForm(); err != nil {
		t.Fatal(err)
	}
	target, err := adminActionTarget(ConsoleActionMaintenance, req)
	if err != nil {
		t.Fatalf("adminActionTarget: %v", err)
	}
	h := &Handler{console: cd}
	if err := h.runConsoleAction(httptest.NewRequest(http.MethodPost, "/", nil), "u_admin", target); err != nil {
		t.Fatalf("runConsoleAction: %v", err)
	}
	if cd.adminMaintenanceCall[0] != "u_admin" || cd.adminMaintenanceCall[1] != "cn-gd" {
		t.Fatalf("maintenance call = %#v", cd.adminMaintenanceCall)
	}
	starts, ok1 := cd.adminMaintenanceCall[2].(time.Time)
	ends, ok2 := cd.adminMaintenanceCall[3].(time.Time)
	if !ok1 || !ok2 || !starts.Equal(time.Date(2026, 12, 27, 18, 0, 0, 0, time.UTC)) || !ends.Equal(time.Date(2026, 12, 27, 20, 0, 0, 0, time.UTC)) {
		t.Fatalf("maintenance window = %#v", cd.adminMaintenanceCall)
	}
}

func TestAdminConsoleStepUpRunsBoundAction(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	store := newFakeApprovalStore()
	cd := newFakeConsoleData()
	cd.hasAdmin["u_admin"] = true

	svc := newTestService(t, store, &now)
	codec, err := NewSessionCodec([]byte(testSessionSecret), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(HandlerConfig{Service: svc, Codec: codec, SecureCookies: false})
	if err != nil {
		t.Fatal(err)
	}
	h.SetConsoleData(cd)
	mux := http.NewServeMux()
	h.Register(mux)
	b := &testBrowser{t: t, mux: mux, codec: codec}

	// The admin registers a passkey with the approval service.
	ctx := context.Background()
	adminID, err := svc.NewUserID()
	if err != nil {
		t.Fatal(err)
	}
	creation, regSession, err := svc.StartRegistration(adminID)
	if err != nil {
		t.Fatal(err)
	}
	creationJSON, _ := json.Marshal(creation)
	challenge, userHandle, err := testauth.ParseCreationOptions(creationJSON)
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := testauth.New(testRPID, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := authenticator.RegistrationResponse(challenge)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/x", bytes.NewReader(regResp))
	req.Header.Set("Content-Type", "application/json")
	if _, _, err := svc.FinishRegistration(ctx, adminID, *regSession, req); err != nil {
		t.Fatal(err)
	}
	cd.hasAdmin[adminID] = true

	sess, err := b.codec.New()
	if err != nil {
		t.Fatal(err)
	}
	sess.UserID = adminID
	cookie, err := b.codec.Encode(sess)
	if err != nil {
		t.Fatal(err)
	}
	b.cookie = cookie
	b.csrf = sess.CSRF

	// begin: a well-formed deny target returns the assertion options.
	rec := b.request(http.MethodPost, "/admin/deny/begin",
		strings.NewReader(url.Values{"confirmation_id": {"cf_1"}}.Encode()),
		"application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("deny/begin status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var assertion json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &assertion); err != nil || len(assertion) == 0 {
		t.Fatalf("deny/begin body is not an assertion: %s", rec.Body.String())
	}
	assertChallenge, err := testauth.ParseRequestOptions(assertion)
	if err != nil {
		t.Fatal(err)
	}
	assertResp, err := authenticator.AssertionResponse(assertChallenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}

	// finish on the WRONG action is refused (the ceremony is bound to deny).
	rec = b.request(http.MethodPost, "/admin/suspend/finish", bytes.NewReader(assertResp), "application/json", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("suspend/finish with a deny ceremony status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	if cd.adminDenyCalls[0] != "" || cd.adminSuspendCall[0] != "" {
		t.Fatal("an action ran on a swapped finish")
	}

	// Maintenance begin validates the form before burning an assertion:
	// malformed target -> 400; valid target -> assertion options.
	rec = b.request(http.MethodPost, "/admin/maintenance/begin",
		strings.NewReader(url.Values{"region_id": {"cn-gd"}, "starts_at": {"bad"}, "ends_at": {"2026-12-27T20:00:00Z"}}.Encode()),
		"application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed maintenance/begin status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	rec = b.request(http.MethodPost, "/admin/maintenance/begin",
		strings.NewReader(url.Values{
			"region_id": {"cn-gd"},
			"starts_at": {"2026-12-27T20:00:00Z"},
			"ends_at":   {"2026-12-27T18:00:00Z"},
		}.Encode()),
		"application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("reversed maintenance/begin status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}

	// Re-begin the deny (the failed finish consumed the assertion) and
	// finish the BOUND action: the backend sees the acting admin + target.
	rec = b.request(http.MethodPost, "/admin/deny/begin",
		strings.NewReader(url.Values{"confirmation_id": {"cf_1"}}.Encode()),
		"application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("deny/begin retry status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var assertion2 json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &assertion2); err != nil {
		t.Fatal(err)
	}
	assertChallenge2, err := testauth.ParseRequestOptions(assertion2)
	if err != nil {
		t.Fatal(err)
	}
	assertResp2, err := authenticator.AssertionResponse(assertChallenge2, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	rec = b.request(http.MethodPost, "/admin/deny/finish", bytes.NewReader(assertResp2), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("deny/finish status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	if cd.adminDenyCalls[0] != adminID || cd.adminDenyCalls[1] != "cf_1" {
		t.Fatalf("deny ran with principal=%q target=%q, want the acting admin + bound confirmation", cd.adminDenyCalls[0], cd.adminDenyCalls[1])
	}

	// Begin a maintenance ceremony then finish a DIFFERENT action: the bound
	// action mismatch is refused before the assertion/action runs.
	rec = b.request(http.MethodPost, "/admin/maintenance/begin",
		strings.NewReader(url.Values{
			"region_id": {"cn-gd"}, "starts_at": {"2026-12-27T18:00:00Z"}, "ends_at": {"2026-12-27T20:00:00Z"},
		}.Encode()), "application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("maintenance/begin status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	rec = b.request(http.MethodPost, "/admin/deny/finish", strings.NewReader("{}"), "application/json", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("deny/finish with a maintenance ceremony status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	if cd.adminMaintenanceCall[0] != nil || cd.adminDenyCalls[0] != adminID {
		t.Fatal("a swapped maintenance finish ran an action")
	}
}
