package security

// SI-40 (IMPLEMENTATION.md §7): the lessor owner console and the audited
// admin actions are human-only, fail closed, and audit the ACTOR (B3-09,
// IMPLEMENTATION §6.16/§6.17, DESIGN §10.1 owner console line, §10.3 CLI).
//
// Invariant set:
//   (a) the console is a HUMAN surface: every route is session-gated (the
//       passkey session user) with CSRF, and no route is reachable with
//       agent credentials (hard rule 3); admin actions additionally require
//       the admin role AND a passkey step-up whose finish re-validates the
//       ceremony (kind, user, action) BEFORE the assertion is verified, so
//       a client cannot swap the target or replay another admin's step-up;
//   (b) every Admin* service method fails closed on the role check BEFORE
//       any store call — a non-admin (or a blank admin id) never reaches a
//       mutation (and no store call at all);
//   (c) the admin audit principal is the ACTING ADMIN, with a DISTINCT
//       action name per action — never the affected owner, who stays in the
//       payload digest (DECISIONS B3-01 ruling 8: admin audit is separate
//       from usage logs);
//   (d) owner console writes scope the event to the owner's OWN region
//       wallet and carry no agent (AgentID empty — a human session has no
//       agent wallet); the owner is the session user and the region is the
//       profile region, never form fields; reads gate on the profile first
//       (owner-scoped queries — another owner's rows are simply absent);
//   (e) the payout stub dedupes in the database: one 'pending' row per
//       (owner, idempotency_key) — the 0027 unique index is the concurrent
//       backstop (a 23505 is answered by re-reading the recorded row: never
//       a second row, never a 500), and the stub still moves no money
//       (SI-39(e) pins stay green);
//   (f) the admin deny closes the application to 'rejected' (0027) and a
//       re-Apply RE-OPENS it (guarded rejected -> pending, one winner); the
//       0027 down restores the pre-0027 status CHECK only when no
//       'rejected' rows exist (guarded, like 0025);
//   (g) the group_by=lessor lease-owner report line is WINDOW-SCOPED: a
//       lease with no in-window owner-attributed revenue rows has no line
//       (B3-08 low fix, the windowed ListWalletLeaseNodeOwners);
//   (h) the payout currency is the PROFILE REGION's currency (hard rule 10,
//       B3-09 fix round 1): an absent form value is derived, a disagreeing
//       one is rejected (422 REGION_MISMATCH, no row, no rail call), and a
//       region-lookup failure fails closed — bound at BOTH the console entry
//       and the service layer (every PayoutRail caller); the four owner
//       WRITE handlers fail closed on a missing backend (404, no
//       dereference, no write); the admin shorten target is bounds-checked
//       (0..365 whole days) at BEGIN before the passkey step-up; and the
//       console id is 16 random bytes (no timestamp).

import (
	"regexp"
	"strings"
	"testing"
)

// si40Flat collapses whitespace runs to single spaces so the pins are not
// sensitive to Go alignment (struct field padding, line wrapping).
func si40Flat(s string) string {
	return regexp.MustCompile(`\s+`).ReplaceAllString(s, " ")
}

// SI-40 (a): the console routes are human-only. Registration is guarded on
// the wired backend, every owner route requires the session user (401 when
// blank), every admin route requires the admin role (fail closed BEFORE any
// console data loads), the admin finish step re-validates the ceremony
// before FinishAssertion, every console POST carries CSRF, and none of the
// console code path touches agent signature verification.
func TestSec_SI40_ConsoleRoutesHumanOnly(t *testing.T) {
	handler := si39Read(t, "internal/approval/handler.go")
	if !strings.Contains(handler, "if h.console != nil {") {
		t.Error("handler.go: console routes must register only when a ConsoleData backend is wired")
	}
	for _, route := range []string{
		`mux.HandleFunc("GET /owner", h.wrap(h.handleOwnerProfile))`,
		`mux.HandleFunc("GET /owner/nodes", h.wrap(h.handleOwnerNodes))`,
		`mux.HandleFunc("POST /owner/retire", h.wrap(h.handleOwnerRetire))`,
		`mux.HandleFunc("GET /owner/calendar", h.wrap(h.handleOwnerCalendar))`,
		`mux.HandleFunc("POST /owner/calendar/declare", h.wrap(h.handleOwnerCalendarDeclare))`,
		`mux.HandleFunc("POST /owner/calendar/cancel", h.wrap(h.handleOwnerCalendarCancel))`,
		`mux.HandleFunc("GET /owner/revenue", h.wrap(h.handleOwnerRevenue))`,
		`mux.HandleFunc("POST /owner/revenue/payout", h.wrap(h.handleOwnerPayout))`,
		`mux.HandleFunc("GET /admin", h.wrap(h.handleAdminHome))`,
		`mux.HandleFunc("POST /admin/{action}/begin", h.wrap(h.handleAdminActionBegin))`,
		`mux.HandleFunc("POST /admin/{action}/finish", h.wrap(h.handleAdminActionFinish))`,
	} {
		if !strings.Contains(handler, route) {
			t.Errorf("handler.go: missing console route %s", route)
		}
	}

	console := si39Read(t, "internal/approval/console.go")

	// Owner routes: the FIRST statement of every handler is the session gate.
	for _, name := range []string{
		"handleOwnerProfile", "handleOwnerNodes", "handleOwnerRetire",
		"handleOwnerCalendar", "handleOwnerCalendarDeclare", "handleOwnerCalendarCancel",
		"handleOwnerRevenue", "handleOwnerPayout",
	} {
		body := si35FuncBody(console, "func (h *Handler) "+name+"(")
		if body == "" {
			t.Errorf("console.go: handler %s missing", name)
			continue
		}
		want := "func (h *Handler) " + name + "(w http.ResponseWriter, r *http.Request) { s, ok := h.ownerSignedIn(w, r) "
		if !strings.HasPrefix(si40Flat(body), want) {
			t.Errorf("%s: first statement must be the session gate (ownerSignedIn), got: %s", name, si40Flat(body)[:min(len(si40Flat(body)), 140)])
		}
	}
	// Admin routes: the role gate runs before any console data loads and
	// before the passkey step-up (a non-admin never triggers a console read
	// or burns an assertion).
	for name, dataCall := range map[string]string{
		"handleAdminHome":         "h.console.",
		"handleAdminActionBegin":  "h.svc.StartAssertion(",
		"handleAdminActionFinish": "h.svc.FinishAssertion(",
	} {
		body := si40Flat(si35FuncBody(console, "func (h *Handler) "+name+"("))
		if body == "" {
			t.Errorf("console.go: handler %s missing", name)
			continue
		}
		idxGate := strings.Index(body, "h.requireAdmin(w, r)")
		idxData := strings.Index(body, dataCall)
		if idxGate < 0 || idxData < 0 || idxGate > idxData {
			t.Errorf("%s: the admin role gate (requireAdmin) must run before any console data / step-up (found gate@%d data@%d)", name, idxGate, idxData)
		}
	}

	// The session gate: a blank session user is a 401 sign-in, never data.
	gate := si35FuncBody(console, "func (h *Handler) ownerSignedIn(")
	if !strings.Contains(gate, `if s.UserID == ""`) || !strings.Contains(gate, "http.StatusUnauthorized") {
		t.Error("ownerSignedIn must 401 (sign-in) when the session has no user")
	}
	// The role gate: fail closed on the role query, 403 without the role.
	admin := si35FuncBody(console, "func (h *Handler) requireAdmin(")
	if !strings.Contains(admin, "h.console.AdminHasRole(r.Context(), s.UserID)") ||
		!strings.Contains(admin, "http.StatusForbidden") {
		t.Error("requireAdmin must check the admin role (fail closed) and 403 without it")
	}

	// The admin finish step re-validates the ceremony BEFORE the assertion
	// is verified and BEFORE the action runs: a client cannot swap the
	// target, the acting admin, or the action of an in-progress step-up.
	finish := si40Flat(si35FuncBody(console, "func (h *Handler) handleAdminActionFinish("))
	idxVerify := strings.Index(finish, "s.Ceremony.Kind != CeremonyConsoleAction")
	idxAssertion := strings.Index(finish, "h.svc.FinishAssertion(")
	idxAction := strings.Index(finish, "h.runConsoleAction(")
	if idxVerify < 0 || idxAssertion < 0 || idxAction < 0 || idxVerify > idxAssertion || idxAssertion > idxAction {
		t.Error("handleAdminActionFinish must re-validate the ceremony (console_action kind, same user, same action) before FinishAssertion and before running the action")
	}
	for _, want := range []string{
		"s.Ceremony.UserID != s.UserID",
		"s.Ceremony.Console == nil",
		"s.Ceremony.Console.Action != action",
	} {
		if !strings.Contains(finish, want) {
			t.Errorf("handleAdminActionFinish ceremony re-validation must check %s", want)
		}
	}

	// The maintenance action target (region + RFC3339 window) is validated at
	// BEGIN by adminActionTarget BEFORE the passkey step-up starts, so a
	// malformed window never burns an assertion.
	begin := si40Flat(si35FuncBody(console, "func (h *Handler) handleAdminActionBegin("))
	idxTarget := strings.Index(begin, "adminActionTarget(action, r)")
	idxStart := strings.Index(begin, "h.svc.StartAssertion(")
	if idxTarget < 0 || idxStart < 0 || idxTarget > idxStart {
		t.Error("handleAdminActionBegin must validate adminActionTarget before StartAssertion")
	}
	target := si40Flat(si35FuncBody(console, "func adminActionTarget("))
	if !strings.Contains(target, "case ConsoleActionMaintenance:") ||
		!strings.Contains(target, "time.Parse(time.RFC3339,") ||
		!strings.Contains(target, "endsAt.After(startsAt)") {
		t.Error("adminActionTarget must validate the maintenance region and RFC3339 window ordering before the step-up")
	}

	// Every console POST is CSRF-checked (form field or header).
	for _, name := range []string{"handleOwnerRetire", "handleOwnerCalendarDeclare", "handleOwnerCalendarCancel", "handleOwnerPayout", "handleAdminActionBegin", "handleAdminActionFinish"} {
		body := si35FuncBody(console, "func (h *Handler) "+name+"(")
		if !strings.Contains(body, "consoleFormCSRF(w, r, s)") {
			t.Errorf("%s: console POST must validate CSRF", name)
		}
	}
	if !strings.Contains(si35FuncBody(console, "func consoleFormCSRF("), "CSRFValid(s, token)") {
		t.Error("consoleFormCSRF must validate against the session token (CSRFValid)")
	}

	// Agent credentials can never reach the console (hard rule 3): the
	// console code path has no agent signature verification at all.
	for _, forbidden := range []string{"X-QL-Agent-Sig", "VerifyRequestSignature"} {
		if strings.Contains(console, forbidden) {
			t.Errorf("internal/approval/console.go must not reference %q (the console is a human surface)", forbidden)
		}
	}
}

// SI-40 (b): fail closed. Every Admin* method checks the role FIRST (the
// first statement), and requireAdminRole itself rejects a blank admin id
// before the role query runs — a non-admin never reaches a store call.
func TestSec_SI40_AdminFailsClosedBeforeStore(t *testing.T) {
	src := si39Read(t, "internal/lessor/console.go")

	role := si40Flat(si35FuncBody(src, "func (s *Service) requireAdminRole("))
	if role == "" {
		t.Fatal("internal/lessor/console.go: requireAdminRole missing")
	}
	idxBlank := strings.Index(role, `if strings.TrimSpace(adminID) == ""`)
	idxQuery := strings.Index(role, "s.store.HasAdminRole(ctx, adminID)")
	if idxBlank < 0 || idxQuery < 0 || idxBlank > idxQuery {
		t.Error("requireAdminRole must reject a blank admin id BEFORE the role query (fail closed)")
	}
	if !strings.Contains(role, "if !ok { return ErrNotAdmin }") {
		t.Error("requireAdminRole must return ErrNotAdmin when the role is missing")
	}

	// For every Admin* method the role check precedes the first store call.
	for name, storeCall := range map[string]string{
		"AdminDenyOnboarding":    "s.store.DenyOnboarding(",
		"AdminSuspendLessor":     "s.store.SuspendLessor(",
		"AdminShortenRetirement": "s.store.ShortenRetirement(",
		"AdminRecordDispute":     "s.RecordDispute(",
		"AdminListOnboardings":   "s.store.ListPendingOnboardings(",
		"AdminListLessors":       "s.store.ListAdminLessorProfiles(",
		"AdminListRetirements":   "s.store.ListAdminRetirements(",
	} {
		body := si40Flat(si35FuncBody(src, "func (s *Service) "+name+"("))
		if body == "" {
			t.Errorf("console.go: %s missing", name)
			continue
		}
		idxRole := strings.Index(body, "requireAdminRole(ctx, adminID)")
		idxStore := strings.Index(body, storeCall)
		if idxRole < 0 || idxStore < 0 || idxRole > idxStore {
			t.Errorf("%s: the admin role check must run BEFORE any store call (found role@%d store@%d)", name, idxRole, idxStore)
		}
	}

	// The admin action names are distinct per action (DECISIONS B3-01
	// ruling 8: separate admin audit, individually named actions) — the
	// step-up targets live in the approval layer, each mapping to one
	// distinct domain audit action.
	approval := si39Read(t, "internal/approval/console.go")
	flat := si40Flat(approval)
	for _, n := range []string{`ConsoleActionDeny = "deny"`, `ConsoleActionSuspend = "suspend"`, `ConsoleActionShorten = "shorten"`, `ConsoleActionDispute = "dispute"`, `ConsoleActionMaintenance = "maintenance"`} {
		if !strings.Contains(flat, n) {
			t.Errorf("approval/console.go: console action constant %s missing", n)
		}
	}

	// The maintenance adapter re-checks the admin role BEFORE scheduling
	// (fail closed: a lost/revoked admin role never reaches the SLA service).
	apiConsole := si39Read(t, "cmd/api/console.go")
	sched := si40Flat(si35FuncBody(apiConsole, "func (c consoleData) AdminScheduleMaintenance("))
	if sched == "" {
		t.Fatal("cmd/api/console.go: AdminScheduleMaintenance missing")
	}
	idxRole := strings.Index(sched, "c.svc.AdminHasRole(ctx, adminID)")
	idxSched := strings.Index(sched, "c.sla.ScheduleMaintenance(")
	if idxRole < 0 || idxSched < 0 || idxRole > idxSched {
		t.Error("AdminScheduleMaintenance must re-check AdminHasRole before calling ScheduleMaintenance")
	}
	if !strings.Contains(sched, "return approval.ErrConsoleNotAdmin") {
		t.Error("AdminScheduleMaintenance must fail closed with ErrConsoleNotAdmin for a non-admin")
	}
}

// SI-40 (c): the admin audit principal is the ACTING ADMIN, with a distinct
// action name per action. The affected owner is never the audit user_id —
// the owner stays in the payload digest (and the event payload).
func TestSec_SI40_AuditPrincipalIsActingAdmin(t *testing.T) {
	lessorDB := si39Read(t, "internal/db/lessor.go")

	cases := []struct {
		sig       string
		action    string
		forbidden string // an owner-side principal that must not become the audit user_id
	}{
		{"func (s *Store) DenyOnboarding(", "lessor.onboarding_denied", "UserID: nullableText(subject.UserID)"},
		{"func (s *Store) SuspendLessor(", "lessor.suspended", "UserID: nullableText(params.LessorUserID)"},
		{"func (s *Store) ShortenRetirement(", "node.retirement_shortened", "UserID: nullableText(node.OwnerID.String)"},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		body := si40Flat(si35FuncBody(lessorDB, c.sig))
		if body == "" {
			t.Errorf("internal/db/lessor.go: %s missing", c.sig)
			continue
		}
		if !strings.Contains(body, "UserID: nullableText(params.AdminID),") {
			t.Errorf("%s: the audit row's user_id must be the ACTING ADMIN (params.AdminID)", c.sig)
		}
		if !strings.Contains(body, `Action: "`+c.action+`",`) {
			t.Errorf("%s: the audit row must carry the distinct action name %q", c.sig, c.action)
		}
		if n := strings.Count(body, `"`+c.action+`"`); n != 2 {
			t.Errorf("%s: the action name %q must appear exactly twice (one event + one audit row), found %d", c.sig, c.action, n)
		}
		if strings.Contains(body, c.forbidden) {
			t.Errorf("%s: the audit user_id must never be the affected owner (found %s)", c.sig, c.forbidden)
		}
		seen[c.action] = true
	}

	// The dispute (B3-06 low fix): same rule — the audit principal is the
	// admin, and the service binds the acting admin into the params.
	rep := si39Read(t, "internal/db/lessor_reputation.go")
	dispute := si40Flat(si35FuncBody(rep, "func (s *Store) RecordDispute("))
	if dispute == "" {
		t.Fatal("internal/db/lessor_reputation.go: RecordDispute missing")
	}
	if !strings.Contains(dispute, "UserID: nullableText(params.AdminID),") {
		t.Error("RecordDispute: the audit row's user_id must be the ACTING ADMIN (the B3-06 low fix)")
	}
	if !strings.Contains(dispute, `Action: "lessor.reputation_disputed",`) {
		t.Error("RecordDispute: the audit row must carry the distinct action name lessor.reputation_disputed")
	}
	if strings.Contains(dispute, "UserID: nullableText(params.OwnerID)") {
		t.Error("RecordDispute: the audit user_id must never be the disputed owner")
	}
	seen["lessor.reputation_disputed"] = true

	// All four admin actions are distinct (separate audit rows, ruling 8).
	if len(seen) != 4 {
		t.Errorf("the four admin actions must be distinct, found %d", len(seen))
	}

	// The service binds the acting admin into the dispute params (the store
	// trusts params.AdminID; the client never supplies the actor).
	svc := si39Read(t, "internal/lessor/console.go")
	adminDispute := si40Flat(si35FuncBody(svc, "func (s *Service) AdminRecordDispute("))
	if !strings.Contains(adminDispute, "params.AdminID = strings.TrimSpace(adminID)") {
		t.Error("AdminRecordDispute must bind the acting admin into DisputeParams.AdminID")
	}

	// Maintenance scheduling from the admin console records the acting admin
	// as the audit principal (audit_log.user_id); direct service calls with
	// no AdminID keep NULL via nullableText, never an empty string.
	slaSvc := si39Read(t, "internal/sla/service.go")
	maint := si40Flat(si35FuncBody(slaSvc, "func (s *Service) ScheduleMaintenance("))
	if maint == "" {
		t.Fatal("internal/sla/service.go: ScheduleMaintenance missing")
	}
	if !strings.Contains(maint, "UserID: nullableText(strings.TrimSpace(in.AdminID))") {
		t.Error("ScheduleMaintenance audit row must record the acting admin (AdminID) as user_id via nullableText")
	}
	if !strings.Contains(maint, `Action: "maintenance.scheduled"`) {
		t.Error("ScheduleMaintenance audit row must keep the distinct maintenance.scheduled action name")
	}
}

// SI-40 (d): owner isolation. Reads gate on the profile first (owner-scoped
// queries — another owner's rows are simply absent); writes resolve the
// owner's OWN region wallet from the profile region (never a form field),
// scope the event to it, and carry no agent (a human session has no agent
// wallet). The payout gate is active-lessor-only and overwrites any
// client-supplied owner/region/agent.
func TestSec_SI40_OwnerWritesScopeOwnWalletNoAgent(t *testing.T) {
	src := si39Read(t, "internal/lessor/console.go")

	// Reads: profile gate BEFORE the listing query (a non-lessor never
	// reaches the owner-scoped store query).
	for name, listing := range map[string]string{
		"ConsoleNodes":    "s.store.ListOwnerNodes(",
		"ConsoleCalendar": "s.store.ListCalendarWindows(",
		"ConsoleRevenue":  "s.store.ListOwnerAccounts(",
	} {
		body := si40Flat(si35FuncBody(src, "func (s *Service) "+name+"("))
		if body == "" {
			t.Errorf("console.go: %s missing", name)
			continue
		}
		idxProfile := strings.Index(body, "s.store.GetProfile(ctx, userID)")
		idxList := strings.Index(body, listing)
		if idxProfile < 0 || idxList < 0 || idxProfile > idxList {
			t.Errorf("%s: the profile gate must run before the owner-scoped listing (found profile@%d list@%d)", name, idxProfile, idxList)
		}
	}

	// Writes: the owner's region wallet, the profile region, no agent.
	for _, name := range []string{"ConsoleDeclareWindow", "ConsoleCancelWindow", "ConsoleRetireNode"} {
		body := si40Flat(si35FuncBody(src, "func (s *Service) "+name+"("))
		if body == "" {
			t.Errorf("console.go: %s missing", name)
			continue
		}
		for _, want := range []string{
			"GetOwnerWalletByRegion(ctx, userID, profile.RegionID)",
			`AgentID: "",`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the console write must scope the event to the owner's own region wallet with no agent (missing %s)", name, want)
			}
		}
	}
	// The retirement effective time stays server-computed (the owner never
	// sets it, §6.17) on the console path too.
	retire := si40Flat(si35FuncBody(src, "func (s *Service) ConsoleRetireNode("))
	if !strings.Contains(retire, "EffectiveAt: now.Add(s.retirementNotice),") {
		t.Error("ConsoleRetireNode: the effective time must be server-computed (now + the notice period)")
	}

	// Payout: active-only (the no-oracle ErrProfileNotFound), the owner and
	// region are the session user + profile region, the agent is empty, and
	// the event is the owner's region wallet.
	payout := si40Flat(si35FuncBody(src, "func (s *Service) ConsoleRequestPayout("))
	if payout == "" {
		t.Fatal("console.go: ConsoleRequestPayout missing")
	}
	for _, want := range []string{
		`if profile.Status != ProfileActive { return PayoutRecord{}, ErrProfileNotFound }`,
		"in.OwnerID = userID",
		"in.RegionID = profile.RegionID",
		`in.AgentID = ""`,
		"GetOwnerWalletByRegion(ctx, userID, profile.RegionID)",
		"in.WalletID = walletID",
	} {
		if !strings.Contains(payout, want) {
			t.Errorf("ConsoleRequestPayout: missing %s (the owner/region are session-owned, never client-supplied)", want)
		}
	}

	// The handlers pass the SESSION user, not a form field.
	console := si39Read(t, "internal/approval/console.go")
	if !strings.Contains(si35FuncBody(console, "func (h *Handler) handleOwnerPayout("), "h.console.ConsoleRequestPayout(r.Context(), s.UserID, in)") {
		t.Error("handleOwnerPayout: the owner must be the session user (s.UserID), never a form field")
	}
	if !strings.Contains(si35FuncBody(console, "func (h *Handler) handleOwnerRevenue("), "h.console.ConsoleRevenue(r.Context(), s.UserID)") {
		t.Error("handleOwnerRevenue: the owner must be the session user (s.UserID)")
	}
}

// SI-40 (e): the payout stub dedupes in the database. One 'pending' row per
// (owner, idempotency_key): the fast-path read returns the recorded row, a
// racing insert surfaces as a 23505 on the 0027 unique index and is answered
// by RE-READING the recorded row — never a second row, never a 500. The
// stub still moves no money (SI-39(e) pins stay green).
func TestSec_SI40_PayoutDedupeOneRowPerOwnerKey(t *testing.T) {
	mig := si39Read(t, "db/migrations/0027_lessor_console.sql")
	if !strings.Contains(mig, "ALTER TABLE payouts ADD COLUMN idempotency_key text;") {
		t.Error("0027: payouts must gain the (nullable) idempotency_key column")
	}
	if !strings.Contains(mig, "CREATE UNIQUE INDEX payouts_owner_idem_idx ON payouts (owner_id, idempotency_key);") {
		t.Error("0027: the (owner_id, idempotency_key) UNIQUE index is the database backstop (NULL keys stay distinct)")
	}

	stub := si39Read(t, "internal/db/payout_stub.go")
	body := si35FuncBody(stub, "func (s *PayoutStub) RequestPayout(")
	if body == "" {
		t.Fatal("internal/db/payout_stub.go: RequestPayout missing")
	}
	for _, want := range []string{
		"lookupByDedupeKey(ctx, in.OwnerID, in.IdempotencyKey)", // fast path
		`pgErr.Code == "23505"`,
		`pgErr.ConstraintName == "payouts_owner_idem_idx"`,
		// The SI-39(e) pins: one row, one event, one audit row, one commit.
		"q.InsertPayout(",
		`Type:      "payout.requested"`,
		"q.InsertAuditLog(",
		"tx.Commit(ctx)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("RequestPayout must contain %q", want)
		}
	}
	if n := strings.Count(body, "lookupByDedupeKey(ctx, in.OwnerID, in.IdempotencyKey)"); n < 2 {
		t.Errorf("RequestPayout must re-read the recorded row on the 23505 backstop (found %d dedupe lookups, want >= 2)", n)
	}
	for _, forbidden := range []string{
		"UpsertLessorAccountBalance", "AppendLedgerEntry", "ledger.Append",
		"UpdateWallet", "SpendFrom", "UPDATE payouts", "payouts SET",
	} {
		if strings.Contains(body, forbidden) {
			t.Errorf("RequestPayout must not contain %q (the stub moves no money and transitions nothing — SI-39(e))", forbidden)
		}
	}
	// The dedupe read is owner-scoped (a key alone is not a global lookup)
	// and blank keys never trigger one (legacy / rail-less requests).
	lookup := si35FuncBody(stub, "func (s *PayoutStub) lookupByDedupeKey(")
	if !strings.Contains(lookup, `if strings.TrimSpace(key) == ""`) {
		t.Error("lookupByDedupeKey: a blank key must not trigger a dedupe read")
	}
	lessorSQL := si39Read(t, "db/queries/lessor.sql")
	block := sqlcQueryBlock(lessorSQL, "GetPayoutByIDempotencyKey")
	if !strings.Contains(block, "WHERE owner_id = $1") || !strings.Contains(block, "AND idempotency_key = $2;") {
		t.Error("GetPayoutByIDempotencyKey must be owner-scoped: WHERE owner_id = $1 AND idempotency_key = $2")
	}
}

// SI-40 (f): the admin deny closes the application to 'rejected' (0027 adds
// it to the status CHECK) and a re-Apply re-opens it — guarded
// rejected -> pending, one winner (a racing re-apply loses). The 0027 down
// restores the pre-0027 CHECK only when no 'rejected' rows exist.
func TestSec_SI40_RejectedStatusAndReapplyReopen(t *testing.T) {
	mig := si39Read(t, "db/migrations/0027_lessor_console.sql")
	if !strings.Contains(mig, `CHECK (status IN ('pending','active','suspended','rejected'));`) {
		t.Error("0027 up: the status CHECK must gain 'rejected'")
	}
	if !strings.Contains(mig, `IF NOT EXISTS (SELECT 1 FROM lessor_profiles WHERE status = 'rejected')`) {
		t.Error("0027 down: the CHECK restore must be guarded on no 'rejected' rows (like 0025)")
	}
	if !strings.Contains(mig, `CHECK (status IN ('pending','active','suspended'));`) {
		t.Error("0027 down: the guarded branch must restore the pre-0027 three-value CHECK")
	}

	lessorSQL := si39Read(t, "db/queries/lessor.sql")
	reopen := sqlcQueryBlock(lessorSQL, "ReopenLessorProfilePending")
	if !strings.Contains(reopen, `SET status = 'pending',`) || !strings.Contains(reopen, `AND status = 'rejected';`) {
		t.Error("ReopenLessorProfilePending: guarded rejected -> pending (one winner)")
	}
	reject := sqlcQueryBlock(lessorSQL, "RejectLessorProfile")
	if !strings.Contains(reject, `SET status = 'rejected',`) || !strings.Contains(reject, `AND status = 'pending';`) {
		t.Error("RejectLessorProfile: guarded pending -> rejected (one winner)")
	}
	deny := sqlcQueryBlock(lessorSQL, "DenyOnboardingConfirmation")
	for _, want := range []string{`SET status = 'denied'`, `AND kind = 'lessor_onboarding'`, `AND status = 'pending';`} {
		if !strings.Contains(deny, want) {
			t.Errorf("DenyOnboardingConfirmation must contain %s (guarded, kind-pinned)", want)
		}
	}

	// The service transaction: a REJECTED profile re-opens (the deny closed
	// it); pending/active/suspended and a losing race are the same
	// no-oracle refusal (three ErrAlreadyLessor exits).
	apply := si35FuncBody(si39Read(t, "internal/db/lessor.go"), "func (s *Store) ApplyOnboarding(")
	if apply == "" {
		t.Fatal("internal/db/lessor.go: ApplyOnboarding missing")
	}
	if !strings.Contains(apply, "existing.Status != lessor.ProfileRejected") {
		t.Error("ApplyOnboarding: only a REJECTED profile may re-apply (the B3-09 deny closed it)")
	}
	if !strings.Contains(apply, "q.ReopenLessorProfilePending(ctx,") {
		t.Error("ApplyOnboarding: the re-apply must run the guarded reopen in the same transaction")
	}
	if n := strings.Count(apply, "lessor.ErrAlreadyLessor"); n < 3 {
		t.Errorf("ApplyOnboarding: the in-flight, non-rejected and losing-race cases must all refuse (found %d ErrAlreadyLessor exits, want >= 3)", n)
	}
}

// SI-40 (g): the group_by=lessor lease-owner report line is window-scoped.
// The query filters the owner-attributed ledger entries by the report
// window (a lease with no in-window accrual/reversal rows has no line), and
// the service passes the window bounds.
func TestSec_SI40_ReportsWindowFilter(t *testing.T) {
	lessorSQL := si39Read(t, "db/queries/reports.sql")
	block := sqlcQueryBlock(lessorSQL, "ListWalletLeaseNodeOwners")
	if block == "" {
		t.Fatal("db/queries/reports.sql: ListWalletLeaseNodeOwners missing")
	}
	for _, want := range []string{
		"le.owner_id IS NOT NULL",
		"le.kind IN ('owner.revenue_accrual', 'owner.revenue_reversal')",
		"le.created_at >= $2",
		"le.created_at < $3",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("ListWalletLeaseNodeOwners must contain %s (the lease-owner line is window-scoped)", want)
		}
	}

	svc := si39Read(t, "internal/reports/service.go")
	if !strings.Contains(si40Flat(svc), "CreatedAt: reportTS(w.From), CreatedAt_2: reportTS(w.To),") {
		t.Error("internal/reports/service.go: ListWalletLeaseNodeOwners must be called with the report window bounds")
	}
}

// SI-40 (h): the payout currency is the profile region's currency (hard
// rule 10, B3-09 fix round 1) — server-derived, never client-chosen. The
// binding runs at BOTH the console entry and the service layer (every
// PayoutRail caller is bound), a lookup failure fails closed, the four
// owner WRITE handlers fail closed on a missing backend, the admin shorten
// target is bounds-checked at BEGIN, and the console id is pure random.
func TestSec_SI40_PayoutCurrencyBoundToRegion(t *testing.T) {
	// (1) The console entry binds before the service call.
	consoleSrc := si39Read(t, "internal/lessor/console.go")
	payout := si40Flat(si35FuncBody(consoleSrc, "func (s *Service) ConsoleRequestPayout("))
	if payout == "" {
		t.Fatal("internal/lessor/console.go: ConsoleRequestPayout missing")
	}
	idxLookup := strings.Index(payout, "GetRegionCurrency(ctx, profile.RegionID)")
	idxService := strings.Index(payout, "s.RequestPayout(ctx, in)")
	if idxLookup < 0 || idxService < 0 || idxLookup > idxService {
		t.Errorf("ConsoleRequestPayout must bind the region currency BEFORE the service call (found lookup@%d service@%d)", idxLookup, idxService)
	}
	for _, want := range []string{
		"in.Currency = regionCurrency",
		"ErrPayoutRegionMismatch",
	} {
		if !strings.Contains(payout, want) {
			t.Errorf("ConsoleRequestPayout missing %s (an absent currency is derived, a disagreement is rejected)", want)
		}
	}

	// (2) The service layer binds EVERY rail caller (the PayoutRail
	// contract, not just the console entry).
	svcSrc := si39Read(t, "internal/lessor/service.go")
	req := si40Flat(si35FuncBody(svcSrc, "func (s *Service) RequestPayout("))
	if req == "" {
		t.Fatal("internal/lessor/service.go: RequestPayout missing")
	}
	idxLookup = strings.Index(req, "s.store.GetRegionCurrency(ctx, in.RegionID)")
	idxRail := strings.Index(req, "s.payout.RequestPayout(ctx, in)")
	if idxLookup < 0 || idxRail < 0 || idxLookup > idxRail {
		t.Errorf("RequestPayout must bind the region currency BEFORE the rail call (found lookup@%d rail@%d)", idxLookup, idxRail)
	}
	if !strings.Contains(req, "ErrPayoutRegionMismatch") {
		t.Error("RequestPayout must fail closed with ErrPayoutRegionMismatch (a mismatch or an unresolvable region — never a conversion)")
	}

	// (3) The sentinel + the mapping: the web layer never names a domain
	// sentinel, and the refusal is the 422 class (the API's
	// REGION_MISMATCH status), never a 500.
	if !strings.Contains(si39Read(t, "internal/lessor/payout.go"), "ErrPayoutRegionMismatch = errors.New(") {
		t.Error("internal/lessor/payout.go: the ErrPayoutRegionMismatch sentinel is missing")
	}
	adapter := si40Flat(si39Read(t, "cmd/api/console.go"))
	if !strings.Contains(adapter, "errors.Is(err, lessor.ErrPayoutRegionMismatch)") {
		t.Error("cmd/api/console.go: mapConsoleError must map ErrPayoutRegionMismatch onto the approval console error set")
	}
	approval := si39Read(t, "internal/approval/console.go")
	if !strings.Contains(approval, "ErrConsoleMismatch = errors.New(") {
		t.Error("internal/approval/console.go: ErrConsoleMismatch missing (the approval-owned mismatch error)")
	}
	if !strings.Contains(si35FuncBody(approval, "func consoleStatus("), "http.StatusUnprocessableEntity") {
		t.Error("consoleStatus must map the mismatch onto 422 (the API's REGION_MISMATCH status)")
	}
	if !strings.Contains(si35FuncBody(approval, "func (h *Handler) handleOwnerPayout("), "ErrConsoleMismatch") {
		t.Error("handleOwnerPayout must render the mismatch (422) — never fall through to a 500")
	}

	// (4) The four owner WRITE handlers fail closed on a missing backend:
	// the 404 guard precedes the first backend call (no nil-interface
	// dereference, no write reaches the absent backend).
	for _, name := range []string{"handleOwnerRetire", "handleOwnerCalendarDeclare", "handleOwnerCalendarCancel", "handleOwnerPayout"} {
		body := si40Flat(si35FuncBody(approval, "func (h *Handler) "+name+"("))
		if body == "" {
			t.Errorf("approval/console.go: %s missing", name)
			continue
		}
		idxGuard := strings.Index(body, "if h.console == nil {")
		idxCall := strings.Index(body, "h.console.")
		if idxGuard < 0 || idxCall < 0 || idxGuard > idxCall {
			t.Errorf("%s: the missing-backend 404 guard must precede the first backend call (found guard@%d call@%d)", name, idxGuard, idxCall)
		}
	}

	// (5) The admin shorten target is bounds-checked (0..365 whole days —
	// the service's bound mirrored locally; the approval package must not
	// import the domain) at BEGIN, before the passkey step-up starts.
	if !strings.Contains(approval, "maxConsoleShortenDays = 365") {
		t.Error("approval/console.go: the shorten bound (365, mirroring lessor.maxShortenDays) is missing")
	}
	target := si40Flat(si35FuncBody(approval, "func adminActionTarget("))
	if !strings.Contains(target, "days < 0 || days > maxConsoleShortenDays") {
		t.Error("adminActionTarget: the shorten case must bounds-check days (0..365) — an invalid target never burns a passkey assertion")
	}
	begin := si40Flat(si35FuncBody(approval, "func (h *Handler) handleAdminActionBegin("))
	idxTarget := strings.Index(begin, "adminActionTarget(action, r)")
	idxStart := strings.Index(begin, "h.svc.StartAssertion(")
	if idxTarget < 0 || idxStart < 0 || idxTarget > idxStart {
		t.Error("handleAdminActionBegin: target parsing/bounds must run before the passkey step-up (StartAssertion)")
	}

	// (6) The console id is 16 random bytes — the old comment claimed a
	// "6 timestamp + 10 random" scheme the code never had.
	idHelper := si35FuncBody(approval, "func newConsoleID(")
	if !strings.Contains(idHelper, "[16]byte") || !strings.Contains(idHelper, "rand.Read(raw[:])") {
		t.Error("newConsoleID must be 16 random bytes (crypto/rand)")
	}
	if strings.Contains(strings.ToLower(idHelper), "timestamp") {
		t.Error("newConsoleID comment must not claim a timestamp scheme (it is pure random)")
	}
}
