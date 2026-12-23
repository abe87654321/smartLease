// Package approval: lessor owner console + audited admin actions (B3-09,
// IMPLEMENTATION §6.16/§6.17, DESIGN §10.1 owner console line).
//
// The console reuses the existing passkey web session (the same cookie,
// codec, CSP/CSRF/session wiring as /link and /confirm). It is a HUMAN
// surface: agent credentials can never reach it (hard rule 3). It has two
// families:
//
//   - Owner console (/owner…): scoped to the session user. Every read/write
//     is owner-scoped (hard rule 10) — another owner's rows are simply
//     absent. Pages are server-rendered; agent-supplied text (the lessor's
//     display name) is rendered HTML-escaped and labelled (hard rule 8).
//   - Admin console (/admin…): role-gated (the 'admin' role). Every action
//     requires a passkey step-up (console_action ceremony) and is written
//     through the ConsoleData boundary, which audits it with the ACTING
//     ADMIN as the principal and a distinct action name (DECISIONS B3-01
//     ruling 8 — admin audit is separate from usage logs).
//
// approval must not import lessor (the web layer stays decoupled from the
// domain): it depends on the narrow ConsoleData interface below, which the
// composition root (cmd/api) implements over lessor.Service, mapping the
// domain's sentinels onto the console errors here.
package approval

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Console action names (the admin step-up target; each maps to a distinct
// audit action in the domain layer).
const (
	ConsoleActionDeny        = "deny"
	ConsoleActionSuspend     = "suspend"
	ConsoleActionDispute     = "dispute"
	ConsoleActionShorten     = "shorten"
	ConsoleActionMaintenance = "maintenance"
)

// Console errors. The cmd/api adapter maps the domain (lessor) sentinels onto
// these; the handler maps them onto HTTP statuses. Keeping the set small and
// approval-owned means the web layer never names a domain sentinel.
var (
	// ErrConsoleNotFound is the no-oracle console read/write refusal (a
	// missing owner, node, window, retirement, or onboarding; a non-active
	// profile for a payout). Maps to 404.
	ErrConsoleNotFound = errors.New("console: not found")
	// ErrConsoleConflict is a state conflict (an in-flight/duplicate
	// application, a non-suspendable profile, a non-shortenable retirement,
	// a calendar overlap/lead/lock). Maps to 409.
	ErrConsoleConflict = errors.New("console: conflict")
	// ErrConsoleInvalid is a malformed console input. Maps to 400.
	ErrConsoleInvalid = errors.New("console: invalid input")
	// ErrConsoleNotAdmin is returned when the session user does not hold the
	// admin role (fail closed — the console gate and every action). Maps to
	// 403.
	ErrConsoleNotAdmin = errors.New("console: admin role required")
	// ErrConsoleMismatch is the region-currency binding refusal (B3-09 fix
	// round 1): a payout form value that disagrees with the profile
	// region's currency, or an unresolvable region (fail closed). Maps to
	// 422 — the API's REGION_MISMATCH status (hard rule 1).
	ErrConsoleMismatch = errors.New("console: region currency mismatch")
)

// consoleStatus maps a console error onto an HTTP status.
func consoleStatus(err error) int {
	switch {
	case errors.Is(err, ErrConsoleNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrConsoleConflict):
		return http.StatusConflict
	case errors.Is(err, ErrConsoleInvalid):
		return http.StatusBadRequest
	case errors.Is(err, ErrConsoleNotAdmin):
		return http.StatusForbidden
	case errors.Is(err, ErrConsoleMismatch):
		return http.StatusUnprocessableEntity
	default:
		return http.StatusInternalServerError
	}
}

// --- View types (server-owned; the templates render exactly these) --------
// Agent-supplied text (display names) is rendered HTML-escaped and labelled
// as untrusted (hard rule 8). No secrets ever appear in a console view.

// ConsoleProfile is the owner's own profile (the derived public view — what
// renters see). DisplayName/HardwareSummary are agent-supplied (untrusted).
type ConsoleProfile struct {
	LessorID        string
	DisplayName     string // untrusted (agent-supplied)
	HardwareSummary string // untrusted (agent-supplied)
	Region          string
	Status          string
	ReputationScore *float64
	UptimePct       *float64
	ReputationTier  *string
}

// ConsoleNode is one owned node (no secrets: cert fingerprints and
// heartbeats never leave the registry).
type ConsoleNode struct {
	ID            string
	NodeClass     string
	LocationClass string
	Trust         string
	Status        string
	Retiring      bool
}

// ConsoleWindow is one calendar window. Ad-hoc windows carry UTC endpoints;
// weekly windows carry the weekday + node-local wall-clock pair.
type ConsoleWindow struct {
	ID         string
	NodeID     string
	Kind       string
	Weekday    *int
	StartLocal string
	EndLocal   string
	StartsAt   time.Time
	EndsAt     time.Time
	Status     string
}

// ConsoleAccount is one per-(region, currency) owner revenue account (exact
// decimal balance, may be negative — a balance-sheet line, never a wallet).
type ConsoleAccount struct {
	RegionID  string
	Currency  string
	Balance   string
	UpdatedAt time.Time
}

// ConsoleRevenueMonth is one region/month revenue bucket (exact decimals).
type ConsoleRevenueMonth struct {
	RegionID string
	Currency string
	Month    string // YYYY-MM in the region timezone
	Accrued  string
	Reversed string
}

// ConsoleRevenue is the owner's revenue view (accounts + monthly buckets).
type ConsoleRevenue struct {
	LessorID string
	Accounts []ConsoleAccount
	Months   []ConsoleRevenueMonth
}

// ConsoleRetirement is one node retirement (owner or admin view; all
// server-owned).
type ConsoleRetirement struct {
	NodeID      string
	OwnerID     string
	RegionID    string
	NodeClass   string
	NodeStatus  string
	Status      string
	AnnouncedAt time.Time
	EffectiveAt time.Time
}

// ConsolePayout is a recorded payout stub request (no money moved).
type ConsolePayout struct {
	ID        string
	RegionID  string
	Currency  string
	Amount    string
	Status    string
	CreatedAt time.Time
}

// ConsoleOnboarding is one pending lessor onboarding in the admin listing.
// AgentDisplayName is agent-supplied (rendered escaped + labelled).
type ConsoleOnboarding struct {
	ConfirmationID   string
	AgentID          string
	AgentDisplayName string // untrusted (agent-supplied)
	AgentKeyFP       string
	UserID           string
	RegionID         string
	CreatedAt        time.Time
	Deadline         time.Time
}

// ConsoleLessor is one lessor profile in the admin listing. DisplayName is
// agent-supplied (rendered escaped + labelled).
type ConsoleLessor struct {
	UserID          string
	DisplayName     string // untrusted (agent-supplied)
	RegionID        string
	Status          string
	ReputationScore *float64
	UptimePct       *float64
}

// --- Input types (parsed from the console forms; never trusted) -----------

// ConsoleDeclareInput is one calendar window declaration from the owner form.
type ConsoleDeclareInput struct {
	NodeID     string
	Kind       string // weekly / self_use / sold
	Weekday    *int
	StartLocal string
	EndLocal   string
	StartsAt   time.Time
	EndsAt     time.Time
}

// ConsolePayoutInput is one payout stub request from the owner form. The
// IdempotencyKey is server-issued per rendered form (a re-posted form replays
// it and dedupes); Amount is an exact decimal in the region currency.
type ConsolePayoutInput struct {
	Currency       string
	Amount         string
	IdempotencyKey string
}

// ConsoleData is the narrow contract the console needs from the lessor
// domain. The composition root implements it over lessor.Service. Owner
// methods are scoped to the acting user; admin methods are role-gated and
// carry the acting admin.
type ConsoleData interface {
	// --- Owner console (scoped to the session user) ---
	ConsoleProfile(ctx context.Context, userID string) (ConsoleProfile, error)
	ConsoleNodes(ctx context.Context, userID string) ([]ConsoleNode, error)
	ConsoleCalendar(ctx context.Context, userID string) ([]ConsoleWindow, error)
	ConsoleRevenue(ctx context.Context, userID string) (ConsoleRevenue, error)
	ConsoleDeclareWindow(ctx context.Context, userID string, in ConsoleDeclareInput) (ConsoleWindow, error)
	ConsoleCancelWindow(ctx context.Context, userID, windowID string) (ConsoleWindow, error)
	ConsoleRetireNode(ctx context.Context, userID, nodeID string) (ConsoleRetirement, error)
	ConsoleRequestPayout(ctx context.Context, userID string, in ConsolePayoutInput) (ConsolePayout, error)
	// --- Admin console (role-gated; the acting admin is the audit principal) ---
	AdminHasRole(ctx context.Context, adminID string) (bool, error)
	AdminListOnboardings(ctx context.Context, adminID string) ([]ConsoleOnboarding, error)
	AdminListLessors(ctx context.Context, adminID string) ([]ConsoleLessor, error)
	AdminListRetirements(ctx context.Context, adminID string) ([]ConsoleRetirement, error)
	AdminDenyOnboarding(ctx context.Context, adminID, confirmationID string) error
	AdminSuspendLessor(ctx context.Context, adminID, lessorUserID string) error
	AdminShortenRetirement(ctx context.Context, adminID, nodeID string, days int) (ConsoleRetirement, error)
	AdminRecordDispute(ctx context.Context, adminID string, in ConsoleDisputeInput) error
	AdminScheduleMaintenance(ctx context.Context, adminID, regionID string, startsAt, endsAt time.Time) error
}

// ConsoleDisputeInput is one admin dispute (B3-06) from the admin form. The
// RefID is the dedupe key (one penalty per ref); the Note is admin-built.
type ConsoleDisputeInput struct {
	OwnerID string
	NodeID  string
	RefID   string
	Note    string
}

// --- Handler plumbing -----------------------------------------------------

// SetConsoleData wires the console backend (the composition root calls this
// after NewHandler; nil leaves the console routes unregistered).
func (h *Handler) SetConsoleData(cd ConsoleData) {
	h.console = cd
}

// ownerSignedIn requires an authenticated session user for the owner console.
// It renders a sign-in message (401) when the session has no user, so a
// logged-out visitor is never shown another owner's data.
func (h *Handler) ownerSignedIn(w http.ResponseWriter, r *http.Request) (*Session, bool) {
	s, ok := h.begin(w, r)
	if !ok {
		return nil, false
	}
	if s.UserID == "" {
		h.render(w, http.StatusUnauthorized, "link_message.html", messageView{
			Title: "Sign in required", Message: "Sign in with your passkey to open the owner console.",
		})
		return nil, false
	}
	return s, true
}

// requireAdmin checks the session user holds the admin role (fail closed) and
// returns it, rendering a 403 message otherwise. It runs BEFORE any console
// data is loaded, so a non-admin never triggers a console read.
func (h *Handler) requireAdmin(w http.ResponseWriter, r *http.Request) (*Session, bool) {
	s, ok := h.ownerSignedIn(w, r)
	if !ok {
		return nil, false
	}
	if h.console == nil {
		h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "The admin console is not enabled."})
		return nil, false
	}
	hasRole, err := h.console.AdminHasRole(r.Context(), s.UserID)
	if err != nil {
		h.serverError(w)
		return nil, false
	}
	if !hasRole {
		h.render(w, http.StatusForbidden, "link_message.html", messageView{Title: "Forbidden", Message: "The admin console requires the admin role."})
		return nil, false
	}
	return s, true
}

// consoleFormCSRF validates a console form POST (the _csrf field or the
// X-CSRF-Token header), returning false after writing a 403.
func consoleFormCSRF(w http.ResponseWriter, r *http.Request, s *Session) bool {
	token := r.PostFormValue("_csrf")
	if token == "" {
		token = r.Header.Get("X-CSRF-Token")
	}
	if !CSRFValid(s, token) {
		writeJSONError(w, http.StatusForbidden, "invalid csrf token")
		return false
	}
	return true
}

// --- Owner console pages --------------------------------------------------

type ownerProfileView struct {
	CSRF    string
	Profile ConsoleProfile
}

// ownerNodeView is a ConsoleNode plus the view-only retirement eligibility
// (a node without an in-flight retirement row can start one — the store
// transaction is the authoritative gate).
type ownerNodeView struct {
	ConsoleNode
	CanRetire bool
}

type ownerNodesView struct {
	CSRF    string
	Profile ConsoleProfile
	Nodes   []ownerNodeView
}

type ownerCalendarView struct {
	CSRF    string
	Profile ConsoleProfile
	Nodes   []ConsoleNode
	Windows []ConsoleWindow
	Err     string
}

type ownerRevenueView struct {
	CSRF     string
	Profile  ConsoleProfile
	Revenue  ConsoleRevenue
	PayoutID string // server-issued idempotency key for the rendered payout form
	Err      string
}

type adminHomeView struct {
	CSRF        string
	Onboardings []ConsoleOnboarding
	Lessors     []ConsoleLessor
	Retirements []ConsoleRetirement
	Err         string
}

func (h *Handler) handleOwnerProfile(w http.ResponseWriter, r *http.Request) {
	s, ok := h.ownerSignedIn(w, r)
	if !ok {
		return
	}
	if h.console == nil {
		h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "The owner console is not enabled."})
		return
	}
	profile, err := h.console.ConsoleProfile(r.Context(), s.UserID)
	if err != nil {
		if errors.Is(err, ErrConsoleNotFound) {
			h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not a lessor", Message: "This account is not an active lessor."})
			return
		}
		h.serverError(w)
		return
	}
	h.render(w, http.StatusOK, "owner_profile.html", ownerProfileView{CSRF: s.CSRF, Profile: profile})
}

func (h *Handler) handleOwnerNodes(w http.ResponseWriter, r *http.Request) {
	s, ok := h.ownerSignedIn(w, r)
	if !ok {
		return
	}
	if h.console == nil {
		h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "The owner console is not enabled."})
		return
	}
	profile, err := h.console.ConsoleProfile(r.Context(), s.UserID)
	if err != nil {
		if errors.Is(err, ErrConsoleNotFound) {
			h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not a lessor", Message: "This account is not an active lessor."})
			return
		}
		h.serverError(w)
		return
	}
	nodes, err := h.console.ConsoleNodes(r.Context(), s.UserID)
	if err != nil {
		if errors.Is(err, ErrConsoleNotFound) {
			h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not a lessor", Message: "This account is not an active lessor."})
			return
		}
		h.serverError(w)
		return
	}
	views := make([]ownerNodeView, 0, len(nodes))
	for _, n := range nodes {
		views = append(views, ownerNodeView{ConsoleNode: n, CanRetire: !n.Retiring})
	}
	h.render(w, http.StatusOK, "owner_nodes.html", ownerNodesView{CSRF: s.CSRF, Profile: profile, Nodes: views})
}

func (h *Handler) handleOwnerRetire(w http.ResponseWriter, r *http.Request) {
	s, ok := h.ownerSignedIn(w, r)
	if !ok {
		return
	}
	if h.console == nil {
		h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "The owner console is not enabled."})
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	nodeID := strings.TrimSpace(r.PostFormValue("node_id"))
	if nodeID == "" {
		h.render(w, http.StatusBadRequest, "link_message.html", messageView{Title: "Invalid", Message: "Choose a node to retire."})
		return
	}
	if _, err := h.console.ConsoleRetireNode(r.Context(), s.UserID, nodeID); err != nil {
		if errors.Is(err, ErrConsoleNotFound) || errors.Is(err, ErrConsoleConflict) {
			h.render(w, consoleStatus(err), "link_message.html", messageView{Title: "Not possible", Message: "That node cannot be retired right now."})
			return
		}
		h.serverError(w)
		return
	}
	http.Redirect(w, r, "/owner/nodes", http.StatusSeeOther)
}

func (h *Handler) handleOwnerCalendar(w http.ResponseWriter, r *http.Request) {
	s, ok := h.ownerSignedIn(w, r)
	if !ok {
		return
	}
	if h.console == nil {
		h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "The owner console is not enabled."})
		return
	}
	profile, err := h.console.ConsoleProfile(r.Context(), s.UserID)
	if err != nil {
		if errors.Is(err, ErrConsoleNotFound) {
			h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not a lessor", Message: "This account is not an active lessor."})
			return
		}
		h.serverError(w)
		return
	}
	nodes, err := h.console.ConsoleNodes(r.Context(), s.UserID)
	if err != nil {
		if errors.Is(err, ErrConsoleNotFound) {
			h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not a lessor", Message: "This account is not an active lessor."})
			return
		}
		h.serverError(w)
		return
	}
	windows, err := h.console.ConsoleCalendar(r.Context(), s.UserID)
	if err != nil {
		if errors.Is(err, ErrConsoleNotFound) {
			h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not a lessor", Message: "This account is not an active lessor."})
			return
		}
		h.serverError(w)
		return
	}
	h.render(w, http.StatusOK, "owner_calendar.html", ownerCalendarView{CSRF: s.CSRF, Profile: profile, Nodes: nodes, Windows: windows})
}

func (h *Handler) handleOwnerCalendarDeclare(w http.ResponseWriter, r *http.Request) {
	s, ok := h.ownerSignedIn(w, r)
	if !ok {
		return
	}
	if h.console == nil {
		h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "The owner console is not enabled."})
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	in, err := parseConsoleDeclare(r)
	if err != nil {
		h.render(w, http.StatusBadRequest, "link_message.html", messageView{Title: "Invalid", Message: err.Error()})
		return
	}
	if _, err := h.console.ConsoleDeclareWindow(r.Context(), s.UserID, in); err != nil {
		if errors.Is(err, ErrConsoleNotFound) || errors.Is(err, ErrConsoleConflict) || errors.Is(err, ErrConsoleInvalid) {
			h.render(w, consoleStatus(err), "link_message.html", messageView{Title: "Not declared", Message: "That window could not be declared."})
			return
		}
		h.serverError(w)
		return
	}
	http.Redirect(w, r, "/owner/calendar", http.StatusSeeOther)
}

func (h *Handler) handleOwnerCalendarCancel(w http.ResponseWriter, r *http.Request) {
	s, ok := h.ownerSignedIn(w, r)
	if !ok {
		return
	}
	if h.console == nil {
		h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "The owner console is not enabled."})
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	windowID := strings.TrimSpace(r.PostFormValue("window_id"))
	if windowID == "" {
		h.render(w, http.StatusBadRequest, "link_message.html", messageView{Title: "Invalid", Message: "Choose a window to cancel."})
		return
	}
	if _, err := h.console.ConsoleCancelWindow(r.Context(), s.UserID, windowID); err != nil {
		if errors.Is(err, ErrConsoleNotFound) || errors.Is(err, ErrConsoleConflict) {
			h.render(w, consoleStatus(err), "link_message.html", messageView{Title: "Not cancelled", Message: "That window could not be cancelled."})
			return
		}
		h.serverError(w)
		return
	}
	http.Redirect(w, r, "/owner/calendar", http.StatusSeeOther)
}

func (h *Handler) handleOwnerRevenue(w http.ResponseWriter, r *http.Request) {
	s, ok := h.ownerSignedIn(w, r)
	if !ok {
		return
	}
	if h.console == nil {
		h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "The owner console is not enabled."})
		return
	}
	profile, err := h.console.ConsoleProfile(r.Context(), s.UserID)
	if err != nil {
		if errors.Is(err, ErrConsoleNotFound) {
			h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not a lessor", Message: "This account is not an active lessor."})
			return
		}
		h.serverError(w)
		return
	}
	revenue, err := h.console.ConsoleRevenue(r.Context(), s.UserID)
	if err != nil {
		if errors.Is(err, ErrConsoleNotFound) {
			h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not a lessor", Message: "This account is not an active lessor."})
			return
		}
		h.serverError(w)
		return
	}
	// A fresh idempotency key per rendered form: a re-posted form replays the
	// same key and dedupes to the recorded payout (B3-09 §6.16).
	payoutID, err := newConsoleID()
	if err != nil {
		h.serverError(w)
		return
	}
	h.render(w, http.StatusOK, "owner_revenue.html", ownerRevenueView{CSRF: s.CSRF, Profile: profile, Revenue: revenue, PayoutID: payoutID})
}

func (h *Handler) handleOwnerPayout(w http.ResponseWriter, r *http.Request) {
	s, ok := h.ownerSignedIn(w, r)
	if !ok {
		return
	}
	if h.console == nil {
		h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "The owner console is not enabled."})
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	in := ConsolePayoutInput{
		Currency:       strings.TrimSpace(r.PostFormValue("currency")),
		Amount:         strings.TrimSpace(r.PostFormValue("amount")),
		IdempotencyKey: strings.TrimSpace(r.PostFormValue("payout_idem")),
	}
	if in.IdempotencyKey == "" {
		h.render(w, http.StatusBadRequest, "link_message.html", messageView{Title: "Invalid", Message: "This payout form has expired. Reload the revenue page."})
		return
	}
	if _, err := h.console.ConsoleRequestPayout(r.Context(), s.UserID, in); err != nil {
		if errors.Is(err, ErrConsoleNotFound) || errors.Is(err, ErrConsoleInvalid) || errors.Is(err, ErrConsoleMismatch) {
			h.render(w, consoleStatus(err), "link_message.html", messageView{Title: "Not requested", Message: "The payout could not be requested."})
			return
		}
		h.serverError(w)
		return
	}
	http.Redirect(w, r, "/owner/revenue", http.StatusSeeOther)
}

// --- Admin console --------------------------------------------------------

func (h *Handler) handleAdminHome(w http.ResponseWriter, r *http.Request) {
	s, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	onboardings, err := h.console.AdminListOnboardings(ctx, s.UserID)
	if err != nil {
		h.serverError(w)
		return
	}
	lessors, err := h.console.AdminListLessors(ctx, s.UserID)
	if err != nil {
		h.serverError(w)
		return
	}
	retirements, err := h.console.AdminListRetirements(ctx, s.UserID)
	if err != nil {
		h.serverError(w)
		return
	}
	h.render(w, http.StatusOK, "admin_home.html", adminHomeView{
		CSRF: s.CSRF, Onboardings: onboardings, Lessors: lessors, Retirements: retirements,
	})
}

// maxConsoleShortenDays mirrors lessor.maxShortenDays (the approval package
// must not import the domain): whole days 0..365 at the BEGIN step. The
// service check (AdminShortenRetirement) is authoritative; this keeps an
// out-of-bounds target from burning a passkey assertion (B3-09 fix round 1).
const maxConsoleShortenDays = 365

// adminActionTarget parses the action-specific form fields for a console
// action and validates them (server-side, before the step-up) so a malformed
// target never burns a passkey assertion.
func adminActionTarget(action string, r *http.Request) (*PendingConsoleAction, error) {
	switch action {
	case ConsoleActionDeny:
		c := strings.TrimSpace(r.PostFormValue("confirmation_id"))
		if c == "" {
			return nil, errors.New("confirmation id required")
		}
		return &PendingConsoleAction{Action: action, Confirmation: c}, nil
	case ConsoleActionSuspend:
		l := strings.TrimSpace(r.PostFormValue("lessor_user_id"))
		if l == "" {
			return nil, errors.New("lessor user id required")
		}
		return &PendingConsoleAction{Action: action, LessorUserID: l}, nil
	case ConsoleActionShorten:
		n := strings.TrimSpace(r.PostFormValue("node_id"))
		days, err := strconv.Atoi(r.PostFormValue("days"))
		if n == "" || err != nil {
			return nil, errors.New("node id and whole days required")
		}
		if days < 0 || days > maxConsoleShortenDays {
			return nil, fmt.Errorf("days must be in 0..%d", maxConsoleShortenDays)
		}
		return &PendingConsoleAction{Action: action, NodeID: n, Days: days}, nil
	case ConsoleActionDispute:
		owner := strings.TrimSpace(r.PostFormValue("owner_id"))
		ref := strings.TrimSpace(r.PostFormValue("ref_id"))
		if owner == "" || ref == "" {
			return nil, errors.New("owner id and ref id required")
		}
		return &PendingConsoleAction{
			Action:         action,
			DisputeOwnerID: owner,
			DisputeNodeID:  strings.TrimSpace(r.PostFormValue("node_id")),
			DisputeRefID:   ref,
			DisputeNote:    strings.TrimSpace(r.PostFormValue("note")),
		}, nil
	case ConsoleActionMaintenance:
		regionID := strings.TrimSpace(r.PostFormValue("region_id"))
		if regionID == "" {
			return nil, errors.New("region id required")
		}
		startsAt, err := time.Parse(time.RFC3339, strings.TrimSpace(r.PostFormValue("starts_at")))
		if err != nil {
			return nil, errors.New("starts_at must be RFC3339 UTC")
		}
		endsAt, err := time.Parse(time.RFC3339, strings.TrimSpace(r.PostFormValue("ends_at")))
		if err != nil {
			return nil, errors.New("ends_at must be RFC3339 UTC")
		}
		startsAt, endsAt = startsAt.UTC(), endsAt.UTC()
		if !endsAt.After(startsAt) {
			return nil, errors.New("ends_at must be after starts_at")
		}
		return &PendingConsoleAction{
			Action:            action,
			MaintenanceRegion: regionID,
			MaintenanceStart:  startsAt,
			MaintenanceEnd:    endsAt,
		}, nil
	default:
		return nil, fmt.Errorf("unknown console action %q", action)
	}
}

func (h *Handler) handleAdminActionBegin(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimSpace(r.PathValue("action"))
	s, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	target, err := adminActionTarget(action, r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	assertion, sd, err := h.svc.StartAssertion(r.Context(), s.UserID)
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.Ceremony = &Ceremony{
		Kind:     CeremonyConsoleAction,
		UserID:   s.UserID,
		WebAuthn: sd,
		Console:  target,
	}
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

func (h *Handler) handleAdminActionFinish(w http.ResponseWriter, r *http.Request) {
	action := strings.TrimSpace(r.PathValue("action"))
	// The role is re-checked at finish (fail closed, SI-40): a step-up
	// begun before the admin role was revoked does not run.
	s, ok := h.requireAdmin(w, r)
	if !ok {
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	// The ceremony must be a console_action for THIS admin and THIS action —
	// the finish step re-validates so a client cannot swap the target or
	// replay another admin's step-up.
	if s.UserID == "" || s.Ceremony == nil || s.Ceremony.Kind != CeremonyConsoleAction ||
		s.Ceremony.WebAuthn == nil || s.Ceremony.UserID != s.UserID ||
		s.Ceremony.Console == nil || s.Ceremony.Console.Action != action {
		writeJSONError(w, http.StatusBadRequest, "no console action in progress")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := h.svc.FinishAssertion(r.Context(), s.UserID, *s.Ceremony.WebAuthn, r); err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	ta := s.Ceremony.Console
	err := h.runConsoleAction(r, s.UserID, ta)
	s.Ceremony = nil
	if err != nil {
		_ = h.saveSession(w, s)
		status := consoleStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "action": ta.Action})
}

// runConsoleAction dispatches a validated console action to the domain with
// the acting admin as the principal.
func (h *Handler) runConsoleAction(r *http.Request, adminID string, ta *PendingConsoleAction) error {
	ctx := r.Context()
	switch ta.Action {
	case ConsoleActionDeny:
		return h.console.AdminDenyOnboarding(ctx, adminID, ta.Confirmation)
	case ConsoleActionSuspend:
		return h.console.AdminSuspendLessor(ctx, adminID, ta.LessorUserID)
	case ConsoleActionShorten:
		_, err := h.console.AdminShortenRetirement(ctx, adminID, ta.NodeID, ta.Days)
		return err
	case ConsoleActionDispute:
		return h.console.AdminRecordDispute(ctx, adminID, ConsoleDisputeInput{
			OwnerID: ta.DisputeOwnerID, NodeID: ta.DisputeNodeID,
			RefID: ta.DisputeRefID, Note: ta.DisputeNote,
		})
	case ConsoleActionMaintenance:
		return h.console.AdminScheduleMaintenance(ctx, adminID, ta.MaintenanceRegion, ta.MaintenanceStart, ta.MaintenanceEnd)
	default:
		return fmt.Errorf("unknown console action %q", ta.Action)
	}
}

// parseConsoleDeclare parses and validates the owner calendar form into a
// ConsoleDeclareInput. Time fields are RFC3339 UTC for ad-hoc windows.
func parseConsoleDeclare(r *http.Request) (ConsoleDeclareInput, error) {
	in := ConsoleDeclareInput{
		NodeID:     strings.TrimSpace(r.PostFormValue("node_id")),
		Kind:       strings.TrimSpace(r.PostFormValue("kind")),
		StartLocal: strings.TrimSpace(r.PostFormValue("start_local")),
		EndLocal:   strings.TrimSpace(r.PostFormValue("end_local")),
	}
	if in.NodeID == "" || in.Kind == "" {
		return in, errors.New("node id and kind are required")
	}
	switch in.Kind {
	case "weekly":
		wd, err := strconv.Atoi(r.PostFormValue("weekday"))
		if err != nil || wd < 0 || wd > 6 {
			return in, errors.New("weekday must be 0..6")
		}
		if in.StartLocal == "" || in.EndLocal == "" {
			return in, errors.New("weekly windows need start and end local times")
		}
		in.Weekday = &wd
	case "self_use", "sold":
		start, err := time.Parse(time.RFC3339, r.PostFormValue("starts_at"))
		if err != nil {
			return in, errors.New("starts_at must be RFC3339 UTC")
		}
		end, err := time.Parse(time.RFC3339, r.PostFormValue("ends_at"))
		if err != nil {
			return in, errors.New("ends_at must be RFC3339 UTC")
		}
		in.StartsAt, in.EndsAt = start.UTC(), end.UTC()
	default:
		return in, fmt.Errorf("kind must be weekly, self_use or sold")
	}
	return in, nil
}

// newConsoleID generates a 'co_…' server-issued console id: 16 random
// bytes (crypto/rand), standard base32, no padding. Console ids need
// uniqueness only — no ordering, no timestamp prefix. Used for the
// per-rendered-form payout idempotency key (a re-posted form replays the
// recorded payout; a fresh render issues a fresh key).
func newConsoleID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("approval: console id: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	return "co_" + enc, nil
}
