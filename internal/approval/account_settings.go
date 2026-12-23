package approval

// Customer account console C4-02: Settings agents and the fresh-passkey
// change-limits step-up (docs/CUSTOMER-CONSOLE-BUILD.md §4.6/§6.2/§7 C4-02).
//
// The generic /account/action/{action}/begin|finish routes carry a validated
// PendingAccountAction in the signed session ceremony. Finish runs only the
// values from that ceremony (never form values sent with finish) and re-checks
// the expected state atomically in the backend store.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/policy"
)

// AccountAgentLimits is the current owner-editable policy state for one agent.
type AccountAgentLimits struct {
	Currency               string
	SpendPerMonthMax       string
	SpendPerLeaseMax       string
	UsagePerLeasePerDayMax string
	MaxConcurrentLeases    int
	RenewalMode            string
	MaxCostPerRenewal      string
	PolicyVersion          int
}

// AccountRunningLease is one still-running rental shown on Settings (C4-03).
type AccountRunningLease struct {
	ID          string
	Model       string
	State       string
	PeriodStart time.Time
	PeriodEnd   time.Time
}

// AccountAgent is one owned agent shown in Settings.
type AccountAgent struct {
	ID             string
	WalletID       string
	Region         string
	DisplayName    string
	KeyFingerprint string
	Status         string
	CreatedAt      time.Time
	RevokedAt      time.Time
	MonthlySpent   string
	HasPolicy      bool
	Limits         AccountAgentLimits
	RunningLeases  []AccountRunningLease
}

// AccountLimitsInput is the owner's direct limits change (values from the
// validated session ceremony).
type AccountLimitsInput struct {
	AgentID                string
	SpendPerMonthMax       string
	SpendPerLeaseMax       string
	UsagePerLeasePerDayMax string
	MaxConcurrentLeases    int
	RenewalMode            string
	ExpectedVersion        int
}

type accountRunningLeaseView struct {
	ID             string
	Model          string
	State          string
	StateText      string
	Ends           string
	Summary        string
	AgentName      string
	AgentUntrusted bool
}

type accountAgentView struct {
	ID                string
	Name              string
	KeyFingerprint    string
	Created           string
	Status            string
	StatusText        string
	HasPolicy         bool
	CanChange         bool
	CanDisconnect     bool
	Limits            AccountAgentLimits
	MonthlySpent      string
	MonthlyLimitText  string
	BarWidth          int
	BarAria           string
	RenewalModeLabel  string
	MaxCostPerRenewal string
	RunningLeases     []accountRunningLeaseView
}

type accountPasskeyView struct {
	Index     int
	ID        string
	Added     string
	CanRemove bool
}

type accountActionPreview struct {
	Action             string              `json:"action"`
	Title              string              `json:"title"`
	AgentName          string              `json:"agentName,omitempty"`
	AgentNameUntrusted bool                `json:"agentNameUntrusted,omitempty"`
	Currency           string              `json:"currency,omitempty"`
	Rows               []accountPreviewRow `json:"rows"`
	Bullets            []string            `json:"bullets,omitempty"`
	Note               string              `json:"note,omitempty"`
}

type accountPreviewRow struct {
	Label string `json:"label"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

type accountActionBeginResponse struct {
	*protocol.CredentialAssertion
	Preview accountActionPreview `json:"preview"`
}

func renewalModeLabel(mode string) string {
	switch mode {
	case policy.RenewalOff:
		return "Off"
	case policy.RenewalAsk:
		return "Ask me first"
	case policy.RenewalAuto:
		return "Automatic within limits"
	default:
		return mode
	}
}

func statusLabel(status string) string {
	switch status {
	case "active":
		return "Active"
	case "frozen":
		return "Frozen"
	case "revoked":
		return "Revoked"
	default:
		return status
	}
}

func leaseStateLabel(state string) string {
	switch state {
	case "active":
		return "Active"
	case "provisioning":
		return "Provisioning"
	case "expiring":
		return "Expiring"
	case "terminating":
		return "Terminating"
	case "suspended":
		return "Suspended"
	case "signed":
		return "Signed"
	default:
		return state
	}
}

func buildRunningLeaseViews(leases []AccountRunningLease, agentName string) []accountRunningLeaseView {
	out := make([]accountRunningLeaseView, 0, len(leases))
	for _, l := range leases {
		v := accountRunningLeaseView{
			ID: l.ID, Model: l.Model, State: l.State, StateText: leaseStateLabel(l.State),
			AgentName: agentName, AgentUntrusted: true,
		}
		if !l.PeriodEnd.IsZero() {
			v.Ends = l.PeriodEnd.UTC().Format("2006-01-02 15:04 UTC")
		}
		model := l.Model
		if model == "" {
			model = "Rental"
		}
		v.Summary = "Rental " + l.ID + " — " + model + " — " + v.StateText
		if v.Ends != "" {
			v.Summary += " — ends " + v.Ends
		}
		out = append(out, v)
	}
	return out
}

func buildAccountAgentViews(agents []AccountAgent) ([]accountAgentView, []accountAgentView) {
	active := make([]accountAgentView, 0, len(agents))
	revoked := make([]accountAgentView, 0)
	for _, a := range agents {
		view := accountAgentView{
			ID: a.ID, Name: a.DisplayName, KeyFingerprint: a.KeyFingerprint,
			Status: a.Status, StatusText: statusLabel(a.Status), Limits: a.Limits,
			HasPolicy: a.HasPolicy, MonthlySpent: a.MonthlySpent,
			CanChange:        a.Status == "active" && a.HasPolicy,
			CanDisconnect:    a.Status != "revoked",
			RenewalModeLabel: renewalModeLabel(a.Limits.RenewalMode),
		}
		view.RunningLeases = buildRunningLeaseViews(a.RunningLeases, a.DisplayName)
		if !a.CreatedAt.IsZero() {
			view.Created = a.CreatedAt.UTC().Format("2006-01-02")
		}
		if view.MonthlySpent == "" {
			view.MonthlySpent = "0.00"
		}
		view.MonthlyLimitText = a.Limits.SpendPerMonthMax + " " + a.Limits.Currency
		if a.Limits.RenewalMode == policy.RenewalAuto {
			view.MaxCostPerRenewal = a.Limits.MaxCostPerRenewal + " " + a.Limits.Currency
		}
		spent := parseDecimalAmount(view.MonthlySpent)
		limit := parseDecimalAmount(a.Limits.SpendPerMonthMax)
		view.BarAria = "Spent this month " + view.MonthlySpent + " of " + view.MonthlyLimitText
		if limit.IsPositive() && spent.IsPositive() {
			ratio := spent.Div(limit)
			if ratio.GreaterThan(decimal.NewFromInt(1)) {
				ratio = decimal.NewFromInt(1)
			}
			view.BarWidth = int(ratio.Mul(decimal.NewFromInt(180)).IntPart())
			if view.BarWidth < 2 {
				view.BarWidth = 2
			}
		}
		if a.Status == "revoked" {
			revoked = append(revoked, view)
		} else {
			active = append(active, view)
		}
	}
	return active, revoked
}

func formFirst(r *http.Request, names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(r.PostFormValue(n)); v != "" {
			return v
		}
	}
	return ""
}

func buildLimitsPreview(cur AccountAgentLimits, agentName string, pending *PendingAccountAction) accountActionPreview {
	row := func(label, old, new string) accountPreviewRow {
		return accountPreviewRow{Label: label, Old: old, New: new}
	}
	currency := cur.Currency
	rows := []accountPreviewRow{
		row("Monthly limit", cur.SpendPerMonthMax+" "+currency, pending.SpendPerMonthMax+" "+currency),
		row("One rental", cur.SpendPerLeaseMax+" "+currency, pending.SpendPerLeaseMax+" "+currency),
		row("Token usage per day", cur.UsagePerLeasePerDayMax+" "+currency, pending.UsagePerLeasePerDayMax+" "+currency),
		row("Rentals at once", strconv.Itoa(cur.MaxConcurrentLeases), strconv.Itoa(pending.MaxConcurrentLeases)),
		row("Renewal", renewalModeLabel(cur.RenewalMode), renewalModeLabel(pending.RenewalMode)),
	}
	return accountActionPreview{
		Action: AccountActionLimits, Title: "Change limits",
		AgentName: agentName, AgentNameUntrusted: true, Currency: currency,
		Rows: rows,
		Note: "Everything else in the policy (top-up, notifications, confirmations and renewal details) stays the same. New limits apply to new spending. Rentals that are already running continue to their end date.",
	}
}

func (h *Handler) accountPasskeyViews(ctx context.Context, userID string) ([]accountPasskeyView, int, error) {
	passkeys, err := h.svc.ListPasskeys(ctx, userID)
	if err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			passkeys = nil
		} else {
			return nil, 0, err
		}
	}
	unused, _, err := h.svc.RecoveryCodeState(ctx, userID)
	if err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			unused = 0
		} else {
			return nil, 0, err
		}
	}
	out := make([]accountPasskeyView, 0, len(passkeys))
	for i, pk := range passkeys {
		added := ""
		if !pk.CreatedAt.IsZero() {
			added = pk.CreatedAt.UTC().Format("2006-01-02")
		}
		out = append(out, accountPasskeyView{
			Index: i + 1, ID: base64.RawURLEncoding.EncodeToString(pk.ID),
			Added: added, CanRemove: len(passkeys) > 1,
		})
	}
	return out, unused, nil
}

func decodePasskeyID(raw string) ([]byte, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding} {
		if b, err := enc.DecodeString(raw); err == nil && len(b) > 0 {
			return b, true
		}
	}
	return nil, false
}

func accountActionErrorMessage(action string, err error, status int) string {
	switch {
	case status == http.StatusNotFound && action == AccountActionPasskeyRemove:
		return "That passkey was not found."
	case status == http.StatusConflict && action == AccountActionPasskeyRemove:
		return "The last passkey cannot be removed."
	case status == http.StatusConflict && action == AccountActionRecoveryCodes:
		return "The recovery codes changed. Reload the page and try again."
	case status == http.StatusNotFound && action == AccountActionDisconnect:
		return "That agent was not found."
	default:
		return accountActionErrorPublic(status)
	}
}

func mapAccountPasskeyError(err error) error {
	switch {
	case errors.Is(err, ErrPasskeyNotFound), errors.Is(err, auth.ErrNotFound):
		return ErrConsoleNotFound
	case errors.Is(err, ErrLastPasskey), errors.Is(err, ErrRecoveryCodesChanged):
		return ErrConsoleConflict
	case errors.Is(err, ErrInvalidInput):
		return ErrConsoleInvalid
	default:
		return err
	}
}

func buildDisconnectPreview(a AccountAgent) accountActionPreview {
	bullets := []string{
		"Disconnecting stops the agent's sign-in and tokens. It does not end a rental and the charges of a running rental continue.",
	}
	if len(a.RunningLeases) == 0 {
		bullets = append(bullets, "Running rentals: none.")
	} else {
		bullets = append(bullets, "Running rentals that continue:")
		for _, l := range buildRunningLeaseViews(a.RunningLeases, a.DisplayName) {
			bullets = append(bullets, l.Summary)
		}
	}
	return accountActionPreview{
		Action: AccountActionDisconnect, Title: "Disconnect agent",
		AgentName: a.DisplayName, AgentNameUntrusted: true, Bullets: bullets,
	}
}

func accountActionErrorPublic(status int) string {
	switch status {
	case http.StatusNotFound:
		return "That agent was not found."
	case http.StatusConflict:
		return "That change conflicts with the current settings. Reload the page and try again."
	case http.StatusBadRequest:
		return "That request could not be processed."
	case http.StatusUnauthorized:
		return "passkey verification failed"
	default:
		return "internal error"
	}
}

func parseAccountInt(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, fmt.Errorf("missing value")
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, err
	}
	return v, nil
}

// handleAccountActionBegin serves POST /account/action/{action}/begin.
func (h *Handler) handleAccountActionBegin(w http.ResponseWriter, r *http.Request) {
	s, ok := h.accountSignedIn(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid form")
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	action := strings.TrimSpace(r.PathValue("action"))
	switch action {
	case AccountActionLimits:
		agentID := formFirst(r, "agent_id")
		if agentID == "" {
			writeJSONError(w, http.StatusBadRequest, "agent id required")
			return
		}
		cur, err := h.account.AccountAgentLimits(r.Context(), s.UserID, agentID)
		if err != nil {
			status := accountRouteStatus(err)
			if status == http.StatusInternalServerError {
				writeJSONError(w, status, "internal error")
				return
			}
			writeJSONError(w, status, accountActionErrorMessage(action, err, status))
			return
		}
		// Fail closed at begin for a frozen/revoked agent (the store re-checks
		// active status at finish as well); the Settings form is only shown
		// for active agents anyway.
		agentName := ""
		agents, aerr := h.account.AccountAgents(r.Context(), s.UserID)
		if aerr != nil {
			status := accountRouteStatus(aerr)
			if status == http.StatusInternalServerError {
				writeJSONError(w, status, "internal error")
				return
			}
			writeJSONError(w, status, accountActionErrorMessage(action, aerr, status))
			return
		}
		found := false
		for _, a := range agents {
			if a.ID == agentID {
				found = true
				if a.Status != "active" {
					writeJSONError(w, http.StatusConflict, "This agent is not active. Limits can be changed when it is active.")
					return
				}
				agentName = a.DisplayName
				break
			}
		}
		if !found {
			writeJSONError(w, http.StatusNotFound, accountActionErrorPublic(http.StatusNotFound))
			return
		}
		maxConcurrent, err := parseAccountInt(formFirst(r, "max_concurrent_leases", "rentals_at_once"))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "rentals at once must be a whole number")
			return
		}
		norm, err := policy.NormalizeOwnerLimits(cur.Currency, policy.OwnerLimitsInput{
			SpendPerMonthMax:       formFirst(r, "spend_per_month_max", "monthly_limit"),
			SpendPerLeaseMax:       formFirst(r, "spend_per_lease_max", "one_rental_limit", "per_lease_max"),
			UsagePerLeasePerDayMax: formFirst(r, "usage_per_lease_per_day_max", "usage_per_day_max", "daily_token_limit"),
			MaxConcurrentLeases:    maxConcurrent,
			RenewalMode:            formFirst(r, "renewal_mode", "renewal"),
		})
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "Enter non-negative amounts in "+cur.Currency+" and a valid renewal choice.")
			return
		}
		pending := &PendingAccountAction{
			Action:                 AccountActionLimits,
			AgentID:                agentID,
			ExpectedVersion:        cur.PolicyVersion,
			SpendPerMonthMax:       norm.SpendPerMonthMax,
			SpendPerLeaseMax:       norm.SpendPerLeaseMax,
			UsagePerLeasePerDayMax: norm.UsagePerLeasePerDayMax,
			MaxConcurrentLeases:    norm.MaxConcurrentLeases,
			RenewalMode:            norm.RenewalMode,
		}
		assertion, sd, err := h.svc.StartAssertion(r.Context(), s.UserID)
		if err != nil {
			status := approvalErrorStatus(err)
			writeJSONError(w, status, publicErrorMessage(status, err))
			return
		}
		s.Ceremony = &Ceremony{
			Kind: CeremonyAccountAction, UserID: s.UserID, WebAuthn: sd, Account: pending,
		}
		if err := h.saveSession(w, s); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, accountActionBeginResponse{
			CredentialAssertion: assertion,
			Preview:             buildLimitsPreview(cur, agentName, pending),
		})
	case AccountActionDisconnect:
		agentID := formFirst(r, "agent_id")
		if agentID == "" {
			writeJSONError(w, http.StatusBadRequest, "agent id required")
			return
		}
		agents, err := h.account.AccountAgents(r.Context(), s.UserID)
		if err != nil {
			status := accountRouteStatus(err)
			writeJSONError(w, status, accountActionErrorPublic(status))
			return
		}
		var target *AccountAgent
		for i := range agents {
			if agents[i].ID == agentID {
				target = &agents[i]
				break
			}
		}
		if target == nil {
			writeJSONError(w, http.StatusNotFound, accountActionErrorPublic(http.StatusNotFound))
			return
		}
		pending := &PendingAccountAction{Action: AccountActionDisconnect, AgentID: agentID}
		assertion, sd, err := h.svc.StartAssertion(r.Context(), s.UserID)
		if err != nil {
			status := approvalErrorStatus(err)
			writeJSONError(w, status, publicErrorMessage(status, err))
			return
		}
		s.Ceremony = &Ceremony{
			Kind: CeremonyAccountAction, UserID: s.UserID, WebAuthn: sd, Account: pending,
		}
		if err := h.saveSession(w, s); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, accountActionBeginResponse{
			CredentialAssertion: assertion,
			Preview:             buildDisconnectPreview(*target),
		})
	case AccountActionPasskeyRemove:
		rawID := formFirst(r, "passkey_id")
		passkeyID, ok := decodePasskeyID(rawID)
		if !ok {
			writeJSONError(w, http.StatusBadRequest, "passkey id required")
			return
		}
		passkeys, err := h.svc.ListPasskeys(r.Context(), s.UserID)
		if err != nil {
			status := accountRouteStatus(mapAccountPasskeyError(err))
			writeJSONError(w, status, accountActionErrorMessage(action, err, status))
			return
		}
		targetIdx := -1
		for i, pk := range passkeys {
			if bytes.Equal(pk.ID, passkeyID) {
				targetIdx = i
				break
			}
		}
		if targetIdx < 0 {
			writeJSONError(w, http.StatusNotFound, "That passkey was not found.")
			return
		}
		if len(passkeys) <= 1 {
			writeJSONError(w, http.StatusConflict, "The last passkey cannot be removed.")
			return
		}
		added := ""
		if !passkeys[targetIdx].CreatedAt.IsZero() {
			added = passkeys[targetIdx].CreatedAt.UTC().Format("2006-01-02")
		}
		pending := &PendingAccountAction{
			Action: AccountActionPasskeyRemove, PasskeyID: base64.RawURLEncoding.EncodeToString(passkeyID),
		}
		assertion, sd, err := h.svc.StartAssertion(r.Context(), s.UserID)
		if err != nil {
			status := approvalErrorStatus(err)
			writeJSONError(w, status, publicErrorMessage(status, err))
			return
		}
		s.Ceremony = &Ceremony{
			Kind: CeremonyAccountAction, UserID: s.UserID, WebAuthn: sd, Account: pending,
		}
		if err := h.saveSession(w, s); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "internal error")
			return
		}
		bullets := []string{}
		if added != "" {
			bullets = append(bullets, "Passkey added "+added+" will be removed.")
		} else {
			bullets = append(bullets, "This passkey will be removed.")
		}
		bullets = append(bullets, "You can still sign in with your other passkey(s).")
		writeJSON(w, http.StatusOK, accountActionBeginResponse{
			CredentialAssertion: assertion,
			Preview: accountActionPreview{
				Action: AccountActionPasskeyRemove, Title: "Remove passkey", Bullets: bullets,
			},
		})
	case AccountActionPasskeyAdd:
		pending := &PendingAccountAction{Action: AccountActionPasskeyAdd}
		assertion, sd, err := h.svc.StartAssertion(r.Context(), s.UserID)
		if err != nil {
			status := approvalErrorStatus(err)
			writeJSONError(w, status, publicErrorMessage(status, err))
			return
		}
		s.Ceremony = &Ceremony{
			Kind: CeremonyAccountAction, UserID: s.UserID, WebAuthn: sd, Account: pending,
		}
		if err := h.saveSession(w, s); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, accountActionBeginResponse{
			CredentialAssertion: assertion,
			Preview: accountActionPreview{
				Action: AccountActionPasskeyAdd, Title: "Add a passkey",
				Bullets: []string{
					"Confirm with your current passkey, then register the new passkey on this device.",
					"The new passkey is added to this account; your existing passkeys stay until you remove them.",
				},
			},
		})
	case AccountActionRecoveryCodes:
		unused, highest, err := h.svc.RecoveryCodeState(r.Context(), s.UserID)
		if err != nil {
			status := accountRouteStatus(mapAccountPasskeyError(err))
			writeJSONError(w, status, accountActionErrorMessage(action, err, status))
			return
		}
		pending := &PendingAccountAction{
			Action: AccountActionRecoveryCodes, RecoveryHighestID: highest,
		}
		assertion, sd, err := h.svc.StartAssertion(r.Context(), s.UserID)
		if err != nil {
			status := approvalErrorStatus(err)
			writeJSONError(w, status, publicErrorMessage(status, err))
			return
		}
		s.Ceremony = &Ceremony{
			Kind: CeremonyAccountAction, UserID: s.UserID, WebAuthn: sd, Account: pending,
		}
		if err := h.saveSession(w, s); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, accountActionBeginResponse{
			CredentialAssertion: assertion,
			Preview: accountActionPreview{
				Action: AccountActionRecoveryCodes, Title: "Create new recovery codes",
				Rows: []accountPreviewRow{{
					Label: "Unused recovery codes", Old: strconv.Itoa(unused),
					New: strconv.Itoa(RecoveryCodeCount),
				}},
				Note: "New codes replace every unused old code and are shown once after you confirm with your passkey. They are never shown again on a later page.",
			},
		})
	default:
		writeJSONError(w, http.StatusBadRequest, "unknown account action")
	}
}

// handleAccountActionFinish serves POST /account/action/{action}/finish.
func (h *Handler) handleAccountActionFinish(w http.ResponseWriter, r *http.Request) {
	s, ok := h.accountSignedIn(w, r)
	if !ok {
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	action := strings.TrimSpace(r.PathValue("action"))
	// passkey_add step 2: registration ceremony of its own for the same user.
	if action == AccountActionPasskeyAdd && s.UserID != "" && s.Ceremony != nil &&
		s.Ceremony.Kind == CeremonyAccountPasskeyAdd && s.Ceremony.WebAuthn != nil &&
		s.Ceremony.UserID == s.UserID {
		exp := s.Ceremony.PasskeyAddExpiresAt
		if exp.IsZero() {
			exp = s.Ceremony.WebAuthn.Expires
		}
		if !exp.IsZero() && !h.svc.Now().Before(exp) {
			writeJSONError(w, http.StatusBadRequest, "passkey registration expired")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if _, err := h.svc.FinishAdditionalPasskeyRegistration(r.Context(), s.UserID, *s.Ceremony.WebAuthn, r); err != nil {
			status := approvalErrorStatus(err)
			writeJSONError(w, status, publicErrorMessage(status, err))
			return
		}
		s.Ceremony = nil
		if err := h.saveSession(w, s); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "ok", "action": action, "next": "/account/settings",
		})
		return
	}
	if s.UserID == "" || s.Ceremony == nil || s.Ceremony.Kind != CeremonyAccountAction ||
		s.Ceremony.WebAuthn == nil || s.Ceremony.UserID != s.UserID ||
		s.Ceremony.Account == nil || s.Ceremony.Account.Action != action {
		writeJSONError(w, http.StatusBadRequest, "no account action in progress")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := h.svc.FinishAssertion(r.Context(), s.UserID, *s.Ceremony.WebAuthn, r); err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	pending := s.Ceremony.Account
	if pending.Action == AccountActionPasskeyAdd {
		creation, sd, err := h.svc.StartAdditionalPasskeyRegistration(r.Context(), s.UserID)
		if err != nil {
			s.Ceremony = nil
			_ = h.saveSession(w, s)
			status := approvalErrorStatus(err)
			writeJSONError(w, status, publicErrorMessage(status, err))
			return
		}
		s.Ceremony = &Ceremony{
			Kind: CeremonyAccountPasskeyAdd, UserID: s.UserID, WebAuthn: sd,
			PasskeyAddExpiresAt: h.svc.Now().Add(5 * time.Minute),
		}
		if err := h.saveSession(w, s); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "passkey_registration", "creation": creation,
		})
		return
	}
	// The ceremony is single-use from this response on; the backend re-checks
	// its expected state inside the write transaction so a replayed old cookie
	// cannot apply the change twice.
	s.Ceremony = nil
	extra, err := h.runAccountAction(r, s.UserID, pending)
	if err != nil {
		_ = h.saveSession(w, s)
		status := accountRouteStatus(err)
		if status == http.StatusInternalServerError {
			writeJSONError(w, status, "internal error")
			return
		}
		writeJSONError(w, status, accountActionErrorMessage(action, err, status))
		return
	}
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	resp := map[string]any{
		"status": "ok", "action": action, "next": "/account/settings",
	}
	for k, v := range extra {
		resp[k] = v
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *Handler) runAccountAction(r *http.Request, userID string, pending *PendingAccountAction) (map[string]any, error) {
	ctx := r.Context()
	switch pending.Action {
	case AccountActionLimits:
		_, err := h.account.AccountSetLimits(ctx, userID, pending.AgentID, AccountLimitsInput{
			AgentID:                pending.AgentID,
			SpendPerMonthMax:       pending.SpendPerMonthMax,
			SpendPerLeaseMax:       pending.SpendPerLeaseMax,
			UsagePerLeasePerDayMax: pending.UsagePerLeasePerDayMax,
			MaxConcurrentLeases:    pending.MaxConcurrentLeases,
			RenewalMode:            pending.RenewalMode,
			ExpectedVersion:        pending.ExpectedVersion,
		})
		return nil, err
	case AccountActionDisconnect:
		return nil, h.account.AccountDisconnectAgent(ctx, userID, pending.AgentID)
	case AccountActionPasskeyRemove:
		passkeyID, ok := decodePasskeyID(pending.PasskeyID)
		if !ok {
			return nil, ErrConsoleInvalid
		}
		if err := h.svc.RemovePasskey(ctx, userID, passkeyID); err != nil {
			return nil, mapAccountPasskeyError(err)
		}
		return nil, nil
	case AccountActionRecoveryCodes:
		codes, err := h.svc.RotateRecoveryCodes(ctx, userID, pending.RecoveryHighestID)
		if err != nil {
			return nil, mapAccountPasskeyError(err)
		}
		return map[string]any{"recovery_codes": codes}, nil
	default:
		return nil, errors.New("approval: unknown account action")
	}
}
