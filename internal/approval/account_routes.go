package approval

// Customer account console C4-01: Settings provider choice per signed
// contract (docs/CUSTOMER-CONSOLE-BUILD.md §4.6/§7 C4-01).
//
// Saving a provider choice or locking/unlocking it needs only the signed-in
// session and CSRF (no fresh passkey check). Every read/write is scoped to
// the session user's own contracts by the AccountData implementation; an
// unknown or other-user contract is the same 404. The view types carry no
// owner_id, deployment id, node id or prober identity.

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// AccountRouteOffer is one fixed-provider option for a signed contract.
type AccountRouteOffer struct {
	OfferID   string
	Name      string
	Untrusted bool
}

// AccountRoutePreference is the saved provider choice shown on Settings.
type AccountRoutePreference struct {
	Mode           string
	OfferID        string
	OfferName      string
	OfferUntrusted bool
	Fallback       string
	RequestType    string
	OwnerLocked    bool
	Version        int
	SetByKind      string
}

// AccountRouteChange is one server-written route-change reason.
type AccountRouteChange struct {
	ID              int64
	At              time.Time
	Kind            string
	ActorKind       string
	ActorName       string
	Reason          string
	ReasonUntrusted bool
}

// AccountRouteContract is one signed flow/plan contract with its provider
// choice, fixed-provider options and last route changes.
type AccountRouteContract struct {
	ID         string
	Kind       string
	Model      string
	RecipeID   string
	Quant      string
	Region     string
	Currency   string
	Offers     []AccountRouteOffer
	Preference AccountRoutePreference
	Changes    []AccountRouteChange
}

// AccountRoutesData is the Settings provider-choice read model.
type AccountRoutesData struct {
	Contracts []AccountRouteContract
}

// AccountRouteChoiceInput is the owner form input for best/fixed provider.
type AccountRouteChoiceInput struct {
	ContractID      string
	Mode            string
	OfferID         string
	Fallback        string
	RequestType     string
	ExpectedVersion int
}

// AccountRouteLockInput is the owner form input for lock/unlock.
type AccountRouteLockInput struct {
	ContractID      string
	Locked          bool
	ExpectedVersion int
}

type accountSettingsView struct {
	CSRF                string
	Active              string
	Wallets             []AccountWallet
	HasWallets          bool
	Agents              []accountAgentView
	RevokedAgents       []accountAgentView
	HasAgents           bool
	RunningLeases       []accountRunningLeaseView
	Passkeys            []accountPasskeyView
	UnusedRecoveryCodes int
	Routes              []accountRouteContractView
	Error               string
}

type accountRouteContractView struct {
	ID          string
	KindLabel   string
	Model       string
	RecipeID    string
	Quant       string
	Region      string
	Currency    string
	Offers      []AccountRouteOffer
	Preference  AccountRoutePreference
	HasChoice   bool
	Locked      bool
	LockValue   string
	LockAction  string
	RequestType string
	Fallback    string
	OfferName   string
	Changes     []accountRouteChangeView
	HasChanges  bool
}

type accountRouteChangeView struct {
	Time            string
	Who             string
	WhoUntrusted    bool
	Reason          string
	ReasonUntrusted bool
}

func (h *Handler) accountSettingsView(r *http.Request, s *Session, errorText string) (accountSettingsView, error) {
	wallets, err := h.account.AccountWallets(r.Context(), s.UserID)
	if err != nil {
		return accountSettingsView{}, err
	}
	routes, err := h.account.AccountRoutes(r.Context(), s.UserID)
	if err != nil {
		return accountSettingsView{}, err
	}
	agents, err := h.account.AccountAgents(r.Context(), s.UserID)
	if err != nil {
		return accountSettingsView{}, err
	}
	view := accountSettingsView{
		CSRF: s.CSRF, Active: "settings", Wallets: wallets,
		HasWallets: len(wallets) > 0, Error: errorText,
	}
	view.Agents, view.RevokedAgents = buildAccountAgentViews(agents)
	view.HasAgents = len(view.Agents) > 0 || len(view.RevokedAgents) > 0
	for _, a := range agents {
		view.RunningLeases = append(view.RunningLeases, buildRunningLeaseViews(a.RunningLeases, a.DisplayName)...)
	}
	passkeys, unusedCodes, err := h.accountPasskeyViews(r.Context(), s.UserID)
	if err != nil {
		return accountSettingsView{}, err
	}
	view.Passkeys = passkeys
	view.UnusedRecoveryCodes = unusedCodes
	for _, c := range routes.Contracts {
		view.Routes = append(view.Routes, buildAccountRouteView(c))
	}
	return view, nil
}

func buildAccountRouteView(c AccountRouteContract) accountRouteContractView {
	p := c.Preference
	hasChoice := p.Mode == "pinned" || p.Mode == "auto"
	locked := p.OwnerLocked
	lockValue := "1"
	lockAction := "Lock this choice"
	if locked {
		lockValue = "0"
		lockAction = "Unlock this choice"
	}
	reqType := strings.TrimSpace(p.RequestType)
	if reqType == "" {
		reqType = "chat"
	}
	fallback := strings.TrimSpace(p.Fallback)
	if fallback == "" {
		fallback = "next_best"
	}
	kindLabel := c.Kind
	switch c.Kind {
	case "flow":
		kindLabel = "Flow contract"
	case "plan":
		kindLabel = "Plan contract"
	}
	offerName := strings.TrimSpace(p.OfferName)
	if p.Mode == "pinned" && offerName == "" {
		offerName = "the selected provider"
	}
	v := accountRouteContractView{
		ID: c.ID, KindLabel: kindLabel, Model: c.Model, RecipeID: c.RecipeID,
		Quant: c.Quant, Region: c.Region, Currency: c.Currency,
		Offers: c.Offers, Preference: p, HasChoice: hasChoice, Locked: locked,
		LockValue: lockValue, LockAction: lockAction, RequestType: reqType,
		Fallback: fallback, OfferName: offerName,
	}
	changes := c.Changes
	if len(changes) > 5 {
		changes = changes[:5]
	}
	for _, ch := range changes {
		who := strings.TrimSpace(ch.ActorName)
		untrusted := false
		switch ch.ActorKind {
		case "user":
			who = "You"
		case "system":
			who = "System"
		default:
			untrusted = true
			if who == "" {
				who = "Agent"
			}
		}
		at := ""
		if !ch.At.IsZero() {
			at = ch.At.UTC().Format("2006-01-02 15:04 UTC")
		}
		v.Changes = append(v.Changes, accountRouteChangeView{
			Time: at, Who: who, WhoUntrusted: untrusted,
			Reason: ch.Reason, ReasonUntrusted: ch.ReasonUntrusted,
		})
	}
	v.HasChanges = len(v.Changes) > 0
	return v
}

func accountRouteStatus(err error) int {
	switch {
	case errors.Is(err, ErrConsoleNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrConsoleConflict):
		return http.StatusConflict
	case errors.Is(err, ErrConsoleInvalid):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

func (h *Handler) accountSettingsLoadError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrConsoleNotFound):
		h.render(w, http.StatusNotFound, "link_message.html", messageView{Title: "Not found", Message: "Not found."})
	case errors.Is(err, ErrConsoleInvalid):
		h.render(w, http.StatusBadRequest, "link_message.html", messageView{Title: "Invalid", Message: "That request could not be processed."})
	default:
		h.serverError(w)
	}
}

func (h *Handler) renderAccountSettingsError(w http.ResponseWriter, r *http.Request, s *Session, status int) {
	message := "Something went wrong. Please try again."
	switch status {
	case http.StatusNotFound:
		message = "That contract was not found."
	case http.StatusConflict:
		message = "That change conflicts with the current saved choice. Reload the page and try again."
	case http.StatusBadRequest:
		message = "That request could not be processed."
	}
	view, err := h.accountSettingsView(r, s, message)
	if err != nil {
		h.accountSettingsLoadError(w, err)
		return
	}
	h.render(w, status, "account_settings.html", view)
}

func (h *Handler) handleAccountSettings(w http.ResponseWriter, r *http.Request) {
	s, ok := h.accountSignedIn(w, r)
	if !ok {
		return
	}
	view, err := h.accountSettingsView(r, s, "")
	if err != nil {
		h.accountSettingsLoadError(w, err)
		return
	}
	h.render(w, http.StatusOK, "account_settings.html", view)
}

func parseAccountVersion(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, true
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

// handleAccountRouteChoice serves POST /account/routes/choice (best provider
// or one fixed provider). No passkey step-up: session + CSRF are enough.
func (h *Handler) handleAccountRouteChoice(w http.ResponseWriter, r *http.Request) {
	s, ok := h.accountSignedIn(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		h.renderAccountSettingsError(w, r, s, http.StatusBadRequest)
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	contractID := strings.TrimSpace(r.PostFormValue("contract_id"))
	if contractID == "" {
		h.renderAccountSettingsError(w, r, s, http.StatusBadRequest)
		return
	}
	version, ok := parseAccountVersion(r.PostFormValue("expected_version"))
	if !ok {
		h.renderAccountSettingsError(w, r, s, http.StatusBadRequest)
		return
	}
	mode := strings.TrimSpace(r.PostFormValue("mode"))
	offerID := strings.TrimSpace(r.PostFormValue("offer_id"))
	switch mode {
	case "auto":
		// The select always submits its value; the best-provider choice does
		// not carry a fixed offer.
		offerID = ""
	case "pinned":
		if offerID == "" {
			h.renderAccountSettingsError(w, r, s, http.StatusBadRequest)
			return
		}
	default:
		h.renderAccountSettingsError(w, r, s, http.StatusBadRequest)
		return
	}
	in := AccountRouteChoiceInput{
		ContractID:      contractID,
		Mode:            mode,
		OfferID:         offerID,
		Fallback:        strings.TrimSpace(r.PostFormValue("fallback")),
		RequestType:     strings.TrimSpace(r.PostFormValue("request_type")),
		ExpectedVersion: version,
	}
	if _, err := h.account.AccountSetRouteChoice(r.Context(), s.UserID, in); err != nil {
		status := accountRouteStatus(err)
		if status == http.StatusInternalServerError {
			h.serverError(w)
			return
		}
		h.renderAccountSettingsError(w, r, s, status)
		return
	}
	http.Redirect(w, r, "/account/settings#provider-choice", http.StatusSeeOther)
}

// handleAccountRouteLock serves POST /account/routes/lock (lock/unlock).
func (h *Handler) handleAccountRouteLock(w http.ResponseWriter, r *http.Request) {
	s, ok := h.accountSignedIn(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		h.renderAccountSettingsError(w, r, s, http.StatusBadRequest)
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	contractID := strings.TrimSpace(r.PostFormValue("contract_id"))
	if contractID == "" {
		h.renderAccountSettingsError(w, r, s, http.StatusBadRequest)
		return
	}
	version, ok := parseAccountVersion(r.PostFormValue("expected_version"))
	if !ok {
		h.renderAccountSettingsError(w, r, s, http.StatusBadRequest)
		return
	}
	var locked bool
	switch strings.ToLower(strings.TrimSpace(r.PostFormValue("locked"))) {
	case "1", "true", "on", "yes", "lock":
		locked = true
	case "0", "false", "off", "no", "unlock":
		locked = false
	case "":
		switch strings.TrimSpace(r.PostFormValue("action")) {
		case "lock":
			locked = true
		case "unlock":
			locked = false
		default:
			h.renderAccountSettingsError(w, r, s, http.StatusBadRequest)
			return
		}
	default:
		h.renderAccountSettingsError(w, r, s, http.StatusBadRequest)
		return
	}
	if _, err := h.account.AccountSetRouteLock(r.Context(), s.UserID, AccountRouteLockInput{
		ContractID: contractID, Locked: locked, ExpectedVersion: version,
	}); err != nil {
		status := accountRouteStatus(err)
		if status == http.StatusInternalServerError {
			h.serverError(w)
			return
		}
		h.renderAccountSettingsError(w, r, s, status)
		return
	}
	http.Redirect(w, r, "/account/settings#provider-choice", http.StatusSeeOther)
}
