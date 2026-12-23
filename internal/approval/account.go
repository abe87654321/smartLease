package approval

// Customer account console (docs/CUSTOMER-CONSOLE-BUILD.md, C1-01).
//
// The /account pages are a passkey-authenticated, server-rendered human
// surface (DESIGN core thesis: the agent remains the front end; the account
// pages are for reading and settings only). approval stays decoupled from the
// billing/tokenflow/pricing domains: the page handlers depend on the narrow
// AccountData interface implemented by the composition root (cmd/api).

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ql/compute-lease/internal/ratelimit"
)

// AccountWallet is one wallet in the account console view. Available/Held are
// finished money strings in the wallet currency (never floats).
type AccountWallet struct {
	ID        string
	Region    string
	Currency  string
	Available string
	Held      string
}

// AccountEntry is one ledger-dated money movement in the account console.
type AccountEntry struct {
	ID           string
	Kind         string
	Amount       string
	Currency     string
	LeaseID      string
	ContractID   string
	Model        string
	LedgerSeq    int64
	LedgerRegion string
	BookedAt     time.Time
	TokensIn     int64
	TokensOut    int64
	TokensCache  int64
}

// AccountBilling is the full-month Billing read model for one wallet.
type AccountBilling struct {
	Month          string
	Timezone       string
	Currency       string
	Wallet         AccountWallet
	Entries        []AccountEntry
	Topups         string
	Charges        string
	Credits        string
	Spent          string
	OpeningBalance string
	ClosingBalance string
	TokensIn       int64
	TokensOut      int64
	TokensCache    int64
	OpenedAt       time.Time
}

// AccountStatement is the statement view for one full local month.
type AccountStatement struct {
	AccountBilling
	Number string
}

// AccountZone is one region shown on the Models page. Enabled and HasWallet
// decide visibility (disabled zones appear only when the user has a wallet).
type AccountZone struct {
	ID        string
	Name      string
	Enabled   bool
	HasWallet bool
}

// AccountZonePrice is one zone's per-1M-token price for a recipe's model.
type AccountZonePrice struct {
	ZoneID   string
	ZoneName string
	Currency string
	In       string
	Out      string
	Cache    string
	HasPrice bool
}

// AccountProviderHour is one of the 24 hourly check bars for an offer:
// State is "ok", "fail" or "none".
type AccountProviderHour struct {
	State string
}

// AccountProviderRow is one provider in a model block's checks table.
type AccountProviderRow struct {
	Name        string
	Untrusted   bool
	Up          bool
	Hours       []AccountProviderHour
	Checks      int
	Failures    int
	Rounds      int
	SuccessPct  string
	FirstWordMS *int64
	TypicalMS   *int64
	ButtonLabel string
}

// AccountModelBlock is one recipe block on the Models page.
type AccountModelBlock struct {
	RecipeID       string
	Model          string
	DisplayName    string
	Quant          string
	Description    string
	CtxIn          int
	CtxOut         int
	Price          AccountZonePrice
	OtherZones     []AccountZonePrice
	Providers      []AccountProviderRow
	BoardUpdatedAt time.Time
	BoardStale     bool
}

// AccountModelsData is the catalog view for the Models page. Blocks are keyed
// by zone id; the adapter supplies all regions/recipes/prices (finished
// decimal strings); the approval handler applies visibility/sort rules.
type AccountModelsData struct {
	Zones       []AccountZone
	WalletZones []string
	Blocks      map[string][]AccountModelBlock
}

// AccountData is the account console backend boundary. Every method takes the
// authenticated session user id first; reads/writes must be scoped to that
// user (hard rule 10). The interface grows as later console tasks land.
type AccountData interface {
	AccountWallets(ctx context.Context, userID string) ([]AccountWallet, error)
	AccountBilling(ctx context.Context, userID, walletID, month string) (AccountBilling, error)
	AccountStatement(ctx context.Context, userID, walletID, month string) (AccountStatement, error)
	AccountStatementMonths(ctx context.Context, userID, walletID string) ([]string, error)
	AccountModels(ctx context.Context, userID string) (AccountModelsData, error)
}

// SetAccountData wires the account console backend. Nil leaves the /account
// routes unregistered (fail closed: no half-enabled console).
func (h *Handler) SetAccountData(ad AccountData) {
	h.account = ad
}

type accountSignInView struct {
	CSRF string
}

type accountPageView struct {
	CSRF    string
	Active  string
	Wallets []AccountWallet
}

// accountSignedIn gates the account pages. GET without a session redirects
// (303) to /account/sign-in; POST is a 401 JSON answer. Agent bearer tokens
// are never consulted here (the account console is the human session cookie
// surface only).
func (h *Handler) accountSignedIn(w http.ResponseWriter, r *http.Request) (*Session, bool) {
	s, ok := h.begin(w, r)
	if !ok {
		return nil, false
	}
	if s.UserID == "" {
		if r.Method == http.MethodGet {
			http.Redirect(w, r, "/account/sign-in", http.StatusSeeOther)
			return nil, false
		}
		writeJSONError(w, http.StatusUnauthorized, "sign in required")
		return nil, false
	}
	return s, true
}

func (h *Handler) handleAccountHome(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.accountSignedIn(w, r); !ok {
		return
	}
	http.Redirect(w, r, "/account/models", http.StatusSeeOther)
}

func (h *Handler) handleAccountSignInPage(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if s.UserID != "" {
		http.Redirect(w, r, "/account/models", http.StatusSeeOther)
		return
	}
	h.render(w, http.StatusOK, "account_sign_in.html", accountSignInView{CSRF: s.CSRF})
}

func (h *Handler) handleAccountSignInBegin(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	// The sign-in limiter uses its own key prefix so account sign-in attempts
	// never consume the device-code limiter bucket (or vice versa).
	if allowed, _, _ := h.codeLimiter.Allow("account_login:" + ratelimit.KeyByRemoteAddr(r)); !allowed {
		writeJSONError(w, http.StatusTooManyRequests, "too many attempts; wait a minute and try again")
		return
	}
	assertion, sd, err := h.svc.StartDiscoverableLogin()
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.Ceremony = &Ceremony{Kind: CeremonyAccountLogin, WebAuthn: sd}
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

func (h *Handler) handleAccountSignInFinish(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	if s.Ceremony == nil || s.Ceremony.Kind != CeremonyAccountLogin || s.Ceremony.WebAuthn == nil {
		writeJSONError(w, http.StatusBadRequest, "no sign-in in progress")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	userID, err := h.svc.FinishLogin(r.Context(), *s.Ceremony.WebAuthn, r)
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	// Sign-in makes a NEW session (fresh CSRF token), so a pre-sign-in CSRF
	// value is never carried across the authentication boundary.
	fresh, err := h.codec.New()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	fresh.UserID = userID
	if err := h.saveSession(w, fresh); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"next": "/account/models"})
}

func (h *Handler) handleAccountSignOut(w http.ResponseWriter, r *http.Request) {
	// Read the session without h.begin/saveSession: sign-out must emit only
	// the expiry Set-Cookie (never a live cookie followed by the expiry one).
	s := h.loadSession(r)
	if s == nil || s.UserID == "" {
		writeJSONError(w, http.StatusUnauthorized, "sign in required")
		return
	}
	if !consoleFormCSRF(w, r, s) {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   h.secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	})
	http.Redirect(w, r, "/account/sign-in", http.StatusSeeOther)
}

func (h *Handler) renderAccountPage(w http.ResponseWriter, r *http.Request, active, tmpl string) {
	s, ok := h.accountSignedIn(w, r)
	if !ok {
		return
	}
	if h.account == nil {
		http.NotFound(w, r)
		return
	}
	wallets, err := h.account.AccountWallets(r.Context(), s.UserID)
	if err != nil {
		if errors.Is(err, ErrConsoleNotFound) {
			http.NotFound(w, r)
			return
		}
		h.serverError(w)
		return
	}
	h.render(w, http.StatusOK, tmpl, accountPageView{CSRF: s.CSRF, Active: active, Wallets: wallets})
}

func (h *Handler) handleAccountSettings(w http.ResponseWriter, r *http.Request) {
	h.renderAccountPage(w, r, "settings", "account_settings.html")
}
