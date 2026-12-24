package approval

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/ratelimit"
)

//go:embed templates/*.html static/*
var webFS embed.FS

var pageTemplates = template.Must(template.ParseFS(webFS, "templates/*.html"))

// HandlerConfig configures the /link approval web handlers.
type HandlerConfig struct {
	Service       *Service
	Codec         *SessionCodec
	SecureCookies bool
	CodeLimiter   *ratelimit.Limiter
	Logger        *slog.Logger
	// CompanyLegalName/CompanyAddress/CompanyRegNo are the server-side
	// statement issuer details (COMPANY_LEGAL_NAME/COMPANY_ADDRESS/
	// COMPANY_REG_NO). If any is empty the statement page shows
	// "Statements are not ready yet." and never invents a value.
	CompanyLegalName string
	CompanyAddress   string
	CompanyRegNo     string
	// AccountShowChecks gates the Models-page provider success/speed table
	// (env ACCOUNT_SHOW_CHECKS=on|off, default off until the B5-08 private
	// run finishes).
	AccountShowChecks bool
}

// Handler serves the server-rendered /link approval pages and WebAuthn
// ceremony endpoints. When console is set (SetConsoleData) it also serves the
// B3-09 lessor owner console (/owner…) and the audited admin console
// (/admin…).
type Handler struct {
	svc               *Service
	codec             *SessionCodec
	secure            bool
	codeLimiter       *ratelimit.Limiter
	logger            *slog.Logger
	console           ConsoleData
	market            MarketData
	account           AccountData
	companyLegalName  string
	companyAddress    string
	companyRegNo      string
	showAccountChecks bool
}

// NewHandler validates config and builds the handler.
func NewHandler(cfg HandlerConfig) (*Handler, error) {
	if cfg.Service == nil || cfg.Codec == nil {
		return nil, errors.New("approval: service and session codec are required")
	}
	limiter := cfg.CodeLimiter
	if limiter == nil {
		var err error
		limiter, err = ratelimit.New(10, time.Minute)
		if err != nil {
			return nil, err
		}
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Handler{
		svc: cfg.Service, codec: cfg.Codec, secure: cfg.SecureCookies, codeLimiter: limiter, logger: logger,
		companyLegalName: cfg.CompanyLegalName, companyAddress: cfg.CompanyAddress, companyRegNo: cfg.CompanyRegNo,
		showAccountChecks: cfg.AccountShowChecks,
	}, nil
}

// logRecoveryRejected writes one ops log line for a failed recovery attempt
// (AUTH-X review LOW). It never logs the submitted recovery code, user id or
// WebAuthn bodies.
func (h *Handler) logRecoveryRejected(route, reason string, r *http.Request) {
	if h.logger == nil {
		return
	}
	h.logger.Warn("approval: recovery attempt rejected",
		"route", route, "reason", reason, "remote_addr", r.RemoteAddr)
}

// Register mounts the approval web routes on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /link", h.wrap(h.handleHome))
	mux.HandleFunc("GET /link/{$}", h.wrap(h.handleLinkTrailingSlash))
	mux.HandleFunc("POST /link/code", h.wrap(h.handleCode))
	mux.HandleFunc("POST /link/passkey/register/begin", h.wrap(h.handleRegisterBegin))
	mux.HandleFunc("POST /link/passkey/register/finish", h.wrap(h.handleRegisterFinish))
	mux.HandleFunc("POST /link/passkey/login/begin", h.wrap(h.handleLoginBegin))
	mux.HandleFunc("POST /link/passkey/login/finish", h.wrap(h.handleLoginFinish))
	mux.HandleFunc("GET /link/recover", h.wrap(h.handleRecoverPage))
	mux.HandleFunc("POST /link/passkey/recover/begin", h.wrap(h.handleRecoverBegin))
	mux.HandleFunc("POST /link/passkey/recover/finish", h.wrap(h.handleRecoverFinish))
	mux.HandleFunc("POST /link/recovery/codes/begin", h.wrap(h.handleRecoveryCodesBegin))
	mux.HandleFunc("POST /link/recovery/codes", h.wrap(h.handleRecoveryCodes))
	mux.HandleFunc("GET /link/approve", h.wrap(h.handleApprovePage))
	mux.HandleFunc("POST /link/approve/begin", h.wrap(h.handleApproveBegin))
	mux.HandleFunc("POST /link/approve/finish", h.wrap(h.handleApproveFinish))
	mux.HandleFunc("GET /link/done", h.wrap(h.handleDone))
	mux.HandleFunc("GET /link/static/link.js", h.wrap(h.handleStatic("static/link.js", "application/javascript; charset=utf-8")))
	mux.HandleFunc("GET /link/static/link.css", h.wrap(h.handleStatic("static/link.css", "text/css; charset=utf-8")))
	// Browsers ask for this path by themselves on every page.
	mux.HandleFunc("GET /favicon.ico", h.wrap(h.handleStatic("static/favicon.ico", "image/x-icon")))
	mux.HandleFunc("GET /confirm/{id}", h.wrap(h.handleConfirmPage))
	mux.HandleFunc("POST /confirm/{id}/login/begin", h.wrap(h.handleConfirmLoginBegin))
	mux.HandleFunc("POST /confirm/{id}/login/finish", h.wrap(h.handleConfirmLoginFinish))
	mux.HandleFunc("POST /confirm/{id}/approve/begin", h.wrap(h.handleConfirmApproveBegin))
	mux.HandleFunc("POST /confirm/{id}/approve/finish", h.wrap(h.handleConfirmApproveFinish))
	mux.HandleFunc("GET /confirm/static/confirm.js", h.wrap(h.handleStatic("static/confirm.js", "application/javascript; charset=utf-8")))
	mux.HandleFunc("GET /confirm/static/link.css", h.wrap(h.handleStatic("static/link.css", "text/css; charset=utf-8")))

	// B3-09 lessor owner console + audited admin console (registered only
	// when the composition root wired a ConsoleData backend — the console is
	// an opt-in human surface; agent credentials can never reach it).
	if h.console != nil {
		mux.HandleFunc("GET /owner", h.wrap(h.handleOwnerProfile))
		mux.HandleFunc("GET /owner/nodes", h.wrap(h.handleOwnerNodes))
		mux.HandleFunc("POST /owner/retire", h.wrap(h.handleOwnerRetire))
		mux.HandleFunc("GET /owner/calendar", h.wrap(h.handleOwnerCalendar))
		mux.HandleFunc("POST /owner/calendar/declare", h.wrap(h.handleOwnerCalendarDeclare))
		mux.HandleFunc("POST /owner/calendar/cancel", h.wrap(h.handleOwnerCalendarCancel))
		mux.HandleFunc("GET /owner/revenue", h.wrap(h.handleOwnerRevenue))
		mux.HandleFunc("POST /owner/revenue/payout", h.wrap(h.handleOwnerPayout))
		mux.HandleFunc("GET /admin", h.wrap(h.handleAdminHome))
		mux.HandleFunc("POST /admin/{action}/begin", h.wrap(h.handleAdminActionBegin))
		mux.HandleFunc("POST /admin/{action}/finish", h.wrap(h.handleAdminActionFinish))
		mux.HandleFunc("GET /owner/static/link.css", h.wrap(h.handleStatic("static/link.css", "text/css; charset=utf-8")))
		mux.HandleFunc("GET /admin/static/link.css", h.wrap(h.handleStatic("static/link.css", "text/css; charset=utf-8")))
		mux.HandleFunc("GET /admin/static/console.js", h.wrap(h.handleStatic("static/console.js", "application/javascript; charset=utf-8")))
	}

	// Customer account console (docs/CUSTOMER-CONSOLE-BUILD.md, C1-01):
	// registered only when the composition root wired an AccountData backend;
	// the human passkey session cookie is the only credential accepted here.
	if h.account != nil {
		mux.HandleFunc("GET /account", h.wrap(h.handleAccountHome))
		mux.HandleFunc("GET /account/{$}", h.wrap(h.handleAccountTrailingSlash))
		mux.HandleFunc("GET /account/sign-in", h.wrap(h.handleAccountSignInPage))
		mux.HandleFunc("POST /account/sign-in/begin", h.wrap(h.handleAccountSignInBegin))
		mux.HandleFunc("POST /account/sign-in/finish", h.wrap(h.handleAccountSignInFinish))
		mux.HandleFunc("POST /account/sign-out", h.wrap(h.handleAccountSignOut))
		mux.HandleFunc("GET /account/models", h.wrap(h.handleAccountModels))
		mux.HandleFunc("POST /account/models/choice", h.wrap(h.handleAccountModelsChoice))
		mux.HandleFunc("GET /account/billing", h.wrap(h.handleAccountBilling))
		mux.HandleFunc("GET /account/billing.csv", h.wrap(h.handleAccountBillingCSV))
		mux.HandleFunc("GET /account/statement", h.wrap(h.handleAccountStatement))
		mux.HandleFunc("GET /account/settings", h.wrap(h.handleAccountSettings))
		mux.HandleFunc("POST /account/routes/choice", h.wrap(h.handleAccountRouteChoice))
		mux.HandleFunc("POST /account/routes/lock", h.wrap(h.handleAccountRouteLock))
		mux.HandleFunc("POST /account/action/{action}/begin", h.wrap(h.handleAccountActionBegin))
		mux.HandleFunc("POST /account/action/{action}/finish", h.wrap(h.handleAccountActionFinish))
		mux.HandleFunc("GET /account/static/account.css", h.wrap(h.handleStatic("static/account.css", "text/css; charset=utf-8")))
		mux.HandleFunc("GET /account/static/account.js", h.wrap(h.handleStatic("static/account.js", "application/javascript; charset=utf-8")))
	}

	// B5-14 provider performance billboard / switch / contract history
	// (registered only when the composition root wired a MarketData
	// backend; a human surface behind the passkey session cookie).
	if h.market != nil {
		mux.HandleFunc("GET /market", h.wrap(h.handleMarket))
		mux.HandleFunc("GET /market/rows", h.wrap(h.handleMarketRows))
		mux.HandleFunc("POST /market/choice", h.wrap(h.handleMarketChoice))
		mux.HandleFunc("POST /market/lock", h.wrap(h.handleMarketLock))
		mux.HandleFunc("GET /market/history", h.wrap(h.handleMarketHistory))
		mux.HandleFunc("GET /market/history.json", h.wrap(h.handleMarketHistoryJSON))
		mux.HandleFunc("GET /market/static/market.css", h.wrap(h.handleStatic("static/market.css", "text/css; charset=utf-8")))
		mux.HandleFunc("GET /market/static/market.js", h.wrap(h.handleStatic("static/market.js", "application/javascript; charset=utf-8")))
	}
}

func (h *Handler) wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		header.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		header.Set("X-Frame-Options", "DENY")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Cache-Control", "no-store")
		next(w, r)
	}
}

func (h *Handler) loadSession(r *http.Request) *Session {
	if c, err := r.Cookie(CookieName); err == nil {
		if s, err := h.codec.Decode(c.Value); err == nil {
			return s
		}
	}
	s, err := h.codec.New()
	if err != nil {
		return nil
	}
	return s
}

func (h *Handler) saveSession(w http.ResponseWriter, s *Session) error {
	value, err := h.codec.Encode(s)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   h.secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(SessionTTL / time.Second),
	})
	return nil
}

func (h *Handler) begin(w http.ResponseWriter, r *http.Request) (*Session, bool) {
	s := h.loadSession(r)
	if s == nil {
		h.serverError(w)
		return nil, false
	}
	if err := h.saveSession(w, s); err != nil {
		h.serverError(w)
		return nil, false
	}
	return s, true
}

func (h *Handler) serverError(w http.ResponseWriter) {
	h.render(w, http.StatusInternalServerError, "link_message.html", messageView{
		Title: "Error", Message: "Something went wrong. Please try again.",
	})
}

func (h *Handler) render(w http.ResponseWriter, status int, name string, data any) {
	var buf bytes.Buffer
	if err := pageTemplates.ExecuteTemplate(&buf, name, data); err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal error"))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func approvalErrorStatus(err error) int {
	switch {
	case errors.Is(err, ErrPasskeyRejected), errors.Is(err, ErrRecoveryCodeInvalid):
		return http.StatusUnauthorized
	case errors.Is(err, ErrConfirmationNotFound), errors.Is(err, ErrConfirmationForbidden):
		return http.StatusNotFound
	case errors.Is(err, ErrConfirmationExpired), errors.Is(err, ErrHumanTokenExpired):
		return http.StatusGone
	case errors.Is(err, ErrDeviceExpired), errors.Is(err, ErrDeviceNotPending),
		errors.Is(err, ErrConfirmationNotPending), errors.Is(err, ErrConfirmationMismatch),
		errors.Is(err, ErrHumanTokenInvalid), errors.Is(err, ErrHumanTokenUsed):
		return http.StatusConflict
	case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrWalletNotFound), errors.Is(err, auth.ErrNotFound):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}

func publicErrorMessage(status int, err error) string {
	if status == http.StatusInternalServerError {
		return "internal error"
	}
	if status == http.StatusUnauthorized {
		if errors.Is(err, ErrRecoveryCodeInvalid) {
			return "recovery code invalid"
		}
		return "passkey verification failed"
	}
	return err.Error()
}

func requireHeaderCSRF(w http.ResponseWriter, r *http.Request, s *Session) bool {
	if !CSRFValid(s, r.Header.Get("X-CSRF-Token")) {
		writeJSONError(w, http.StatusForbidden, "invalid csrf token")
		return false
	}
	return true
}

type homeView struct {
	CSRF string
}

type authView struct {
	CSRF string
}

type messageView struct {
	Title   string
	Message string
}

type approveView struct {
	CSRF             string
	AgentName        string
	KeyFingerprint   string
	City             string
	UserCode         string
	RequestedAt      string
	Age              string
	Wallets          []Wallet
	DefaultCurrency  string
	SpendPerLeaseMax string
	SpendPerMonthMax string
	UsagePerDayMax   string
	MaxConcurrent    string
	RenewalMode      string
	RenewPeriodDays  string
	MaxCostPerRenew  string
}

func (h *Handler) handleHome(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	h.render(w, http.StatusOK, "link_home.html", homeView{CSRF: s.CSRF})
}

// canonicalGET redirects a trailing-slash spelling to the canonical path,
// preserving the query string.
func canonicalGET(target string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		to := target
		if r.URL.RawQuery != "" {
			to += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
	}
}

func (h *Handler) handleLinkTrailingSlash(w http.ResponseWriter, r *http.Request) {
	canonicalGET("/link")(w, r)
}

func (h *Handler) handleAccountTrailingSlash(w http.ResponseWriter, r *http.Request) {
	canonicalGET("/account")(w, r)
}

func (h *Handler) handleCode(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		h.render(w, http.StatusBadRequest, "link_message.html", messageView{Title: "Invalid request", Message: "Please enter the code shown by your agent."})
		return
	}
	if !CSRFValid(s, r.PostFormValue("_csrf")) {
		h.render(w, http.StatusForbidden, "link_message.html", messageView{Title: "Request rejected", Message: "Your session has expired. Please start again."})
		return
	}
	if allowed, _, _ := h.codeLimiter.Allow(ratelimit.KeyByRemoteAddr(r)); !allowed {
		h.render(w, http.StatusTooManyRequests, "link_message.html", messageView{Title: "Too many attempts", Message: "Please wait a minute before trying again."})
		return
	}
	code := strings.ToUpper(strings.TrimSpace(r.PostFormValue("user_code")))
	device, err := h.svc.DeviceForApproval(r.Context(), code)
	if err != nil {
		if errors.Is(err, auth.ErrNotFound) || errors.Is(err, ErrDeviceExpired) || errors.Is(err, ErrDeviceNotPending) {
			h.render(w, http.StatusBadRequest, "link_message.html", messageView{Title: "Code unavailable", Message: "That code is invalid or has expired. Start a new binding request from your agent."})
			return
		}
		h.serverError(w)
		return
	}
	s.PendingCode = device.UserCode
	s.Ceremony = nil
	if err := h.saveSession(w, s); err != nil {
		h.serverError(w)
		return
	}
	if s.UserID != "" {
		http.Redirect(w, r, "/link/approve", http.StatusSeeOther)
		return
	}
	h.render(w, http.StatusOK, "link_auth.html", authView{CSRF: s.CSRF})
}

func (h *Handler) requirePendingDevice(r *http.Request, s *Session) (auth.DeviceRequest, error) {
	if s.PendingCode == "" {
		return auth.DeviceRequest{}, auth.ErrNotFound
	}
	return h.svc.DeviceForApproval(r.Context(), s.PendingCode)
}

func (h *Handler) handleRegisterBegin(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if _, err := h.requirePendingDevice(r, s); err != nil {
		writeJSONError(w, 400, "no pending device request")
		return
	}
	userID, err := h.svc.NewUserID()
	if err != nil {
		writeJSONError(w, 500, "internal error")
		return
	}
	creation, sd, err := h.svc.StartRegistration(userID)
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.Ceremony = &Ceremony{Kind: CeremonyRegister, UserID: userID, WebAuthn: sd}
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, 500, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, creation)
}

func (h *Handler) handleRegisterFinish(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if s.Ceremony == nil || s.Ceremony.Kind != CeremonyRegister || s.Ceremony.WebAuthn == nil || s.Ceremony.UserID == "" {
		writeJSONError(w, http.StatusBadRequest, "no registration in progress")
		return
	}
	if _, err := h.requirePendingDevice(r, s); err != nil {
		writeJSONError(w, http.StatusBadRequest, "no pending device request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	userID := s.Ceremony.UserID
	_, recoveryCodes, err := h.svc.FinishRegistration(r.Context(), userID, *s.Ceremony.WebAuthn, r)
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.UserID = userID
	s.Ceremony = nil
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, 500, "internal error")
		return
	}
	// The recovery codes are shown once in this response; only hashes were
	// stored. Clients must present them to the user before continuing.
	writeJSON(w, http.StatusOK, map[string]any{
		"next":           "/link/approve",
		"recovery_codes": recoveryCodes,
	})
}

func (h *Handler) handleLoginBegin(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if _, err := h.requirePendingDevice(r, s); err != nil {
		writeJSONError(w, 400, "no pending device request")
		return
	}
	assertion, sd, err := h.svc.StartDiscoverableLogin()
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.Ceremony = &Ceremony{Kind: CeremonyLogin, WebAuthn: sd}
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, 500, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

func (h *Handler) handleLoginFinish(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if s.Ceremony == nil || s.Ceremony.Kind != CeremonyLogin || s.Ceremony.WebAuthn == nil {
		writeJSONError(w, http.StatusBadRequest, "no login in progress")
		return
	}
	if _, err := h.requirePendingDevice(r, s); err != nil {
		writeJSONError(w, http.StatusBadRequest, "no pending device request")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	userID, err := h.svc.FinishLogin(r.Context(), *s.Ceremony.WebAuthn, r)
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.UserID = userID
	s.Ceremony = nil
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, 500, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"next": "/link/approve"})
}

// handleRecoverPage serves the AUTH-X lost-passkey recovery page (reachable
// without a passkey; the recovery code authorizes registering a replacement
// passkey, never a password/TOTP login).
func (h *Handler) handleRecoverPage(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	h.render(w, http.StatusOK, "link_recover.html", authView{CSRF: s.CSRF})
}

// handleRecoverBegin validates an unused recovery code and begins the
// replacement-passkey WebAuthn registration ceremony. Invalid codes are the
// generic 401 (no oracle about users or earlier codes).
func (h *Handler) handleRecoverBegin(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if allowed, _, _ := h.codeLimiter.Allow(ratelimit.KeyByRemoteAddr(r)); !allowed {
		h.logRecoveryRejected("recover/begin", "rate_limited", r)
		writeJSONError(w, http.StatusTooManyRequests, "too many attempts; wait a minute and try again")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.logRecoveryRejected("recover/begin", "bad_request", r)
		writeJSONError(w, http.StatusBadRequest, "invalid request")
		return
	}
	res, err := h.svc.StartRecoveryRegistration(r.Context(), req.Code)
	if err != nil {
		reason := "error"
		if errors.Is(err, ErrRecoveryCodeInvalid) {
			reason = "invalid_code"
		}
		h.logRecoveryRejected("recover/begin", reason, r)
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.Ceremony = &Ceremony{
		Kind: CeremonyRecover, UserID: res.UserID, RecoveryID: res.CodeID, WebAuthn: res.Session,
	}
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, 500, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, res.Creation)
}

// handleRecoverFinish verifies the replacement passkey attestation and
// atomically consumes the recovery code + stores the new passkey.
func (h *Handler) handleRecoverFinish(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if s.Ceremony == nil || s.Ceremony.Kind != CeremonyRecover || s.Ceremony.WebAuthn == nil ||
		s.Ceremony.UserID == "" || s.Ceremony.RecoveryID <= 0 {
		h.logRecoveryRejected("recover/finish", "no_ceremony", r)
		writeJSONError(w, http.StatusBadRequest, "no recovery in progress")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	userID := s.Ceremony.UserID
	if err := h.svc.FinishRecoveryRegistration(r.Context(), userID, s.Ceremony.RecoveryID, *s.Ceremony.WebAuthn, r); err != nil {
		reason := "error"
		switch {
		case errors.Is(err, ErrRecoveryCodeInvalid):
			reason = "invalid_code"
		case errors.Is(err, ErrPasskeyRejected):
			reason = "attestation_rejected"
		}
		h.logRecoveryRejected("recover/finish", reason, r)
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	next := "/link"
	if s.PendingCode != "" {
		next = "/link/approve"
	}
	s.UserID = userID
	s.Ceremony = nil
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, 500, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"next": next})
}

// handleRecoveryCodesBegin starts the fresh passkey check required in front
// of the legacy /link recovery-code regeneration route (C4-04).
func (h *Handler) handleRecoveryCodesBegin(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if s.UserID == "" {
		writeJSONError(w, http.StatusUnauthorized, "sign in required")
		return
	}
	_, highest, err := h.svc.RecoveryCodeState(r.Context(), s.UserID)
	if err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			writeJSONError(w, http.StatusUnauthorized, "sign in required")
			return
		}
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	assertion, sd, err := h.svc.StartAssertion(r.Context(), s.UserID)
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.Ceremony = &Ceremony{
		Kind: CeremonyRecoveryCodes, UserID: s.UserID,
		RecoveryHighestID: highest, WebAuthn: sd,
	}
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

// handleRecoveryCodes issues fresh recovery codes for the signed-in user
// only after a fresh passkey assertion (CeremonyRecoveryCodes) succeeds.
// Plaintext is returned once; old unused codes are revoked in the same
// transaction; codes are never stored in the session cookie.
func (h *Handler) handleRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if s.UserID == "" {
		writeJSONError(w, http.StatusUnauthorized, "sign in required")
		return
	}
	if s.Ceremony == nil || s.Ceremony.Kind != CeremonyRecoveryCodes ||
		s.Ceremony.WebAuthn == nil || s.Ceremony.UserID != s.UserID {
		writeJSONError(w, http.StatusBadRequest, "passkey confirmation required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := h.svc.FinishAssertion(r.Context(), s.UserID, *s.Ceremony.WebAuthn, r); err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	// Re-check the expected highest recovery-code id in the write transaction
	// so a replayed finish (old cookie + captured assertion) cannot rotate the
	// codes a second time and invalidate the set just saved.
	codes, err := h.svc.RotateRecoveryCodes(r.Context(), s.UserID, s.Ceremony.RecoveryHighestID)
	if err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			writeJSONError(w, http.StatusUnauthorized, "sign in required")
			return
		}
		if errors.Is(err, ErrRecoveryCodesChanged) {
			writeJSONError(w, http.StatusConflict, "recovery codes changed; reload the page and try again")
			return
		}
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.Ceremony = nil
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

func formatAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	d = d.Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	return d.String()
}

func (h *Handler) handleApprovePage(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if s.UserID == "" || s.PendingCode == "" {
		http.Redirect(w, r, "/link", http.StatusSeeOther)
		return
	}
	device, err := h.svc.DeviceForApproval(r.Context(), s.PendingCode)
	if err != nil {
		if errors.Is(err, auth.ErrNotFound) || errors.Is(err, ErrDeviceExpired) || errors.Is(err, ErrDeviceNotPending) {
			h.render(w, http.StatusBadRequest, "link_message.html", messageView{Title: "Request unavailable", Message: "This binding request is no longer pending."})
			return
		}
		h.serverError(w)
		return
	}
	wallets, err := h.svc.Wallets(r.Context(), s.UserID)
	if err != nil {
		h.serverError(w)
		return
	}
	currency := ""
	if len(wallets) > 0 {
		currency = wallets[0].Currency
	}
	h.render(w, http.StatusOK, "link_approve.html", approveView{
		CSRF:             s.CSRF,
		AgentName:        device.AgentName,
		KeyFingerprint:   auth.KeyFingerprint(device.AgentPubkey),
		City:             h.svc.ApproximateCity(device.RequesterIP),
		UserCode:         device.UserCode,
		RequestedAt:      device.CreatedAt.UTC().Format(time.RFC3339),
		Age:              formatAge(h.svc.Now().Sub(device.CreatedAt)),
		Wallets:          wallets,
		DefaultCurrency:  currency,
		SpendPerLeaseMax: "200.00",
		SpendPerMonthMax: "3000.00",
		UsagePerDayMax:   "50.00",
		MaxConcurrent:    "2",
		RenewalMode:      "ask",
		RenewPeriodDays:  "1",
		MaxCostPerRenew:  "80.00",
	})
}

func (h *Handler) handleApproveBegin(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if s.UserID == "" || s.PendingCode == "" {
		writeJSONError(w, http.StatusBadRequest, "not signed in or no pending code")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid form")
		return
	}
	maxConcurrent, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("max_concurrent_leases")))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid max_concurrent_leases")
		return
	}
	renewPeriod, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("renew_period_days")))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid renew_period_days")
		return
	}
	input := ApprovalInput{
		WalletID:               r.PostFormValue("wallet_id"),
		Scopes:                 r.PostForm["scopes"],
		SpendPerLeaseMax:       r.PostFormValue("spend_per_lease_max"),
		SpendPerMonthMax:       r.PostFormValue("spend_per_month_max"),
		UsagePerLeasePerDayMax: r.PostFormValue("usage_per_lease_per_day_max"),
		MaxConcurrentLeases:    maxConcurrent,
		RenewalMode:            r.PostFormValue("renewal_mode"),
		RenewPeriodDays:        renewPeriod,
		MaxCostPerRenewal:      r.PostFormValue("max_cost_per_renewal"),
		TopupEnabled:           formBool(r.PostFormValue("topup_enabled")),
		TopupIfBalanceBelow:    r.PostFormValue("topup_if_balance_below"),
		TopupMaxTopup:          r.PostFormValue("topup_max_topup"),
	}
	pending, err := h.svc.ValidateApproval(r.Context(), s.UserID, s.PendingCode, input)
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	assertion, sd, err := h.svc.StartAssertion(r.Context(), s.UserID)
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.Ceremony = &Ceremony{Kind: CeremonyApprove, UserID: s.UserID, WebAuthn: sd, Approve: &pending}
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

func formBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "on", "yes":
		return true
	default:
		return false
	}
}

func (h *Handler) handleApproveFinish(w http.ResponseWriter, r *http.Request) {
	s, ok := h.begin(w, r)
	if !ok {
		return
	}
	if !requireHeaderCSRF(w, r, s) {
		return
	}
	if s.UserID == "" || s.Ceremony == nil || s.Ceremony.Kind != CeremonyApprove ||
		s.Ceremony.WebAuthn == nil || s.Ceremony.Approve == nil || s.Ceremony.UserID != s.UserID {
		writeJSONError(w, http.StatusBadRequest, "no approval in progress")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := h.svc.FinishAssertion(r.Context(), s.UserID, *s.Ceremony.WebAuthn, r); err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	res, err := h.svc.ApproveDevice(r.Context(), s.UserID, *s.Ceremony.Approve)
	if err != nil {
		status := approvalErrorStatus(err)
		writeJSONError(w, status, publicErrorMessage(status, err))
		return
	}
	s.Ceremony = nil
	s.PendingCode = ""
	if err := h.saveSession(w, s); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status":   "approved",
		"agent_id": res.AgentID,
		"next":     "/link/done",
	})
}

func (h *Handler) handleDone(w http.ResponseWriter, r *http.Request) {
	h.render(w, http.StatusOK, "link_done.html", messageView{
		Title:   "Agent linked",
		Message: "Agent linked successfully. You can return to your agent.",
	})
}

func (h *Handler) handleStatic(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := fs.ReadFile(webFS, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(data)
	}
}
