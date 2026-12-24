package approval

// C1-01 customer account console frame: passkey sign-in/sign-out without a
// device code, ceremony isolation from /link, CSRF rotation, no-wallet state,
// session+CSRF gate, and nil AccountData route absence.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/ql/compute-lease/internal/ratelimit"
	"github.com/ql/compute-lease/tests/testauth"
)

type fakeAccountData struct {
	wallets          map[string][]AccountWallet
	err              error
	calls            []string
	billing          map[string]AccountBilling
	billErr          func(walletID, month string) error
	statements       map[string]AccountStatement
	statementMonths  map[string][]string
	statementErr     func(walletID, month string) error
	monthsErr        error
	models           AccountModelsData
	modelsErr        error
	routes           AccountRoutesData
	routesErr        error
	routeChoiceErr   error
	routeLockErr     error
	routeChoiceCalls []AccountRouteChoiceInput
	routeLockCalls   []AccountRouteLockInput
	routeUsers       []string
	agents           []AccountAgent
	agentsErr        error
	agentsListErr    error
	setLimitsCalls   []AccountLimitsInput
	setLimitsUser    string
	setLimitsErr     error
	disconnectCalls  []string
	disconnectUsers  []string
	disconnectErr    error
}

func (f *fakeAccountData) AccountWallets(_ context.Context, userID string) ([]AccountWallet, error) {
	f.calls = append(f.calls, userID)
	if f.err != nil {
		return nil, f.err
	}
	return append([]AccountWallet(nil), f.wallets[userID]...), nil
}

func (f *fakeAccountData) AccountBilling(_ context.Context, _ string, walletID, month string) (AccountBilling, error) {
	if f.billErr != nil {
		if err := f.billErr(walletID, month); err != nil {
			return AccountBilling{}, err
		}
	}
	if b, ok := f.billing[walletID]; ok {
		if month != "" {
			b.Month = month
		}
		return b, nil
	}
	return AccountBilling{
		Month: "2026-12", Timezone: "Asia/Shanghai", Currency: "CNY",
		Wallet: AccountWallet{ID: walletID, Region: "cn-gd", Currency: "CNY", Available: "100.00", Held: "0.00"},
	}, nil
}

func (f *fakeAccountData) AccountStatement(_ context.Context, _ string, walletID, month string) (AccountStatement, error) {
	if f.statementErr != nil {
		if err := f.statementErr(walletID, month); err != nil {
			return AccountStatement{}, err
		}
	}
	if s, ok := f.statements[walletID+"|"+month]; ok {
		return s, nil
	}
	return AccountStatement{}, ErrConsoleNotFound
}

func (f *fakeAccountData) AccountStatementMonths(_ context.Context, _ string, walletID string) ([]string, error) {
	if f.monthsErr != nil {
		return nil, f.monthsErr
	}
	return append([]string(nil), f.statementMonths[walletID]...), nil
}

func (f *fakeAccountData) AccountModels(_ context.Context, _ string) (AccountModelsData, error) {
	if f.modelsErr != nil {
		return AccountModelsData{}, f.modelsErr
	}
	return f.models, nil
}

func (f *fakeAccountData) AccountRoutes(_ context.Context, userID string) (AccountRoutesData, error) {
	f.routeUsers = append(f.routeUsers, userID)
	if f.routesErr != nil {
		return AccountRoutesData{}, f.routesErr
	}
	return f.routes, nil
}

func (f *fakeAccountData) AccountSetRouteChoice(_ context.Context, userID string, in AccountRouteChoiceInput) (AccountRoutePreference, error) {
	f.routeUsers = append(f.routeUsers, userID)
	f.routeChoiceCalls = append(f.routeChoiceCalls, in)
	if f.routeChoiceErr != nil {
		return AccountRoutePreference{}, f.routeChoiceErr
	}
	if in.ContractID == "ct_other" {
		return AccountRoutePreference{}, ErrConsoleNotFound
	}
	for i := range f.routes.Contracts {
		c := &f.routes.Contracts[i]
		if c.ID != in.ContractID {
			continue
		}
		p := &c.Preference
		if p.Version != in.ExpectedVersion {
			return AccountRoutePreference{}, ErrConsoleConflict
		}
		requestType := in.RequestType
		if requestType == "" {
			requestType = "chat"
		}
		fallback := in.Fallback
		if fallback == "" {
			fallback = "next_best"
		}
		offerID := in.OfferID
		if in.Mode == "auto" {
			offerID = ""
		}
		if in.Mode == "pinned" {
			found := false
			for _, o := range c.Offers {
				if o.OfferID == offerID {
					found = true
					break
				}
			}
			if !found {
				return AccountRoutePreference{}, ErrConsoleInvalid
			}
		}
		// Mirror the real owner write: an identical choice is a no-op and does
		// not bump the preference version.
		if p.Mode == in.Mode && p.OfferID == offerID &&
			p.Fallback == fallback && p.RequestType == requestType {
			return *p, nil
		}
		p.Mode = in.Mode
		p.OfferID = offerID
		p.RequestType = requestType
		p.Fallback = fallback
		p.Version++
		if in.Mode == "pinned" {
			p.OfferName = offerID
			p.OfferUntrusted = true
			for _, o := range c.Offers {
				if o.OfferID == offerID {
					p.OfferName = o.Name
					p.OfferUntrusted = o.Untrusted
				}
			}
		} else {
			p.OfferID = ""
			p.OfferName = ""
			p.OfferUntrusted = false
		}
		return *p, nil
	}
	return AccountRoutePreference{}, ErrConsoleNotFound
}

func (f *fakeAccountData) AccountSetRouteLock(_ context.Context, userID string, in AccountRouteLockInput) (AccountRoutePreference, error) {
	f.routeUsers = append(f.routeUsers, userID)
	f.routeLockCalls = append(f.routeLockCalls, in)
	if f.routeLockErr != nil {
		return AccountRoutePreference{}, f.routeLockErr
	}
	if in.ContractID == "ct_other" {
		return AccountRoutePreference{}, ErrConsoleNotFound
	}
	for i := range f.routes.Contracts {
		c := &f.routes.Contracts[i]
		if c.ID != in.ContractID {
			continue
		}
		p := &c.Preference
		if p.Mode != "pinned" && p.Mode != "auto" {
			return AccountRoutePreference{}, ErrConsoleConflict
		}
		if p.Version != in.ExpectedVersion {
			return AccountRoutePreference{}, ErrConsoleConflict
		}
		p.OwnerLocked = in.Locked
		p.Version++
		return *p, nil
	}
	return AccountRoutePreference{}, ErrConsoleNotFound
}

func (f *fakeAccountData) AccountAgents(_ context.Context, userID string) ([]AccountAgent, error) {
	f.routeUsers = append(f.routeUsers, userID)
	if f.agentsErr != nil {
		return nil, f.agentsErr
	}
	if f.agentsListErr != nil {
		return nil, f.agentsListErr
	}
	return append([]AccountAgent(nil), f.agents...), nil
}

func (f *fakeAccountData) AccountAgentLimits(_ context.Context, userID, agentID string) (AccountAgentLimits, error) {
	if f.agentsErr != nil {
		return AccountAgentLimits{}, f.agentsErr
	}
	if agentID == "ag_other" {
		return AccountAgentLimits{}, ErrConsoleNotFound
	}
	for _, a := range f.agents {
		if a.ID == agentID {
			if !a.HasPolicy {
				return AccountAgentLimits{}, ErrConsoleConflict
			}
			return a.Limits, nil
		}
	}
	return AccountAgentLimits{}, ErrConsoleNotFound
}

func (f *fakeAccountData) AccountSetLimits(_ context.Context, userID, agentID string, in AccountLimitsInput) (AccountAgentLimits, error) {
	f.setLimitsUser = userID
	f.setLimitsCalls = append(f.setLimitsCalls, in)
	if f.setLimitsErr != nil {
		return AccountAgentLimits{}, f.setLimitsErr
	}
	if agentID == "ag_other" {
		return AccountAgentLimits{}, ErrConsoleNotFound
	}
	for i := range f.agents {
		a := &f.agents[i]
		if a.ID != agentID {
			continue
		}
		if a.Status != "active" {
			return AccountAgentLimits{}, ErrConsoleConflict
		}
		if a.Limits.PolicyVersion != in.ExpectedVersion {
			return AccountAgentLimits{}, ErrConsoleConflict
		}
		a.Limits.SpendPerMonthMax = in.SpendPerMonthMax
		a.Limits.SpendPerLeaseMax = in.SpendPerLeaseMax
		a.Limits.UsagePerLeasePerDayMax = in.UsagePerLeasePerDayMax
		a.Limits.MaxConcurrentLeases = in.MaxConcurrentLeases
		a.Limits.RenewalMode = in.RenewalMode
		a.Limits.PolicyVersion++
		if a.Limits.Currency == "" {
			a.Limits.Currency = "CNY"
		}
		return a.Limits, nil
	}
	return AccountAgentLimits{}, ErrConsoleNotFound
}

func (f *fakeAccountData) AccountDisconnectAgent(_ context.Context, userID, agentID string) error {
	f.disconnectUsers = append(f.disconnectUsers, userID)
	f.disconnectCalls = append(f.disconnectCalls, agentID)
	if f.disconnectErr != nil {
		return f.disconnectErr
	}
	if agentID == "ag_other" {
		return ErrConsoleNotFound
	}
	for i := range f.agents {
		a := &f.agents[i]
		if a.ID != agentID {
			continue
		}
		if a.Status == "revoked" {
			return nil
		}
		a.Status = "revoked"
		a.RevokedAt = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
		return nil
	}
	return ErrConsoleNotFound
}

func newAccountTestHandler(t *testing.T, now *time.Time, ad AccountData) (*Handler, *Service, *fakeApprovalStore, *testBrowser) {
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
	if ad != nil {
		h.SetAccountData(ad)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	return h, svc, store, &testBrowser{t: t, mux: mux, codec: codec}
}

func createAccountTestPasskey(t *testing.T, svc *Service, userID string) (*testauth.Authenticator, []byte) {
	t.Helper()
	creation, regSession, err := svc.StartRegistration(userID)
	if err != nil {
		t.Fatalf("StartRegistration: %v", err)
	}
	creationJSON, _ := json.Marshal(creation)
	challenge, userHandle, err := testauth.ParseCreationOptions(creationJSON)
	if err != nil {
		t.Fatalf("ParseCreationOptions: %v", err)
	}
	authn, err := testauth.New(testRPID, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := authn.RegistrationResponse(challenge)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/link/passkey/register/finish", bytes.NewReader(regResp))
	req.Header.Set("Content-Type", "application/json")
	if _, _, err := svc.FinishRegistration(context.Background(), userID, *regSession, req); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	return authn, userHandle
}

func signInAccountBrowser(t *testing.T, b *testBrowser, userID string) {
	t.Helper()
	sess, err := b.codec.New()
	if err != nil {
		t.Fatal(err)
	}
	sess.UserID = userID
	cookie, err := b.codec.Encode(sess)
	if err != nil {
		t.Fatal(err)
	}
	b.cookie = cookie
	b.csrf = sess.CSRF
}

func beginAccountLogin(t *testing.T, b *testBrowser) []byte {
	t.Helper()
	rec := b.request(http.MethodPost, "/account/sign-in/begin", nil, "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /account/sign-in/begin status=%d body=%s", rec.Code, rec.Body.String())
	}
	return rec.Body.Bytes()
}

func TestAccountSignInWorksWithoutDeviceCodeAndRotatesCSRF(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	store := newFakeApprovalStore()
	store.wallets["u_account"] = []Wallet{{ID: "w_1", RegionID: "cn-gd", Currency: "CNY", Balance: "100.00", Held: "0.00"}}
	ad := &fakeAccountData{wallets: map[string][]AccountWallet{
		"u_account": {{ID: "w_1", Region: "cn-gd", Currency: "CNY", Available: "100.00", Held: "0.00"}},
	}}
	h, svc, _, b := newAccountTestHandler(t, &now, ad)
	_ = h
	authn, userHandle := createAccountTestPasskey(t, svc, "u_account")

	// No cookie -> GET /account redirects to sign-in and establishes a session.
	rec := b.request(http.MethodGet, "/account", nil, "", false)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account/sign-in" {
		t.Fatalf("GET /account anonymous = %d loc=%q, want 303 /account/sign-in", rec.Code, rec.Header().Get("Location"))
	}
	if b.cookie == "" || b.csrf == "" {
		t.Fatal("GET /account did not establish a session cookie/CSRF")
	}
	oldCSRF := b.csrf

	// Sign-in page works with no pending device code.
	rec = b.request(http.MethodGet, "/account/sign-in", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /account/sign-in status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Sign in with a passkey", `/link/recover`, "I lost my passkey",
		"No account yet? Ask your agent to connect to smartLease",
		`/account/static/account.css`, `/account/static/account.js`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("sign-in page missing %q", want)
		}
	}
	if strings.Contains(body, "link.css") {
		t.Error("account page loaded link.css; account pages must load only account.css")
	}
	if strings.Contains(body, "<style") || strings.Contains(body, "style=\"") || strings.Contains(body, "<script>") || strings.Contains(body, " onclick=") {
		t.Error("sign-in page contains inline style or script")
	}
	checkSecurityHeaders(t, rec)

	// Begin without a device code + finish with a real passkey assertion.
	assertionJSON := beginAccountLogin(t, b)
	assertChallenge, err := testauth.ParseRequestOptions(assertionJSON)
	if err != nil {
		t.Fatalf("ParseRequestOptions: %v", err)
	}
	assertionResp, err := authn.AssertionResponse(assertChallenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	rec = b.request(http.MethodPost, "/account/sign-in/finish", bytes.NewReader(assertionResp), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /account/sign-in/finish status=%d body=%s", rec.Code, rec.Body.String())
	}
	var next struct {
		Next string `json:"next"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &next); err != nil || next.Next != "/account/models" {
		t.Fatalf("sign-in finish body = %s err=%v, want next /account/models", rec.Body.String(), err)
	}
	sess, err := b.codec.Decode(b.cookie)
	if err != nil {
		t.Fatalf("decode session after sign-in: %v", err)
	}
	if sess.UserID != "u_account" {
		t.Fatalf("session user = %q, want u_account", sess.UserID)
	}
	if sess.CSRF == oldCSRF || b.csrf != sess.CSRF {
		t.Fatalf("CSRF not rotated at sign-in: old=%q session=%q", oldCSRF, sess.CSRF)
	}
	if sess.Ceremony != nil {
		t.Fatalf("ceremony not cleared after sign-in: %+v", sess.Ceremony)
	}

	// Signed-in frame for the three areas + redirect from /account.
	for _, path := range []string{"/account/models", "/account/billing", "/account/settings"} {
		rec = b.request(http.MethodGet, path, nil, "", false)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		page := rec.Body.String()
		for _, want := range []string{
			`href="/account/models"`, `href="/account/billing"`, `href="/account/settings"`,
			`action="/account/sign-out"`, `name="_csrf"`, `aria-current="page"`,
			`/account/static/account.css`,
		} {
			if !strings.Contains(page, want) {
				t.Errorf("GET %s missing %q", path, want)
			}
		}
		if strings.Contains(page, "link.css") || strings.Contains(page, "<style") || strings.Contains(page, "style=\"") {
			t.Errorf("GET %s violates account asset/CSP rules", path)
		}
		checkSecurityHeaders(t, rec)
	}
	rec = b.request(http.MethodGet, "/account", nil, "", false)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account/models" {
		t.Fatalf("GET /account signed in = %d loc=%q, want 303 /account/models", rec.Code, rec.Header().Get("Location"))
	}
}

func TestAccountAndLinkCeremoniesAreNotInterchangeable(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{}
	_, svc, _, b := newAccountTestHandler(t, &now, ad)
	authn, userHandle := createAccountTestPasskey(t, svc, "u_ceremony")

	rec := b.request(http.MethodGet, "/account/sign-in", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET sign-in: %d", rec.Code)
	}
	assertionJSON := beginAccountLogin(t, b)
	assertChallenge, err := testauth.ParseRequestOptions(assertionJSON)
	if err != nil {
		t.Fatal(err)
	}
	assertionResp, err := authn.AssertionResponse(assertChallenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	// An account_login ceremony cannot finish at the /link login route.
	rec = b.request(http.MethodPost, "/link/passkey/login/finish", bytes.NewReader(assertionResp), "application/json", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("account_login at /link login finish = %d body=%s, want 400", rec.Code, rec.Body.String())
	}

	// A normal link login ceremony cannot finish at the account route.
	sess, err := b.codec.Decode(b.cookie)
	if err != nil {
		t.Fatal(err)
	}
	sess.Ceremony = &Ceremony{Kind: CeremonyLogin, WebAuthn: &webauthn.SessionData{Challenge: "x"}}
	encoded, err := b.codec.Encode(sess)
	if err != nil {
		t.Fatal(err)
	}
	linkBrowser := &testBrowser{t: t, mux: b.mux, codec: b.codec, cookie: encoded, csrf: sess.CSRF}
	rec = linkBrowser.request(http.MethodPost, "/account/sign-in/finish", bytes.NewReader(assertionResp), "application/json", true)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "no sign-in in progress") {
		t.Fatalf("login ceremony at account finish = %d body=%s, want 400 no sign-in in progress", rec.Code, rec.Body.String())
	}
}

func TestAccountSignOutCSRFAndAgentBearerRejected(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY", Available: "1.00"}}}}
	_, _, _, b := newAccountTestHandler(t, &now, ad)
	signInAccountBrowser(t, b, "u_1")

	// POST without CSRF is 403.
	rec := b.request(http.MethodPost, "/account/sign-out", strings.NewReader(""), "application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("sign-out without CSRF = %d, want 403", rec.Code)
	}
	rec = b.request(http.MethodPost, "/account/sign-in/begin", nil, "", false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("sign-in begin without CSRF = %d, want 403", rec.Code)
	}
	rec = b.request(http.MethodPost, "/account/sign-in/finish", nil, "", false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("sign-in finish without CSRF = %d, want 403", rec.Code)
	}

	// Sign-out clears the cookie and redirects to sign-in; the response has
	// exactly one ql_session Set-Cookie and it is the expired one.
	form := url.Values{"_csrf": {b.csrf}}
	rec = b.request(http.MethodPost, "/account/sign-out", strings.NewReader(form.Encode()), "application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account/sign-in" {
		t.Fatalf("sign-out = %d loc=%q, want 303 /account/sign-in", rec.Code, rec.Header().Get("Location"))
	}
	var clearedCookies []*http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == CookieName {
			clearedCookies = append(clearedCookies, c)
		}
	}
	if len(clearedCookies) != 1 {
		t.Fatalf("sign-out Set-Cookie ql_session count = %d, want 1: %+v", len(clearedCookies), clearedCookies)
	}
	cleared := clearedCookies[0]
	if cleared.MaxAge >= 0 && !cleared.Expires.Before(now) {
		t.Fatalf("sign-out did not expire the session cookie: %+v", cleared)
	}

	// Agent bearer tokens do not authenticate the account console (no cookie).
	anon := &testBrowser{t: t, mux: b.mux, codec: b.codec}
	req := httptest.NewRequest(http.MethodGet, "/account/models", nil)
	req.Header.Set("Authorization", "Bearer qla_agent_token")
	rec = httptest.NewRecorder()
	anon.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account/sign-in" {
		t.Fatalf("agent bearer GET /account/models = %d loc=%q, want 303 sign-in", rec.Code, rec.Header().Get("Location"))
	}
	// POST without session is a 401 JSON, never data access.
	req = httptest.NewRequest(http.MethodPost, "/account/sign-out", nil)
	req.Header.Set("Authorization", "Bearer qla_agent_token")
	rec = httptest.NewRecorder()
	anon.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous POST /account/sign-out = %d, want 401", rec.Code)
	}
}

func TestAccountSignInBeginRateLimitHasOwnBucket(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	store := newFakeApprovalStore()
	svc := newTestService(t, store, &now)
	codec, err := NewSessionCodec([]byte(testSessionSecret), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	limiter, err := ratelimit.New(2, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(HandlerConfig{Service: svc, Codec: codec, CodeLimiter: limiter})
	if err != nil {
		t.Fatal(err)
	}
	h.SetAccountData(&fakeAccountData{})
	mux := http.NewServeMux()
	h.Register(mux)
	b := &testBrowser{t: t, mux: mux, codec: codec}
	if rec := b.request(http.MethodGet, "/account/sign-in", nil, "", false); rec.Code != http.StatusOK {
		t.Fatalf("GET sign-in: %d", rec.Code)
	}
	for i := 0; i < 2; i++ {
		if rec := b.request(http.MethodPost, "/account/sign-in/begin", nil, "", true); rec.Code != http.StatusOK {
			t.Fatalf("account sign-in begin %d = %d body=%s", i+1, rec.Code, rec.Body.String())
		}
	}
	if rec := b.request(http.MethodPost, "/account/sign-in/begin", nil, "", true); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("third account sign-in begin = %d, want 429", rec.Code)
	}
	// The device-code limiter bucket is separate: same remote addr is not 429.
	rec := postForm(t, b, "/link/code", url.Values{"user_code": {"NOPE-0000"}})
	if rec.Code == http.StatusTooManyRequests {
		t.Fatal("account sign-in attempts consumed the device-code rate-limit bucket")
	}
}

func TestAccountNoWalletAndNilAccountDataRoutesAbsent(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{wallets: map[string][]AccountWallet{}}
	_, _, _, b := newAccountTestHandler(t, &now, ad)
	signInAccountBrowser(t, b, "u_nowallet")
	for _, path := range []string{"/account/models", "/account/billing", "/account/settings"} {
		rec := b.request(http.MethodGet, path, nil, "", false)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s no-wallet status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		if !strings.Contains(body, "You have no wallet yet.") || !strings.Contains(body, `href="/link"`) {
			t.Errorf("GET %s missing no-wallet guidance: %s", path, body)
		}
	}

	// Nil AccountData: none of the /account routes are registered.
	_, _, _, nilBrowser := newAccountTestHandler(t, &now, nil)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/account"},
		{http.MethodGet, "/account/sign-in"},
		{http.MethodGet, "/account/models"},
		{http.MethodPost, "/account/sign-in/begin"},
		{http.MethodPost, "/account/sign-out"},
		{http.MethodGet, "/account/static/account.css"},
		{http.MethodGet, "/account/static/account.js"},
	} {
		rec := nilBrowser.request(tc.method, tc.path, nil, "", false)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s with nil AccountData = %d, want 404", tc.method, tc.path, rec.Code)
		}
	}

	// Account static assets are served when AccountData is wired, with the
	// same security headers as the pages.
	_, _, _, assetBrowser := newAccountTestHandler(t, &now, &fakeAccountData{})
	for _, path := range []string{"/account/static/account.css", "/account/static/account.js"} {
		rec := assetBrowser.request(http.MethodGet, path, nil, "", false)
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("GET %s status=%d len=%d, want 200 non-empty", path, rec.Code, rec.Body.Len())
		}
		checkSecurityHeaders(t, rec)
	}
}
