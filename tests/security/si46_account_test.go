package security

// SI-46: customer account console invariants (C1-C4):
//   (a) agent bearer tokens get nothing under /account (session cookie only);
//   (b) every id is checked against the session user (no oracle 404);
//   (c) every change requires CSRF and every settings change requires a fresh
//       passkey assertion ceremony;
//   (d) no float in internal/account;
//   (e) no hidden performance field in account HTML;
//   (f) the statement refuses when the balance does not add up.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/tests/testauth"
)

type si46Store struct {
	*si15Store
	mu    sync.Mutex
	users map[string]*approval.User
}

func newSI46Store() *si46Store {
	return &si46Store{si15Store: &si15Store{}, users: map[string]*approval.User{}}
}

func (s *si46Store) CreateUserWithPasskey(_ context.Context, userID string, cred webauthn.Credential, _ [][]byte, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users[userID] = &approval.User{ID: userID, Credentials: []webauthn.Credential{cred}}
	return nil
}

func (s *si46Store) GetUser(_ context.Context, userID string) (*approval.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[userID]
	if !ok {
		return nil, auth.ErrNotFound
	}
	return &approval.User{ID: u.ID, Credentials: append([]webauthn.Credential(nil), u.Credentials...)}, nil
}

func (s *si46Store) UpdatePasskey(_ context.Context, cred webauthn.Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		for i := range u.Credentials {
			if bytes.Equal(u.Credentials[i].ID, cred.ID) {
				u.Credentials[i] = cred
				return nil
			}
		}
	}
	return nil
}

type si46AccountData struct {
	wallets      []approval.AccountWallet
	choiceCalls  int
	lockCalls    int
	limitCalls   int
	discCalls    int
	lastChoiceAs string
	lastLimitAs  string
}

func newSI46AccountData() *si46AccountData {
	return &si46AccountData{wallets: []approval.AccountWallet{{
		ID: "w_1", Region: "cn-gd", Currency: "CNY", Available: "100.00", Held: "0.00",
	}}}
}

func (f *si46AccountData) AccountWallets(_ context.Context, userID string) ([]approval.AccountWallet, error) {
	if userID != "u_1" {
		return nil, approval.ErrConsoleNotFound
	}
	return append([]approval.AccountWallet(nil), f.wallets...), nil
}
func (f *si46AccountData) AccountBilling(_ context.Context, _ string, walletID, month string) (approval.AccountBilling, error) {
	if walletID != "w_1" {
		return approval.AccountBilling{}, approval.ErrConsoleNotFound
	}
	if month == "bad" {
		return approval.AccountBilling{}, approval.ErrConsoleInvalid
	}
	return approval.AccountBilling{
		Month: "2026-12", Timezone: "Asia/Shanghai", Currency: "CNY",
		Wallet: approval.AccountWallet{ID: walletID, Region: "cn-gd", Currency: "CNY", Available: "100.00", Held: "0.00"},
	}, nil
}
func (f *si46AccountData) AccountStatement(_ context.Context, _ string, walletID, month string) (approval.AccountStatement, error) {
	if walletID != "w_1" {
		return approval.AccountStatement{}, approval.ErrConsoleNotFound
	}
	return approval.AccountStatement{
		AccountBilling: approval.AccountBilling{
			Month: "2026-11", Timezone: "Asia/Shanghai", Currency: "CNY",
			Wallet: approval.AccountWallet{ID: walletID, Region: "cn-gd", Currency: "CNY", Available: "100.00", Held: "0.00"},
		},
		Number: "cn-gd/2026-11/" + walletID,
	}, nil
}
func (f *si46AccountData) AccountStatementMonths(_ context.Context, _ string, walletID string) ([]string, error) {
	if walletID != "w_1" {
		return nil, approval.ErrConsoleNotFound
	}
	return []string{"2026-11"}, nil
}
func (f *si46AccountData) AccountModels(_ context.Context, _ string) (approval.AccountModelsData, error) {
	return approval.AccountModelsData{
		Zones:       []approval.AccountZone{{ID: "cn-gd", Name: "Guangdong", Enabled: true, HasWallet: true}},
		WalletZones: []string{"cn-gd"},
		Blocks: map[string][]approval.AccountModelBlock{"cn-gd": {{
			RecipeID: "rc-1", Model: "m1", DisplayName: "Model One", Quant: "fp8", CtxIn: 100, CtxOut: 10,
			Price: approval.AccountZonePrice{Currency: "CNY", In: "1.00", Out: "2.00", Cache: "0.50", HasPrice: true},
			Providers: []approval.AccountProviderRow{{
				Name: "Lessor X", OfferID: "of_lessor", Untrusted: true, Up: true, Checks: 288, Failures: 1, Rounds: 288,
				SuccessPct: "99.6",
			}},
		}}},
	}, nil
}
func (f *si46AccountData) AccountRoutes(context.Context, string) (approval.AccountRoutesData, error) {
	return approval.AccountRoutesData{Contracts: []approval.AccountRouteContract{{
		ID: "ct_1", Kind: "flow", Model: "Model One", RecipeID: "rc-1", Quant: "fp8", Region: "cn-gd", Currency: "CNY",
		Offers:     []approval.AccountRouteOffer{{OfferID: "of_lessor", Name: "Lessor X", Untrusted: true}},
		Preference: approval.AccountRoutePreference{Mode: "auto", Fallback: "next_best", RequestType: "chat", Version: 1},
	}}}, nil
}
func (f *si46AccountData) AccountSetRouteChoice(_ context.Context, userID string, in approval.AccountRouteChoiceInput) (approval.AccountRoutePreference, error) {
	f.lastChoiceAs = userID
	if in.ContractID == "ct_other" {
		return approval.AccountRoutePreference{}, approval.ErrConsoleNotFound
	}
	f.choiceCalls++
	return approval.AccountRoutePreference{Mode: in.Mode, Version: in.ExpectedVersion + 1}, nil
}
func (f *si46AccountData) AccountSetRouteLock(_ context.Context, userID string, in approval.AccountRouteLockInput) (approval.AccountRoutePreference, error) {
	if in.ContractID == "ct_other" {
		return approval.AccountRoutePreference{}, approval.ErrConsoleNotFound
	}
	f.lockCalls++
	return approval.AccountRoutePreference{Mode: "auto", OwnerLocked: in.Locked, Version: in.ExpectedVersion + 1}, nil
}
func (f *si46AccountData) AccountAgents(context.Context, string) ([]approval.AccountAgent, error) {
	return []approval.AccountAgent{{
		ID: "ag_1", WalletID: "w_1", Region: "cn-gd", DisplayName: "My Agent",
		KeyFingerprint: "ed25519:abc", Status: "active", HasPolicy: true,
		Limits: approval.AccountAgentLimits{
			Currency: "CNY", SpendPerMonthMax: "100.00", SpendPerLeaseMax: "10.00",
			UsagePerLeasePerDayMax: "5.00", MaxConcurrentLeases: 1, RenewalMode: "ask", PolicyVersion: 1,
		},
	}}, nil
}
func (f *si46AccountData) AccountAgentLimits(_ context.Context, _ string, agentID string) (approval.AccountAgentLimits, error) {
	if agentID == "ag_other" {
		return approval.AccountAgentLimits{}, approval.ErrConsoleNotFound
	}
	return approval.AccountAgentLimits{
		Currency: "CNY", SpendPerMonthMax: "100.00", SpendPerLeaseMax: "10.00",
		UsagePerLeasePerDayMax: "5.00", MaxConcurrentLeases: 1, RenewalMode: "ask", PolicyVersion: 1,
	}, nil
}
func (f *si46AccountData) AccountSetLimits(_ context.Context, userID, agentID string, _ approval.AccountLimitsInput) (approval.AccountAgentLimits, error) {
	f.lastLimitAs = userID
	if agentID == "ag_other" {
		return approval.AccountAgentLimits{}, approval.ErrConsoleNotFound
	}
	f.limitCalls++
	return approval.AccountAgentLimits{Currency: "CNY", PolicyVersion: 2}, nil
}
func (f *si46AccountData) AccountDisconnectAgent(_ context.Context, _ string, agentID string) error {
	if agentID == "ag_other" {
		return approval.ErrConsoleNotFound
	}
	f.discCalls++
	return nil
}

func si46Handler(t *testing.T, now *time.Time, ad *si46AccountData) (*approval.Service, *si46Store, *si15Store, *si46Browser) {
	t.Helper()
	store := newSI46Store()
	svc, err := approval.NewService(store, approval.Config{
		RPID: "app.ql.example", RPOrigins: []string{"https://app.ql.example"},
		Now: func() time.Time { return *now },
	})
	if err != nil {
		t.Fatal(err)
	}
	// Register a real passkey for u_1 so StartAssertion works.
	creation, sd, err := svc.StartRegistration("u_1")
	if err != nil {
		t.Fatal(err)
	}
	creationJSON, _ := json.Marshal(creation)
	challenge, _, err := testauth.ParseCreationOptions(creationJSON)
	if err != nil {
		t.Fatal(err)
	}
	authn, err := testauth.New("app.ql.example", "https://app.ql.example")
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := authn.RegistrationResponse(challenge)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/link/passkey/register/finish", bytes.NewReader(regResp))
	req.Header.Set("Content-Type", "application/json")
	if _, _, err := svc.FinishRegistration(context.Background(), "u_1", *sd, req); err != nil {
		t.Fatalf("setup passkey: %v", err)
	}
	codec, err := approval.NewSessionCodec([]byte("0123456789abcdef0123456789abcdef"), func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	h, err := approval.NewHandler(approval.HandlerConfig{
		Service: svc, Codec: codec, SecureCookies: false, AccountShowChecks: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.SetAccountData(ad)
	mux := http.NewServeMux()
	h.Register(mux)
	sess, err := codec.New()
	if err != nil {
		t.Fatal(err)
	}
	sess.UserID = "u_1"
	cookie, err := codec.Encode(sess)
	if err != nil {
		t.Fatal(err)
	}
	return svc, store, &si15Store{}, &si46Browser{mux: mux, codec: codec, cookie: cookie, csrf: sess.CSRF}
}

type si46Browser struct {
	mux    *http.ServeMux
	codec  *approval.SessionCodec
	cookie string
	csrf   string
}

func (b *si46Browser) do(method, path, cookie, csrf string, body []byte, contentType string, bearer bool) *httptest.ResponseRecorder {
	var rdr *bytes.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	var req *http.Request
	if rdr != nil {
		req = httptest.NewRequest(method, path, rdr)
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if cookie != "" {
		req.Header.Set("Cookie", approval.CookieName+"="+cookie)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	if bearer {
		req.Header.Set("Authorization", "Bearer qla_si46_agent_token")
	}
	rec := httptest.NewRecorder()
	b.mux.ServeHTTP(rec, req)
	// Keep the browser session cookie up to date on Set-Cookie (expired
	// cookies have MaxAge < 0; live cookies replace the value).
	for _, c := range rec.Result().Cookies() {
		if c.Name == approval.CookieName {
			if c.MaxAge < 0 {
				b.cookie = ""
			} else if c.Value != "" {
				b.cookie = c.Value
				if s, err := b.codec.Decode(c.Value); err == nil {
					b.csrf = s.CSRF
				}
			}
		}
	}
	return rec
}

func TestSec_SI46_AccountAgentTokensGetNothingAndCsrfAndPasskeyGate(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := newSI46AccountData()
	svc, _, _, b := si46Handler(t, &now, ad)
	_ = svc
	anon := &si46Browser{mux: b.mux, codec: b.codec}

	// (a) An agent Bearer token is never a session: protected GETs redirect
	// to sign-in with no account data; POSTs are 401 with no backend calls.
	for _, path := range []string{
		"/account", "/account/models", "/account/billing", "/account/billing.csv?wallet=w_1",
		"/account/statement?wallet=w_1", "/account/settings",
	} {
		rec := anon.do(http.MethodGet, path, "", "", nil, "", true)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account/sign-in" {
			t.Errorf("GET %s with agent Bearer = %d loc=%q, want 303 /account/sign-in", path, rec.Code, rec.Header().Get("Location"))
		}
		body := rec.Body.String()
		if strings.Contains(body, "w_1") || strings.Contains(body, "Model One") || strings.Contains(body, "My Agent") {
			t.Errorf("GET %s with agent Bearer leaked account data", path)
		}
	}
	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/account/sign-out", url.Values{}},
		{"/account/routes/choice", url.Values{"contract_id": {"ct_1"}, "mode": {"auto"}, "expected_version": {"1"}}},
		{"/account/models/choice", url.Values{"contract_id": {"ct_1"}, "mode": {"pinned"}, "offer_id": {"of_lessor"}, "expected_version": {"1"}}},
		{"/account/routes/lock", url.Values{"contract_id": {"ct_1"}, "locked": {"1"}, "expected_version": {"1"}}},
		{"/account/action/limits/begin", url.Values{"agent_id": {"ag_1"}}},
		{"/account/action/limits/finish", url.Values{}},
		{"/account/action/disconnect/begin", url.Values{"agent_id": {"ag_1"}}},
		{"/account/action/disconnect/finish", url.Values{}},
		{"/account/action/passkey_remove/begin", url.Values{"passkey_id": {"eA"}}},
		{"/account/action/passkey_remove/finish", url.Values{}},
		{"/account/action/passkey_add/begin", url.Values{}},
		{"/account/action/passkey_add/finish", url.Values{}},
		{"/account/action/recovery_codes/begin", url.Values{}},
		{"/account/action/recovery_codes/finish", url.Values{}},
	} {
		rec := anon.do(http.MethodPost, tc.path, "", "", []byte(tc.form.Encode()), "application/x-www-form-urlencoded", true)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("POST %s with agent Bearer = %d, want 401", tc.path, rec.Code)
		}
	}
	if ad.choiceCalls != 0 || ad.lockCalls != 0 || ad.limitCalls != 0 || ad.discCalls != 0 {
		t.Fatalf("an agent Bearer request reached a backend writer: %+v", ad)
	}

	// (c1) Every POST without CSRF is 403 and reaches no backend writer.
	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/account/routes/choice", url.Values{"contract_id": {"ct_1"}, "mode": {"auto"}, "expected_version": {"1"}}},
		{"/account/models/choice", url.Values{"contract_id": {"ct_1"}, "mode": {"pinned"}, "offer_id": {"of_lessor"}, "expected_version": {"1"}}},
		{"/account/routes/lock", url.Values{"contract_id": {"ct_1"}, "locked": {"1"}, "expected_version": {"1"}}},
		{"/account/action/limits/begin", url.Values{"agent_id": {"ag_1"}}},
		{"/account/action/limits/finish", url.Values{}},
		{"/account/action/disconnect/begin", url.Values{"agent_id": {"ag_1"}}},
		{"/account/action/disconnect/finish", url.Values{}},
		{"/account/action/passkey_remove/begin", url.Values{"passkey_id": {"eA"}}},
		{"/account/action/passkey_remove/finish", url.Values{}},
		{"/account/action/passkey_add/begin", url.Values{}},
		{"/account/action/passkey_add/finish", url.Values{}},
		{"/account/action/recovery_codes/begin", url.Values{}},
		{"/account/action/recovery_codes/finish", url.Values{}},
	} {
		rec := b.do(http.MethodPost, tc.path, b.cookie, "", []byte(tc.form.Encode()), "application/x-www-form-urlencoded", false)
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST %s without CSRF = %d, want 403", tc.path, rec.Code)
		}
	}
	if ad.choiceCalls != 0 || ad.lockCalls != 0 || ad.limitCalls != 0 || ad.discCalls != 0 {
		t.Fatalf("a CSRF-less request reached a backend writer: %+v", ad)
	}

	// (c2) Every settings action finish without a passkey ceremony is 400 and
	// writes nothing.
	for _, action := range []string{
		approval.AccountActionLimits, approval.AccountActionDisconnect,
		approval.AccountActionPasskeyRemove, approval.AccountActionPasskeyAdd,
		approval.AccountActionRecoveryCodes,
	} {
		rec := b.do(http.MethodPost, "/account/action/"+action+"/finish", b.cookie, b.csrf, []byte("{}"), "application/json", false)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("finish %s without ceremony = %d body=%s, want 400", action, rec.Code, rec.Body.String())
		}
	}
	if ad.limitCalls != 0 || ad.discCalls != 0 {
		t.Fatalf("finish without passkey reached backend writer: %+v", ad)
	}
	// Begin limits with CSRF starts an assertion (no write); finish with a bad
	// assertion body fails the passkey check and still writes nothing.
	rec := b.do(http.MethodPost, "/account/action/limits/begin", b.cookie, b.csrf,
		[]byte("agent_id=ag_1&spend_per_month_max=200&spend_per_lease_max=20&usage_per_lease_per_day_max=10&max_concurrent_leases=2&renewal_mode=ask"),
		"application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("limits begin = %d body=%s", rec.Code, rec.Body.String())
	}
	if ad.limitCalls != 0 {
		t.Fatal("limits begin wrote before passkey finish")
	}
	rec = b.do(http.MethodPost, "/account/action/limits/finish", b.cookie, b.csrf, []byte("{}"), "application/json", false)
	if rec.Code != http.StatusBadRequest && rec.Code != http.StatusUnauthorized {
		t.Fatalf("limits finish with bad assertion = %d body=%s, want 400/401", rec.Code, rec.Body.String())
	}
	if ad.limitCalls != 0 {
		t.Fatal("bad passkey assertion reached AccountSetLimits")
	}
	// Provider-choice changes need session+CSRF (no passkey), but every id is
	// checked against the session user (other contract -> 404, no write).
	rec = b.do(http.MethodPost, "/account/routes/choice", b.cookie, b.csrf,
		[]byte("contract_id=ct_other&mode=auto&expected_version=1&user_id=u_2"),
		"application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("other user's contract choice = %d body=%s, want 404", rec.Code, rec.Body.String())
	}
	if ad.choiceCalls != 0 {
		t.Fatal("other-user contract reached AccountSetRouteChoice")
	}
	// The session user is always used, never a form-supplied user id.
	rec = b.do(http.MethodPost, "/account/routes/choice", b.cookie, b.csrf,
		[]byte("contract_id=ct_1&mode=auto&expected_version=1&user_id=u_2"),
		"application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusSeeOther || ad.choiceCalls != 1 || ad.lastChoiceAs != "u_1" {
		t.Fatalf("choice with form user_id = %d calls=%d as=%q, want 303/1/u_1", rec.Code, ad.choiceCalls, ad.lastChoiceAs)
	}
	// The Models-page provider switch uses the same owner boundary: another
	// user's/unknown contract is a no-oracle 404 and never reaches the writer.
	rec = b.do(http.MethodPost, "/account/models/choice", b.cookie, b.csrf,
		[]byte("contract_id=ct_other&mode=auto&expected_version=1&user_id=u_2"),
		"application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusNotFound || ad.choiceCalls != 1 {
		t.Fatalf("other-user Models choice = %d calls=%d, want 404/1", rec.Code, ad.choiceCalls)
	}
	// Other user's/unknown wallet is 404 on Billing and Statement.
	for _, path := range []string{"/account/billing?wallet=w_other", "/account/statement?wallet=w_other"} {
		rec := b.do(http.MethodGet, path, b.cookie, "", nil, "", false)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, rec.Code)
		}
	}
	// Other agent IDs are 404 at limits and disconnect begin.
	for _, tc := range []struct {
		path string
		form string
	}{
		{"/account/action/limits/begin", "agent_id=ag_other&spend_per_month_max=200&spend_per_lease_max=20&usage_per_lease_per_day_max=10&max_concurrent_leases=2&renewal_mode=ask"},
		{"/account/action/disconnect/begin", "agent_id=ag_other"},
	} {
		rec := b.do(http.MethodPost, tc.path, b.cookie, b.csrf, []byte(tc.form), "application/x-www-form-urlencoded", false)
		if rec.Code != http.StatusNotFound {
			t.Errorf("POST %s other agent = %d body=%s, want 404", tc.path, rec.Code, rec.Body.String())
		}
	}
	if ad.limitCalls != 0 || ad.discCalls != 0 {
		t.Fatalf("other-agent action reached backend writer: %+v", ad)
	}
}

func TestSec_SI46_NoFloatsNoHiddenPerfFieldsAndStatementRefuses(t *testing.T) {
	// (d) No floating point in the account read model packages.
	root := filepath.Join("..", "..")
	violations, err := scanMoneyPackages(root, []string{"internal/account"}, map[string]bool{"internal/account": true})
	if err != nil || len(violations) > 0 {
		t.Fatalf("SI-46 no-float scan failed: err=%v violations=%v", err, violations)
	}

	// (e) No hidden performance fields in account templates or rendered HTML.
	forbidden := []string{"owner_id", "deployment_id", "deployments", "prober", "node_id", "ownerid"}
	matches, err := filepath.Glob(filepath.Join(root, "internal", "approval", "templates", "account_*.html"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("account templates not found: %v err=%v", matches, err)
	}
	for _, path := range matches {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lower := strings.ToLower(string(raw))
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Errorf("account template %s contains forbidden perf field %q", path, bad)
			}
		}
	}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := newSI46AccountData()
	_, _, _, b := si46Handler(t, &now, ad)
	rec := b.do(http.MethodGet, "/account/models", b.cookie, "", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /account/models = %d body=%s", rec.Code, rec.Body.String())
	}
	body := strings.ToLower(rec.Body.String())
	for _, bad := range forbidden {
		if strings.Contains(body, bad) {
			t.Errorf("Models HTML contains forbidden perf field %q", bad)
		}
	}
	for _, bad := range []string{`name="owner`, `name="deployment`, `name="node`, `name="prober`} {
		if strings.Contains(body, bad) {
			t.Errorf("Models HTML contains a hidden performance input %q", bad)
		}
	}
	for _, bad := range []string{"ow_", "nd_", "pd_"} {
		if strings.Contains(body, bad) {
			t.Errorf("Models HTML contains internal identifier prefix %q", bad)
		}
	}
	// Settings HTML also carries no hidden perf fields (agent/contract/passkey
	// ids are user-scoped console ids, not perf fields).
	rec = b.do(http.MethodGet, "/account/settings", b.cookie, "", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /account/settings = %d", rec.Code)
	}
	sbody := strings.ToLower(rec.Body.String())
	for _, bad := range forbidden {
		if strings.Contains(sbody, bad) {
			t.Errorf("Settings HTML contains forbidden perf field %q", bad)
		}
	}

	// (f) Statement refuses when wallets and ledger do not add up (source pin:
	// §4.5 balance_now == balance + held and the opening+topups-charges+credits
	// = closing equation both return ErrBalanceMismatch; integration tests pin
	// the live refusal in internal/account/service_int_test.go).
	svcSrc, err := os.ReadFile(filepath.Join(root, "internal", "account", "service.go"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(svcSrc)
	for _, want := range []string{
		"walletTotal.Cmp(nowAmt)", "ErrBalanceMismatch",
		"closingAmt, err := money.Parse(closing, currency)", "expected.Cmp(closingAmt)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("internal/account/service.go missing statement integrity pin %q", want)
		}
	}
	// (b) Static scoping pins: every account money/agent/tokenflow/passkey
	// query binds the wallet/agent/passkey to the session user.
	dbFiles := map[string][]string{
		filepath.Join(root, "db", "queries", "account.sql"): {
			"le.region_id = sqlc.arg(region_id)", "t.wallet_id = sqlc.arg(wallet_id)",
		},
		filepath.Join(root, "db", "queries", "account_settings.sql"): {
			"WHERE a.id = $1 AND w.user_id = $2",
			"WHERE l.agent_id = $1", "AND w.user_id = $2",
		},
		filepath.Join(root, "db", "queries", "policy.sql"): {
			"WHERE a.id = $1 AND w.user_id = $2",
		},
		filepath.Join(root, "db", "queries", "tokenflow.sql"): {
			"WHERE ct.id = $1 AND w.user_id = $2",
			"GetOwnerTokenContractForUpdate", "FOR UPDATE OF ct",
		},
		filepath.Join(root, "db", "queries", "auth.sql"): {
			"WHERE id = $1 AND user_id = $2",
			"DELETE FROM passkeys", "WHERE id = $1 AND user_id = $2",
		},
	}
	for path, wants := range dbFiles {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(string(raw), want) {
				t.Errorf("%s missing user/region scope pin %q", path, want)
			}
		}
	}
	// The account handlers never read an Authorization header as credentials.
	handlerFiles, _ := filepath.Glob(filepath.Join(root, "internal", "approval", "account*.go"))
	for _, path := range handlerFiles {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), `Header.Get("Authorization")`) || strings.Contains(string(raw), `r.Header.Get("authorization")`) {
			t.Errorf("%s reads Authorization; account pages must use only the session cookie", path)
		}
	}
}
