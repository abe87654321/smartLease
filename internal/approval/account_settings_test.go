package approval

// C4-02 Settings agents + change-limits step-up tests.

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/ql/compute-lease/tests/testauth"
)

func limitsAgentsFake() []AccountAgent {
	return []AccountAgent{
		{
			ID: "ag_1", WalletID: "w_1", Region: "cn-gd",
			DisplayName: "<b>Agent One</b>", KeyFingerprint: "ed25519:abc123",
			Status: "active", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
			MonthlySpent: "25.00", HasPolicy: true,
			Limits: AccountAgentLimits{
				Currency: "CNY", SpendPerMonthMax: "1000.00", SpendPerLeaseMax: "100.00",
				UsagePerLeasePerDayMax: "20.00", MaxConcurrentLeases: 2,
				RenewalMode: "ask", MaxCostPerRenewal: "80.00", PolicyVersion: 2,
			},
		},
		{
			ID: "ag_frozen", WalletID: "w_1", Region: "cn-gd",
			DisplayName: "Frozen Agent", KeyFingerprint: "ed25519:frozen",
			Status: "frozen", CreatedAt: time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
			MonthlySpent: "0.00", HasPolicy: true,
			Limits: AccountAgentLimits{
				Currency: "CNY", SpendPerMonthMax: "900.00", SpendPerLeaseMax: "90.00",
				UsagePerLeasePerDayMax: "10.00", MaxConcurrentLeases: 1,
				RenewalMode: "auto", MaxCostPerRenewal: "70.00", PolicyVersion: 1,
			},
		},
		{
			ID: "ag_revoked", WalletID: "w_1", Region: "cn-gd",
			DisplayName: "Old Agent", KeyFingerprint: "ed25519:revoked",
			Status: "revoked", CreatedAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC),
			RevokedAt: time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC),
			HasPolicy: true,
			Limits: AccountAgentLimits{
				Currency: "CNY", SpendPerMonthMax: "500.00", SpendPerLeaseMax: "50.00",
				UsagePerLeasePerDayMax: "5.00", MaxConcurrentLeases: 1, RenewalMode: "off",
				PolicyVersion: 1,
			},
		},
	}
}

func newSettingsHandler(t *testing.T, now *time.Time, ad *fakeAccountData) (*Handler, *Service, *testBrowser) {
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
	h.SetAccountData(ad)
	mux := http.NewServeMux()
	h.Register(mux)
	b := &testBrowser{t: t, mux: mux, codec: codec}
	signInAccountBrowser(t, b, "u_1")
	return h, svc, b
}

func limitsForm() url.Values {
	return url.Values{
		"agent_id":                    {"ag_1"},
		"spend_per_month_max":         {"5000"},
		"spend_per_lease_max":         {"250"},
		"usage_per_lease_per_day_max": {"75"},
		"max_concurrent_leases":       {"4"},
		"renewal_mode":                {"auto"},
	}
}

func TestAccountSettingsAgentsShowsLimitsBarAndRevokedList(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		routes:  AccountRoutesData{},
		agents:  limitsAgentsFake(),
	}
	_, _, b := newSettingsHandler(t, &now, ad)
	rec := b.request(http.MethodGet, "/account/settings", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings status = %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Agents", "Name chosen by the agent", "ed25519:abc123",
		"Monthly limit", "1000.00 CNY", "One rental", "100.00 CNY",
		"Token usage per day", "20.00 CNY", "Rentals at once",
		"Ask me first", "Change limits", `data-account-action="limits"`,
		`data-form="limits-ag_1"`, `id="limits-ag_1"`,
		`name="spend_per_month_max"`, `name="spend_per_lease_max"`,
		`name="usage_per_lease_per_day_max"`, `name="max_concurrent_leases"`,
		`name="renewal_mode"`, "New limits apply to new spending. Rentals that are already running continue to their end date.",
		"Spent this month 25.00 CNY of 1000.00 CNY",
		"Automatic within limits", "up to 70.00 CNY per renewal",
		"Frozen", "Limits can be changed when it is active.",
		"Revoked agents (1)", "Old Agent", "ed25519:revoked",
		`id="account-action-preview"`, `src="/account/static/account.js"`,
		"/account/static/account.css",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("settings agents page missing %q", want)
		}
	}
	// Agent name is third-party text and must be escaped.
	if strings.Contains(body, "<b>Agent One</b>") || !strings.Contains(body, "&lt;b&gt;Agent One&lt;/b&gt;") {
		t.Error("agent display name was not HTML-escaped")
	}
	// Revoked agent has no change-limits form.
	if strings.Contains(body, `data-form="limits-ag_revoked"`) || strings.Contains(body, `id="limits-ag_revoked"`) {
		t.Error("revoked agent rendered a limits form")
	}
	// No inline style/script attributes.
	if strings.Contains(body, `style="`) || strings.Contains(body, "<style") || strings.Contains(body, "<script>") {
		t.Error("settings page contains inline style/script")
	}
	checkSecurityHeaders(t, rec)
}

func TestAccountLimitsBeginPreviewAndFinishUsesCeremonyValues(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		agents:  limitsAgentsFake(),
	}
	_, svc, b := newSettingsHandler(t, &now, ad)
	authn, userHandle := createAccountTestPasskey(t, svc, "u_1")

	form := limitsForm()
	rec := b.request(http.MethodPost, "/account/action/limits/begin",
		strings.NewReader(form.Encode()), "application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("limits begin = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(ad.setLimitsCalls) != 0 {
		t.Fatal("begin saved limits before the passkey check")
	}
	var begin struct {
		Preview accountActionPreview `json:"preview"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &begin); err != nil {
		t.Fatalf("decode begin response: %v body=%s", err, rec.Body.String())
	}
	pv := begin.Preview
	if pv.Action != "limits" || pv.Title != "Change limits" || pv.AgentName != "<b>Agent One</b>" || !pv.AgentNameUntrusted {
		t.Fatalf("preview header = %+v", pv)
	}
	if len(pv.Rows) != 5 {
		t.Fatalf("preview rows = %+v, want 5", pv.Rows)
	}
	wantRows := [][3]string{
		{"Monthly limit", "1000.00 CNY", "5000.00 CNY"},
		{"One rental", "100.00 CNY", "250.00 CNY"},
		{"Token usage per day", "20.00 CNY", "75.00 CNY"},
		{"Rentals at once", "2", "4"},
		{"Renewal", "Ask me first", "Automatic within limits"},
	}
	for i, w := range wantRows {
		r := pv.Rows[i]
		if r.Label != w[0] || r.Old != w[1] || r.New != w[2] {
			t.Errorf("preview row %d = %+v, want %v", i, r, w)
		}
	}
	// The old and new values are shown before the passkey assertion finishes;
	// no policy write happened yet and the ceremony is stored in the session.
	sess, err := b.codec.Decode(b.cookie)
	if err != nil || sess.Ceremony == nil || sess.Ceremony.Kind != CeremonyAccountAction ||
		sess.Ceremony.Account == nil || sess.Ceremony.Account.Action != AccountActionLimits ||
		sess.Ceremony.Account.ExpectedVersion != 2 {
		t.Fatalf("begin session ceremony = %+v err=%v", sess, err)
	}
	challenge, err := testauth.ParseRequestOptions(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("parse assertion options: %v", err)
	}
	assertion, err := authn.AssertionResponse(challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}

	// Finish with different query/form values still saves the values from
	// begin (finish never reads them).
	oldCookie, oldCSRF := b.cookie, b.csrf
	rec = b.request(http.MethodPost, "/account/action/limits/finish?spend_per_month_max=999.00&max_concurrent_leases=99",
		bytes.NewReader(assertion), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("limits finish = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(ad.setLimitsCalls) != 1 {
		t.Fatalf("setLimits calls = %d, want 1", len(ad.setLimitsCalls))
	}
	call := ad.setLimitsCalls[0]
	if call.AgentID != "ag_1" || call.ExpectedVersion != 2 ||
		call.SpendPerMonthMax != "5000.00" || call.SpendPerLeaseMax != "250.00" ||
		call.UsagePerLeasePerDayMax != "75.00" || call.MaxConcurrentLeases != 4 ||
		call.RenewalMode != "auto" {
		t.Fatalf("saved limits = %+v, want values from begin", call)
	}
	if ad.setLimitsUser != "u_1" {
		t.Fatalf("setLimits user = %q, want u_1", ad.setLimitsUser)
	}
	if ad.agents[0].Limits.PolicyVersion != 3 || ad.agents[0].Limits.SpendPerMonthMax != "5000.00" {
		t.Fatalf("fake agent after finish = %+v", ad.agents[0].Limits)
	}
	sess, err = b.codec.Decode(b.cookie)
	if err != nil || sess.Ceremony != nil {
		t.Fatalf("ceremony after finish = %+v err=%v, want cleared", sess, err)
	}

	// Replaying the same finish with the old signed cookie (old ceremony) must
	// save only once: the backend expected version is now stale -> 409.
	assertion2, err := authn.AssertionResponse(challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	replay := &testBrowser{t: t, mux: b.mux, codec: b.codec, cookie: oldCookie, csrf: oldCSRF}
	rec = replay.request(http.MethodPost, "/account/action/limits/finish",
		bytes.NewReader(assertion2), "application/json", true)
	if rec.Code != http.StatusConflict {
		t.Fatalf("replayed finish = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	if ad.agents[0].Limits.PolicyVersion != 3 || ad.agents[0].Limits.SpendPerMonthMax != "5000.00" {
		t.Fatalf("replay changed policy again: %+v", ad.agents[0].Limits)
	}
}

func TestAccountLimitsBeginRejectsBadInputsAndOtherAgents(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		agents:  limitsAgentsFake(),
	}
	_, svc, b := newSettingsHandler(t, &now, ad)
	_ = svc
	for name, mutate := range map[string]func(url.Values){
		"negative":                func(f url.Values) { f.Set("spend_per_month_max", "-1") },
		"negative lease":          func(f url.Values) { f.Set("spend_per_lease_max", "-0.01") },
		"negative usage":          func(f url.Values) { f.Set("usage_per_lease_per_day_max", "-2") },
		"empty":                   func(f url.Values) { f.Set("spend_per_month_max", "") },
		"empty lease":             func(f url.Values) { f.Set("spend_per_lease_max", " ") },
		"other currency":          func(f url.Values) { f.Set("spend_per_month_max", "USD 10.00") },
		"currency suffix":         func(f url.Values) { f.Set("spend_per_lease_max", "10 CNY") },
		"bad renewal":             func(f url.Values) { f.Set("renewal_mode", "sometimes") },
		"bad concurrency":         func(f url.Values) { f.Set("max_concurrent_leases", "-1") },
		"non numeric concurrency": func(f url.Values) { f.Set("max_concurrent_leases", "many") },
	} {
		form := limitsForm()
		mutate(form)
		rec := postForm(t, b, "/account/action/limits/begin", form)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("begin %s = %d body=%s, want 400", name, rec.Code, rec.Body.String())
		}
		sess, _ := b.codec.Decode(b.cookie)
		if sess != nil && sess.Ceremony != nil {
			t.Errorf("begin %s stored a ceremony", name)
		}
	}
	// A frozen agent is refused at begin (the store re-checks at finish).
	form := limitsForm()
	form.Set("agent_id", "ag_frozen")
	rec := postForm(t, b, "/account/action/limits/begin", form)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "This agent is not active") {
		t.Fatalf("frozen agent begin = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	sessFrozen, _ := b.codec.Decode(b.cookie)
	if sessFrozen != nil && sessFrozen.Ceremony != nil {
		t.Fatal("frozen agent begin stored a ceremony")
	}
	// Another user's / unknown agent is 404 with no existence oracle detail.
	form = limitsForm()
	form.Set("agent_id", "ag_other")
	rec = postForm(t, b, "/account/action/limits/begin", form)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "That agent was not found.") {
		t.Fatalf("other agent begin = %d body=%s, want 404", rec.Code, rec.Body.String())
	}
	// Unknown action and missing CSRF / session are refused.
	form = limitsForm()
	form.Set("action", "bogus")
	rec = postForm(t, b, "/account/action/bogus/begin", form)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown action begin = %d, want 400", rec.Code)
	}
	rec = b.request(http.MethodPost, "/account/action/limits/begin",
		strings.NewReader(limitsForm().Encode()), "application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("begin without CSRF = %d, want 403", rec.Code)
	}
	anon := &testBrowser{t: t, mux: b.mux, codec: b.codec}
	rec = anon.request(http.MethodPost, "/account/action/limits/begin",
		strings.NewReader(limitsForm().Encode()), "application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous begin = %d, want 401", rec.Code)
	}
	if len(ad.setLimitsCalls) != 0 {
		t.Fatalf("invalid begins reached backend: %+v", ad.setLimitsCalls)
	}
}

func TestAccountActionFinishChecksActionAndUser(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		agents:  limitsAgentsFake(),
	}
	_, svc, b := newSettingsHandler(t, &now, ad)
	authn, userHandle := createAccountTestPasskey(t, svc, "u_1")
	rec := postForm(t, b, "/account/action/limits/begin", limitsForm())
	if rec.Code != http.StatusOK {
		t.Fatalf("begin = %d body=%s", rec.Code, rec.Body.String())
	}
	challenge, err := testauth.ParseRequestOptions(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := authn.AssertionResponse(challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	// Wrong action for the stored ceremony -> 400, nothing saved.
	rec = b.request(http.MethodPost, "/account/action/disconnect/finish",
		bytes.NewReader(assertion), "application/json", true)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "no account action in progress") {
		t.Fatalf("wrong action finish = %d body=%s, want 400", rec.Code, rec.Body.String())
	}
	if len(ad.setLimitsCalls) != 0 {
		t.Fatal("wrong action reached backend")
	}

	// Wrong session user with a validly signed ceremony for another user -> 400.
	sess, err := b.codec.Decode(b.cookie)
	if err != nil {
		t.Fatal(err)
	}
	sess.UserID = "u_2"
	tampered, err := b.codec.Encode(sess)
	if err != nil {
		t.Fatal(err)
	}
	other := &testBrowser{t: t, mux: b.mux, codec: b.codec, cookie: tampered, csrf: sess.CSRF}
	rec = other.request(http.MethodPost, "/account/action/limits/finish",
		bytes.NewReader(assertion), "application/json", true)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "no account action in progress") {
		t.Fatalf("other user finish = %d body=%s, want 400", rec.Code, rec.Body.String())
	}
	if len(ad.setLimitsCalls) != 0 {
		t.Fatal("other user finish reached backend")
	}

	// Tampered ceremony agent target is still scoped by the backend: the
	// fake returns not-found for ag_other -> 404, no policy change.
	sess, err = b.codec.Decode(b.cookie)
	if err != nil {
		t.Fatal(err)
	}
	sess.Ceremony.Account.AgentID = "ag_other"
	tamperedAgent, err := b.codec.Encode(sess)
	if err != nil {
		t.Fatal(err)
	}
	otherAgent := &testBrowser{t: t, mux: b.mux, codec: b.codec, cookie: tamperedAgent, csrf: sess.CSRF}
	assertion2, err := authn.AssertionResponse(challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	rec = otherAgent.request(http.MethodPost, "/account/action/limits/finish",
		bytes.NewReader(assertion2), "application/json", true)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("tampered agent finish = %d body=%s, want 404", rec.Code, rec.Body.String())
	}
	if ad.agents[0].Limits.PolicyVersion != 2 {
		t.Fatalf("tampered agent finish changed policy: %+v", ad.agents[0].Limits)
	}
	_ = limitsForm
}

func TestAccountDisconnectPreviewRunningLeasesAndRevokeFlow(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	agents := limitsAgentsFake()
	agents[0].RunningLeases = []AccountRunningLease{{
		ID: "ls_1", Model: "DeepSeek-V4.1-Flash", State: "active",
		PeriodStart: time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC),
		PeriodEnd:   time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC),
	}}
	agents[2].RunningLeases = []AccountRunningLease{{
		ID: "ls_old", Model: "Old-Model", State: "expiring",
		PeriodEnd: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC),
	}}
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		agents:  agents,
	}
	_, svc, b := newSettingsHandler(t, &now, ad)
	authn, userHandle := createAccountTestPasskey(t, svc, "u_1")

	rec := b.request(http.MethodGet, "/account/settings", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Running rentals",
		"Rental ls_1 — DeepSeek-V4.1-Flash — Active — ends 2026-12-25 12:00 UTC",
		"Rental ls_old — Old-Model — Expiring — ends 2026-12-24 00:00 UTC",
		`data-account-action="disconnect"`, `data-form="disconnect-ag_1"`,
		"Disconnecting stops the agent's sign-in and tokens. It does not end a rental and the charges of a running rental continue.",
		"Running rentals that continue:",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("settings disconnect UI missing %q", want)
		}
	}
	if strings.Contains(body, `data-form="disconnect-ag_revoked"`) {
		t.Error("revoked agent rendered a disconnect form")
	}

	// Begin returns a server-built preview listing the running rentals.
	rec = b.request(http.MethodPost, "/account/action/disconnect/begin",
		strings.NewReader(url.Values{"agent_id": {"ag_1"}}.Encode()),
		"application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("disconnect begin = %d body=%s", rec.Code, rec.Body.String())
	}
	var begin struct {
		Preview accountActionPreview `json:"preview"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &begin); err != nil {
		t.Fatalf("decode disconnect begin: %v body=%s", err, rec.Body.String())
	}
	pv := begin.Preview
	if pv.Action != AccountActionDisconnect || pv.Title != "Disconnect agent" ||
		pv.AgentName != "<b>Agent One</b>" || !pv.AgentNameUntrusted {
		t.Fatalf("disconnect preview header = %+v", pv)
	}
	joined := strings.Join(pv.Bullets, " | ")
	for _, want := range []string{
		"Disconnecting stops the agent's sign-in and tokens.",
		"Rental ls_1 — DeepSeek-V4.1-Flash — Active — ends 2026-12-25 12:00 UTC",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("disconnect preview bullets missing %q: %v", want, pv.Bullets)
		}
	}
	if len(ad.disconnectCalls) != 0 {
		t.Fatal("disconnect executed before passkey finish")
	}
	challenge, err := testauth.ParseRequestOptions(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := authn.AssertionResponse(challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	rec = b.request(http.MethodPost, "/account/action/disconnect/finish",
		bytes.NewReader(assertion), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("disconnect finish = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(ad.disconnectCalls) != 1 || ad.disconnectCalls[0] != "ag_1" || ad.disconnectUsers[0] != "u_1" {
		t.Fatalf("disconnect calls = %v users=%v", ad.disconnectCalls, ad.disconnectUsers)
	}
	if ad.agents[0].Status != "revoked" {
		t.Fatalf("agent status after disconnect = %q", ad.agents[0].Status)
	}
	if len(ad.agents[0].RunningLeases) != 1 {
		t.Fatalf("disconnect touched running leases: %+v", ad.agents[0].RunningLeases)
	}
	// The running rental is still listed and the agent is under the revoked list.
	rec = b.request(http.MethodGet, "/account/settings", nil, "", false)
	body = rec.Body.String()
	if !strings.Contains(body, "Rental ls_1 — DeepSeek-V4.1-Flash — Active — ends 2026-12-25 12:00 UTC") ||
		!strings.Contains(body, "Revoked agents (2)") {
		t.Errorf("after disconnect settings missing running rental or revoked agent")
	}

	// A second disconnect changes nothing and still succeeds (idempotent).
	revokedAt := ad.agents[0].RevokedAt
	rec = postForm(t, b, "/account/action/disconnect/begin", url.Values{"agent_id": {"ag_1"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("second disconnect begin = %d body=%s", rec.Code, rec.Body.String())
	}
	challenge, err = testauth.ParseRequestOptions(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	assertion2, err := authn.AssertionResponse(challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	rec = b.request(http.MethodPost, "/account/action/disconnect/finish",
		bytes.NewReader(assertion2), "application/json", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("second disconnect finish = %d body=%s", rec.Code, rec.Body.String())
	}
	if ad.agents[0].Status != "revoked" || !ad.agents[0].RevokedAt.Equal(revokedAt) {
		t.Fatalf("second disconnect changed agent: %+v", ad.agents[0])
	}

	// Another user's / unknown agent is 404 at begin.
	rec = postForm(t, b, "/account/action/disconnect/begin", url.Values{"agent_id": {"ag_other"}})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("other agent disconnect begin = %d body=%s, want 404", rec.Code, rec.Body.String())
	}
	// Agent bearer/no session cannot start disconnect.
	anon := &testBrowser{t: t, mux: b.mux, codec: b.codec}
	rec = anon.request(http.MethodPost, "/account/action/disconnect/begin",
		strings.NewReader(url.Values{"agent_id": {"ag_1"}}.Encode()),
		"application/x-www-form-urlencoded", true)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous disconnect begin = %d, want 401", rec.Code)
	}
}

func TestAccountSettingsAgentWithoutPolicyShowsPlaceholder(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		agents: []AccountAgent{{
			ID: "ag_nopolicy", WalletID: "w_1", Region: "cn-gd",
			DisplayName: "New Agent", KeyFingerprint: "ed25519:new",
			Status: "active", CreatedAt: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC),
			HasPolicy: false,
		}},
	}
	_, _, b := newSettingsHandler(t, &now, ad)
	rec := b.request(http.MethodGet, "/account/settings", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings = %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "No policy yet. Ask your agent to set limits.") {
		t.Errorf("no-policy agent card missing placeholder: %s", body)
	}
	if strings.Contains(body, `id="limits-ag_nopolicy"`) || strings.Contains(body, `data-form="limits-ag_nopolicy"`) {
		t.Error("no-policy agent rendered a broken limits form")
	}
	if strings.Contains(body, "Monthly limit") {
		t.Error("no-policy agent rendered empty limits block")
	}
}

func TestAccountActionPostsRejectAgentBearer(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		agents:  limitsAgentsFake(),
	}
	_, _, _, b := newAccountTestHandler(t, &now, ad)
	for _, path := range []string{"/account/action/limits/begin", "/account/action/limits/finish"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("agent_id=ag_1"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer qla_agent_token")
		rec := httptest.NewRecorder()
		b.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("agent bearer POST %s = %d, want 401", path, rec.Code)
		}
	}
	if len(ad.setLimitsCalls) != 0 {
		t.Fatalf("agent bearer reached backend: %+v", ad.setLimitsCalls)
	}
}

func TestAccountLimitsBeginFailsClosedWhenAgentListErrors(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets:       map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		agents:        limitsAgentsFake(),
		agentsListErr: errors.New("transient list error"),
	}
	_, _, b := newSettingsHandler(t, &now, ad)
	rec := postForm(t, b, "/account/action/limits/begin", limitsForm())
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("limits begin with agent list error = %d body=%s, want 500", rec.Code, rec.Body.String())
	}
	sess, _ := b.codec.Decode(b.cookie)
	if sess != nil && sess.Ceremony != nil {
		t.Fatalf("failed begin stored a ceremony: %+v", sess.Ceremony)
	}
	if len(ad.setLimitsCalls) != 0 {
		t.Fatalf("failed begin reached backend: %+v", ad.setLimitsCalls)
	}
}

func TestAccountActionAndLoginCeremoniesAreNotInterchangeable(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		agents:  limitsAgentsFake(),
	}
	_, _, b := newSettingsHandler(t, &now, ad)
	// account_login ceremony cannot finish at an account action finish route.
	sess, err := b.codec.Decode(b.cookie)
	if err != nil {
		t.Fatal(err)
	}
	sess.Ceremony = &Ceremony{Kind: CeremonyAccountLogin, WebAuthn: &webauthn.SessionData{Challenge: "x"}}
	encoded, err := b.codec.Encode(sess)
	if err != nil {
		t.Fatal(err)
	}
	loginBrowser := &testBrowser{t: t, mux: b.mux, codec: b.codec, cookie: encoded, csrf: sess.CSRF}
	rec := loginBrowser.request(http.MethodPost, "/account/action/limits/finish",
		bytes.NewReader([]byte("{}")), "application/json", true)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "no account action in progress") {
		t.Fatalf("account_login at action finish = %d body=%s, want 400", rec.Code, rec.Body.String())
	}
	if len(ad.setLimitsCalls) != 0 {
		t.Fatal("account_login ceremony reached limits backend")
	}
	// account_action ceremony cannot finish at the sign-in finish route.
	sess, err = b.codec.Decode(b.cookie)
	if err != nil {
		t.Fatal(err)
	}
	sess.Ceremony = &Ceremony{
		Kind: CeremonyAccountAction, UserID: "u_1", WebAuthn: &webauthn.SessionData{Challenge: "x"},
		Account: &PendingAccountAction{Action: AccountActionLimits, AgentID: "ag_1"},
	}
	encoded, err = b.codec.Encode(sess)
	if err != nil {
		t.Fatal(err)
	}
	actionBrowser := &testBrowser{t: t, mux: b.mux, codec: b.codec, cookie: encoded, csrf: sess.CSRF}
	rec = actionBrowser.request(http.MethodPost, "/account/sign-in/finish",
		bytes.NewReader([]byte("{}")), "application/json", true)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "no sign-in in progress") {
		t.Fatalf("account_action at sign-in finish = %d body=%s, want 400", rec.Code, rec.Body.String())
	}
}
