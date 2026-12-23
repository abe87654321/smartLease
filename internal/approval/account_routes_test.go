package approval

// C4-01 Settings provider choice tests: per-contract choice/lock forms, last
// five server-written reasons, session+CSRF (no passkey step-up), user-scoped
// 404/409 mapping, escaping and no internal identifiers.

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func routesFake() AccountRoutesData {
	changes := make([]AccountRouteChange, 0, 6)
	for i := 1; i <= 6; i++ {
		changes = append(changes, AccountRouteChange{
			ID: int64(i), At: time.Date(2026, 12, 23, 10, i, 0, 0, time.UTC),
			Kind: "preference_changed", ActorKind: "agent",
			ActorName:       "<img src=x onerror=alert(1)>",
			Reason:          "Change " + string(rune('0'+i)) + " <script>alert(1)</script>",
			ReasonUntrusted: i == 1,
		})
	}
	return AccountRoutesData{Contracts: []AccountRouteContract{
		{
			ID: "ct_1", Kind: "flow", Model: "DeepSeek-V4.1-Flash", RecipeID: "rc-12",
			Quant: "fp8", Region: "cn-gd", Currency: "CNY",
			Offers: []AccountRouteOffer{
				{OfferID: "of_platform_1", Name: "Harbor Compute", Untrusted: false},
				{OfferID: "of_lessor_1", Name: "<script>alert(1)</script>", Untrusted: true},
			},
			Preference: AccountRoutePreference{
				Mode: "pinned", OfferID: "of_lessor_1", OfferName: "Lessor B",
				OfferUntrusted: true, Fallback: "stop", RequestType: "chat",
				OwnerLocked: false, Version: 2, SetByKind: "user",
			},
			Changes: changes,
		},
		{
			ID: "ct_2", Kind: "plan", Model: "Qwen3-235B", RecipeID: "rc-3",
			Quant: "fp8", Region: "cn-gd", Currency: "CNY",
			Offers: []AccountRouteOffer{{OfferID: "of_platform_2", Name: "Harbor Compute"}},
			Preference: AccountRoutePreference{
				Mode: "default", Fallback: "next_best", RequestType: "chat", Version: 0,
			},
		},
		{
			ID: "ct_3", Kind: "flow", Model: "GLM-5", RecipeID: "rc-4",
			Quant: "fp8", Region: "cn-gd", Currency: "CNY",
			Offers: []AccountRouteOffer{{OfferID: "of_platform_3", Name: "Harbor Compute"}},
			Preference: AccountRoutePreference{
				Mode: "auto", Fallback: "next_best", RequestType: "chat",
				OwnerLocked: true, Version: 1, SetByKind: "user",
			},
		},
	}}
}

func TestAccountSettingsProviderChoiceRendersContractOptionsAndFiveChanges(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		routes:  routesFake(),
	}
	_, _, _, b := newAccountTestHandler(t, &now, ad)
	signInAccountBrowser(t, b, "u_1")
	rec := b.request(http.MethodGet, "/account/settings", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings status = %d body=%s", rec.Code, rec.Body.String())
	}
	checkSecurityHeaders(t, rec)
	body := rec.Body.String()
	for _, want := range []string{
		"Provider choice", "DeepSeek-V4.1-Flash", "Flow contract", "Plan contract",
		"Saved choice: one fixed provider —", "Lessor B", "name chosen by the provider",
		"Not locked. Agents can change this choice.", "Lock this choice",
		"Locked. Agents can no longer change this choice.", "Unlock this choice",
		"Saved choice: the best provider for chat.",
		"Best provider", "One fixed provider",
		"Harbor Compute", "Save choice", `action="/account/routes/choice"`,
		`action="/account/routes/lock"`, `name="_csrf"`, `name="contract_id" value="ct_1"`,
		`name="expected_version" value="2"`, `name="fallback" value="stop"`,
		`name="request_type" value="chat"`, "Last route changes",
		"Change 1", "Change 5", "Name chosen by the agent",
		"No choice is saved yet. The best provider is used.",
		"Choose a provider first to lock the choice.",
		`href="/link"`, "Connect an agent",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page missing %q", want)
		}
	}
	// Only the last five changes are shown (the sixth is older).
	if strings.Contains(body, "Change 6") {
		t.Error("settings page showed more than the last five route changes")
	}
	// Third-party agent/provider text is escaped.
	if strings.Contains(body, "<script>alert(1)</script>") || strings.Contains(body, "<img src=x") {
		t.Error("settings page rendered third-party text unescaped")
	}
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("settings page did not escape provider option text")
	}
	if !strings.Contains(body, `title="Name chosen by the provider"`) {
		t.Error("settings page missing provider-name title label")
	}
	// CSP / hidden identifier rules: no inline style/script; only the
	// same-origin external account script is allowed.
	if strings.Contains(body, "<style") || strings.Contains(body, `style="`) || strings.Contains(body, "<script>") ||
		(strings.Contains(body, "<script") && !strings.Contains(body, `<script src="/account/static/account.js"`)) {
		t.Error("settings page violates CSP rules (inline style/script)")
	}
	for _, bad := range []string{"owner_id", "ow_", "nd_", "pd_", "prober"} {
		if strings.Contains(body, bad) {
			t.Errorf("settings page leaked internal identifier %q", bad)
		}
	}
	if strings.Contains(body, "link.css") || strings.Contains(body, "link.js") {
		t.Error("account settings loaded link assets")
	}
}

func TestAccountRouteChoiceAndLockRequireSessionAndCSRF(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		routes:  routesFake(),
	}
	_, _, _, b := newAccountTestHandler(t, &now, ad)
	signInAccountBrowser(t, b, "u_1")

	// Missing CSRF -> 403, no backend calls.
	rec := b.request(http.MethodPost, "/account/routes/choice",
		strings.NewReader(url.Values{"contract_id": {"ct_1"}, "mode": {"auto"}}.Encode()),
		"application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("choice without CSRF = %d, want 403", rec.Code)
	}
	rec = b.request(http.MethodPost, "/account/routes/lock",
		strings.NewReader(url.Values{"contract_id": {"ct_1"}, "locked": {"1"}}.Encode()),
		"application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("lock without CSRF = %d, want 403", rec.Code)
	}
	if len(ad.routeChoiceCalls) != 0 || len(ad.routeLockCalls) != 0 {
		t.Fatalf("backend called without CSRF: choice=%d lock=%d", len(ad.routeChoiceCalls), len(ad.routeLockCalls))
	}

	// Anonymous POST (even with an agent bearer token) is 401 JSON, no data.
	anon := &testBrowser{t: t, mux: b.mux, codec: b.codec}
	reqBody := strings.NewReader(url.Values{"contract_id": {"ct_1"}, "mode": {"auto"}}.Encode())
	rec = anon.request(http.MethodPost, "/account/routes/choice", reqBody, "application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous choice POST = %d, want 401", rec.Code)
	}

	// GET settings anonymous redirects to sign-in.
	rec = anon.request(http.MethodGet, "/account/settings", nil, "", false)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account/sign-in" {
		t.Fatalf("anonymous settings GET = %d loc=%q, want 303 sign-in", rec.Code, rec.Header().Get("Location"))
	}

	// Session + CSRF is enough: no passkey ceremony is created or required.
	rec = postForm(t, b, "/account/routes/choice", url.Values{
		"contract_id": {"ct_1"}, "mode": {"auto"}, "expected_version": {"2"},
		"fallback": {"next_best"}, "request_type": {"chat"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("choice POST = %d body=%s, want 303", rec.Code, rec.Body.String())
	}
	sess, err := b.codec.Decode(b.cookie)
	if err != nil || sess.UserID != "u_1" || sess.Ceremony != nil {
		t.Fatalf("session after provider choice = %+v err=%v, want signed-in without ceremony", sess, err)
	}
}

func TestAccountRoutePostsRejectAgentBearer(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		routes:  routesFake(),
	}
	_, _, _, b := newAccountTestHandler(t, &now, ad)
	for _, tc := range []struct {
		path string
		form url.Values
	}{
		{"/account/routes/choice", url.Values{"contract_id": {"ct_1"}, "mode": {"auto"}, "expected_version": {"2"}}},
		{"/account/routes/lock", url.Values{"contract_id": {"ct_1"}, "locked": {"1"}, "expected_version": {"2"}}},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer qla_agent_token")
		rec := httptest.NewRecorder()
		b.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("agent bearer POST %s = %d, want 401", tc.path, rec.Code)
		}
	}
	if len(ad.routeChoiceCalls) != 0 || len(ad.routeLockCalls) != 0 {
		t.Fatalf("agent bearer reached backend: choice=%d lock=%d", len(ad.routeChoiceCalls), len(ad.routeLockCalls))
	}
}

func TestAccountRouteChoicePostsAndMapsErrors(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		routes:  routesFake(),
	}
	_, _, _, b := newAccountTestHandler(t, &now, ad)
	signInAccountBrowser(t, b, "u_1")

	// Best provider clears the select value; the session user is used.
	rec := postForm(t, b, "/account/routes/choice", url.Values{
		"contract_id": {"ct_1"}, "mode": {"auto"}, "offer_id": {"of_lessor_1"},
		"expected_version": {"2"}, "fallback": {"next_best"}, "request_type": {"chat"},
		"user_id": {"u_2"}, "csrf": {"ignored"},
	})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/account/settings#provider-choice" {
		t.Fatalf("auto choice = %d loc=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	if len(ad.routeChoiceCalls) != 1 {
		t.Fatalf("choice calls = %d, want 1", len(ad.routeChoiceCalls))
	}
	call := ad.routeChoiceCalls[0]
	if call.ContractID != "ct_1" || call.Mode != "auto" || call.OfferID != "" ||
		call.Fallback != "next_best" || call.RequestType != "chat" || call.ExpectedVersion != 2 {
		t.Fatalf("auto choice input = %+v", call)
	}
	if len(ad.routeUsers) == 0 || ad.routeUsers[len(ad.routeUsers)-1] != "u_1" {
		t.Fatalf("route choice user = %v, want session user u_1 (form user_id ignored)", ad.routeUsers)
	}

	// Pin one fixed provider.
	rec = postForm(t, b, "/account/routes/choice", url.Values{
		"contract_id": {"ct_1"}, "mode": {"pinned"}, "offer_id": {"of_lessor_1"},
		"expected_version": {"3"}, "fallback": {"stop"}, "request_type": {"chat"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("pinned choice = %d body=%s", rec.Code, rec.Body.String())
	}
	call = ad.routeChoiceCalls[len(ad.routeChoiceCalls)-1]
	if call.Mode != "pinned" || call.OfferID != "of_lessor_1" || call.ExpectedVersion != 3 || call.Fallback != "stop" {
		t.Fatalf("pinned choice input = %+v", call)
	}

	// Malformed inputs are 400 without backend calls.
	before := len(ad.routeChoiceCalls)
	for _, form := range []url.Values{
		{"contract_id": {"ct_1"}, "mode": {"pinned"}, "offer_id": {""}, "expected_version": {"4"}},
		{"contract_id": {"ct_1"}, "mode": {"bogus"}, "expected_version": {"4"}},
		{"contract_id": {"ct_1"}, "mode": {"auto"}, "expected_version": {"-1"}},
		{"contract_id": {"ct_1"}, "mode": {"auto"}, "expected_version": {"nope"}},
		{"contract_id": {""}, "mode": {"auto"}, "expected_version": {"0"}},
	} {
		rec = postForm(t, b, "/account/routes/choice", form)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("malformed choice %v = %d, want 400", form, rec.Code)
		}
	}
	if len(ad.routeChoiceCalls) != before {
		t.Fatalf("malformed choices reached backend: %d -> %d", before, len(ad.routeChoiceCalls))
	}

	// Another user's contract is a 404 with no data change.
	rec = postForm(t, b, "/account/routes/choice", url.Values{
		"contract_id": {"ct_other"}, "mode": {"auto"}, "expected_version": {"0"},
	})
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "That contract was not found.") {
		t.Fatalf("other-user choice = %d body=%s, want 404 generic message", rec.Code, rec.Body.String())
	}

	// Stale expected version is a 409 with the conflict guidance.
	rec = postForm(t, b, "/account/routes/choice", url.Values{
		"contract_id": {"ct_1"}, "mode": {"auto"}, "expected_version": {"1"},
	})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "That change conflicts with the current saved choice") {
		t.Fatalf("stale choice = %d body=%s, want 409", rec.Code, rec.Body.String())
	}

	// Lock and unlock.
	rec = postForm(t, b, "/account/routes/lock", url.Values{
		"contract_id": {"ct_1"}, "locked": {"1"}, "expected_version": {"4"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("lock = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(ad.routeLockCalls) != 1 || !ad.routeLockCalls[0].Locked || ad.routeLockCalls[0].ExpectedVersion != 4 {
		t.Fatalf("lock calls = %+v", ad.routeLockCalls)
	}
	rec = postForm(t, b, "/account/routes/lock", url.Values{
		"contract_id": {"ct_1"}, "locked": {"0"}, "expected_version": {"5"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("unlock = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(ad.routeLockCalls) != 2 || ad.routeLockCalls[1].Locked {
		t.Fatalf("unlock calls = %+v", ad.routeLockCalls)
	}
	// Locking a contract with no saved choice -> 409.
	rec = postForm(t, b, "/account/routes/lock", url.Values{
		"contract_id": {"ct_2"}, "locked": {"1"}, "expected_version": {"0"},
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("lock without choice = %d, want 409", rec.Code)
	}
	// Malformed lock value / version -> 400.
	rec = postForm(t, b, "/account/routes/lock", url.Values{
		"contract_id": {"ct_1"}, "locked": {"maybe"}, "expected_version": {"0"},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad lock value = %d, want 400", rec.Code)
	}
	rec = postForm(t, b, "/account/routes/lock", url.Values{
		"contract_id": {"ct_1"}, "locked": {"1"}, "expected_version": {"-2"},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad lock version = %d, want 400", rec.Code)
	}
	// Provider choice error mapping from the backend.
	ad.routeChoiceErr = ErrConsoleInvalid
	rec = postForm(t, b, "/account/routes/choice", url.Values{
		"contract_id": {"ct_1"}, "mode": {"auto"}, "expected_version": {"6"},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("backend invalid choice = %d, want 400", rec.Code)
	}
	ad.routeLockErr = ErrConsoleNotFound
	rec = postForm(t, b, "/account/routes/lock", url.Values{
		"contract_id": {"ct_1"}, "locked": {"1"}, "expected_version": {"6"},
	})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("backend notfound lock = %d, want 404", rec.Code)
	}
}
