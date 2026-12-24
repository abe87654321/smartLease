package approval

// C3-02/C4-01 Models provider action tests: Use this, In use, How to use,
// multiple contracts -> Settings provider choice, Switch back.

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func modelsActionFake() *fakeAccountData {
	data := modelsChecksFake()
	blocks := data.Blocks["cn-gd"]
	blocks[0].Providers[0].OfferID = "of_harbor"
	blocks[0].Providers[1].OfferID = "of_too_few"
	blocks[0].Providers[2].OfferID = "of_exact"
	data.Blocks["cn-gd"] = blocks
	return &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		models:  data,
		routes: AccountRoutesData{Contracts: []AccountRouteContract{{
			ID: "ct_1", Kind: "flow", Model: "Model One", RecipeID: "rc-1",
			Quant: "fp8", Region: "cn-gd", Currency: "CNY",
			Offers: []AccountRouteOffer{
				{OfferID: "of_harbor", Name: "Harbor Compute"},
				{OfferID: "of_exact", Name: "Provider Exactly 72", Untrusted: true},
			},
			Preference: AccountRoutePreference{
				Mode: "auto", Fallback: "next_best", RequestType: "chat", Version: 3,
			},
		}}},
	}
}

func TestAccountModelsProviderActionsUseThisAndSwitchBack(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := modelsActionFake()
	b := newAccountModelsChecksHandler(t, &now, ad, true)

	rec := b.request(http.MethodGet, "/account/models?zone=cn-gd", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("models status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`action="/account/models/choice"`,
		`name="contract_id" value="ct_1"`,
		`name="offer_id" value="of_harbor"`,
		`name="expected_version" value="3"`,
		`name="mode" value="pinned"`,
		">Use this</button>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("models Use this form missing %q", want)
		}
	}
	if strings.Contains(body, "In use") {
		t.Error("auto choice marked a provider In use")
	}

	// Use this pins the chosen provider; the response shows the switch message
	// and a Switch back form posting the previous auto choice.
	rec = postForm(t, b, "/account/models/choice", url.Values{
		"contract_id": {"ct_1"}, "mode": {"pinned"}, "offer_id": {"of_exact"},
		"expected_version": {"3"}, "fallback": {"next_best"}, "request_type": {"chat"},
		"zone": {"cn-gd"}, "sort": {"success"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("models choice = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(ad.routeChoiceCalls) != 1 {
		t.Fatalf("route choice calls = %d, want 1", len(ad.routeChoiceCalls))
	}
	call := ad.routeChoiceCalls[0]
	if call.ContractID != "ct_1" || call.Mode != "pinned" || call.OfferID != "of_exact" || call.ExpectedVersion != 3 {
		t.Fatalf("route choice input = %+v", call)
	}
	body = rec.Body.String()
	for _, want := range []string{
		"New sessions use Provider Exactly 72. Answers in progress finish on the old provider.",
		"Provider names are the providers' own text.",
		"Switch back",
		`name="mode" value="auto"`,
		`name="offer_id" value=""`,
		`name="expected_version" value="4"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("models switch result missing %q in %s", want, body)
		}
	}
	// After pinning, the chosen provider is In use and no longer has a Use this form.
	if !strings.Contains(body, ">In use</span>") {
		t.Error("pinned provider not shown as In use")
	}

	// Switch back posts the previous auto choice with the new expected version.
	rec = postForm(t, b, "/account/models/choice", url.Values{
		"contract_id": {"ct_1"}, "mode": {"auto"}, "offer_id": {""},
		"expected_version": {"4"}, "fallback": {"next_best"}, "request_type": {"chat"},
		"zone": {"cn-gd"}, "sort": {"success"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("models switch back = %d body=%s", rec.Code, rec.Body.String())
	}
	if len(ad.routeChoiceCalls) != 2 || ad.routeChoiceCalls[1].Mode != "auto" || ad.routeChoiceCalls[1].OfferID != "" ||
		ad.routeChoiceCalls[1].ExpectedVersion != 4 {
		t.Fatalf("switch back call = %+v", ad.routeChoiceCalls)
	}
	if !strings.Contains(rec.Body.String(), "New sessions use the best provider.") {
		t.Errorf("switch back message missing: %s", rec.Body.String())
	}
}

func TestAccountModelsProviderActionsMultiContractAndHowToUse(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := modelsActionFake()
	// No contracts -> How to use opens the ask-your-agent line.
	ad.routes = AccountRoutesData{}
	b := newAccountModelsChecksHandler(t, &now, ad, true)
	rec := b.request(http.MethodGet, "/account/models?zone=cn-gd", nil, "", false)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "How to use") ||
		!strings.Contains(body, "Ask your agent for a contract for this model.") {
		t.Fatalf("no-contract models page missing How to use line: %d %s", rec.Code, body)
	}
	if strings.Contains(body, `action="/account/models/choice"`) {
		t.Error("no-contract page rendered a Use this form")
	}

	// Several contracts for the recipe -> Use this links to Settings provider choice.
	ad.routes = AccountRoutesData{Contracts: []AccountRouteContract{
		{ID: "ct_1", Kind: "flow", RecipeID: "rc-1", Region: "cn-gd", Currency: "CNY",
			Preference: AccountRoutePreference{Mode: "default", Fallback: "next_best", RequestType: "chat"}},
		{ID: "ct_2", Kind: "plan", RecipeID: "rc-1", Region: "cn-gd", Currency: "CNY",
			Preference: AccountRoutePreference{Mode: "default", Fallback: "next_best", RequestType: "chat"}},
	}}
	rec = b.request(http.MethodGet, "/account/models?zone=cn-gd", nil, "", false)
	body = rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `href="/account/settings#provider-choice">Use this</a>`) {
		t.Fatalf("multi-contract models page missing Settings link: %d %s", rec.Code, body)
	}
	if strings.Contains(body, `action="/account/models/choice"`) {
		t.Error("multi-contract page rendered direct Use this forms")
	}
}

func TestAccountModelsProviderActionsPinnedSwitchBackAndNoOp(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := modelsActionFake()
	contract := &ad.routes.Contracts[0]
	contract.Preference = AccountRoutePreference{
		Mode: "pinned", OfferID: "of_harbor", OfferName: "Harbor Compute",
		Fallback: "next_best", RequestType: "chat", Version: 5,
	}
	b := newAccountModelsChecksHandler(t, &now, ad, true)
	rec := b.request(http.MethodGet, "/account/models?zone=cn-gd", nil, "", false)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, ">In use</span>") {
		t.Fatalf("pinned provider page = %d %s", rec.Code, body)
	}
	// Harbor has In use; the other pinned-able provider has a Use this form
	// carrying the old fallback/request type and expected version.
	for _, want := range []string{
		`name="offer_id" value="of_exact"`,
		`name="expected_version" value="5"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("pinned page missing %q", want)
		}
	}

	rec = postForm(t, b, "/account/models/choice", url.Values{
		"contract_id": {"ct_1"}, "mode": {"pinned"}, "offer_id": {"of_exact"},
		"expected_version": {"5"}, "fallback": {"next_best"}, "request_type": {"chat"},
		"zone": {"cn-gd"}, "sort": {"success"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("pin switch = %d body=%s", rec.Code, rec.Body.String())
	}
	body = rec.Body.String()
	for _, want := range []string{
		"New sessions use Provider Exactly 72. Answers in progress finish on Harbor Compute.",
		"Switch back",
		`name="mode" value="pinned"`,
		`name="offer_id" value="of_harbor"`,
		`name="expected_version" value="6"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("pinned switch result missing %q", want)
		}
	}

	// Posting the same choice again says it is already saved and offers no Switch back.
	rec = postForm(t, b, "/account/models/choice", url.Values{
		"contract_id": {"ct_1"}, "mode": {"pinned"}, "offer_id": {"of_exact"},
		"expected_version": {"6"}, "fallback": {"next_best"}, "request_type": {"chat"},
		"zone": {"cn-gd"}, "sort": {"success"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("same choice = %d body=%s", rec.Code, rec.Body.String())
	}
	body = rec.Body.String()
	if !strings.Contains(body, "This is already your saved choice.") || strings.Contains(body, "Switch back") {
		t.Errorf("same choice response should be a no-op without Switch back: %s", body)
	}
}

func TestAccountModelsRoutesErrorDoesNotPretendNoContract(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := modelsActionFake()
	ad.routesErr = ErrConsoleNotFound
	b := newAccountModelsChecksHandler(t, &now, ad, true)
	rec := b.request(http.MethodGet, "/account/models?zone=cn-gd", nil, "", false)
	if rec.Code == http.StatusOK {
		t.Fatalf("models GET with route lookup error = %d, want an error status", rec.Code)
	}
}

func TestAccountModelsChoiceSavedWhenRefreshFails(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := modelsActionFake()
	b := newAccountModelsChecksHandler(t, &now, ad, true)
	// Simulate a transient read failure after the backend has committed the
	// choice. The response must say the save succeeded, not show a billing or
	// not-found error for a write that already happened.
	ad.modelsErr = errors.New("transient models read failure")
	rec := postForm(t, b, "/account/models/choice", url.Values{
		"contract_id": {"ct_1"}, "mode": {"pinned"}, "offer_id": {"of_exact"},
		"expected_version": {"3"}, "fallback": {"next_best"}, "request_type": {"chat"},
		"zone": {"cn-gd"}, "sort": {"success"},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("saved-but-refresh-failed status = %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Your provider choice was saved", "The Models page could not refresh right now.",
		`href="/account/models?sort=success&amp;zone=cn-gd"`, "Back to Models",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("saved-refresh-failed page missing %q: %s", want, body)
		}
	}
	if len(ad.routeChoiceCalls) != 1 || ad.routes.Contracts[0].Preference.Mode != "pinned" ||
		ad.routes.Contracts[0].Preference.OfferID != "of_exact" {
		t.Fatalf("choice was not committed before refresh failure: calls=%d pref=%+v",
			len(ad.routeChoiceCalls), ad.routes.Contracts[0].Preference)
	}
	// Once reads work again, the saved choice is visible as In use.
	ad.modelsErr = nil
	rec = b.request(http.MethodGet, "/account/models?zone=cn-gd", nil, "", false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), ">In use</span>") {
		t.Fatalf("reload after saved choice = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAccountModelsChoiceRejectsOfferNotForContract(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := modelsActionFake()
	b := newAccountModelsChecksHandler(t, &now, ad, true)
	rec := postForm(t, b, "/account/models/choice", url.Values{
		"contract_id": {"ct_1"}, "mode": {"pinned"}, "offer_id": {"of_other_recipe"},
		"expected_version": {"3"}, "fallback": {"next_best"}, "request_type": {"chat"},
		"zone": {"cn-gd"},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("offer not for contract = %d body=%s, want 400", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), ">In use</span>") {
		t.Error("rejected offer changed the rendered saved choice")
	}
	pref := ad.routes.Contracts[0].Preference
	if pref.Mode != "auto" || pref.OfferID != "" || pref.Version != 3 {
		t.Fatalf("rejected offer mutated preference: %+v", pref)
	}
}

func TestAccountModelsDoesNotLoadRoutesWhenNotNeeded(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	// Checks off: no provider table/actions, so no contract lookup.
	ad := modelsActionFake()
	b := newAccountModelsChecksHandler(t, &now, ad, false)
	rec := b.request(http.MethodGet, "/account/models?zone=cn-gd", nil, "", false)
	if rec.Code != http.StatusOK || len(ad.routeUsers) != 0 {
		t.Fatalf("checks-off models = %d route lookups=%d, want 200/0", rec.Code, len(ad.routeUsers))
	}
	// Zone without a wallet: prices only, no contract lookup.
	ad2 := modelsActionFake()
	b2 := newAccountModelsChecksHandler(t, &now, ad2, true)
	rec = b2.request(http.MethodGet, "/account/models?zone=us-west", nil, "", false)
	if rec.Code != http.StatusOK || len(ad2.routeUsers) != 0 {
		t.Fatalf("no-wallet zone models = %d route lookups=%d, want 200/0", rec.Code, len(ad2.routeUsers))
	}
}

func TestAccountModelsChoiceErrorsAndCSRF(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := modelsActionFake()
	b := newAccountModelsChecksHandler(t, &now, ad, true)
	// No CSRF -> 403, no backend call.
	rec := b.request(http.MethodPost, "/account/models/choice",
		strings.NewReader(url.Values{"contract_id": {"ct_1"}, "mode": {"auto"}, "expected_version": {"3"}}.Encode()),
		"application/x-www-form-urlencoded", false)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("models choice without CSRF = %d, want 403", rec.Code)
	}
	if len(ad.routeChoiceCalls) != 0 {
		t.Fatal("CSRF-less models choice reached backend")
	}
	// Wrong CSRF token is also 403 before any backend call.
	br := b.request(http.MethodPost, "/account/models/choice",
		strings.NewReader(url.Values{"_csrf": {"wrong"}, "contract_id": {"ct_1"}, "mode": {"auto"}, "expected_version": {"3"}}.Encode()),
		"application/x-www-form-urlencoded", false)
	if br.Code != http.StatusForbidden || len(ad.routeChoiceCalls) != 0 {
		t.Fatalf("wrong-CSRF models choice = %d calls=%d, want 403 no calls", br.Code, len(ad.routeChoiceCalls))
	}
	// Another user's / unknown contract is 404.
	rec = postForm(t, b, "/account/models/choice", url.Values{
		"contract_id": {"ct_other"}, "mode": {"auto"}, "expected_version": {"0"},
	})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("other contract choice = %d body=%s, want 404", rec.Code, rec.Body.String())
	}
	// Stale version is 409.
	rec = postForm(t, b, "/account/models/choice", url.Values{
		"contract_id": {"ct_1"}, "mode": {"auto"}, "expected_version": {"2"},
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale choice = %d body=%s, want 409", rec.Code, rec.Body.String())
	}
	// Invalid mode / missing offer -> 400, no extra backend calls.
	before := len(ad.routeChoiceCalls)
	for _, form := range []url.Values{
		{"contract_id": {"ct_1"}, "mode": {"bogus"}, "expected_version": {"3"}},
		{"contract_id": {"ct_1"}, "mode": {"pinned"}, "offer_id": {""}, "expected_version": {"3"}},
		{"contract_id": {"ct_1"}, "mode": {"auto"}, "expected_version": {"bad"}},
	} {
		rec = postForm(t, b, "/account/models/choice", form)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("bad models choice %v = %d, want 400", form, rec.Code)
		}
	}
	if len(ad.routeChoiceCalls) != before {
		t.Fatalf("bad models choice reached backend: %d -> %d", before, len(ad.routeChoiceCalls))
	}
}
