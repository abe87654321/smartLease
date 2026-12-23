package approval

// C3-01 Models page with prices tests.

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func modelsFake() AccountModelsData {
	cnPrice := AccountZonePrice{ZoneID: "cn-gd", ZoneName: "Guangdong", Currency: "CNY", In: "1.00", Out: "2.00", Cache: "0.50", HasPrice: true}
	usPrice := AccountZonePrice{ZoneID: "us-west", ZoneName: "US West", Currency: "USD", In: "0.10", Out: "0.30", Cache: "0.05", HasPrice: true}
	noPrice := AccountZonePrice{ZoneID: "cn-gd", ZoneName: "Guangdong", Currency: "CNY"}
	return AccountModelsData{
		Zones: []AccountZone{
			{ID: "cn-gd", Name: "Guangdong", Enabled: true, HasWallet: true},
			{ID: "cn-bj", Name: "Beijing", Enabled: false, HasWallet: true},
			{ID: "us-east", Name: "US East", Enabled: false, HasWallet: false},
			{ID: "us-west", Name: "US West", Enabled: true, HasWallet: false},
		},
		WalletZones: []string{"cn-gd", "cn-bj"},
		Blocks: map[string][]AccountModelBlock{
			"cn-gd": {
				{RecipeID: "rc-1", Model: "m1", DisplayName: "Model One", Quant: "fp8", Description: "Good model", CtxIn: 32768, CtxOut: 4096, Price: cnPrice,
					OtherZones: []AccountZonePrice{usPrice}},
				{RecipeID: "rc-2", Model: "m2", DisplayName: "Model Two", Quant: "fp8", Description: "No price model", CtxIn: 8192, CtxOut: 1024, Price: noPrice},
			},
			"us-west": {
				{RecipeID: "rc-1", Model: "m1", DisplayName: "Model One", Quant: "fp8", Description: "Good model", CtxIn: 32768, CtxOut: 4096, Price: usPrice},
			},
		},
	}
}

func TestAccountModelsZoneSelectionDisabledAndNoWallet(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		models:  modelsFake(),
	}
	_, _, _, b := newAccountTestHandler(t, &now, ad)
	signInAccountBrowser(t, b, "u_1")
	rec := b.request(http.MethodGet, "/account/models", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("models status = %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	// Default zone = first wallet zone (Guangdong).
	for _, want := range []string{"Guangdong", "Beijing", "US West", "Model One", "Model Two", "fp8", "Good model", "1.00 CNY", "2.00 CNY", "0.50 CNY", "0.30 USD", "No price"} {
		if !strings.Contains(body, want) {
			t.Errorf("models page missing %q", want)
		}
	}
	// Disabled region without a wallet must not be shown.
	if strings.Contains(body, "US East") {
		t.Error("models page showed disabled region without wallet (US East)")
	}
	// No two currencies added: CNY and USD amounts stay separate.
	if strings.Contains(body, "1.30") || strings.Contains(body, "2.30") {
		t.Error("models page appears to add CNY and USD amounts")
	}
	checkSecurityHeaders(t, rec)
	if strings.Contains(body, "style=\"") || strings.Contains(body, "<style") || strings.Contains(body, "<script>") {
		t.Error("models page contains inline style/script")
	}

	// Zone without wallet shows prices only (no provider table / wallet-only UI).
	rec = b.request(http.MethodGet, "/account/models?zone=us-west", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("us-west models status = %d", rec.Code)
	}
	body = rec.Body.String()
	if !strings.Contains(body, "Model One") || !strings.Contains(body, "0.30 USD") {
		t.Error("us-west prices missing")
	}
	if strings.Contains(body, "Use this") || strings.Contains(body, "In use") {
		t.Error("zone without wallet showed provider actions")
	}
}

func TestAccountModelsBadZoneSortGoodFallBack(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{
		wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}},
		models:  modelsFake(),
	}
	_, _, _, b := newAccountTestHandler(t, &now, ad)
	signInAccountBrowser(t, b, "u_1")
	for _, q := range []string{
		"/account/models?zone=nope",
		"/account/models?zone=us-east", // disabled region without wallet
		"/account/models?zone=cn-gd&sort=bogus&good=maybe",
	} {
		rec := b.request(http.MethodGet, q, nil, "", false)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200 fallback", q, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "Model One") {
			t.Errorf("GET %s did not fall back to default zone", q)
		}
	}
	// Price sort orders blocks by output price then input price.
	ad.models.Blocks["cn-gd"] = []AccountModelBlock{
		{RecipeID: "rc-2", Model: "m2", DisplayName: "Second", Quant: "fp8", CtxIn: 1, CtxOut: 1,
			Price: AccountZonePrice{Currency: "CNY", In: "1.00", Out: "5.00", HasPrice: true}},
		{RecipeID: "rc-1", Model: "m1", DisplayName: "First", Quant: "fp8", CtxIn: 1, CtxOut: 1,
			Price: AccountZonePrice{Currency: "CNY", In: "2.00", Out: "2.00", HasPrice: true}},
	}
	rec := b.request(http.MethodGet, "/account/models?zone=cn-gd&sort=price", nil, "", false)
	body := rec.Body.String()
	if i, j := strings.Index(body, "First"), strings.Index(body, "Second"); i < 0 || j < 0 || i > j {
		t.Errorf("price sort order wrong: First=%d Second=%d", i, j)
	}
}
