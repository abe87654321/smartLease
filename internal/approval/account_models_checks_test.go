package approval

// C3-02 success/speed and ACCOUNT_SHOW_CHECKS tests.

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"
)

func newAccountModelsChecksHandler(t *testing.T, now *time.Time, ad AccountData, showChecks bool) *testBrowser {
	t.Helper()
	store := newFakeApprovalStore()
	svc := newTestService(t, store, now)
	codec, err := NewSessionCodec([]byte(testSessionSecret), func() time.Time { return *now })
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(HandlerConfig{
		Service: svc, Codec: codec, SecureCookies: false,
		Logger:            slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)),
		AccountShowChecks: showChecks,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.SetAccountData(ad)
	mux := http.NewServeMux()
	h.Register(mux)
	b := &testBrowser{t: t, mux: mux, codec: codec}
	signInAccountBrowser(t, b, "u_1")
	return b
}

func msPtr(v int64) *int64 { return &v }

func modelsChecksFake() AccountModelsData {
	hours := make([]AccountProviderHour, 24)
	for i := range hours {
		hours[i] = AccountProviderHour{State: "ok"}
	}
	hours[3] = AccountProviderHour{State: "fail"}
	hours[4] = AccountProviderHour{State: "none"}
	rows := []AccountProviderRow{
		{Name: "Harbor Compute", Up: true, Hours: hours, Checks: 288, Failures: 1, Rounds: 288,
			SuccessPct: "99.6", FirstWordMS: msPtr(1500), TypicalMS: msPtr(2345), ButtonLabel: "In use"},
		{Name: "Provider Too Few", Up: true, Rounds: 71, Checks: 71, Failures: 0, SuccessPct: "100.0",
			FirstWordMS: nil, TypicalMS: nil, ButtonLabel: "How to use"},
		{Name: "Provider Exactly 72", Up: false, Rounds: 72, Checks: 72, Failures: 0, SuccessPct: "100.0",
			FirstWordMS: msPtr(900), TypicalMS: msPtr(3100), ButtonLabel: "Use this"},
	}
	return AccountModelsData{
		Zones: []AccountZone{
			{ID: "cn-gd", Name: "Guangdong", Enabled: true, HasWallet: true},
			{ID: "us-west", Name: "US West", Enabled: true, HasWallet: false},
		},
		WalletZones: []string{"cn-gd"},
		Blocks: map[string][]AccountModelBlock{
			"cn-gd": {{RecipeID: "rc-1", Model: "m1", DisplayName: "Model One", Quant: "fp8", CtxIn: 100, CtxOut: 10,
				Price:     AccountZonePrice{Currency: "CNY", In: "1.00", Out: "2.00", Cache: "0.50", HasPrice: true},
				Providers: rows}},
			"us-west": {{RecipeID: "rc-1", Model: "m1", DisplayName: "Model One", Quant: "fp8", CtxIn: 100, CtxOut: 10,
				Price:     AccountZonePrice{Currency: "USD", In: "1.00", Out: "2.00", HasPrice: true},
				Providers: rows}},
		},
	}
}

func TestAccountModelsChecksOffByDefault(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}}, models: modelsChecksFake()}
	b := newAccountModelsChecksHandler(t, &now, ad, false)
	rec := b.request(http.MethodGet, "/account/models?zone=cn-gd", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("models status = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Not measured yet.") {
		t.Errorf("checks off page missing Not measured yet.: %s", body)
	}
	if strings.Contains(body, "Harbor Compute") || strings.Contains(body, "287 of 288") {
		t.Error("checks off page rendered the provider table")
	}
}

func TestAccountModelsChecksOnShowsSuccessSpeedAndHourlyBars(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	ad := &fakeAccountData{wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}}, models: modelsChecksFake()}
	b := newAccountModelsChecksHandler(t, &now, ad, true)
	rec := b.request(http.MethodGet, "/account/models?zone=cn-gd", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("models status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Harbor Compute", "99.6%", "287 of 288 checks", "1.50 s", "2.3 s",
		"Not measured", "Not enough checks yet", "100.0%", "0.90 s", "3.1 s",
		"24 hours, 1 hour with a failed check", "In use", "Use this", "How to use",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("checks-on models page missing %q", want)
		}
	}
	// 71 rounds shows the "not enough" text; 72 rounds shows the percentage.
	if strings.Contains(body, "71 of 71 checks") && strings.Count(body, "Not enough checks yet") < 1 {
		t.Error("71 rounds did not show Not enough checks yet")
	}
	// No internal identifiers in the HTML.
	for _, bad := range []string{"ow_abc", "nd_abc", "pd_abc", "of_secret_offer"} {
		if strings.Contains(body, bad) {
			t.Errorf("models checks page leaked internal identifier %q", bad)
		}
	}
	// Another zone without a wallet never shows that zone's provider results.
	rec = b.request(http.MethodGet, "/account/models?zone=us-west", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("us-west status = %d", rec.Code)
	}
	usBody := rec.Body.String()
	if strings.Contains(usBody, "Harbor Compute") || strings.Contains(usBody, "287 of 288 checks") {
		t.Error("zone without wallet showed provider results")
	}
	if !strings.Contains(usBody, "Not measured yet.") {
		t.Error("zone without wallet missing Not measured yet.")
	}
}

func TestAccountModelsGoodFilter(t *testing.T) {
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	data := modelsChecksFake()
	ad := &fakeAccountData{wallets: map[string][]AccountWallet{"u_1": {{ID: "w_1", Region: "cn-gd", Currency: "CNY"}}}, models: data}
	b := newAccountModelsChecksHandler(t, &now, ad, true)
	rec := b.request(http.MethodGet, "/account/models?zone=cn-gd&good=1", nil, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("good=1 models status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"Harbor Compute", "Provider Exactly 72"} {
		if !strings.Contains(body, want) {
			t.Errorf("good=1 page missing good provider %q", want)
		}
	}
	if strings.Contains(body, "Provider Too Few") {
		t.Error("good=1 page showed a provider with fewer than 72 rounds")
	}
	// Without good=1 all providers remain visible.
	rec = b.request(http.MethodGet, "/account/models?zone=cn-gd", nil, "", false)
	if !strings.Contains(rec.Body.String(), "Provider Too Few") {
		t.Error("default models page hid a provider")
	}
	// None at 99% or better: explicit empty-filter message, not "Not measured yet.".
	blocks := data.Blocks["cn-gd"]
	blocks[0].Providers = []AccountProviderRow{{
		Name: "Below", Up: true, Checks: 288, Failures: 10, Rounds: 288, SuccessPct: "96.5", ButtonLabel: "How to use",
	}}
	data.Blocks["cn-gd"] = blocks
	ad.models = data
	rec = b.request(http.MethodGet, "/account/models?zone=cn-gd&good=1", nil, "", false)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "No providers at 99% or better.") {
		t.Fatalf("good=1 all filtered page = %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "Below") {
		t.Error("good=1 page showed a below-99% provider")
	}
}
