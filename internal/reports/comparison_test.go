package reports

// B4-03 comparison-report builder tests (IMPLEMENTATION.md §6.19): the
// wallet's exact-decimal C-3 cost per 1k tokens + current effective per-1k
// price (the router's TOU-adjusted price), the cited official-API baseline
// (fresh -> cited; stale/missing -> omitted with a note, never mixed), and
// the region's alternative offerings with honest (possibly negative)
// savings. Every figure carries a source_ref; third-party text is
// untrusted: true (hard rule 7).

import (
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
)

const cmpPriceRefDSV41F = "usage-cn-gd-dsv41f-2026-12"    // 8.00 CNY / 1M out (seed)
const cmpPriceRefQwen32 = "usage-cn-gd-qwen3-32b-2026-12" // 1.50 CNY / 1M out (seed)

func cmpCatalog(t *testing.T) *pricing.Catalog {
	t.Helper()
	cat, err := pricing.NewDefaultCatalog()
	if err != nil {
		t.Fatalf("NewDefaultCatalog: %v", err)
	}
	return cat
}

// cmpMeta is the report metadata for the current local month of
// 2026-12-18 10:00 UTC (= 18:00 Asia/Shanghai, the TOU peak hour).
func cmpMeta() buildMeta {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		panic(err)
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	return buildMeta{
		Region: "cn-gd", Currency: "CNY", Timezone: "Asia/Shanghai",
		Window: window{From: time.Date(2026, 11, 30, 16, 0, 0, 0, time.UTC), To: now, Loc: loc},
		Now:    now,
	}
}

func cmpFlowContractBody(id, priceRef string) []byte {
	return []byte(`{
		"contract_id": ` + quoteJSON(id) + `,
		"workload": {"model": "DeepSeek-V4.1-Flash", "recipe_id": "rc-12", "benchmark_id": "bm-1"},
		"pricing": {"usage": {"enabled": true, "price_ref": ` + quoteJSON(priceRef) + `}}
	}`)
}

func quoteJSON(s string) string { return `"` + s + `"` }

func mustDecimal(s string) decimal.Decimal { return decimal.RequireFromString(s) }

func TestBuildComparisonFullReport(t *testing.T) {
	meta := cmpMeta()
	cat := cmpCatalog(t)
	now := meta.Now
	d := comparisonData{
		Model: "DeepSeek-V4.1-Flash",
		LeaseCharges: []chargeAgg{
			{Kind: "rental_hour", Amount: mustDecimal("40.00"), Count: 2, MinSeq: 100, MaxSeq: 101},
			{Kind: "usage", Amount: mustDecimal("10.00"), Count: 2, MinSeq: 102, MaxSeq: 103},
		},
		ContractCharges: []contractChargeAgg{
			{Kind: "usage", Amount: mustDecimal("5.00"), Count: 1, MinSeq: 200, MaxSeq: 200},
		},
		TokensOut: 15000,
		// Fresh baseline: 10 days old, within the 90-day bound.
		MarketRef: &marketRef{
			ID: "mpr_7", Version: 3, Source: "official-api-prices-2026-12",
			AsOf: now.Add(-10 * 24 * time.Hour), PriceIn1k: "0.28", PriceOut1k: "0.42",
		},
		ActiveContracts: []activeModelContract{
			{ID: "ct_f1", Kind: "flow", Body: cmpFlowContractBody("ct_f1", cmpPriceRefDSV41F)},
		},
		PoolDeployments: []poolDeploymentInfo{
			{ID: "pd_1", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", Trust: "platform"},
			{ID: "pd_2", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", OwnerID: "u_9", Trust: "community"},
		},
		LessorProfiles: map[string]lessorPublicInfo{
			"u_9": {DisplayName: "Acme GPUs", ReputationScore: "87.5000", UptimePct: "99.1000"},
		},
	}
	rep, err := BuildComparison(meta, d, cat, 90)
	if err != nil {
		t.Fatalf("BuildComparison: %v", err)
	}
	if rep.Type != TypeComparison || rep.Region != "cn-gd" || rep.Currency != "CNY" {
		t.Fatalf("report meta = %+v", rep)
	}

	wallet := asMap(rep.Data["wallet"])
	// C-3: (40 + 10 + 5) / (15000/1000) = 55/15 = 3.666667 (6 places).
	costPer1K, ok := wallet["cost_per_1k_tokens"].(money.Amount)
	if !ok || costPer1K.ValueString() != "3.666667" {
		t.Fatalf("cost_per_1k_tokens = %#v, want 3.666667 CNY", wallet["cost_per_1k_tokens"])
	}
	// Effective per-1k out: 8.00 x peak(1.00) / 1000 = 0.008.
	effective, ok := wallet["effective_per_1k_out"].(money.Amount)
	if !ok || effective.ValueString() != "0.008" {
		t.Fatalf("effective_per_1k_out = %#v, want 0.008 CNY", wallet["effective_per_1k_out"])
	}
	if got := wallet["tokens_out"]; got != int64(15000) {
		t.Fatalf("tokens_out = %#v, want 15000", got)
	}
	charges := asMap(wallet["charges"])
	for k, want := range map[string]string{"rental": "40.00", "usage": "15.00", "credits": "0", "net": "55.00"} {
		amt, ok := charges[k].(money.Amount)
		if !ok || !amt.Decimal().Equal(mustDecimal(want)) {
			t.Fatalf("charges.%s = %#v, want %s", k, charges[k], want)
		}
	}

	// Baseline: cited, untrusted source text, savings vs. the effective
	// price (0.008 - 0.42 = -0.412 — the wallet is CHEAPER; the figure is
	// negative and the suggestion says so honestly).
	baseline := asMap(rep.Data["baseline"])
	src := asMap(baseline["source"])
	if src["text"] != "official-api-prices-2026-12" || src["untrusted"] != true {
		t.Fatalf("baseline source = %#v, want the cited untrusted source", baseline["source"])
	}
	if baseline["version"] != int64(3) {
		t.Fatalf("baseline version = %#v, want 3", baseline["version"])
	}
	savings, ok := baseline["savings_per_1k_out"].(money.Amount)
	if !ok || savings.ValueString() != "-0.412" {
		t.Fatalf("baseline savings = %#v, want -0.412 CNY", baseline["savings_per_1k_out"])
	}
	if !suggestionsContain(rep, "cheaper_than_baseline") {
		t.Fatalf("suggestions = %v, want cheaper_than_baseline", suggestionsCodes(rep))
	}

	// Offerings: usage + plan per-1k (catalog), node-class list rates, the
	// two pool deployments (the owned one with the untrusted lessor name +
	// server-computed reputation/uptime).
	offerings := asSlice(rep.Data["offerings"])
	var lessorLine map[string]any
	for _, raw := range offerings {
		o := asMap(raw)
		if l := asMap(o["lessor"]); len(l) > 0 {
			lessorLine = l
		}
	}
	byKind := map[string][]map[string]any{}
	for _, raw := range offerings {
		o := asMap(raw)
		byKind[o["kind"].(string)] = append(byKind[o["kind"].(string)], o)
	}
	usageLine := byKind["usage"][0]
	if v, ok := usageLine["per_1k_out"].(money.Amount); !ok || v.ValueString() != "0.008" {
		t.Fatalf("usage per_1k_out = %#v, want 0.008 CNY", usageLine["per_1k_out"])
	}
	if v, ok := usageLine["per_1k_in"].(money.Amount); !ok || v.ValueString() != "0.002" {
		t.Fatalf("usage per_1k_in = %#v, want 0.002 CNY", usageLine["per_1k_in"])
	}
	if len(byKind["plan"]) != 1 {
		t.Fatalf("plan lines = %d, want 1", len(byKind["plan"]))
	}
	if len(byKind["node_class"]) != 2 {
		t.Fatalf("node_class lines = %d, want the 2 seeded cn-gd classes", len(byKind["node_class"]))
	}
	if len(byKind["pool_deployment"]) != 2 {
		t.Fatalf("pool_deployment lines = %d, want 2", len(byKind["pool_deployment"]))
	}
	if lessorLine == nil {
		t.Fatal("the owned pool deployment is missing its lessor line")
	}
	if lessorLine["id"] != "u_9" {
		t.Fatalf("lessor id = %#v, want u_9", lessorLine["id"])
	}
	name := asMap(lessorLine["display_name"])
	if name["text"] != "Acme GPUs" || name["untrusted"] != true {
		t.Fatalf("lessor display name = %#v, want the untrusted-marked name", lessorLine["display_name"])
	}
	if lessorLine["reputation_score"] != "87.5000" || lessorLine["uptime_pct"] != "99.1000" {
		t.Fatalf("lessor terms = %#v, want the server-computed values", lessorLine)
	}

	// Every figure carries a source_ref (the report's source_refs map keys
	// the data paths; the null figures carry their basis refs too).
	for _, path := range []string{
		"wallet/cost_per_1k_tokens", "wallet/effective_per_1k_out", "wallet/tokens_out",
		"wallet/charges/rental", "wallet/charges/usage", "wallet/charges/credits", "wallet/charges/net",
		"baseline/per_1k_in", "baseline/per_1k_out", "baseline/savings_per_1k_out", "baseline/version",
		"offerings/usage/per_1k_out", "offerings/usage/savings_per_1k_out",
		"offerings/plan/per_1k_out", "offerings/plan/savings_per_1k_out",
	} {
		if rep.SourceRefs[path] == "" {
			t.Errorf("source_refs missing %q", path)
		}
	}
	if ref := rep.SourceRefs["baseline/per_1k_out"]; ref != "mpr:mpr_7" {
		t.Errorf("baseline source ref = %q, want mpr:mpr_7", ref)
	}

	// Markdown renders the sections with the untrusted labels.
	md, err := RenderMarkdown(rep)
	if err != nil {
		t.Fatalf("RenderMarkdown: %v", err)
	}
	for _, want := range []string{
		"## Wallet", "## Official-API baseline", "## Alternative offerings", "## Notes",
		"official-api-prices-2026-12 (untrusted)", "Acme GPUs (untrusted)",
	} {
		if !strings.Contains(string(md), want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestBuildComparisonEmptyWalletMissingBaseline(t *testing.T) {
	meta := cmpMeta()
	d := comparisonData{
		Model: "Qwen3-32B", // a model with catalog offerings but no wallet rows
	}
	rep, err := BuildComparison(meta, d, cmpCatalog(t), 90)
	if err != nil {
		t.Fatalf("BuildComparison: %v", err)
	}
	wallet := asMap(rep.Data["wallet"])
	if wallet["cost_per_1k_tokens"] != nil || wallet["effective_per_1k_out"] != nil {
		t.Fatalf("empty wallet must have null figures: %#v", wallet)
	}
	if rep.Data["baseline"] != nil {
		t.Fatalf("missing baseline must omit the section: %#v", rep.Data["baseline"])
	}
	for _, code := range []string{"baseline_missing", "no_wallet_data", "no_effective_price"} {
		if !suggestionsContain(rep, code) {
			t.Errorf("suggestions = %v, want %q", suggestionsCodes(rep), code)
		}
	}
	// Offerings still render (public catalog data), with null savings while
	// the wallet has no effective price.
	for _, raw := range asSlice(rep.Data["offerings"]) {
		o := asMap(raw)
		if v, ok := o["savings_per_1k_out"]; ok && v != nil {
			t.Errorf("offering %v savings = %#v, want null without an effective price", o["kind"], v)
		}
	}
}

func TestBuildComparisonStaleBaselineOmittedWithNote(t *testing.T) {
	meta := cmpMeta()
	now := meta.Now
	d := comparisonData{
		Model: "DeepSeek-V4.1-Flash",
		// Newest entry is 95 days old: beyond the 90-day bound. A STALE
		// newest entry is omitted and cited — never replaced by an older
		// fresh version (the query returns only the newest; no mix).
		MarketRef: &marketRef{
			ID: "mpr_2", Version: 4, Source: "official-api-prices-2026-03",
			AsOf: now.Add(-95 * 24 * time.Hour), PriceIn1k: "0.30", PriceOut1k: "0.40",
		},
	}
	rep, err := BuildComparison(meta, d, cmpCatalog(t), 90)
	if err != nil {
		t.Fatalf("BuildComparison: %v", err)
	}
	if rep.Data["baseline"] != nil {
		t.Fatalf("stale baseline must omit the section: %#v", rep.Data["baseline"])
	}
	for _, raw := range asSlice(rep.Data["suggestions"]) {
		s := asMap(raw)
		if s["code"] != "baseline_stale" {
			continue
		}
		note := asMap(s["note"])
		text := note["text"].(string)
		if note["untrusted"] != true {
			t.Fatalf("stale-baseline note must be untrusted (it names the source): %#v", note)
		}
		for _, want := range []string{"version 4", "official-api-prices-2026-03", "95 days old", "90-day"} {
			if !strings.Contains(text, want) {
				t.Errorf("stale note = %q, want it to cite %q", text, want)
			}
		}
		return
	}
	t.Fatalf("suggestions = %v, want baseline_stale", suggestionsCodes(rep))
}

// TestBuildComparisonEffectivePrice pins the effective-price math: the
// MINIMUM TOU-adjusted per-1k output price over the wallet's active
// contracts (the router's price), null when no contract carries a usable
// pinned price.
func TestBuildComparisonEffectivePrice(t *testing.T) {
	meta := cmpMeta()
	cat := cmpCatalog(t)
	loc := meta.Window.Loc

	// 18:00 local = peak (multiplier 1.00): DSV41F 8.00/1M -> 0.008;
	// Qwen3-32B 1.50/1M -> 0.0015. The MINIMUM wins.
	nowPeak := meta.Now
	amt, ref, ok, err := effectivePer1KOut("CNY", "cn-gd", nowPeak, loc, cat, []activeModelContract{
		{ID: "ct_a", Kind: "flow", Body: cmpFlowContractBody("ct_a", cmpPriceRefDSV41F)},
		{ID: "ct_b", Kind: "flow", Body: cmpFlowContractBody("ct_b", cmpPriceRefQwen32)},
	})
	if err != nil || !ok || amt.ValueString() != "0.0015" {
		t.Fatalf("peak effective = %v ref=%q ok=%v err=%v, want 0.0015 CNY", amt, ref, ok, err)
	}
	if !strings.Contains(ref, "ct_b") || !strings.Contains(ref, cmpPriceRefQwen32) {
		t.Fatalf("effective ref = %q, want the winning contract + price ref", ref)
	}

	// 02:00 local = valley (multiplier 0.60): Qwen3-32B -> 1.50 x 0.60 /
	// 1000 = 0.0009.
	locSh, _ := time.LoadLocation("Asia/Shanghai")
	nowValley := time.Date(2026, 12, 18, 18, 0, 0, 0, time.UTC) // Dec 19 02:00 local
	amt, _, ok, err = effectivePer1KOut("CNY", "cn-gd", nowValley, locSh, cat, []activeModelContract{
		{ID: "ct_b", Kind: "flow", Body: cmpFlowContractBody("ct_b", cmpPriceRefQwen32)},
	})
	if err != nil || !ok || amt.ValueString() != "0.0009" {
		t.Fatalf("valley effective = %v ok=%v err=%v, want 0.0009 CNY", amt, ok, err)
	}

	// No usable price: empty body, unknown ref, and a contract without the
	// usage term all degrade to null (no error, no fabricated price).
	for name, body := range map[string][]byte{
		"empty body":   {},
		"unknown ref":  cmpFlowContractBody("ct_x", "usage-nope-2026-12"),
		"usage absent": []byte(`{"contract_id": "ct_y"}`),
	} {
		if _, _, ok, err := effectivePer1KOut("CNY", "cn-gd", nowPeak, loc, cat,
			[]activeModelContract{{ID: "ct_z", Kind: "flow", Body: body}}); err != nil || ok {
			t.Fatalf("%s: ok=%v err=%v, want null without error", name, ok, err)
		}
	}
	if _, _, ok, err := effectivePer1KOut("CNY", "cn-gd", nowPeak, loc, cat, nil); err != nil || ok {
		t.Fatalf("no contracts: ok=%v err=%v, want null without error", ok, err)
	}
}

// TestTouMultiplierGateCorruptFailsClosed pins the B4-03 review fix (e): a
// corrupt TOU multiplier (outside the billing (0,1] contract — zero,
// negative, or above the list-price bound) fails closed with a wrapped
// ErrInvalidInput — the comparison never computes a silently wrong
// effective price. The boundary values (1, the list price, and a fractional
// valley multiplier) pass.
func TestTouMultiplierGateCorruptFailsClosed(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	// 2026-12-18 10:00 UTC = 18:00 Asia/Shanghai: the gate reads hour 18.
	at := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)

	const goodHour = 18
	schedule := func(mult string) pricing.TOUSchedule {
		var hours [24]decimal.Decimal
		for i := range hours {
			hours[i] = decimal.RequireFromString("0.60")
		}
		hours[goodHour] = decimal.RequireFromString(mult)
		return pricing.TOUSchedule{
			ID: "tou-cn-gd-test", Region: "cn-gd", Hours: hours,
			ValidFrom: at.Add(-24 * time.Hour),
		}
	}

	cases := []struct {
		name      string
		mult      string
		wantErr   bool
		wantValue string
	}{
		{"zero multiplier", "0", true, ""},
		{"negative multiplier", "-0.10", true, ""},
		{"multiplier above list price bound", "1.20", true, ""},
		{"list price bound (1)", "1", false, "1"},
		{"valley multiplier (0.60)", "0.60", false, "0.60"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := touMultiplierGate(schedule(tc.mult), at, loc)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("corrupt multiplier %s accepted: %s", tc.mult, got)
				}
				if !errors.Is(err, ErrInvalidInput) {
					t.Fatalf("err = %v, want wrapped ErrInvalidInput", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("valid multiplier %s rejected: %v", tc.mult, err)
			}
			if !got.Equal(decimal.RequireFromString(tc.wantValue)) {
				t.Fatalf("multiplier = %s, want %s", got, tc.wantValue)
			}
		})
	}
}

func TestNewServiceMarketDataMaxAgeDays(t *testing.T) {
	if _, err := NewService(nil, nil, Config{MarketDataMaxAgeDays: 90}); err == nil {
		t.Fatal("nil database must be rejected")
	}
	cat := cmpCatalog(t)
	if _, err := NewService(nil, cat, Config{MarketDataMaxAgeDays: 0}); err == nil {
		t.Fatal("MarketDataMaxAgeDays must be positive")
	}
}

func suggestionsContain(rep Report, code string) bool {
	for _, raw := range asSlice(rep.Data["suggestions"]) {
		if s := asMap(raw); s["code"] == code {
			return true
		}
	}
	return false
}

func suggestionsCodes(rep Report) []string {
	var out []string
	for _, raw := range asSlice(rep.Data["suggestions"]) {
		out = append(out, asMap(raw)["code"].(string))
	}
	return out
}

// TestComparisonRetiringPredicateReceivesReportClock pins the B4-05 MEDIUM
// fix statically: loadComparisonData must pass the report clock to
// ListRegionPoolDeploymentsForModel as Now. The SQL's retirement exclusion
// compares node_retirements.effective_at > now (timestamptz): a zero-valued
// pgtype.Timestamptz encodes as SQL NULL, `effective_at > NULL` is
// NULL-false, so NOT EXISTS would always hold and a node with a
// future-dated retirement notice would be listed as an offering even though
// the router's admission (B3-07 predicate) excludes it. The behaviour is
// pinned end to end by TestInt_ReportsComparison (the retiring +
// suspended-lessor fixture); this pin stops the caller from silently
// dropping the argument again (the query interface is the concrete sqlc
// type — not mockable — so the pin is source-level).
func TestComparisonRetiringPredicateReceivesReportClock(t *testing.T) {
	src, err := os.ReadFile("comparison.go")
	if err != nil {
		t.Fatalf("read comparison.go: %v", err)
	}
	re := regexp.MustCompile(`ListRegionPoolDeploymentsForModel\(ctx, db\.ListRegionPoolDeploymentsForModelParams\{([^}]*)\}\)`)
	m := re.FindSubmatch(src)
	if m == nil {
		t.Fatal("the ListRegionPoolDeploymentsForModel call was not found in loadComparisonData")
	}
	if !strings.Contains(string(m[1]), "Now: reportTS(now)") {
		t.Fatalf("the call does not pass the report clock: params = %q", m[1])
	}
}

// TestBuildComparisonCheaperOfferingSuggestion pins the reworded
// cheaper_offering_available note (B4-05 low fix): the figure is a SAVING
// (the wallet's effective per-1k output price MINUS the offering's per-1k
// output price), not a price — "best: <kind>, saving <amount> per 1k"
// (the old text rendered it as "at <amount> per 1k"). The fixture reaches
// the positive-savings branch by pinning the wallet's active contract to
// the pricier DSV41F usage reference (8.00 CNY/1M out) while the report is
// for the cheaper Qwen3-32B catalog price (1.50 CNY/1M out): the builder
// never cross-checks the contract body's model against the report model
// (the SQL load pre-filters contracts by model), so this is a
// builder-level rendering pin, not a price-consistency claim. At the
// pinned clock (18:00 Asia/Shanghai, TOU peak multiplier 1.00) the
// effective price is 8.00/1000 = 0.008 and each catalog offering line is
// 1.50/1000 = 0.0015 — savings 0.0065 > 0 on the usage AND plan lines.
func TestBuildComparisonCheaperOfferingSuggestion(t *testing.T) {
	meta := cmpMeta()
	cat := cmpCatalog(t)
	d := comparisonData{
		Model:     "Qwen3-32B",
		TokensOut: 1000,
		ActiveContracts: []activeModelContract{
			{ID: "ct_s1", Kind: "flow", Body: cmpFlowContractBody("ct_s1", cmpPriceRefDSV41F)},
		},
	}
	rep, err := BuildComparison(meta, d, cat, 90)
	if err != nil {
		t.Fatalf("BuildComparison: %v", err)
	}
	var saw bool
	for _, raw := range asSlice(rep.Data["suggestions"]) {
		s := asMap(raw)
		if s["code"] != "cheaper_offering_available" {
			continue
		}
		saw = true
		note := asMap(s["note"])
		const want = "2 offering line(s) are cheaper than your current effective per-1k output price (best: usage, saving 0.0065 per 1k)."
		if note["text"] != want {
			t.Fatalf("suggestion text = %q, want %q", note["text"], want)
		}
		if note["untrusted"] != false {
			t.Errorf("the suggestion note is server-built and must be trusted: %#v", note)
		}
	}
	if !saw {
		t.Fatalf("suggestions = %v, want cheaper_offering_available", rep.Data["suggestions"])
	}
}
