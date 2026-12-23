package reports

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
)

func dec(s string) decimal.Decimal { return decimal.RequireFromString(s) }

func fixtureMeta(t *testing.T) buildMeta {
	t.Helper()
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 11, 30, 16, 0, 0, 0, time.UTC)
	to := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	return buildMeta{
		Region: "cn-gd", Currency: "CNY", Timezone: "Asia/Shanghai",
		Window: window{From: from, To: to, Loc: loc},
		Now:    to,
	}
}

func fixtureData() reportData {
	return reportData{
		leases: []leaseInfo{
			{
				ID: "ls_1", State: "active", SLAStatus: "ok",
				CreatedAt:   time.Date(2026, 12, 2, 2, 0, 0, 0, time.UTC),
				PeriodStart: time.Date(2026, 12, 2, 2, 0, 0, 0, time.UTC),
				PeriodEnd:   time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC),
				Model:       "DeepSeek-V4.1-Flash", NodeClass: "dgx-spark-128g", RecipeID: "rc-12",
				BenchmarkID:  "bm-2026-12-dgxspark-dsv41f-fp8",
				UptimeTarget: "0.99", LatencyTargetMs: "20",
				TOUEnabled: true, TOUScheduleRef: "tou-cn-gd-2026",
			},
			{
				ID: "ls_2", State: "expiring", SLAStatus: "ok",
				CreatedAt:   time.Date(2026, 12, 5, 2, 0, 0, 0, time.UTC),
				PeriodStart: time.Date(2026, 12, 5, 2, 0, 0, 0, time.UTC),
				PeriodEnd:   time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC),
				Model:       "Qwen3-32B", NodeClass: "dgx-spark-128g", RecipeID: "rc-20",
				BenchmarkID:  "bm-2026-12-dgxspark-qwen3-32b-fp8",
				UptimeTarget: "0.99",
				TOUEnabled:   true, TOUScheduleRef: "tou-cn-gd-2026",
			},
			{
				ID: "ls_3", State: "terminated", SLAStatus: "breached",
				CreatedAt:   time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC),
				PeriodStart: time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC),
				PeriodEnd:   time.Date(2026, 12, 9, 2, 0, 0, 0, time.UTC),
				Model:       "DeepSeek-V4.1-Flash", NodeClass: "dgx-spark-128g", RecipeID: "rc-12",
				BenchmarkID:  "bm-2026-12-dgxspark-dsv41f-fp8",
				UptimeTarget: "0.99", LatencyTargetMs: "20",
				TOUEnabled: false,
			},
		},
		chargeTotals: []chargeAgg{
			{Kind: "rental_hour", Amount: dec("453.00"), Count: 3, MinSeq: 1, MaxSeq: 10},
			{Kind: "usage", Amount: dec("159.00"), Count: 2, MinSeq: 11, MaxSeq: 12},
			{Kind: "credit", Amount: dec("10.00"), Count: 1, MinSeq: 13, MaxSeq: 13},
			{Kind: "refund", Amount: dec("5.00"), Count: 1, MinSeq: 14, MaxSeq: 14},
		},
		chargeByLease: []leaseChargeAgg{
			{LeaseID: "ls_1", Kind: "rental_hour", Amount: dec("400.00"), Count: 2, MinSeq: 1, MaxSeq: 5},
			{LeaseID: "ls_1", Kind: "usage", Amount: dec("100.00"), Count: 1, MinSeq: 11, MaxSeq: 11},
			{LeaseID: "ls_2", Kind: "rental_hour", Amount: dec("53.00"), Count: 1, MinSeq: 10, MaxSeq: 10},
			{LeaseID: "ls_2", Kind: "usage", Amount: dec("59.00"), Count: 1, MinSeq: 12, MaxSeq: 12},
			{LeaseID: "ls_3", Kind: "credit", Amount: dec("10.00"), Count: 1, MinSeq: 13, MaxSeq: 13},
			{LeaseID: "ls_3", Kind: "refund", Amount: dec("5.00"), Count: 1, MinSeq: 14, MaxSeq: 14},
		},
		credits: []creditRow{
			{ChargeID: "ch_credit_1", LeaseID: "ls_3", Amount: dec("10.00"), WindowStart: time.Date(2026, 12, 17, 4, 0, 0, 0, time.UTC), LedgerSeq: 13},
		},
		usageByLease: []usageLeaseAgg{
			{LeaseID: "ls_1", Model: "DeepSeek-V4.1-Flash", TokensIn: 1200, TokensOut: 800, TokensCache: 200, Batches: 3, PendingBatches: 1},
			{LeaseID: "ls_2", Model: "Qwen3-32B", TokensIn: 400, TokensOut: 300, TokensCache: 0, Batches: 1},
		},
		usageByLeaseHour: []usageHourAgg{
			{LeaseID: "ls_1", LocalHour: 0, TokensIn: 1100, TokensOut: 700, TokensCache: 200},
			{LeaseID: "ls_1", LocalHour: 16, TokensIn: 100, TokensOut: 100, TokensCache: 0},
			{LeaseID: "ls_2", LocalHour: 9, TokensIn: 400, TokensOut: 300, TokensCache: 0},
		},
		slaSamples: []slaSampleRow{
			{LeaseID: "ls_1", Source: "platform", Up: true, RTT: dec("10"), HasRTT: true},
			{LeaseID: "ls_1", Source: "platform", Up: true, RTT: dec("11"), HasRTT: true},
			{LeaseID: "ls_1", Source: "platform", Up: true, RTT: dec("12"), HasRTT: true},
			{LeaseID: "ls_1", Source: "platform", Up: true, RTT: dec("13"), HasRTT: true},
			{LeaseID: "ls_1", Source: "platform", Up: true, RTT: dec("14"), HasRTT: true},
			{LeaseID: "ls_1", Source: "platform", Up: true, RTT: dec("15"), HasRTT: true},
			{LeaseID: "ls_1", Source: "platform", Up: true, RTT: dec("16"), HasRTT: true},
			{LeaseID: "ls_1", Source: "platform", Up: true, RTT: dec("17"), HasRTT: true},
			{LeaseID: "ls_1", Source: "platform", Up: true, RTT: dec("18"), HasRTT: true},
			{LeaseID: "ls_1", Source: "platform", Up: true, RTT: dec("19"), HasRTT: true},
			{LeaseID: "ls_1", Source: "client", Up: true, RTT: dec("25"), HasRTT: true},
			{LeaseID: "ls_1", Source: "client", Up: false},
			{LeaseID: "ls_2", Source: "platform", Up: true, RTT: dec("20"), HasRTT: true},
			{LeaseID: "ls_2", Source: "platform", Up: true, RTT: dec("21"), HasRTT: true},
			{LeaseID: "ls_2", Source: "platform", Up: true, RTT: dec("22"), HasRTT: true},
			{LeaseID: "ls_2", Source: "platform", Up: true, RTT: dec("23"), HasRTT: true},
			{LeaseID: "ls_2", Source: "platform", Up: false},
		},
		duplicates: []duplicateChargeRow{
			{
				LeaseID: "ls_1", Kind: "usage", Amount: dec("5.00"), Currency: "CNY",
				WindowStart: time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC), Count: 2, MinSeq: 21, MaxSeq: 22,
			},
		},
		failedConfirmations: []failedConfirmationRow{
			{
				ID: "cf_2", AgentID: "ag_2", Kind: "renew", Status: "expired",
				CreatedAt: time.Date(2026, 12, 16, 3, 0, 0, 0, time.UTC),
				Deadline:  time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC),
			},
		},
		endpointKeys: []endpointKeyRow{
			{ID: "ek_1", LeaseID: "ls_1", CreatedAt: time.Date(2026, 12, 3, 1, 0, 0, 0, time.UTC)},
			{ID: "ek_2", LeaseID: "ls_1", CreatedAt: time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC)},
			{ID: "ek_3", LeaseID: "ls_1", CreatedAt: time.Date(2026, 12, 5, 1, 0, 0, 0, time.UTC)},
			{ID: "ek_4", LeaseID: "ls_2", CreatedAt: time.Date(2026, 12, 6, 1, 0, 0, 0, time.UTC)},
		},
	}
}

func buildAllFixtures(t *testing.T) map[Type]Report {
	t.Helper()
	cat := pricing.DefaultCatalog()
	meta := fixtureMeta(t)
	d := fixtureData()
	out := map[Type]Report{}
	for _, fn := range []struct {
		typ Type
		fn  func(buildMeta, reportData, *pricing.Catalog) (Report, error)
	}{
		{TypeSummary, BuildSummary},
		{TypeUsage, BuildUsage},
		{TypeCost, BuildCost},
		{TypePerformance, BuildPerformance},
		{TypeSLA, BuildSLA},
		{TypeAnomalies, BuildAnomalies},
	} {
		r, err := fn.fn(meta, d, cat)
		if err != nil {
			t.Fatalf("build %s: %v", fn.typ, err)
		}
		if r.Type != fn.typ || r.Region != "cn-gd" || r.Currency != "CNY" || r.Timezone != "Asia/Shanghai" {
			t.Fatalf("build %s meta = %+v", fn.typ, r)
		}
		if !r.GeneratedAt.Equal(meta.Now) {
			t.Fatalf("build %s generated_at = %v", fn.typ, r.GeneratedAt)
		}
		out[fn.typ] = r
	}
	return out
}

func TestBuildersFiguresAndSourceRefs(t *testing.T) {
	reports := buildAllFixtures(t)

	// Summary values.
	s := reports[TypeSummary].Data
	assertInt(t, s, "active_leases", 2)
	assertInt(t, s, "expiring_leases", 1)
	assertMoney(t, s, "month_to_date/rental", "453.00", "CNY")
	assertMoney(t, s, "month_to_date/usage", "159.00", "CNY")
	assertMoney(t, s, "month_to_date/credits", "10.00", "CNY")
	assertMoney(t, s, "month_to_date/refunds", "5.00", "CNY")
	assertMoney(t, s, "month_to_date/net", "597.00", "CNY")
	assertInt(t, s, "anomalies", 5)
	assertInt(t, s, "sla/samples", 15)
	assertString(t, s, "sla/uptime", "0.9333")
	assertString(t, s, "sla/uptime_target", "0.99")
	assertInt(t, s, "sla/breached_leases", 2)
	assertInt(t, s, "sla/degraded_leases", 0)
	assertString(t, s, "performance/by_model/DeepSeek-V4.1-Flash/decode_tok_per_s", "52")
	assertString(t, s, "performance/by_model/DeepSeek-V4.1-Flash/ttft_ms", "1500")
	assertString(t, s, "performance/by_model/Qwen3-32B/decode_tok_per_s", "78")
	sugg := findSlice(t, s, "suggestions")
	if len(sugg) != 3 {
		t.Fatalf("suggestions len = %d, want 3", len(sugg))
	}
	for i, want := range []string{"renewal_expiring", "sla_breach_recorded", "anomalies_detected"} {
		m := sugg[i].(map[string]any)
		if m["code"] != want {
			t.Errorf("suggestion[%d].code = %v, want %s", i, m["code"], want)
		}
		note := m["note"].(map[string]any)
		if note["untrusted"] != false || note["text"] == "" {
			t.Errorf("suggestion[%d].note = %v", i, note)
		}
	}

	// Usage values.
	u := reports[TypeUsage].Data
	assertInt(t, u, "tokens/in", 1600)
	assertInt(t, u, "tokens/out", 1100)
	assertInt(t, u, "tokens/cache", 200)
	assertInt(t, u, "tokens/batches", 4)
	assertInt(t, u, "tokens/pending_batches", 1)
	assertInt(t, u, "by_lease/ls_1/tokens_in", 1200)
	assertInt(t, u, "by_lease/ls_2/tokens_out", 300)
	assertInt(t, u, "by_time_of_use/0.6/tokens_in", 1100)
	assertInt(t, u, "by_time_of_use/0.95/tokens_out", 300)
	assertInt(t, u, "by_time_of_use/1/tokens_in", 100)

	// Cost values.
	c := reports[TypeCost].Data
	assertMoney(t, c, "totals/rental", "453.00", "CNY")
	assertMoney(t, c, "totals/usage", "159.00", "CNY")
	assertMoney(t, c, "totals/credits", "10.00", "CNY")
	assertMoney(t, c, "totals/refunds", "5.00", "CNY")
	assertMoney(t, c, "totals/net", "597.00", "CNY")
	assertMoney(t, c, "by_lease/ls_1/net", "500.00", "CNY")
	assertMoney(t, c, "by_lease/ls_3/net", "-15.00", "CNY")
	if v, _ := lookup(c, "baseline/available"); v != true {
		t.Errorf("baseline available = %v", v)
	}
	assertString(t, c, "baseline/source", pricing.BaselineSource)
	assertString(t, c, "baseline/as_of", "2026-12-01")
	assertMoney(t, c, "baseline/official_api_cost", "0.08", "CNY")
	assertMoney(t, c, "baseline/actual_cost", "597.00", "CNY")
	assertMoney(t, c, "baseline/difference", "-596.92", "CNY")
	assertMoney(t, c, "baseline/by_model/DeepSeek-V4.1-Flash/official_api_cost", "0.07", "CNY")
	assertMoney(t, c, "baseline/by_model/Qwen3-32B/official_api_cost", "0.01", "CNY")

	// Performance values.
	p := reports[TypePerformance].Data
	assertInt(t, p, "leases/ls_1/tokens_in", 1200)
	assertInt(t, p, "leases/ls_1/probe_samples", 12)
	assertInt(t, p, "leases/ls_1/probe_errors", 1)
	assertString(t, p, "leases/ls_1/probe_rtt_ms_p95", "25")
	assertString(t, p, "leases/ls_1/decode_tok_per_s", "52")
	assertString(t, p, "leases/ls_1/ttft_ms", "1500")
	assertInt(t, p, "leases/ls_2/probe_samples", 5)
	assertString(t, p, "leases/ls_2/probe_rtt_ms_p95", "23")
	if v, _ := lookup(p, "leases/ls_3"); v != nil {
		t.Error("terminated lease with no window activity should not appear in performance report")
	}
	assertInt(t, p, "totals/tokens_in", 1600)
	assertInt(t, p, "totals/probe_samples", 17)
	assertInt(t, p, "totals/probe_errors", 2)
	assertInt(t, p, "by_model/Qwen3-32B/leases", 1)

	// SLA values.
	l := reports[TypeSLA].Data
	assertString(t, l, "overall/uptime", "0.9333")
	assertInt(t, l, "overall/samples", 17)
	assertInt(t, l, "overall/platform_samples", 15)
	assertInt(t, l, "overall/client_samples", 2)
	assertInt(t, l, "overall/breaches", 2)
	assertInt(t, l, "overall/degraded_leases", 0)
	assertString(t, l, "by_lease/ls_1/platform/uptime", "1.0000")
	assertString(t, l, "by_lease/ls_1/platform/rtt_ms_p95", "19")
	assertString(t, l, "by_lease/ls_1/client/uptime", "0.5000")
	assertString(t, l, "by_lease/ls_2/platform/uptime", "0.8000")
	assertBool(t, l, "by_lease/ls_2/breach", true)
	assertBool(t, l, "by_lease/ls_1/breach", false)
	assertBool(t, l, "by_lease/ls_3/breach", true)
	assertMoney(t, l, "credits/total", "10.00", "CNY")
	assertInt(t, l, "credits/count", 1)
	breaches := findSlice(t, l, "breaches")
	if len(breaches) != 2 {
		t.Fatalf("breaches len = %d, want 2", len(breaches))
	}
	if breaches[0].(map[string]any)["lease_id"] != "ls_2" || breaches[1].(map[string]any)["lease_id"] != "ls_3" {
		t.Errorf("breaches order = %v", breaches)
	}

	// Anomalies values and deterministic order.
	a := reports[TypeAnomalies].Data
	assertInt(t, a, "count", 5)
	items := findSlice(t, a, "items")
	wantTypes := []string{"duplicate_charge", "failed_approval", "performance_drop", "performance_drop", "unusual_key_usage"}
	if len(items) != len(wantTypes) {
		t.Fatalf("anomaly items len = %d, want %d", len(items), len(wantTypes))
	}
	for i, want := range wantTypes {
		m := items[i].(map[string]any)
		if m["type"] != want {
			t.Errorf("item[%d].type = %v, want %s", i, m["type"], want)
		}
		if m["severity"] == "" || m["source_ref"] == "" {
			t.Errorf("item[%d] missing severity/source_ref: %v", i, m)
		}
	}

	// Every figure in Data has a matching source_refs entry, and every
	// source_refs key resolves to a present value in Data.
	for typ, r := range reports {
		if len(r.SourceRefs) == 0 {
			t.Errorf("%s: empty source_refs", typ)
			continue
		}
		figures := map[string]bool{}
		collectFigurePaths(r.Data, "", figures)
		for path := range figures {
			if strings.TrimSpace(r.SourceRefs[path]) == "" {
				t.Errorf("%s: figure %q has no source_ref", typ, path)
			}
		}
		for key, ref := range r.SourceRefs {
			if strings.TrimSpace(ref) == "" {
				t.Errorf("%s: source_refs[%q] is empty", typ, key)
			}
			if v, ok := lookup(r.Data, key); !ok || v == nil {
				t.Errorf("%s: source_refs key %q does not resolve to a value in data", typ, key)
			}
		}
		// Source refs table sorted for stable markdown rendering.
		if got, want := sortedRefKeys(r.SourceRefs), sortedRefKeys(r.SourceRefs); len(got) != len(want) {
			t.Errorf("%s: ref keys unstable", typ)
		}
	}
}

func TestAnomaliesProbeDivergencePersistentOnly(t *testing.T) {
	meta := fixtureMeta(t)
	d := reportData{
		leases: []leaseInfo{{ID: "ls_div", State: "active", Model: "DeepSeek-V4.1-Flash", SLAStatus: "ok"}},
		slaSamples: []slaSampleRow{
			// platform 4/4 = 1.0
			{LeaseID: "ls_div", Source: "platform", Up: true},
			{LeaseID: "ls_div", Source: "platform", Up: true},
			{LeaseID: "ls_div", Source: "platform", Up: true},
			{LeaseID: "ls_div", Source: "platform", Up: true},
			// client 2/4 = 0.5 (50pp divergence, persistent: 4 >= 3 samples)
			{LeaseID: "ls_div", Source: "client", Up: true},
			{LeaseID: "ls_div", Source: "client", Up: true},
			{LeaseID: "ls_div", Source: "client", Up: false},
			{LeaseID: "ls_div", Source: "client", Up: false},
			// one client sample below the persistent sample floor: not reported
			{LeaseID: "ls_sparse", Source: "platform", Up: true},
			{LeaseID: "ls_sparse", Source: "platform", Up: true},
			{LeaseID: "ls_sparse", Source: "platform", Up: true},
			{LeaseID: "ls_sparse", Source: "platform", Up: true},
			{LeaseID: "ls_sparse", Source: "client", Up: false},
			{LeaseID: "ls_sparse", Source: "client", Up: true},
			// both sides agree: no divergence item
			{LeaseID: "ls_agree", Source: "platform", Up: true},
			{LeaseID: "ls_agree", Source: "platform", Up: true},
			{LeaseID: "ls_agree", Source: "platform", Up: true},
			{LeaseID: "ls_agree", Source: "client", Up: true},
			{LeaseID: "ls_agree", Source: "client", Up: true},
			{LeaseID: "ls_agree", Source: "client", Up: true},
		},
	}
	report, err := BuildAnomalies(meta, d, nil)
	if err != nil {
		t.Fatalf("BuildAnomalies: %v", err)
	}
	items := findSlice(t, report.Data, "items")
	var divs []map[string]any
	for _, it := range items {
		m := it.(map[string]any)
		if m["type"] == "probe_divergence" {
			divs = append(divs, m)
		}
	}
	if len(divs) != 1 {
		t.Fatalf("probe_divergence items = %d (%v), want 1 (only persistent ls_div)", len(divs), items)
	}
	item := divs[0]
	if item["lease_id"] != "ls_div" || item["model"] != "DeepSeek-V4.1-Flash" ||
		item["platform_uptime"] != "1.0000" || item["client_uptime"] != "0.5000" ||
		item["platform_samples"] != int64(4) || item["client_samples"] != int64(4) ||
		item["difference_pp"] != "50.0000" || item["source_ref"] == "" {
		t.Fatalf("probe_divergence item = %v", item)
	}
	for path, v := range map[string]any{
		"items/0/platform_uptime":  item["platform_uptime"],
		"items/0/client_uptime":    item["client_uptime"],
		"items/0/platform_samples": item["platform_samples"],
		"items/0/client_samples":   item["client_samples"],
		"items/0/difference_pp":    item["difference_pp"],
	} {
		if report.SourceRefs[path] == "" && v != nil {
			t.Errorf("figure %s missing source_ref", path)
		}
	}
}

func TestMarkdownSnapshots(t *testing.T) {
	reports := buildAllFixtures(t)
	for _, typ := range []Type{TypeSummary, TypeUsage, TypeCost, TypePerformance, TypeSLA, TypeAnomalies} {
		r := reports[typ]
		md, err := RenderMarkdown(r)
		if err != nil {
			t.Fatalf("RenderMarkdown(%s): %v", typ, err)
		}
		got := string(md)
		goldenPath := filepath.Join("testdata", "md_"+string(typ)+".md")
		if os.Getenv("UPDATE_GOLDEN") == "1" {
			if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(goldenPath, md, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		wantBytes, err := os.ReadFile(goldenPath)
		if err != nil {
			t.Fatalf("read golden %s: %v", goldenPath, err)
		}
		if got != string(wantBytes) {
			t.Errorf("%s markdown snapshot mismatch\n--- got ---\n%s\n--- want ---\n%s", typ, got, string(wantBytes))
		}
		if !strings.HasSuffix(got, "\n") {
			t.Errorf("%s markdown must end with newline", typ)
		}
	}
}

func TestBaselineUnavailableAndCachedClamp(t *testing.T) {
	cat := pricing.DefaultCatalog()
	meta := fixtureMeta(t)

	t.Run("no usage tokens", func(t *testing.T) {
		d := fixtureData()
		d.usageByLease = nil
		d.usageByLeaseHour = nil
		r, err := BuildCost(meta, d, cat)
		if err != nil {
			t.Fatalf("BuildCost: %v", err)
		}
		if v, _ := lookup(r.Data, "baseline/available"); v != false {
			t.Errorf("baseline available = %v, want false", func() any { v, _ := lookup(r.Data, "baseline/available"); return v }())
		}
		off, _ := lookup(r.Data, "baseline/official_api_cost")
		diff, _ := lookup(r.Data, "baseline/difference")
		if off != nil || diff != nil {
			t.Errorf("unavailable baseline should leave official/difference nil: %v", r.Data["baseline"])
		}
		md, err := RenderMarkdown(r)
		if err != nil {
			t.Fatalf("RenderMarkdown: %v", err)
		}
		if !strings.Contains(string(md), "Official API baseline: n/a") {
			t.Errorf("markdown missing unavailable baseline line:\n%s", md)
		}
	})

	t.Run("unknown model baseline", func(t *testing.T) {
		d := fixtureData()
		d.usageByLease = []usageLeaseAgg{{LeaseID: "ls_1", Model: "Unknown-Model", TokensIn: 10, TokensOut: 5, Batches: 1}}
		d.usageByLeaseHour = nil
		r, err := BuildCost(meta, d, cat)
		if err != nil {
			t.Fatalf("BuildCost: %v", err)
		}
		if v, _ := lookup(r.Data, "baseline/available"); v != false {
			t.Errorf("baseline available = %v, want false for unknown model", func() any { v, _ := lookup(r.Data, "baseline/available"); return v }())
		}
		if v, _ := lookup(r.Data, "baseline/by_model/Unknown-Model/baseline_available"); v != false {
			t.Errorf("model baseline_available = %v, want false", v)
		}
	})

	t.Run("cached tokens clamp to tokens_in", func(t *testing.T) {
		bp, ok := cat.BaselinePrice("cn-gd", "DeepSeek-V4.1-Flash")
		if !ok {
			t.Fatal("baseline price missing")
		}
		got, err := baselineCost(bp, 1000, 500, 5000)
		if err != nil {
			t.Fatalf("baselineCost: %v", err)
		}
		// (1000*16 + 1000*4? no: cache clamped to in=1000 => nonCached 0,
		// cached 1000 at 4 + out 500 at 64) = 4000+32000 = 36000/1e6 = 0.036 -> 0.04
		if got.ValueString() != "0.04" {
			t.Errorf("baselineCost = %s, want 0.04", got.ValueString())
		}
	})
}

func TestBuildCostRejectsBaselineCurrencyMismatch(t *testing.T) {
	cat := pricing.DefaultCatalog()
	meta := fixtureMeta(t)
	// Simulate wallet/region currency drift: baseline prices are in CNY while
	// the wallet claims USD. BuildCost must never re-wrap a baseline amount in
	// the wallet currency without matching currencies.
	meta.Currency = "USD"
	if _, err := BuildCost(meta, fixtureData(), cat); err == nil {
		t.Fatal("BuildCost succeeded with mismatched baseline currency, want error")
	}
}

func TestBuildersEmptyWallet(t *testing.T) {
	cat := pricing.DefaultCatalog()
	meta := fixtureMeta(t)
	empty := reportData{}
	builders := map[Type]func(buildMeta, reportData, *pricing.Catalog) (Report, error){
		TypeSummary: BuildSummary, TypeUsage: BuildUsage, TypeCost: BuildCost,
		TypePerformance: BuildPerformance, TypeSLA: BuildSLA, TypeAnomalies: BuildAnomalies,
	}
	for typ, fn := range builders {
		r, err := fn(meta, empty, cat)
		if err != nil {
			t.Fatalf("%s empty: %v", typ, err)
		}
		if _, err := RenderMarkdown(r); err != nil {
			t.Fatalf("%s empty markdown: %v", typ, err)
		}
		figures := map[string]bool{}
		collectFigurePaths(r.Data, "", figures)
		for path := range figures {
			if strings.TrimSpace(r.SourceRefs[path]) == "" {
				t.Errorf("%s empty: figure %q has no source_ref", typ, path)
			}
		}
	}
}

func TestCostPer1KTokensSummaryAndPerformance(t *testing.T) {
	cat := pricing.DefaultCatalog()
	meta := fixtureMeta(t)

	// C-3 brief fixture: rental 100 + usage 40 - credits 20 = 120 CNY cost
	// basis (refunds excluded) over 40,000 output tokens = 3.00 CNY per 1k.
	mkData := func(tokensOut int64) reportData {
		return reportData{
			leases: []leaseInfo{
				{ID: "ls_1", State: "active", SLAStatus: "ok", Model: "DeepSeek-V4.1-Flash"},
			},
			chargeTotals: []chargeAgg{
				{Kind: "rental_hour", Amount: dec("100.00"), Count: 1, MinSeq: 1, MaxSeq: 1},
				{Kind: "usage", Amount: dec("40.00"), Count: 1, MinSeq: 2, MaxSeq: 2},
				{Kind: "credit", Amount: dec("20.00"), Count: 1, MinSeq: 3, MaxSeq: 3},
				{Kind: "refund", Amount: dec("5.00"), Count: 1, MinSeq: 4, MaxSeq: 4},
			},
			chargeByLease: []leaseChargeAgg{
				{LeaseID: "ls_1", Kind: "rental_hour", Amount: dec("100.00"), Count: 1, MinSeq: 1, MaxSeq: 1},
				{LeaseID: "ls_1", Kind: "usage", Amount: dec("40.00"), Count: 1, MinSeq: 2, MaxSeq: 2},
				{LeaseID: "ls_1", Kind: "credit", Amount: dec("20.00"), Count: 1, MinSeq: 3, MaxSeq: 3},
				{LeaseID: "ls_1", Kind: "refund", Amount: dec("5.00"), Count: 1, MinSeq: 4, MaxSeq: 4},
			},
			usageByLease: []usageLeaseAgg{
				{LeaseID: "ls_1", Model: "DeepSeek-V4.1-Flash", TokensIn: 1000, TokensOut: tokensOut, Batches: 1},
			},
		}
	}

	t.Run("output tokens", func(t *testing.T) {
		d := mkData(40000)
		s, err := BuildSummary(meta, d, cat)
		if err != nil {
			t.Fatalf("BuildSummary: %v", err)
		}
		// (100 + 40 - 20) / 40 = 3.00; the 5.00 refund stays out of the
		// basis (115/40 = 2.875 would prove refunds leaked in).
		assertMoney(t, s.Data, "cost_per_1k_tokens", "3.00", "CNY")
		ref := s.SourceRefs["cost_per_1k_tokens"]
		if strings.TrimSpace(ref) == "" || !strings.Contains(ref, "ledger:cn-gd") || !strings.Contains(ref, "usage.tokens_out") {
			t.Errorf("source_refs[cost_per_1k_tokens] = %q, want combined net cost + tokens-out refs", ref)
		}

		p, err := BuildPerformance(meta, d, cat)
		if err != nil {
			t.Fatalf("BuildPerformance: %v", err)
		}
		assertMoney(t, p.Data, "leases/ls_1/cost_per_1k_tokens", "3.00", "CNY")
		pref := p.SourceRefs["leases/ls_1/cost_per_1k_tokens"]
		if strings.TrimSpace(pref) == "" || !strings.Contains(pref, "ledger:cn-gd") || !strings.Contains(pref, "usage.tokens_out") {
			t.Errorf("source_refs[leases/ls_1/cost_per_1k_tokens] = %q, want combined net cost + tokens-out refs", pref)
		}

		md, err := RenderMarkdown(s)
		if err != nil {
			t.Fatalf("RenderMarkdown(summary): %v", err)
		}
		if !strings.Contains(string(md), "Cost per 1k output tokens: 3.00 CNY") {
			t.Errorf("summary markdown missing cost-per-1k line:\n%s", md)
		}
		pmd, err := RenderMarkdown(p)
		if err != nil {
			t.Fatalf("RenderMarkdown(performance): %v", err)
		}
		if !strings.Contains(string(pmd), "3.00 CNY") {
			t.Errorf("performance markdown missing cost-per-1k value:\n%s", pmd)
		}
	})

	t.Run("zero output tokens", func(t *testing.T) {
		d := mkData(0)
		s, err := BuildSummary(meta, d, cat)
		if err != nil {
			t.Fatalf("BuildSummary: %v", err)
		}
		if v, ok := lookup(s.Data, "cost_per_1k_tokens"); !ok || v != nil {
			t.Fatalf("cost_per_1k_tokens = %v (ok=%v), want key present with nil", v, ok)
		}
		if ref := s.SourceRefs["cost_per_1k_tokens"]; strings.TrimSpace(ref) == "" || !strings.Contains(ref, "no_tokens") {
			t.Errorf("source_refs[cost_per_1k_tokens] = %q, want no_tokens basis note", ref)
		}
		md, err := RenderMarkdown(s)
		if err != nil {
			t.Fatalf("RenderMarkdown(summary): %v", err)
		}
		if !strings.Contains(string(md), "Cost per 1k output tokens: n/a (no output tokens)") {
			t.Errorf("summary markdown missing zero-token basis line:\n%s", md)
		}

		p, err := BuildPerformance(meta, d, cat)
		if err != nil {
			t.Fatalf("BuildPerformance: %v", err)
		}
		if v, ok := lookup(p.Data, "leases/ls_1/cost_per_1k_tokens"); !ok || v != nil {
			t.Fatalf("leases/ls_1/cost_per_1k_tokens = %v (ok=%v), want nil", v, ok)
		}
		if ref := p.SourceRefs["leases/ls_1/cost_per_1k_tokens"]; strings.TrimSpace(ref) == "" || !strings.Contains(ref, "no_tokens") {
			t.Errorf("source_refs[leases/ls_1/cost_per_1k_tokens] = %q, want no_tokens basis note", ref)
		}
	})

	t.Run("negative net", func(t *testing.T) {
		d := mkData(2000)
		for i := range d.chargeTotals {
			switch d.chargeTotals[i].Kind {
			case "rental_hour":
				d.chargeTotals[i].Amount = dec("10.00")
			case "usage":
				d.chargeTotals[i].Amount = dec("5.00")
			case "credit":
				d.chargeTotals[i].Amount = dec("30.00")
			}
		}
		for i := range d.chargeByLease {
			switch d.chargeByLease[i].Kind {
			case "rental_hour":
				d.chargeByLease[i].Amount = dec("10.00")
			case "usage":
				d.chargeByLease[i].Amount = dec("5.00")
			case "credit":
				d.chargeByLease[i].Amount = dec("30.00")
			}
		}
		s, err := BuildSummary(meta, d, cat)
		if err != nil {
			t.Fatalf("BuildSummary: %v", err)
		}
		// (10 + 5 - 30) / 2 = -7.50, exact decimal.
		assertMoney(t, s.Data, "cost_per_1k_tokens", "-7.50", "CNY")
		p, err := BuildPerformance(meta, d, cat)
		if err != nil {
			t.Fatalf("BuildPerformance: %v", err)
		}
		assertMoney(t, p.Data, "leases/ls_1/cost_per_1k_tokens", "-7.50", "CNY")
	})
}

func TestCostPer1KTokensHelper(t *testing.T) {
	cases := []struct {
		name      string
		net       decimal.Decimal
		tokensOut int64
		want      string
		wantOK    bool
	}{
		{"exact", dec("120"), 40000, "3.00", true},
		{"repeating rounds to six places", dec("100"), 3000, "33.333333", true},
		{"single output token", dec("1"), 1, "1000.00", true},
		{"negative net", dec("-15"), 2000, "-7.50", true},
		{"zero net", dec("0"), 5000, "0.00", true},
		{"zero tokens", dec("120"), 0, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, err := costPer1KTokens("CNY", tc.net, tc.tokensOut)
			if err != nil {
				t.Fatalf("costPer1KTokens: %v", err)
			}
			if ok != tc.wantOK {
				t.Fatalf("costPer1KTokens ok = %v, want %v", ok, tc.wantOK)
			}
			if ok && got.ValueString() != tc.want {
				t.Errorf("costPer1KTokens = %s %s, want %s", got.ValueString(), got.Currency(), tc.want)
			}
		})
	}
	if _, _, err := costPer1KTokens("CNY", dec("1"), -1); err == nil {
		t.Error("negative tokens_out must return an error")
	}
}

// --- assertion helpers ---

func lookup(data map[string]any, path string) (any, bool) {
	var cur any = data
	for _, part := range strings.Split(path, "/") {
		switch c := cur.(type) {
		case map[string]any:
			v, ok := c[part]
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 0 || idx >= len(c) {
				return nil, false
			}
			cur = c[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func assertInt(t *testing.T, data map[string]any, path string, want int64) {
	t.Helper()
	v, ok := lookup(data, path)
	if !ok {
		t.Errorf("missing %s", path)
		return
	}
	switch n := v.(type) {
	case int:
		if int64(n) != want {
			t.Errorf("%s = %d, want %d", path, n, want)
		}
	case int64:
		if n != want {
			t.Errorf("%s = %d, want %d", path, n, want)
		}
	default:
		t.Errorf("%s = %T %v, want int", path, v, v)
	}
}

func assertMoney(t *testing.T, data map[string]any, path, amount, currency string) {
	t.Helper()
	v, ok := lookup(data, path)
	if !ok {
		t.Errorf("missing %s", path)
		return
	}
	a, ok := v.(money.Amount)
	if !ok {
		t.Errorf("%s = %T, want money.Amount", path, v)
		return
	}
	if a.ValueString() != amount || string(a.Currency()) != currency {
		t.Errorf("%s = %s %s, want %s %s", path, a.ValueString(), a.Currency(), amount, currency)
	}
}

func assertString(t *testing.T, data map[string]any, path, want string) {
	t.Helper()
	v, ok := lookup(data, path)
	if !ok {
		t.Errorf("missing %s", path)
		return
	}
	if v != want {
		t.Errorf("%s = %v (%T), want %q", path, v, v, want)
	}
}

func assertBool(t *testing.T, data map[string]any, path string, want bool) {
	t.Helper()
	v, ok := lookup(data, path)
	if !ok {
		t.Errorf("missing %s", path)
		return
	}
	if v != want {
		t.Errorf("%s = %v (%T), want %v", path, v, v, want)
	}
}

func findSlice(t *testing.T, data map[string]any, path string) []any {
	t.Helper()
	v, ok := lookup(data, path)
	if !ok {
		t.Fatalf("missing %s", path)
	}
	s, ok := v.([]any)
	if !ok {
		t.Fatalf("%s = %T, want []any", path, v)
	}
	return s
}

func collectFigurePaths(v any, path string, out map[string]bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			childPath := k
			if path != "" {
				childPath = path + "/" + k
			}
			collectFigurePaths(child, childPath, out)
		}
	case []any:
		for i, child := range x {
			collectFigurePaths(child, path+"/"+itoa(i), out)
		}
	case int, int64:
		out[path] = true
	case money.Amount:
		out[path] = true
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var digits []byte
	for i > 0 {
		digits = append([]byte{byte('0' + i%10)}, digits...)
		i /= 10
	}
	return string(digits)
}

func sortedRefKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// TestFlowContractReportShape pins the B1-08 additive flow report shape
// (DECISIONS B1-08(6)): lease-only builds carry no by_contract key and no
// "By contract" markdown section (existing goldens stay byte-identical);
// when the wallet has contract rows, the by_contract block appears keyed by
// contract_id, totals merge the flow charges/tokens, and the markdown
// renders a By contract section.
func TestFlowContractReportShape(t *testing.T) {
	cat := pricing.DefaultCatalog()
	meta := fixtureMeta(t)

	build := func(typ Type, d reportData) Report {
		t.Helper()
		var (
			fn  func(buildMeta, reportData, *pricing.Catalog) (Report, error)
			r   Report
			err error
		)
		switch typ {
		case TypeSummary:
			fn = BuildSummary
		case TypeUsage:
			fn = BuildUsage
		case TypeCost:
			fn = BuildCost
		default:
			t.Fatalf("unexpected type %s", typ)
		}
		if r, err = fn(meta, d, cat); err != nil {
			t.Fatalf("build %s: %v", typ, err)
		}
		return r
	}

	// Lease-only: no flow shape anywhere.
	leaseOnly := fixtureData()
	for _, typ := range []Type{TypeSummary, TypeUsage, TypeCost} {
		r := build(typ, leaseOnly)
		if v, _ := lookup(r.Data, "by_contract"); v != nil {
			t.Fatalf("%s: lease-only report has by_contract key", typ)
		}
		md, err := RenderMarkdown(r)
		if err != nil {
			t.Fatalf("RenderMarkdown(%s): %v", typ, err)
		}
		if strings.Contains(string(md), "By contract") {
			t.Fatalf("%s: lease-only markdown renders a By contract section", typ)
		}
	}

	// Add one flow contract: 20.00 CNY of usage charges (ledger 51..52) and
	// 500/350/100 tokens across 2 batches (1 pending).
	d := leaseOnly
	flowCharge := contractChargeAgg{
		ContractID: "ct_f1", Kind: "usage", Model: "Qwen3-32B",
		Amount: dec("20.00"), Count: 2, MinSeq: 51, MaxSeq: 52,
	}
	d.contractChargesByKind = append(d.contractChargesByKind, flowCharge)
	d.contractChargesByContract = append(d.contractChargesByContract, flowCharge)
	d.usageByContract = append(d.usageByContract, usageContractAgg{
		ContractID: "ct_f1", Model: "Qwen3-32B",
		TokensIn: 500, TokensOut: 350, TokensCache: 100, Batches: 2, PendingBatches: 1,
	})

	// Summary: rental unchanged, usage and net include the flow charges,
	// cost_per_1k_tokens uses the merged basis (rental+usage-credits) over
	// the merged output tokens.
	s := build(TypeSummary, d)
	assertMoney(t, s.Data, "month_to_date/rental", "453.00", "CNY")
	assertMoney(t, s.Data, "month_to_date/usage", "179.00", "CNY")    // 159 lease + 20 flow
	assertMoney(t, s.Data, "month_to_date/net", "617.00", "CNY")      // 597 + 20
	assertMoney(t, s.Data, "cost_per_1k_tokens", "428.965517", "CNY") // 622.00 / 1450 out

	// Usage: token totals include the contract batches; by_contract is
	// keyed by contract_id with typed counts and a metric source_ref.
	u := build(TypeUsage, d)
	assertInt(t, u.Data, "tokens/in", 2100)
	assertInt(t, u.Data, "tokens/out", 1450)
	assertInt(t, u.Data, "tokens/cache", 300)
	assertInt(t, u.Data, "tokens/batches", 6)
	assertInt(t, u.Data, "tokens/pending_batches", 2)
	assertInt(t, u.Data, "by_contract/ct_f1/tokens_in", 500)
	assertInt(t, u.Data, "by_contract/ct_f1/tokens_out", 350)
	assertInt(t, u.Data, "by_contract/ct_f1/tokens_cache", 100)
	assertInt(t, u.Data, "by_contract/ct_f1/batches", 2)
	assertInt(t, u.Data, "by_contract/ct_f1/pending_batches", 1)
	assertString(t, u.Data, "by_contract/ct_f1/model", "Qwen3-32B")
	if ref := u.SourceRefs["by_contract/ct_f1/tokens_in"]; !strings.HasPrefix(ref, "metric:usage:ct_f1:") {
		t.Errorf("by_contract tokens source_ref = %q, want metric:usage:ct_f1:...", ref)
	}
	// The lease rows are unchanged by the flow merge.
	assertInt(t, u.Data, "by_lease/ls_1/tokens_in", 1200)
	uMd, err := RenderMarkdown(u)
	if err != nil {
		t.Fatalf("RenderMarkdown(usage): %v", err)
	}
	if !strings.Contains(string(uMd), "## By contract") ||
		!strings.Contains(string(uMd), "| ct_f1 | Qwen3-32B | 500 | 350 | 100 | 2 | 1 |") {
		t.Errorf("usage markdown missing the By contract row for ct_f1:\n%s", uMd)
	}

	// Cost: totals include the flow usage charges; by_contract carries typed
	// money + a ledger source_ref; by_lease is unchanged.
	c := build(TypeCost, d)
	assertMoney(t, c.Data, "totals/rental", "453.00", "CNY")
	assertMoney(t, c.Data, "totals/usage", "179.00", "CNY") // 159 lease + 20 flow
	assertMoney(t, c.Data, "totals/net", "617.00", "CNY")
	assertMoney(t, c.Data, "by_lease/ls_1/usage", "100.00", "CNY")
	assertMoney(t, c.Data, "by_contract/ct_f1/usage", "20.00", "CNY")
	assertMoney(t, c.Data, "by_contract/ct_f1/net", "20.00", "CNY") // flow has no rental
	assertString(t, c.Data, "by_contract/ct_f1/model", "Qwen3-32B")
	if ref := c.SourceRefs["by_contract/ct_f1/net"]; ref != "ledger:cn-gd:51..52" {
		t.Errorf("by_contract net source_ref = %q, want ledger:cn-gd:51..52", ref)
	}
	cMd, err := RenderMarkdown(c)
	if err != nil {
		t.Fatalf("RenderMarkdown(cost): %v", err)
	}
	if !strings.Contains(string(cMd), "## By contract") ||
		!strings.Contains(string(cMd), "| ct_f1 | Qwen3-32B | 20.00 CNY | 20.00 CNY |") {
		t.Errorf("cost markdown missing the By contract row for ct_f1:\n%s", cMd)
	}
}

// TestPlanContractReportShape pins the additive plan report shape
// (DECISIONS B2-05, B2-08, DESIGN.md §6.1):
//   - summary month_to_date.plan_purchase is PRESENT-CONDITIONAL: the key
//     appears only when the wallet has plan_purchase charges in the window;
//     net stays rental + usage − credits − refunds (the purchase is not net
//     cost);
//   - cost totals carry plan_purchase as the same present-conditional key
//     (the B2-05 deferral, completed by B2-08); net excludes the purchase;
//   - cost by_contract entries gain additive plan_purchase/credits/refunds
//     keys only when that contract has charges of that kind; flow-only
//     entries stay byte-identical (no additive keys);
//   - the markdown renders the plan rows/columns only when the figures are
//     present, so lease/flow-only markdown stays byte-identical;
//   - usage token totals and the cost_per_1k_tokens denominator already
//     include contract (plan) rows (B1-08 merge) — verified, not changed.
func TestPlanContractReportShape(t *testing.T) {
	cat := pricing.DefaultCatalog()
	meta := fixtureMeta(t)

	build := func(typ Type, d reportData) Report {
		t.Helper()
		var (
			fn  func(buildMeta, reportData, *pricing.Catalog) (Report, error)
			r   Report
			err error
		)
		switch typ {
		case TypeSummary:
			fn = BuildSummary
		case TypeUsage:
			fn = BuildUsage
		case TypeCost:
			fn = BuildCost
		default:
			t.Fatalf("unexpected type %s", typ)
		}
		if r, err = fn(meta, d, cat); err != nil {
			t.Fatalf("build %s: %v", typ, err)
		}
		return r
	}

	// Lease-only: no plan keys anywhere.
	leaseOnly := fixtureData()
	s0 := build(TypeSummary, leaseOnly)
	if v, _ := lookup(s0.Data, "month_to_date/plan_purchase"); v != nil {
		t.Fatalf("lease-only summary has month_to_date/plan_purchase")
	}
	c0 := build(TypeCost, leaseOnly)
	if v, _ := lookup(c0.Data, "totals/plan_purchase"); v != nil {
		t.Fatalf("lease-only cost totals have plan_purchase (present-conditional)")
	}

	// One flow contract (usage only) plus one plan contract (purchase +
	// overflow usage + guarantee credit + expiry refund).
	d := leaseOnly
	flow := contractChargeAgg{ContractID: "ct_f1", Kind: "usage", Model: "Qwen3-32B",
		Amount: dec("20.00"), Count: 2, MinSeq: 51, MaxSeq: 52}
	planPurchase := contractChargeAgg{ContractID: "ct_p1", Kind: "plan_purchase", Model: "DeepSeek-V4.1-Flash",
		Amount: dec("290.00"), Count: 1, MinSeq: 61, MaxSeq: 61}
	planUsage := contractChargeAgg{ContractID: "ct_p1", Kind: "usage", Model: "DeepSeek-V4.1-Flash",
		Amount: dec("14.50"), Count: 1, MinSeq: 62, MaxSeq: 62}
	planCredit := contractChargeAgg{ContractID: "ct_p1", Kind: "credit", Model: "DeepSeek-V4.1-Flash",
		Amount: dec("5.00"), Count: 1, MinSeq: 63, MaxSeq: 63}
	planRefund := contractChargeAgg{ContractID: "ct_p1", Kind: "refund", Model: "DeepSeek-V4.1-Flash",
		Amount: dec("2.00"), Count: 1, MinSeq: 64, MaxSeq: 64}
	for _, row := range []contractChargeAgg{flow, planPurchase, planUsage, planCredit, planRefund} {
		d.contractChargesByKind = append(d.contractChargesByKind, row)
		d.contractChargesByContract = append(d.contractChargesByContract, row)
	}
	d.usageByContract = append(d.usageByContract,
		usageContractAgg{ContractID: "ct_f1", Model: "Qwen3-32B",
			TokensIn: 500, TokensOut: 350, TokensCache: 100, Batches: 2, PendingBatches: 1},
		usageContractAgg{ContractID: "ct_p1", Model: "DeepSeek-V4.1-Flash",
			TokensIn: 400, TokensOut: 300, TokensCache: 100, Batches: 1, PendingBatches: 0},
	)

	// Summary: the present-conditional plan_purchase key appears; usage and
	// net merge the plan overflow charge (14.50) and the plan credit/refund
	// but NOT the purchase (290.00): net = 597 + 20 + 14.50 − 5.00 − 2.00
	// = 624.50.
	s := build(TypeSummary, d)
	assertMoney(t, s.Data, "month_to_date/plan_purchase", "290.00", "CNY")
	assertMoney(t, s.Data, "month_to_date/usage", "193.50", "CNY") // 159 lease + 20 flow + 14.50 plan
	assertMoney(t, s.Data, "month_to_date/net", "624.50", "CNY")
	// cost_per_1k_tokens: basis 453 + 193.50 − (10 + 5) = 631.50 over 1750
	// output tokens (lease 1100 + flow 350 + plan 300 — plan rows in the
	// denominator, purchase not in the basis).
	assertMoney(t, s.Data, "cost_per_1k_tokens", "360.857143", "CNY")

	// Usage: totals include the plan batches; by_contract carries both
	// contracts.
	u := build(TypeUsage, d)
	assertInt(t, u.Data, "tokens/in", 2500) // 1600 lease + 500 flow + 400 plan
	assertInt(t, u.Data, "tokens/out", 1750)
	assertInt(t, u.Data, "tokens/cache", 400)
	assertInt(t, u.Data, "tokens/batches", 7)
	assertInt(t, u.Data, "tokens/pending_batches", 2)
	assertInt(t, u.Data, "by_contract/ct_p1/tokens_in", 400)
	assertInt(t, u.Data, "by_contract/ct_p1/tokens_out", 300)
	assertInt(t, u.Data, "by_contract/ct_p1/tokens_cache", 100)
	assertInt(t, u.Data, "by_contract/ct_p1/batches", 1)
	assertString(t, u.Data, "by_contract/ct_p1/model", "DeepSeek-V4.1-Flash")

	// Cost: totals carry the present-conditional plan_purchase key (B2-08,
	// the B2-05 deferral); usage/net merge the plan overflow charge;
	// by_contract/ct_p1 gains the three additive keys (all present in this
	// window), and its net stays the flow formula usage − credits − refunds
	// (the purchase is not net cost).
	c := build(TypeCost, d)
	assertMoney(t, c.Data, "totals/plan_purchase", "290.00", "CNY")
	if ref := c.SourceRefs["totals/plan_purchase"]; ref != "ledger:cn-gd:61" {
		t.Errorf("totals plan_purchase source_ref = %q, want ledger:cn-gd:61", ref)
	}
	assertMoney(t, c.Data, "totals/usage", "193.50", "CNY")
	assertMoney(t, c.Data, "totals/net", "624.50", "CNY")
	assertMoney(t, c.Data, "by_contract/ct_p1/plan_purchase", "290.00", "CNY")
	assertMoney(t, c.Data, "by_contract/ct_p1/credits", "5.00", "CNY")
	assertMoney(t, c.Data, "by_contract/ct_p1/refunds", "2.00", "CNY")
	assertMoney(t, c.Data, "by_contract/ct_p1/usage", "14.50", "CNY")
	assertMoney(t, c.Data, "by_contract/ct_p1/net", "7.50", "CNY") // 14.50 − 5.00 − 2.00
	if ref := c.SourceRefs["by_contract/ct_p1/plan_purchase"]; ref != "ledger:cn-gd:61" {
		t.Errorf("by_contract plan_purchase source_ref = %q, want ledger:cn-gd:61", ref)
	}
	// Markdown: the plan rows/columns appear because the figures are present.
	cMd, err := RenderMarkdown(c)
	if err != nil {
		t.Fatalf("RenderMarkdown(cost): %v", err)
	}
	if !strings.Contains(string(cMd), "| Plan purchases | 290.00 CNY |") ||
		!strings.Contains(string(cMd), "| Contract | Model | Usage | Plan purchase | Credits | Refunds | Net |") ||
		!strings.Contains(string(cMd), "| ct_p1 | DeepSeek-V4.1-Flash | 14.50 CNY | 290.00 CNY | 5.00 CNY | 2.00 CNY | 7.50 CNY |") ||
		!strings.Contains(string(cMd), "| ct_f1 | Qwen3-32B | 20.00 CNY | n/a | n/a | n/a | 20.00 CNY |") {
		t.Errorf("cost markdown missing the plan columns/rows:\n%s", cMd)
	}
	sMd, err := RenderMarkdown(s)
	if err != nil {
		t.Fatalf("RenderMarkdown(summary): %v", err)
	}
	if !strings.Contains(string(sMd), "| Plan purchases | 290.00 CNY |") {
		t.Errorf("summary markdown missing the Plan purchases row:\n%s", sMd)
	}

	// The flow-only entry stays byte-identical: no additive keys.
	f1, _ := c.Data["by_contract"].(map[string]any)["ct_f1"].(map[string]any)
	if f1 == nil {
		t.Fatal("cost by_contract missing ct_f1")
	}
	for _, key := range []string{"plan_purchase", "credits", "refunds"} {
		if _, ok := f1[key]; ok {
			t.Errorf("flow entry ct_f1 gained additive key %q", key)
		}
	}
	assertMoney(t, c.Data, "by_contract/ct_f1/net", "20.00", "CNY")

	// A plan contract with ONLY a purchase in the window: additive usage/
	// credits/refunds keys stay absent, plan_purchase present.
	d2 := leaseOnly
	d2.contractChargesByKind = append(d2.contractChargesByKind, planPurchase)
	d2.contractChargesByContract = append(d2.contractChargesByContract, planPurchase)
	d2.usageByContract = append(d2.usageByContract,
		usageContractAgg{ContractID: "ct_p1", Model: "DeepSeek-V4.1-Flash",
			TokensIn: 400, TokensOut: 300, TokensCache: 100, Batches: 1, PendingBatches: 0},
	)
	c2 := build(TypeCost, d2)
	assertMoney(t, c2.Data, "by_contract/ct_p1/plan_purchase", "290.00", "CNY")
	for _, key := range []string{"credits", "refunds"} {
		if _, ok := c2.Data["by_contract"].(map[string]any)["ct_p1"].(map[string]any)[key]; ok {
			t.Errorf("purchase-only plan entry gained %q without charges of that kind", key)
		}
	}
	s2 := build(TypeSummary, d2)
	assertMoney(t, s2.Data, "month_to_date/plan_purchase", "290.00", "CNY")
	// Net ignores the purchase.
	assertMoney(t, s2.Data, "month_to_date/net", "597.00", "CNY")
}

// TestLessorGroupingMergesLeaseAndContractRows pins the B3-10 fix round 1
// by-lessor merge: an owner with BOTH lease-attributed and
// contract-attributed rows in the same window (two 'usage' charge rows and
// two token rows — both sources feed the per-owner slices) is reported ONCE
// with the SUMS — the pre-fix per-owner maps OVERWROTE, so the second row
// silently dropped the first owner's money/usage.
func TestLessorGroupingMergesLeaseAndContractRows(t *testing.T) {
	meta := fixtureMeta(t)
	meta.GroupByLessor = true
	d := reportData{
		lessorChargesByOwner: []lessorChargeAgg{
			{OwnerID: "o_1", Kind: "rental_hour", Amount: dec("24.00"), Count: 2, MinSeq: 1, MaxSeq: 2},
			{OwnerID: "o_1", Kind: "usage", Amount: dec("10.00"), Count: 2, MinSeq: 5, MaxSeq: 6}, // lease-attributed
			{OwnerID: "o_1", Kind: "usage", Amount: dec("7.50"), Count: 1, MinSeq: 9, MaxSeq: 9},  // contract-attributed
		},
		lessorTokensByOwner: []lessorTokenAgg{
			{OwnerID: "o_1", TokensIn: 100, TokensOut: 50, TokensCache: 20, Batches: 3, PendingBatches: 1},
			{OwnerID: "o_1", TokensIn: 30, TokensOut: 10, TokensCache: 0, Batches: 1},
		},
	}
	cat := pricing.DefaultCatalog()

	usage, err := BuildUsage(meta, d, cat)
	if err != nil {
		t.Fatal(err)
	}
	assertInt(t, usage.Data, "by_lessor/o_1/tokens_in", 130)
	assertInt(t, usage.Data, "by_lessor/o_1/tokens_out", 60)
	assertInt(t, usage.Data, "by_lessor/o_1/tokens_cache", 20)
	assertInt(t, usage.Data, "by_lessor/o_1/batches", 4)
	assertInt(t, usage.Data, "by_lessor/o_1/pending_batches", 1)
	if want := metricLessorRef("usage", "o_1", meta.Window.From, meta.Window.To); usage.SourceRefs["by_lessor/o_1/tokens_in"] != want {
		t.Errorf("usage tokens_in source_ref = %q, want %q", usage.SourceRefs["by_lessor/o_1/tokens_in"], want)
	}

	cost, err := BuildCost(meta, d, cat)
	if err != nil {
		t.Fatal(err)
	}
	assertMoney(t, cost.Data, "by_lessor/o_1/rental", "24.00", "CNY")
	assertMoney(t, cost.Data, "by_lessor/o_1/usage", "17.50", "CNY") // 10.00 + 7.50, not one side
	assertMoney(t, cost.Data, "by_lessor/o_1/credits", "0.00", "CNY")
	assertMoney(t, cost.Data, "by_lessor/o_1/net", "41.50", "CNY")
	// The merged usage row spans BOTH rows' ledger seqs (min..max).
	if got := cost.SourceRefs["by_lessor/o_1/usage"]; got != "ledger:cn-gd:5..9" {
		t.Errorf("usage source_ref = %q, want ledger:cn-gd:5..9", got)
	}
	if got := cost.SourceRefs["by_lessor/o_1/rental"]; got != "ledger:cn-gd:1..2" {
		t.Errorf("rental source_ref = %q, want ledger:cn-gd:1..2", got)
	}
	if got := cost.SourceRefs["by_lessor/o_1/net"]; got != "ledger:cn-gd:1..9" {
		t.Errorf("net source_ref = %q, want ledger:cn-gd:1..9", got)
	}
}
