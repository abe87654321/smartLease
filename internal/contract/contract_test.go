package contract

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/region"
)

func testRegion(t *testing.T) region.Region {
	t.Helper()
	return region.Region{
		ID:           "cn-gd",
		Currency:     "CNY",
		Timezone:     "Asia/Shanghai",
		Jurisdiction: "CN",
		Enabled:      true,
	}
}

func testRegionLocation(t *testing.T) *time.Location {
	t.Helper()
	loc, err := testRegion(t).Location()
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

func testPolicyHash() string {
	return "sha256:" + strings.Repeat("ab", 32)
}

func exampleInput(t *testing.T) BuildInput {
	t.Helper()
	loc := testRegionLocation(t)
	ifLast := money.MustParse("69.00", "CNY")
	return BuildInput{
		ContractID:    "ct_0199",
		Region:        testRegion(t),
		WalletID:      "w_8a3f",
		AgentID:       "ag_c3d2",
		AgentKeyFP:    "ed25519:ab12cd34",
		NodeClass:     "dgx-spark-128g",
		NodeTrust:     nodes.TrustPlatform,
		LocationClass: nodes.LocationSameCity,
		Network: Network{
			Mode:         "frp",
			TunnelRegion: "cn-gd",
			TLS:          "passthrough_sni",
		},
		PolicyRef:     "pol-ag_c3d2",
		PolicyVersion: 3,
		PolicyHash:    testPolicyHash(),
		ApprovedAt:    time.Date(2026, 12, 15, 21, 2, 11, 0, loc),
		Workload: Workload{
			Model:         "DeepSeek-V4.1-Flash",
			Quant:         "fp8",
			Engine:        "vllm",
			RecipeID:      "rc-12",
			EngineImage:   "vllm/vllm-openai",
			EngineVersion: "0.11.0",
			CtxIn:         300000,
			CtxOut:        32768,
			BenchmarkID:   "bm-2026-12-dgxspark-dsv41f-fp8",
		},
		Term: TermInput{
			Start:      time.Date(2026, 12, 18, 0, 0, 0, 0, loc),
			PeriodDays: 1,
			Renewal: RenewalInput{
				Mode:                           "auto",
				RenewPeriodDays:                1,
				MaxCostPerRenewal:              money.MustParse("80.00", "CNY"),
				IfLastPeriodActualCostPerDayLe: &ifLast,
				IfSLARolling7dGe:               "0.99",
				StopAfter:                      "2027-01-31",
				NoticeHoursBeforeExpiry:        24,
			},
		},
		Pricing: PricingInput{
			RatePerDayList:             money.MustParse("69.00", "CNY"),
			TOUEnabled:                 true,
			TOUScheduleRef:             "tou-cn-gd-2026",
			UsageEnabled:               true,
			UsagePriceRef:              "usage-cn-gd-2026-12",
			PrepayHold:                 money.MustParse("69.00", "CNY"),
			Proration:                  "per_hour",
			MinBillableHours:           1,
			RetentionRatePerDay:        money.MustParse("13.80", "CNY"),
			RetentionReleaseAfterHours: 48,
		},
	}
}

func mustObject(t *testing.T, v any) map[string]any {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Fatalf("expected JSON object, got %T (%v)", v, v)
	}
	return m
}

func decodeJSONNumbers(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	return out
}

func assertKeys(t *testing.T, path string, obj map[string]any, want ...string) {
	t.Helper()
	if len(obj) != len(want) {
		t.Fatalf("%s keys = %v, want %v", path, mapKeys(obj), want)
	}
	for _, k := range want {
		if _, ok := obj[k]; !ok {
			t.Fatalf("%s missing key %q (got %v)", path, k, mapKeys(obj))
		}
	}
}

func mapKeys(obj map[string]any) []string {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	return keys
}

func assertNumber(t *testing.T, path string, v any, want string) {
	t.Helper()
	num, ok := v.(json.Number)
	if !ok {
		t.Fatalf("%s = %T (%v), want JSON number %s", path, v, v, want)
	}
	if string(num) != want {
		t.Fatalf("%s = %s, want %s", path, num, want)
	}
}

func TestBuildMatchesDesignSchema(t *testing.T) {
	in := exampleInput(t)
	c, err := Build(in)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if c.SpecVersion != "lease-contract/1.3" {
		t.Fatalf("spec_version = %q", c.SpecVersion)
	}
	if c.Region != "cn-gd" || c.Currency != "CNY" {
		t.Fatalf("region/currency = %s/%s", c.Region, c.Currency)
	}
	if c.Signatures != nil {
		t.Fatal("unsigned contract must not carry signatures")
	}

	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	root := decodeJSONNumbers(t, raw)
	assertKeys(t, "contract", root,
		"contract_id", "spec_version", "region", "currency", "parties",
		"authorization", "node", "workload", "term", "pricing", "sla",
		"data_terms", "termination")

	if root["contract_id"] != "ct_0199" || root["spec_version"] != "lease-contract/1.3" ||
		root["region"] != "cn-gd" || root["currency"] != "CNY" {
		t.Fatalf("header fields = %v", root)
	}

	parties := mustObject(t, root["parties"])
	assertKeys(t, "parties", parties, "lessee", "lessor")
	lessee := mustObject(t, parties["lessee"])
	assertKeys(t, "parties.lessee", lessee, "wallet", "agent", "agent_key_fp")
	if lessee["wallet"] != "w_8a3f" || lessee["agent"] != "ag_c3d2" || lessee["agent_key_fp"] != "ed25519:ab12cd34" {
		t.Fatalf("lessee = %v", lessee)
	}
	lessor := mustObject(t, parties["lessor"])
	assertKeys(t, "parties.lessor", lessor, "platform", "node_class", "node_trust")
	if lessor["platform"] != "ql" || lessor["node_class"] != "dgx-spark-128g" || lessor["node_trust"] != "platform" {
		t.Fatalf("lessor = %v", lessor)
	}

	authz := mustObject(t, root["authorization"])
	assertKeys(t, "authorization", authz, "policy_ref", "policy_version", "policy_hash", "approved_by")
	if authz["policy_ref"] != "pol-ag_c3d2" || authz["policy_hash"] != testPolicyHash() {
		t.Fatalf("authorization = %v", authz)
	}
	assertNumber(t, "authorization.policy_version", authz["policy_version"], "3")
	if authz["approved_by"] != "human_token (passkey) 2026-12-15T21:02:11+08:00" {
		t.Fatalf("approved_by = %q", authz["approved_by"])
	}

	node := mustObject(t, root["node"])
	assertKeys(t, "node", node, "location_class", "sla_profile", "network", "tenancy")
	if node["location_class"] != "same_city" || node["sla_profile"] != "standard" || node["tenancy"] != "whole_node" {
		t.Fatalf("node = %v", node)
	}
	network := mustObject(t, node["network"])
	assertKeys(t, "node.network", network, "mode", "tunnel_region", "tls")
	if network["mode"] != "frp" || network["tunnel_region"] != "cn-gd" || network["tls"] != "passthrough_sni" {
		t.Fatalf("network = %v", network)
	}

	workload := mustObject(t, root["workload"])
	assertKeys(t, "workload", workload, "model", "quant", "engine", "recipe_id", "engine_image", "engine_version", "ctx_in", "ctx_out", "benchmark_id")
	if workload["model"] != "DeepSeek-V4.1-Flash" || workload["quant"] != "fp8" ||
		workload["engine"] != "vllm" || workload["recipe_id"] != "rc-12" ||
		workload["engine_image"] != "vllm/vllm-openai" || workload["engine_version"] != "0.11.0" ||
		workload["benchmark_id"] != "bm-2026-12-dgxspark-dsv41f-fp8" {
		t.Fatalf("workload = %v", workload)
	}
	assertNumber(t, "workload.ctx_in", workload["ctx_in"], "300000")
	assertNumber(t, "workload.ctx_out", workload["ctx_out"], "32768")

	term := mustObject(t, root["term"])
	assertKeys(t, "term", term, "start", "period_days", "renewal")
	if term["start"] != "2026-12-18T00:00:00+08:00" {
		t.Fatalf("term.start = %q", term["start"])
	}
	assertNumber(t, "term.period_days", term["period_days"], "1")
	renewal := mustObject(t, term["renewal"])
	assertKeys(t, "term.renewal", renewal, "mode", "renew_period_days", "max_cost_per_renewal",
		"if_last_period_actual_cost_per_day_le", "if_sla_rolling_7d_ge", "stop_after", "notice_hours_before_expiry")
	if renewal["mode"] != "auto" || renewal["stop_after"] != "2027-01-31" {
		t.Fatalf("renewal = %v", renewal)
	}
	assertNumber(t, "renewal.renew_period_days", renewal["renew_period_days"], "1")
	assertNumber(t, "renewal.max_cost_per_renewal", renewal["max_cost_per_renewal"], "80")
	assertNumber(t, "renewal.if_last_period_actual_cost_per_day_le", renewal["if_last_period_actual_cost_per_day_le"], "69")
	assertNumber(t, "renewal.if_sla_rolling_7d_ge", renewal["if_sla_rolling_7d_ge"], "0.99")
	assertNumber(t, "renewal.notice_hours_before_expiry", renewal["notice_hours_before_expiry"], "24")

	pricing := mustObject(t, root["pricing"])
	assertKeys(t, "pricing", pricing, "rental", "usage", "billing", "retention")
	rental := mustObject(t, pricing["rental"])
	assertKeys(t, "pricing.rental", rental, "rate_per_day_list", "time_of_use")
	assertNumber(t, "pricing.rental.rate_per_day_list", rental["rate_per_day_list"], "69")
	tou := mustObject(t, rental["time_of_use"])
	assertKeys(t, "pricing.rental.time_of_use", tou, "enabled", "schedule_ref")
	if tou["enabled"] != true || tou["schedule_ref"] != "tou-cn-gd-2026" {
		t.Fatalf("time_of_use = %v", tou)
	}
	usage := mustObject(t, pricing["usage"])
	assertKeys(t, "pricing.usage", usage, "enabled", "price_ref", "unit")
	if usage["enabled"] != true || usage["price_ref"] != "usage-cn-gd-2026-12" || usage["unit"] != "per_1M_tokens" {
		t.Fatalf("usage = %v", usage)
	}
	billing := mustObject(t, pricing["billing"])
	assertKeys(t, "pricing.billing", billing, "prepay_hold", "proration", "min_billable_hours", "downtime")
	assertNumber(t, "pricing.billing.prepay_hold", billing["prepay_hold"], "69")
	if billing["proration"] != "per_hour" {
		t.Fatalf("proration = %v", billing["proration"])
	}
	assertNumber(t, "pricing.billing.min_billable_hours", billing["min_billable_hours"], "1")
	if billing["downtime"] != "not_billed" {
		t.Fatalf("downtime = %v, want not_billed", billing["downtime"])
	}
	retention := mustObject(t, pricing["retention"])
	assertKeys(t, "pricing.retention", retention, "rate_per_day", "release_after_hours")
	// 13.80 CNY rendered as the JCS-canonical number 13.8 (no trailing zeros).
	assertNumber(t, "pricing.retention.rate_per_day", retention["rate_per_day"], "13.8")
	assertNumber(t, "pricing.retention.release_after_hours", retention["release_after_hours"], "48")

	sla := mustObject(t, root["sla"])
	assertKeys(t, "sla", sla, "uptime_target", "latency", "measurement", "maintenance",
		"site_outage", "credits", "endpoint_degradation_notice_min")
	assertNumber(t, "sla.uptime_target", sla["uptime_target"], "0.99")
	latency := mustObject(t, sla["latency"])
	assertKeys(t, "sla.latency", latency, "network_rtt_p95_ms", "measured_from")
	assertNumber(t, "sla.latency.network_rtt_p95_ms", latency["network_rtt_p95_ms"], "20")
	if latency["measured_from"] != "in-region probe" {
		t.Fatalf("measured_from = %v", latency["measured_from"])
	}
	measurement := mustObject(t, sla["measurement"])
	assertKeys(t, "sla.measurement", measurement, "platform_probe_interval_s", "client_probe")
	assertNumber(t, "sla.measurement.platform_probe_interval_s", measurement["platform_probe_interval_s"], "60")
	if measurement["client_probe"] != "optional" {
		t.Fatalf("client_probe = %v", measurement["client_probe"])
	}
	maintenance := mustObject(t, sla["maintenance"])
	assertKeys(t, "sla.maintenance", maintenance, "notice_hours", "window_local", "max_hours_per_month")
	assertNumber(t, "sla.maintenance.notice_hours", maintenance["notice_hours"], "72")
	if maintenance["window_local"] != "02:00-05:00" {
		t.Fatalf("window_local = %v", maintenance["window_local"])
	}
	assertNumber(t, "sla.maintenance.max_hours_per_month", maintenance["max_hours_per_month"], "4")
	outage := mustObject(t, sla["site_outage"])
	assertKeys(t, "sla.site_outage", outage, "migrate_offer_after_min", "same_region_only")
	assertNumber(t, "sla.site_outage.migrate_offer_after_min", outage["migrate_offer_after_min"], "60")
	if outage["same_region_only"] != true {
		t.Fatalf("same_region_only = %v", outage["same_region_only"])
	}
	assertNumber(t, "sla.endpoint_degradation_notice_min", sla["endpoint_degradation_notice_min"], "30")
	credits, ok := sla["credits"].([]any)
	if !ok || len(credits) != 3 {
		t.Fatalf("credits = %v", sla["credits"])
	}
	wantCredits := [][2]string{{"0.99", "0.1"}, {"0.98", "0.25"}, {"0.95", "0.5"}}
	for i, want := range wantCredits {
		tier := mustObject(t, credits[i])
		assertKeys(t, "sla.credits[]", tier, "below", "credit")
		assertNumber(t, "sla.credits[].below", tier["below"], want[0])
		assertNumber(t, "sla.credits[].credit", tier["credit"], want[1])
	}

	dataTerms := mustObject(t, root["data_terms"])
	assertKeys(t, "data_terms", dataTerms, "data_residency", "prompt_retention", "retention_enforcement", "data_class_allowed")
	residency := mustObject(t, dataTerms["data_residency"])
	assertKeys(t, "data_terms.data_residency", residency, "region", "jurisdiction", "cross_border_transfer")
	if residency["region"] != "cn-gd" || residency["jurisdiction"] != "CN" || residency["cross_border_transfer"] != false {
		t.Fatalf("data_residency = %v", residency)
	}
	if dataTerms["prompt_retention"] != "zero" || dataTerms["retention_enforcement"] != "platform_node_controls" {
		t.Fatalf("data_terms = %v", dataTerms)
	}
	classes, ok := dataTerms["data_class_allowed"].([]any)
	if !ok || len(classes) != 3 || classes[0] != "public" || classes[1] != "internal" || classes[2] != "confidential" {
		t.Fatalf("data_class_allowed = %v", dataTerms["data_class_allowed"])
	}

	termination := mustObject(t, root["termination"])
	assertKeys(t, "termination", termination, "by_lessee", "by_lessor")
	if termination["by_lessee"] != "anytime; unused prepay_hold refunded pro-rata (per hour, min 1 billable hour) within 24h" ||
		termination["by_lessor"] != ">=24h notice; full refund of unused period; emergency (security/legal) may be immediate with full refund" {
		t.Fatalf("termination = %v", termination)
	}
}

func TestBuildCommunityNodeDataTermsAndDefaults(t *testing.T) {
	in := exampleInput(t)
	in.NodeTrust = nodes.TrustCommunity
	in.LocationClass = nodes.LocationSameRegion
	in.Network = Network{Mode: "lan_direct"}
	in.Term.Renewal.IfLastPeriodActualCostPerDayLe = nil
	in.Term.Renewal.IfSLARolling7dGe = ""
	in.Term.Renewal.StopAfter = ""
	in.Term.Renewal.NoticeHoursBeforeExpiry = 0
	in.Pricing.Proration = ""
	in.Pricing.MinBillableHours = 0
	in.Pricing.TOUEnabled = false
	in.Pricing.TOUScheduleRef = ""
	in.Pricing.UsageEnabled = false
	in.Pricing.UsagePriceRef = ""

	c, err := Build(in)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if c.DataTerms.RetentionEnforcement != "owner_agreement" {
		t.Fatalf("retention_enforcement = %q", c.DataTerms.RetentionEnforcement)
	}
	if len(c.DataTerms.DataClassAllowed) != 2 || c.DataTerms.DataClassAllowed[0] != "public" || c.DataTerms.DataClassAllowed[1] != "internal" {
		t.Fatalf("data_class_allowed = %v", c.DataTerms.DataClassAllowed)
	}
	if c.Term.Renewal.NoticeHoursBeforeExpiry != 24 {
		t.Fatalf("notice_hours_before_expiry = %d", c.Term.Renewal.NoticeHoursBeforeExpiry)
	}
	if c.Pricing.Billing.Proration != "per_hour" || c.Pricing.Billing.MinBillableHours != 1 {
		t.Fatalf("billing defaults = %+v", c.Pricing.Billing)
	}
	if c.Node.SLAProfile != "standard" || c.Node.Network.Mode != "lan_direct" {
		t.Fatalf("node = %+v", c.Node)
	}
	if c.SLA.Latency.NetworkRTTP95Ms == nil || c.SLA.Latency.NetworkRTTP95Ms.String() != "50" {
		t.Fatalf("same_region latency = %v", c.SLA.Latency.NetworkRTTP95Ms)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	root := decodeJSONNumbers(t, raw)
	renewal := mustObject(t, mustObject(t, root["term"])["renewal"])
	assertKeys(t, "term.renewal", renewal, "mode", "renew_period_days", "max_cost_per_renewal", "notice_hours_before_expiry")
	pricing := mustObject(t, root["pricing"])
	rental := mustObject(t, pricing["rental"])
	assertKeys(t, "pricing.rental.time_of_use", mustObject(t, rental["time_of_use"]), "enabled")
	assertKeys(t, "pricing.usage", mustObject(t, pricing["usage"]), "enabled", "unit")
	network := mustObject(t, mustObject(t, root["node"])["network"])
	assertKeys(t, "node.network", network, "mode")
}

func TestDefaultSLALatencyTargets(t *testing.T) {
	cases := []struct {
		loc  nodes.LocationClass
		want string // "" means no latency SLA target
	}{
		{nodes.LocationOnPrem, "5"},
		{nodes.LocationSameCity, "20"},
		{nodes.LocationSameRegion, "50"},
		{nodes.LocationRemote, ""},
	}
	for _, tc := range cases {
		sla := DefaultSLA(tc.loc)
		if err := sla.Validate(); err != nil {
			t.Fatalf("%s: Validate: %v", tc.loc, err)
		}
		if tc.want == "" {
			if sla.Latency.NetworkRTTP95Ms != nil {
				t.Errorf("%s: expected no latency SLA, got %s", tc.loc, sla.Latency.NetworkRTTP95Ms.String())
			}
			continue
		}
		if sla.Latency.NetworkRTTP95Ms == nil || sla.Latency.NetworkRTTP95Ms.String() != tc.want {
			t.Errorf("%s: latency = %v, want %s", tc.loc, sla.Latency.NetworkRTTP95Ms, tc.want)
		}
	}
}

func TestBuildRejectsInvalidInputs(t *testing.T) {
	usd := money.MustParse("69.00", "USD")
	neg := money.MustParse("-1.00", "CNY")
	zero := money.MustParse("0.00", "CNY")
	hugeA := money.MustParse("12345678901234.567890", "CNY")
	hugeB := money.MustParse("12345678901234.567891", "CNY")
	cases := []struct {
		name   string
		mutate func(*BuildInput)
	}{
		{"empty contract id", func(in *BuildInput) { in.ContractID = "" }},
		{"bad contract id", func(in *BuildInput) { in.ContractID = "bad" }},
		{"invalid region", func(in *BuildInput) { in.Region.Timezone = "" }},
		{"missing wallet", func(in *BuildInput) { in.WalletID = "" }},
		{"missing agent", func(in *BuildInput) { in.AgentID = "" }},
		{"missing key fp", func(in *BuildInput) { in.AgentKeyFP = "" }},
		{"missing node class", func(in *BuildInput) { in.NodeClass = "" }},
		{"bad node trust", func(in *BuildInput) { in.NodeTrust = "bogus" }},
		{"bad location class", func(in *BuildInput) { in.LocationClass = "moon" }},
		{"frp wrong tunnel region", func(in *BuildInput) { in.Network.TunnelRegion = "us-east" }},
		{"frp missing tls", func(in *BuildInput) { in.Network.TLS = "" }},
		{"unknown network mode", func(in *BuildInput) { in.Network.Mode = "tailnet" }},
		{"lan direct with tunnel", func(in *BuildInput) {
			in.Network = Network{Mode: "lan_direct", TunnelRegion: "cn-gd", TLS: "passthrough_sni"}
		}},
		{"missing policy ref", func(in *BuildInput) { in.PolicyRef = "" }},
		{"zero policy version", func(in *BuildInput) { in.PolicyVersion = 0 }},
		{"bad policy hash", func(in *BuildInput) { in.PolicyHash = "sha256:xyz" }},
		{"zero approved at", func(in *BuildInput) { in.ApprovedAt = time.Time{} }},
		{"missing model", func(in *BuildInput) { in.Workload.Model = "" }},
		{"missing quant", func(in *BuildInput) { in.Workload.Quant = "" }},
		{"missing engine", func(in *BuildInput) { in.Workload.Engine = "" }},
		{"missing recipe", func(in *BuildInput) { in.Workload.RecipeID = "" }},
		{"missing engine image", func(in *BuildInput) { in.Workload.EngineImage = "" }},
		{"missing engine version", func(in *BuildInput) { in.Workload.EngineVersion = "" }},
		{"missing benchmark", func(in *BuildInput) { in.Workload.BenchmarkID = "" }},
		{"zero ctx in", func(in *BuildInput) { in.Workload.CtxIn = 0 }},
		{"zero ctx out", func(in *BuildInput) { in.Workload.CtxOut = 0 }},
		{"zero term start", func(in *BuildInput) { in.Term.Start = time.Time{} }},
		{"zero period days", func(in *BuildInput) { in.Term.PeriodDays = 0 }},
		{"bad renewal mode", func(in *BuildInput) { in.Term.Renewal.Mode = "sometimes" }},
		{"zero renew period", func(in *BuildInput) { in.Term.Renewal.RenewPeriodDays = 0 }},
		{"negative max cost", func(in *BuildInput) { in.Term.Renewal.MaxCostPerRenewal = neg }},
		{"max cost wrong currency", func(in *BuildInput) { in.Term.Renewal.MaxCostPerRenewal = usd }},
		{"max cost not JCS representable", func(in *BuildInput) { in.Term.Renewal.MaxCostPerRenewal = hugeA }},
		{"if last wrong currency", func(in *BuildInput) { in.Term.Renewal.IfLastPeriodActualCostPerDayLe = &usd }},
		{"if last not JCS representable", func(in *BuildInput) { in.Term.Renewal.IfLastPeriodActualCostPerDayLe = &hugeB }},
		{"if sla out of range", func(in *BuildInput) { in.Term.Renewal.IfSLARolling7dGe = "1.5" }},
		{"if sla not decimal", func(in *BuildInput) { in.Term.Renewal.IfSLARolling7dGe = "high" }},
		{"bad stop after", func(in *BuildInput) { in.Term.Renewal.StopAfter = "31-01-2027" }},
		{"negative notice hours", func(in *BuildInput) { in.Term.Renewal.NoticeHoursBeforeExpiry = -1 }},
		{"zero list rate", func(in *BuildInput) { in.Pricing.RatePerDayList = zero }},
		{"list rate wrong currency", func(in *BuildInput) { in.Pricing.RatePerDayList = usd }},
		{"list rate not JCS representable", func(in *BuildInput) { in.Pricing.RatePerDayList = hugeA }},
		{"tou missing ref", func(in *BuildInput) { in.Pricing.TOUScheduleRef = "" }},
		{"usage missing ref", func(in *BuildInput) { in.Pricing.UsagePriceRef = "" }},
		{"negative prepay", func(in *BuildInput) { in.Pricing.PrepayHold = neg }},
		{"prepay wrong currency", func(in *BuildInput) { in.Pricing.PrepayHold = usd }},
		{"prepay not JCS representable", func(in *BuildInput) { in.Pricing.PrepayHold = hugeB }},
		{"bad proration", func(in *BuildInput) { in.Pricing.Proration = "per_second" }},
		{"negative min billable", func(in *BuildInput) { in.Pricing.MinBillableHours = -1 }},
		{"zero retention rate", func(in *BuildInput) { in.Pricing.RetentionRatePerDay = zero }},
		{"negative retention rate", func(in *BuildInput) { in.Pricing.RetentionRatePerDay = neg }},
		{"retention rate wrong currency", func(in *BuildInput) { in.Pricing.RetentionRatePerDay = usd }},
		{"zero retention release hours", func(in *BuildInput) { in.Pricing.RetentionReleaseAfterHours = 0 }},
		{"negative retention release hours", func(in *BuildInput) { in.Pricing.RetentionReleaseAfterHours = -1 }},
		{"invalid sla override", func(in *BuildInput) {
			sla := DefaultSLA(nodes.LocationSameCity)
			bad, _ := DecimalFromString("1.2")
			sla.UptimeTarget = bad
			in.SLA = &sla
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := exampleInput(t)
			tc.mutate(&in)
			if _, err := Build(in); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("Build error = %v, want ErrInvalidContract", err)
			}
		})
	}
}

func TestValidateRejectsTamperedBody(t *testing.T) {
	base, err := Build(exampleInput(t))
	if err != nil {
		t.Fatal(err)
	}
	badHash := "sha256:" + strings.Repeat("zz", 32)
	badPolicy := "not-a-date"
	badSLA := "owner_agreement"
	cases := []struct {
		name   string
		mutate func(*Contract)
	}{
		{"empty contract id", func(c *Contract) { c.ContractID = "" }},
		{"bad spec version", func(c *Contract) { c.SpecVersion = "lease-contract/2.0" }},
		{"1.2 missing downtime", func(c *Contract) { c.Pricing.Billing.Downtime = "" }},
		{"1.2 unknown downtime", func(c *Contract) { c.Pricing.Billing.Downtime = "billed" }},
		{"1.1 with downtime term", func(c *Contract) { c.SpecVersion = SpecVersionV11 }},
		{"1.2 missing engine version", func(c *Contract) { c.Workload.EngineVersion = "" }},
		{"1.2 missing engine image", func(c *Contract) { c.Workload.EngineImage = "" }},
		{"1.1 with engine terms", func(c *Contract) {
			c.SpecVersion = SpecVersionV11
			c.Pricing.Billing.Downtime = ""
		}},
		{"bad region", func(c *Contract) { c.Region = "BAD" }},
		{"bad currency", func(c *Contract) { c.Currency = "usd" }},
		{"bad policy hash", func(c *Contract) { c.Authorization.PolicyHash = badHash }},
		{"bad approved_by", func(c *Contract) { c.Authorization.ApprovedBy = badPolicy }},
		{"bad start", func(c *Contract) { c.Term.Start = "tomorrow" }},
		{"bad renewal stop", func(c *Contract) { c.Term.Renewal.StopAfter = "2027/01/31" }},
		{"bad tou enabled ref", func(c *Contract) { c.Pricing.Rental.TimeOfUse.ScheduleRef = "" }},
		{"bad usage unit", func(c *Contract) { c.Pricing.Usage.Unit = "per_token" }},
		{"bad tenancy", func(c *Contract) { c.Node.Tenancy = "shared" }},
		{"bad sla profile", func(c *Contract) { c.Node.SLAProfile = "" }},
		{"bad sla target", func(c *Contract) {
			v, _ := DecimalFromString("0")
			c.SLA.UptimeTarget = v
		}},
		{"unsorted credits", func(c *Contract) { c.SLA.Credits[0], c.SLA.Credits[1] = c.SLA.Credits[1], c.SLA.Credits[0] }},
		{"bad credit ratio", func(c *Contract) {
			v, _ := DecimalFromString("1.5")
			c.SLA.Credits[0].Credit = v
		}},
		{"bad measurement interval", func(c *Contract) { c.SLA.Measurement.PlatformProbeIntervalS = 0 }},
		{"bad maintenance window", func(c *Contract) { c.SLA.Maintenance.WindowLocal = "" }},
		{"bad outage minutes", func(c *Contract) { c.SLA.SiteOutage.MigrateOfferAfterMin = 0 }},
		{"data residency wrong region", func(c *Contract) { c.DataTerms.DataResidency.Region = "us-east" }},
		{"data residency cross border", func(c *Contract) { c.DataTerms.DataResidency.CrossBorderTransfer = true }},
		{"bad prompt retention", func(c *Contract) { c.DataTerms.PromptRetention = "" }},
		{"bad retention enforcement", func(c *Contract) { c.DataTerms.RetentionEnforcement = badSLA }},
		{"bad data class", func(c *Contract) { c.DataTerms.DataClassAllowed = []string{"secret"} }},
		{"community confidential", func(c *Contract) {
			c.Parties.Lessor.NodeTrust = "community"
			c.DataTerms.RetentionEnforcement = "owner_agreement"
		}},
		{"empty termination", func(c *Contract) { c.Termination.ByLessee = "" }},
		{"bad signature alg", func(c *Contract) {
			c.Signatures = &Signatures{
				LesseeAgent: Signature{Alg: "rsa", Sig: base64.RawURLEncoding.EncodeToString(make([]byte, 64)), Ts: "2026-12-18T00:00:00Z"},
				Lessor:      Signature{Alg: "ed25519", Sig: base64.RawURLEncoding.EncodeToString(make([]byte, 64)), Ts: "2026-12-18T00:00:00Z"},
			}
		}},
		{"bad signature length", func(c *Contract) {
			c.Signatures = &Signatures{
				LesseeAgent: Signature{Alg: "ed25519", Sig: base64.RawURLEncoding.EncodeToString([]byte("short")), Ts: "2026-12-18T00:00:00Z"},
				Lessor:      Signature{Alg: "ed25519", Sig: base64.RawURLEncoding.EncodeToString(make([]byte, 64)), Ts: "2026-12-18T00:00:00Z"},
			}
		}},
		{"bad signature ts", func(c *Contract) {
			c.Signatures = &Signatures{
				LesseeAgent: Signature{Alg: "ed25519", Sig: base64.RawURLEncoding.EncodeToString(make([]byte, 64)), Ts: "not-a-time"},
				Lessor:      Signature{Alg: "ed25519", Sig: base64.RawURLEncoding.EncodeToString(make([]byte, 64)), Ts: "2026-12-18T00:00:00Z"},
			}
		}},
		{"bad ledger seq", func(c *Contract) {
			c.Signatures = &Signatures{
				LesseeAgent: Signature{Alg: "ed25519", Sig: base64.RawURLEncoding.EncodeToString(make([]byte, 64)), Ts: "2026-12-18T00:00:00Z"},
				Lessor:      Signature{Alg: "ed25519", Sig: base64.RawURLEncoding.EncodeToString(make([]byte, 64)), Ts: "2026-12-18T00:00:00Z"},
				Ledger:      &LedgerSignature{Hash: testPolicyHash(), Seq: 0},
			}
		}},
		{"bad ledger hash", func(c *Contract) {
			c.Signatures = &Signatures{
				LesseeAgent: Signature{Alg: "ed25519", Sig: base64.RawURLEncoding.EncodeToString(make([]byte, 64)), Ts: "2026-12-18T00:00:00Z"},
				Lessor:      Signature{Alg: "ed25519", Sig: base64.RawURLEncoding.EncodeToString(make([]byte, 64)), Ts: "2026-12-18T00:00:00Z"},
				Ledger:      &LedgerSignature{Hash: "sha256:bad", Seq: 1},
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			if tc.name == "community confidential" {
				c.DataTerms.DataClassAllowed = []string{"public", "internal", "confidential"}
			}
			if c.SLA.Credits != nil {
				credits := append([]CreditTier(nil), c.SLA.Credits...)
				c.SLA.Credits = credits
			}
			tc.mutate(&c)
			if err := c.Validate(); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("Validate error = %v, want ErrInvalidContract", err)
			}
		})
	}
}

// TestContractSpecVersionsAndStoredV11Fixture covers the v1.2/v1.3
// triple-version rule (DESIGN.md §4.1): new builds are lease-contract/1.3
// with the signed pricing.billing.downtime term (the B3-05 slot term
// term.period_hours is omitempty, so a day-based 1.3 body is byte-identical
// to a 1.2 body except for spec_version — pinned in
// TestShortSlotContractSpec13), while stored 1.1 bodies (no downtime field)
// keep their signed meaning — same canonical bytes, same hash, validate and
// verify unchanged.
func TestContractSpecVersionsAndStoredV11Fixture(t *testing.T) {
	c12, err := Build(exampleInput(t))
	if err != nil {
		t.Fatal(err)
	}
	if c12.SpecVersion != SpecVersion {
		t.Fatalf("new build spec_version = %q, want %q", c12.SpecVersion, SpecVersion)
	}
	if c12.SpecVersion != "lease-contract/1.3" || SpecVersionV11 != "lease-contract/1.1" ||
		SpecVersionV12 != "lease-contract/1.2" {
		t.Fatalf("spec version constants = %q / %q / %q", SpecVersion, SpecVersionV12, SpecVersionV11)
	}
	if c12.Pricing.Billing.Downtime != "not_billed" {
		t.Fatalf("new build downtime = %q, want not_billed", c12.Pricing.Billing.Downtime)
	}
	// v1.2 C-1: every new build carries the signed pricing.retention term.
	if c12.Pricing.Retention == nil ||
		c12.Pricing.Retention.RatePerDay.String() != "13.8" ||
		c12.Pricing.Retention.ReleaseAfterHours != 48 {
		t.Fatalf("new build retention = %+v, want rate 13.80 CNY / 48h", c12.Pricing.Retention)
	}
	if c12.Signatures != nil {
		t.Fatal("unsigned contract must not carry signatures")
	}

	// A stored 1.1 body is exactly the 1.2 body without the 1.2 terms: no
	// "downtime" key, no pricing.retention object, no workload
	// engine_image/engine_version keys, and spec_version 1.1. This pins the
	// canonical bytes (and therefore the hash) of 1.1 contracts built before
	// v1.2.
	c11 := c12
	c11.SpecVersion = SpecVersionV11
	c11.Pricing.Billing.Downtime = ""
	c11.Pricing.Retention = nil
	c11.Workload.EngineVersion = ""
	c11.Workload.EngineImage = ""
	if err := c11.Validate(); err != nil {
		t.Fatalf("1.1 Validate: %v", err)
	}
	raw11, err := json.Marshal(c11)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw11, []byte(`"downtime"`)) {
		t.Fatalf("1.1 body must not emit the 1.2 downtime field: %s", raw11)
	}
	if bytes.Contains(raw11, []byte(`"retention"`)) {
		t.Fatalf("1.1 body must not emit the 1.2 pricing.retention term: %s", raw11)
	}
	if bytes.Contains(raw11, []byte(`"engine_version"`)) || bytes.Contains(raw11, []byte(`"engine_image"`)) {
		t.Fatalf("1.1 body must not emit the 1.2 workload engine fields: %s", raw11)
	}
	raw12, err := json.Marshal(c12)
	if err != nil {
		t.Fatal(err)
	}
	want11 := bytes.Replace(raw12, []byte(`,"downtime":"not_billed"`), nil, 1)
	want11 = bytes.Replace(want11, []byte(`,"retention":{"rate_per_day":13.8,"release_after_hours":48}`), nil, 1)
	want11 = bytes.Replace(want11, []byte(`,"engine_image":"vllm/vllm-openai","engine_version":"0.11.0"`), nil, 1)
	want11 = bytes.Replace(want11, []byte(`"spec_version":"lease-contract/1.3"`), []byte(`"spec_version":"lease-contract/1.1"`), 1)
	if !bytes.Equal(raw11, want11) {
		t.Fatalf("1.1 body changed shape vs pre-v1.2 1.1 body:\n got  %s\n want %s", raw11, want11)
	}

	// A stored 1.1 contract round-trips through JSON and still validates,
	// hashes and verifies with the signatures attached to it.
	lesseePub, lesseePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 18, 1, 2, 3, 0, time.UTC)
	if err := SignAsLessee(&c11, lesseePriv, ts); err != nil {
		t.Fatal(err)
	}
	if err := SignAsLessor(context.Background(), &c11, platform, ts); err != nil {
		t.Fatal(err)
	}
	var stored Contract
	storedRaw, err := json.Marshal(c11)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(storedRaw, &stored); err != nil {
		t.Fatalf("unmarshal stored 1.1: %v", err)
	}
	if err := stored.Validate(); err != nil {
		t.Fatalf("stored 1.1 Validate: %v", err)
	}
	if err := VerifyContract(stored, lesseePub, platform.pub); err != nil {
		t.Fatalf("stored 1.1 VerifyContract: %v", err)
	}

	// 1.2 signs and verifies the same way; the two versions hash differently.
	if err := SignAsLessee(&c12, lesseePriv, ts); err != nil {
		t.Fatal(err)
	}
	if err := SignAsLessor(context.Background(), &c12, platform, ts); err != nil {
		t.Fatal(err)
	}
	if err := VerifyContract(c12, lesseePub, platform.pub); err != nil {
		t.Fatalf("1.2 VerifyContract: %v", err)
	}
	h11, err := Hash(c11)
	if err != nil {
		t.Fatal(err)
	}
	h12, err := Hash(c12)
	if err != nil {
		t.Fatal(err)
	}
	if h11 == h12 {
		t.Fatal("1.1 and 1.2 bodies produced the same hash")
	}

	// The signed 1.1 body must reject a silent upgrade to 1.2 (the 1.2 body
	// requires the downtime term) and a 1.2 body must reject a stripped
	// downtime term.
	upgraded := c11
	upgraded.SpecVersion = SpecVersion
	if err := VerifyContract(upgraded, lesseePub, platform.pub); err == nil {
		t.Fatal("1.1 signatures verified against a stripped 1.2 body")
	} else if !errors.Is(err, ErrInvalidContract) && !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("upgraded 1.1 verify = %v, want contract/signature rejection", err)
	}
	if err := upgraded.Validate(); err == nil {
		t.Fatal("1.2 body without downtime passed Validate")
	}
	stripped := c12
	stripped.Pricing.Billing.Downtime = ""
	if err := VerifyContract(stripped, lesseePub, platform.pub); err == nil {
		t.Fatal("1.2 signatures verified against a body with stripped downtime")
	}
	if err := stripped.Validate(); err == nil {
		t.Fatal("1.2 body with empty downtime passed Validate")
	}
	wrongValue := c12
	wrongValue.Pricing.Billing.Downtime = "billed"
	if err := wrongValue.Validate(); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("1.2 downtime=billed Validate = %v, want ErrInvalidContract", err)
	}
	v11WithTerm := c11
	v11WithTerm.Pricing.Billing.Downtime = "not_billed"
	if err := v11WithTerm.Validate(); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("1.1 with downtime Validate = %v, want ErrInvalidContract", err)
	}

	// The same dual-version rule covers the C-4 engine terms: a signed 1.2
	// body with a stripped engine_version fails verification, a 1.2 body
	// without it fails Validate, and a 1.1 body carrying the engine terms is
	// rejected.
	strippedEngine := c12
	strippedEngine.Workload.EngineVersion = ""
	if err := VerifyContract(strippedEngine, lesseePub, platform.pub); err == nil {
		t.Fatal("1.2 signatures verified against a body with stripped engine_version")
	}
	if err := strippedEngine.Validate(); err == nil {
		t.Fatal("1.2 body with empty engine_version passed Validate")
	}
	v11WithEngine := c11
	v11WithEngine.Workload.EngineVersion = "0.11.0"
	if err := v11WithEngine.Validate(); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("1.1 with engine_version Validate = %v, want ErrInvalidContract", err)
	}

	// The same dual-version rule covers the C-1 retention term: a signed 1.2
	// body with a stripped pricing.retention fails verification, a 1.2 body
	// without it (or with an invalid value) fails Validate, and a 1.1 body
	// carrying the term is rejected.
	strippedRetention := c12
	strippedRetention.Pricing.Retention = nil
	if err := VerifyContract(strippedRetention, lesseePub, platform.pub); err == nil {
		t.Fatal("1.2 signatures verified against a body with stripped retention")
	}
	if err := strippedRetention.Validate(); err == nil {
		t.Fatal("1.2 body without pricing.retention passed Validate")
	}
	v11WithRetention := c11
	v11WithRetention.Pricing.Retention = c12.Pricing.Retention
	if err := v11WithRetention.Validate(); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("1.1 with pricing.retention Validate = %v, want ErrInvalidContract", err)
	}
	zeroHours := c12
	zeroHours.Pricing.Retention = &Retention{RatePerDay: c12.Pricing.Retention.RatePerDay, ReleaseAfterHours: 0}
	if err := zeroHours.Validate(); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("1.2 retention release_after_hours=0 Validate = %v, want ErrInvalidContract", err)
	}
	zeroRate := c12
	zeroRate.Pricing.Retention = &Retention{RatePerDay: MustDecimal("0"), ReleaseAfterHours: 48}
	if err := zeroRate.Validate(); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("1.2 retention rate_per_day=0 Validate = %v, want ErrInvalidContract", err)
	}

	// Building a 1.2 contract without the retention terms fails closed.
	noRetentionInput := exampleInput(t)
	noRetentionInput.Pricing.RetentionRatePerDay = money.Amount{}
	noRetentionInput.Pricing.RetentionReleaseAfterHours = 0
	if _, err := Build(noRetentionInput); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("Build without retention input err = %v, want ErrInvalidContract", err)
	}
}

func TestHashUsesJCSAndIgnoresSignatures(t *testing.T) {
	c, err := Build(exampleInput(t))
	if err != nil {
		t.Fatal(err)
	}
	h1, err := Hash(c)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	body, err := CanonicalBody(c)
	if err != nil {
		t.Fatalf("CanonicalBody: %v", err)
	}
	want := sha256.Sum256(body)
	if h1 != want {
		t.Fatalf("Hash = %x, want sha256(canonical body) = %x", h1, want)
	}
	if bytes.Contains(body, []byte(`"signatures"`)) {
		t.Fatal("canonical body must not contain signatures")
	}
	hashString, err := HashString(c)
	if err != nil {
		t.Fatal(err)
	}
	if hashString != "sha256:"+hex.EncodeToString(h1[:]) {
		t.Fatalf("HashString = %q", hashString)
	}

	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	// Reorder object keys through a map: Go's map encoder emits a different key
	// order than the struct encoder, but JCS canonicalization must normalize it.
	var reordered map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&reordered); err != nil {
		t.Fatal(err)
	}
	reorderedRaw, err := json.Marshal(reordered)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(raw, reorderedRaw) {
		t.Fatal("test setup: reordered JSON unexpectedly identical to struct JSON")
	}
	reorderedHash, err := canonjson.Hash(reorderedRaw)
	if err != nil {
		t.Fatal(err)
	}
	if reorderedHash != h1 {
		t.Fatalf("reordered JSON hash = %x, want %x", reorderedHash, h1)
	}

	lesseePub, lesseePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := NewFileSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 18, 1, 2, 3, 0, time.UTC)
	if err := SignAsLessee(&c, lesseePriv, ts); err != nil {
		t.Fatal(err)
	}
	if err := SignAsLessor(context.Background(), &c, platform, ts); err != nil {
		t.Fatal(err)
	}
	h2, err := Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	if h2 != h1 {
		t.Fatalf("hash changed after attaching signatures: %x vs %x", h2, h1)
	}
	if err := VerifyContract(c, lesseePub, platform.pub); err != nil {
		t.Fatalf("VerifyContract: %v", err)
	}

	changed := c
	changed.Term.PeriodDays = 2
	h3, err := Hash(changed)
	if err != nil {
		t.Fatal(err)
	}
	if h3 == h1 {
		t.Fatal("semantic change did not change contract hash")
	}
	changed = c
	changed.Pricing.Rental.RatePerDayList = MustDecimal("70.00")
	h4, err := Hash(changed)
	if err != nil {
		t.Fatal(err)
	}
	if h4 == h1 {
		t.Fatal("rate change did not change contract hash")
	}
}

func TestSignAndVerifyContract(t *testing.T) {
	c, err := Build(exampleInput(t))
	if err != nil {
		t.Fatal(err)
	}
	lesseePub, lesseePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 18, 1, 2, 3, 0, time.UTC)

	if err := VerifyContract(c, lesseePub, platform.pub); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("VerifyContract on unsigned = %v, want ErrSignatureInvalid", err)
	}
	if err := SignAsLessee(&c, lesseePriv, ts); err != nil {
		t.Fatalf("SignAsLessee: %v", err)
	}
	if err := SignAsLessor(context.Background(), &c, platform, ts); err != nil {
		t.Fatalf("SignAsLessor: %v", err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate signed: %v", err)
	}
	if err := VerifyLessee(c, lesseePub); err != nil {
		t.Fatalf("VerifyLessee: %v", err)
	}
	if err := VerifyLessor(c, platform.pub); err != nil {
		t.Fatalf("VerifyLessor: %v", err)
	}
	if err := VerifyContract(c, lesseePub, platform.pub); err != nil {
		t.Fatalf("VerifyContract: %v", err)
	}
	h, err := Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(lesseePub, h, c.Signatures.LesseeAgent); err != nil {
		t.Fatalf("VerifySignature lessee: %v", err)
	}

	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	root := decodeJSONNumbers(t, raw)
	sigs := mustObject(t, root["signatures"])
	assertKeys(t, "signatures", sigs, "lessee_agent", "lessor")
	for _, name := range []string{"lessee_agent", "lessor"} {
		sig := mustObject(t, sigs[name])
		assertKeys(t, "signatures."+name, sig, "alg", "sig", "ts")
		if sig["alg"] != "ed25519" || sig["ts"] != "2026-12-18T01:02:03Z" {
			t.Fatalf("signature %s = %v", name, sig)
		}
		sigBytes, err := base64.RawURLEncoding.DecodeString(sig["sig"].(string))
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			t.Fatalf("signature %s sig encoding invalid: %v len=%d", name, err, len(sigBytes))
		}
	}

	var ledgerHash [32]byte
	for i := range ledgerHash {
		ledgerHash[i] = byte(i + 1)
	}
	if err := AttachLedger(&c, ledgerHash, 417); err != nil {
		t.Fatalf("AttachLedger: %v", err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate with ledger: %v", err)
	}
	raw, err = json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	root = decodeJSONNumbers(t, raw)
	ledger := mustObject(t, mustObject(t, root["signatures"])["ledger"])
	assertKeys(t, "signatures.ledger", ledger, "hash", "seq")
	if ledger["hash"] != "sha256:"+hex.EncodeToString(ledgerHash[:]) {
		t.Fatalf("ledger hash = %v", ledger["hash"])
	}
	assertNumber(t, "signatures.ledger.seq", ledger["seq"], "417")
	h2, err := Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	if h2 != h {
		t.Fatal("attaching ledger reference changed contract hash")
	}
	if err := VerifyContract(c, lesseePub, platform.pub); err != nil {
		t.Fatalf("VerifyContract with ledger: %v", err)
	}

	// Round-trip through JSON must preserve validation, hash and signatures.
	var roundTripped Contract
	if err := json.Unmarshal(raw, &roundTripped); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := roundTripped.Validate(); err != nil {
		t.Fatalf("round-tripped Validate: %v", err)
	}
	h3, err := Hash(roundTripped)
	if err != nil {
		t.Fatal(err)
	}
	if h3 != h {
		t.Fatal("round-trip changed contract hash")
	}
	if err := VerifyContract(roundTripped, lesseePub, platform.pub); err != nil {
		t.Fatalf("round-tripped VerifyContract: %v", err)
	}

	t.Run("wrong lessee key", func(t *testing.T) {
		if err := VerifyLessee(c, otherPub); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("error = %v, want ErrSignatureInvalid", err)
		}
	})
	t.Run("wrong lessor key", func(t *testing.T) {
		if err := VerifyLessor(c, otherPub); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("error = %v, want ErrSignatureInvalid", err)
		}
	})
	t.Run("tampered body", func(t *testing.T) {
		tampered := c
		tampered.Term.PeriodDays = 30
		if err := VerifyContract(tampered, lesseePub, platform.pub); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("error = %v, want ErrSignatureInvalid", err)
		}
	})
	t.Run("tampered lessee sig", func(t *testing.T) {
		tampered := c
		sigs := *c.Signatures
		rawSig, _ := base64.RawURLEncoding.DecodeString(sigs.LesseeAgent.Sig)
		rawSig[0] ^= 0xff
		sigs.LesseeAgent.Sig = base64.RawURLEncoding.EncodeToString(rawSig)
		tampered.Signatures = &sigs
		if err := VerifyLessee(tampered, lesseePub); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("error = %v, want ErrSignatureInvalid", err)
		}
	})
	t.Run("tampered lessor sig", func(t *testing.T) {
		tampered := c
		sigs := *c.Signatures
		rawSig, _ := base64.RawURLEncoding.DecodeString(sigs.Lessor.Sig)
		rawSig[0] ^= 0xff
		sigs.Lessor.Sig = base64.RawURLEncoding.EncodeToString(rawSig)
		tampered.Signatures = &sigs
		if err := VerifyLessor(tampered, platform.pub); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("error = %v, want ErrSignatureInvalid", err)
		}
	})
	t.Run("bad alg", func(t *testing.T) {
		sig := c.Signatures.LesseeAgent
		sig.Alg = "rsa"
		if err := VerifySignature(lesseePub, h, sig); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("error = %v, want ErrSignatureInvalid", err)
		}
	})
	t.Run("bad ts", func(t *testing.T) {
		sig := c.Signatures.LesseeAgent
		sig.Ts = "yesterday"
		if err := VerifySignature(lesseePub, h, sig); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("error = %v, want ErrSignatureInvalid", err)
		}
	})
	t.Run("bad base64", func(t *testing.T) {
		sig := c.Signatures.LesseeAgent
		sig.Sig = "not base64!"
		if err := VerifySignature(lesseePub, h, sig); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("error = %v, want ErrSignatureInvalid", err)
		}
	})
	t.Run("bad sig length", func(t *testing.T) {
		sig := c.Signatures.LesseeAgent
		sig.Sig = base64.RawURLEncoding.EncodeToString([]byte("short"))
		if err := VerifySignature(lesseePub, h, sig); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("error = %v, want ErrSignatureInvalid", err)
		}
	})
	t.Run("bad pubkey", func(t *testing.T) {
		if err := VerifySignature([]byte("short"), h, c.Signatures.LesseeAgent); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("error = %v, want ErrSignatureInvalid", err)
		}
	})
	t.Run("nil signatures", func(t *testing.T) {
		unsigned, err := Build(exampleInput(t))
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyLessee(unsigned, lesseePub); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("error = %v, want ErrSignatureInvalid", err)
		}
		if err := VerifyLessor(unsigned, platform.pub); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("error = %v, want ErrSignatureInvalid", err)
		}
	})
	t.Run("sign invalid key", func(t *testing.T) {
		unsigned, err := Build(exampleInput(t))
		if err != nil {
			t.Fatal(err)
		}
		if err := SignAsLessee(&unsigned, ed25519.PrivateKey([]byte("short")), ts); !errors.Is(err, ErrInvalidKey) {
			t.Fatalf("error = %v, want ErrInvalidKey", err)
		}
		if err := SignAsLessee(&unsigned, lesseePriv, time.Time{}); !errors.Is(err, ErrInvalidContract) {
			t.Fatalf("error = %v, want ErrInvalidContract", err)
		}
		if err := SignAsLessor(context.Background(), &unsigned, nil, ts); !errors.Is(err, ErrInvalidContract) {
			t.Fatalf("error = %v, want ErrInvalidContract", err)
		}
	})
	t.Run("signer failure propagates", func(t *testing.T) {
		unsigned, err := Build(exampleInput(t))
		if err != nil {
			t.Fatal(err)
		}
		boom := errors.New("kms unavailable")
		err = SignAsLessor(context.Background(), &unsigned, failingSigner{err: boom}, ts)
		if !errors.Is(err, boom) {
			t.Fatalf("error = %v, want %v", err, boom)
		}
		if unsigned.Signatures != nil {
			t.Fatal("failed signing must not attach partial signatures")
		}
	})
	t.Run("signer wrong output length", func(t *testing.T) {
		unsigned, err := Build(exampleInput(t))
		if err != nil {
			t.Fatal(err)
		}
		err = SignAsLessor(context.Background(), &unsigned, shortSigner{}, ts)
		if !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("error = %v, want ErrSignatureInvalid", err)
		}
		if unsigned.Signatures != nil {
			t.Fatal("invalid signer output must not attach partial signatures")
		}
	})
	t.Run("attach ledger requires signatures", func(t *testing.T) {
		unsigned, err := Build(exampleInput(t))
		if err != nil {
			t.Fatal(err)
		}
		if err := AttachLedger(&unsigned, ledgerHash, 1); !errors.Is(err, ErrInvalidContract) {
			t.Fatalf("error = %v, want ErrInvalidContract", err)
		}
		if err := AttachLedger(&c, ledgerHash, 0); !errors.Is(err, ErrInvalidContract) {
			t.Fatalf("error = %v, want ErrInvalidContract", err)
		}
	})
}

type failingSigner struct{ err error }

func (f failingSigner) PublicKey(context.Context) (ed25519.PublicKey, error) {
	return nil, f.err
}

func (f failingSigner) Sign(context.Context, []byte) ([]byte, error) {
	return nil, f.err
}

type shortSigner struct{}

func (shortSigner) PublicKey(context.Context) (ed25519.PublicKey, error) {
	return make(ed25519.PublicKey, ed25519.PublicKeySize), nil
}

func (shortSigner) Sign(context.Context, []byte) ([]byte, error) {
	return []byte("short"), nil
}

func TestDecimalJSON(t *testing.T) {
	d, err := DecimalFromString("69.00")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "69" {
		t.Fatalf("marshal = %s", raw)
	}
	var back Decimal
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !back.Equal(d) {
		t.Fatalf("round trip = %s, want %s", back.String(), d.String())
	}
	for _, bad := range []string{`"69"`, `true`, `null`, `1e999999999999999999999999`, `NaN`} {
		var x Decimal
		if err := json.Unmarshal([]byte(bad), &x); err == nil {
			t.Errorf("json.Unmarshal(%s) succeeded, want error", bad)
		}
	}
	if _, err := DecimalFromString("abc"); err == nil {
		t.Fatal("DecimalFromString(abc) succeeded")
	}
	amt := money.MustParse("69.00", "CNY")
	gotAmt, err := DecimalFromAmount(amt)
	if err != nil {
		t.Fatalf("DecimalFromAmount: %v", err)
	}
	if gotAmt.String() != "69" {
		t.Fatalf("DecimalFromAmount = %q", gotAmt.String())
	}
	if _, err := DecimalFromAmount(money.MustParse("12345678901234.567890", "CNY")); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("DecimalFromAmount high-precision error = %v, want ErrInvalidContract", err)
	}
}

func TestDecimalBoundsAndJCSRepresentability(t *testing.T) {
	for _, ok := range []string{"0", "0.000001", "99999999999999", "99999999999999.000000", "-99999999999999", "-0.000001"} {
		if _, err := DecimalFromString(ok); err != nil {
			t.Errorf("DecimalFromString(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"100000000000000", "0.1234567", "12345678901234.567890", "-99999999999999.999999", "1e3", "+1", "01"} {
		if _, err := DecimalFromString(bad); !errors.Is(err, ErrInvalidContract) {
			t.Errorf("DecimalFromString(%q) error = %v, want ErrInvalidContract", bad, err)
		}
	}
}
