package tokencontract

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/money"
)

func validInput() BuildInput {
	return BuildInput{
		ContractID: "ct_test01",
		Region:     "cn-gd",
		Parties: Parties{
			Wallet:     "w_8a3f",
			Agent:      "ag_c3d2",
			AgentKeyFP: "ed25519:ab12",
			Platform:   "ql",
		},
		Authorization: Authorization{
			PolicyRef:     "pol-ag_c3d2",
			PolicyVersion: 3,
			PolicyHash:    "sha256:" + strings.Repeat("0a", 32),
			ApprovedBy:    "human_token (passkey) 2026-12-20T09:00:00+08:00",
		},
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
		UsagePriceRef: "usage-cn-gd-2026-12",
	}
}

func mustBuild(t *testing.T, in BuildInput) TokenContract {
	t.Helper()
	c, err := Build(in)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return c
}

// validPlanInput returns the B2 plan build input mirroring the DESIGN.md §4.1
// kind-plan example: the price is the value the server computes as the exact
// quota × per-1M sum for the pinned usage.price_ref and signs in (B2-04),
// and the guarantee carries the standard decision-A credit tiers.
func validPlanInput() PlanBuildInput {
	in := validInput()
	in.ContractID = "ct_test03"
	return PlanBuildInput{
		BuildInput: in,
		Plan: Plan{
			Quota:          Quota{In: 200_000_000, Out: 10_000_000, Cache: 40_000_000},
			ValidDays:      30,
			MaxConcurrency: 4,
			MaxContext:     32768,
			Price:          money.MustParse("130.00", "CNY"),
			OverflowPolicy: OverflowFlow,
			ThroughputGuarantee: ThroughputGuarantee{
				BenchmarkID:   "bm-2026-12-dgxspark-dsv41f-fp8",
				MinDecodeTokS: contract.MustDecimal("45"),
				MaxTTFTMs:     contract.MustDecimal("1800"),
				// WindowMinutes 0 means the default (60).
				CreditTiers: StandardCreditTiers,
			},
		},
	}
}

func mustBuildPlan(t *testing.T, in PlanBuildInput) TokenContract {
	t.Helper()
	c, err := BuildPlan(in)
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	return c
}

// copyTiers deep-copies a tier slice so tamper mutations never write through
// to the shared StandardCreditTiers backing array.
func copyTiers(ts []CreditTier) []CreditTier {
	out := make([]CreditTier, len(ts))
	copy(out, ts)
	return out
}

// TestBuildHappyPath pins the B1 flow shape: kind flow, region-derived
// currency, enabled per_1M_tokens usage pricing, no rental/hold fields,
// unsigned body.
func TestBuildHappyPath(t *testing.T) {
	in := validInput()
	c := mustBuild(t, in)

	if SpecVersion != "token-contract/2.0" || KindFlow != "flow" || KindPlan != "plan" {
		t.Fatalf("constants = %q/%q/%q, want token-contract/2.0/flow/plan", SpecVersion, KindFlow, KindPlan)
	}
	if c.SpecVersion != SpecVersion {
		t.Fatalf("spec_version = %q, want %q", c.SpecVersion, SpecVersion)
	}
	if c.Kind != KindFlow {
		t.Fatalf("kind = %q, want flow", c.Kind)
	}
	if c.Region != "cn-gd" || c.Currency != "CNY" {
		t.Fatalf("region/currency = %q/%q, want cn-gd/CNY", c.Region, c.Currency)
	}
	if c.Pricing.Usage.Enabled != true || c.Pricing.Usage.PriceRef != in.UsagePriceRef || c.Pricing.Usage.Unit != "per_1M_tokens" {
		t.Fatalf("usage = %+v, want enabled per_1M_tokens ref %q", c.Pricing.Usage, in.UsagePriceRef)
	}
	if c.Signatures != nil {
		t.Fatalf("built contract must be unsigned, got %+v", c.Signatures)
	}

	// Currency is derived from the region, never caller-supplied.
	us := in
	us.Region = "us-east"
	us.ContractID = "ct_test02"
	cus := mustBuild(t, us)
	if cus.Currency != "USD" {
		t.Fatalf("us-east currency = %q, want USD", cus.Currency)
	}
}

// TestTokenContractJSONShape pins the DESIGN.md §4.1 field names and the
// absence of rental/hold/term/node/sla fields in the JSON body.
func TestTokenContractJSONShape(t *testing.T) {
	c := mustBuild(t, validInput())
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}

	expectKeys := func(name string, obj any, keys ...string) {
		t.Helper()
		got, ok := obj.(map[string]any)
		if !ok {
			t.Fatalf("%s: not an object: %v", name, obj)
		}
		if len(got) != len(keys) {
			t.Fatalf("%s: keys %v, want exactly %v", name, keysOf(got), keys)
		}
		for _, k := range keys {
			if _, ok := got[k]; !ok {
				t.Fatalf("%s: missing key %q (has %v)", name, k, keysOf(got))
			}
		}
	}
	expectKeys("top level", m, "contract_id", "spec_version", "kind", "region", "currency", "parties", "authorization", "workload", "pricing")
	expectKeys("parties", m["parties"], "wallet", "agent", "agent_key_fp", "platform")
	expectKeys("authorization", m["authorization"], "policy_ref", "policy_version", "policy_hash", "approved_by")
	expectKeys("workload", m["workload"], "model", "quant", "engine", "recipe_id", "engine_image", "engine_version", "ctx_in", "ctx_out", "benchmark_id")
	expectKeys("pricing", m["pricing"], "usage")
	expectKeys("pricing.usage", m["pricing"].(map[string]any)["usage"], "enabled", "price_ref", "unit")

	for _, forbidden := range []string{`"rental"`, `"prepay_hold"`, `"billing"`, `"term"`, `"node"`, `"sla"`, `"data_terms"`, `"tenancy"`} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("token contract body contains lease-only field %s: %s", forbidden, raw)
		}
	}

	// Round-trip preserves the body byte for byte.
	var rt TokenContract
	if err := json.Unmarshal(raw, &rt); err != nil {
		t.Fatal(err)
	}
	rtRaw, err := json.Marshal(rt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, rtRaw) {
		t.Fatalf("round-trip changed the body:\n%s\n%s", raw, rtRaw)
	}
}

func keysOf(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestBuildRejectsInvalidInputs pins every required field and the
// region/ID/kind/unit/ctx rules.
func TestBuildRejectsInvalidInputs(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*BuildInput)
	}{
		{"missing contract_id", func(in *BuildInput) { in.ContractID = "" }},
		{"contract_id wrong prefix", func(in *BuildInput) { in.ContractID = "lease_01" }},
		{"contract_id bad chars", func(in *BuildInput) { in.ContractID = "ct_bad 01" }},
		{"unknown region", func(in *BuildInput) { in.Region = "xx-zz" }},
		{"bad region pattern", func(in *BuildInput) { in.Region = "CN-GD" }},
		{"missing wallet", func(in *BuildInput) { in.Parties.Wallet = "" }},
		{"missing agent", func(in *BuildInput) { in.Parties.Agent = "" }},
		{"missing agent_key_fp", func(in *BuildInput) { in.Parties.AgentKeyFP = "" }},
		{"agent_key_fp wrong scheme", func(in *BuildInput) { in.Parties.AgentKeyFP = "rsa:ab12" }},
		{"wrong platform", func(in *BuildInput) { in.Parties.Platform = "other" }},
		{"missing policy_ref", func(in *BuildInput) { in.Authorization.PolicyRef = "" }},
		{"zero policy_version", func(in *BuildInput) { in.Authorization.PolicyVersion = 0 }},
		{"bad policy_hash", func(in *BuildInput) { in.Authorization.PolicyHash = "sha256:zz" }},
		{"approved_by missing prefix", func(in *BuildInput) { in.Authorization.ApprovedBy = "2026-12-20T09:00:00+08:00" }},
		{"approved_by bad timestamp", func(in *BuildInput) { in.Authorization.ApprovedBy = "human_token (passkey) not-a-time" }},
		{"missing model", func(in *BuildInput) { in.Workload.Model = "" }},
		{"missing quant", func(in *BuildInput) { in.Workload.Quant = "" }},
		{"missing engine", func(in *BuildInput) { in.Workload.Engine = "" }},
		{"missing recipe_id", func(in *BuildInput) { in.Workload.RecipeID = "" }},
		{"missing engine_image", func(in *BuildInput) { in.Workload.EngineImage = "" }},
		{"missing engine_version", func(in *BuildInput) { in.Workload.EngineVersion = "" }},
		{"zero ctx_in", func(in *BuildInput) { in.Workload.CtxIn = 0 }},
		{"negative ctx_out", func(in *BuildInput) { in.Workload.CtxOut = -1 }},
		{"missing benchmark_id", func(in *BuildInput) { in.Workload.BenchmarkID = "" }},
		{"missing usage price_ref", func(in *BuildInput) { in.UsagePriceRef = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := validInput()
			tc.mutate(&in)
			if _, err := Build(in); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("Build = %v, want ErrInvalidContract", err)
			}
		})
	}
}

// TestValidateRejects pins body-level rules: exact spec version, the kind
// guards (flow must carry no plan term, plan requires the full plan term —
// B2 lifts the B1 plan rejection, DESIGN.md §4.1), region/currency
// consistency, usage unit/enabled/price_ref, signature shape.
func TestValidateRejects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*TokenContract)
	}{
		{"wrong spec_version", func(c *TokenContract) { c.SpecVersion = "token-contract/0.9" }},
		{"previous 1.0 spec_version", func(c *TokenContract) { c.SpecVersion = "token-contract/1.0" }},
		{"lease spec_version", func(c *TokenContract) { c.SpecVersion = "lease-contract/1.2" }},
		{"unknown kind", func(c *TokenContract) { c.Kind = "lease" }},
		{"empty kind", func(c *TokenContract) { c.Kind = "" }},
		{"plan kind without plan term", func(c *TokenContract) { c.Kind = KindPlan }},
		{"currency mismatch for region", func(c *TokenContract) { c.Currency = "USD" }},
		{"unparseable currency", func(c *TokenContract) { c.Currency = "XYZ" }},
		{"unregistered region", func(c *TokenContract) { c.Region = "xx-zz" }},
		{"usage disabled", func(c *TokenContract) { c.Pricing.Usage.Enabled = false }},
		{"empty usage price_ref", func(c *TokenContract) { c.Pricing.Usage.PriceRef = "" }},
		{"bad usage unit", func(c *TokenContract) { c.Pricing.Usage.Unit = "per_token" }},
		{"signature unknown alg", func(c *TokenContract) {
			c.Signatures = &Signatures{LesseeAgent: contract.Signature{Alg: "rsa", Sig: "AQ", Ts: "2026-12-20T10:00:00Z"}, Lessor: contract.Signature{Alg: "ed25519", Sig: "AQ", Ts: "2026-12-20T10:00:00Z"}}
		}},
		{"signature bad timestamp", func(c *TokenContract) {
			c.Signatures = &Signatures{LesseeAgent: contract.Signature{Alg: "ed25519", Sig: "AQ", Ts: "nope"}, Lessor: contract.Signature{Alg: "ed25519", Sig: "AQ", Ts: "2026-12-20T10:00:00Z"}}
		}},
		{"signature bad length", func(c *TokenContract) {
			c.Signatures = &Signatures{LesseeAgent: contract.Signature{Alg: "ed25519", Sig: "AQ", Ts: "2026-12-20T10:00:00Z"}, Lessor: contract.Signature{Alg: "ed25519", Sig: "AQ", Ts: "2026-12-20T10:00:00Z"}}
		}},
		{"ledger bad hash", func(c *TokenContract) {
			c.Signatures = &Signatures{
				LesseeAgent: contract.Signature{Alg: "ed25519", Sig: "AQ", Ts: "2026-12-20T10:00:00Z"},
				Lessor:      contract.Signature{Alg: "ed25519", Sig: "AQ", Ts: "2026-12-20T10:00:00Z"},
				Ledger:      &contract.LedgerSignature{Hash: "sha256:zz", Seq: 1},
			}
		}},
		{"ledger zero seq", func(c *TokenContract) {
			c.Signatures = &Signatures{
				LesseeAgent: contract.Signature{Alg: "ed25519", Sig: "AQ", Ts: "2026-12-20T10:00:00Z"},
				Lessor:      contract.Signature{Alg: "ed25519", Sig: "AQ", Ts: "2026-12-20T10:00:00Z"},
				Ledger:      &contract.LedgerSignature{Hash: "sha256:" + strings.Repeat("00", 32), Seq: 0},
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := mustBuild(t, validInput())
			tc.mutate(&c)
			if err := c.Validate(); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("Validate = %v, want ErrInvalidContract", err)
			}
		})
	}
}

// TestBuildPlanHappyPath pins the B2 plan build: kind plan with the full
// signed plan term, region-derived currency, enabled per_1M_tokens usage
// pricing (the overflow flow price ref stays in the body), unsigned body.
func TestBuildPlanHappyPath(t *testing.T) {
	in := validPlanInput()
	c := mustBuildPlan(t, in)

	if c.SpecVersion != SpecVersion {
		t.Fatalf("spec_version = %q, want %q", c.SpecVersion, SpecVersion)
	}
	if c.Kind != KindPlan {
		t.Fatalf("kind = %q, want plan", c.Kind)
	}
	if c.Region != "cn-gd" || c.Currency != "CNY" {
		t.Fatalf("region/currency = %q/%q, want cn-gd/CNY", c.Region, c.Currency)
	}
	if c.Pricing.Usage.Enabled != true || c.Pricing.Usage.PriceRef != in.BuildInput.UsagePriceRef || c.Pricing.Usage.Unit != "per_1M_tokens" {
		t.Fatalf("usage = %+v, want enabled per_1M_tokens ref %q (overflow price)", c.Pricing.Usage, in.BuildInput.UsagePriceRef)
	}
	if c.Signatures != nil {
		t.Fatalf("built contract must be unsigned, got %+v", c.Signatures)
	}
	if c.Plan == nil {
		t.Fatal("built plan contract must carry the plan term")
	}
	if c.Plan.Price.String() != "130.00 CNY" {
		t.Fatalf("price = %q, want 130.00 CNY", c.Plan.Price.String())
	}
	// WindowMinutes default applied at build.
	if c.Plan.ThroughputGuarantee.WindowMinutes != DefaultGuaranteeWindowMinutes {
		t.Fatalf("window_minutes = %d, want default %d", c.Plan.ThroughputGuarantee.WindowMinutes, DefaultGuaranteeWindowMinutes)
	}
	if len(c.Plan.ThroughputGuarantee.CreditTiers) != len(StandardCreditTiers) {
		t.Fatalf("credit_tiers = %d entries, want the standard %d", len(c.Plan.ThroughputGuarantee.CreditTiers), len(StandardCreditTiers))
	}

	// Currency is derived from the region for plans too.
	us := validPlanInput()
	us.BuildInput.Region = "us-east"
	us.BuildInput.ContractID = "ct_test04"
	us.Plan.Price = money.MustParse("130.00", "USD")
	cus := mustBuildPlan(t, us)
	if cus.Currency != "USD" {
		t.Fatalf("us-east currency = %q, want USD", cus.Currency)
	}
	if cus.Plan.Price.Currency() != "USD" {
		t.Fatalf("plan price currency = %q, want USD", cus.Plan.Price.Currency())
	}
}

// TestPlanJSONShape pins the DESIGN.md §4.1 plan field names: the top level
// gains exactly "plan"; the plan term carries quota/valid_days/
// max_concurrency/max_context/price/overflow_policy/throughput_guarantee with
// the exact sub-shapes, and no lease-only terms.
func TestPlanJSONShape(t *testing.T) {
	c := mustBuildPlan(t, validPlanInput())
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}

	expectKeys := func(name string, obj any, keys ...string) {
		t.Helper()
		got, ok := obj.(map[string]any)
		if !ok {
			t.Fatalf("%s: not an object: %v", name, obj)
		}
		if len(got) != len(keys) {
			t.Fatalf("%s: keys %v, want exactly %v", name, keysOf(got), keys)
		}
		for _, k := range keys {
			if _, ok := got[k]; !ok {
				t.Fatalf("%s: missing key %q (has %v)", name, k, keysOf(got))
			}
		}
	}
	expectKeys("top level", m, "contract_id", "spec_version", "kind", "region", "currency", "parties", "authorization", "workload", "pricing", "plan")
	expectKeys("plan", m["plan"], "quota", "valid_days", "max_concurrency", "max_context", "price", "overflow_policy", "throughput_guarantee")
	expectKeys("plan.quota", m["plan"].(map[string]any)["quota"], "in", "out", "cache")
	expectKeys("plan.price", m["plan"].(map[string]any)["price"], "amount", "currency")
	expectKeys("plan.throughput_guarantee", m["plan"].(map[string]any)["throughput_guarantee"], "benchmark_id", "min_decode_tok_s", "max_ttft_ms", "window_minutes", "credit_tiers")

	// The price is a typed Money object, not a bare number.
	price := m["plan"].(map[string]any)["price"].(map[string]any)
	if price["amount"] != "130.00" || price["currency"] != "CNY" {
		t.Fatalf("plan.price = %v, want {amount:130.00 currency:CNY}", price)
	}

	// Credit tiers are an array of {metric, threshold, credit_pct} objects.
	tiers, ok := m["plan"].(map[string]any)["throughput_guarantee"].(map[string]any)["credit_tiers"].([]any)
	if !ok {
		t.Fatalf("plan.throughput_guarantee.credit_tiers is not an array: %v", m)
	}
	if len(tiers) != len(StandardCreditTiers) {
		t.Fatalf("credit_tiers = %d entries, want %d", len(tiers), len(StandardCreditTiers))
	}
	for i, tier := range tiers {
		tm, ok := tier.(map[string]any)
		if !ok {
			t.Fatalf("credit_tiers[%d] is not an object: %v", i, tier)
		}
		expectKeys(fmt.Sprintf("credit_tiers[%d]", i), tier, "metric", "threshold", "credit_pct")
		want := StandardCreditTiers[i]
		if tm["metric"] != want.Metric {
			t.Fatalf("credit_tiers[%d].metric = %v, want %q", i, tm["metric"], want.Metric)
		}
		if fmt.Sprintf("%v", tm["threshold"]) != want.Threshold.String() {
			t.Fatalf("credit_tiers[%d].threshold = %v, want %s", i, tm["threshold"], want.Threshold.String())
		}
		if fmt.Sprintf("%v", tm["credit_pct"]) != fmt.Sprintf("%d", want.CreditPct) {
			t.Fatalf("credit_tiers[%d].credit_pct = %v, want %d", i, tm["credit_pct"], want.CreditPct)
		}
	}

	for _, forbidden := range []string{`"rental"`, `"prepay_hold"`, `"billing"`, `"term"`, `"node"`, `"sla"`, `"data_terms"`, `"tenancy"`} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("plan contract body contains lease-only field %s: %s", forbidden, raw)
		}
	}

	// Round-trip preserves the body byte for byte.
	var rt TokenContract
	if err := json.Unmarshal(raw, &rt); err != nil {
		t.Fatal(err)
	}
	rtRaw, err := json.Marshal(rt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, rtRaw) {
		t.Fatalf("round-trip changed the body:\n%s\n%s", raw, rtRaw)
	}
}

// TestPlanRejectsInvalid pins the B2 plan-term validation table: every
// DESIGN/IMPLEMENTATION §6.13 exact rule (positive in/out quota, non-negative
// cache, quota/valid_days/max_concurrency/max_context/price/overflow/guarantee
// bounds and the standard credit tiers, benchmark match, currency = region),
// plus the kind guards (flow carries no plan term, plan requires one).
func TestPlanRejectsInvalid(t *testing.T) {
	planCases := []struct {
		name   string
		mutate func(*TokenContract)
	}{
		{"zero quota in", func(c *TokenContract) { c.Plan.Quota.In = 0 }},
		{"negative quota in", func(c *TokenContract) { c.Plan.Quota.In = -1 }},
		{"zero quota out", func(c *TokenContract) { c.Plan.Quota.Out = 0 }},
		{"negative quota out", func(c *TokenContract) { c.Plan.Quota.Out = -1 }},
		{"negative quota cache", func(c *TokenContract) { c.Plan.Quota.Cache = -1 }},
		{"quota in over 1e12", func(c *TokenContract) { c.Plan.Quota.In = maxQuotaTokens + 1 }},
		{"quota cache over 1e12", func(c *TokenContract) { c.Plan.Quota.Cache = maxQuotaTokens + 1 }},
		{"valid_days zero", func(c *TokenContract) { c.Plan.ValidDays = 0 }},
		{"valid_days over 365", func(c *TokenContract) { c.Plan.ValidDays = 366 }},
		{"max_concurrency zero", func(c *TokenContract) { c.Plan.MaxConcurrency = 0 }},
		{"max_concurrency over 1024", func(c *TokenContract) { c.Plan.MaxConcurrency = maxPlanConcurrency + 1 }},
		{"max_context zero", func(c *TokenContract) { c.Plan.MaxContext = 0 }},
		{"max_context over ctx_in", func(c *TokenContract) { c.Plan.MaxContext = 300_001 }},
		{"negative price", func(c *TokenContract) { c.Plan.Price = money.MustParse("-0.01", "CNY") }},
		{"price wrong currency", func(c *TokenContract) { c.Plan.Price = money.MustParse("130.00", "USD") }},
		{"zero-value price amount", func(c *TokenContract) { c.Plan.Price = money.Amount{} }},
		{"overflow unknown", func(c *TokenContract) { c.Plan.OverflowPolicy = "stop" }},
		{"overflow empty", func(c *TokenContract) { c.Plan.OverflowPolicy = "" }},
		{"guarantee benchmark mismatch", func(c *TokenContract) { c.Plan.ThroughputGuarantee.BenchmarkID = "bm-other" }},
		{"guarantee benchmark empty", func(c *TokenContract) { c.Plan.ThroughputGuarantee.BenchmarkID = "" }},
		{"min_decode_tok_s zero", func(c *TokenContract) { c.Plan.ThroughputGuarantee.MinDecodeTokS = contract.MustDecimal("0") }},
		{"min_decode_tok_s negative", func(c *TokenContract) { c.Plan.ThroughputGuarantee.MinDecodeTokS = contract.MustDecimal("-1") }},
		{"max_ttft_ms zero", func(c *TokenContract) { c.Plan.ThroughputGuarantee.MaxTTFTMs = contract.MustDecimal("0") }},
		{"max_ttft_ms negative", func(c *TokenContract) { c.Plan.ThroughputGuarantee.MaxTTFTMs = contract.MustDecimal("-1") }},
		{"window_minutes zero", func(c *TokenContract) { c.Plan.ThroughputGuarantee.WindowMinutes = 0 }},
		{"window_minutes over 1440", func(c *TokenContract) { c.Plan.ThroughputGuarantee.WindowMinutes = 1441 }},
		{"credit tiers missing entry", func(c *TokenContract) {
			c.Plan.ThroughputGuarantee.CreditTiers = copyTiers(StandardCreditTiers)[:len(StandardCreditTiers)-1]
		}},
		{"credit tiers extra entry", func(c *TokenContract) {
			ts := copyTiers(StandardCreditTiers)
			ts = append(ts, CreditTier{Metric: MetricTTFTRatio, Threshold: contract.MustDecimal("2"), CreditPct: 50})
			c.Plan.ThroughputGuarantee.CreditTiers = ts
		}},
		{"credit tiers reordered", func(c *TokenContract) {
			ts := copyTiers(StandardCreditTiers)
			ts[0], ts[1] = ts[1], ts[0]
			c.Plan.ThroughputGuarantee.CreditTiers = ts
		}},
		{"credit tier wrong metric", func(c *TokenContract) {
			ts := copyTiers(StandardCreditTiers)
			ts[0].Metric = MetricTTFTRatio
			c.Plan.ThroughputGuarantee.CreditTiers = ts
		}},
		{"credit tier wrong threshold", func(c *TokenContract) {
			ts := copyTiers(StandardCreditTiers)
			ts[3].Threshold = contract.MustDecimal("1.2")
			c.Plan.ThroughputGuarantee.CreditTiers = ts
		}},
		{"credit tier wrong credit_pct", func(c *TokenContract) {
			ts := copyTiers(StandardCreditTiers)
			ts[0].CreditPct = 50
			c.Plan.ThroughputGuarantee.CreditTiers = ts
		}},
	}
	for _, tc := range planCases {
		t.Run("plan/"+tc.name, func(t *testing.T) {
			c := mustBuildPlan(t, validPlanInput())
			tc.mutate(&c)
			if err := c.Validate(); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("Validate = %v, want ErrInvalidContract", err)
			}
		})
	}

	t.Run("plan/plan term missing", func(t *testing.T) {
		c := mustBuildPlan(t, validPlanInput())
		c.Plan = nil
		if err := c.Validate(); !errors.Is(err, ErrInvalidContract) {
			t.Fatalf("Validate = %v, want ErrInvalidContract", err)
		}
	})
	t.Run("flow/plan term present", func(t *testing.T) {
		c := mustBuild(t, validInput())
		plan := mustBuildPlan(t, validPlanInput())
		c.Plan = plan.Plan
		if err := c.Validate(); !errors.Is(err, ErrInvalidContract) {
			t.Fatalf("Validate = %v, want ErrInvalidContract", err)
		}
	})
}

// TestPlanBuildRejectsInvalidInput pins the build-input table (same exact
// rules, checked before any body is produced) plus the flow Build input rules
// still applying to plan builds.
func TestPlanBuildRejectsInvalidInput(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*PlanBuildInput)
	}{
		{"missing contract_id", func(in *PlanBuildInput) { in.BuildInput.ContractID = "" }},
		{"unknown region", func(in *PlanBuildInput) { in.BuildInput.Region = "xx-zz" }},
		{"missing usage price_ref", func(in *PlanBuildInput) { in.BuildInput.UsagePriceRef = "" }},
		{"zero quota in", func(in *PlanBuildInput) { in.Plan.Quota.In = 0 }},
		{"zero quota out", func(in *PlanBuildInput) { in.Plan.Quota.Out = 0 }},
		{"negative quota cache", func(in *PlanBuildInput) { in.Plan.Quota.Cache = -1 }},
		{"quota over 1e12", func(in *PlanBuildInput) { in.Plan.Quota.In = maxQuotaTokens + 1 }},
		{"valid_days zero", func(in *PlanBuildInput) { in.Plan.ValidDays = 0 }},
		{"valid_days over 365", func(in *PlanBuildInput) { in.Plan.ValidDays = 366 }},
		{"max_concurrency zero", func(in *PlanBuildInput) { in.Plan.MaxConcurrency = 0 }},
		{"max_context over ctx_in", func(in *PlanBuildInput) { in.Plan.MaxContext = 300_001 }},
		{"negative price", func(in *PlanBuildInput) { in.Plan.Price = money.MustParse("-1.00", "CNY") }},
		{"price currency mismatch", func(in *PlanBuildInput) { in.Plan.Price = money.MustParse("130.00", "USD") }},
		{"overflow unknown", func(in *PlanBuildInput) { in.Plan.OverflowPolicy = "stop" }},
		{"guarantee benchmark mismatch", func(in *PlanBuildInput) { in.Plan.ThroughputGuarantee.BenchmarkID = "bm-other" }},
		{"min_decode_tok_s zero", func(in *PlanBuildInput) { in.Plan.ThroughputGuarantee.MinDecodeTokS = contract.MustDecimal("0") }},
		{"max_ttft_ms zero", func(in *PlanBuildInput) { in.Plan.ThroughputGuarantee.MaxTTFTMs = contract.MustDecimal("0") }},
		{"window_minutes over 1440", func(in *PlanBuildInput) { in.Plan.ThroughputGuarantee.WindowMinutes = 1441 }},
		{"credit tiers nil", func(in *PlanBuildInput) { in.Plan.ThroughputGuarantee.CreditTiers = nil }},
		{"credit tiers tampered", func(in *PlanBuildInput) {
			ts := copyTiers(StandardCreditTiers)
			ts[2].CreditPct = 40
			in.Plan.ThroughputGuarantee.CreditTiers = ts
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := validPlanInput()
			tc.mutate(&in)
			if _, err := BuildPlan(in); !errors.Is(err, ErrInvalidContract) {
				t.Fatalf("BuildPlan = %v, want ErrInvalidContract", err)
			}
		})
	}
}

// TestPlanDESIGNExample decodes the DESIGN.md §4.1 kind-plan JSON example
// (with the "…" placeholders resolved to well-formed values, signatures
// stripped) and pins that it validates as specified.
func TestPlanDESIGNExample(t *testing.T) {
	const example = `{
  "contract_id": "ct-7e19",
  "spec_version": "token-contract/2.0",
  "kind": "plan",
  "region": "cn-gd",
  "currency": "CNY",
  "parties": {
    "wallet": "w_8a3f",
    "agent": "ag_c3d2",
    "agent_key_fp": "ed25519:ab12cd34",
    "platform": "ql"
  },
  "authorization": {
    "policy_ref": "pol-ag_c3d2",
    "policy_version": 3,
    "policy_hash": "sha256:0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
    "approved_by": "human_token (passkey) 2026-12-20T14:00:00+08:00"
  },
  "workload": {
    "model": "DeepSeek-V4.1-Flash",
    "quant": "fp8", "engine": "vllm", "recipe_id": "rc-12",
    "engine_image": "vllm/vllm-openai", "engine_version": "0.11.0",
    "ctx_in": 300000, "ctx_out": 32768,
    "benchmark_id": "bm-2026-12-dgxspark-dsv41f-fp8"
  },
  "pricing": {
    "usage": { "enabled": true, "price_ref": "usage-cn-gd-2026-12", "unit": "per_1M_tokens" }
  },
  "plan": {
    "quota": { "in": 200000000, "out": 10000000, "cache": 40000000 },
    "valid_days": 30,
    "max_concurrency": 4,
    "max_context": 32768,
    "price": { "amount": "130.00", "currency": "CNY" },
    "overflow_policy": "flow",
    "throughput_guarantee": {
      "benchmark_id": "bm-2026-12-dgxspark-dsv41f-fp8",
      "min_decode_tok_s": "45",
      "max_ttft_ms": "1800",
      "window_minutes": 60,
      "credit_tiers": [
        { "metric": "decode_shortfall_pct", "threshold": "0", "credit_pct": 10 },
        { "metric": "decode_shortfall_pct", "threshold": "10", "credit_pct": 25 },
        { "metric": "decode_shortfall_pct", "threshold": "20", "credit_pct": 50 },
        { "metric": "ttft_ratio", "threshold": "1.1", "credit_pct": 25 },
        { "metric": "ttft_ratio", "threshold": "1.25", "credit_pct": 50 }
      ]
    }
  }
}`
	var c TokenContract
	if err := json.Unmarshal([]byte(example), &c); err != nil {
		t.Fatalf("unmarshal DESIGN plan example: %v", err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("DESIGN plan example does not validate: %v", err)
	}
	if c.Plan == nil || c.Plan.Price.ValueString() != "130.00" {
		t.Fatalf("decoded plan = %+v, want price 130.00", c.Plan)
	}
}

// TestPlanBoundaryValuesAccepted pins that the exact bound values of the plan
// term are VALID (the rejection table covers the out-of-bounds neighbours):
// quota 10^12, valid_days 365, max_concurrency 1024, window 1 and 1440.
func TestPlanBoundaryValuesAccepted(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*PlanBuildInput)
	}{
		{"quota 1e12 all buckets", func(in *PlanBuildInput) {
			in.Plan.Quota.In = maxQuotaTokens
			in.Plan.Quota.Out = maxQuotaTokens
			in.Plan.Quota.Cache = maxQuotaTokens
		}},
		{"valid_days 365", func(in *PlanBuildInput) { in.Plan.ValidDays = 365 }},
		{"max_concurrency 1024", func(in *PlanBuildInput) { in.Plan.MaxConcurrency = maxPlanConcurrency }},
		{"window 1 minute", func(in *PlanBuildInput) { in.Plan.ThroughputGuarantee.WindowMinutes = 1 }},
		{"window 1440 minutes", func(in *PlanBuildInput) { in.Plan.ThroughputGuarantee.WindowMinutes = 1440 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := validPlanInput()
			tc.mutate(&in)
			c := mustBuildPlan(t, in)
			if err := c.Validate(); err != nil {
				t.Fatalf("boundary plan Validate = %v, want nil", err)
			}
		})
	}
}

// TestPlanBodyNotationInvariance pins that JSON notation variants that do not
// change the parsed contract also do not change its JCS body hash or its
// signatures: a credit-tier threshold written "1.10" is the same JCS number
// as "1.1" (RFC 8785 normalizes numbers), and an unknown key smuggled into
// the plan object is dropped by struct decoding (the canonical form is
// struct-based). Both variants must verify with the original signatures.
func TestPlanBodyNotationInvariance(t *testing.T) {
	lesseePub, lesseePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	platformPub, err := platform.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)

	c := mustBuildPlan(t, validPlanInput())
	signBoth(t, &c, lesseePriv, platform, ts)
	h, err := Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	body, err := CanonicalBody(c)
	if err != nil {
		t.Fatal(err)
	}

	// Variant A: the ttft_ratio 1.1 tier threshold re-encoded with a
	// trailing zero. Exact decimal strings normalize to the same canonical
	// decimal form ("1.1") in the struct-based canonical body.
	variant := bytes.Replace(body, []byte(`"threshold":"1.1"}`), []byte(`"threshold":"1.10"}`), 1)
	if bytes.Equal(variant, body) {
		t.Fatal("the 1.1 tier threshold was not found in the canonical body")
	}
	var va TokenContract
	if err := json.Unmarshal(variant, &va); err != nil {
		t.Fatalf("unmarshal trailing-zero variant: %v", err)
	}
	if err := va.Validate(); err != nil {
		t.Fatalf("trailing-zero tier variant Validate = %v, want nil (numerically equal to the standard set)", err)
	}
	vaHash, err := Hash(va)
	if err != nil {
		t.Fatal(err)
	}
	if vaHash != h {
		t.Fatalf(`tier threshold "1.10" vs "1.1" changed the hash: %x vs %x`, vaHash, h)
	}
	// The canonical body never carries the signatures (Hash is over the
	// body without them); re-attach the originals to verify.
	sigCopy := *c.Signatures
	va.Signatures = &sigCopy
	if err := VerifyContract(va, lesseePub, platformPub); err != nil {
		t.Fatalf("trailing-zero tier variant verify = %v, want nil", err)
	}

	// Variant B: an unknown key smuggled into the plan object. Struct
	// decoding drops it, so the canonical form (and hash) are unchanged.
	var generic map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		t.Fatal(err)
	}
	planObj, ok := generic["plan"].(map[string]any)
	if !ok {
		t.Fatal("canonical body has no plan object")
	}
	planObj["smuggled_field"] = "attacker-controlled value"
	smuggled, err := json.Marshal(generic)
	if err != nil {
		t.Fatal(err)
	}
	var vb TokenContract
	if err := json.Unmarshal(smuggled, &vb); err != nil {
		t.Fatalf("unmarshal smuggled variant: %v", err)
	}
	if err := vb.Validate(); err != nil {
		t.Fatalf("smuggled variant Validate = %v, want nil (unknown key dropped)", err)
	}
	vbHash, err := Hash(vb)
	if err != nil {
		t.Fatal(err)
	}
	if vbHash != h {
		t.Fatalf("smuggled unknown plan key changed the hash: %x vs %x", vbHash, h)
	}
	sigCopy2 := *c.Signatures
	vb.Signatures = &sigCopy2
	if err := VerifyContract(vb, lesseePub, platformPub); err != nil {
		t.Fatalf("smuggled variant verify = %v, want nil", err)
	}
}

// TestPlanAttachLedger pins the ledger anchor on PLAN contracts (B2-04 fix
// round 1): unsigned plans cannot be attached; a signed plan attaches with
// the body hash unchanged and still validates and verifies.
func TestPlanAttachLedger(t *testing.T) {
	ledgerHash := [32]byte{}
	for i := range ledgerHash {
		ledgerHash[i] = byte(i + 1)
	}

	fresh := mustBuildPlan(t, validPlanInput())
	if err := AttachLedger(&fresh, ledgerHash, 1024); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("unsigned plan AttachLedger = %v, want ErrInvalidContract", err)
	}

	lesseePub, lesseePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{12}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	platformPub, err := platform.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)

	c := mustBuildPlan(t, validPlanInput())
	signBoth(t, &c, lesseePriv, platform, ts)
	hBefore, err := Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := AttachLedger(&c, ledgerHash, 1024); err != nil {
		t.Fatalf("plan AttachLedger: %v", err)
	}
	if c.Signatures.Ledger == nil || c.Signatures.Ledger.Hash != "sha256:"+hex.EncodeToString(ledgerHash[:]) || c.Signatures.Ledger.Seq != 1024 {
		t.Fatalf("plan ledger = %+v, want sha256 anchor seq 1024", c.Signatures.Ledger)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("plan Validate after attach: %v", err)
	}
	hAfter, err := Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	if hBefore != hAfter {
		t.Fatalf("plan ledger attach changed the body hash: %x vs %x", hBefore, hAfter)
	}
	if err := VerifyContract(c, lesseePub, platformPub); err != nil {
		t.Fatalf("plan VerifyContract after attach: %v", err)
	}
}

// TestCanonicalBodyDeterministicJCS pins RFC 8785 canonicalisation: key order
// is irrelevant, any semantic change changes the hash, signatures are
// excluded from the hashed body.
func TestCanonicalBodyDeterministicJCS(t *testing.T) {
	c := mustBuild(t, validInput())
	h, err := Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	body, err := CanonicalBody(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) == 0 {
		t.Fatal("empty canonical body")
	}

	// Reordering JSON keys must not change the hash.
	var generic map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		t.Fatal(err)
	}
	reordered, err := json.Marshal(generic)
	if err != nil {
		t.Fatal(err)
	}
	reorderedHash, err := canonjson.Hash(reordered)
	if err != nil {
		t.Fatal(err)
	}
	if reorderedHash != h {
		t.Fatalf("reordered body hashed differently: %x vs %x", reorderedHash, h)
	}

	// Any semantic change must change the hash. (Kind cannot be mutated to
	// plan on a flow body: kind plan requires the signed plan term, which a
	// flow body must not carry — pinned in TestValidateRejects.)
	for name, mutate := range map[string]func(*TokenContract){
		"price_ref changed": func(c *TokenContract) { c.Pricing.Usage.PriceRef = "usage-cn-gd-2027-01" },
		"region changed":    func(c *TokenContract) { c.Region = "us-east"; c.Currency = "USD" },
		"model changed":     func(c *TokenContract) { c.Workload.Model = "Other-Model" },
		"ctx_in changed":    func(c *TokenContract) { c.Workload.CtxIn = 200000 },
	} {
		tampered := c
		mutate(&tampered)
		th, err := Hash(tampered)
		if err != nil {
			t.Fatalf("%s: Hash: %v", name, err)
		}
		if th == h {
			t.Fatalf("%s: tampered body produced the same hash", name)
		}
	}

	// Signatures are excluded from the hashed body.
	_, lesseePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignAsLessee(&c, lesseePriv, time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	signedBody, err := CanonicalBody(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, signedBody) {
		t.Fatalf("canonical body changed after signing:\n%s\n%s", body, signedBody)
	}
	signedHash, err := Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	if signedHash != h {
		t.Fatalf("hash changed after signing: %x vs %x", signedHash, h)
	}
}

func signBoth(t *testing.T, c *TokenContract, lesseePriv ed25519.PrivateKey, platform contract.Signer, ts time.Time) {
	t.Helper()
	if err := SignAsLessee(c, lesseePriv, ts); err != nil {
		t.Fatal(err)
	}
	if err := SignAsLessor(context.Background(), c, platform, ts); err != nil {
		t.Fatal(err)
	}
}

// cloneContract deep-copies a contract so that tamper mutations which touch
// the shared *Signatures (alg/ts/sig) cannot corrupt the original. Without
// this, later wrong-key/wrong-hash assertions would pass for the wrong reason
// because the original's signature bytes would already be clobbered.
func cloneContract(c TokenContract) TokenContract {
	out := c
	if c.Signatures != nil {
		s := *c.Signatures
		if c.Signatures.Ledger != nil {
			l := *c.Signatures.Ledger
			s.Ledger = &l
		}
		out.Signatures = &s
	}
	return out
}

// TestSignVerifyAndTamper pins the Ed25519 trust layer: both signatures
// verify over the JCS body hash, any body change breaks them, and
// malformed/missing/unknown-alg signatures are rejected.
func TestSignVerifyAndTamper(t *testing.T) {
	lesseePub, lesseePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	platformPub, err := platform.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	c := mustBuild(t, validInput())
	signBoth(t, &c, lesseePriv, platform, ts)
	if err := VerifyContract(c, lesseePub, platformPub); err != nil {
		t.Fatalf("VerifyContract: %v", err)
	}
	if err := VerifyLessee(c, lesseePub); err != nil {
		t.Fatalf("VerifyLessee: %v", err)
	}
	if err := VerifyLessor(c, platformPub); err != nil {
		t.Fatalf("VerifyLessor: %v", err)
	}

	// Body tamper: semantic changes that still pass Validate must break the
	// signatures; changes that fail Validate are rejected as invalid bodies.
	tamperCases := []struct {
		name   string
		mutate func(*TokenContract)
		want   error
	}{
		{"price_ref", func(c *TokenContract) { c.Pricing.Usage.PriceRef = "usage-cn-gd-2027-01" }, ErrSignatureInvalid},
		{"kind", func(c *TokenContract) { c.Kind = KindPlan }, ErrInvalidContract},
		{"model", func(c *TokenContract) { c.Workload.Model = "Other-Model" }, ErrSignatureInvalid},
		{"ctx_in", func(c *TokenContract) { c.Workload.CtxIn = 200000 }, ErrSignatureInvalid},
		{"wallet", func(c *TokenContract) { c.Parties.Wallet = "w_other" }, ErrSignatureInvalid},
		{"region", func(c *TokenContract) { c.Region = "us-east" }, ErrInvalidContract},
		{"spec_version", func(c *TokenContract) { c.SpecVersion = "token-contract/0.9" }, ErrInvalidContract},
	}
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := cloneContract(c)
			tc.mutate(&tampered)
			err := VerifyContract(tampered, lesseePub, platformPub)
			if !errors.Is(err, tc.want) {
				t.Fatalf("tampered %s verify = %v, want %v", tc.name, err, tc.want)
			}
		})
	}

	// Missing signatures.
	fresh := mustBuild(t, validInput())
	if err := VerifyLessee(fresh, lesseePub); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("unsigned VerifyLessee = %v, want ErrSignatureInvalid", err)
	}
	if err := VerifyLessor(fresh, platformPub); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("unsigned VerifyLessor = %v, want ErrSignatureInvalid", err)
	}

	// Only the lessee signed: the lessor signature is still missing.
	lesseeOnly := mustBuild(t, validInput())
	if err := SignAsLessee(&lesseeOnly, lesseePriv, ts); err != nil {
		t.Fatal(err)
	}
	if err := VerifyLessor(lesseeOnly, platformPub); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("lessor-missing VerifyLessor = %v, want ErrSignatureInvalid", err)
	}

	// Unknown algorithm / malformed timestamp / truncated signature. Each
	// mutation runs on a deep copy so the original stays intact.
	for name, mutate := range map[string]func(*TokenContract){
		"unknown alg":   func(c *TokenContract) { c.Signatures.LesseeAgent.Alg = "rsa" },
		"bad timestamp": func(c *TokenContract) { c.Signatures.Lessor.Ts = "nope" },
		"truncated sig": func(c *TokenContract) { c.Signatures.LesseeAgent.Sig = c.Signatures.LesseeAgent.Sig[:20] },
	} {
		tampered := cloneContract(c)
		mutate(&tampered)
		if err := VerifyContract(tampered, lesseePub, platformPub); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("%s verify = %v, want ErrSignatureInvalid", name, err)
		}
	}
	// The original contract must still verify: the mutations above must not
	// have leaked through the shared *Signatures pointer.
	if err := VerifyContract(c, lesseePub, platformPub); err != nil {
		t.Fatalf("original contract corrupted by tamper mutations: %v", err)
	}

	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Control: the attached signature verifies with the right key...
	if err := VerifyLessee(c, lesseePub); err != nil {
		t.Fatalf("control VerifyLessee: %v", err)
	}
	// ...so a wrong key must fail at the Ed25519 step, not a shape check.
	if err := VerifyLessee(c, otherPub); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("wrong key VerifyLessee = %v, want ErrSignatureInvalid", err)
	}

	// Direct signature verification over a wrong hash fails, while the same
	// signature verifies over the correct hash (control) — the rejection is
	// the Ed25519 check, not the shape check.
	h, err := Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(lesseePub, h, c.Signatures.LesseeAgent); err != nil {
		t.Fatalf("control VerifySignature over correct hash: %v", err)
	}
	wrong := h
	wrong[0] ^= 1
	if err := VerifySignature(lesseePub, wrong, c.Signatures.LesseeAgent); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("wrong hash VerifySignature = %v, want ErrSignatureInvalid", err)
	}
	if err := VerifySignature(nil, h, c.Signatures.LesseeAgent); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("nil key VerifySignature = %v, want ErrSignatureInvalid", err)
	}
}

// TestPlanSignVerifyAndTamper pins the plan trust layer: both signatures
// verify over the JCS body hash that now includes the plan term, any plan-term
// change breaks them (price/quota/overflow/floors/tiers), invalid plan
// mutations fail validation, and a flow signature does not replay on a plan
// body (different JCS hash).
func TestPlanSignVerifyAndTamper(t *testing.T) {
	lesseePub, lesseePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{10}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	platformPub, err := platform.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)

	c := mustBuildPlan(t, validPlanInput())
	signBoth(t, &c, lesseePriv, platform, ts)
	if err := VerifyContract(c, lesseePub, platformPub); err != nil {
		t.Fatalf("VerifyContract: %v", err)
	}

	// Plan terms are inside the signed hash: semantic plan changes must break
	// the signatures; changes that fail Validate are rejected as invalid
	// bodies.
	tamperCases := []struct {
		name   string
		mutate func(*TokenContract)
		want   error
	}{
		{"price lowered", func(c *TokenContract) { c.Plan.Price = money.MustParse("100.00", "CNY") }, ErrSignatureInvalid},
		{"quota in inflated", func(c *TokenContract) { c.Plan.Quota.In = 400_000_000 }, ErrSignatureInvalid},
		{"quota out zeroed", func(c *TokenContract) { c.Plan.Quota.Out = 0 }, ErrInvalidContract},
		{"valid_days extended", func(c *TokenContract) { c.Plan.ValidDays = 90 }, ErrSignatureInvalid},
		{"max_concurrency raised", func(c *TokenContract) { c.Plan.MaxConcurrency = 16 }, ErrSignatureInvalid},
		{"max_context raised", func(c *TokenContract) { c.Plan.MaxContext = 65536 }, ErrSignatureInvalid},
		{"overflow flipped to hard_stop", func(c *TokenContract) { c.Plan.OverflowPolicy = OverflowHardStop }, ErrSignatureInvalid},
		{"min_decode floor lowered", func(c *TokenContract) { c.Plan.ThroughputGuarantee.MinDecodeTokS = contract.MustDecimal("1") }, ErrSignatureInvalid},
		{"max_ttft floor raised", func(c *TokenContract) { c.Plan.ThroughputGuarantee.MaxTTFTMs = contract.MustDecimal("18000") }, ErrSignatureInvalid},
		{"window shortened", func(c *TokenContract) { c.Plan.ThroughputGuarantee.WindowMinutes = 30 }, ErrSignatureInvalid},
		// The credit tiers form a closed standard set: any tamper is rejected
		// by validation itself, before the signature check even runs.
		{"credit tier pct raised", func(c *TokenContract) {
			ts := copyTiers(StandardCreditTiers)
			ts[0].CreditPct = 50
			c.Plan.ThroughputGuarantee.CreditTiers = ts
		}, ErrInvalidContract},
		{"credit tiers reordered", func(c *TokenContract) {
			ts := copyTiers(StandardCreditTiers)
			ts[0], ts[1] = ts[1], ts[0]
			c.Plan.ThroughputGuarantee.CreditTiers = ts
		}, ErrInvalidContract},
		{"guarantee benchmark mismatch", func(c *TokenContract) { c.Plan.ThroughputGuarantee.BenchmarkID = "bm-other" }, ErrInvalidContract},
		{"price wrong currency", func(c *TokenContract) { c.Plan.Price = money.MustParse("130.00", "USD") }, ErrInvalidContract},
		{"plan term stripped", func(c *TokenContract) { c.Plan = nil }, ErrInvalidContract},
	}
	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			tampered := c
			if tampered.Plan != nil {
				// Deep-copy the plan term (incl. tiers slice) so mutations
				// cannot leak through the shared *Plan pointer.
				p := *tampered.Plan
				p.ThroughputGuarantee.CreditTiers = copyTiers(p.ThroughputGuarantee.CreditTiers)
				tampered.Plan = &p
			}
			tc.mutate(&tampered)
			err := VerifyContract(tampered, lesseePub, platformPub)
			if !errors.Is(err, tc.want) {
				t.Fatalf("tampered %s verify = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
	// The original plan contract must still verify after the tamper table.
	if err := VerifyContract(c, lesseePub, platformPub); err != nil {
		t.Fatalf("original plan contract corrupted by tamper mutations: %v", err)
	}

	// Plan terms enter the JCS body hash: any semantic plan change changes the
	// hash, key reordering does not.
	h, err := Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	planBody, err := CanonicalBody(c)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	dec := json.NewDecoder(bytes.NewReader(planBody))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		t.Fatal(err)
	}
	reordered, err := json.Marshal(generic)
	if err != nil {
		t.Fatal(err)
	}
	reorderedHash, err := canonjson.Hash(reordered)
	if err != nil {
		t.Fatal(err)
	}
	if reorderedHash != h {
		t.Fatalf("reordered plan body hashed differently: %x vs %x", reorderedHash, h)
	}
	// (Credit-tier tamper is covered above: the closed standard set fails
	// validation, so it cannot even reach the hash step.)
	for name, mutate := range map[string]func(*TokenContract){
		"price changed":    func(c *TokenContract) { c.Plan.Price = money.MustParse("131.00", "CNY") },
		"quota changed":    func(c *TokenContract) { c.Plan.Quota.Cache = 40_000_001 },
		"overflow changed": func(c *TokenContract) { c.Plan.OverflowPolicy = OverflowHardStop },
		"floor changed":    func(c *TokenContract) { c.Plan.ThroughputGuarantee.MinDecodeTokS = contract.MustDecimal("46") },
	} {
		tampered := c
		mutate(&tampered)
		th, err := Hash(tampered)
		if err != nil {
			t.Fatalf("%s: Hash: %v", name, err)
		}
		if th == h {
			t.Fatalf("%s: tampered plan body produced the same hash", name)
		}
	}

	// Cross-kind replay: a signature over a flow body must not verify against
	// the plan body (different JCS hash), even with the same keys.
	flow := mustBuild(t, validInput())
	signBoth(t, &flow, lesseePriv, platform, ts)
	crossed := c
	crossed.Signatures = &Signatures{
		LesseeAgent: flow.Signatures.LesseeAgent,
		Lessor:      flow.Signatures.Lessor,
	}
	if err := VerifyContract(crossed, lesseePub, platformPub); err == nil {
		t.Fatal("flow-contract signatures verified against a plan-contract body")
	} else if !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("flow-sig-on-plan verify = %v, want ErrSignatureInvalid", err)
	}
}

// TestSignErrors pins signing preconditions.
func TestSignErrors(t *testing.T) {
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	c := mustBuild(t, validInput())
	if err := SignAsLessee(nil, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), time.Now()); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("nil contract SignAsLessee = %v, want ErrInvalidContract", err)
	}
	if err := SignAsLessee(&c, ed25519.PrivateKey{1, 2, 3}, time.Now()); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short key SignAsLessee = %v, want ErrInvalidKey", err)
	}
	if err := SignAsLessee(&c, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)), time.Time{}); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("zero ts SignAsLessee = %v, want ErrInvalidContract", err)
	}
	if err := SignAsLessor(context.Background(), nil, platform, time.Now()); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("nil contract SignAsLessor = %v, want ErrInvalidContract", err)
	}
	if err := SignAsLessor(context.Background(), &c, nil, time.Now()); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("nil signer SignAsLessor = %v, want ErrInvalidContract", err)
	}
	// The nil-ctx guard is a production check (SignAsLessor rejects a nil
	// context); a typed-nil variable keeps this pin without a nil literal
	// (staticcheck SA1012).
	var nilCtx context.Context
	if err := SignAsLessor(nilCtx, &c, platform, time.Now()); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("nil ctx SignAsLessor = %v, want ErrInvalidContract", err)
	}
}

// TestAttachLedger pins that the ledger anchor is attached outside the
// signed body hash (hash unchanged) and is shape-validated.
func TestAttachLedger(t *testing.T) {
	ledgerHash := [32]byte{}
	for i := range ledgerHash {
		ledgerHash[i] = byte(i)
	}

	// Unsigned contracts cannot be attached to the ledger.
	fresh := mustBuild(t, validInput())
	if err := AttachLedger(&fresh, ledgerHash, 512); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("unsigned AttachLedger = %v, want ErrInvalidContract", err)
	}

	lesseePub, lesseePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	platformPub, err := platform.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)

	c := mustBuild(t, validInput())
	signBoth(t, &c, lesseePriv, platform, ts)
	hBefore, err := Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := AttachLedger(&c, ledgerHash, 512); err != nil {
		t.Fatalf("AttachLedger: %v", err)
	}
	if c.Signatures.Ledger == nil || c.Signatures.Ledger.Hash != "sha256:"+hex.EncodeToString(ledgerHash[:]) || c.Signatures.Ledger.Seq != 512 {
		t.Fatalf("ledger = %+v, want sha256 anchor seq 512", c.Signatures.Ledger)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate after attach: %v", err)
	}
	hAfter, err := Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	if hBefore != hAfter {
		t.Fatalf("ledger attach changed the body hash: %x vs %x", hBefore, hAfter)
	}
	if err := VerifyContract(c, lesseePub, platformPub); err != nil {
		t.Fatalf("VerifyContract after attach: %v", err)
	}

	// Bad ledger shape.
	for name, seq := range map[string]int64{"zero seq": 0, "negative seq": -3} {
		c2 := mustBuild(t, validInput())
		signBoth(t, &c2, lesseePriv, platform, ts)
		if err := AttachLedger(&c2, ledgerHash, seq); !errors.Is(err, ErrInvalidContract) {
			t.Fatalf("%s AttachLedger = %v, want ErrInvalidContract", name, err)
		}
	}
	if err := AttachLedger(nil, ledgerHash, 1); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("nil AttachLedger = %v, want ErrInvalidContract", err)
	}
}

// TestHashString pins the "sha256:<64 hex>" format.
func TestHashString(t *testing.T) {
	c := mustBuild(t, validInput())
	s, err := HashString(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(s) != len("sha256:")+64 || !strings.HasPrefix(s, "sha256:") {
		t.Fatalf("hash string %q not sha256:<64 hex>", s)
	}
	if _, err := hex.DecodeString(strings.TrimPrefix(s, "sha256:")); err != nil {
		t.Fatalf("hash string hex part invalid: %v", err)
	}
}
