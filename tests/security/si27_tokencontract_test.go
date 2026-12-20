package security

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/tokencontract"
)

// si27TokenContractFixture builds the pinned token-contract/1.0 flow body.
func si27TokenContractFixture(t *testing.T) tokencontract.TokenContract {
	t.Helper()
	c, err := tokencontract.Build(tokencontract.BuildInput{
		ContractID: "ct_sec0270",
		Region:     "cn-gd",
		Parties: tokencontract.Parties{
			Wallet:     "w_sec",
			Agent:      "ag_sec",
			AgentKeyFP: "ed25519:12345678",
			Platform:   "ql",
		},
		Authorization: tokencontract.Authorization{
			PolicyRef:     "pol-ag_sec",
			PolicyVersion: 1,
			PolicyHash:    "sha256:" + strings.Repeat("0c", 32),
			ApprovedBy:    "human_token (passkey) 2026-12-20T09:00:00+08:00",
		},
		Workload: tokencontract.Workload{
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
	})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return c
}

// SI-27: token contracts (token-contract/1.0) hash and sign over RFC 8785 JCS
// of the body without signatures with deterministic canonical bytes, the
// body carries no rental/hold/term/node/SLA fields, and any body change
// invalidates both signatures.
func TestSec_SI27_TokenContractJCSHashAndSignatureTamper(t *testing.T) {
	c := si27TokenContractFixture(t)
	h, err := tokencontract.Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	wantHash := [32]byte{}
	hexBytes, err := hex.DecodeString("a5c3a463579522f3bb9924b486c061a1941fd625621be56228e802965b3094b1")
	if err != nil || len(hexBytes) != 32 {
		t.Fatalf("bad pinned hash literal: %v", err)
	}
	copy(wantHash[:], hexBytes)
	if h != wantHash {
		t.Fatalf("pinned hash mismatch: got %x, want %x", h, wantHash)
	}

	body, err := tokencontract.CanonicalBody(c)
	if err != nil {
		t.Fatal(err)
	}
	const wantCanonical = `{"authorization":{"approved_by":"human_token (passkey) 2026-12-20T09:00:00+08:00","policy_hash":"sha256:0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c","policy_ref":"pol-ag_sec","policy_version":1},"contract_id":"ct_sec0270","currency":"CNY","kind":"flow","parties":{"agent":"ag_sec","agent_key_fp":"ed25519:12345678","platform":"ql","wallet":"w_sec"},"pricing":{"usage":{"enabled":true,"price_ref":"usage-cn-gd-2026-12","unit":"per_1M_tokens"}},"region":"cn-gd","spec_version":"token-contract/1.0","workload":{"benchmark_id":"bm-2026-12-dgxspark-dsv41f-fp8","ctx_in":300000,"ctx_out":32768,"engine":"vllm","engine_image":"vllm/vllm-openai","engine_version":"0.11.0","model":"DeepSeek-V4.1-Flash","quant":"fp8","recipe_id":"rc-12"}}`
	if string(body) != wantCanonical {
		t.Fatalf("canonical body changed:\ngot  %s\nwant %s", body, wantCanonical)
	}

	// Reordering JSON object keys must not change the contract hash.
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
		t.Fatalf("reordered contract JSON hashed differently: %x vs %x", reorderedHash, h)
	}

	// Any semantic change must change the hash. (Kind cannot be mutated to
	// plan on a flow body: kind plan requires the signed plan term, which a
	// flow body must not carry — pinned in the spec/kind guards.)
	for name, mutate := range map[string]func(*tokencontract.TokenContract){
		"price_ref changed": func(c *tokencontract.TokenContract) { c.Pricing.Usage.PriceRef = "usage-cn-gd-2027-01" },
		"region changed":    func(c *tokencontract.TokenContract) { c.Region = "us-east"; c.Currency = "USD" },
		"ctx_in changed":    func(c *tokencontract.TokenContract) { c.Workload.CtxIn = 200000 },
		"model changed":     func(c *tokencontract.TokenContract) { c.Workload.Model = "Other-Model" },
	} {
		tampered := c
		mutate(&tampered)
		th, err := tokencontract.Hash(tampered)
		if err != nil {
			t.Fatalf("%s: Hash: %v", name, err)
		}
		if th == h {
			t.Fatalf("%s: tampered token contract produced the same hash", name)
		}
	}

	// The signed body carries no lease-only terms.
	for _, forbidden := range []string{`"rental"`, `"prepay_hold"`, `"billing"`, `"term"`, `"node"`, `"sla"`, `"data_terms"`, `"tenancy"`} {
		if bytes.Contains(body, []byte(forbidden)) {
			t.Fatalf("token contract body contains lease-only field %s: %s", forbidden, body)
		}
	}

	// Smuggled lease-only money terms cannot ride along: unknown keys — at
	// the top level or inside pricing — are dropped on decode and cannot
	// change the signed body hash.
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var generic2 map[string]any
	if err := json.Unmarshal(raw, &generic2); err != nil {
		t.Fatal(err)
	}
	generic2["pricing"].(map[string]any)["rental"] = map[string]any{"rate_per_day_list": json.Number("69.00")}
	generic2["pricing"].(map[string]any)["prepay_hold"] = json.Number("69.00")
	generic2["term"] = map[string]any{"period_days": json.Number("30")}
	generic2["prepay_hold"] = json.Number("69.00")
	generic2["rental"] = map[string]any{"rate_per_day_list": json.Number("69.00")}
	smuggledRaw, err := json.Marshal(generic2)
	if err != nil {
		t.Fatal(err)
	}
	var smuggled tokencontract.TokenContract
	if err := json.Unmarshal(smuggledRaw, &smuggled); err != nil {
		t.Fatal(err)
	}
	smuggledHash, err := tokencontract.Hash(smuggled)
	if err != nil {
		t.Fatal(err)
	}
	if smuggledHash != h {
		t.Fatalf("smuggled rental/hold/term fields changed the signed hash: %x vs %x", smuggledHash, h)
	}

	// Both signatures verify over the JCS hash and break on body tampering.
	lesseePub, lesseePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	platformPub, err := platform.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	if err := tokencontract.SignAsLessee(&c, lesseePriv, ts); err != nil {
		t.Fatal(err)
	}
	if err := tokencontract.SignAsLessor(context.Background(), &c, platform, ts); err != nil {
		t.Fatal(err)
	}
	if err := tokencontract.VerifyContract(c, lesseePub, platformPub); err != nil {
		t.Fatalf("VerifyContract: %v", err)
	}
	signedBody, err := tokencontract.CanonicalBody(c)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signedBody, body) {
		t.Fatalf("signing changed the canonical body:\n%s\n%s", signedBody, body)
	}

	for name, mutate := range map[string]func(*tokencontract.TokenContract){
		"price_ref tampered": func(c *tokencontract.TokenContract) { c.Pricing.Usage.PriceRef = "usage-cn-gd-2027-01" },
		"kind tampered":      func(c *tokencontract.TokenContract) { c.Kind = tokencontract.KindPlan },
		"region tampered":    func(c *tokencontract.TokenContract) { c.Region = "us-east" },
		"ctx_in tampered":    func(c *tokencontract.TokenContract) { c.Workload.CtxIn = 200000 },
	} {
		tampered := c
		mutate(&tampered)
		err := tokencontract.VerifyContract(tampered, lesseePub, platformPub)
		if err == nil {
			t.Fatalf("%s: tampered body still verifies", name)
		}
		if !errors.Is(err, tokencontract.ErrSignatureInvalid) && !errors.Is(err, tokencontract.ErrInvalidContract) {
			t.Fatalf("%s: verify = %v, want signature or contract rejection", name, err)
		}
	}
}

// SI-27: the package rejects unknown kinds and lease spec versions, and a
// body with a stripped or foreign spec_version fails validation. Kind guards
// (B2, DESIGN.md §4.1): a flow body carries no plan term, and a kind-plan
// body is valid only with the full signed plan term — a flow body flipped to
// kind plan (or a plan body with the term stripped) is rejected.
func TestSec_SI27_TokenContractSpecAndKindGuards(t *testing.T) {
	c := si27TokenContractFixture(t)
	if c.Kind != tokencontract.KindFlow {
		t.Fatalf("build kind = %q, want flow (Build is flow-only)", c.Kind)
	}
	if c.Plan != nil {
		t.Fatalf("flow build carries a plan term: %+v", c.Plan)
	}

	planTerm := si27PlanFixture(t).Plan
	for name, mutate := range map[string]func(*tokencontract.TokenContract){
		"unknown kind":         func(c *tokencontract.TokenContract) { c.Kind = "lease" },
		"empty kind":           func(c *tokencontract.TokenContract) { c.Kind = "" },
		"plan kind, no term":   func(c *tokencontract.TokenContract) { c.Kind = tokencontract.KindPlan },
		"flow kind, plan term": func(c *tokencontract.TokenContract) { c.Plan = planTerm },
		"lease spec version":   func(c *tokencontract.TokenContract) { c.SpecVersion = "lease-contract/1.2" },
		"old spec version":     func(c *tokencontract.TokenContract) { c.SpecVersion = "token-contract/0.9" },
		"currency swapped":     func(c *tokencontract.TokenContract) { c.Currency = "USD" },
		"usage disabled":       func(c *tokencontract.TokenContract) { c.Pricing.Usage.Enabled = false },
		"price ref stripped": func(c *tokencontract.TokenContract) {
			c.Pricing.Usage.PriceRef = ""
			c.Pricing.Usage.Enabled = false
		},
	} {
		bad := c
		mutate(&bad)
		if err := bad.Validate(); !errors.Is(err, tokencontract.ErrInvalidContract) {
			t.Fatalf("%s Validate = %v, want ErrInvalidContract", name, err)
		}
	}
}

// si27PlanFixture builds the pinned token-contract/1.0 kind-plan body (B2)
// with the full signed plan term per DESIGN.md §4.1.
func si27PlanFixture(t *testing.T) tokencontract.TokenContract {
	t.Helper()
	c, err := tokencontract.BuildPlan(tokencontract.PlanBuildInput{
		BuildInput: tokencontract.BuildInput{
			ContractID: "ct_sec0272",
			Region:     "cn-gd",
			Parties: tokencontract.Parties{
				Wallet:     "w_sec",
				Agent:      "ag_sec",
				AgentKeyFP: "ed25519:12345678",
				Platform:   "ql",
			},
			Authorization: tokencontract.Authorization{
				PolicyRef:     "pol-ag_sec",
				PolicyVersion: 1,
				PolicyHash:    "sha256:" + strings.Repeat("0e", 32),
				ApprovedBy:    "human_token (passkey) 2026-12-20T14:00:00+08:00",
			},
			Workload: tokencontract.Workload{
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
		},
		Plan: tokencontract.Plan{
			Quota:          tokencontract.Quota{In: 200000000, Out: 10000000, Cache: 40000000},
			ValidDays:      30,
			MaxConcurrency: 4,
			MaxContext:     32768,
			Price:          money.MustParse("130.00", "CNY"),
			OverflowPolicy: tokencontract.OverflowFlow,
			ThroughputGuarantee: tokencontract.ThroughputGuarantee{
				BenchmarkID:   "bm-2026-12-dgxspark-dsv41f-fp8",
				MinDecodeTokS: contract.MustDecimal("45"),
				MaxTTFTMs:     contract.MustDecimal("1800"),
				CreditTiers:   tokencontract.StandardCreditTiers,
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}
	return c
}

// SI-27 (B2): the B1 plan rejection is lifted — a token-contract/1.0 body
// with kind "plan" validates only with the full signed plan term (DESIGN.md
// §4.1): exact plan keys, positive in/out quota (cache >= 0, each <= 10^12),
// valid_days 1..365, max_concurrency 1..1024, max_context <= workload ctx_in,
// typed-Money price >= 0 in the region currency, overflow_policy
// flow|hard_stop, and the standard decision-A credit tiers with benchmark-
// matched, positive exact-decimal floors and window_minutes 1..1440. The
// plan term is inside the JCS body hash (pinned canonical bytes + hash), and
// a flow body carrying a plan term is still rejected.
func TestSec_SI27_TokenContractPlanTerms(t *testing.T) {
	c := si27PlanFixture(t)
	if c.Kind != tokencontract.KindPlan {
		t.Fatalf("build kind = %q, want plan", c.Kind)
	}
	if c.Plan == nil {
		t.Fatal("plan contract carries no plan term")
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid plan body rejected: %v", err)
	}
	if c.Plan.ThroughputGuarantee.WindowMinutes != tokencontract.DefaultGuaranteeWindowMinutes {
		t.Fatalf("window_minutes = %d, want default %d", c.Plan.ThroughputGuarantee.WindowMinutes, tokencontract.DefaultGuaranteeWindowMinutes)
	}
	if c.Plan.Price.ValueString() != "130.00" || c.Plan.Price.Currency() != "CNY" {
		t.Fatalf("price = %v, want 130.00 CNY", c.Plan.Price)
	}

	body, err := tokencontract.CanonicalBody(c)
	if err != nil {
		t.Fatal(err)
	}
	const wantCanonical = `{"authorization":{"approved_by":"human_token (passkey) 2026-12-20T14:00:00+08:00","policy_hash":"sha256:0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e","policy_ref":"pol-ag_sec","policy_version":1},"contract_id":"ct_sec0272","currency":"CNY","kind":"plan","parties":{"agent":"ag_sec","agent_key_fp":"ed25519:12345678","platform":"ql","wallet":"w_sec"},"plan":{"max_concurrency":4,"max_context":32768,"overflow_policy":"flow","price":{"amount":"130.00","currency":"CNY"},"quota":{"cache":40000000,"in":200000000,"out":10000000},"throughput_guarantee":{"benchmark_id":"bm-2026-12-dgxspark-dsv41f-fp8","credit_tiers":[{"credit_pct":10,"metric":"decode_shortfall_pct","threshold":0},{"credit_pct":25,"metric":"decode_shortfall_pct","threshold":10},{"credit_pct":50,"metric":"decode_shortfall_pct","threshold":20},{"credit_pct":25,"metric":"ttft_ratio","threshold":1.1},{"credit_pct":50,"metric":"ttft_ratio","threshold":1.25}],"max_ttft_ms":1800,"min_decode_tok_s":45,"window_minutes":60},"valid_days":30},"pricing":{"usage":{"enabled":true,"price_ref":"usage-cn-gd-2026-12","unit":"per_1M_tokens"}},"region":"cn-gd","spec_version":"token-contract/1.0","workload":{"benchmark_id":"bm-2026-12-dgxspark-dsv41f-fp8","ctx_in":300000,"ctx_out":32768,"engine":"vllm","engine_image":"vllm/vllm-openai","engine_version":"0.11.0","model":"DeepSeek-V4.1-Flash","quant":"fp8","recipe_id":"rc-12"}}`
	if string(body) != wantCanonical {
		t.Fatalf("canonical plan body changed:\ngot  %s\nwant %s", body, wantCanonical)
	}
	h, err := tokencontract.Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	wantHash := [32]byte{}
	hexBytes, err := hex.DecodeString("bc0be78362f345d992dda559f5bebe4d4a72f0e5e2199ea93c26a6880165084f")
	if err != nil || len(hexBytes) != 32 {
		t.Fatalf("bad pinned hash literal: %v", err)
	}
	copy(wantHash[:], hexBytes)
	if h != wantHash {
		t.Fatalf("pinned plan hash mismatch: got %x, want %x", h, wantHash)
	}

	// Reordering JSON object keys (incl. inside plan) must not change the
	// hash.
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
		t.Fatalf("reordered plan contract JSON hashed differently: %x vs %x", reorderedHash, h)
	}

	// Plan-term guards: every B2 exact rule fails closed. Each case runs on a
	// deep copy (the *Plan pointer and its tiers slice are shared with the
	// fixture, so in-place mutations would leak across cases).
	clonePlan := func() tokencontract.TokenContract {
		out := c
		if c.Plan != nil {
			p := *c.Plan
			p.ThroughputGuarantee.CreditTiers = append([]tokencontract.CreditTier(nil), c.Plan.ThroughputGuarantee.CreditTiers...)
			out.Plan = &p
		}
		return out
	}
	for name, mutate := range map[string]func(*tokencontract.TokenContract){
		"plan term stripped": func(c *tokencontract.TokenContract) { c.Plan = nil },
		"zero quota in":      func(c *tokencontract.TokenContract) { c.Plan.Quota.In = 0 },
		"zero quota out":     func(c *tokencontract.TokenContract) { c.Plan.Quota.Out = 0 },
		"negative cache":     func(c *tokencontract.TokenContract) { c.Plan.Quota.Cache = -1 },
		"valid_days zero":    func(c *tokencontract.TokenContract) { c.Plan.ValidDays = 0 },
		"max_concurrency 0":  func(c *tokencontract.TokenContract) { c.Plan.MaxConcurrency = 0 },
		"max_context 0":      func(c *tokencontract.TokenContract) { c.Plan.MaxContext = 0 },
		"max_context > ctx_in": func(c *tokencontract.TokenContract) {
			c.Plan.MaxContext = c.Workload.CtxIn + 1
		},
		"negative price": func(c *tokencontract.TokenContract) { c.Plan.Price = money.MustParse("-0.01", "CNY") },
		"price wrong currency": func(c *tokencontract.TokenContract) {
			c.Plan.Price = money.MustParse("130.00", "USD")
		},
		"bad overflow policy": func(c *tokencontract.TokenContract) { c.Plan.OverflowPolicy = "stop" },
		"guarantee benchmark mismatch": func(c *tokencontract.TokenContract) {
			c.Plan.ThroughputGuarantee.BenchmarkID = "bm-other"
		},
		"zero decode floor": func(c *tokencontract.TokenContract) {
			c.Plan.ThroughputGuarantee.MinDecodeTokS = contract.MustDecimal("0")
		},
		"zero ttft floor": func(c *tokencontract.TokenContract) {
			c.Plan.ThroughputGuarantee.MaxTTFTMs = contract.MustDecimal("0")
		},
		"window zero":   func(c *tokencontract.TokenContract) { c.Plan.ThroughputGuarantee.WindowMinutes = 0 },
		"window > 1440": func(c *tokencontract.TokenContract) { c.Plan.ThroughputGuarantee.WindowMinutes = 1441 },
		"tiers truncated": func(c *tokencontract.TokenContract) {
			c.Plan.ThroughputGuarantee.CreditTiers = tokencontract.StandardCreditTiers[:len(tokencontract.StandardCreditTiers)-1]
		},
		"tier pct tampered": func(c *tokencontract.TokenContract) {
			tiers := append([]tokencontract.CreditTier(nil), tokencontract.StandardCreditTiers...)
			tiers[1].CreditPct = 30
			c.Plan.ThroughputGuarantee.CreditTiers = tiers
		},
		"flow body with plan term": func(c *tokencontract.TokenContract) {
			f := si27TokenContractFixture(t)
			f.Plan = c.Plan
			*c = f
		},
	} {
		bad := clonePlan()
		mutate(&bad)
		if err := bad.Validate(); !errors.Is(err, tokencontract.ErrInvalidContract) {
			t.Fatalf("%s Validate = %v, want ErrInvalidContract", name, err)
		}
	}
}

// SI-27 (B2): every plan term is inside the signed JCS hash — tampering the
// price, quota, overflow policy, guarantee floors or credit tiers breaks both
// signatures, and a flow-contract signature does not replay on a plan body.
func TestSec_SI27_TokenContractPlanSignatureTamper(t *testing.T) {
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
	ts := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)

	c := si27PlanFixture(t)
	if err := tokencontract.SignAsLessee(&c, lesseePriv, ts); err != nil {
		t.Fatal(err)
	}
	if err := tokencontract.SignAsLessor(context.Background(), &c, platform, ts); err != nil {
		t.Fatal(err)
	}
	if err := tokencontract.VerifyContract(c, lesseePub, platformPub); err != nil {
		t.Fatalf("VerifyContract: %v", err)
	}

	for name, mutate := range map[string]func(*tokencontract.TokenContract){
		"price lowered": func(c *tokencontract.TokenContract) {
			c.Plan.Price = money.MustParse("1.00", "CNY")
		},
		"quota inflated": func(c *tokencontract.TokenContract) { c.Plan.Quota.In = 400000000 },
		"overflow flipped": func(c *tokencontract.TokenContract) {
			c.Plan.OverflowPolicy = tokencontract.OverflowHardStop
		},
		"decode floor lowered": func(c *tokencontract.TokenContract) {
			c.Plan.ThroughputGuarantee.MinDecodeTokS = contract.MustDecimal("1")
		},
		"ttft floor raised": func(c *tokencontract.TokenContract) {
			c.Plan.ThroughputGuarantee.MaxTTFTMs = contract.MustDecimal("18000")
		},
		"window shortened": func(c *tokencontract.TokenContract) {
			c.Plan.ThroughputGuarantee.WindowMinutes = 30
		},
		"credit tier raised": func(c *tokencontract.TokenContract) {
			tiers := append([]tokencontract.CreditTier(nil), tokencontract.StandardCreditTiers...)
			tiers[0].CreditPct = 50
			c.Plan.ThroughputGuarantee.CreditTiers = tiers
		},
	} {
		tampered := c
		if tampered.Plan != nil {
			p := *tampered.Plan
			p.ThroughputGuarantee.CreditTiers = append([]tokencontract.CreditTier(nil), p.ThroughputGuarantee.CreditTiers...)
			tampered.Plan = &p
		}
		mutate(&tampered)
		err := tokencontract.VerifyContract(tampered, lesseePub, platformPub)
		if err == nil {
			t.Fatalf("%s: tampered plan body still verifies", name)
		}
		if !errors.Is(err, tokencontract.ErrSignatureInvalid) && !errors.Is(err, tokencontract.ErrInvalidContract) {
			t.Fatalf("%s: verify = %v, want signature or contract rejection", name, err)
		}
	}

	// Cross-kind replay: the flow signatures (same keys) must not verify
	// against the plan body — the plan term changed the JCS hash.
	flow := si27TokenContractFixture(t)
	if err := tokencontract.SignAsLessee(&flow, lesseePriv, ts); err != nil {
		t.Fatal(err)
	}
	if err := tokencontract.SignAsLessor(context.Background(), &flow, platform, ts); err != nil {
		t.Fatal(err)
	}
	crossed := c
	crossed.Signatures = &tokencontract.Signatures{
		LesseeAgent: flow.Signatures.LesseeAgent,
		Lessor:      flow.Signatures.Lessor,
	}
	if err := tokencontract.VerifyContract(crossed, lesseePub, platformPub); err == nil {
		t.Fatal("flow-contract signatures verified against a plan-contract body")
	} else if !errors.Is(err, tokencontract.ErrSignatureInvalid) {
		t.Fatalf("flow-sig-on-plan verify = %v, want ErrSignatureInvalid", err)
	}
}

// si27LeaseContractFixture builds a lease-contract/1.2 body for the same
// agent/wallet/policy as the token fixture (SI-12 style), used to prove the
// two specs do not replay signatures across each other.
func si27LeaseContractFixture(t *testing.T) contract.Contract {
	t.Helper()
	lc, err := contract.Build(contract.BuildInput{
		ContractID: "ct_sec0271",
		Region: region.Region{
			ID:           "cn-gd",
			Currency:     "CNY",
			Timezone:     "Asia/Shanghai",
			Jurisdiction: "CN",
			Enabled:      true,
		},
		WalletID:      "w_sec",
		AgentID:       "ag_sec",
		AgentKeyFP:    "ed25519:12345678",
		NodeClass:     "dgx-spark-128g",
		NodeTrust:     nodes.TrustPlatform,
		LocationClass: nodes.LocationSameCity,
		Network:       contract.Network{Mode: "frp", TunnelRegion: "cn-gd", TLS: "passthrough_sni"},
		PolicyRef:     "pol-ag_sec",
		PolicyVersion: 1,
		PolicyHash:    "sha256:" + strings.Repeat("0d", 32),
		ApprovedAt:    time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC),
		Workload: contract.Workload{
			Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm", RecipeID: "rc-12",
			EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
			CtxIn: 300000, CtxOut: 32768, BenchmarkID: "bm-2026-12-dgxspark-dsv41f-fp8",
		},
		Term: contract.TermInput{
			Start:      time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC),
			PeriodDays: 1,
			Renewal: contract.RenewalInput{
				Mode: "auto", RenewPeriodDays: 1,
				MaxCostPerRenewal:       money.MustParse("80.00", "CNY"),
				NoticeHoursBeforeExpiry: 24,
			},
		},
		Pricing: contract.PricingInput{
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
	})
	if err != nil {
		t.Fatalf("lease Build: %v", err)
	}
	return lc
}

// SI-27: token and lease contract specs are structurally disjoint and their
// signatures do not replay across specs. Even when the same agent and
// platform keys sign both bodies, a signature over a lease-contract JCS hash
// fails against a token-contract body and vice versa.
func TestSec_SI27_TokenContractSignaturesDoNotReplayAcrossSpecs(t *testing.T) {
	lesseePub, lesseePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	platformPub, err := platform.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

	tc := si27TokenContractFixture(t)
	if err := tokencontract.SignAsLessee(&tc, lesseePriv, ts); err != nil {
		t.Fatal(err)
	}
	if err := tokencontract.SignAsLessor(context.Background(), &tc, platform, ts); err != nil {
		t.Fatal(err)
	}
	lc := si27LeaseContractFixture(t)
	if err := contract.SignAsLessee(&lc, lesseePriv, ts); err != nil {
		t.Fatal(err)
	}
	if err := contract.SignAsLessor(context.Background(), &lc, platform, ts); err != nil {
		t.Fatal(err)
	}

	// Each spec verifies its own signatures.
	if err := tokencontract.VerifyContract(tc, lesseePub, platformPub); err != nil {
		t.Fatalf("token VerifyContract: %v", err)
	}
	if err := contract.VerifyContract(lc, lesseePub, platformPub); err != nil {
		t.Fatalf("lease VerifyContract: %v", err)
	}

	// Pin the specs structurally disjoint: the token body carries none of
	// the lease-only terms, and the lease body carries no token kind.
	tcBody, err := tokencontract.CanonicalBody(tc)
	if err != nil {
		t.Fatal(err)
	}
	lcBody, err := contract.CanonicalBody(lc)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{`"term"`, `"node"`, `"sla"`, `"data_terms"`, `"rental"`, `"prepay_hold"`, `"tenancy"`} {
		if bytes.Contains(tcBody, []byte(forbidden)) {
			t.Fatalf("token contract body contains lease-only field %s: %s", forbidden, tcBody)
		}
	}
	if bytes.Contains(lcBody, []byte(`"kind"`)) {
		t.Fatalf("lease contract body carries the token-contract kind field: %s", lcBody)
	}

	// Cross-spec replay 1: the lease signatures attached to the token body
	// must not verify (different JCS body → different hash).
	crossed := tc
	crossed.Signatures = &tokencontract.Signatures{
		LesseeAgent: lc.Signatures.LesseeAgent,
		Lessor:      lc.Signatures.Lessor,
	}
	if err := tokencontract.VerifyContract(crossed, lesseePub, platformPub); err == nil {
		t.Fatal("lease-contract signatures verified against a token-contract body")
	} else if !errors.Is(err, tokencontract.ErrSignatureInvalid) {
		t.Fatalf("lease-sig-on-token verify = %v, want ErrSignatureInvalid", err)
	}

	// Cross-spec replay 2: the token signatures attached to the lease body
	// must not verify either.
	crossedLease := lc
	crossedLease.Signatures = &contract.Signatures{
		LesseeAgent: tc.Signatures.LesseeAgent,
		Lessor:      tc.Signatures.Lessor,
	}
	if err := contract.VerifyContract(crossedLease, lesseePub, platformPub); err == nil {
		t.Fatal("token-contract signatures verified against a lease-contract body")
	} else if !errors.Is(err, contract.ErrSignatureInvalid) {
		t.Fatalf("token-sig-on-lease verify = %v, want ErrSignatureInvalid", err)
	}
}
