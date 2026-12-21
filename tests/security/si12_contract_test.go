package security

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
)

// SI-12: contract hashing and signatures use RFC 8785 JCS over the body without
// signatures, and any body change invalidates both signatures.
func TestSec_SI12_ContractHashAndSignatureUseJCS(t *testing.T) {
	reg := region.Region{
		ID:           "cn-gd",
		Currency:     "CNY",
		Timezone:     "Asia/Shanghai",
		Jurisdiction: "CN",
		Enabled:      true,
	}
	loc, err := reg.Location()
	if err != nil {
		t.Fatal(err)
	}
	ifLast := money.MustParse("69.00", "CNY")
	in := contract.BuildInput{
		ContractID:    "ct_sec0199",
		Region:        reg,
		WalletID:      "w_sec",
		AgentID:       "ag_sec",
		AgentKeyFP:    "ed25519:12345678",
		NodeClass:     "dgx-spark-128g",
		NodeTrust:     nodes.TrustPlatform,
		LocationClass: nodes.LocationSameCity,
		Network:       contract.Network{Mode: "frp", TunnelRegion: "cn-gd", TLS: "passthrough_sni"},
		PolicyRef:     "pol-ag_sec",
		PolicyVersion: 1,
		PolicyHash:    "sha256:" + strings.Repeat("0a", 32),
		ApprovedAt:    time.Date(2026, 12, 18, 10, 0, 0, 0, loc),
		Workload: contract.Workload{
			Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm", RecipeID: "rc-12",
			EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
			CtxIn: 300000, CtxOut: 32768, BenchmarkID: "bm-2026-12-dgxspark-dsv41f-fp8",
		},
		Term: contract.TermInput{
			Start:      time.Date(2026, 12, 18, 0, 0, 0, 0, loc),
			PeriodDays: 1,
			Renewal: contract.RenewalInput{
				Mode:                           "auto",
				RenewPeriodDays:                1,
				MaxCostPerRenewal:              money.MustParse("80.00", "CNY"),
				IfLastPeriodActualCostPerDayLe: &ifLast,
				IfSLARolling7dGe:               "0.99",
				StopAfter:                      "2027-01-31",
				NoticeHoursBeforeExpiry:        24,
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
	}
	c, err := contract.Build(in)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	h, err := contract.Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}

	// Reordering JSON object keys must not change the contract hash.
	var generic map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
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

	// Any semantic change must change the hash.
	tamperedRaw := bytes.Replace(raw, []byte(`"period_days":1`), []byte(`"period_days":2`), 1)
	if bytes.Equal(raw, tamperedRaw) {
		t.Fatal("test setup: could not tamper period_days")
	}
	tamperedHash, err := canonjson.Hash(tamperedRaw)
	if err != nil {
		t.Fatal(err)
	}
	if tamperedHash == h {
		t.Fatal("tampered contract body produced the same hash")
	}

	// Both signatures verify over the JCS hash and break on body tampering.
	lesseePub, lesseePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	if err := contract.SignAsLessee(&c, lesseePriv, ts); err != nil {
		t.Fatal(err)
	}
	if err := contract.SignAsLessor(context.Background(), &c, platform, ts); err != nil {
		t.Fatal(err)
	}
	platformPub, err := platform.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := contract.VerifyContract(c, lesseePub, platformPub); err != nil {
		t.Fatalf("VerifyContract: %v", err)
	}
	tampered := c
	tampered.Pricing.Rental.RatePerDayList = contract.MustDecimal("70.00")
	if err := contract.VerifyContract(tampered, lesseePub, platformPub); !errors.Is(err, contract.ErrSignatureInvalid) {
		t.Fatalf("tampered body verify = %v, want ErrSignatureInvalid", err)
	}
}

// SI-12 (v1.2, extended for B3-05 triple acceptance): spec-version
// acceptance must not weaken tamper detection. Stored lease-contract/1.1
// bodies (no downtime field) keep their signed meaning, 1.2 bodies keep
// their signed v1.2 terms, 1.3 (B3-05) is 1.2 plus the optional
// term.period_hours, and any cross-version rewrite or stripped term breaks
// validation or the signatures over the JCS body hash.
func TestSec_SI12_ContractSpecVersionDualAcceptanceAndTamper(t *testing.T) {
	in := contract.BuildInput{
		ContractID: "ct_sec0212",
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
		PolicyHash:    "sha256:" + strings.Repeat("0b", 32),
		ApprovedAt:    time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
		Workload: contract.Workload{
			Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm", RecipeID: "rc-12",
			EngineImage: "vllm/vllm-openai", EngineVersion: "0.11.0",
			CtxIn: 300000, CtxOut: 32768, BenchmarkID: "bm-2026-12-dgxspark-dsv41f-fp8",
		},
		Term: contract.TermInput{
			Start:      time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC),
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
			UsagePriceRef:              "usage-cn-gd-dsv41f-2026-12",
			PrepayHold:                 money.MustParse("69.00", "CNY"),
			Proration:                  "per_hour",
			MinBillableHours:           1,
			RetentionRatePerDay:        money.MustParse("13.80", "CNY"),
			RetentionReleaseAfterHours: 48,
		},
	}
	lesseePub, lesseePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	platformPub, err := platform.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Date(2026, 12, 18, 10, 30, 0, 0, time.UTC)

	// New builds are 1.3 (B3-05) with the signed downtime term and verify
	// cleanly.
	c13, err := contract.Build(in)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if c13.SpecVersion != "lease-contract/1.3" || c13.Pricing.Billing.Downtime != "not_billed" {
		t.Fatalf("build = spec %q downtime %q, want 1.3 / not_billed", c13.SpecVersion, c13.Pricing.Billing.Downtime)
	}
	if err := contract.SignAsLessee(&c13, lesseePriv, ts); err != nil {
		t.Fatal(err)
	}
	if err := contract.SignAsLessor(context.Background(), &c13, platform, ts); err != nil {
		t.Fatal(err)
	}
	if err := contract.VerifyContract(c13, lesseePub, platformPub); err != nil {
		t.Fatalf("1.3 VerifyContract: %v", err)
	}

	// A stored 1.1 contract (pre-v1.2, no downtime field, no pricing
	// retention term, no workload engine terms) still validates and verifies
	// under triple-version acceptance.
	c11 := c13
	c11.SpecVersion = "lease-contract/1.1"
	c11.Pricing.Billing.Downtime = ""
	c11.Pricing.Retention = nil
	c11.Workload.EngineVersion = ""
	c11.Workload.EngineImage = ""
	if err := c11.Validate(); err != nil {
		t.Fatalf("stored 1.1 Validate: %v", err)
	}
	if err := contract.SignAsLessee(&c11, lesseePriv, ts); err != nil {
		t.Fatal(err)
	}
	if err := contract.SignAsLessor(context.Background(), &c11, platform, ts); err != nil {
		t.Fatal(err)
	}
	if err := contract.VerifyContract(c11, lesseePub, platformPub); err != nil {
		t.Fatalf("stored 1.1 VerifyContract: %v", err)
	}
	raw11, err := json.Marshal(c11)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw11, []byte(`"downtime"`)) {
		t.Fatalf("1.1 body emits the 1.2 downtime field: %s", raw11)
	}
	if bytes.Contains(raw11, []byte(`"retention"`)) {
		t.Fatalf("1.1 body emits the 1.2 pricing.retention term: %s", raw11)
	}
	if bytes.Contains(raw11, []byte(`"engine_version"`)) || bytes.Contains(raw11, []byte(`"engine_image"`)) {
		t.Fatalf("1.1 body emits the 1.2 workload engine fields: %s", raw11)
	}

	// Cross-version tamper: the 1.1 signatures must not verify against the
	// 1.2 body (different JCS hash), and vice versa after stripping the
	// downtime term from a signed 1.2 body.
	silentlyUpgraded := c11
	silentlyUpgraded.SpecVersion = "lease-contract/1.2"
	if err := contract.VerifyContract(silentlyUpgraded, lesseePub, platformPub); err == nil {
		t.Fatal("1.1 signatures verified against a silently upgraded 1.2 body")
	}
	stripped13 := c13
	stripped13.Pricing.Billing.Downtime = ""
	if err := contract.VerifyContract(stripped13, lesseePub, platformPub); err == nil {
		t.Fatal("1.3 signatures verified against a body with the downtime term stripped")
	} else if !errors.Is(err, contract.ErrInvalidContract) && !errors.Is(err, contract.ErrSignatureInvalid) {
		t.Fatalf("stripped 1.3 verify = %v, want contract/signature rejection", err)
	}
	strippedRetention13 := c13
	strippedRetention13.Pricing.Retention = nil
	if err := contract.VerifyContract(strippedRetention13, lesseePub, platformPub); err == nil {
		t.Fatal("1.3 signatures verified against a body with the retention term stripped")
	} else if !errors.Is(err, contract.ErrInvalidContract) && !errors.Is(err, contract.ErrSignatureInvalid) {
		t.Fatalf("retention-stripped 1.3 verify = %v, want contract/signature rejection", err)
	}

	// 1.3 without its required 1.2+ term, with a different value, 1.1/1.2
	// carrying a newer term (downtime or the B3-05 slot term), or any other
	// version must all be rejected by Validate.
	for name, mutate := range map[string]func(*contract.Contract){
		"1.3 missing downtime":       func(c *contract.Contract) { c.Pricing.Billing.Downtime = "" },
		"1.3 unknown downtime":       func(c *contract.Contract) { c.Pricing.Billing.Downtime = "billed" },
		"1.1 with downtime":          func(c *contract.Contract) { c.SpecVersion = "lease-contract/1.1" },
		"unknown version":            func(c *contract.Contract) { c.SpecVersion = "lease-contract/0.9" },
		"1.3 missing engine version": func(c *contract.Contract) { c.Workload.EngineVersion = "" },
		"1.3 missing engine image":   func(c *contract.Contract) { c.Workload.EngineImage = "" },
		"1.1 with engine terms": func(c *contract.Contract) {
			c.SpecVersion = "lease-contract/1.1"
			c.Pricing.Billing.Downtime = ""
		},
		"1.3 missing retention": func(c *contract.Contract) { c.Pricing.Retention = nil },
		"1.1 with retention": func(c *contract.Contract) {
			c.SpecVersion = "lease-contract/1.1"
			c.Pricing.Billing.Downtime = ""
		},
		"1.2 with period hours": func(c *contract.Contract) {
			c.SpecVersion = "lease-contract/1.2"
			c.Term.PeriodHours = 4
		},
		"1.1 with period hours": func(c *contract.Contract) {
			c.SpecVersion = "lease-contract/1.1"
			c.Pricing.Billing.Downtime = ""
			c.Pricing.Retention = nil
			c.Workload.EngineVersion = ""
			c.Workload.EngineImage = ""
			c.Term.PeriodHours = 4
		},
	} {
		bad := c13
		mutate(&bad)
		if err := bad.Validate(); !errors.Is(err, contract.ErrInvalidContract) {
			t.Fatalf("%s Validate = %v, want ErrInvalidContract", name, err)
		}
	}
}
