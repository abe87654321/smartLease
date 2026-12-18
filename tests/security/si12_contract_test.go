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
			RatePerDayList:   money.MustParse("69.00", "CNY"),
			TOUEnabled:       true,
			TOUScheduleRef:   "tou-cn-gd-2026",
			UsageEnabled:     true,
			UsagePriceRef:    "usage-cn-gd-2026-12",
			PrepayHold:       money.MustParse("69.00", "CNY"),
			Proration:        "per_hour",
			MinBillableHours: 1,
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
