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

	// Any semantic change must change the hash.
	for name, mutate := range map[string]func(*tokencontract.TokenContract){
		"price_ref changed": func(c *tokencontract.TokenContract) { c.Pricing.Usage.PriceRef = "usage-cn-gd-2027-01" },
		"kind changed":      func(c *tokencontract.TokenContract) { c.Kind = tokencontract.KindPlan },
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

	// Smuggled rental/hold fields cannot ride along: they are dropped on
	// decode and cannot change the signed body hash.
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
		t.Fatalf("smuggled rental/hold fields changed the signed hash: %x vs %x", smuggledHash, h)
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

// SI-27 (B1): flow is the only buildable kind; the package rejects unknown
// kinds and lease spec versions, and a body with a stripped or foreign
// spec_version fails validation.
func TestSec_SI27_TokenContractSpecAndKindGuards(t *testing.T) {
	c := si27TokenContractFixture(t)
	if c.Kind != tokencontract.KindFlow {
		t.Fatalf("build kind = %q, want flow (B1 allows flow only)", c.Kind)
	}

	for name, mutate := range map[string]func(*tokencontract.TokenContract){
		"unknown kind":       func(c *tokencontract.TokenContract) { c.Kind = "lease" },
		"empty kind":         func(c *tokencontract.TokenContract) { c.Kind = "" },
		"lease spec version": func(c *tokencontract.TokenContract) { c.SpecVersion = "lease-contract/1.2" },
		"old spec version":   func(c *tokencontract.TokenContract) { c.SpecVersion = "token-contract/0.9" },
		"currency swapped":   func(c *tokencontract.TokenContract) { c.Currency = "USD" },
		"usage disabled":     func(c *tokencontract.TokenContract) { c.Pricing.Usage.Enabled = false },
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
