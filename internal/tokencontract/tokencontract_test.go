package tokencontract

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

// TestBuildHappyPath pins the B1 flow shape: kind flow, region-derived
// currency, enabled per_1M_tokens usage pricing, no rental/hold fields,
// unsigned body.
func TestBuildHappyPath(t *testing.T) {
	in := validInput()
	c := mustBuild(t, in)

	if SpecVersion != "token-contract/1.0" || KindFlow != "flow" || KindPlan != "plan" {
		t.Fatalf("constants = %q/%q/%q, want token-contract/1.0/flow/plan", SpecVersion, KindFlow, KindPlan)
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

// TestValidateRejects pins body-level rules: exact spec version, kind flow
// only in B1 (plan rejected until B2, DESIGN.md §4.1), region/currency
// consistency, usage unit/enabled/price_ref, signature shape.
func TestValidateRejects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*TokenContract)
	}{
		{"wrong spec_version", func(c *TokenContract) { c.SpecVersion = "token-contract/0.9" }},
		{"lease spec_version", func(c *TokenContract) { c.SpecVersion = "lease-contract/1.2" }},
		{"unknown kind", func(c *TokenContract) { c.Kind = "lease" }},
		{"empty kind", func(c *TokenContract) { c.Kind = "" }},
		{"plan kind rejected in B1", func(c *TokenContract) { c.Kind = KindPlan }},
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
	// plan: B1 rejects it in Validate, which is pinned in TestValidateRejects.)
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
