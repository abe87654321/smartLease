// Package tokencontract builds, canonicalises, signs and verifies the
// machine-readable TokenContract defined in DESIGN.md §4.1 under the signed
// spec token-contract/1.0. Flow token contracts pay per token: the body has
// no term, no node, no SLA and no data terms, and no rental and no prepay
// hold (unlike lease-contract/1.x). Hashes and signatures cover the RFC 8785
// (JCS) canonical body without the signatures object — the same trust layer
// as lease contracts (IMPLEMENTATION.md §5/§6.11).
package tokencontract

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/region"
)

const (
	// SpecVersion is the token contract schema version (DESIGN.md §4.1).
	SpecVersion = "token-contract/1.0"
	// KindFlow is a pay-per-token contract: no rental, no hold, no term (B1).
	KindFlow = "flow"
	// KindPlan is a prepaid-quota contract. B1 rejects kind plan: the signed
	// quota terms land in B2 (DESIGN.md §4.1).
	KindPlan = "plan"
	// UsageUnit is the signed token usage pricing unit (DESIGN.md §4.1).
	UsageUnit = "per_1M_tokens"
)

var (
	// ErrInvalidContract is returned for malformed token contract bodies or
	// build inputs.
	ErrInvalidContract = errors.New("invalid token contract")
	// ErrInvalidKey is returned for invalid signing keys.
	ErrInvalidKey = errors.New("tokencontract: invalid signing key")
	// ErrSignatureInvalid is returned when a token contract signature is
	// malformed or does not verify against the contract hash and public key.
	ErrSignatureInvalid = errors.New("tokencontract: signature invalid")
)

var (
	contractIDPattern = regexp.MustCompile(`^ct[-_][A-Za-z0-9]+$`)
	regionIDPattern   = regexp.MustCompile(`^[a-z]{2}(?:-[a-z0-9]+)*$`)
	hashPattern       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// TokenContract is the token contract JSON body from DESIGN.md §4.1. A token
// contract has no term, node, SLA or data terms and no rental or prepay hold.
type TokenContract struct {
	ContractID    string        `json:"contract_id"`
	SpecVersion   string        `json:"spec_version"`
	Kind          string        `json:"kind"`
	Region        string        `json:"region"`
	Currency      string        `json:"currency"`
	Parties       Parties       `json:"parties"`
	Authorization Authorization `json:"authorization"`
	Workload      Workload      `json:"workload"`
	Pricing       Pricing       `json:"pricing"`
	Signatures    *Signatures   `json:"signatures,omitempty"`
}

// Parties identifies the lessee agent bound to a wallet and the lessor
// platform.
type Parties struct {
	Wallet     string `json:"wallet"`
	Agent      string `json:"agent"`
	AgentKeyFP string `json:"agent_key_fp"`
	Platform   string `json:"platform"`
}

// Authorization links the contract to the human-approved policy version.
type Authorization struct {
	PolicyRef     string `json:"policy_ref"`
	PolicyVersion int    `json:"policy_version"`
	PolicyHash    string `json:"policy_hash"`
	ApprovedBy    string `json:"approved_by"`
}

// Workload is the pinned model recipe, engine image/version and benchmark
// citation. The workload and region are signed in, so a session can never
// drift to another model, region or price (DESIGN.md §4.1).
type Workload struct {
	Model         string `json:"model"`
	Quant         string `json:"quant"`
	Engine        string `json:"engine"`
	RecipeID      string `json:"recipe_id"`
	EngineImage   string `json:"engine_image"`
	EngineVersion string `json:"engine_version"`
	CtxIn         int    `json:"ctx_in"`
	CtxOut        int    `json:"ctx_out"`
	BenchmarkID   string `json:"benchmark_id"`
}

// Pricing pins the versioned token usage price reference. There is no rental
// and no prepay hold in a token contract (DESIGN.md §4.1).
type Pricing struct {
	Usage Usage `json:"usage"`
}

// Usage is the token usage price reference.
type Usage struct {
	Enabled  bool   `json:"enabled"`
	PriceRef string `json:"price_ref"`
	Unit     string `json:"unit"`
}

// Signatures are the lessee agent, lessor platform and ledger references.
type Signatures struct {
	LesseeAgent contract.Signature        `json:"lessee_agent"`
	Lessor      contract.Signature        `json:"lessor"`
	Ledger      *contract.LedgerSignature `json:"ledger,omitempty"`
}

// BuildInput is the server-side data needed to build a TokenContract body.
// B1 builds flow contracts only: pricing.usage is always enabled with the
// given versioned price reference, and the body carries no rental or hold.
type BuildInput struct {
	ContractID    string
	Region        string
	Parties       Parties
	Authorization Authorization
	Workload      Workload
	UsagePriceRef string
}

// Build validates the server-side inputs and constructs a TokenContract body
// matching DESIGN.md §4.1. The region must be registered and the currency is
// derived from it (hard rule 10). The returned contract is unsigned
// (Signatures nil); its hash is sha256(JCS(body without signatures)). B1
// allows flow only, so the built kind is always KindFlow.
func Build(in BuildInput) (TokenContract, error) {
	reg, err := region.DefaultRegistry().Get(in.Region)
	if err != nil {
		return TokenContract{}, fmt.Errorf("%w: region: %v", ErrInvalidContract, err)
	}
	c := TokenContract{
		ContractID:    in.ContractID,
		SpecVersion:   SpecVersion,
		Kind:          KindFlow,
		Region:        reg.ID,
		Currency:      string(reg.Currency),
		Parties:       in.Parties,
		Authorization: in.Authorization,
		Workload:      in.Workload,
		Pricing: Pricing{
			Usage: Usage{
				Enabled:  true,
				PriceRef: in.UsagePriceRef,
				Unit:     UsageUnit,
			},
		},
	}
	if err := c.Validate(); err != nil {
		return TokenContract{}, err
	}
	return c, nil
}

// Validate checks the token contract body and, when present, the syntax of
// its signatures. Cryptographic verification requires public keys and is
// done by VerifyContract / VerifyLessee / VerifyLessor.
func (c TokenContract) Validate() error {
	if !contractIDPattern.MatchString(c.ContractID) {
		return fmt.Errorf("%w: bad contract_id %q", ErrInvalidContract, c.ContractID)
	}
	if c.SpecVersion != SpecVersion {
		return fmt.Errorf("%w: unsupported spec_version %q (want %s)", ErrInvalidContract, c.SpecVersion, SpecVersion)
	}
	// B1 implements flow only: a token-contract/1.0 body with kind plan is
	// rejected until B2 lands the signed quota terms (DESIGN.md §4.1).
	switch c.Kind {
	case KindFlow:
	case KindPlan:
		return fmt.Errorf("%w: kind %q is not yet available in B1 (plan lands in B2)", ErrInvalidContract, KindPlan)
	default:
		return fmt.Errorf("%w: unknown kind %q (want %s)", ErrInvalidContract, c.Kind, KindFlow)
	}
	if !regionIDPattern.MatchString(c.Region) {
		return fmt.Errorf("%w: bad region %q", ErrInvalidContract, c.Region)
	}
	if _, err := money.ParseCurrency(c.Currency); err != nil {
		return fmt.Errorf("%w: currency: %v", ErrInvalidContract, err)
	}
	// Region isolation (hard rule 10): the currency must match the
	// registered region's currency.
	reg, err := region.DefaultRegistry().Get(c.Region)
	if err != nil {
		return fmt.Errorf("%w: region: %v", ErrInvalidContract, err)
	}
	if string(reg.Currency) != c.Currency {
		return fmt.Errorf("%w: currency %q does not match region %q (%s)", ErrInvalidContract, c.Currency, c.Region, reg.Currency)
	}

	if strings.TrimSpace(c.Parties.Wallet) == "" || strings.TrimSpace(c.Parties.Agent) == "" {
		return fmt.Errorf("%w: parties wallet and agent are required", ErrInvalidContract)
	}
	if !strings.HasPrefix(c.Parties.AgentKeyFP, "ed25519:") || len(c.Parties.AgentKeyFP) <= len("ed25519:") {
		return fmt.Errorf("%w: parties agent_key_fp must be an ed25519 fingerprint", ErrInvalidContract)
	}
	if c.Parties.Platform != contract.Platform {
		return fmt.Errorf("%w: parties platform must be %q", ErrInvalidContract, contract.Platform)
	}

	if strings.TrimSpace(c.Authorization.PolicyRef) == "" {
		return fmt.Errorf("%w: authorization.policy_ref is required", ErrInvalidContract)
	}
	if c.Authorization.PolicyVersion < 1 {
		return fmt.Errorf("%w: authorization.policy_version must be >= 1", ErrInvalidContract)
	}
	if !hashPattern.MatchString(c.Authorization.PolicyHash) {
		return fmt.Errorf("%w: authorization.policy_hash must be sha256:<64 hex>", ErrInvalidContract)
	}
	const approvedPrefix = "human_token (passkey) "
	if !strings.HasPrefix(c.Authorization.ApprovedBy, approvedPrefix) {
		return fmt.Errorf("%w: authorization.approved_by must describe a human_token passkey approval", ErrInvalidContract)
	}
	if _, err := time.Parse(time.RFC3339, strings.TrimPrefix(c.Authorization.ApprovedBy, approvedPrefix)); err != nil {
		return fmt.Errorf("%w: authorization.approved_by timestamp: %v", ErrInvalidContract, err)
	}

	if strings.TrimSpace(c.Workload.Model) == "" || strings.TrimSpace(c.Workload.Quant) == "" ||
		strings.TrimSpace(c.Workload.Engine) == "" || strings.TrimSpace(c.Workload.RecipeID) == "" {
		return fmt.Errorf("%w: workload model, quant, engine and recipe_id are required", ErrInvalidContract)
	}
	if strings.TrimSpace(c.Workload.EngineImage) == "" {
		return fmt.Errorf("%w: workload.engine_image is required", ErrInvalidContract)
	}
	if strings.TrimSpace(c.Workload.EngineVersion) == "" {
		return fmt.Errorf("%w: workload.engine_version is required", ErrInvalidContract)
	}
	if c.Workload.CtxIn <= 0 || c.Workload.CtxOut <= 0 {
		return fmt.Errorf("%w: workload context must be positive", ErrInvalidContract)
	}
	if strings.TrimSpace(c.Workload.BenchmarkID) == "" {
		return fmt.Errorf("%w: workload.benchmark_id is required", ErrInvalidContract)
	}

	// A token contract is priced by tokens only: usage must be enabled with
	// a pinned versioned price reference (DESIGN.md §4.1).
	if !c.Pricing.Usage.Enabled {
		return fmt.Errorf("%w: pricing.usage must be enabled", ErrInvalidContract)
	}
	if strings.TrimSpace(c.Pricing.Usage.PriceRef) == "" {
		return fmt.Errorf("%w: pricing.usage.price_ref is required", ErrInvalidContract)
	}
	if c.Pricing.Usage.Unit != UsageUnit {
		return fmt.Errorf("%w: pricing.usage.unit must be %s", ErrInvalidContract, UsageUnit)
	}

	if c.Signatures != nil {
		if err := signatureShapeError(c.Signatures.LesseeAgent); err != nil {
			return fmt.Errorf("%w: signatures.lessee_agent: %v", ErrInvalidContract, err)
		}
		if err := signatureShapeError(c.Signatures.Lessor); err != nil {
			return fmt.Errorf("%w: signatures.lessor: %v", ErrInvalidContract, err)
		}
		if c.Signatures.Ledger != nil {
			if !hashPattern.MatchString(c.Signatures.Ledger.Hash) {
				return fmt.Errorf("%w: signatures.ledger.hash must be sha256:<64 hex>", ErrInvalidContract)
			}
			if c.Signatures.Ledger.Seq < 1 {
				return fmt.Errorf("%w: signatures.ledger.seq must be >= 1", ErrInvalidContract)
			}
		}
	}
	return nil
}

func signatureShapeError(sig contract.Signature) error {
	if sig.Alg != "ed25519" {
		return fmt.Errorf("unsupported signature algorithm %q", sig.Alg)
	}
	if _, err := time.Parse(time.RFC3339, sig.Ts); err != nil {
		return fmt.Errorf("invalid signature timestamp: %v", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(sig.Sig)
	if err != nil {
		return fmt.Errorf("invalid signature encoding: %v", err)
	}
	if len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("invalid signature length %d", len(raw))
	}
	return nil
}

// CanonicalBody returns the RFC 8785 canonical JSON of the contract body
// without its signatures object.
func CanonicalBody(c TokenContract) ([]byte, error) {
	body := c
	body.Signatures = nil
	if err := body.Validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal: %v", ErrInvalidContract, err)
	}
	canonical, err := canonjson.Canonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: canonicalize: %v", ErrInvalidContract, err)
	}
	return canonical, nil
}

// Hash returns sha256(JCS(body without signatures)).
func Hash(c TokenContract) ([32]byte, error) {
	canonical, err := CanonicalBody(c)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}

// HashString returns the contract hash formatted as "sha256:<hex>".
func HashString(c TokenContract) (string, error) {
	h, err := Hash(c)
	if err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h[:]), nil
}

// SignAsLessee signs the contract hash with the agent's Ed25519 private key
// and attaches the lessee_agent signature. Ed25519 signatures are
// deterministic.
func SignAsLessee(c *TokenContract, priv ed25519.PrivateKey, ts time.Time) error {
	if c == nil {
		return fmt.Errorf("%w: contract is nil", ErrInvalidContract)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: ed25519 private key required", ErrInvalidKey)
	}
	if ts.IsZero() {
		return fmt.Errorf("%w: signing timestamp is required", ErrInvalidContract)
	}
	h, err := Hash(*c)
	if err != nil {
		return err
	}
	sig := contract.Signature{
		Alg: "ed25519",
		Sig: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, h[:])),
		Ts:  ts.UTC().Format(time.RFC3339),
	}
	if c.Signatures == nil {
		c.Signatures = &Signatures{}
	}
	c.Signatures.LesseeAgent = sig
	return nil
}

// SignAsLessor signs the contract hash through the platform Signer
// abstraction (file-based in dev, KMS/HSM in production) and attaches the
// lessor signature.
func SignAsLessor(ctx context.Context, c *TokenContract, signer contract.Signer, ts time.Time) error {
	if c == nil {
		return fmt.Errorf("%w: contract is nil", ErrInvalidContract)
	}
	if signer == nil {
		return fmt.Errorf("%w: platform signer is required", ErrInvalidContract)
	}
	if ctx == nil {
		return fmt.Errorf("%w: context is required", ErrInvalidContract)
	}
	if ts.IsZero() {
		return fmt.Errorf("%w: signing timestamp is required", ErrInvalidContract)
	}
	h, err := Hash(*c)
	if err != nil {
		return err
	}
	raw, err := signer.Sign(ctx, h[:])
	if err != nil {
		return fmt.Errorf("tokencontract: platform sign: %w", err)
	}
	if len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("%w: platform signer returned %d bytes", ErrSignatureInvalid, len(raw))
	}
	sig := contract.Signature{
		Alg: "ed25519",
		Sig: base64.RawURLEncoding.EncodeToString(raw),
		Ts:  ts.UTC().Format(time.RFC3339),
	}
	if c.Signatures == nil {
		c.Signatures = &Signatures{}
	}
	c.Signatures.Lessor = sig
	return nil
}

// VerifySignature verifies an Ed25519 signature over the 32-byte contract
// hash.
func VerifySignature(pub ed25519.PublicKey, hash [32]byte, sig contract.Signature) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid ed25519 public key", ErrSignatureInvalid)
	}
	if err := signatureShapeError(sig); err != nil {
		return fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(sig.Sig)
	if !ed25519.Verify(pub, hash[:], raw) {
		return fmt.Errorf("%w: signature verification failed", ErrSignatureInvalid)
	}
	return nil
}

// VerifyLessee verifies the attached lessee_agent signature against the
// contract's current body hash.
func VerifyLessee(c TokenContract, pub ed25519.PublicKey) error {
	if c.Signatures == nil {
		return fmt.Errorf("%w: missing signatures", ErrSignatureInvalid)
	}
	h, err := Hash(c)
	if err != nil {
		return err
	}
	return VerifySignature(pub, h, c.Signatures.LesseeAgent)
}

// VerifyLessor verifies the attached lessor signature against the contract's
// current body hash.
func VerifyLessor(c TokenContract, pub ed25519.PublicKey) error {
	if c.Signatures == nil {
		return fmt.Errorf("%w: missing signatures", ErrSignatureInvalid)
	}
	h, err := Hash(c)
	if err != nil {
		return err
	}
	return VerifySignature(pub, h, c.Signatures.Lessor)
}

// VerifyContract validates the body and verifies both the lessee agent and
// lessor platform signatures over the JCS contract hash.
func VerifyContract(c TokenContract, lesseePub, lessorPub ed25519.PublicKey) error {
	body := c
	body.Signatures = nil
	if err := body.Validate(); err != nil {
		return err
	}
	if err := VerifyLessee(c, lesseePub); err != nil {
		return err
	}
	return VerifyLessor(c, lessorPub)
}

// AttachLedger anchors the signed contract to a ledger entry (hash + seq).
// The ledger reference is outside the signed body hash.
func AttachLedger(c *TokenContract, ledgerHash [32]byte, seq int64) error {
	if c == nil {
		return fmt.Errorf("%w: contract is nil", ErrInvalidContract)
	}
	if seq < 1 {
		return fmt.Errorf("%w: ledger seq must be >= 1", ErrInvalidContract)
	}
	if c.Signatures == nil {
		return fmt.Errorf("%w: contract must be signed before attaching a ledger entry", ErrInvalidContract)
	}
	if err := c.Validate(); err != nil {
		return err
	}
	c.Signatures.Ledger = &contract.LedgerSignature{
		Hash: "sha256:" + hex.EncodeToString(ledgerHash[:]),
		Seq:  seq,
	}
	return nil
}
