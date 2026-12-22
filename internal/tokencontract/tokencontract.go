// Package tokencontract builds, canonicalises, signs and verifies the
// machine-readable TokenContract defined in DESIGN.md §4.1 under the signed
// spec token-contract/2.0. Flow token contracts pay per token: the body has
// no term, no node, no SLA and no data terms, and no rental and no prepay
// hold (unlike lease-contract/1.x). Plan token contracts are prepaid quotas:
// the same body plus the signed plan term (quota, valid days, limits,
// server-computed price, overflow policy, throughput guarantee). Hashes and
// signatures cover the RFC 8785 (JCS) canonical body without the signatures
// object — the same trust layer as lease contracts (IMPLEMENTATION.md
// §5/§6.11).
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
	// 2.0 encodes the signed throughput-guarantee decimals (floors and credit
	// tier thresholds) as exact decimal strings, never JSON numbers, so no
	// generated float32 client can round them. 1.0 is intentionally not
	// accepted (pre-launch clean break).
	SpecVersion = "token-contract/2.0"
	// KindFlow is a pay-per-token contract: no rental, no hold, no term (B1).
	KindFlow = "flow"
	// KindPlan is a prepaid-quota contract carrying the signed plan term
	// (B2, DESIGN.md §4.1).
	KindPlan = "plan"
	// UsageUnit is the signed token usage pricing unit (DESIGN.md §4.1).
	UsageUnit = "per_1M_tokens"
	// OverflowFlow and OverflowHardStop are the signed plan overflow
	// policies (DESIGN.md §4.1): overflow tokens are charged at the pinned
	// usage price, or absorbed with the plan throttled at zero remaining.
	OverflowFlow     = "flow"
	OverflowHardStop = "hard_stop"
	// DefaultGuaranteeWindowMinutes is the throughput guarantee window the
	// builder signs in when the plan term leaves it unset (DESIGN.md §4.1,
	// IMPLEMENTATION.md §6.13).
	DefaultGuaranteeWindowMinutes = 60
	// Guarantee metric names in the signed credit tiers (DESIGN.md §4.1,
	// decision A).
	MetricDecodeShortfallPct = "decode_shortfall_pct"
	MetricTTFTRatio          = "ttft_ratio"
)

const (
	// maxQuotaTokens bounds one signed quota bucket (IMPLEMENTATION.md §6.13).
	maxQuotaTokens int64 = 1_000_000_000_000 // 10^12
	// maxValidDays bounds plan.valid_days (IMPLEMENTATION.md §6.13).
	maxValidDays = 365
	// maxPlanConcurrency bounds plan.max_concurrency (IMPLEMENTATION.md §6.13).
	maxPlanConcurrency = 1024
	// Signed guarantee window bounds (IMPLEMENTATION.md §6.13).
	minGuaranteeWindowMinutes = 1
	maxGuaranteeWindowMinutes = 1440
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
// contract has no term, node, SLA or data terms and no rental or prepay
// hold. The plan term is present for kind plan only: a flow body carries no
// "plan" key and a plan body must carry the full signed term.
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
	Plan          *Plan         `json:"plan,omitempty"`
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

// Quota is the signed prepaid token quota per bucket (DESIGN.md §4.1).
type Quota struct {
	In    int64 `json:"in"`
	Out   int64 `json:"out"`
	Cache int64 `json:"cache"`
}

// CreditTier is one signed throughput-guarantee breach tier: when the
// measured metric reaches Threshold, CreditPct of the window's pro-rata plan
// fee is credited (DESIGN.md §4.1, decision A).
type CreditTier struct {
	Metric    string           `json:"metric"`
	Threshold contract.Decimal `json:"threshold"`
	CreditPct int              `json:"credit_pct"`
}

// MarshalJSON encodes the threshold as an exact decimal JSON string
// (token-contract/2.0).
func (t CreditTier) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Metric    string `json:"metric"`
		Threshold string `json:"threshold"`
		CreditPct int    `json:"credit_pct"`
	}{Metric: t.Metric, Threshold: t.Threshold.String(), CreditPct: t.CreditPct})
}

// UnmarshalJSON requires a quoted exact decimal string for the threshold;
// JSON numbers (the old token-contract/1.0 float32 trap) are rejected.
func (t *CreditTier) UnmarshalJSON(data []byte) error {
	var raw struct {
		Metric    string  `json:"metric"`
		Threshold *string `json:"threshold"`
		CreditPct int     `json:"credit_pct"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("%w: credit tier: %v", ErrInvalidContract, err)
	}
	if raw.Threshold == nil {
		return fmt.Errorf("%w: credit_tiers[].threshold must be an exact decimal string", ErrInvalidContract)
	}
	th, err := contract.DecimalFromStringPlain(*raw.Threshold)
	if err != nil {
		return fmt.Errorf("%w: credit_tiers[].threshold: %v", ErrInvalidContract, err)
	}
	t.Metric = raw.Metric
	t.Threshold = th
	t.CreditPct = raw.CreditPct
	return nil
}

// StandardCreditTiers is the exact decision-A tier set signed into every plan
// — server-populated, never client-set: decode shortfall any → 10 %, ≥ 10 %
// → 25 %, ≥ 20 % → 50 %; TTFT ratio > 1.1× → 25 %, > 1.25× → 50 % (DESIGN.md
// §4.1; IMPLEMENTATION.md §6.13/§6.14). Validate rejects any other set.
var StandardCreditTiers = []CreditTier{
	{Metric: MetricDecodeShortfallPct, Threshold: contract.MustDecimal("0"), CreditPct: 10},
	{Metric: MetricDecodeShortfallPct, Threshold: contract.MustDecimal("10"), CreditPct: 25},
	{Metric: MetricDecodeShortfallPct, Threshold: contract.MustDecimal("20"), CreditPct: 50},
	{Metric: MetricTTFTRatio, Threshold: contract.MustDecimal("1.1"), CreditPct: 25},
	{Metric: MetricTTFTRatio, Threshold: contract.MustDecimal("1.25"), CreditPct: 50},
}

// ThroughputGuarantee is the signed decision-A throughput guarantee (B2):
// floors copied from the pinned benchmark — the same one cited by
// workload.benchmark_id, so the floor never exceeds quoted performance
// (DESIGN.md §4.1/§4.5) — plus the standard breach credit tiers.
type ThroughputGuarantee struct {
	BenchmarkID   string           `json:"benchmark_id"`
	MinDecodeTokS contract.Decimal `json:"min_decode_tok_s"`
	MaxTTFTMs     contract.Decimal `json:"max_ttft_ms"`
	WindowMinutes int              `json:"window_minutes"`
	CreditTiers   []CreditTier     `json:"credit_tiers"`
}

// MarshalJSON encodes the guarantee floors as exact decimal JSON strings
// (token-contract/2.0); credit tiers carry string thresholds via their own
// MarshalJSON.
func (g ThroughputGuarantee) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		BenchmarkID   string       `json:"benchmark_id"`
		MinDecodeTokS string       `json:"min_decode_tok_s"`
		MaxTTFTMs     string       `json:"max_ttft_ms"`
		WindowMinutes int          `json:"window_minutes"`
		CreditTiers   []CreditTier `json:"credit_tiers"`
	}{
		BenchmarkID:   g.BenchmarkID,
		MinDecodeTokS: g.MinDecodeTokS.String(),
		MaxTTFTMs:     g.MaxTTFTMs.String(),
		WindowMinutes: g.WindowMinutes,
		CreditTiers:   g.CreditTiers,
	})
}

// UnmarshalJSON requires quoted exact decimal strings for the floors and
// rejects numeric fields fail-closed.
func (g *ThroughputGuarantee) UnmarshalJSON(data []byte) error {
	var raw struct {
		BenchmarkID   string       `json:"benchmark_id"`
		MinDecodeTokS *string      `json:"min_decode_tok_s"`
		MaxTTFTMs     *string      `json:"max_ttft_ms"`
		WindowMinutes int          `json:"window_minutes"`
		CreditTiers   []CreditTier `json:"credit_tiers"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("%w: throughput_guarantee: %v", ErrInvalidContract, err)
	}
	if raw.MinDecodeTokS == nil {
		return fmt.Errorf("%w: plan.throughput_guarantee.min_decode_tok_s must be an exact decimal string", ErrInvalidContract)
	}
	if raw.MaxTTFTMs == nil {
		return fmt.Errorf("%w: plan.throughput_guarantee.max_ttft_ms must be an exact decimal string", ErrInvalidContract)
	}
	minDecode, err := contract.DecimalFromStringPlain(*raw.MinDecodeTokS)
	if err != nil {
		return fmt.Errorf("%w: plan.throughput_guarantee.min_decode_tok_s: %v", ErrInvalidContract, err)
	}
	maxTTFT, err := contract.DecimalFromStringPlain(*raw.MaxTTFTMs)
	if err != nil {
		return fmt.Errorf("%w: plan.throughput_guarantee.max_ttft_ms: %v", ErrInvalidContract, err)
	}
	g.BenchmarkID = raw.BenchmarkID
	g.MinDecodeTokS = minDecode
	g.MaxTTFTMs = maxTTFT
	g.WindowMinutes = raw.WindowMinutes
	g.CreditTiers = raw.CreditTiers
	return nil
}

// Plan is the signed plan term of a kind-plan token contract (DESIGN.md
// §4.1, B2): a prepaid quota at a server-computed price, with overflow
// policy and throughput guarantee. The body's pricing.usage.price_ref stays
// pinned: it is the price at which overflow tokens are charged under
// overflow_policy flow.
type Plan struct {
	Quota               Quota               `json:"quota"`
	ValidDays           int                 `json:"valid_days"`
	MaxConcurrency      int                 `json:"max_concurrency"`
	MaxContext          int                 `json:"max_context"`
	Price               money.Amount        `json:"price"`
	OverflowPolicy      string              `json:"overflow_policy"`
	ThroughputGuarantee ThroughputGuarantee `json:"throughput_guarantee"`
}

// BuildInput is the server-side data needed to build a TokenContract body.
// pricing.usage is always enabled with the given versioned price reference,
// and the body carries no rental or hold.
type BuildInput struct {
	ContractID    string
	Region        string
	Parties       Parties
	Authorization Authorization
	Workload      Workload
	UsagePriceRef string
}

// PlanBuildInput is the server-side data needed to build a kind-plan
// TokenContract body (B2, DESIGN.md §4.1). BuildInput carries the common
// fields; Plan must be the complete signed plan term: the price is the
// server-computed exact quota × per-1M sum for the pinned usage.price_ref
// (the client can never set it — tampering fails verification), and the
// throughput guarantee carries the floors copied from the workload's pinned
// benchmark with the standard credit tiers (StandardCreditTiers). A zero
// ThroughputGuarantee.WindowMinutes is replaced with the default (60) before
// signing; a nil or non-standard CreditTiers set is rejected.
type PlanBuildInput struct {
	BuildInput
	Plan Plan
}

// Build validates the server-side inputs and constructs an unsigned kind-flow
// TokenContract body matching DESIGN.md §4.1. The region must be registered
// and the currency is derived from it (hard rule 10). The returned contract
// is unsigned (Signatures nil); its hash is sha256(JCS(body without
// signatures)). The flow body carries no plan term.
func Build(in BuildInput) (TokenContract, error) {
	return buildWithKind(in, KindFlow, nil)
}

// BuildPlan validates the server-side inputs and constructs an unsigned
// kind-plan TokenContract body matching DESIGN.md §4.1. The region must be
// registered and the currency is derived from it (hard rule 10); the plan
// term must satisfy the same exact rules as Validate (positive in/out quota,
// non-negative cache, quota/valid_days/max_concurrency bounds, max_context
// <= workload ctx_in, non-negative price in the region currency, overflow
// enum, benchmark-matched positive guarantee floors, window bounds and the
// standard credit tiers). The returned contract is unsigned; its hash is
// sha256(JCS(body without signatures)) over the full body, plan term
// included.
func BuildPlan(in PlanBuildInput) (TokenContract, error) {
	plan := in.Plan
	if plan.ThroughputGuarantee.WindowMinutes == 0 {
		plan.ThroughputGuarantee.WindowMinutes = DefaultGuaranteeWindowMinutes
	}
	return buildWithKind(in.BuildInput, KindPlan, &plan)
}

func buildWithKind(in BuildInput, kind string, plan *Plan) (TokenContract, error) {
	reg, err := region.DefaultRegistry().Get(in.Region)
	if err != nil {
		return TokenContract{}, fmt.Errorf("%w: region: %v", ErrInvalidContract, err)
	}
	c := TokenContract{
		ContractID:    in.ContractID,
		SpecVersion:   SpecVersion,
		Kind:          kind,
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
		Plan: plan,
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
	// Kind guards (DESIGN.md §4.1, B2 lifts the B1 plan rejection): a flow
	// body carries no plan term, and a plan body requires the full signed
	// plan term.
	switch c.Kind {
	case KindFlow:
		if c.Plan != nil {
			return fmt.Errorf("%w: kind %q must not carry a plan term", ErrInvalidContract, KindFlow)
		}
	case KindPlan:
		if c.Plan == nil {
			return fmt.Errorf("%w: kind %q requires the signed plan term", ErrInvalidContract, KindPlan)
		}
		if err := validatePlan(c, c.Plan); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: unknown kind %q (want %s or %s)", ErrInvalidContract, c.Kind, KindFlow, KindPlan)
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

// validatePlan checks the signed plan term's exact rules (DESIGN.md §4.1,
// IMPLEMENTATION.md §6.13). The price is the server-computed exact quota ×
// per-1M sum for the pinned usage.price_ref, computed by the builder (B2-04
// pricing.Catalog.PlanPrice) from the catalog: this package has no catalog
// access, so Validate enforces the body-side rules (non-negative, region
// currency); after signing, any price change fails the JCS hash and both
// signatures.
func validatePlan(c TokenContract, p *Plan) error {
	q := p.Quota
	if q.In <= 0 {
		return fmt.Errorf("%w: plan.quota.in must be positive", ErrInvalidContract)
	}
	if q.Out <= 0 {
		return fmt.Errorf("%w: plan.quota.out must be positive", ErrInvalidContract)
	}
	if q.Cache < 0 {
		return fmt.Errorf("%w: plan.quota.cache must be non-negative", ErrInvalidContract)
	}
	for _, bq := range []struct {
		name string
		v    int64
	}{{name: "in", v: q.In}, {name: "out", v: q.Out}, {name: "cache", v: q.Cache}} {
		if bq.v > maxQuotaTokens {
			return fmt.Errorf("%w: plan.quota.%s must be <= 10^12", ErrInvalidContract, bq.name)
		}
	}
	if p.ValidDays < 1 || p.ValidDays > maxValidDays {
		return fmt.Errorf("%w: plan.valid_days must be 1..%d", ErrInvalidContract, maxValidDays)
	}
	if p.MaxConcurrency < 1 || p.MaxConcurrency > maxPlanConcurrency {
		return fmt.Errorf("%w: plan.max_concurrency must be 1..%d", ErrInvalidContract, maxPlanConcurrency)
	}
	if p.MaxContext < 1 || p.MaxContext > c.Workload.CtxIn {
		return fmt.Errorf("%w: plan.max_context must be 1..workload ctx_in (%d)", ErrInvalidContract, c.Workload.CtxIn)
	}
	// price: typed Money (exact decimal + ISO 4217), signed in; hard rule 10
	// — the currency must match the registered region's currency.
	if !p.Price.Valid() {
		return fmt.Errorf("%w: plan.price must be a valid typed amount {amount, currency}", ErrInvalidContract)
	}
	if p.Price.IsNegative() {
		return fmt.Errorf("%w: plan.price must be non-negative", ErrInvalidContract)
	}
	if string(p.Price.Currency()) != c.Currency {
		return fmt.Errorf("%w: plan.price currency %q does not match region %q (%s)", ErrInvalidContract, p.Price.Currency(), c.Region, c.Currency)
	}
	switch p.OverflowPolicy {
	case OverflowFlow, OverflowHardStop:
	default:
		return fmt.Errorf("%w: plan.overflow_policy must be %q or %q", ErrInvalidContract, OverflowFlow, OverflowHardStop)
	}
	return validateThroughputGuarantee(c, p.ThroughputGuarantee)
}

// validateThroughputGuarantee checks the signed decision-A guarantee: the
// floors come from the same benchmark cited by workload.benchmark_id (so the
// floor never exceeds quoted performance, DESIGN.md §4.5), the floors are
// positive exact decimals, the window is bounded, and the credit tiers are
// exactly the standard set.
func validateThroughputGuarantee(c TokenContract, g ThroughputGuarantee) error {
	if strings.TrimSpace(g.BenchmarkID) == "" {
		return fmt.Errorf("%w: plan.throughput_guarantee.benchmark_id is required", ErrInvalidContract)
	}
	if g.BenchmarkID != c.Workload.BenchmarkID {
		return fmt.Errorf("%w: plan.throughput_guarantee.benchmark_id %q must equal workload.benchmark_id %q", ErrInvalidContract, g.BenchmarkID, c.Workload.BenchmarkID)
	}
	if !g.MinDecodeTokS.Decimal().IsPositive() {
		return fmt.Errorf("%w: plan.throughput_guarantee.min_decode_tok_s must be positive", ErrInvalidContract)
	}
	if !g.MaxTTFTMs.Decimal().IsPositive() {
		return fmt.Errorf("%w: plan.throughput_guarantee.max_ttft_ms must be positive", ErrInvalidContract)
	}
	if g.WindowMinutes < minGuaranteeWindowMinutes || g.WindowMinutes > maxGuaranteeWindowMinutes {
		return fmt.Errorf("%w: plan.throughput_guarantee.window_minutes must be %d..%d", ErrInvalidContract, minGuaranteeWindowMinutes, maxGuaranteeWindowMinutes)
	}
	if !creditTiersEqual(g.CreditTiers, StandardCreditTiers) {
		return fmt.Errorf("%w: plan.throughput_guarantee.credit_tiers must be the standard %d-tier set (DESIGN.md §4.1)", ErrInvalidContract, len(StandardCreditTiers))
	}
	return nil
}

func creditTiersEqual(a, b []CreditTier) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range b {
		if a[i].Metric != b[i].Metric || a[i].CreditPct != b[i].CreditPct || !a[i].Threshold.Equal(b[i].Threshold) {
			return false
		}
	}
	return true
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
