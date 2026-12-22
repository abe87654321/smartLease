// Package contract builds, canonicalises, signs and verifies the machine-readable
// LeaseContract defined in DESIGN.md §4.1. Hashes and signatures cover the
// RFC 8785 (JCS) canonical body without the signatures object
// (IMPLEMENTATION.md §5 contracts.body_hash).
package contract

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

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/region"
)

const (
	// SpecVersionV11 is the v1.1 LeaseContract schema version. Stored 1.1
	// bodies (without the 1.2 terms) keep their signed meaning: validation
	// and verification accept them unchanged (DESIGN.md §4.1).
	SpecVersionV11 = "lease-contract/1.1"
	// SpecVersionV12 is the v1.2 LeaseContract schema version: the signed
	// pricing.billing.downtime term (C-5), the workload engine pin
	// (workload.engine_image + engine_version, C-4) and pricing.retention
	// (C-1). Stored 1.2 bodies keep their signed meaning and are accepted
	// unchanged.
	SpecVersionV12 = "lease-contract/1.2"
	// SpecVersion is the current LeaseContract schema version (DESIGN.md §4.1).
	// lease-contract/1.3 adds the B3-05 short-slot term: term.period_hours
	// (whole hours, omitempty; 0 = day-based lease). Slot contracts are
	// whole-hour windows on the lessor sale calendar; period_days keeps
	// ceil(period_hours/24) so every day-based consumer is unchanged.
	SpecVersion = "lease-contract/1.3"
	// DowntimeNotBilled is the v1.2 (C-5) signed billing term: a completed
	// hour marked down by the platform probe is not billed.
	DowntimeNotBilled = "not_billed"
	// Platform is the lessor platform identifier in every contract.
	Platform = "ql"
	// DefaultRenewalNoticeHours is used when the caller does not set a notice
	// window in the renewal snapshot.
	DefaultRenewalNoticeHours = 24
)

const (
	terminationByLessee = "anytime; unused prepay_hold refunded pro-rata (per hour, min 1 billable hour) within 24h"
	terminationByLessor = ">=24h notice; full refund of unused period; emergency (security/legal) may be immediate with full refund"
)

var (
	// ErrInvalidContract is returned for malformed contract bodies or build inputs.
	ErrInvalidContract = errors.New("invalid contract")
	// ErrInvalidKey is returned for invalid signing keys or key files.
	ErrInvalidKey = errors.New("contract: invalid signing key")
	// ErrSignatureInvalid is returned when a contract signature is malformed or
	// does not verify against the contract hash and public key.
	ErrSignatureInvalid = errors.New("contract: signature invalid")
)

var (
	contractIDPattern = regexp.MustCompile(`^ct[-_][A-Za-z0-9]+$`)
	regionIDPattern   = regexp.MustCompile(`^[a-z]{2}(?:-[a-z0-9]+)*$`)
	jurisdictionRe    = regexp.MustCompile(`^[A-Z]{2}$`)
	hashPattern       = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	decimalPattern    = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$`)
)

// Decimal is an exact decimal JSON number for contract amounts. It is backed by
// shopspring/decimal and never uses binary floating point (SI-1).
type Decimal struct {
	value decimal.Decimal
}

// DecimalFromString parses a plain decimal string (no exponent) within the
// numeric(20,6) bounds used by the platform.
func DecimalFromString(s string) (Decimal, error) {
	d, err := DecimalFromStringPlain(s)
	if err != nil {
		return Decimal{}, err
	}
	if err := d.validateJCS(); err != nil {
		return Decimal{}, err
	}
	return d, nil
}

// DecimalFromStringPlain parses a plain decimal string (no exponent) within
// the numeric(20,6) bounds WITHOUT requiring the value to survive RFC 8785
// number canonicalization. It is used by specs (token-contract/2.0) that
// encode exact decimals as JSON strings, where no IEEE-754 round-trip is
// involved; lease-contract amounts keep using DecimalFromString.
func DecimalFromStringPlain(s string) (Decimal, error) {
	if !decimalPattern.MatchString(s) {
		return Decimal{}, fmt.Errorf("%w: invalid decimal %q", ErrInvalidContract, s)
	}
	unsigned := strings.TrimPrefix(s, "-")
	intPart, fracPart, _ := strings.Cut(unsigned, ".")
	if len(strings.TrimLeft(intPart, "0")) > 14 || len(fracPart) > 6 {
		return Decimal{}, fmt.Errorf("%w: decimal %q exceeds numeric(20,6)", ErrInvalidContract, s)
	}
	v, err := decimal.NewFromString(s)
	if err != nil {
		return Decimal{}, fmt.Errorf("%w: invalid decimal %q", ErrInvalidContract, s)
	}
	return Decimal{value: v}, nil
}

// validateJCS enforces that the exact decimal value is unchanged by RFC 8785
// JCS number canonicalization. The signed/hashed form is JCS (which serializes
// JSON numbers as IEEE 754 doubles), so two distinct amounts can never share a
// contract hash.
func (d Decimal) validateJCS() error {
	s := d.value.String()
	if !decimalPattern.MatchString(s) {
		return fmt.Errorf("%w: invalid decimal %q", ErrInvalidContract, s)
	}
	canonical, err := canonjson.Canonicalize([]byte(s))
	if err != nil {
		return fmt.Errorf("%w: decimal %q: %v", ErrInvalidContract, s, err)
	}
	canonicalValue, err := decimal.NewFromString(string(canonical))
	if err != nil || !canonicalValue.Equal(d.value) {
		return fmt.Errorf("%w: decimal %q is not exactly representable as a JCS number", ErrInvalidContract, s)
	}
	return nil
}

// MustDecimal is DecimalFromString for constants; it panics on invalid input.
func MustDecimal(s string) Decimal {
	d, err := DecimalFromString(s)
	if err != nil {
		panic(err)
	}
	return d
}

// DecimalFromAmount converts an exact money.Amount value into a contract
// Decimal, rejecting values not exactly preserved by JCS canonicalization.
// Currency validation is the caller's responsibility.
func DecimalFromAmount(a money.Amount) (Decimal, error) {
	d := Decimal{value: a.Decimal()}
	if err := d.validateJCS(); err != nil {
		return Decimal{}, err
	}
	return d, nil
}

// Decimal returns the underlying exact decimal value.
func (d Decimal) Decimal() decimal.Decimal { return d.value }

// String returns the exact decimal string without quotes.
func (d Decimal) String() string { return d.value.String() }

// Equal reports whether two decimals have the same numeric value.
func (d Decimal) Equal(other Decimal) bool { return d.value.Equal(other.value) }

// MarshalJSON encodes the value as an unquoted JSON number.
func (d Decimal) MarshalJSON() ([]byte, error) {
	s := d.value.String()
	if !decimalPattern.MatchString(s) {
		return nil, fmt.Errorf("%w: cannot encode decimal %q", ErrInvalidContract, s)
	}
	return []byte(s), nil
}

// UnmarshalJSON decodes an unquoted JSON number into an exact decimal, rejecting
// strings, booleans, exponents and out-of-range values.
func (d *Decimal) UnmarshalJSON(data []byte) error {
	if d == nil {
		return fmt.Errorf("%w: nil decimal destination", ErrInvalidContract)
	}
	parsed, err := DecimalFromString(string(data))
	if err != nil {
		return err
	}
	*d = parsed
	return nil
}

// BuildInput is the server-side data needed to build a LeaseContract body.
// Monetary inputs are exact money.Amount values in the region's currency.
type BuildInput struct {
	ContractID    string
	Region        region.Region
	WalletID      string
	AgentID       string
	AgentKeyFP    string
	NodeClass     string
	NodeTrust     nodes.Trust
	LocationClass nodes.LocationClass
	Network       Network

	PolicyRef     string
	PolicyVersion int
	PolicyHash    string
	ApprovedAt    time.Time

	Workload Workload
	Term     TermInput
	Pricing  PricingInput
	// SLA overrides the standard SLA profile when non-nil.
	SLA *SLA
}

// TermInput carries the lease period and renewal snapshot inputs.
type TermInput struct {
	Start      time.Time
	PeriodDays int
	// PeriodHours is the B3-05 short-slot length in whole hours (0 =
	// day-based lease). When set, PeriodDays must equal CeilPeriodDays
	// (PeriodHours) and Start must be hour-aligned (UTC).
	PeriodHours int
	Renewal     RenewalInput
}

// RenewalInput carries the policy renewal snapshot inputs.
type RenewalInput struct {
	Mode                           string
	RenewPeriodDays                int
	MaxCostPerRenewal              money.Amount
	IfLastPeriodActualCostPerDayLe *money.Amount
	IfSLARolling7dGe               string
	StopAfter                      string
	NoticeHoursBeforeExpiry        int
}

// PricingInput carries the quoted pricing references and hold amount.
type PricingInput struct {
	RatePerDayList   money.Amount
	TOUEnabled       bool
	TOUScheduleRef   string
	UsageEnabled     bool
	UsagePriceRef    string
	PrepayHold       money.Amount
	Proration        string
	MinBillableHours int
	// RetentionRatePerDay is the v1.2 (C-1) suspended-lease daily rate in the
	// region's currency (list rate x pricing.RetentionRateMultiplier, rounded
	// to region minor units). Required for every build: v1.2 bodies always
	// carry the signed pricing.retention term.
	RetentionRatePerDay money.Amount
	// RetentionReleaseAfterHours is the signed suspension window in hours
	// (>= 1); the platform default is pricing.DefaultSuspendReleaseHours.
	RetentionReleaseAfterHours int
}

// Contract is the LeaseContract JSON body from DESIGN.md §4.1.
type Contract struct {
	ContractID    string        `json:"contract_id"`
	SpecVersion   string        `json:"spec_version"`
	Region        string        `json:"region"`
	Currency      string        `json:"currency"`
	Parties       Parties       `json:"parties"`
	Authorization Authorization `json:"authorization"`
	Node          Node          `json:"node"`
	Workload      Workload      `json:"workload"`
	Term          Term          `json:"term"`
	Pricing       Pricing       `json:"pricing"`
	SLA           SLA           `json:"sla"`
	DataTerms     DataTerms     `json:"data_terms"`
	Termination   Termination   `json:"termination"`
	Signatures    *Signatures   `json:"signatures,omitempty"`
}

// Parties identifies the lessee agent and the lessor platform.
type Parties struct {
	Lessee Lessee `json:"lessee"`
	Lessor Lessor `json:"lessor"`
}

// Lessee is the renting agent bound to a wallet.
type Lessee struct {
	Wallet     string `json:"wallet"`
	Agent      string `json:"agent"`
	AgentKeyFP string `json:"agent_key_fp"`
}

// Lessor is the platform offering a node class.
type Lessor struct {
	Platform  string `json:"platform"`
	NodeClass string `json:"node_class"`
	NodeTrust string `json:"node_trust"`
}

// Authorization links the contract to the human-approved policy version.
type Authorization struct {
	PolicyRef     string `json:"policy_ref"`
	PolicyVersion int    `json:"policy_version"`
	PolicyHash    string `json:"policy_hash"`
	ApprovedBy    string `json:"approved_by"`
}

// Node describes placement, SLA profile, network and tenancy.
type Node struct {
	LocationClass string  `json:"location_class"`
	SLAProfile    string  `json:"sla_profile"`
	Network       Network `json:"network"`
	Tenancy       string  `json:"tenancy"`
}

// Network is the tunnel configuration; frp routes by SNI with TLS passthrough.
type Network struct {
	Mode         string `json:"mode"`
	TunnelRegion string `json:"tunnel_region,omitempty"`
	TLS          string `json:"tls,omitempty"`
}

// Workload is the deployed model recipe and benchmark citation.
// EngineImage and EngineVersion are the lease-contract/1.2 (C-4) signed terms
// (DESIGN.md §4.1); the omitempty tags keep stored 1.1 bodies byte-identical
// to pre-v1.2 output.
type Workload struct {
	Model         string `json:"model"`
	Quant         string `json:"quant"`
	Engine        string `json:"engine"`
	RecipeID      string `json:"recipe_id"`
	EngineImage   string `json:"engine_image,omitempty"`
	EngineVersion string `json:"engine_version,omitempty"`
	CtxIn         int    `json:"ctx_in"`
	CtxOut        int    `json:"ctx_out"`
	BenchmarkID   string `json:"benchmark_id"`
}

// Term is the lease period and renewal snapshot.
type Term struct {
	Start      string `json:"start"`
	PeriodDays int    `json:"period_days"`
	// PeriodHours is the B3-05 short-slot length in whole hours; 0 (omitted
	// from the JSON) marks a day-based lease. Only lease-contract/1.3 bodies
	// may carry it, and it pins the exact slot window (start is hour-aligned).
	PeriodHours int     `json:"period_hours,omitempty"`
	Renewal     Renewal `json:"renewal"`
}

// CeilPeriodDays maps a short-slot length in whole hours to the calendar-day
// figure stored in period_days (>= 1, so every pre-existing day-based CHECK
// and consumer is unchanged for slot leases).
func CeilPeriodDays(hours int) int {
	return (hours + 23) / 24
}

// Renewal is the signed renewal snapshot from the policy.
type Renewal struct {
	Mode                           string   `json:"mode"`
	RenewPeriodDays                int      `json:"renew_period_days"`
	MaxCostPerRenewal              Decimal  `json:"max_cost_per_renewal"`
	IfLastPeriodActualCostPerDayLe *Decimal `json:"if_last_period_actual_cost_per_day_le,omitempty"`
	IfSLARolling7dGe               *Decimal `json:"if_sla_rolling_7d_ge,omitempty"`
	StopAfter                      string   `json:"stop_after,omitempty"`
	NoticeHoursBeforeExpiry        int      `json:"notice_hours_before_expiry"`
}

// Pricing references versioned schedules and the prepay hold.
type Pricing struct {
	Rental  Rental  `json:"rental"`
	Usage   Usage   `json:"usage"`
	Billing Billing `json:"billing"`
	// Retention is the v1.2 (C-1) signed pricing term (DESIGN.md §4.3): the
	// per-day rate a suspended lease bills and how long it is retained before
	// release. Nil on lease-contract/1.1; required on lease-contract/1.2. The
	// omitempty tag keeps stored 1.1 bodies byte-identical to pre-v1.2 output.
	Retention *Retention `json:"retention,omitempty"`
}

// Rental is the list rate and time-of-use schedule reference.
type Rental struct {
	RatePerDayList Decimal   `json:"rate_per_day_list"`
	TimeOfUse      TimeOfUse `json:"time_of_use"`
}

// TimeOfUse describes the TOU schedule used for hourly billing.
type TimeOfUse struct {
	Enabled     bool   `json:"enabled"`
	ScheduleRef string `json:"schedule_ref,omitempty"`
}

// Usage is the token usage price reference.
type Usage struct {
	Enabled  bool   `json:"enabled"`
	PriceRef string `json:"price_ref,omitempty"`
	Unit     string `json:"unit"`
}

// Billing is the prepay hold and proration terms.
type Billing struct {
	PrepayHold       Decimal `json:"prepay_hold"`
	Proration        string  `json:"proration"`
	MinBillableHours int     `json:"min_billable_hours"`
	// Downtime is the v1.2 (C-5) signed term (DESIGN.md §4.3). Empty on
	// lease-contract/1.1, "not_billed" on lease-contract/1.2; the omitempty
	// tag keeps stored 1.1 bodies byte-identical to pre-v1.2 output.
	Downtime string `json:"downtime,omitempty"`
}

// Retention is the v1.2 (C-1) signed pricing term: a suspended lease bills
// RatePerDay (no time-of-use multiplier) and is retained for
// ReleaseAfterHours before it is released/terminated (DESIGN.md §4.3).
type Retention struct {
	RatePerDay        Decimal `json:"rate_per_day"`
	ReleaseAfterHours int     `json:"release_after_hours"`
}

// SLA is the local SLA profile (DESIGN.md §4.4).
type SLA struct {
	UptimeTarget                 Decimal      `json:"uptime_target"`
	Latency                      Latency      `json:"latency"`
	Measurement                  Measurement  `json:"measurement"`
	Maintenance                  Maintenance  `json:"maintenance"`
	SiteOutage                   SiteOutage   `json:"site_outage"`
	Credits                      []CreditTier `json:"credits"`
	EndpointDegradationNoticeMin int          `json:"endpoint_degradation_notice_min"`
}

// Latency is the latency target by location class; remote has no target.
type Latency struct {
	NetworkRTTP95Ms *Decimal `json:"network_rtt_p95_ms,omitempty"`
	MeasuredFrom    string   `json:"measured_from"`
}

// Measurement describes platform and optional client probes.
type Measurement struct {
	PlatformProbeIntervalS int    `json:"platform_probe_interval_s"`
	ClientProbe            string `json:"client_probe"`
}

// Maintenance is the announced maintenance window.
type Maintenance struct {
	NoticeHours      int    `json:"notice_hours"`
	WindowLocal      string `json:"window_local"`
	MaxHoursPerMonth int    `json:"max_hours_per_month"`
}

// SiteOutage describes the same-region migration offer after an outage.
type SiteOutage struct {
	MigrateOfferAfterMin int  `json:"migrate_offer_after_min"`
	SameRegionOnly       bool `json:"same_region_only"`
}

// CreditTier is one SLA credit tier.
type CreditTier struct {
	Below  Decimal `json:"below"`
	Credit Decimal `json:"credit"`
}

// DataTerms are the signed data-residency and retention terms.
type DataTerms struct {
	DataResidency        DataResidency `json:"data_residency"`
	PromptRetention      string        `json:"prompt_retention"`
	RetentionEnforcement string        `json:"retention_enforcement"`
	DataClassAllowed     []string      `json:"data_class_allowed"`
}

// DataResidency pins data to the contract region.
type DataResidency struct {
	Region              string `json:"region"`
	Jurisdiction        string `json:"jurisdiction"`
	CrossBorderTransfer bool   `json:"cross_border_transfer"`
}

// Termination contains the server-defined termination terms.
type Termination struct {
	ByLessee string `json:"by_lessee"`
	ByLessor string `json:"by_lessor"`
}

// Signatures are the lessee agent, lessor platform and ledger references.
type Signatures struct {
	LesseeAgent Signature        `json:"lessee_agent"`
	Lessor      Signature        `json:"lessor"`
	Ledger      *LedgerSignature `json:"ledger,omitempty"`
}

// Signature is one Ed25519 signature over the contract hash.
type Signature struct {
	Alg string `json:"alg"`
	Sig string `json:"sig"`
	Ts  string `json:"ts"`
}

// LedgerSignature anchors the contract in the region's ledger chain.
type LedgerSignature struct {
	Hash string `json:"hash"`
	Seq  int64  `json:"seq"`
}

// DefaultSLA returns the standard local SLA profile for a location class
// (DESIGN.md §4.4). Remote placements have no latency target.
func DefaultSLA(loc nodes.LocationClass) SLA {
	var rtt *Decimal
	switch loc {
	case nodes.LocationOnPrem:
		d := MustDecimal("5")
		rtt = &d
	case nodes.LocationSameCity:
		d := MustDecimal("20")
		rtt = &d
	case nodes.LocationSameRegion:
		d := MustDecimal("50")
		rtt = &d
	}
	return SLA{
		UptimeTarget: MustDecimal("0.99"),
		Latency: Latency{
			NetworkRTTP95Ms: rtt,
			MeasuredFrom:    "in-region probe",
		},
		Measurement: Measurement{
			PlatformProbeIntervalS: 60,
			ClientProbe:            "optional",
		},
		Maintenance: Maintenance{
			NoticeHours:      72,
			WindowLocal:      "02:00-05:00",
			MaxHoursPerMonth: 4,
		},
		SiteOutage: SiteOutage{
			MigrateOfferAfterMin: 60,
			SameRegionOnly:       true,
		},
		Credits: []CreditTier{
			{Below: MustDecimal("0.99"), Credit: MustDecimal("0.10")},
			{Below: MustDecimal("0.98"), Credit: MustDecimal("0.25")},
			{Below: MustDecimal("0.95"), Credit: MustDecimal("0.50")},
		},
		EndpointDegradationNoticeMin: 30,
	}
}

// DefaultDataTerms returns the signed data terms for a region and node trust
// level (DESIGN.md §9.3: community nodes cannot take confidential workloads
// and enforce zero retention only by owner agreement).
func DefaultDataTerms(reg region.Region, trust nodes.Trust) DataTerms {
	enforcement := "platform_node_controls"
	classes := []string{"public", "internal", "confidential"}
	if trust == nodes.TrustCommunity {
		enforcement = "owner_agreement"
		classes = []string{"public", "internal"}
	}
	return DataTerms{
		DataResidency: DataResidency{
			Region:              reg.ID,
			Jurisdiction:        reg.Jurisdiction,
			CrossBorderTransfer: false,
		},
		PromptRetention:      "zero",
		RetentionEnforcement: enforcement,
		DataClassAllowed:     classes,
	}
}

func checkAmount(name string, a money.Amount, reg region.Region, positive bool) (Decimal, error) {
	if err := reg.CheckAmount(a); err != nil {
		return Decimal{}, fmt.Errorf("%w: %s: %v", ErrInvalidContract, name, err)
	}
	if positive && !a.IsPositive() {
		return Decimal{}, fmt.Errorf("%w: %s must be positive", ErrInvalidContract, name)
	}
	if !positive && a.IsNegative() {
		return Decimal{}, fmt.Errorf("%w: %s must not be negative", ErrInvalidContract, name)
	}
	d, err := DecimalFromAmount(a)
	if err != nil {
		return Decimal{}, fmt.Errorf("%w: %s: %v", ErrInvalidContract, name, err)
	}
	return d, nil
}

func cloneSLA(s SLA) SLA {
	out := s
	if s.Latency.NetworkRTTP95Ms != nil {
		v := *s.Latency.NetworkRTTP95Ms
		out.Latency.NetworkRTTP95Ms = &v
	}
	if s.Credits != nil {
		out.Credits = append([]CreditTier(nil), s.Credits...)
	}
	return out
}

// Build validates the server-side inputs and constructs a LeaseContract body
// matching DESIGN.md §4.1. The returned contract is unsigned (Signatures nil);
// its hash is sha256(JCS(body without signatures)).
func Build(in BuildInput) (Contract, error) {
	if err := in.Region.Validate(); err != nil {
		return Contract{}, fmt.Errorf("%w: region: %v", ErrInvalidContract, err)
	}
	loc, err := in.Region.Location()
	if err != nil {
		return Contract{}, fmt.Errorf("%w: region: %v", ErrInvalidContract, err)
	}
	if in.ApprovedAt.IsZero() {
		return Contract{}, fmt.Errorf("%w: approved_at is required", ErrInvalidContract)
	}
	if in.Term.Start.IsZero() {
		return Contract{}, fmt.Errorf("%w: term.start is required", ErrInvalidContract)
	}
	// B3-05 short slot: the build-time caller (lease service) sets both
	// PeriodHours and the ceil PeriodDays; Build re-checks the invariant so
	// a tampered or mis-built body can never reach Validate as 1.3.
	if in.Term.PeriodHours > 0 {
		if in.Term.Start.UTC().Truncate(time.Hour) != in.Term.Start.UTC() {
			return Contract{}, fmt.Errorf("%w: short-slot term.start must be hour-aligned (UTC)", ErrInvalidContract)
		}
		if in.Term.PeriodDays != CeilPeriodDays(in.Term.PeriodHours) {
			return Contract{}, fmt.Errorf("%w: period_days must be %d for a %d-hour slot",
				ErrInvalidContract, CeilPeriodDays(in.Term.PeriodHours), in.Term.PeriodHours)
		}
	}

	rate, err := checkAmount("rate_per_day_list", in.Pricing.RatePerDayList, in.Region, true)
	if err != nil {
		return Contract{}, err
	}
	prepay, err := checkAmount("prepay_hold", in.Pricing.PrepayHold, in.Region, true)
	if err != nil {
		return Contract{}, err
	}
	// v1.2 (C-1): every build carries the signed pricing.retention term.
	retention, err := checkAmount("retention_rate_per_day", in.Pricing.RetentionRatePerDay, in.Region, true)
	if err != nil {
		return Contract{}, err
	}
	if in.Pricing.RetentionReleaseAfterHours < 1 {
		return Contract{}, fmt.Errorf("%w: retention_release_after_hours must be >= 1", ErrInvalidContract)
	}
	maxRenew, err := checkAmount("max_cost_per_renewal", in.Term.Renewal.MaxCostPerRenewal, in.Region, false)
	if err != nil {
		return Contract{}, err
	}
	var ifLast *Decimal
	if in.Term.Renewal.IfLastPeriodActualCostPerDayLe != nil {
		v, err := checkAmount("if_last_period_actual_cost_per_day_le", *in.Term.Renewal.IfLastPeriodActualCostPerDayLe, in.Region, false)
		if err != nil {
			return Contract{}, err
		}
		ifLast = &v
	}
	var ifSLA *Decimal
	if strings.TrimSpace(in.Term.Renewal.IfSLARolling7dGe) != "" {
		v, err := DecimalFromString(in.Term.Renewal.IfSLARolling7dGe)
		if err != nil {
			return Contract{}, fmt.Errorf("%w: if_sla_rolling_7d_ge: %v", ErrInvalidContract, err)
		}
		ifSLA = &v
	}

	noticeHours := in.Term.Renewal.NoticeHoursBeforeExpiry
	if noticeHours == 0 {
		noticeHours = DefaultRenewalNoticeHours
	}
	proration := in.Pricing.Proration
	if proration == "" {
		proration = "per_hour"
	}
	minHours := in.Pricing.MinBillableHours
	if minHours == 0 {
		minHours = 1
	}

	sla := DefaultSLA(in.LocationClass)
	if in.SLA != nil {
		sla = cloneSLA(*in.SLA)
	}

	c := Contract{
		ContractID:  in.ContractID,
		SpecVersion: SpecVersion,
		Region:      in.Region.ID,
		Currency:    string(in.Region.Currency),
		Parties: Parties{
			Lessee: Lessee{
				Wallet:     in.WalletID,
				Agent:      in.AgentID,
				AgentKeyFP: in.AgentKeyFP,
			},
			Lessor: Lessor{
				Platform:  Platform,
				NodeClass: in.NodeClass,
				NodeTrust: string(in.NodeTrust),
			},
		},
		Authorization: Authorization{
			PolicyRef:     in.PolicyRef,
			PolicyVersion: in.PolicyVersion,
			PolicyHash:    in.PolicyHash,
			ApprovedBy:    "human_token (passkey) " + in.ApprovedAt.In(loc).Format(time.RFC3339),
		},
		Node: Node{
			LocationClass: string(in.LocationClass),
			SLAProfile:    "standard",
			Network:       in.Network,
			Tenancy:       "whole_node",
		},
		Workload: in.Workload,
		Term: Term{
			Start:       in.Term.Start.In(loc).Format(time.RFC3339),
			PeriodDays:  in.Term.PeriodDays,
			PeriodHours: in.Term.PeriodHours,
			Renewal: Renewal{
				Mode:                           in.Term.Renewal.Mode,
				RenewPeriodDays:                in.Term.Renewal.RenewPeriodDays,
				MaxCostPerRenewal:              maxRenew,
				IfLastPeriodActualCostPerDayLe: ifLast,
				IfSLARolling7dGe:               ifSLA,
				StopAfter:                      in.Term.Renewal.StopAfter,
				NoticeHoursBeforeExpiry:        noticeHours,
			},
		},
		Pricing: Pricing{
			Rental: Rental{
				RatePerDayList: rate,
				TimeOfUse: TimeOfUse{
					Enabled:     in.Pricing.TOUEnabled,
					ScheduleRef: in.Pricing.TOUScheduleRef,
				},
			},
			Usage: Usage{
				Enabled:  in.Pricing.UsageEnabled,
				PriceRef: in.Pricing.UsagePriceRef,
				Unit:     "per_1M_tokens",
			},
			Billing: Billing{
				PrepayHold:       prepay,
				Proration:        proration,
				MinBillableHours: minHours,
				Downtime:         DowntimeNotBilled,
			},
			Retention: &Retention{
				RatePerDay:        retention,
				ReleaseAfterHours: in.Pricing.RetentionReleaseAfterHours,
			},
		},
		SLA:       sla,
		DataTerms: DefaultDataTerms(in.Region, in.NodeTrust),
		Termination: Termination{
			ByLessee: terminationByLessee,
			ByLessor: terminationByLessor,
		},
	}
	if err := c.Validate(); err != nil {
		return Contract{}, err
	}
	return c, nil
}

// Validate checks the contract body and, when present, the syntax of its
// signatures. Cryptographic verification requires public keys and is done by
// VerifyContract / VerifyLessee / VerifyLessor.
func (c Contract) Validate() error {
	if !contractIDPattern.MatchString(c.ContractID) {
		return fmt.Errorf("%w: bad contract_id %q", ErrInvalidContract, c.ContractID)
	}
	// Triple spec-version acceptance (DESIGN.md §4.1): stored 1.1 bodies
	// keep their signed meaning (no 1.2+ terms), 1.2 bodies must carry the
	// signed v1.2 terms, and 1.3 (B3-05) is 1.2 plus the optional
	// whole-hour short-slot term (term.period_hours). All versions
	// hash/verify with the same JCS algorithm.
	switch c.SpecVersion {
	case SpecVersionV11:
		if c.Pricing.Billing.Downtime != "" {
			return fmt.Errorf("%w: spec_version %q must not set pricing.billing.downtime", ErrInvalidContract, SpecVersionV11)
		}
		if c.Pricing.Retention != nil {
			return fmt.Errorf("%w: spec_version %q must not set pricing.retention", ErrInvalidContract, SpecVersionV11)
		}
		if c.Workload.EngineVersion != "" || c.Workload.EngineImage != "" {
			return fmt.Errorf("%w: spec_version %q must not set workload.engine_version or workload.engine_image", ErrInvalidContract, SpecVersionV11)
		}
		if c.Term.PeriodHours != 0 {
			return fmt.Errorf("%w: spec_version %q must not set term.period_hours", ErrInvalidContract, SpecVersionV11)
		}
	case SpecVersionV12:
		if err := c.validateV12Terms(); err != nil {
			return err
		}
		if c.Term.PeriodHours != 0 {
			return fmt.Errorf("%w: spec_version %q must not set term.period_hours", ErrInvalidContract, SpecVersionV12)
		}
	case SpecVersion:
		if err := c.validateV12Terms(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: unsupported spec_version %q (want %s, %s or %s)",
			ErrInvalidContract, c.SpecVersion, SpecVersionV11, SpecVersionV12, SpecVersion)
	}
	if !regionIDPattern.MatchString(c.Region) {
		return fmt.Errorf("%w: bad region %q", ErrInvalidContract, c.Region)
	}
	if _, err := money.ParseCurrency(c.Currency); err != nil {
		return fmt.Errorf("%w: currency: %v", ErrInvalidContract, err)
	}
	if strings.TrimSpace(c.Parties.Lessee.Wallet) == "" || strings.TrimSpace(c.Parties.Lessee.Agent) == "" {
		return fmt.Errorf("%w: parties.lessee wallet and agent are required", ErrInvalidContract)
	}
	if !strings.HasPrefix(c.Parties.Lessee.AgentKeyFP, "ed25519:") || len(c.Parties.Lessee.AgentKeyFP) <= len("ed25519:") {
		return fmt.Errorf("%w: parties.lessee agent_key_fp must be an ed25519 fingerprint", ErrInvalidContract)
	}
	if c.Parties.Lessor.Platform != Platform {
		return fmt.Errorf("%w: parties.lessor platform must be %q", ErrInvalidContract, Platform)
	}
	if strings.TrimSpace(c.Parties.Lessor.NodeClass) == "" {
		return fmt.Errorf("%w: parties.lessor node_class is required", ErrInvalidContract)
	}
	if !nodes.Trust(c.Parties.Lessor.NodeTrust).Valid() {
		return fmt.Errorf("%w: invalid node_trust %q", ErrInvalidContract, c.Parties.Lessor.NodeTrust)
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

	if !nodes.LocationClass(c.Node.LocationClass).Valid() {
		return fmt.Errorf("%w: invalid location_class %q", ErrInvalidContract, c.Node.LocationClass)
	}
	if strings.TrimSpace(c.Node.SLAProfile) == "" || len(c.Node.SLAProfile) > 64 {
		return fmt.Errorf("%w: node.sla_profile is required (max 64 chars)", ErrInvalidContract)
	}
	if err := c.Node.Network.validate(c.Region); err != nil {
		return err
	}
	if c.Node.Tenancy != "whole_node" {
		return fmt.Errorf("%w: node.tenancy must be whole_node", ErrInvalidContract)
	}

	if strings.TrimSpace(c.Workload.Model) == "" || strings.TrimSpace(c.Workload.Quant) == "" ||
		strings.TrimSpace(c.Workload.Engine) == "" || strings.TrimSpace(c.Workload.RecipeID) == "" {
		return fmt.Errorf("%w: workload model, quant, engine and recipe_id are required", ErrInvalidContract)
	}
	if c.Workload.CtxIn <= 0 || c.Workload.CtxOut <= 0 {
		return fmt.Errorf("%w: workload context must be positive", ErrInvalidContract)
	}
	if strings.TrimSpace(c.Workload.BenchmarkID) == "" {
		return fmt.Errorf("%w: workload.benchmark_id is required", ErrInvalidContract)
	}

	start, err := time.Parse(time.RFC3339, c.Term.Start)
	if err != nil {
		return fmt.Errorf("%w: term.start must be RFC3339: %v", ErrInvalidContract, err)
	}
	if c.Term.PeriodDays < 1 {
		return fmt.Errorf("%w: term.period_days must be >= 1", ErrInvalidContract)
	}
	if c.Term.PeriodHours > 0 {
		// B3-05 short slot (lease-contract/1.3 only — the spec switch above
		// rejects period_hours on 1.1/1.2): the window the renter paid for
		// is whole-hour and pinned exactly.
		if u := start.UTC(); u.Minute() != 0 || u.Second() != 0 || u.Nanosecond() != 0 {
			return fmt.Errorf("%w: short-slot term.start must be hour-aligned (UTC)", ErrInvalidContract)
		}
		if c.Term.PeriodDays != CeilPeriodDays(c.Term.PeriodHours) {
			return fmt.Errorf("%w: term.period_days must be %d for a %d-hour slot",
				ErrInvalidContract, CeilPeriodDays(c.Term.PeriodHours), c.Term.PeriodHours)
		}
	}
	if err := c.Term.Renewal.validate(); err != nil {
		return err
	}
	if err := c.Pricing.validate(); err != nil {
		return err
	}
	if err := c.SLA.Validate(); err != nil {
		return err
	}
	if err := c.DataTerms.validate(c.Region, nodes.Trust(c.Parties.Lessor.NodeTrust)); err != nil {
		return err
	}
	if strings.TrimSpace(c.Termination.ByLessee) == "" || strings.TrimSpace(c.Termination.ByLessor) == "" {
		return fmt.Errorf("%w: termination terms are required", ErrInvalidContract)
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

func (n Network) validate(contractRegion string) error {
	switch n.Mode {
	case "frp":
		if n.TunnelRegion != contractRegion {
			return fmt.Errorf("%w: frp tunnel_region %q must match contract region %q", ErrInvalidContract, n.TunnelRegion, contractRegion)
		}
		if n.TLS != "passthrough_sni" {
			return fmt.Errorf("%w: frp network requires tls passthrough_sni", ErrInvalidContract)
		}
	case "lan_direct":
		if n.TunnelRegion != "" || n.TLS != "" {
			return fmt.Errorf("%w: lan_direct network must not set tunnel_region or tls", ErrInvalidContract)
		}
	default:
		return fmt.Errorf("%w: unknown network mode %q", ErrInvalidContract, n.Mode)
	}
	return nil
}

// validateV12Terms checks the signed terms that lease-contract/1.2 and later
// bodies must carry: the C-5 downtime billing term, the C-4 workload engine
// pin and the C-1 retention term.
func (c Contract) validateV12Terms() error {
	if c.Pricing.Billing.Downtime != DowntimeNotBilled {
		return fmt.Errorf("%w: spec_version %q requires pricing.billing.downtime %q, got %q",
			ErrInvalidContract, c.SpecVersion, DowntimeNotBilled, c.Pricing.Billing.Downtime)
	}
	if c.Pricing.Retention == nil {
		return fmt.Errorf("%w: spec_version %q requires pricing.retention", ErrInvalidContract, c.SpecVersion)
	}
	if strings.TrimSpace(c.Workload.EngineVersion) == "" {
		return fmt.Errorf("%w: spec_version %q requires workload.engine_version", ErrInvalidContract, c.SpecVersion)
	}
	if strings.TrimSpace(c.Workload.EngineImage) == "" {
		return fmt.Errorf("%w: spec_version %q requires workload.engine_image", ErrInvalidContract, c.SpecVersion)
	}
	return nil
}

func (r Renewal) validate() error {
	switch r.Mode {
	case "off", "ask", "auto":
	default:
		return fmt.Errorf("%w: renewal mode must be off, ask or auto", ErrInvalidContract)
	}
	if r.RenewPeriodDays < 1 {
		return fmt.Errorf("%w: renewal.renew_period_days must be >= 1", ErrInvalidContract)
	}
	if r.MaxCostPerRenewal.value.IsNegative() {
		return fmt.Errorf("%w: renewal.max_cost_per_renewal must not be negative", ErrInvalidContract)
	}
	if r.IfLastPeriodActualCostPerDayLe != nil && r.IfLastPeriodActualCostPerDayLe.value.IsNegative() {
		return fmt.Errorf("%w: renewal.if_last_period_actual_cost_per_day_le must not be negative", ErrInvalidContract)
	}
	if r.IfSLARolling7dGe != nil {
		if r.IfSLARolling7dGe.value.IsNegative() || r.IfSLARolling7dGe.value.GreaterThan(decimal.NewFromInt(1)) {
			return fmt.Errorf("%w: renewal.if_sla_rolling_7d_ge must be between 0 and 1", ErrInvalidContract)
		}
	}
	if r.StopAfter != "" {
		if _, err := time.Parse("2006-01-02", r.StopAfter); err != nil {
			return fmt.Errorf("%w: renewal.stop_after must be YYYY-MM-DD", ErrInvalidContract)
		}
	}
	if r.NoticeHoursBeforeExpiry < 0 {
		return fmt.Errorf("%w: renewal.notice_hours_before_expiry must not be negative", ErrInvalidContract)
	}
	return nil
}

func (p Pricing) validate() error {
	if !p.Rental.RatePerDayList.value.IsPositive() {
		return fmt.Errorf("%w: pricing.rental.rate_per_day_list must be positive", ErrInvalidContract)
	}
	if p.Rental.TimeOfUse.Enabled && strings.TrimSpace(p.Rental.TimeOfUse.ScheduleRef) == "" {
		return fmt.Errorf("%w: pricing.rental.time_of_use.schedule_ref is required when enabled", ErrInvalidContract)
	}
	if !p.Rental.TimeOfUse.Enabled && p.Rental.TimeOfUse.ScheduleRef != "" {
		return fmt.Errorf("%w: pricing.rental.time_of_use.schedule_ref must be empty when disabled", ErrInvalidContract)
	}
	if p.Usage.Unit != "per_1M_tokens" {
		return fmt.Errorf("%w: pricing.usage.unit must be per_1M_tokens", ErrInvalidContract)
	}
	if p.Usage.Enabled && strings.TrimSpace(p.Usage.PriceRef) == "" {
		return fmt.Errorf("%w: pricing.usage.price_ref is required when enabled", ErrInvalidContract)
	}
	if !p.Usage.Enabled && p.Usage.PriceRef != "" {
		return fmt.Errorf("%w: pricing.usage.price_ref must be empty when disabled", ErrInvalidContract)
	}
	if !p.Billing.PrepayHold.value.IsPositive() {
		return fmt.Errorf("%w: pricing.billing.prepay_hold must be positive", ErrInvalidContract)
	}
	if p.Billing.Proration != "per_hour" {
		return fmt.Errorf("%w: pricing.billing.proration must be per_hour", ErrInvalidContract)
	}
	if p.Billing.MinBillableHours < 1 {
		return fmt.Errorf("%w: pricing.billing.min_billable_hours must be >= 1", ErrInvalidContract)
	}
	if p.Retention != nil {
		if !p.Retention.RatePerDay.value.IsPositive() {
			return fmt.Errorf("%w: pricing.retention.rate_per_day must be positive", ErrInvalidContract)
		}
		if p.Retention.ReleaseAfterHours < 1 {
			return fmt.Errorf("%w: pricing.retention.release_after_hours must be >= 1", ErrInvalidContract)
		}
	}
	return nil
}

// Validate checks the SLA profile fields and credit tier ordering.
func (s SLA) Validate() error {
	if !s.UptimeTarget.value.IsPositive() || s.UptimeTarget.value.GreaterThan(decimal.NewFromInt(1)) {
		return fmt.Errorf("%w: sla.uptime_target must be in (0,1]", ErrInvalidContract)
	}
	if strings.TrimSpace(s.Latency.MeasuredFrom) == "" {
		return fmt.Errorf("%w: sla.latency.measured_from is required", ErrInvalidContract)
	}
	if s.Latency.NetworkRTTP95Ms != nil && !s.Latency.NetworkRTTP95Ms.value.IsPositive() {
		return fmt.Errorf("%w: sla.latency.network_rtt_p95_ms must be positive", ErrInvalidContract)
	}
	if s.Measurement.PlatformProbeIntervalS <= 0 {
		return fmt.Errorf("%w: sla.measurement.platform_probe_interval_s must be positive", ErrInvalidContract)
	}
	if strings.TrimSpace(s.Measurement.ClientProbe) == "" {
		return fmt.Errorf("%w: sla.measurement.client_probe is required", ErrInvalidContract)
	}
	if s.Maintenance.NoticeHours < 0 {
		return fmt.Errorf("%w: sla.maintenance.notice_hours must not be negative", ErrInvalidContract)
	}
	if strings.TrimSpace(s.Maintenance.WindowLocal) == "" {
		return fmt.Errorf("%w: sla.maintenance.window_local is required", ErrInvalidContract)
	}
	if s.Maintenance.MaxHoursPerMonth < 0 {
		return fmt.Errorf("%w: sla.maintenance.max_hours_per_month must not be negative", ErrInvalidContract)
	}
	if s.SiteOutage.MigrateOfferAfterMin <= 0 {
		return fmt.Errorf("%w: sla.site_outage.migrate_offer_after_min must be positive", ErrInvalidContract)
	}
	if !s.SiteOutage.SameRegionOnly {
		return fmt.Errorf("%w: sla.site_outage.same_region_only must be true", ErrInvalidContract)
	}
	if len(s.Credits) == 0 {
		return fmt.Errorf("%w: sla.credits must not be empty", ErrInvalidContract)
	}
	one := decimal.NewFromInt(1)
	var prev *decimal.Decimal
	for i, tier := range s.Credits {
		if !tier.Below.value.IsPositive() || tier.Below.value.GreaterThan(one) {
			return fmt.Errorf("%w: sla.credits[%d].below must be in (0,1]", ErrInvalidContract, i)
		}
		if tier.Credit.value.IsNegative() || tier.Credit.value.GreaterThan(one) {
			return fmt.Errorf("%w: sla.credits[%d].credit must be in [0,1]", ErrInvalidContract, i)
		}
		if prev != nil && !tier.Below.value.LessThan(*prev) {
			return fmt.Errorf("%w: sla.credits must be strictly descending by below", ErrInvalidContract)
		}
		v := tier.Below.value
		prev = &v
	}
	if s.EndpointDegradationNoticeMin < 0 {
		return fmt.Errorf("%w: sla.endpoint_degradation_notice_min must not be negative", ErrInvalidContract)
	}
	return nil
}

func (d DataTerms) validate(contractRegion string, trust nodes.Trust) error {
	if d.DataResidency.Region != contractRegion {
		return fmt.Errorf("%w: data_residency.region %q must match contract region %q", ErrInvalidContract, d.DataResidency.Region, contractRegion)
	}
	if !jurisdictionRe.MatchString(d.DataResidency.Jurisdiction) {
		return fmt.Errorf("%w: data_residency.jurisdiction must be a 2-letter code", ErrInvalidContract)
	}
	if d.DataResidency.CrossBorderTransfer {
		return fmt.Errorf("%w: data_residency.cross_border_transfer must be false", ErrInvalidContract)
	}
	if strings.TrimSpace(d.PromptRetention) == "" {
		return fmt.Errorf("%w: data_terms.prompt_retention is required", ErrInvalidContract)
	}
	switch d.RetentionEnforcement {
	case "platform_node_controls":
		if trust != nodes.TrustPlatform {
			return fmt.Errorf("%w: community nodes cannot claim platform_node_controls retention enforcement", ErrInvalidContract)
		}
	case "owner_agreement", "hardware_attested":
		if trust == nodes.TrustPlatform {
			return fmt.Errorf("%w: platform nodes must use platform_node_controls retention enforcement", ErrInvalidContract)
		}
	default:
		return fmt.Errorf("%w: unknown retention_enforcement %q", ErrInvalidContract, d.RetentionEnforcement)
	}
	if len(d.DataClassAllowed) == 0 {
		return fmt.Errorf("%w: data_class_allowed must not be empty", ErrInvalidContract)
	}
	seen := make(map[string]bool, len(d.DataClassAllowed))
	for _, class := range d.DataClassAllowed {
		switch class {
		case "public", "internal":
		case "confidential":
			if trust == nodes.TrustCommunity {
				return fmt.Errorf("%w: community nodes cannot allow confidential data", ErrInvalidContract)
			}
		default:
			return fmt.Errorf("%w: unknown data class %q", ErrInvalidContract, class)
		}
		if seen[class] {
			return fmt.Errorf("%w: duplicate data class %q", ErrInvalidContract, class)
		}
		seen[class] = true
	}
	return nil
}

func signatureShapeError(sig Signature) error {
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
func CanonicalBody(c Contract) ([]byte, error) {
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
func Hash(c Contract) ([32]byte, error) {
	canonical, err := CanonicalBody(c)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(canonical), nil
}

// HashString returns the contract hash formatted as "sha256:<hex>".
func HashString(c Contract) (string, error) {
	h, err := Hash(c)
	if err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h[:]), nil
}

// SignAsLessee signs the contract hash with the agent's Ed25519 private key and
// attaches the lessee_agent signature. Ed25519 signatures are deterministic.
func SignAsLessee(c *Contract, priv ed25519.PrivateKey, ts time.Time) error {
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
	sig := Signature{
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

// SignAsLessor signs the contract hash through the platform Signer abstraction
// (file-based in dev, KMS/HSM in production) and attaches the lessor signature.
func SignAsLessor(ctx context.Context, c *Contract, signer Signer, ts time.Time) error {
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
		return fmt.Errorf("contract: platform sign: %w", err)
	}
	if len(raw) != ed25519.SignatureSize {
		return fmt.Errorf("%w: platform signer returned %d bytes", ErrSignatureInvalid, len(raw))
	}
	sig := Signature{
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

// VerifySignature verifies an Ed25519 signature over the 32-byte contract hash.
func VerifySignature(pub ed25519.PublicKey, hash [32]byte, sig Signature) error {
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
func VerifyLessee(c Contract, pub ed25519.PublicKey) error {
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
func VerifyLessor(c Contract, pub ed25519.PublicKey) error {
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
func VerifyContract(c Contract, lesseePub, lessorPub ed25519.PublicKey) error {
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
func AttachLedger(c *Contract, ledgerHash [32]byte, seq int64) error {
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
	c.Signatures.Ledger = &LedgerSignature{
		Hash: "sha256:" + hex.EncodeToString(ledgerHash[:]),
		Seq:  seq,
	}
	return nil
}
