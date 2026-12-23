// Package lease implements lease draft creation, human confirmation gating and
// two-step contract signing (IMPLEMENTATION.md §6.3, DESIGN.md §4-§5).
package lease

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/skip2/go-qrcode"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
)

const (
	// DraftTTL is how long a draft lease can be signed before expiring.
	DraftTTL = 15 * time.Minute
	// DefaultConfirmationTTL is the lifetime of a create_lease confirmation.
	DefaultConfirmationTTL = 15 * time.Minute
	// DefaultProvisioningTimeout is how long a lease may stay in provisioning
	// before the lease timer fails it (provisioning -> failed) and releases
	// the prepay hold in full. Overridable via Config.ProvisioningTimeout /
	// worker env LEASE_PROVISIONING_TIMEOUT.
	DefaultProvisioningTimeout = 30 * time.Minute

	ReasonOverPerLeaseCap = "OVER_PER_LEASE_CAP"
	ReasonOverMonthlyCap  = "OVER_MONTHLY_CAP"
	ReasonMaxConcurrent   = "MAX_CONCURRENT_LEASES"
)

var (
	// ErrInvalidInput is returned for malformed lease inputs or stored contracts.
	ErrInvalidInput = errors.New("lease: invalid input")
	// ErrAgentNotActive is returned when the agent is frozen or revoked.
	ErrAgentNotActive = errors.New("lease: agent is not active")
	// ErrLeaseNotFound is returned when a lease does not exist for this agent.
	ErrLeaseNotFound = errors.New("lease: not found")
	// ErrContractNotFound is returned when a lease has no matching contract.
	ErrContractNotFound = errors.New("lease: contract not found")
	// ErrContractInvalid is returned when the stored contract body/hash is corrupt.
	ErrContractInvalid = errors.New("lease: stored contract invalid")
	// ErrInvalidStateTransition is returned when a lease is not in the required state.
	ErrInvalidStateTransition = errors.New("lease: invalid state transition")
	// ErrVersionConflict is returned when a transition's expected lease version
	// is stale (optimistic concurrency loser).
	ErrVersionConflict = errors.New("lease: version conflict")
	// ErrDraftExpired is returned when a draft lease passed DraftTTL.
	ErrDraftExpired = errors.New("lease: draft expired")
	// ErrConfirmationNotFound is returned when a confirmation does not exist for this agent.
	ErrConfirmationNotFound = errors.New("lease: confirmation not found")
	// ErrConfirmationNotApproved is returned when a confirmation is not approved or already consumed.
	ErrConfirmationNotApproved = errors.New("lease: confirmation not approved")
	// ErrConfirmationExpired is returned when a confirmation deadline passed.
	ErrConfirmationExpired = errors.New("lease: confirmation expired")
	// ErrConfirmationMismatch is returned when a confirmation does not match the request.
	ErrConfirmationMismatch = errors.New("lease: confirmation mismatch")
	// ErrHumanTokenInvalid is returned when a supplied human_token is unknown or bound elsewhere.
	ErrHumanTokenInvalid = errors.New("lease: human token invalid")
	// ErrHumanTokenUsed is returned when a supplied human_token was already consumed.
	ErrHumanTokenUsed = errors.New("lease: human token already used")
	// ErrHumanTokenExpired is returned when a supplied human_token expired.
	ErrHumanTokenExpired = errors.New("lease: human token expired")
	// ErrInvalidSignature is returned when the lessee signature does not verify.
	ErrInvalidSignature = errors.New("lease: contract signature invalid")
	// ErrInsufficientBalance is shared with billing so callers can map one sentinel.
	ErrInsufficientBalance = billing.ErrInsufficientBalance
	// ErrSlotNoCapacity is the B3-05 short-slot create/sign sentinel: no
	// owned node in the region/class admits the slot window (DESIGN §9.3,
	// IMPLEMENTATION §6.15). It is a HARD 409 NO_CAPACITY (Q2: never
	// pending_confirmation, never a 500, never an oracle) and nothing is
	// written. The authoritative gate stays the heartbeat pickup under the
	// node row lock; this is the advisory create/sign pre-check.
	ErrSlotNoCapacity = errors.New("lease: no node admits the short slot window")
)

// TxBeginner starts a database transaction (satisfied by *pgxpool.Pool).
type TxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Config configures the lease service. Zero durations use defaults.
type Config struct {
	AppBaseURL      string
	Now             func() time.Time
	ConfirmationTTL time.Duration
	// MinSlotHours is the minimum B3-05 short-slot length in whole hours
	// (DESIGN §9.3: default 4 h, server-configurable via LEASE_MIN_SLOT_HOURS).
	// <= 0 uses pricing.DefaultMinSlotHours.
	MinSlotHours int
	// OwnerRevenueShareBPS is the server-configured owner share (B3-08,
	// DESIGN §0.3 decision C, default 7000 via OWNER_REVENUE_SHARE_BPS)
	// forwarded to the in-transaction settlements the lease service runs
	// (cancel, renewal ticks, suspended release, scheduling-fail).
	OwnerRevenueShareBPS int
	// NodeOfflineTimeout is how long a node may go without a heartbeat before
	// the outage sweeper marks it offline (default NodeOfflineTimeout, env
	// NODE_OFFLINE_TIMEOUT). <= 0 uses the default.
	NodeOfflineTimeout time.Duration
	// ProvisioningTimeout is how long a lease may remain in provisioning
	// before the lease timer fails it and releases the hold in full (default
	// DefaultProvisioningTimeout, env LEASE_PROVISIONING_TIMEOUT). <= 0 uses
	// the default.
	ProvisioningTimeout time.Duration
}

// RenewalOverride optionally overrides the policy renewal snapshot for a lease.
type RenewalOverride struct {
	Mode                           *string
	RenewPeriodDays                *int
	MaxCostPerRenewal              *money.Amount
	IfLastPeriodActualCostPerDayLe *money.Amount
	IfSLARolling7dGe               *string
	StopAfter                      *string
	NoticeHoursBeforeExpiry        *int
}

// CreateInput is the input to Service.Create. Exactly one of PeriodDays
// (day-based lease) and PeriodHours (B3-05 short slot) is set; for a slot,
// Start is the requested slot window start (UTC, hour-aligned, in the future).
type CreateInput struct {
	AgentID        string
	Region         string
	NodeClass      string
	RecipeID       string
	PeriodDays     int
	Start          time.Time // zero = day-based (term starts at create time)
	PeriodHours    int
	CtxIn          int
	CtxOut         int
	Renewal        *RenewalOverride
	ConfirmationID string
	HumanToken     string
}

// CreateResult is either a draft lease or a pending_confirmation summary.
type CreateResult struct {
	Pending         bool
	LeaseID         string
	State           string
	Contract        contract.Contract
	ContractHash    string
	ConfirmationID  string
	ReasonCode      string
	Note            string
	Deadline        time.Time
	VerificationURI string
	QR              string
}

// SignInput is the input to Service.Sign.
type SignInput struct {
	LeaseID   string
	AgentID   string
	LesseeSig string
}

// SignResult is the signed lease and its ledger anchor.
type SignResult struct {
	LeaseID      string
	State        string
	Contract     contract.Contract
	ContractHash string
	HoldID       string
	LedgerSeq    int64
}

// Service implements lease creation, confirmation gating and signing.
type Service struct {
	db              TxBeginner
	catalog         *pricing.Catalog
	signer          contract.Signer
	appBaseURL      string
	now             func() time.Time
	confirmationTTL time.Duration
	minSlotHours    int
	ownerShareBPS   int
	nodeOfflineTmo  time.Duration
	provisioningTmo time.Duration
}

// NewService validates dependencies and builds the lease service.
func NewService(beginner TxBeginner, catalog *pricing.Catalog, signer contract.Signer, cfg Config) (*Service, error) {
	return newService(beginner, catalog, signer, cfg, true)
}

// NewRenewalService builds a lease service for background renewal/timer jobs
// that never sign contracts (no platform signer required).
func NewRenewalService(beginner TxBeginner, catalog *pricing.Catalog, cfg Config) (*Service, error) {
	return newService(beginner, catalog, nil, cfg, false)
}

func newService(beginner TxBeginner, catalog *pricing.Catalog, signer contract.Signer, cfg Config, requireSigner bool) (*Service, error) {
	if beginner == nil {
		return nil, fmt.Errorf("%w: database is required", ErrInvalidInput)
	}
	if catalog == nil {
		return nil, fmt.Errorf("%w: pricing catalog is required", ErrInvalidInput)
	}
	if requireSigner && signer == nil {
		return nil, fmt.Errorf("%w: platform signer is required", ErrInvalidInput)
	}
	u, err := url.Parse(cfg.AppBaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%w: AppBaseURL must be an absolute http(s) URL", ErrInvalidInput)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ConfirmationTTL <= 0 {
		cfg.ConfirmationTTL = DefaultConfirmationTTL
	}
	if cfg.MinSlotHours <= 0 {
		cfg.MinSlotHours = pricing.DefaultMinSlotHours
	}
	if err := billing.ValidateOwnerRevenueShareBPS(cfg.OwnerRevenueShareBPS); err != nil {
		return nil, err
	}
	if cfg.NodeOfflineTimeout <= 0 {
		cfg.NodeOfflineTimeout = NodeOfflineTimeout
	}
	if cfg.ProvisioningTimeout <= 0 {
		cfg.ProvisioningTimeout = DefaultProvisioningTimeout
	}
	return &Service{
		db:              beginner,
		catalog:         catalog,
		signer:          signer,
		appBaseURL:      strings.TrimRight(cfg.AppBaseURL, "/"),
		now:             cfg.Now,
		confirmationTTL: cfg.ConfirmationTTL,
		minSlotHours:    cfg.MinSlotHours,
		ownerShareBPS:   cfg.OwnerRevenueShareBPS,
		nodeOfflineTmo:  cfg.NodeOfflineTimeout,
		provisioningTmo: cfg.ProvisioningTimeout,
	}, nil
}

func ts(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()}
}

func timeFrom(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

func nullableText(s string) pgtype.Text {
	return pgtype.Text{String: s, Valid: s != ""}
}

func newID(prefix string, now time.Time) (string, error) {
	var raw [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(now.UnixMilli()))
	copy(raw[:6], ms[2:])
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("lease: generate id: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	return prefix + "_" + enc, nil
}

func leasePeriod(start time.Time, periodDays int, loc *time.Location) (time.Time, time.Time, error) {
	if start.IsZero() || periodDays < 1 || loc == nil {
		return time.Time{}, time.Time{}, fmt.Errorf("%w: invalid lease period", ErrInvalidInput)
	}
	end := start.In(loc).AddDate(0, 0, periodDays).UTC()
	return start.UTC(), end, nil
}

// periodDaysForStore is the day-based figure stored in leases.period_days,
// the contract term and the confirmation subject: the request's period_days
// for day-based leases, ceil(period_hours/24) for B3-05 short slots (>= 1,
// so every pre-existing period_days >= 1 check stays valid).
func periodDaysForStore(in CreateInput) int {
	if in.PeriodHours > 0 {
		return contract.CeilPeriodDays(in.PeriodHours)
	}
	return in.PeriodDays
}

func renewalInputFor(pol policy.Policy, ov *RenewalOverride) (contract.RenewalInput, error) {
	if err := pol.Validate(); err != nil {
		return contract.RenewalInput{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	parse := func(name, value string, optional bool) (*money.Amount, error) {
		if strings.TrimSpace(value) == "" {
			if optional {
				return nil, nil
			}
			return nil, fmt.Errorf("%w: policy %s is required", ErrInvalidInput, name)
		}
		a, err := money.Parse(value, pol.Currency)
		if err != nil {
			return nil, fmt.Errorf("%w: policy %s: %v", ErrInvalidInput, name, err)
		}
		return &a, nil
	}
	maxCost, err := parse("max_cost_per_renewal", pol.Renewal.MaxCostPerRenewal, false)
	if err != nil {
		return contract.RenewalInput{}, err
	}
	ifLast, err := parse("if_last_period_actual_cost_per_day_le", pol.Renewal.IfLastPeriodActualCostPerDayLe, true)
	if err != nil {
		return contract.RenewalInput{}, err
	}
	mode := pol.Renewal.Mode
	periodDays := pol.Renewal.RenewPeriodDays
	ifSLA := pol.Renewal.IfSLARolling7dGe
	stopAfter := pol.Renewal.StopAfter
	notice := contract.DefaultRenewalNoticeHours
	if ov != nil {
		if ov.Mode != nil {
			mode = *ov.Mode
		}
		if ov.RenewPeriodDays != nil {
			periodDays = *ov.RenewPeriodDays
		}
		if ov.MaxCostPerRenewal != nil {
			if err := ov.MaxCostPerRenewal.CheckCurrency(money.Currency(pol.Currency)); err != nil {
				return contract.RenewalInput{}, fmt.Errorf("%w: max_cost_per_renewal: %v", ErrInvalidInput, err)
			}
			v := *ov.MaxCostPerRenewal
			maxCost = &v
		}
		if ov.IfLastPeriodActualCostPerDayLe != nil {
			if err := ov.IfLastPeriodActualCostPerDayLe.CheckCurrency(money.Currency(pol.Currency)); err != nil {
				return contract.RenewalInput{}, fmt.Errorf("%w: if_last_period_actual_cost_per_day_le: %v", ErrInvalidInput, err)
			}
			v := *ov.IfLastPeriodActualCostPerDayLe
			ifLast = &v
		}
		if ov.IfSLARolling7dGe != nil {
			ifSLA = *ov.IfSLARolling7dGe
		}
		if ov.StopAfter != nil {
			stopAfter = *ov.StopAfter
		}
		if ov.NoticeHoursBeforeExpiry != nil {
			notice = *ov.NoticeHoursBeforeExpiry
		}
	}
	return contract.RenewalInput{
		Mode:                           mode,
		RenewPeriodDays:                periodDays,
		MaxCostPerRenewal:              *maxCost,
		IfLastPeriodActualCostPerDayLe: ifLast,
		IfSLARolling7dGe:               ifSLA,
		StopAfter:                      stopAfter,
		NoticeHoursBeforeExpiry:        notice,
	}, nil
}

type pendingSubject struct {
	Action             string `json:"action"`
	AgentID            string `json:"agent_id"`
	WalletID           string `json:"wallet_id"`
	Region             string `json:"region"`
	Currency           string `json:"currency"`
	NodeClass          string `json:"node_class"`
	Model              string `json:"model"`
	RecipeID           string `json:"recipe_id"`
	PeriodDays         string `json:"period_days"`
	Amount             string `json:"amount"`
	MonthToDateAfter   string `json:"month_to_date_after"`
	ContractID         string `json:"contract_id"`
	ContractHash       string `json:"contract_hash"`
	ContractHashPrefix string `json:"contract_hash_prefix"`
	PolicyID           string `json:"policy_id"`
	PolicyVersion      int    `json:"policy_version"`
	PolicyHash         string `json:"policy_hash"`
	TermStart          string `json:"term_start"`
	// CapReasons records the cap reason code(s) the human approved; signing
	// may bypass only these cap failures (audit M3).
	CapReasons []string `json:"cap_reasons,omitempty"`
}

func buildPendingSubject(sub pendingSubject) ([]byte, [32]byte, error) {
	raw, err := json.Marshal(sub)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("lease: marshal confirmation subject: %w", err)
	}
	canonical, err := canonjson.Canonicalize(raw)
	if err != nil {
		return nil, [32]byte{}, fmt.Errorf("lease: canonicalize confirmation subject: %w", err)
	}
	return canonical, sha256.Sum256(canonical), nil
}

// pendingSubjectsMatch compares decision-relevant create_lease subject fields.
// MonthToDateAfter is a derived informational value displayed on the approval
// page and may legitimately drift with unrelated wallet activity, so it is not
// part of the retry-equality gate.
func pendingSubjectsMatch(a, b pendingSubject) bool {
	return a.Action == b.Action &&
		a.AgentID == b.AgentID &&
		a.WalletID == b.WalletID &&
		a.Region == b.Region &&
		a.Currency == b.Currency &&
		a.NodeClass == b.NodeClass &&
		a.Model == b.Model &&
		a.RecipeID == b.RecipeID &&
		a.PeriodDays == b.PeriodDays &&
		a.Amount == b.Amount &&
		a.ContractID == b.ContractID &&
		a.ContractHash == b.ContractHash &&
		a.ContractHashPrefix == b.ContractHashPrefix &&
		a.PolicyID == b.PolicyID &&
		a.PolicyVersion == b.PolicyVersion &&
		a.PolicyHash == b.PolicyHash &&
		a.TermStart == b.TermStart &&
		slices.Equal(a.CapReasons, b.CapReasons)
}

func parsePendingSubject(data []byte) (pendingSubject, [32]byte, error) {
	canonical, err := canonjson.Canonicalize(data)
	if err != nil {
		return pendingSubject{}, [32]byte{}, fmt.Errorf("%w: subject: %v", ErrConfirmationMismatch, err)
	}
	var sub pendingSubject
	if err := json.Unmarshal(canonical, &sub); err != nil {
		return pendingSubject{}, [32]byte{}, fmt.Errorf("%w: subject decode: %v", ErrConfirmationMismatch, err)
	}
	return sub, sha256.Sum256(canonical), nil
}

func contractHashPrefix(hash string) string {
	const prefixLen = len("sha256:") + 16
	if len(hash) <= prefixLen {
		return hash
	}
	return hash[:prefixLen]
}

func isCapResolvable(err error) bool {
	return errors.Is(err, caps.ErrOverPerLeaseCap) ||
		errors.Is(err, caps.ErrOverMonthlyCap) ||
		errors.Is(err, caps.ErrMaxConcurrentLeases)
}

func capReasonCode(err error) string {
	switch {
	case errors.Is(err, caps.ErrOverPerLeaseCap):
		return ReasonOverPerLeaseCap
	case errors.Is(err, caps.ErrOverMonthlyCap):
		return ReasonOverMonthlyCap
	case errors.Is(err, caps.ErrMaxConcurrentLeases):
		return ReasonMaxConcurrent
	default:
		return ""
	}
}

func capReasonsForErr(err error) []string {
	if code := capReasonCode(err); code != "" {
		return []string{code}
	}
	return nil
}

func (s *Service) regionFor(id string) (region.Region, error) {
	for _, reg := range s.catalog.Regions() {
		if reg.ID == id {
			return reg, nil
		}
	}
	return region.Region{}, fmt.Errorf("%w: %q", region.ErrUnknownRegion, id)
}

func (s *Service) machineFor(regionID, nodeClass string) (pricing.MachineView, error) {
	machines, err := s.catalog.Machines(regionID)
	if err != nil {
		return pricing.MachineView{}, err
	}
	for _, m := range machines {
		if m.NodeClass == nodeClass {
			return m, nil
		}
	}
	return pricing.MachineView{}, fmt.Errorf("%w: node class %q is not offered in region %q", pricing.ErrInvalidQuote, nodeClass, regionID)
}

type agentContext struct {
	ID          string
	WalletID    string
	DisplayName string
	KeyFP       string
	Pubkey      []byte
	Status      string
	UserID      string
	RegionID    string
	Currency    string
}

func agentContextFromForUpdateRow(row db.GetLeaseAgentContextForUpdateRow) agentContext {
	return agentContext{
		ID: row.ID, WalletID: row.WalletID, DisplayName: row.DisplayName,
		KeyFP: row.KeyFp, Pubkey: append([]byte(nil), row.Pubkey...), Status: row.Status,
		UserID: row.UserID, RegionID: row.RegionID, Currency: row.Currency,
	}
}

func walletContextFromRow(row db.GetWalletByIDForUpdateRow) (id, userID, regionID, currency, balance, held string) {
	return row.ID, row.UserID, row.RegionID, row.Currency, row.Balance, row.Held
}

type contractParams struct {
	ContractID  string
	Agent       agentContext
	Region      region.Region
	Machine     pricing.MachineView
	Recipe      pricing.Recipe
	PolicyRow   db.Policy
	Quote       pricing.LeaseQuote
	TermStart   time.Time
	PeriodDays  int
	PeriodHours int // B3-05 short slot (0 = day-based)
	CtxIn       int
	CtxOut      int
	Renewal     contract.RenewalInput
}

func (s *Service) buildContract(p contractParams) (contract.Contract, [32]byte, string, error) {
	if len(p.PolicyRow.BodyHash) != 32 {
		return contract.Contract{}, [32]byte{}, "", fmt.Errorf("%w: policy body hash must be 32 bytes", ErrInvalidInput)
	}
	keyFP := auth.KeyFingerprint(p.Agent.Pubkey)
	if p.Agent.KeyFP != "" && p.Agent.KeyFP != keyFP {
		return contract.Contract{}, [32]byte{}, "", fmt.Errorf("%w: agent key fingerprint mismatch", ErrInvalidInput)
	}
	loc, err := p.Region.Location()
	if err != nil {
		return contract.Contract{}, [32]byte{}, "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if p.TermStart.IsZero() {
		return contract.Contract{}, [32]byte{}, "", fmt.Errorf("%w: term start is required", ErrInvalidInput)
	}
	ctxIn, ctxOut := p.CtxIn, p.CtxOut
	if ctxIn == 0 {
		ctxIn = p.Recipe.CtxIn
	}
	if ctxOut == 0 {
		ctxOut = p.Recipe.CtxOut
	}
	policyHash := "sha256:" + hex.EncodeToString(p.PolicyRow.BodyHash)
	_ = loc
	in := contract.BuildInput{
		ContractID:    p.ContractID,
		Region:        p.Region,
		WalletID:      p.Agent.WalletID,
		AgentID:       p.Agent.ID,
		AgentKeyFP:    keyFP,
		NodeClass:     p.Machine.NodeClass,
		NodeTrust:     p.Machine.NodeTrust,
		LocationClass: p.Machine.LocationClass,
		Network: contract.Network{
			Mode:         "frp",
			TunnelRegion: p.Region.ID,
			TLS:          "passthrough_sni",
		},
		PolicyRef:     p.PolicyRow.ID,
		PolicyVersion: int(p.PolicyRow.Version),
		PolicyHash:    policyHash,
		ApprovedAt:    timeFrom(p.PolicyRow.ApprovedAt),
		Workload: contract.Workload{
			Model:         p.Recipe.Model,
			Quant:         p.Recipe.Quant,
			Engine:        p.Recipe.Engine,
			RecipeID:      p.Recipe.RecipeID,
			EngineImage:   p.Recipe.EngineImage,
			EngineVersion: p.Recipe.EngineVersion,
			CtxIn:         ctxIn,
			CtxOut:        ctxOut,
			BenchmarkID:   p.Quote.Benchmark.BenchmarkID,
		},
		Term: contract.TermInput{
			Start:       p.TermStart,
			PeriodDays:  p.PeriodDays,
			PeriodHours: p.PeriodHours,
			Renewal:     p.Renewal,
		},
		Pricing: contract.PricingInput{
			RatePerDayList:             p.Quote.ListRatePerDay,
			TOUEnabled:                 p.Quote.TOUScheduleRef != "",
			TOUScheduleRef:             p.Quote.TOUScheduleRef,
			UsageEnabled:               p.Quote.UsagePriceRef != "",
			UsagePriceRef:              p.Quote.UsagePriceRef,
			PrepayHold:                 p.Quote.PrepayHold,
			Proration:                  "per_hour",
			MinBillableHours:           1,
			RetentionRatePerDay:        p.Quote.RetentionRatePerDay,
			RetentionReleaseAfterHours: p.Quote.SuspendReleaseHours,
		},
	}
	c, err := contract.Build(in)
	if err != nil {
		return contract.Contract{}, [32]byte{}, "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	hash, err := contract.Hash(c)
	if err != nil {
		return contract.Contract{}, [32]byte{}, "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return c, hash, "sha256:" + hex.EncodeToString(hash[:]), nil
}

func (s *Service) validateCreateInput(in CreateInput) error {
	if strings.TrimSpace(in.AgentID) == "" {
		return fmt.Errorf("%w: agent_id is required", ErrInvalidInput)
	}
	if strings.TrimSpace(in.Region) == "" || strings.TrimSpace(in.NodeClass) == "" || strings.TrimSpace(in.RecipeID) == "" {
		return fmt.Errorf("%w: region, node_class and recipe_id are required", ErrInvalidInput)
	}
	if err := s.validatePeriod(in.PeriodDays, in.Start, in.PeriodHours); err != nil {
		return err
	}
	if in.CtxIn < 0 || in.CtxOut < 0 {
		return fmt.Errorf("%w: ctx_in and ctx_out must not be negative", ErrInvalidInput)
	}
	if strings.TrimSpace(in.HumanToken) != "" && strings.TrimSpace(in.ConfirmationID) == "" {
		return fmt.Errorf("%w: human_token requires confirmation_id", ErrInvalidInput)
	}
	return nil
}

// validatePeriod enforces the day/slot period split (B3-05): exactly one of
// period_days (>= 1) and period_hours (slot window) is set, and a slot window
// is whole-hour, strictly in the future and within [MinSlotHours, 168] hours.
// Boundary failures are 400 INVALID_INPUT, never NO_CAPACITY (no calendar
// oracle); calendar admission is the separate create/sign pre-check.
func (s *Service) validatePeriod(periodDays int, start time.Time, periodHours int) error {
	isSlot := periodHours > 0
	switch {
	case isSlot && periodDays != 0:
		return fmt.Errorf("%w: period_days and period_hours are mutually exclusive", ErrInvalidInput)
	case isSlot:
		if start.IsZero() {
			return fmt.Errorf("%w: start is required with period_hours", ErrInvalidInput)
		}
		if u := start.UTC(); u.Truncate(time.Hour) != u {
			return fmt.Errorf("%w: start must be hour-aligned (UTC)", ErrInvalidInput)
		}
		if !s.now().UTC().Before(start) {
			return fmt.Errorf("%w: start must be in the future", ErrInvalidInput)
		}
		if periodHours < s.minSlotHours || periodHours > pricing.MaxSlotHours {
			return fmt.Errorf("%w: period_hours must be in %d..%d, got %d", ErrInvalidInput, s.minSlotHours, pricing.MaxSlotHours, periodHours)
		}
	case periodDays < 1:
		return fmt.Errorf("%w: period_days must be at least 1", ErrInvalidInput)
	}
	return nil
}

// Create builds a lease draft within caps, or returns a pending_confirmation
// when a cap blocks it. An approved create_lease confirmation lets the same
// request skip the cap failure exactly once (confirmation -> consumed).
func (s *Service) Create(ctx context.Context, in CreateInput) (CreateResult, error) {
	if err := s.validateCreateInput(in); err != nil {
		return CreateResult{}, err
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return CreateResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	pre, err := q.GetLeaseAgentContext(ctx, in.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CreateResult{}, fmt.Errorf("%w: agent not found", ErrInvalidInput)
		}
		return CreateResult{}, err
	}
	walletRow, err := q.GetWalletByIDForUpdate(ctx, pre.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CreateResult{}, fmt.Errorf("%w: wallet not found", ErrInvalidInput)
		}
		return CreateResult{}, err
	}
	agentRow, err := q.GetLeaseAgentContextForUpdate(ctx, in.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CreateResult{}, fmt.Errorf("%w: agent not found", ErrInvalidInput)
		}
		return CreateResult{}, err
	}
	agent := agentContextFromForUpdateRow(agentRow)
	walletID, walletUserID, walletRegionID, walletCurrency, _, _ := walletContextFromRow(walletRow)
	if agent.WalletID != walletID {
		return CreateResult{}, fmt.Errorf("%w: agent does not belong to wallet", ErrInvalidInput)
	}
	if agent.Status != "active" {
		return CreateResult{}, ErrAgentNotActive
	}
	if walletRegionID != in.Region {
		return CreateResult{}, &region.RegionMismatchError{Expected: walletRegionID, Got: in.Region}
	}

	var (
		confirmationID  = strings.TrimSpace(in.ConfirmationID)
		hasConfirmation = confirmationID != ""
		confirmationRow db.Confirmation
		storedSubject   pendingSubject
		contractID      string
		termStart       time.Time
	)
	if hasConfirmation {
		confirmationRow, err = q.GetConfirmationForApprovalForUpdate(ctx, confirmationID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return CreateResult{}, ErrConfirmationNotFound
			}
			return CreateResult{}, err
		}
		if confirmationRow.AgentID != in.AgentID {
			return CreateResult{}, ErrConfirmationNotFound
		}
		if confirmationRow.Kind != "create_lease" {
			return CreateResult{}, ErrConfirmationMismatch
		}
		sub, subHash, err := parsePendingSubject(confirmationRow.Subject)
		if err != nil {
			return CreateResult{}, err
		}
		if len(confirmationRow.SubjectHash) != 32 ||
			subtle.ConstantTimeCompare(subHash[:], confirmationRow.SubjectHash) != 1 {
			return CreateResult{}, ErrConfirmationMismatch
		}
		if !now.Before(timeFrom(confirmationRow.Deadline)) || confirmationRow.Status == "expired" {
			return CreateResult{}, ErrConfirmationExpired
		}
		switch confirmationRow.Status {
		case "approved":
		case "pending", "denied", "consumed":
			return CreateResult{}, ErrConfirmationNotApproved
		default:
			return CreateResult{}, ErrConfirmationNotApproved
		}
		termStart, err = time.Parse(time.RFC3339, sub.TermStart)
		if err != nil || sub.ContractID == "" {
			return CreateResult{}, ErrConfirmationMismatch
		}
		storedSubject = sub
		contractID = sub.ContractID
	} else {
		termStart = now.Truncate(time.Second)
		contractID, err = newID("ct", now)
		if err != nil {
			return CreateResult{}, err
		}
	}
	if in.PeriodHours > 0 {
		// B3-05 short slot: the term starts at the requested slot window
		// start (hour-aligned UTC, validated), not at create time. The slot
		// window is pinned exactly by the signed contract term that follows
		// (and by its hash in the confirmation subject).
		termStart = in.Start.UTC()
	}

	// B3-05 short-slot create admission (advisory pre-check, lock-free):
	// the window must be sellable on at least one owned node NOW, or the
	// request is a HARD 409 NO_CAPACITY before anything is written (Q2:
	// never pending_confirmation). Runs after the agent/wallet locks and
	// before the caps check, so a no-capacity slot never mints a
	// confirmation. The authoritative gate stays the pickup (node row lock).
	if in.PeriodHours > 0 {
		if err := s.slotFits(ctx, q, in.Region, in.NodeClass, termStart, termStart.Add(time.Duration(in.PeriodHours)*time.Hour), now); err != nil {
			return CreateResult{}, err
		}
	}

	policyRow, err := q.GetLatestPolicyForAgentForUpdate(ctx, in.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CreateResult{}, fmt.Errorf("%w: no approved policy for agent", ErrInvalidInput)
		}
		return CreateResult{}, err
	}
	pol, err := policy.Parse(policyRow.Body)
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: stored policy invalid: %v", ErrInvalidInput, err)
	}
	quote, err := s.catalog.QuoteLease(pricing.QuoteLeaseRequest{
		Region:      in.Region,
		NodeClass:   in.NodeClass,
		RecipeID:    in.RecipeID,
		PeriodDays:  in.PeriodDays,
		PeriodHours: in.PeriodHours,
		CtxIn:       in.CtxIn,
		CtxOut:      in.CtxOut,
	}, now)
	if err != nil {
		return CreateResult{}, err
	}
	capsRes, capsErr := caps.Check(ctx, tx, caps.CheckInput{
		AgentID:  agent.ID,
		WalletID: walletID,
		RegionID: in.Region,
		Policy:   pol,
		Hold:     quote.PrepayHold,
		Now:      now,
	})
	if capsErr != nil && !isCapResolvable(capsErr) {
		return CreateResult{}, capsErr
	}
	freshCapReasons := capReasonsForErr(capsErr)
	if hasConfirmation && len(freshCapReasons) > 0 && !slices.Equal(storedSubject.CapReasons, freshCapReasons) {
		// The human approved different cap reason(s); require a fresh
		// confirmation instead of bypassing an unapproved cap (audit M3).
		return CreateResult{}, ErrConfirmationMismatch
	}
	pendingNeeded := capsErr != nil && !hasConfirmation

	reg, err := s.regionFor(in.Region)
	if err != nil {
		return CreateResult{}, err
	}
	machine, err := s.machineFor(in.Region, in.NodeClass)
	if err != nil {
		return CreateResult{}, err
	}
	recipe, err := s.catalog.Recipe(in.RecipeID)
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	renewal, err := renewalInputFor(pol, in.Renewal)
	if err != nil {
		return CreateResult{}, err
	}
	c, contractHash, contractHashStr, err := s.buildContract(contractParams{
		ContractID:  contractID,
		Agent:       agent,
		Region:      reg,
		Machine:     machine,
		Recipe:      recipe,
		PolicyRow:   policyRow,
		Quote:       quote,
		TermStart:   termStart,
		PeriodDays:  periodDaysForStore(in),
		PeriodHours: in.PeriodHours,
		CtxIn:       in.CtxIn,
		CtxOut:      in.CtxOut,
		Renewal:     renewal,
	})
	if err != nil {
		return CreateResult{}, err
	}
	loc, err := reg.Location()
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !capsRes.MonthToDateAfter.Valid() {
		return CreateResult{}, fmt.Errorf("%w: cap result missing month-to-date", ErrInvalidInput)
	}
	subCapReasons := freshCapReasons
	if hasConfirmation {
		subCapReasons = append([]string(nil), storedSubject.CapReasons...)
	}
	sub := pendingSubject{
		Action:             "create_lease",
		AgentID:            agent.ID,
		WalletID:           walletID,
		Region:             in.Region,
		Currency:           walletCurrency,
		NodeClass:          machine.NodeClass,
		Model:              recipe.Model,
		RecipeID:           recipe.RecipeID,
		PeriodDays:         strconv.Itoa(periodDaysForStore(in)),
		Amount:             quote.PrepayHold.ValueString(),
		MonthToDateAfter:   capsRes.MonthToDateAfter.ValueString(),
		ContractID:         contractID,
		ContractHash:       contractHashStr,
		ContractHashPrefix: contractHashPrefix(contractHashStr),
		PolicyID:           policyRow.ID,
		PolicyVersion:      int(policyRow.Version),
		PolicyHash:         "sha256:" + hex.EncodeToString(policyRow.BodyHash),
		TermStart:          termStart.In(loc).Format(time.RFC3339),
		CapReasons:         subCapReasons,
	}
	subjectBytes, subjectHash, err := buildPendingSubject(sub)
	if err != nil {
		return CreateResult{}, err
	}
	if hasConfirmation {
		// Stored subject hash was already verified above; compare the
		// decision-relevant fields used to reconstruct the contract.
		if !pendingSubjectsMatch(storedSubject, sub) {
			return CreateResult{}, ErrConfirmationMismatch
		}
		// The approved month-to-date ceiling must not be exceeded by later
		// spending; otherwise require a fresh confirmation (audit M3).
		approvedAfter, err := money.Parse(storedSubject.MonthToDateAfter, walletCurrency)
		if err != nil || !approvedAfter.Valid() || approvedAfter.IsNegative() {
			return CreateResult{}, ErrConfirmationMismatch
		}
		cmp, err := capsRes.MonthToDateAfter.Cmp(approvedAfter)
		if err != nil {
			return CreateResult{}, ErrConfirmationMismatch
		}
		if cmp > 0 {
			return CreateResult{}, ErrConfirmationMismatch
		}
		if token := strings.TrimSpace(in.HumanToken); token != "" {
			tokenHash := sha256.Sum256([]byte(token))
			tok, err := q.GetHumanTokenForUpdate(ctx, tokenHash[:])
			if err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return CreateResult{}, ErrHumanTokenInvalid
				}
				return CreateResult{}, err
			}
			if tok.ConfirmationID != confirmationID || tok.UserID != walletUserID {
				return CreateResult{}, ErrConfirmationMismatch
			}
			if tok.UsedAt.Valid {
				return CreateResult{}, ErrHumanTokenUsed
			}
			if !now.Before(timeFrom(tok.ExpiresAt)) {
				return CreateResult{}, ErrHumanTokenExpired
			}
			rows, err := q.MarkHumanTokenUsed(ctx, db.MarkHumanTokenUsedParams{
				TokenHash: tokenHash[:],
				UsedAt:    ts(now),
			})
			if err != nil {
				return CreateResult{}, err
			}
			if rows != 1 {
				return CreateResult{}, ErrHumanTokenUsed
			}
		}
		rows, err := q.ConsumeLeaseConfirmation(ctx, db.ConsumeLeaseConfirmationParams{
			ID:      confirmationID,
			AgentID: in.AgentID,
		})
		if err != nil {
			return CreateResult{}, err
		}
		if rows != 1 {
			return CreateResult{}, ErrConfirmationNotApproved
		}
	}

	if pendingNeeded {
		confID, err := newID("cf", now)
		if err != nil {
			return CreateResult{}, err
		}
		deadline := now.Add(s.confirmationTTL)
		verifyURI := s.appBaseURL + "/confirm/" + confID
		png, err := qrcode.Encode(verifyURI, qrcode.Medium, 256)
		if err != nil {
			return CreateResult{}, fmt.Errorf("lease: encode confirmation QR: %w", err)
		}
		qrDataURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
		if err := q.InsertLeaseConfirmation(ctx, db.InsertLeaseConfirmationParams{
			ID:          confID,
			AgentID:     in.AgentID,
			Subject:     string(subjectBytes),
			SubjectHash: subjectHash[:],
			Deadline:    ts(deadline),
			CreatedAt:   ts(now),
		}); err != nil {
			return CreateResult{}, err
		}
		reasonCode := capReasonCode(capsErr)
		eventPayload, err := json.Marshal(struct {
			ConfirmationID string    `json:"confirmation_id"`
			Kind           string    `json:"kind"`
			Action         string    `json:"action"`
			ReasonCode     string    `json:"reason_code"`
			ContractID     string    `json:"contract_id"`
			ContractHash   string    `json:"contract_hash"`
			Amount         string    `json:"amount"`
			Deadline       time.Time `json:"deadline"`
		}{
			ConfirmationID: confID,
			Kind:           "create_lease",
			Action:         "create_lease",
			ReasonCode:     reasonCode,
			ContractID:     contractID,
			ContractHash:   contractHashStr,
			Amount:         quote.PrepayHold.ValueString(),
			Deadline:       deadline,
		})
		if err != nil {
			return CreateResult{}, err
		}
		if err := q.InsertEvent(ctx, db.InsertEventParams{
			WalletID:  walletID,
			AgentID:   nullableText(agent.ID),
			Type:      "confirmation.created",
			Payload:   eventPayload,
			CreatedAt: ts(now),
		}); err != nil {
			return CreateResult{}, err
		}
		if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
			AgentID:      nullableText(agent.ID),
			UserID:       nullableText(walletUserID),
			Action:       "lease.pending_confirmation",
			ParamsDigest: subjectHash[:],
			Result:       nullableText("pending"),
			CreatedAt:    ts(now),
		}); err != nil {
			return CreateResult{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return CreateResult{}, err
		}
		return CreateResult{
			Pending:         true,
			ConfirmationID:  confID,
			ReasonCode:      reasonCode,
			Note:            capsErr.Error(),
			Deadline:        deadline,
			VerificationURI: verifyURI,
			QR:              qrDataURL,
		}, nil
	}

	// Day-based: the period runs region-local calendar days from termStart
	// (unchanged). Short slot: the period is the exact UTC window
	// [start, start+H) — no calendar-day math (hard rule 10: region time is
	// only for billing-day/month boundaries, which settlement handles).
	var periodStart, periodEnd time.Time
	if in.PeriodHours > 0 {
		periodStart = termStart
		periodEnd = termStart.Add(time.Duration(in.PeriodHours) * time.Hour)
	} else {
		periodStart, periodEnd, err = leasePeriod(termStart, in.PeriodDays, loc)
		if err != nil {
			return CreateResult{}, err
		}
	}
	leaseID, err := newID("ls", now)
	if err != nil {
		return CreateResult{}, err
	}
	var periodHours pgtype.Int4
	if in.PeriodHours > 0 {
		periodHours = pgtype.Int4{Int32: int32(in.PeriodHours), Valid: true}
	}
	if err := q.InsertLease(ctx, db.InsertLeaseParams{
		ID:             leaseID,
		WalletID:       walletID,
		AgentID:        agent.ID,
		RegionID:       in.Region,
		NodeID:         pgtype.Text{},
		ContractID:     pgtype.Text{String: contractID, Valid: true},
		State:          StateDraft,
		SlaStatus:      "ok",
		PeriodStart:    ts(periodStart),
		PeriodEnd:      ts(periodEnd),
		Version:        0,
		ConfirmationID: nullableText(confirmationID),
		CreatedAt:      ts(now),
		PeriodDays:     int32(periodDaysForStore(in)),
		PeriodHours:    periodHours,
	}); err != nil {
		return CreateResult{}, err
	}
	bodyBytes, err := contract.CanonicalBody(c)
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := q.InsertContract(ctx, db.InsertContractParams{
		ID:       contractID,
		LeaseID:  nullableText(leaseID),
		WalletID: walletID,
		AgentID:  agent.ID,
		RegionID: in.Region,
		Body:     string(bodyBytes),
		BodyHash: contractHash[:],
	}); err != nil {
		return CreateResult{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(agent.ID),
		UserID:       nullableText(walletUserID),
		Action:       "lease.created",
		ParamsDigest: contractHash[:],
		Result:       nullableText("draft"),
		CreatedAt:    ts(now),
	}); err != nil {
		return CreateResult{}, err
	}
	eventPayload, err := json.Marshal(struct {
		LeaseID      string `json:"lease_id"`
		ContractID   string `json:"contract_id"`
		ContractHash string `json:"contract_hash"`
		State        string `json:"state"`
	}{LeaseID: leaseID, ContractID: contractID, ContractHash: contractHashStr, State: StateDraft})
	if err != nil {
		return CreateResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  walletID,
		AgentID:   nullableText(agent.ID),
		Type:      "lease.created",
		Payload:   eventPayload,
		CreatedAt: ts(now),
	}); err != nil {
		return CreateResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return CreateResult{}, err
	}
	return CreateResult{
		LeaseID:      leaseID,
		State:        StateDraft,
		Contract:     c,
		ContractHash: contractHashStr,
	}, nil
}

// slotFits is the B3-05 advisory create/sign capacity pre-check: at least one
// OWNED node in region/class (sellable status, not retiring, no live pool
// deployment — see ListOwnedSlotCandidateNodes) whose §6.15 admission allows
// the exact slot window [start, end) AND that holds no overlapping occupying
// lease (NodeHasOverlappingLease). Lock-free on purpose: the authoritative
// gate is the heartbeat pickup under the node row lock, and a lease that
// passes here but loses the race stays signed and is skipped deterministically
// (B3-04 semantics). No candidates → ErrSlotNoCapacity (HARD 409 NO_CAPACITY,
// never pending_confirmation — Q2; the caller writes nothing).
func (s *Service) slotFits(ctx context.Context, q *db.Queries, regionID, nodeClass string, start, end, now time.Time) error {
	cands, err := q.ListOwnedSlotCandidateNodes(ctx, db.ListOwnedSlotCandidateNodesParams{
		RegionID: regionID, NodeClass: nodeClass, Now: ts(now),
	})
	if err != nil {
		return err
	}
	for _, n := range cands {
		if n.Retiring {
			continue
		}
		windows, err := q.ListNodeCalendarWindows(ctx, n.NodeID)
		if err != nil {
			return err
		}
		owner := ""
		if n.OwnerID.Valid {
			owner = n.OwnerID.String
		}
		in := lessor.AdmissionInputFromNodeRow(true, n.Status, owner, n.Timezone, n.Retiring, db.CalendarWindowsFromNodeRows(windows))
		if lessor.EvaluateAdmission(in, start, end, now) != lessor.AdmissionAllowed {
			continue
		}
		overlapping, err := q.NodeHasOverlappingLease(ctx, db.NodeHasOverlappingLeaseParams{
			NodeID: n.NodeID, WindowStart: ts(start), WindowEnd: ts(end),
		})
		if err != nil {
			return err
		}
		if overlapping {
			continue
		}
		return nil
	}
	return ErrSlotNoCapacity
}

// Sign verifies the agent signature over the stored contract hash, re-checks
// caps (unless the lease was created with an approved confirmation), reserves
// the prepay hold, signs as lessor and appends lease.signed to the ledger
// atomically.
func (s *Service) Sign(ctx context.Context, in SignInput) (SignResult, error) {
	if strings.TrimSpace(in.LeaseID) == "" || strings.TrimSpace(in.AgentID) == "" {
		return SignResult{}, fmt.Errorf("%w: lease_id and agent_id are required", ErrInvalidInput)
	}
	lesseeSig := strings.TrimSpace(in.LesseeSig)
	if lesseeSig == "" {
		return SignResult{}, fmt.Errorf("%w: lessee_sig is required", ErrInvalidInput)
	}
	if s.signer == nil {
		return SignResult{}, fmt.Errorf("%w: platform signer is required", ErrInvalidInput)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return SignResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	leaseRow, err := q.GetLeaseByID(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SignResult{}, ErrLeaseNotFound
		}
		return SignResult{}, err
	}
	if leaseRow.AgentID != in.AgentID {
		return SignResult{}, ErrLeaseNotFound
	}
	walletRow, err := q.GetWalletByIDForUpdate(ctx, leaseRow.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SignResult{}, ErrLeaseNotFound
		}
		return SignResult{}, err
	}
	walletID, walletUserID, walletRegionID, walletCurrency, _, _ := walletContextFromRow(walletRow)
	agentRow, err := q.GetLeaseAgentContextForUpdate(ctx, in.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SignResult{}, ErrLeaseNotFound
		}
		return SignResult{}, err
	}
	agent := agentContextFromForUpdateRow(agentRow)
	if agent.WalletID != walletID {
		return SignResult{}, fmt.Errorf("%w: agent does not belong to wallet", ErrInvalidInput)
	}
	if agent.Status != "active" {
		return SignResult{}, ErrAgentNotActive
	}
	if leaseRow.RegionID != walletRegionID {
		return SignResult{}, &region.RegionMismatchError{Expected: walletRegionID, Got: leaseRow.RegionID}
	}
	leaseRow, err = q.GetLeaseByIDForUpdate(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SignResult{}, ErrLeaseNotFound
		}
		return SignResult{}, err
	}
	if leaseRow.AgentID != in.AgentID {
		return SignResult{}, ErrLeaseNotFound
	}
	if leaseRow.State != StateDraft {
		return SignResult{}, ErrInvalidStateTransition
	}
	createdAt := timeFrom(leaseRow.CreatedAt)
	if createdAt.IsZero() {
		createdAt = timeFrom(leaseRow.PeriodStart)
	}
	if createdAt.IsZero() || !now.Before(createdAt.Add(DraftTTL)) {
		return SignResult{}, ErrDraftExpired
	}

	contractRow, err := q.GetContractByLeaseIDForUpdate(ctx, nullableText(leaseRow.ID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SignResult{}, ErrContractNotFound
		}
		return SignResult{}, err
	}
	if !leaseRow.ContractID.Valid || leaseRow.ContractID.String != contractRow.ID {
		return SignResult{}, ErrContractNotFound
	}
	var c contract.Contract
	if err := json.Unmarshal(contractRow.Body, &c); err != nil {
		return SignResult{}, fmt.Errorf("%w: decode body: %v", ErrContractInvalid, err)
	}
	c.Signatures = nil
	if err := c.Validate(); err != nil {
		return SignResult{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if c.ContractID != contractRow.ID {
		return SignResult{}, fmt.Errorf("%w: contract_id mismatch", ErrContractInvalid)
	}
	recomputedHash, err := contract.Hash(c)
	if err != nil {
		return SignResult{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if len(contractRow.BodyHash) != 32 ||
		subtle.ConstantTimeCompare(recomputedHash[:], contractRow.BodyHash) != 1 {
		return SignResult{}, fmt.Errorf("%w: body_hash mismatch", ErrContractInvalid)
	}
	contractHashStr := "sha256:" + hex.EncodeToString(recomputedHash[:])
	holdAmount, err := money.FromDecimal(c.Pricing.Billing.PrepayHold.Decimal(), money.Currency(c.Currency))
	if err != nil {
		return SignResult{}, fmt.Errorf("%w: prepay hold: %v", ErrContractInvalid, err)
	}
	if err := holdAmount.CheckCurrency(money.Currency(walletCurrency)); err != nil {
		return SignResult{}, err
	}
	if !holdAmount.IsPositive() {
		return SignResult{}, fmt.Errorf("%w: prepay hold must be positive", ErrContractInvalid)
	}

	// B3-05 short slot: the exact slot window must still be sellable on at
	// least one owned node at sign time (same advisory pre-check as at
	// create; the authoritative gate is the pickup). A calendar change since
	// create is a HARD 409 NO_CAPACITY (Q2): the hold is NOT reserved (the
	// transaction rolls back) and the draft survives for a retry once the
	// window is sellable again.
	if c.Term.PeriodHours > 0 {
		periodStart := timeFrom(leaseRow.PeriodStart)
		periodEnd := timeFrom(leaseRow.PeriodEnd)
		if periodStart.IsZero() || periodEnd.IsZero() || !periodEnd.After(periodStart) {
			return SignResult{}, fmt.Errorf("%w: invalid lease period", ErrContractInvalid)
		}
		// B3-05 fix round 1: a slot whose window has already started at sign
		// time can NEVER be scheduled (the heartbeat pickup skips elapsed
		// slot windows deterministically), so signing it would leave the
		// lease in signed forever with an open hold. Refuse it at the
		// boundary (400 INVALID_INPUT) before the calendar pre-check — the
		// draft survives (the agent creates a slot at a later window).
		if !now.Before(periodStart) {
			return SignResult{}, fmt.Errorf("%w: slot period_start %s is not in the future at sign time",
				ErrInvalidInput, periodStart.Format(time.RFC3339))
		}
		if err := s.slotFits(ctx, q, leaseRow.RegionID, c.Parties.Lessor.NodeClass, periodStart, periodEnd, now); err != nil {
			return SignResult{}, err
		}
	}

	c.Signatures = &contract.Signatures{
		LesseeAgent: contract.Signature{
			Alg: "ed25519",
			Sig: lesseeSig,
			Ts:  now.Format(time.RFC3339),
		},
	}
	if err := contract.VerifyLessee(c, ed25519.PublicKey(agent.Pubkey)); err != nil {
		return SignResult{}, ErrInvalidSignature
	}

	var (
		confirmed                bool
		approvedCapReasons       []string
		approvedMonthToDateAfter money.Amount
	)
	if leaseRow.ConfirmationID.Valid && strings.TrimSpace(leaseRow.ConfirmationID.String) != "" {
		confRow, err := q.GetConfirmationForApprovalForUpdate(ctx, leaseRow.ConfirmationID.String)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return SignResult{}, ErrConfirmationMismatch
			}
			return SignResult{}, err
		}
		if confRow.AgentID != in.AgentID || confRow.Kind != "create_lease" {
			return SignResult{}, ErrConfirmationMismatch
		}
		storedSub, storedHash, err := parsePendingSubject(confRow.Subject)
		if err != nil {
			return SignResult{}, err
		}
		if len(confRow.SubjectHash) != 32 ||
			subtle.ConstantTimeCompare(storedHash[:], confRow.SubjectHash) != 1 {
			return SignResult{}, ErrConfirmationMismatch
		}
		if storedSub.AgentID != agent.ID || storedSub.WalletID != walletID ||
			storedSub.ContractID != contractRow.ID || storedSub.ContractHash != contractHashStr ||
			storedSub.Amount != holdAmount.ValueString() {
			return SignResult{}, ErrConfirmationMismatch
		}
		approvedMonthToDateAfter, err = money.Parse(storedSub.MonthToDateAfter, walletCurrency)
		if err != nil || !approvedMonthToDateAfter.Valid() || approvedMonthToDateAfter.IsNegative() {
			return SignResult{}, ErrConfirmationMismatch
		}
		approvedCapReasons = append([]string(nil), storedSub.CapReasons...)
		confirmed = true
	}

	policyRow, err := q.GetLatestPolicyForAgentForUpdate(ctx, in.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SignResult{}, fmt.Errorf("%w: no approved policy for agent", ErrInvalidInput)
		}
		return SignResult{}, err
	}
	pol, err := policy.Parse(policyRow.Body)
	if err != nil {
		return SignResult{}, fmt.Errorf("%w: stored policy invalid: %v", ErrInvalidInput, err)
	}
	capsRes, capsErr := caps.Check(ctx, tx, caps.CheckInput{
		AgentID:  agent.ID,
		WalletID: walletID,
		RegionID: leaseRow.RegionID,
		Policy:   pol,
		Hold:     holdAmount,
		Now:      now,
	})
	if capsErr != nil {
		if !isCapResolvable(capsErr) {
			return SignResult{}, capsErr
		}
		if !confirmed {
			return SignResult{}, capsErr
		}
		// Skip only the cap reason(s) the human explicitly approved; any
		// other cap failure still blocks signing (audit M3).
		reason := capReasonCode(capsErr)
		if reason == "" || !slices.Contains(approvedCapReasons, reason) {
			return SignResult{}, capsErr
		}
	}
	if confirmed {
		// The approved month-to-date figure is a ceiling: if later spending
		// raised month-to-date-after above what the human saw, require a new
		// confirmation. billing.Reserve below still enforces available balance.
		cmp, err := capsRes.MonthToDateAfter.Cmp(approvedMonthToDateAfter)
		if err != nil {
			return SignResult{}, ErrConfirmationMismatch
		}
		if cmp > 0 {
			return SignResult{}, fmt.Errorf("%w: month-to-date after hold exceeds approved amount", ErrConfirmationMismatch)
		}
	}

	holdID, err := newID("hd", now)
	if err != nil {
		return SignResult{}, err
	}
	periodStart := timeFrom(leaseRow.PeriodStart)
	periodEnd := timeFrom(leaseRow.PeriodEnd)
	if periodStart.IsZero() || periodEnd.IsZero() || !periodEnd.After(periodStart) {
		return SignResult{}, fmt.Errorf("%w: invalid lease period", ErrContractInvalid)
	}
	if _, err := billing.Reserve(ctx, tx, billing.ReserveInput{
		HoldID:      holdID,
		LeaseID:     leaseRow.ID,
		WalletID:    walletID,
		Amount:      holdAmount,
		PeriodStart: periodStart,
		PeriodEnd:   periodEnd,
		PeriodDays:  c.Term.PeriodDays,
	}); err != nil {
		return SignResult{}, err
	}
	if err := contract.SignAsLessor(ctx, &c, s.signer, now); err != nil {
		return SignResult{}, fmt.Errorf("lease: platform sign: %w", err)
	}
	ledgerBody, err := json.Marshal(struct {
		LeaseID      string       `json:"lease_id"`
		ContractID   string       `json:"contract_id"`
		ContractHash string       `json:"contract_hash"`
		Hold         money.Amount `json:"hold"`
	}{
		LeaseID:      leaseRow.ID,
		ContractID:   contractRow.ID,
		ContractHash: contractHashStr,
		Hold:         holdAmount,
	})
	if err != nil {
		return SignResult{}, err
	}
	entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
		RegionID:  leaseRow.RegionID,
		Kind:      "lease.signed",
		RefID:     leaseRow.ID,
		Body:      ledgerBody,
		CreatedAt: now,
	})
	if err != nil {
		return SignResult{}, err
	}
	if err := contract.AttachLedger(&c, entry.Hash, entry.Seq); err != nil {
		return SignResult{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	lesseeRaw, err := base64.RawURLEncoding.DecodeString(c.Signatures.LesseeAgent.Sig)
	if err != nil {
		return SignResult{}, ErrInvalidSignature
	}
	lessorRaw, err := base64.RawURLEncoding.DecodeString(c.Signatures.Lessor.Sig)
	if err != nil {
		return SignResult{}, fmt.Errorf("%w: platform signature encoding", ErrContractInvalid)
	}
	rows, err := q.UpdateContractSigned(ctx, db.UpdateContractSignedParams{
		ID:        contractRow.ID,
		LesseeSig: lesseeRaw,
		LessorSig: lessorRaw,
		LedgerSeq: pgtype.Int8{Int64: entry.Seq, Valid: true},
	})
	if err != nil {
		return SignResult{}, err
	}
	if rows != 1 {
		return SignResult{}, ErrInvalidStateTransition
	}
	rows, err = q.MarkLeaseSigned(ctx, db.MarkLeaseSignedParams{
		ID:      leaseRow.ID,
		Version: leaseRow.Version,
	})
	if err != nil {
		return SignResult{}, err
	}
	if rows != 1 {
		return SignResult{}, ErrInvalidStateTransition
	}
	eventPayload, err := json.Marshal(struct {
		LeaseID      string       `json:"lease_id"`
		ContractID   string       `json:"contract_id"`
		ContractHash string       `json:"contract_hash"`
		Hold         money.Amount `json:"hold"`
		LedgerSeq    int64        `json:"ledger_seq"`
	}{
		LeaseID:      leaseRow.ID,
		ContractID:   contractRow.ID,
		ContractHash: contractHashStr,
		Hold:         holdAmount,
		LedgerSeq:    entry.Seq,
	})
	if err != nil {
		return SignResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  walletID,
		AgentID:   nullableText(agent.ID),
		Type:      "lease.signed",
		Payload:   eventPayload,
		CreatedAt: ts(now),
	}); err != nil {
		return SignResult{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(agent.ID),
		UserID:       nullableText(walletUserID),
		Action:       "lease.signed",
		ParamsDigest: recomputedHash[:],
		Result:       nullableText("signed"),
		LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
		CreatedAt:    ts(now),
	}); err != nil {
		return SignResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return SignResult{}, err
	}
	return SignResult{
		LeaseID:      leaseRow.ID,
		State:        StateSigned,
		Contract:     c,
		ContractHash: contractHashStr,
		HoldID:       holdID,
		LedgerSeq:    entry.Seq,
	}, nil
}
