package lease

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/shopspring/decimal"
	"github.com/skip2/go-qrcode"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
)

// Renewal actions returned by EvaluateRenewal.
const (
	RenewalActionRenewAuto         = "renew_auto"
	RenewalActionNeedsConfirmation = "needs_confirmation"
	RenewalActionExpire            = "expire"
)

// Renewal reason codes (server-owned allow-list for ledger/event payloads).
const (
	ReasonRenewalAllowed      = "RENEWAL_ALLOWED"
	ReasonRenewalAsk          = "RENEWAL_ASK"
	ReasonRenewalOff          = "RENEWAL_OFF"
	ReasonAgentInactive       = "AGENT_INACTIVE"
	ReasonStopAfterReached    = "STOP_AFTER_REACHED"
	ReasonCostConditionUnmet  = "LAST_PERIOD_COST_CONDITION_UNMET"
	ReasonSLAConditionUnmet   = "SLA_CONDITION_UNMET"
	ReasonContractProposed    = "CONTRACT_PROPOSED"
	ReasonMaxCostExceeded     = "MAX_COST_PER_RENEWAL_EXCEEDED"
	ReasonInsufficientBalance = "INSUFFICIENT_BALANCE"
	ReasonRenewalApproved     = "RENEWAL_APPROVED"
	// ReasonRenewalCalendarBlocked marks a calendar-DENIED renewal (B3-04
	// fix round 1): the evaluator moved the lease to expiring without a
	// confirmation because the node's sale calendar does not admit the new
	// period. It rides the RenewalResult; the transition ledger payload
	// carries only the server-owned trigger (renewal_off_or_denied).
	ReasonRenewalCalendarBlocked = "RENEWAL_CALENDAR_BLOCKED"
	// ReasonPeriodEnded marks a lease the evaluator reached only after its
	// period had ended and billing had closed the period's hold (for example
	// after a worker outage): it is not renewed late, it moves to expiring.
	ReasonPeriodEnded = "PERIOD_ENDED"
)

// ErrRenewalCalendarBlocked is returned from the EXPLICIT Renew path when
// the lease node's sale calendar does not admit the renewal period
// (B3-04, §6.15): a HARD 409 NO_CAPACITY, NEVER pending_confirmation
// (DECISIONS B3-01 fix round 1, Q2). The transaction rolls back, so the
// un-consumed confirmation survives for a later attempt.
//
// The renewal JOB never returns it (B3-04 fix round 1): a calendar block on
// a renewal decision is a DENIAL, not a skip — the evaluator transitions
// the lease to expiring (applyRenewalDecision) so no lease stays active
// past period_end on a node the lessor took back for self-use.
var ErrRenewalCalendarBlocked = errors.New("lease: renewal blocked by the node's sale calendar")

// renewalCalendarAdmitted checks the node's §6.15 admission over
// [newStart, newEnd) under the node row lock (FOR UPDATE): a concurrent
// calendar declare holding that lock is observed before the decision, so
// the gate is authoritative at commit time. A missing node fails closed as
// blocked; a platform node (no owner) is always allowed.
func renewalCalendarAdmitted(ctx context.Context, q *db.Queries, nodeID string, newStart, newEnd, now time.Time) error {
	if nodeID == "" {
		return nil
	}
	row, err := q.GetNodeAdmissionContextForUpdate(ctx, db.GetNodeAdmissionContextForUpdateParams{NodeID: nodeID, Now: ts(now)})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRenewalCalendarBlocked
		}
		return err
	}
	windows, err := q.ListNodeCalendarWindows(ctx, nodeID)
	if err != nil {
		return err
	}
	owner := ""
	if row.OwnerID.Valid {
		owner = row.OwnerID.String
	}
	in := lessor.AdmissionInputFromNodeRow(true, row.Status, owner, row.Timezone, row.Retiring, db.CalendarWindowsFromNodeRows(windows))
	if lessor.EvaluateAdmission(in, newStart, newEnd, now) != lessor.AdmissionAllowed {
		return ErrRenewalCalendarBlocked
	}
	return nil
}

// ErrRenewalDenied is returned when an approved renewal can no longer proceed
// (policy off, stop_after reached, or agent inactive).
var ErrRenewalDenied = errors.New("lease: renewal denied")

// GracePeriod is how long an expiring lease remains in grace after period_end
// before lease.timers terminates it (DESIGN.md §4.2).
const GracePeriod = 24 * time.Hour

// RenewalEvalInput is the pure input for EvaluateRenewal.
type RenewalEvalInput struct {
	Policy                  policy.Policy
	Snapshot                contract.Renewal
	AgentActive             bool
	Now                     time.Time
	Location                *time.Location
	LastPeriodRentalCharges money.Amount
	LastPeriodDays          int
	// LastPeriodKnown is false for the first lease period (no completed prior
	// period exists); auto cost condition then fails closed to confirmation.
	LastPeriodKnown bool
	SLA7d           decimal.Decimal
	// SLAKnown is false when no SLA samples exist in the rolling 7d window;
	// auto SLA condition then fails closed to confirmation.
	SLAKnown                bool
	PendingContractProposal bool
	CapsState               caps.State
	ListRatePerDay          money.Amount
	// SlotHours is the B3-05 short-slot length in whole hours (0 =
	// day-based). When set, the renewal extends by the SAME slot length:
	// the new period is LastPeriodEnd + SlotHours and the hold is the
	// pro-rated list rate (pricing.SlotHold), never policy/snapshot days.
	SlotHours int
}

// RenewalDecision is the result of EvaluateRenewal.
type RenewalDecision struct {
	Action            string
	Mode              string
	RenewPeriodDays   int
	Hold              money.Amount
	MaxCostPerRenewal money.Amount
	ReasonCode        string
}

func renewalModeRank(mode string) (int, error) {
	switch mode {
	case policy.RenewalOff:
		return 0, nil
	case policy.RenewalAsk:
		return 1, nil
	case policy.RenewalAuto:
		return 2, nil
	default:
		return 0, fmt.Errorf("%w: unknown renewal mode %q", ErrInvalidInput, mode)
	}
}

// StrictestRenewalMode returns the stricter of two renewal modes:
// off < ask < auto (DESIGN.md §5.4).
func StrictestRenewalMode(a, b string) (string, error) {
	ra, err := renewalModeRank(a)
	if err != nil {
		return "", err
	}
	rb, err := renewalModeRank(b)
	if err != nil {
		return "", err
	}
	if ra <= rb {
		return a, nil
	}
	return b, nil
}

func minMoneyAmount(a, b money.Amount) (money.Amount, error) {
	cmp, err := a.Cmp(b)
	if err != nil {
		return money.Amount{}, err
	}
	if cmp <= 0 {
		return a, nil
	}
	return b, nil
}

func maxDecimal(a, b decimal.Decimal) decimal.Decimal {
	if a.GreaterThan(b) {
		return a
	}
	return b
}

func parseStopAfter(value string, loc *time.Location) (time.Time, bool, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false, nil
	}
	t, err := time.ParseInLocation("2006-01-02", value, loc)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("%w: stop_after %q: %v", ErrInvalidInput, value, err)
	}
	return t, true, nil
}

// EvaluateRenewal applies DESIGN.md §5.4 / IMPLEMENTATION.md §6.4 using the
// stricter of the current policy and the signed contract snapshot. Auto
// renewal is only chosen when every condition passes and the new hold passes
// caps and max_cost_per_renewal; otherwise it falls back to confirmation.
// Missing optional cost/SLA thresholds fail closed (confirmation).
func EvaluateRenewal(in RenewalEvalInput) (RenewalDecision, error) {
	if err := in.Policy.Validate(); err != nil {
		return RenewalDecision{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if in.Now.IsZero() {
		return RenewalDecision{}, fmt.Errorf("%w: now is required", ErrInvalidInput)
	}
	if in.Location == nil {
		return RenewalDecision{}, fmt.Errorf("%w: location is required", ErrInvalidInput)
	}
	if in.LastPeriodDays < 1 {
		return RenewalDecision{}, fmt.Errorf("%w: last period days must be >= 1", ErrInvalidInput)
	}
	if !in.LastPeriodRentalCharges.Valid() || in.LastPeriodRentalCharges.IsNegative() {
		return RenewalDecision{}, fmt.Errorf("%w: last period rental charges must be a non-negative valid amount", ErrInvalidInput)
	}
	if in.SLAKnown && (in.SLA7d.IsNegative() || in.SLA7d.GreaterThan(decimal.NewFromInt(1))) {
		return RenewalDecision{}, fmt.Errorf("%w: SLA must be between 0 and 1", ErrInvalidInput)
	}
	if !in.ListRatePerDay.Valid() || !in.ListRatePerDay.IsPositive() {
		return RenewalDecision{}, fmt.Errorf("%w: list rate must be a positive valid amount", ErrInvalidInput)
	}
	currency := money.Currency(in.Policy.Currency)
	if err := in.ListRatePerDay.CheckCurrency(currency); err != nil {
		return RenewalDecision{}, fmt.Errorf("%w: list rate: %v", ErrInvalidInput, err)
	}
	if err := in.LastPeriodRentalCharges.CheckCurrency(currency); err != nil {
		return RenewalDecision{}, fmt.Errorf("%w: last period charges: %v", ErrInvalidInput, err)
	}

	mode, err := StrictestRenewalMode(in.Policy.Renewal.Mode, in.Snapshot.Mode)
	if err != nil {
		return RenewalDecision{}, err
	}
	if in.Snapshot.RenewPeriodDays < 1 {
		return RenewalDecision{}, fmt.Errorf("%w: snapshot renew_period_days must be >= 1", ErrInvalidInput)
	}
	renewDays := in.Policy.Renewal.RenewPeriodDays
	if in.Snapshot.RenewPeriodDays < renewDays {
		renewDays = in.Snapshot.RenewPeriodDays
	}
	if in.SlotHours > 0 {
		// B3-05 short slot: the renewal extends by the SAME slot length
		// (fixed by the signed contract, not by policy/snapshot days). The
		// day figure is ceil(slot hours/24) — >= 1, so every day-based check
		// below (subject, ledger, UpdateLeaseRenewed) stays valid.
		renewDays = contract.CeilPeriodDays(in.SlotHours)
	}
	policyMaxCost, err := money.Parse(in.Policy.Renewal.MaxCostPerRenewal, in.Policy.Currency)
	if err != nil {
		return RenewalDecision{}, fmt.Errorf("%w: policy max_cost_per_renewal: %v", ErrInvalidInput, err)
	}
	snapshotMaxCost, err := money.FromDecimal(in.Snapshot.MaxCostPerRenewal.Decimal(), currency)
	if err != nil || snapshotMaxCost.IsNegative() {
		return RenewalDecision{}, fmt.Errorf("%w: snapshot max_cost_per_renewal is invalid", ErrInvalidInput)
	}
	maxCost, err := minMoneyAmount(policyMaxCost, snapshotMaxCost)
	if err != nil {
		return RenewalDecision{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	// Day-based: rate_per_day x days (unchanged). Short slot: the pro-rated
	// list rate, rate_per_day x hours / 24 rounded to minor units (B3-05,
	// same rounding as the slot's create/sign hold).
	var hold money.Amount
	if in.SlotHours > 0 {
		hold, err = pricing.SlotHold(in.ListRatePerDay, in.SlotHours)
	} else {
		hold, err = in.ListRatePerDay.MulInt(int64(renewDays))
	}
	if err != nil {
		return RenewalDecision{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	decision := RenewalDecision{
		Mode:              mode,
		RenewPeriodDays:   renewDays,
		Hold:              hold,
		MaxCostPerRenewal: maxCost,
	}

	if !in.AgentActive {
		decision.Action = RenewalActionExpire
		decision.ReasonCode = ReasonAgentInactive
		return decision, nil
	}
	if mode == policy.RenewalOff {
		decision.Action = RenewalActionExpire
		decision.ReasonCode = ReasonRenewalOff
		return decision, nil
	}

	policyStop, hasPolicyStop, err := parseStopAfter(in.Policy.Renewal.StopAfter, in.Location)
	if err != nil {
		return RenewalDecision{}, err
	}
	snapshotStop, hasSnapshotStop, err := parseStopAfter(in.Snapshot.StopAfter, in.Location)
	if err != nil {
		return RenewalDecision{}, err
	}
	if hasPolicyStop || hasSnapshotStop {
		stopAt := policyStop
		if !hasPolicyStop || (hasSnapshotStop && snapshotStop.Before(stopAt)) {
			stopAt = snapshotStop
		}
		if !in.Now.Before(stopAt) {
			decision.Action = RenewalActionExpire
			decision.ReasonCode = ReasonStopAfterReached
			return decision, nil
		}
	}

	if mode == policy.RenewalAsk {
		decision.Action = RenewalActionNeedsConfirmation
		decision.ReasonCode = ReasonRenewalAsk
		return decision, nil
	}

	// mode == auto: every condition must pass, otherwise fall back to ask.
	if !in.LastPeriodKnown ||
		strings.TrimSpace(in.Policy.Renewal.IfLastPeriodActualCostPerDayLe) == "" ||
		in.Snapshot.IfLastPeriodActualCostPerDayLe == nil {
		decision.Action = RenewalActionNeedsConfirmation
		decision.ReasonCode = ReasonCostConditionUnmet
		return decision, nil
	}
	policyIfLast, err := money.Parse(in.Policy.Renewal.IfLastPeriodActualCostPerDayLe, in.Policy.Currency)
	if err != nil {
		return RenewalDecision{}, fmt.Errorf("%w: policy if_last_period_actual_cost_per_day_le: %v", ErrInvalidInput, err)
	}
	snapshotIfLast, err := money.FromDecimal(in.Snapshot.IfLastPeriodActualCostPerDayLe.Decimal(), currency)
	if err != nil || snapshotIfLast.IsNegative() {
		return RenewalDecision{}, fmt.Errorf("%w: snapshot if_last_period_actual_cost_per_day_le is invalid", ErrInvalidInput)
	}
	ifLastBound, err := minMoneyAmount(policyIfLast, snapshotIfLast)
	if err != nil {
		return RenewalDecision{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	chargesBound, err := ifLastBound.MulInt(int64(in.LastPeriodDays))
	if err != nil {
		return RenewalDecision{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if cmp, err := in.LastPeriodRentalCharges.Cmp(chargesBound); err != nil {
		return RenewalDecision{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	} else if cmp > 0 {
		decision.Action = RenewalActionNeedsConfirmation
		decision.ReasonCode = ReasonCostConditionUnmet
		return decision, nil
	}

	if !in.SLAKnown ||
		strings.TrimSpace(in.Policy.Renewal.IfSLARolling7dGe) == "" ||
		in.Snapshot.IfSLARolling7dGe == nil {
		decision.Action = RenewalActionNeedsConfirmation
		decision.ReasonCode = ReasonSLAConditionUnmet
		return decision, nil
	}
	policySLA, err := decimal.NewFromString(strings.TrimSpace(in.Policy.Renewal.IfSLARolling7dGe))
	if err != nil || policySLA.IsNegative() || policySLA.GreaterThan(decimal.NewFromInt(1)) {
		return RenewalDecision{}, fmt.Errorf("%w: policy if_sla_rolling_7d_ge is invalid", ErrInvalidInput)
	}
	snapshotSLA := in.Snapshot.IfSLARolling7dGe.Decimal()
	if snapshotSLA.IsNegative() || snapshotSLA.GreaterThan(decimal.NewFromInt(1)) {
		return RenewalDecision{}, fmt.Errorf("%w: snapshot if_sla_rolling_7d_ge is invalid", ErrInvalidInput)
	}
	if in.SLA7d.LessThan(maxDecimal(policySLA, snapshotSLA)) {
		decision.Action = RenewalActionNeedsConfirmation
		decision.ReasonCode = ReasonSLAConditionUnmet
		return decision, nil
	}

	if in.PendingContractProposal {
		decision.Action = RenewalActionNeedsConfirmation
		decision.ReasonCode = ReasonContractProposed
		return decision, nil
	}
	if cmp, err := hold.Cmp(maxCost); err != nil {
		return RenewalDecision{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	} else if cmp > 0 {
		decision.Action = RenewalActionNeedsConfirmation
		decision.ReasonCode = ReasonMaxCostExceeded
		return decision, nil
	}
	limits, err := caps.LimitsFromPolicy(in.Policy)
	if err != nil {
		return RenewalDecision{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if _, capsErr := caps.Evaluate(limits, hold, in.CapsState); capsErr != nil {
		decision.Action = RenewalActionNeedsConfirmation
		switch {
		case errors.Is(capsErr, caps.ErrOverPerLeaseCap):
			decision.ReasonCode = ReasonOverPerLeaseCap
		case errors.Is(capsErr, caps.ErrOverMonthlyCap):
			decision.ReasonCode = ReasonOverMonthlyCap
		case errors.Is(capsErr, caps.ErrMaxConcurrentLeases):
			decision.ReasonCode = ReasonMaxConcurrent
		case errors.Is(capsErr, caps.ErrInsufficientBalance):
			decision.ReasonCode = ReasonInsufficientBalance
		default:
			return RenewalDecision{}, fmt.Errorf("%w: %v", ErrInvalidInput, capsErr)
		}
		return decision, nil
	}
	decision.Action = RenewalActionRenewAuto
	decision.ReasonCode = ReasonRenewalAllowed
	return decision, nil
}

// RenewInput requests completion of an approved renewal confirmation for an
// expiring lease.
type RenewInput struct {
	LeaseID        string
	AgentID        string
	ConfirmationID string
	HumanToken     string
}

// RenewalResult reports the outcome of evaluating or applying one renewal.
type RenewalResult struct {
	LeaseID         string
	Action          string // "renewed", "pending_confirmation", "expiring"
	Mode            string
	ReasonCode      string
	RenewPeriodDays int
	Hold            money.Amount
	HoldID          string
	PeriodStart     time.Time
	PeriodEnd       time.Time
	ConfirmationID  string
	Note            string
	Deadline        time.Time
	VerificationURI string
	QR              string
	LedgerSeq       int64
}

type renewalSubject struct {
	Action             string `json:"action"`
	AgentID            string `json:"agent_id"`
	WalletID           string `json:"wallet_id"`
	Region             string `json:"region"`
	Currency           string `json:"currency"`
	LeaseID            string `json:"lease_id"`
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
	CurrentPeriodEnd   string `json:"current_period_end"`
	PeriodStart        string `json:"period_start"`
	PeriodEnd          string `json:"period_end"`
}

type renewalComputation struct {
	Contract                contract.Contract
	ContractHash            [32]byte
	ListRate                money.Amount
	Location                *time.Location
	PolicyRow               db.Policy
	Policy                  policy.Policy
	Decision                RenewalDecision
	CapsResult              caps.Result
	CurrentPeriodEnd        time.Time
	NewPeriodStart          time.Time
	NewPeriodEnd            time.Time
	EvaluationStart         time.Time
	LastPeriodRentalCharges money.Amount
	LastPeriodDays          int
	WalletUserID            string
}

func loadVerifiedContractForLease(ctx context.Context, tx pgx.Tx, leaseRow db.Lease, walletRow db.GetWalletByIDForUpdateRow) (contract.Contract, [32]byte, error) {
	q := db.New(tx)
	if !leaseRow.ContractID.Valid || strings.TrimSpace(leaseRow.ContractID.String) == "" {
		return contract.Contract{}, [32]byte{}, ErrContractNotFound
	}
	contractRow, err := q.GetContractByLeaseIDForUpdate(ctx, nullableText(leaseRow.ID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return contract.Contract{}, [32]byte{}, ErrContractNotFound
		}
		return contract.Contract{}, [32]byte{}, err
	}
	if contractRow.ID != leaseRow.ContractID.String {
		return contract.Contract{}, [32]byte{}, ErrContractNotFound
	}
	var c contract.Contract
	if err := json.Unmarshal(contractRow.Body, &c); err != nil {
		return contract.Contract{}, [32]byte{}, fmt.Errorf("%w: decode body: %v", ErrContractInvalid, err)
	}
	c.Signatures = nil
	if err := c.Validate(); err != nil {
		return contract.Contract{}, [32]byte{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if c.ContractID != contractRow.ID {
		return contract.Contract{}, [32]byte{}, fmt.Errorf("%w: contract_id mismatch", ErrContractInvalid)
	}
	recomputedHash, err := contract.Hash(c)
	if err != nil {
		return contract.Contract{}, [32]byte{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if len(contractRow.BodyHash) != 32 ||
		subtle.ConstantTimeCompare(recomputedHash[:], contractRow.BodyHash) != 1 {
		return contract.Contract{}, [32]byte{}, fmt.Errorf("%w: body_hash mismatch", ErrContractInvalid)
	}
	if c.Region != leaseRow.RegionID {
		return contract.Contract{}, [32]byte{}, &region.RegionMismatchError{Expected: leaseRow.RegionID, Got: c.Region}
	}
	if c.Parties.Lessee.Wallet != walletRow.ID {
		return contract.Contract{}, [32]byte{}, fmt.Errorf("%w: contract wallet mismatch", ErrContractInvalid)
	}
	if c.Currency != walletRow.Currency {
		return contract.Contract{}, [32]byte{}, &money.CurrencyMismatchError{
			Expected: money.Currency(walletRow.Currency),
			Got:      money.Currency(c.Currency),
		}
	}
	return c, recomputedHash, nil
}

// renewalPeriodEnd is the end of the renewal period: a day-based lease is
// extended by the decision's region-local calendar days (unchanged); a B3-05
// short slot is extended by EXACTLY the slot length in hours (UTC, no
// calendar-day math — the slot window is whole-hour by contract validation).
func renewalPeriodEnd(periodEnd time.Time, renewDays, slotHours int, loc *time.Location) time.Time {
	if slotHours > 0 {
		return periodEnd.Add(time.Duration(slotHours) * time.Hour)
	}
	return periodEnd.In(loc).AddDate(0, 0, renewDays).UTC()
}

func (s *Service) computeRenewalState(ctx context.Context, tx pgx.Tx, leaseRow db.Lease, walletRow db.GetWalletByIDForUpdateRow, agentActive bool, now time.Time) (renewalComputation, error) {
	q := db.New(tx)
	c, contractHash, err := loadVerifiedContractForLease(ctx, tx, leaseRow, walletRow)
	if err != nil {
		return renewalComputation{}, err
	}
	listRate, err := money.FromDecimal(c.Pricing.Rental.RatePerDayList.Decimal(), money.Currency(c.Currency))
	if err != nil || !listRate.IsPositive() {
		return renewalComputation{}, fmt.Errorf("%w: invalid list rate", ErrContractInvalid)
	}
	if c.Pricing.Rental.TimeOfUse.Enabled {
		ref := strings.TrimSpace(c.Pricing.Rental.TimeOfUse.ScheduleRef)
		if ref == "" {
			return renewalComputation{}, fmt.Errorf("%w: TOU schedule_ref is required", ErrContractInvalid)
		}
		sched, err := s.catalog.TOUScheduleByID(ref)
		if err != nil {
			return renewalComputation{}, fmt.Errorf("%w: TOU schedule %q: %v", ErrContractInvalid, ref, err)
		}
		if sched.Region != leaseRow.RegionID {
			return renewalComputation{}, &region.RegionMismatchError{Expected: leaseRow.RegionID, Got: sched.Region}
		}
	}
	tz, err := q.GetRegionTimezone(ctx, leaseRow.RegionID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return renewalComputation{}, fmt.Errorf("%w: region %q not found", ErrContractInvalid, leaseRow.RegionID)
		}
		return renewalComputation{}, err
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return renewalComputation{}, fmt.Errorf("%w: region timezone %q: %v", ErrContractInvalid, tz, err)
	}
	periodStart := timeFrom(leaseRow.PeriodStart)
	periodEnd := timeFrom(leaseRow.PeriodEnd)
	if periodStart.IsZero() || periodEnd.IsZero() || !periodEnd.After(periodStart) {
		return renewalComputation{}, fmt.Errorf("%w: invalid lease period", ErrContractInvalid)
	}

	holdRows, err := q.ListOpenHoldsByLeaseIDForUpdate(ctx, leaseRow.ID)
	if err != nil {
		return renewalComputation{}, err
	}
	var currentHold *db.ListOpenHoldsByLeaseIDForUpdateRow
	for i := range holdRows {
		holdRow := holdRows[i]
		if holdRow.LeaseID != leaseRow.ID || holdRow.WalletID != walletRow.ID || holdRow.Currency != walletRow.Currency {
			return renewalComputation{}, fmt.Errorf("%w: hold does not match lease/wallet/currency", billing.ErrHoldState)
		}
		if timeFrom(holdRow.PeriodEnd).Equal(periodEnd) {
			currentHold = &holdRow
			break
		}
	}
	if currentHold == nil {
		return renewalComputation{}, fmt.Errorf("lease: current period hold: %w", billing.ErrNoOpenHold)
	}
	holdAmount, err := money.Parse(currentHold.Amount, currentHold.Currency)
	if err != nil || !holdAmount.IsPositive() {
		return renewalComputation{}, fmt.Errorf("%w: invalid hold amount", billing.ErrHoldState)
	}
	holdCaptured, err := money.Parse(currentHold.Captured, currentHold.Currency)
	if err != nil || holdCaptured.IsNegative() {
		return renewalComputation{}, fmt.Errorf("%w: invalid hold captured amount", billing.ErrHoldState)
	}
	if cmp, err := holdCaptured.Cmp(holdAmount); err != nil || cmp > 0 {
		return renewalComputation{}, fmt.Errorf("%w: captured exceeds hold amount", billing.ErrHoldState)
	}
	holdStart := timeFrom(currentHold.PeriodStart)
	holdEnd := timeFrom(currentHold.PeriodEnd)
	if holdStart.IsZero() || holdEnd.IsZero() || !holdEnd.After(holdStart) {
		return renewalComputation{}, fmt.Errorf("%w: invalid hold period", billing.ErrHoldState)
	}
	lastDays := int(currentHold.PeriodDays)
	if lastDays < 1 {
		lastDays = int(leaseRow.PeriodDays)
	}
	if lastDays < 1 {
		lastDays = c.Term.PeriodDays
	}
	if lastDays < 1 {
		lastDays = 1
	}
	lastPeriodKnown := holdStart.After(periodStart)
	lastCharges, err := money.Zero(money.Currency(walletRow.Currency))
	if err != nil {
		return renewalComputation{}, err
	}
	if lastPeriodKnown {
		windowStart := holdStart.In(loc).AddDate(0, 0, -lastDays).UTC()
		windowEnd := holdStart.UTC()
		prevHold, prevErr := q.GetPreviousHoldForLease(ctx, db.GetPreviousHoldForLeaseParams{
			LeaseID:   leaseRow.ID,
			PeriodEnd: ts(holdStart),
		})
		if prevErr == nil {
			if prevHold.LeaseID != leaseRow.ID || prevHold.WalletID != walletRow.ID || prevHold.Currency != walletRow.Currency {
				return renewalComputation{}, fmt.Errorf("%w: previous hold mismatch", billing.ErrHoldState)
			}
			prevStart := timeFrom(prevHold.PeriodStart)
			prevEnd := timeFrom(prevHold.PeriodEnd)
			if prevStart.IsZero() || prevEnd.IsZero() || !prevEnd.After(prevStart) {
				return renewalComputation{}, fmt.Errorf("%w: invalid previous hold period", billing.ErrHoldState)
			}
			windowStart, windowEnd = prevStart, prevEnd
			if d := int(prevHold.PeriodDays); d >= 1 {
				lastDays = d
			}
		} else if !errors.Is(prevErr, pgx.ErrNoRows) {
			return renewalComputation{}, prevErr
		}
		chargesText, err := q.GetLeaseRentalChargesInWindow(ctx, db.GetLeaseRentalChargesInWindowParams{
			LeaseID:       nullableText(leaseRow.ID),
			Currency:      walletRow.Currency,
			WindowStart:   ts(windowStart),
			WindowStart_2: ts(windowEnd),
		})
		if err != nil {
			return renewalComputation{}, err
		}
		lastCharges, err = money.Parse(chargesText, walletRow.Currency)
		if err != nil {
			return renewalComputation{}, fmt.Errorf("%w: last period charges: %v", ErrContractInvalid, err)
		}
	}
	slaRow, err := q.GetLeaseSLARolling7d(ctx, db.GetLeaseSLARolling7dParams{
		LeaseID: leaseRow.ID,
		At:      ts(now.Add(-7 * 24 * time.Hour)),
		At_2:    ts(now),
	})
	if err != nil {
		return renewalComputation{}, err
	}
	slaKnown := slaRow.Samples > 0
	sla7d := decimal.Zero
	if slaKnown {
		sla7d, err = decimal.NewFromString(slaRow.Uptime)
		if err != nil {
			return renewalComputation{}, fmt.Errorf("%w: SLA value: %v", ErrContractInvalid, err)
		}
	}
	pendingProposal, err := q.HasPendingContractProposal(ctx, leaseRow.ID)
	if err != nil {
		return renewalComputation{}, err
	}
	policyRow, err := q.GetLatestPolicyForAgentForUpdate(ctx, leaseRow.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return renewalComputation{}, fmt.Errorf("%w: no approved policy for agent", ErrInvalidInput)
		}
		return renewalComputation{}, err
	}
	pol, err := policy.Parse(policyRow.Body)
	if err != nil {
		return renewalComputation{}, fmt.Errorf("%w: stored policy invalid: %v", ErrInvalidInput, err)
	}
	_, polHash, err := policy.CanonicalBody(pol)
	if err != nil {
		return renewalComputation{}, fmt.Errorf("%w: policy canonical body: %v", ErrInvalidInput, err)
	}
	if len(policyRow.BodyHash) != 32 || subtle.ConstantTimeCompare(polHash[:], policyRow.BodyHash) != 1 {
		return renewalComputation{}, fmt.Errorf("%w: stored policy hash mismatch", ErrInvalidInput)
	}
	if pol.Agent != leaseRow.AgentID {
		return renewalComputation{}, fmt.Errorf("%w: policy agent mismatch", ErrInvalidInput)
	}
	if pol.Currency != walletRow.Currency {
		return renewalComputation{}, &money.CurrencyMismatchError{
			Expected: money.Currency(walletRow.Currency),
			Got:      money.Currency(pol.Currency),
		}
	}

	renewDays := pol.Renewal.RenewPeriodDays
	if c.Term.Renewal.RenewPeriodDays < renewDays {
		renewDays = c.Term.Renewal.RenewPeriodDays
	}
	if renewDays < 1 {
		return renewalComputation{}, fmt.Errorf("%w: renew period days must be >= 1", ErrInvalidInput)
	}
	// B3-05 short slot: the renewal extends by the SAME slot length (the
	// signed contract term), so the proposed hold is the pro-rated list rate,
	// and the decision below gets SlotHours to recompute the same figure.
	slotHours := c.Term.PeriodHours
	var proposedHold money.Amount
	if slotHours > 0 {
		proposedHold, err = pricing.SlotHold(listRate, slotHours)
	} else {
		proposedHold, err = listRate.MulInt(int64(renewDays))
	}
	if err != nil {
		return renewalComputation{}, fmt.Errorf("%w: renewal hold: %v", ErrInvalidInput, err)
	}
	var capsRes caps.Result
	if agentActive {
		var capsErr error
		capsRes, capsErr = caps.Check(ctx, tx, caps.CheckInput{
			AgentID:        leaseRow.AgentID,
			WalletID:       walletRow.ID,
			RegionID:       leaseRow.RegionID,
			Policy:         pol,
			Hold:           proposedHold,
			Now:            now,
			ExcludeLeaseID: leaseRow.ID,
		})
		if capsErr != nil && !isCapResolvable(capsErr) && !errors.Is(capsErr, caps.ErrInsufficientBalance) {
			return renewalComputation{}, capsErr
		}
	} else {
		zero, err := money.Zero(money.Currency(walletRow.Currency))
		if err != nil {
			return renewalComputation{}, err
		}
		capsRes = caps.Result{MonthToDate: zero, MonthToDateAfter: zero, ActiveLeases: 0, WalletAvailable: zero, Hold: proposedHold}
	}
	decision, err := EvaluateRenewal(RenewalEvalInput{
		Policy:                  pol,
		Snapshot:                c.Term.Renewal,
		AgentActive:             agentActive,
		Now:                     now,
		Location:                loc,
		LastPeriodRentalCharges: lastCharges,
		LastPeriodDays:          lastDays,
		LastPeriodKnown:         lastPeriodKnown,
		SLA7d:                   sla7d,
		SLAKnown:                slaKnown,
		PendingContractProposal: pendingProposal,
		CapsState: caps.State{
			MonthToDate:     capsRes.MonthToDate,
			ActiveLeases:    capsRes.ActiveLeases,
			WalletAvailable: capsRes.WalletAvailable,
		},
		ListRatePerDay: listRate,
		SlotHours:      slotHours,
	})
	if err != nil {
		return renewalComputation{}, err
	}
	noticeHours := c.Term.Renewal.NoticeHoursBeforeExpiry
	if noticeHours <= 0 {
		noticeHours = contract.DefaultRenewalNoticeHours
	}
	return renewalComputation{
		Contract:                c,
		ContractHash:            contractHash,
		ListRate:                listRate,
		Location:                loc,
		PolicyRow:               policyRow,
		Policy:                  pol,
		Decision:                decision,
		CapsResult:              capsRes,
		CurrentPeriodEnd:        periodEnd,
		NewPeriodStart:          periodEnd,
		NewPeriodEnd:            renewalPeriodEnd(periodEnd, decision.RenewPeriodDays, slotHours, loc),
		EvaluationStart:         periodEnd.Add(-time.Duration(noticeHours) * time.Hour),
		LastPeriodRentalCharges: lastCharges,
		LastPeriodDays:          lastDays,
		WalletUserID:            walletRow.UserID,
	}, nil
}

func (comp renewalComputation) subject(leaseRow db.Lease, walletCurrency string) (renewalSubject, []byte, [32]byte, error) {
	if !comp.CapsResult.MonthToDateAfter.Valid() {
		return renewalSubject{}, nil, [32]byte{}, fmt.Errorf("%w: renewal subject missing month-to-date", ErrInvalidInput)
	}
	contractHashStr := "sha256:" + hex.EncodeToString(comp.ContractHash[:])
	sub := renewalSubject{
		Action:             "renew",
		AgentID:            leaseRow.AgentID,
		WalletID:           leaseRow.WalletID,
		Region:             leaseRow.RegionID,
		Currency:           walletCurrency,
		LeaseID:            leaseRow.ID,
		NodeClass:          comp.Contract.Parties.Lessor.NodeClass,
		Model:              comp.Contract.Workload.Model,
		RecipeID:           comp.Contract.Workload.RecipeID,
		PeriodDays:         strconv.Itoa(comp.Decision.RenewPeriodDays),
		Amount:             comp.Decision.Hold.ValueString(),
		MonthToDateAfter:   comp.CapsResult.MonthToDateAfter.ValueString(),
		ContractID:         comp.Contract.ContractID,
		ContractHash:       contractHashStr,
		ContractHashPrefix: contractHashPrefix(contractHashStr),
		PolicyID:           comp.PolicyRow.ID,
		PolicyVersion:      int(comp.PolicyRow.Version),
		PolicyHash:         "sha256:" + hex.EncodeToString(comp.PolicyRow.BodyHash),
		CurrentPeriodEnd:   comp.CurrentPeriodEnd.UTC().Format(time.RFC3339),
		PeriodStart:        comp.NewPeriodStart.UTC().Format(time.RFC3339),
		PeriodEnd:          comp.NewPeriodEnd.UTC().Format(time.RFC3339),
	}
	raw, err := json.Marshal(sub)
	if err != nil {
		return renewalSubject{}, nil, [32]byte{}, fmt.Errorf("lease: marshal renewal subject: %w", err)
	}
	canonical, err := canonjson.Canonicalize(raw)
	if err != nil {
		return renewalSubject{}, nil, [32]byte{}, fmt.Errorf("lease: canonicalize renewal subject: %w", err)
	}
	return sub, canonical, sha256.Sum256(canonical), nil
}

// renewalSubjectsMatch compares decision-relevant subject fields. The derived
// informational MonthToDateAfter field is intentionally excluded so unrelated
// wallet activity between confirmation creation and execution does not
// invalidate an approved renewal.
func renewalSubjectsMatch(a, b renewalSubject) bool {
	return a.Action == b.Action &&
		a.AgentID == b.AgentID &&
		a.WalletID == b.WalletID &&
		a.Region == b.Region &&
		a.Currency == b.Currency &&
		a.LeaseID == b.LeaseID &&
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
		a.CurrentPeriodEnd == b.CurrentPeriodEnd &&
		a.PeriodStart == b.PeriodStart &&
		a.PeriodEnd == b.PeriodEnd
}

func parseRenewalSubject(data []byte) (renewalSubject, [32]byte, error) {
	canonical, err := canonjson.Canonicalize(data)
	if err != nil {
		return renewalSubject{}, [32]byte{}, fmt.Errorf("%w: renewal subject: %v", ErrConfirmationMismatch, err)
	}
	var sub renewalSubject
	if err := json.Unmarshal(canonical, &sub); err != nil {
		return renewalSubject{}, [32]byte{}, fmt.Errorf("%w: renewal subject decode: %v", ErrConfirmationMismatch, err)
	}
	return sub, sha256.Sum256(canonical), nil
}

func applyRenewalLocked(ctx context.Context, tx pgx.Tx, leaseRow db.Lease, comp renewalComputation, now time.Time, modeLabel, confirmationID string) (RenewalResult, error) {
	holdID, err := newID("hd", now)
	if err != nil {
		return RenewalResult{}, err
	}
	if _, err := billing.Reserve(ctx, tx, billing.ReserveInput{
		HoldID:      holdID,
		LeaseID:     leaseRow.ID,
		WalletID:    leaseRow.WalletID,
		Amount:      comp.Decision.Hold,
		PeriodStart: comp.NewPeriodStart,
		PeriodEnd:   comp.NewPeriodEnd,
		PeriodDays:  comp.Decision.RenewPeriodDays,
	}); err != nil {
		return RenewalResult{}, err
	}
	q := db.New(tx)
	rows, err := q.UpdateLeaseRenewed(ctx, db.UpdateLeaseRenewedParams{
		ID:         leaseRow.ID,
		PeriodEnd:  ts(comp.NewPeriodEnd),
		PeriodDays: int32(comp.Decision.RenewPeriodDays),
		State:      leaseRow.State,
		Version:    leaseRow.Version,
	})
	if err != nil {
		return RenewalResult{}, err
	}
	if rows != 1 {
		return RenewalResult{}, ErrVersionConflict
	}
	reasonCode := comp.Decision.ReasonCode
	if modeLabel == "ask" {
		reasonCode = ReasonRenewalApproved
	}
	contractHashStr := "sha256:" + hex.EncodeToString(comp.ContractHash[:])
	ledgerBody, err := json.Marshal(struct {
		LeaseID                 string       `json:"lease_id"`
		ContractID              string       `json:"contract_id"`
		ContractHash            string       `json:"contract_hash"`
		HoldID                  string       `json:"hold_id"`
		Hold                    money.Amount `json:"hold"`
		PeriodStart             time.Time    `json:"period_start"`
		PeriodEnd               time.Time    `json:"period_end"`
		RenewPeriodDays         int          `json:"renew_period_days"`
		Mode                    string       `json:"mode"`
		ReasonCode              string       `json:"reason_code"`
		LastPeriodRentalCharges money.Amount `json:"last_period_rental_charges"`
		LastPeriodDays          int          `json:"last_period_days"`
		ConfirmationID          string       `json:"confirmation_id,omitempty"`
	}{
		LeaseID:                 leaseRow.ID,
		ContractID:              comp.Contract.ContractID,
		ContractHash:            contractHashStr,
		HoldID:                  holdID,
		Hold:                    comp.Decision.Hold,
		PeriodStart:             comp.NewPeriodStart.UTC(),
		PeriodEnd:               comp.NewPeriodEnd.UTC(),
		RenewPeriodDays:         comp.Decision.RenewPeriodDays,
		Mode:                    modeLabel,
		ReasonCode:              reasonCode,
		LastPeriodRentalCharges: comp.LastPeriodRentalCharges,
		LastPeriodDays:          comp.LastPeriodDays,
		ConfirmationID:          confirmationID,
	})
	if err != nil {
		return RenewalResult{}, err
	}
	entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
		RegionID:  leaseRow.RegionID,
		Kind:      "lease.renewed",
		RefID:     leaseRow.ID,
		Body:      ledgerBody,
		CreatedAt: now,
	})
	if err != nil {
		return RenewalResult{}, err
	}
	eventPayload, err := json.Marshal(struct {
		LeaseID                 string       `json:"lease_id"`
		ContractID              string       `json:"contract_id"`
		ContractHash            string       `json:"contract_hash"`
		HoldID                  string       `json:"hold_id"`
		Hold                    money.Amount `json:"hold"`
		PeriodStart             time.Time    `json:"period_start"`
		PeriodEnd               time.Time    `json:"period_end"`
		RenewPeriodDays         int          `json:"renew_period_days"`
		Mode                    string       `json:"mode"`
		ReasonCode              string       `json:"reason_code"`
		LastPeriodRentalCharges money.Amount `json:"last_period_rental_charges"`
		LastPeriodDays          int          `json:"last_period_days"`
		ConfirmationID          string       `json:"confirmation_id,omitempty"`
		LedgerSeq               int64        `json:"ledger_seq"`
	}{
		LeaseID:                 leaseRow.ID,
		ContractID:              comp.Contract.ContractID,
		ContractHash:            contractHashStr,
		HoldID:                  holdID,
		Hold:                    comp.Decision.Hold,
		PeriodStart:             comp.NewPeriodStart.UTC(),
		PeriodEnd:               comp.NewPeriodEnd.UTC(),
		RenewPeriodDays:         comp.Decision.RenewPeriodDays,
		Mode:                    modeLabel,
		ReasonCode:              reasonCode,
		LastPeriodRentalCharges: comp.LastPeriodRentalCharges,
		LastPeriodDays:          comp.LastPeriodDays,
		ConfirmationID:          confirmationID,
		LedgerSeq:               entry.Seq,
	})
	if err != nil {
		return RenewalResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  leaseRow.WalletID,
		AgentID:   nullableText(leaseRow.AgentID),
		Type:      "lease.renewed",
		Payload:   eventPayload,
		CreatedAt: ts(now),
	}); err != nil {
		return RenewalResult{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(leaseRow.AgentID),
		UserID:       nullableText(comp.WalletUserID),
		Action:       "lease.renewed",
		ParamsDigest: entry.Hash[:],
		Result:       nullableText(modeLabel),
		LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
		CreatedAt:    ts(now),
	}); err != nil {
		return RenewalResult{}, err
	}
	return RenewalResult{
		LeaseID:         leaseRow.ID,
		Action:          "renewed",
		Mode:            comp.Decision.Mode,
		ReasonCode:      reasonCode,
		RenewPeriodDays: comp.Decision.RenewPeriodDays,
		Hold:            comp.Decision.Hold,
		HoldID:          holdID,
		PeriodStart:     comp.NewPeriodStart.UTC(),
		PeriodEnd:       comp.NewPeriodEnd.UTC(),
		ConfirmationID:  confirmationID,
		LedgerSeq:       entry.Seq,
	}, nil
}

// RunRenewalEvaluation runs the renewal evaluator for every active lease in
// its notice window. Auto-renewals extend the lease and reserve a new hold;
// ask/fallback outcomes create a pending renew confirmation and move the lease
// to expiring; off/inactive/stop_after outcomes move it to expiring.
//
// B3-04 (§6.15): the node's sale calendar gates every decision that would
// take a NEW period. A blocked renewal is a denial — the lease moves to
// expiring with NO confirmation (never pending_confirmation) and the grace
// timer (RunLeaseTimers) terminates it at period_end + GracePeriod. An
// expire decision is never gated: a self-use window must not block the
// expiry of a lease that is not being extended.
func (s *Service) RunRenewalEvaluation(ctx context.Context) ([]RenewalResult, error) {
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	q := db.New(tx)
	leases, err := q.ListActiveLeasesForRenewal(ctx, ts(now))
	_ = tx.Rollback(ctx)
	if err != nil {
		return nil, fmt.Errorf("lease: list active leases for renewal: %w", err)
	}
	results := make([]RenewalResult, 0, len(leases))
	var skipped []error
	for _, lease := range leases {
		res, err := s.evaluateRenewalLease(ctx, lease.ID, now)
		if err != nil {
			if isSkippableLeaseJobError(err) {
				skipped = append(skipped, fmt.Errorf("lease %s: %w", lease.ID, err))
				continue
			}
			return results, err
		}
		if res.Action != "" {
			results = append(results, res)
		}
	}
	return results, errors.Join(skipped...)
}

// isSkippableLeaseJobError reports errors for which the renewal job may
// safely skip one lease and continue with the next (the lease will be
// re-listed on a later tick, or is in a state that makes evaluation moot).
//
// ErrRenewalCalendarBlocked is deliberately NOT skippable (B3-04 fix
// round 1): a calendar block is a DENIAL that the evaluator handles by
// moving the lease to expiring, so the error can no longer escape
// evaluateRenewalLease — if it ever did, the job must fail loudly instead
// of silently leaving the lease active past period_end.
func isSkippableLeaseJobError(err error) bool {
	return errors.Is(err, ErrInvalidStateTransition) ||
		errors.Is(err, ErrLeaseNotFound) ||
		errors.Is(err, ErrContractNotFound) ||
		errors.Is(err, ErrContractInvalid) ||
		errors.Is(err, ErrConfirmationMismatch) ||
		errors.Is(err, ErrInvalidInput) ||
		errors.Is(err, ErrAgentNotActive) ||
		errors.Is(err, ErrVersionConflict) ||
		errors.Is(err, billing.ErrNoOpenHold) ||
		errors.Is(err, billing.ErrHoldState) ||
		errors.Is(err, billing.ErrLeaseNotActive)
}

func (s *Service) evaluateRenewalLease(ctx context.Context, leaseID string, now time.Time) (RenewalResult, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return RenewalResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	leasePre, err := q.GetLeaseByID(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RenewalResult{}, ErrLeaseNotFound
		}
		return RenewalResult{}, err
	}
	walletRow, err := q.GetWalletByIDForUpdate(ctx, leasePre.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RenewalResult{}, ErrLeaseNotFound
		}
		return RenewalResult{}, err
	}
	agentRow, err := q.GetLeaseAgentContextForUpdate(ctx, leasePre.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RenewalResult{}, ErrLeaseNotFound
		}
		return RenewalResult{}, err
	}
	agent := agentContextFromForUpdateRow(agentRow)
	if agent.WalletID != walletRow.ID {
		return RenewalResult{}, fmt.Errorf("%w: agent does not belong to wallet", ErrInvalidInput)
	}
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RenewalResult{}, ErrLeaseNotFound
		}
		return RenewalResult{}, err
	}
	if leaseRow.State != StateActive {
		return RenewalResult{}, ErrInvalidStateTransition
	}
	if leaseRow.AgentID != agent.ID || leaseRow.WalletID != walletRow.ID {
		return RenewalResult{}, ErrInvalidInput
	}
	if leaseRow.RegionID != walletRow.RegionID {
		return RenewalResult{}, &region.RegionMismatchError{Expected: walletRow.RegionID, Got: leaseRow.RegionID}
	}
	settled, err := periodSettled(ctx, q, leaseRow, now)
	if err != nil {
		return RenewalResult{}, err
	}
	if settled {
		return periodEndedExpiring(ctx, tx, leaseRow, now)
	}
	comp, err := s.computeRenewalState(ctx, tx, leaseRow, walletRow, agent.Status == "active", now)
	if err != nil {
		return RenewalResult{}, err
	}
	if now.Before(comp.EvaluationStart) {
		return RenewalResult{}, nil
	}
	if _, err := q.GetLatestRenewalConfirmationForLease(ctx, db.GetLatestRenewalConfirmationForLeaseParams{
		AgentID:          leaseRow.AgentID,
		LeaseID:          leaseRow.ID,
		CurrentPeriodEnd: comp.CurrentPeriodEnd.UTC().Format(time.RFC3339),
	}); err == nil {
		// A renewal decision/confirmation already exists for this period.
		return RenewalResult{}, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return RenewalResult{}, err
	}

	// B3-04 fix round 1: the §6.15 calendar gate applies per decision in
	// applyRenewalDecision — it covers the NEW period, which only exists
	// if the lease is actually being renewed.
	return s.applyRenewalDecision(ctx, tx, q, leaseRow, walletRow, comp, now)
}

// periodSettled reports whether the lease's current period is over and billing
// has already closed its hold. The caller holds the lease row lock. A missing
// hold is not "settled": that is corrupt data, and computeRenewalState reports
// it as billing.ErrNoOpenHold.
func periodSettled(ctx context.Context, q *db.Queries, leaseRow db.Lease, now time.Time) (bool, error) {
	periodEnd := timeFrom(leaseRow.PeriodEnd)
	if periodEnd.IsZero() || now.Before(periodEnd) {
		return false, nil
	}
	hold, err := q.GetPreviousHoldForLease(ctx, db.GetPreviousHoldForLeaseParams{
		LeaseID: leaseRow.ID, PeriodEnd: leaseRow.PeriodEnd,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return hold.Status != "open", nil
}

// periodEndedExpiring moves an active lease whose period is already settled to
// expiring, whatever its renewal mode. Without a hold it can be neither billed
// nor renewed, so it would otherwise stay active and unbilled forever. The
// grace timer (RunLeaseTimers) terminates it at period_end + GracePeriod, which
// is the next timer tick when that has already passed.
func periodEndedExpiring(ctx context.Context, tx pgx.Tx, leaseRow db.Lease, now time.Time) (RenewalResult, error) {
	tr, err := transitionLocked(ctx, tx, leaseRow, TriggerRenewalOffOrDenied, "", nil, now)
	if err != nil {
		return RenewalResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RenewalResult{}, err
	}
	return RenewalResult{
		LeaseID:    leaseRow.ID,
		Action:     "expiring",
		ReasonCode: ReasonPeriodEnded,
		Note:       "lease not renewed: its period ended and was settled before the renewal evaluation ran",
		LedgerSeq:  tr.LedgerSeq,
	}, nil
}

// renewalCalendarGate runs the §6.15 admission over the NEW period under
// the node row lock. It reports (true, nil) when the calendar BLOCKS the
// period and (false, nil) when it admits it (no node, or a platform node).
// A real store error is returned unchanged: it must fail the evaluation,
// never be read as "blocked" (a store error is not a calendar decision).
func renewalCalendarGate(ctx context.Context, q *db.Queries, leaseRow db.Lease, comp renewalComputation, now time.Time) (bool, error) {
	if !leaseRow.NodeID.Valid {
		return false, nil
	}
	err := renewalCalendarAdmitted(ctx, q, leaseRow.NodeID.String, comp.NewPeriodStart, comp.NewPeriodEnd, now)
	if err == nil {
		return false, nil
	}
	if errors.Is(err, ErrRenewalCalendarBlocked) {
		return true, nil
	}
	return false, err
}

// calendarDeniedExpiring moves a calendar-blocked renewal to expiring
// (B3-04 fix round 1): the renewal is DENIED — no confirmation is created,
// no hold is reserved — and the grace timer (RunLeaseTimers) terminates the
// lease at period_end + GracePeriod. This is what keeps an active lease
// from outliving its period on a node the lessor took back for self-use
// (the old code returned ErrRenewalCalendarBlocked here, the job skipped
// it, and the lease sat active past period_end forever). The renter-facing
// HARD 409 NO_CAPACITY remains on the explicit Renew path and on session
// creation.
func calendarDeniedExpiring(ctx context.Context, tx pgx.Tx, leaseRow db.Lease, comp renewalComputation, now time.Time) (RenewalResult, error) {
	tr, err := transitionLocked(ctx, tx, leaseRow, TriggerRenewalOffOrDenied, "", nil, now)
	if err != nil {
		return RenewalResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RenewalResult{}, err
	}
	return RenewalResult{
		LeaseID:         leaseRow.ID,
		Action:          "expiring",
		Mode:            comp.Decision.Mode,
		ReasonCode:      ReasonRenewalCalendarBlocked,
		RenewPeriodDays: comp.Decision.RenewPeriodDays,
		Hold:            comp.Decision.Hold,
		PeriodStart:     comp.NewPeriodStart.UTC(),
		PeriodEnd:       comp.NewPeriodEnd.UTC(),
		Note:            "renewal denied: the node's sale calendar does not admit the new period",
		LedgerSeq:       tr.LedgerSeq,
	}, nil
}

// applyRenewalDecision executes one computed renewal decision in the
// caller's transaction (the caller already locked wallet/agent/lease and
// computed comp, and rolls the transaction back on error). The §6.15
// calendar gate (Q2: never pending_confirmation) applies ONLY to decisions
// that renew the lease:
//   - expire: no new period is taken, so the gate does not run at all —
//     the lease moves to expiring (a self-use window on the node must never
//     reject the expiry of a lease that is not being extended);
//   - renew_auto / needs_confirmation: the gate runs over the NEW period
//     under the node row lock. Admitted -> the pre-existing paths
//     (confirmation+expiring / renewed hold). BLOCKED -> the renewal is
//     denied via calendarDeniedExpiring (no confirmation, no hold).
func (s *Service) applyRenewalDecision(ctx context.Context, tx pgx.Tx, q *db.Queries, leaseRow db.Lease, walletRow db.GetWalletByIDForUpdateRow, comp renewalComputation, now time.Time) (RenewalResult, error) {
	switch comp.Decision.Action {
	case RenewalActionExpire:
		tr, err := transitionLocked(ctx, tx, leaseRow, TriggerRenewalOffOrDenied, "", nil, now)
		if err != nil {
			return RenewalResult{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return RenewalResult{}, err
		}
		return RenewalResult{
			LeaseID:         leaseRow.ID,
			Action:          "expiring",
			Mode:            comp.Decision.Mode,
			ReasonCode:      comp.Decision.ReasonCode,
			RenewPeriodDays: comp.Decision.RenewPeriodDays,
			Hold:            comp.Decision.Hold,
			PeriodStart:     comp.NewPeriodStart.UTC(),
			PeriodEnd:       comp.NewPeriodEnd.UTC(),
			LedgerSeq:       tr.LedgerSeq,
		}, nil
	case RenewalActionNeedsConfirmation:
		blocked, err := renewalCalendarGate(ctx, q, leaseRow, comp, now)
		if err != nil {
			return RenewalResult{}, err
		}
		if blocked {
			return calendarDeniedExpiring(ctx, tx, leaseRow, comp, now)
		}
		_, subjectBytes, subjectHash, err := comp.subject(leaseRow, walletRow.Currency)
		if err != nil {
			return RenewalResult{}, err
		}
		confID, err := newID("cf", now)
		if err != nil {
			return RenewalResult{}, err
		}
		deadline := comp.CurrentPeriodEnd
		if !deadline.After(now) {
			deadline = now.Add(24 * time.Hour)
		}
		if err := q.InsertRenewalConfirmation(ctx, db.InsertRenewalConfirmationParams{
			ID:          confID,
			AgentID:     leaseRow.AgentID,
			Subject:     string(subjectBytes),
			SubjectHash: subjectHash[:],
			Deadline:    ts(deadline),
			CreatedAt:   ts(now),
		}); err != nil {
			return RenewalResult{}, err
		}
		tr, err := transitionLocked(ctx, tx, leaseRow, TriggerRenewalNeedsApproval, "", nil, now)
		if err != nil {
			return RenewalResult{}, err
		}
		verifyURI := s.appBaseURL + "/confirm/" + confID
		png, err := qrcode.Encode(verifyURI, qrcode.Medium, 256)
		if err != nil {
			return RenewalResult{}, fmt.Errorf("lease: encode renewal confirmation QR: %w", err)
		}
		qrDataURL := "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
		eventPayload, err := json.Marshal(struct {
			ConfirmationID string       `json:"confirmation_id"`
			Kind           string       `json:"kind"`
			Action         string       `json:"action"`
			ReasonCode     string       `json:"reason_code"`
			LeaseID        string       `json:"lease_id"`
			Amount         money.Amount `json:"amount"`
			PeriodStart    time.Time    `json:"period_start"`
			PeriodEnd      time.Time    `json:"period_end"`
			Deadline       time.Time    `json:"deadline"`
		}{
			ConfirmationID: confID,
			Kind:           "renew",
			Action:         "renew",
			ReasonCode:     comp.Decision.ReasonCode,
			LeaseID:        leaseRow.ID,
			Amount:         comp.Decision.Hold,
			PeriodStart:    comp.NewPeriodStart.UTC(),
			PeriodEnd:      comp.NewPeriodEnd.UTC(),
			Deadline:       deadline,
		})
		if err != nil {
			return RenewalResult{}, err
		}
		if err := q.InsertEvent(ctx, db.InsertEventParams{
			WalletID:  leaseRow.WalletID,
			AgentID:   nullableText(leaseRow.AgentID),
			Type:      "confirmation.created",
			Payload:   eventPayload,
			CreatedAt: ts(now),
		}); err != nil {
			return RenewalResult{}, err
		}
		if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
			AgentID:      nullableText(leaseRow.AgentID),
			UserID:       nullableText(walletRow.UserID),
			Action:       "lease.pending_confirmation",
			ParamsDigest: subjectHash[:],
			Result:       nullableText("pending"),
			CreatedAt:    ts(now),
		}); err != nil {
			return RenewalResult{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return RenewalResult{}, err
		}
		return RenewalResult{
			LeaseID:         leaseRow.ID,
			Action:          "pending_confirmation",
			Mode:            comp.Decision.Mode,
			ReasonCode:      comp.Decision.ReasonCode,
			RenewPeriodDays: comp.Decision.RenewPeriodDays,
			Hold:            comp.Decision.Hold,
			PeriodStart:     comp.NewPeriodStart.UTC(),
			PeriodEnd:       comp.NewPeriodEnd.UTC(),
			ConfirmationID:  confID,
			Note:            "renewal requires human confirmation: " + comp.Decision.ReasonCode,
			Deadline:        deadline,
			VerificationURI: verifyURI,
			QR:              qrDataURL,
			LedgerSeq:       tr.LedgerSeq,
		}, nil
	case RenewalActionRenewAuto:
		blocked, err := renewalCalendarGate(ctx, q, leaseRow, comp, now)
		if err != nil {
			return RenewalResult{}, err
		}
		if blocked {
			return calendarDeniedExpiring(ctx, tx, leaseRow, comp, now)
		}
		res, err := applyRenewalLocked(ctx, tx, leaseRow, comp, now, "auto", "")
		if err != nil {
			return RenewalResult{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return RenewalResult{}, err
		}
		return res, nil
	default:
		return RenewalResult{}, fmt.Errorf("%w: unknown renewal action %q", ErrInvalidInput, comp.Decision.Action)
	}
}

// Renew completes an approved ask-mode renewal confirmation. It re-verifies
// the stored subject against fresh state, consumes the confirmation (and
// optional human_token), reserves the new hold, extends the lease and writes
// the lease.renewed ledger/event/audit atomically.
func (s *Service) Renew(ctx context.Context, in RenewInput) (RenewalResult, error) {
	if strings.TrimSpace(in.LeaseID) == "" || strings.TrimSpace(in.AgentID) == "" || strings.TrimSpace(in.ConfirmationID) == "" {
		return RenewalResult{}, fmt.Errorf("%w: lease_id, agent_id and confirmation_id are required", ErrInvalidInput)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return RenewalResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	leasePre, err := q.GetLeaseByID(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RenewalResult{}, ErrLeaseNotFound
		}
		return RenewalResult{}, err
	}
	if leasePre.AgentID != in.AgentID {
		return RenewalResult{}, ErrLeaseNotFound
	}
	walletRow, err := q.GetWalletByIDForUpdate(ctx, leasePre.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RenewalResult{}, ErrLeaseNotFound
		}
		return RenewalResult{}, err
	}
	agentRow, err := q.GetLeaseAgentContextForUpdate(ctx, in.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RenewalResult{}, ErrLeaseNotFound
		}
		return RenewalResult{}, err
	}
	agent := agentContextFromForUpdateRow(agentRow)
	if agent.WalletID != walletRow.ID {
		return RenewalResult{}, fmt.Errorf("%w: agent does not belong to wallet", ErrInvalidInput)
	}
	if agent.Status != "active" {
		return RenewalResult{}, ErrAgentNotActive
	}
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RenewalResult{}, ErrLeaseNotFound
		}
		return RenewalResult{}, err
	}
	if leaseRow.AgentID != in.AgentID || leaseRow.WalletID != walletRow.ID {
		return RenewalResult{}, ErrLeaseNotFound
	}
	if leaseRow.State != StateExpiring {
		return RenewalResult{}, ErrInvalidStateTransition
	}
	if leaseRow.RegionID != walletRow.RegionID {
		return RenewalResult{}, &region.RegionMismatchError{Expected: walletRow.RegionID, Got: leaseRow.RegionID}
	}

	// Lock the confirmation before contract/policy to keep a consistent lock
	// order with policy approval (confirmation before policy).
	conf, err := q.GetConfirmationForApprovalForUpdate(ctx, in.ConfirmationID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RenewalResult{}, ErrConfirmationNotFound
		}
		return RenewalResult{}, err
	}
	if conf.AgentID != in.AgentID {
		return RenewalResult{}, ErrConfirmationNotFound
	}
	if conf.Kind != "renew" {
		return RenewalResult{}, ErrConfirmationMismatch
	}
	storedSub, storedHash, err := parseRenewalSubject(conf.Subject)
	if err != nil {
		return RenewalResult{}, err
	}
	if len(conf.SubjectHash) != 32 ||
		subtle.ConstantTimeCompare(storedHash[:], conf.SubjectHash) != 1 {
		return RenewalResult{}, ErrConfirmationMismatch
	}
	if !now.Before(timeFrom(conf.Deadline)) || conf.Status == "expired" {
		return RenewalResult{}, ErrConfirmationExpired
	}
	switch conf.Status {
	case "approved":
	case "pending", "denied", "consumed":
		return RenewalResult{}, ErrConfirmationNotApproved
	default:
		return RenewalResult{}, ErrConfirmationNotApproved
	}

	comp, err := s.computeRenewalState(ctx, tx, leaseRow, walletRow, true, now)
	if err != nil {
		return RenewalResult{}, err
	}
	if comp.Decision.Action == RenewalActionExpire {
		return RenewalResult{}, ErrRenewalDenied
	}
	// B3-04 (§6.15, Q2): re-check the calendar over the new period under the
	// locks (lease + node row). A self-use window declared after the
	// confirmation was created is a HARD 409: the confirmation is NOT
	// consumed (this transaction rolls back) and the lease stays expiring
	// for the next attempt.
	if leaseRow.NodeID.Valid {
		if err := renewalCalendarAdmitted(ctx, q, leaseRow.NodeID.String, comp.NewPeriodStart, comp.NewPeriodEnd, now); err != nil {
			return RenewalResult{}, err
		}
	}
	freshSub, _, _, err := comp.subject(leaseRow, walletRow.Currency)
	if err != nil {
		return RenewalResult{}, err
	}
	if !renewalSubjectsMatch(freshSub, storedSub) {
		return RenewalResult{}, ErrConfirmationMismatch
	}

	if token := strings.TrimSpace(in.HumanToken); token != "" {
		tokenHash := sha256.Sum256([]byte(token))
		tok, err := q.GetHumanTokenForUpdate(ctx, tokenHash[:])
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return RenewalResult{}, ErrHumanTokenInvalid
			}
			return RenewalResult{}, err
		}
		if tok.ConfirmationID != conf.ID || tok.UserID != walletRow.UserID {
			return RenewalResult{}, ErrConfirmationMismatch
		}
		if tok.UsedAt.Valid {
			return RenewalResult{}, ErrHumanTokenUsed
		}
		if !now.Before(timeFrom(tok.ExpiresAt)) {
			return RenewalResult{}, ErrHumanTokenExpired
		}
		rows, err := q.MarkHumanTokenUsed(ctx, db.MarkHumanTokenUsedParams{
			TokenHash: tokenHash[:],
			UsedAt:    ts(now),
		})
		if err != nil {
			return RenewalResult{}, err
		}
		if rows != 1 {
			return RenewalResult{}, ErrHumanTokenUsed
		}
	}
	rows, err := q.ConsumeRenewalConfirmation(ctx, db.ConsumeRenewalConfirmationParams{
		ID:      conf.ID,
		AgentID: in.AgentID,
	})
	if err != nil {
		return RenewalResult{}, err
	}
	if rows != 1 {
		return RenewalResult{}, ErrConfirmationNotApproved
	}
	res, err := applyRenewalLocked(ctx, tx, leaseRow, comp, now, "ask", conf.ID)
	if err != nil {
		return RenewalResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RenewalResult{}, err
	}
	return res, nil
}

// signedLeaseExpiredForTimers is the pure expiry predicate for the
// signed-expired lease sweep (B5-LEASE-EXPIRE): short slots (period_hours > 0)
// expire at period_start (B3-05 fix round 1 — the window has started so a
// never-picked-up slot can no longer schedule), while day-based leases
// (period_hours NULL/0) expire only at period_end, so a late pickup BEFORE
// period_end remains valid. A missing period_end fails closed (not swept).
func signedLeaseExpiredForTimers(periodHours int32, periodStart, periodEnd, now time.Time) bool {
	if periodHours > 0 {
		return !now.Before(periodStart)
	}
	return !periodEnd.IsZero() && !now.Before(periodEnd)
}

// RunLeaseTimers terminates expiring leases whose grace period after
// period_end has elapsed (DESIGN.md §4.2), releases suspended leases whose
// suspend_release_at has been reached (v1.2 C-1, DESIGN.md §4.3), resolves
// signed leases that never started before pickup — short slots whose window
// started (B3-05 fix round 1) and day-based leases whose period ended
// (B5-LEASE-EXPIRE) — and fails leases stuck in provisioning past the
// configured provisioning timeout; every failed-before-active lease has its
// prepay hold released in full (no charge: the lease never activated).
func (s *Service) RunLeaseTimers(ctx context.Context) ([]TransitionResult, error) {
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	q := db.New(tx)
	leases, err := q.ListExpiringLeasesForTimers(ctx)
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, fmt.Errorf("lease: list expiring leases for timers: %w", err)
	}
	suspended, err := q.ListSuspendedLeasesForRelease(ctx, ts(now))
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, fmt.Errorf("lease: list suspended leases for release: %w", err)
	}
	expiredSlots, err := q.ListSignedSlotLeasesForTimers(ctx, ts(now))
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, fmt.Errorf("lease: list signed expired slots for timers: %w", err)
	}
	expiredDays, err := q.ListSignedDayLeasesForTimers(ctx, ts(now))
	if err != nil {
		_ = tx.Rollback(ctx)
		return nil, fmt.Errorf("lease: list signed expired day leases for timers: %w", err)
	}
	provisioning, err := q.ListProvisioningLeasesForTimers(ctx, ts(now.Add(-s.provisioningTmo)))
	_ = tx.Rollback(ctx)
	if err != nil {
		return nil, fmt.Errorf("lease: list provisioning leases for timers: %w", err)
	}
	results := make([]TransitionResult, 0)
	var skipped []error
	for _, lease := range leases {
		periodEnd := timeFrom(lease.PeriodEnd)
		if periodEnd.IsZero() || now.Before(periodEnd.Add(GracePeriod)) {
			continue
		}
		tr, err := s.terminateExpiredLease(ctx, lease.ID, now)
		if err != nil {
			if isSkippableLeaseJobError(err) {
				skipped = append(skipped, fmt.Errorf("lease %s: %w", lease.ID, err))
				continue
			}
			return results, err
		}
		results = append(results, tr)
	}
	for _, lease := range suspended {
		tr, err := s.releaseSuspendedLease(ctx, lease.ID, now)
		if err != nil {
			if errors.Is(err, billing.ErrContractInvalid) {
				// v1.2 C-1 fail-closed: a suspended lease whose stored
				// contract has no usable pricing.retention term cannot be
				// settled. It stays suspended, money is untouched, and the
				// error is reported without blocking other releases.
				skipped = append(skipped, fmt.Errorf("lease %s: %w", lease.ID, err))
				continue
			}
			if isSkippableLeaseJobError(err) {
				skipped = append(skipped, fmt.Errorf("lease %s: %w", lease.ID, err))
				continue
			}
			return results, err
		}
		results = append(results, tr)
	}
	for _, lease := range expiredSlots {
		tr, err := s.failSignedExpiredSlot(ctx, lease.ID, now)
		if err != nil {
			if isSkippableLeaseJobError(err) {
				skipped = append(skipped, fmt.Errorf("lease %s: %w", lease.ID, err))
				continue
			}
			return results, err
		}
		results = append(results, tr)
	}
	for _, lease := range expiredDays {
		tr, err := s.failSignedExpiredSlot(ctx, lease.ID, now)
		if err != nil {
			if isSkippableLeaseJobError(err) {
				skipped = append(skipped, fmt.Errorf("lease %s: %w", lease.ID, err))
				continue
			}
			return results, err
		}
		results = append(results, tr)
	}
	for _, lease := range provisioning {
		tr, err := s.failProvisioningTimeout(ctx, lease.ID, now)
		if err != nil {
			if isSkippableLeaseJobError(err) {
				skipped = append(skipped, fmt.Errorf("lease %s: %w", lease.ID, err))
				continue
			}
			return results, err
		}
		results = append(results, tr)
	}
	return results, errors.Join(skipped...)
}

// failProvisioningTimeout resolves a lease stuck in provisioning past the
// configured LEASE_PROVISIONING_TIMEOUT: it releases the full prepay hold with
// NO charge (the lease never became active, so no time is billable),
// transitions provisioning -> failed (weights_pull_fail, reason
// PROVISIONING_TIMEOUT) and releases the assigned node back to available — all
// in one transaction. Lock order: node (if assigned) -> wallet -> lease ->
// contract -> holds (matching heartbeat/healthcheck node->lease and billing
// wallet->lease). Idempotent by the state guard: a rerun finds the lease failed.
func (s *Service) failProvisioningTimeout(ctx context.Context, leaseID string, now time.Time) (TransitionResult, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return TransitionResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	pre, err := q.GetLeaseByID(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return TransitionResult{}, ErrLeaseNotFound
		}
		return TransitionResult{}, err
	}
	if pre.State != StateProvisioning {
		return TransitionResult{}, ErrInvalidStateTransition
	}
	nodeID := ""
	if pre.NodeID.Valid && strings.TrimSpace(pre.NodeID.String) != "" {
		nodeID = pre.NodeID.String
		// Lock the node first (same lock order as heartbeat/healthcheck) before
		// the wallet->lease settlement locks so failure release cannot deadlock
		// with a concurrent healthcheck report or heartbeat pickup.
		if _, err := q.GetNodeByIDForUpdate(ctx, nodeID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				nodeID = ""
			} else {
				return TransitionResult{}, err
			}
		}
	}
	if _, err := billing.SettleProvisioningFailInTx(ctx, tx, s.catalog, leaseID, now, s.ownerShareBPS); err != nil &&
		!errors.Is(err, billing.ErrNoOpenHold) {
		return TransitionResult{}, err
	}
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return TransitionResult{}, ErrLeaseNotFound
		}
		return TransitionResult{}, err
	}
	if leaseRow.State != StateProvisioning {
		return TransitionResult{}, ErrInvalidStateTransition
	}
	if nodeID != "" && (!leaseRow.NodeID.Valid || leaseRow.NodeID.String != nodeID) {
		return TransitionResult{}, ErrInvalidStateTransition
	}
	tr, err := transitionLocked(ctx, tx, leaseRow, TriggerWeightsPullFail, "PROVISIONING_TIMEOUT",
		[]string{"create a new lease", "try another node class"}, now)
	if err != nil {
		return TransitionResult{}, err
	}
	if nodeID != "" {
		// Release the node only when it is still assigned to this provisioning
		// lease. If it is offline (heartbeat lost), leave the status for the
		// heartbeat recovery path; if it already moved on, do not clobber it.
		// This deliberate asymmetry with ReportHealthcheck (which rolls back on
		// rows != 1) is recorded in DECISIONS PROV-TIMEOUT(3): an offline node
		// must not keep the lease provisioning / freeze the hold forever. The
		// node row is locked above, so this cannot race a heartbeat/status set.
		if _, err := q.SetNodeStatus(ctx, db.SetNodeStatusParams{
			ID: nodeID, Status: nodes.NodeStatusAssigned, Status_2: nodes.NodeStatusAvailable,
		}); err != nil {
			return TransitionResult{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return TransitionResult{}, err
	}
	return tr, nil
}

// failSignedExpiredSlot resolves a signed lease that was never picked up
// before its scheduling window closed: a short slot whose window started
// (period_start <= now, B3-05 fix round 1) or a day-based lease whose period
// ended (period_end <= now, B5-LEASE-EXPIRE). The heartbeat skips/treats
// these deterministically, and there is no cancel route for signed leases,
// so without this the lease would stay signed forever with an OPEN prepay
// hold (frozen wallet.held + cap headroom). It settles the hold with NO
// charge (the lease never activated — the full hold is released to the
// wallet balance) and transitions signed -> failed (scheduling_fail, reason
// SCHEDULING_FAILED with the server-allow-listed remediations) in ONE
// transaction: the state change, the hold release, the ledger entries, the
// events and the audit rows commit atomically, each written at most once.
// Idempotent by the state guard: a rerun finds no signed lease to resolve.
// The in-tx expiry guard rolls back any settlement if the lease is not yet
// at its boundary (late pickup before period_end remains valid).
func (s *Service) failSignedExpiredSlot(ctx context.Context, leaseID string, now time.Time) (TransitionResult, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return TransitionResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := billing.SettleSchedulingFailInTx(ctx, tx, s.catalog, leaseID, now, s.ownerShareBPS); err != nil &&
		!errors.Is(err, billing.ErrNoOpenHold) {
		return TransitionResult{}, err
	}
	q := db.New(tx)
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return TransitionResult{}, ErrLeaseNotFound
		}
		return TransitionResult{}, err
	}
	if leaseRow.State != StateSigned {
		return TransitionResult{}, ErrInvalidStateTransition
	}
	periodHours := int32(0)
	if leaseRow.PeriodHours.Valid {
		periodHours = leaseRow.PeriodHours.Int32
	}
	if !signedLeaseExpiredForTimers(periodHours, timeFrom(leaseRow.PeriodStart), timeFrom(leaseRow.PeriodEnd), now) {
		return TransitionResult{}, ErrInvalidStateTransition
	}
	tr, err := transitionLocked(ctx, tx, leaseRow, TriggerSchedulingFail, "SCHEDULING_FAILED",
		[]string{"create a new lease", "contact support"}, now)
	if err != nil {
		return TransitionResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TransitionResult{}, err
	}
	return tr, nil
}

// terminateExpiredLease settles any open hold (billing may have been delayed)
// and transitions expiring -> terminated in one transaction.
func (s *Service) terminateExpiredLease(ctx context.Context, leaseID string, now time.Time) (TransitionResult, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return TransitionResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := billing.SettleLeaseInTx(ctx, tx, s.catalog, leaseID, now, s.ownerShareBPS); err != nil &&
		!errors.Is(err, billing.ErrNoOpenHold) {
		return TransitionResult{}, err
	}
	q := db.New(tx)
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return TransitionResult{}, ErrLeaseNotFound
		}
		return TransitionResult{}, err
	}
	if leaseRow.State != StateExpiring {
		return TransitionResult{}, ErrInvalidStateTransition
	}
	tr, err := transitionLocked(ctx, tx, leaseRow, TriggerGraceExpired, "", nil, now)
	if err != nil {
		return TransitionResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TransitionResult{}, err
	}
	return tr, nil
}

// releaseSuspendedLease settles any open hold at the signed retention rate
// (billing may have been delayed) and closes it — releasing the unused
// remainder back to the wallet balance — then transitions suspended ->
// terminated in one transaction (v1.2 C-1, DESIGN.md §4.3). The hold close
// happens in the SAME transaction as the charges (billing.SettleReleaseInTx),
// so a release before the period end no longer leaves the hold open forever
// (round-1 money bug: frozen wallet.held, open hold still counted against
// caps). The lease-end trigger revokes the lease's endpoint keys; the
// transition writes the single lease.terminated ledger entry, event and audit
// row. Idempotent by the state guard: a second run finds no suspended lease.
func (s *Service) releaseSuspendedLease(ctx context.Context, leaseID string, now time.Time) (TransitionResult, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return TransitionResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := billing.SettleReleaseInTx(ctx, tx, s.catalog, leaseID, now, s.ownerShareBPS); err != nil &&
		!errors.Is(err, billing.ErrNoOpenHold) {
		return TransitionResult{}, err
	}
	q := db.New(tx)
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return TransitionResult{}, ErrLeaseNotFound
		}
		return TransitionResult{}, err
	}
	if leaseRow.State != StateSuspended {
		return TransitionResult{}, ErrInvalidStateTransition
	}
	tr, err := transitionLocked(ctx, tx, leaseRow, TriggerSuspendExpired, "", nil, now)
	if err != nil {
		return TransitionResult{}, err
	}
	if err := q.ClearLeaseSuspensionOnRelease(ctx, db.ClearLeaseSuspensionOnReleaseParams{
		ID:      leaseRow.ID,
		Version: int32(tr.Version),
	}); err != nil {
		return TransitionResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TransitionResult{}, err
	}
	return tr, nil
}
