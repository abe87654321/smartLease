// Package caps evaluates the human-approved spending/concurrency caps from
// IMPLEMENTATION.md §6.5. All checks that touch money must run inside the
// caller's transaction with the wallet row locked; Check acquires that lock
// first and is intended to be followed by the hold write in the same tx.
package caps

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/region"
)

var (
	// ErrOverPerLeaseCap means hold > policy.spend_per_lease_max.
	ErrOverPerLeaseCap = errors.New("caps: over per-lease cap")
	// ErrOverMonthlyCap means month-to-date + hold > policy.spend_per_month_max.
	ErrOverMonthlyCap = errors.New("caps: over monthly cap")
	// ErrMaxConcurrentLeases means active leases >= policy.max_concurrent_leases.
	ErrMaxConcurrentLeases = errors.New("caps: max concurrent leases reached")
	// ErrInsufficientBalance means wallet.balance (available) < hold. This is
	// NOT confirmation-resolvable; the user must top up or reduce the hold.
	ErrInsufficientBalance = errors.New("caps: insufficient balance")
	// ErrInvalidInput is returned for malformed inputs or cross-region/currency use.
	ErrInvalidInput = errors.New("caps: invalid input")
	// ErrAgentNotActive is returned when the agent is frozen or revoked.
	ErrAgentNotActive = errors.New("caps: agent is not active")
	// ErrPolicyStale is returned when CheckInput.Policy is not the current
	// human-approved policy version for the agent.
	ErrPolicyStale = errors.New("caps: policy is not the current approved version")
)

// Limits are the parsed policy caps relevant to rental holds.
type Limits struct {
	SpendPerLeaseMax    money.Amount
	SpendPerMonthMax    money.Amount
	MaxConcurrentLeases int
}

// State is the locked/current snapshot used by Evaluate.
type State struct {
	// MonthToDate is actual consumption charges (rental_hour + usage) in the
	// local billing month + open holds for the
	// agent (excluding the new hold being evaluated).
	MonthToDate     money.Amount
	ActiveLeases    int
	WalletAvailable money.Amount // wallets.balance (excludes held)
}

// Result reports the evaluated amounts even when a cap is exceeded.
type Result struct {
	MonthToDate      money.Amount
	MonthToDateAfter money.Amount
	ActiveLeases     int
	WalletAvailable  money.Amount
	Hold             money.Amount
}

// CheckInput carries the identifiers and values for a transactional cap check.
type CheckInput struct {
	AgentID  string
	WalletID string
	RegionID string
	Policy   policy.Policy
	Hold     money.Amount
	Now      time.Time
	// ExcludeLeaseID, when set, excludes that lease from the active-lease
	// count. Renewal uses this because extending an existing lease does not
	// consume an additional concurrent-lease slot.
	ExcludeLeaseID string
}

// LimitsFromPolicy parses the caps from a validated policy using its currency.
func LimitsFromPolicy(p policy.Policy) (Limits, error) {
	if err := p.Validate(); err != nil {
		return Limits{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	leaseMax, err := money.Parse(p.Caps.SpendPerLeaseMax, p.Currency)
	if err != nil {
		return Limits{}, fmt.Errorf("%w: spend_per_lease_max: %v", ErrInvalidInput, err)
	}
	monthMax, err := money.Parse(p.Caps.SpendPerMonthMax, p.Currency)
	if err != nil {
		return Limits{}, fmt.Errorf("%w: spend_per_month_max: %v", ErrInvalidInput, err)
	}
	return Limits{
		SpendPerLeaseMax:    leaseMax,
		SpendPerMonthMax:    monthMax,
		MaxConcurrentLeases: p.Caps.MaxConcurrentLeases,
	}, nil
}

// MonthWindow returns the UTC [start, end) boundaries of now's local calendar
// month in loc. Billing-month caps reset at local month start.
func MonthWindow(now time.Time, loc *time.Location) (time.Time, time.Time) {
	if loc == nil {
		loc = time.UTC
	}
	local := now.In(loc)
	start := time.Date(local.Year(), local.Month(), 1, 0, 0, 0, 0, loc)
	end := time.Date(local.Year(), local.Month()+1, 1, 0, 0, 0, 0, loc)
	return start.UTC(), end.UTC()
}

// Evaluate applies IMPLEMENTATION.md §6.5 in the prescribed order:
// per-lease cap, monthly cap, max concurrent leases, wallet available balance.
func Evaluate(limits Limits, hold money.Amount, state State) (Result, error) {
	if !hold.Valid() || hold.IsNegative() {
		return Result{}, fmt.Errorf("%w: hold must be a non-negative valid amount", ErrInvalidInput)
	}
	if limits.MaxConcurrentLeases < 0 || state.ActiveLeases < 0 {
		return Result{}, fmt.Errorf("%w: negative concurrency values", ErrInvalidInput)
	}
	after, err := state.MonthToDate.Add(hold)
	if err != nil {
		return Result{}, err
	}
	result := Result{
		MonthToDate:      state.MonthToDate,
		MonthToDateAfter: after,
		ActiveLeases:     state.ActiveLeases,
		WalletAvailable:  state.WalletAvailable,
		Hold:             hold,
	}
	cmp, err := hold.Cmp(limits.SpendPerLeaseMax)
	if err != nil {
		return result, err
	}
	if cmp > 0 {
		return result, fmt.Errorf("%w: hold %s exceeds per-lease cap %s", ErrOverPerLeaseCap, hold, limits.SpendPerLeaseMax)
	}
	cmp, err = after.Cmp(limits.SpendPerMonthMax)
	if err != nil {
		return result, err
	}
	if cmp > 0 {
		return result, fmt.Errorf("%w: month-to-date %s would exceed monthly cap %s", ErrOverMonthlyCap, after, limits.SpendPerMonthMax)
	}
	if state.ActiveLeases >= limits.MaxConcurrentLeases {
		return result, fmt.Errorf("%w: %d active leases at limit %d", ErrMaxConcurrentLeases, state.ActiveLeases, limits.MaxConcurrentLeases)
	}
	cmp, err = state.WalletAvailable.Cmp(hold)
	if err != nil {
		return result, err
	}
	if cmp < 0 {
		return result, fmt.Errorf("%w: need %s, have %s available", ErrInsufficientBalance, hold, state.WalletAvailable)
	}
	return result, nil
}

// Check evaluates caps for a new rental hold inside tx. It locks the wallet
// row FOR UPDATE first (SI-2), then loads the agent status, region timezone,
// monthly charges, open holds and active lease count using the wallet's
// region/currency, and applies Evaluate. The caller must write the hold and
// wallet balance/held changes in the same transaction before commit.
func Check(ctx context.Context, tx pgx.Tx, in CheckInput) (Result, error) {
	if tx == nil {
		return Result{}, fmt.Errorf("%w: transaction is required", ErrInvalidInput)
	}
	if in.AgentID == "" || in.WalletID == "" || in.RegionID == "" || in.Now.IsZero() {
		return Result{}, fmt.Errorf("%w: agent, wallet, region and now are required", ErrInvalidInput)
	}
	if !in.Hold.Valid() || in.Hold.IsNegative() {
		return Result{}, fmt.Errorf("%w: hold must be a non-negative valid amount", ErrInvalidInput)
	}
	if in.Policy.Agent != in.AgentID {
		return Result{}, fmt.Errorf("%w: policy agent does not match request agent", ErrInvalidInput)
	}
	if err := in.Policy.Validate(); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	q := db.New(tx)

	// SI-2: cap check and the subsequent hold write share the caller's tx and
	// this wallet row lock. Concurrent transactions serialize here.
	wallet, err := q.GetWalletByIDForUpdate(ctx, in.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Result{}, fmt.Errorf("%w: wallet not found", ErrInvalidInput)
		}
		return Result{}, err
	}
	agent, err := q.GetAgentPolicyContext(ctx, in.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Result{}, fmt.Errorf("%w: agent not found", ErrInvalidInput)
		}
		return Result{}, err
	}
	if agent.WalletID != in.WalletID {
		return Result{}, fmt.Errorf("%w: agent does not belong to wallet", ErrInvalidInput)
	}
	if agent.AgentStatus != "active" {
		return Result{}, ErrAgentNotActive
	}
	if wallet.RegionID != in.RegionID {
		return Result{}, &region.RegionMismatchError{Expected: wallet.RegionID, Got: in.RegionID}
	}
	if in.Policy.Currency != wallet.Currency {
		return Result{}, &money.CurrencyMismatchError{
			Expected: money.Currency(wallet.Currency),
			Got:      money.Currency(in.Policy.Currency),
		}
	}
	if err := in.Hold.CheckCurrency(money.Currency(wallet.Currency)); err != nil {
		return Result{}, err
	}

	// Policy freshness: the caller-supplied policy must be the current
	// human-approved version. Lock the policy row and compare both version and
	// canonical body hash, then use the authoritative stored body for math.
	latest, err := q.GetLatestPolicyForAgentForUpdate(ctx, in.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Result{}, fmt.Errorf("%w: no approved policy for agent", ErrPolicyStale)
		}
		return Result{}, err
	}
	currentPolicy, err := policy.Parse(latest.Body)
	if err != nil {
		return Result{}, fmt.Errorf("%w: stored policy invalid: %v", ErrPolicyStale, err)
	}
	_, inputHash, err := policy.CanonicalBody(in.Policy)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if int(latest.Version) != in.Policy.Version || len(latest.BodyHash) != 32 ||
		!bytes.Equal(inputHash[:], latest.BodyHash) ||
		currentPolicy.Agent != in.AgentID || currentPolicy.Version != int(latest.Version) {
		return Result{}, fmt.Errorf("%w: supplied policy version %d is not current", ErrPolicyStale, in.Policy.Version)
	}
	limits, err := LimitsFromPolicy(currentPolicy)
	if err != nil {
		return Result{}, err
	}

	tz, err := q.GetRegionTimezone(ctx, in.RegionID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Result{}, fmt.Errorf("%w: region not found", ErrInvalidInput)
		}
		return Result{}, err
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return Result{}, fmt.Errorf("%w: region timezone %q: %v", ErrInvalidInput, tz, err)
	}
	monthStart, monthEnd := MonthWindow(in.Now, loc)
	ts := func(t time.Time) pgtype.Timestamptz {
		return pgtype.Timestamptz{Time: t.UTC(), Valid: true}
	}

	chargesText, err := q.GetCapsMonthlyCharges(ctx, db.GetCapsMonthlyChargesParams{
		AgentID:       in.AgentID,
		RegionID:      in.RegionID,
		Currency:      wallet.Currency,
		WindowStart:   ts(monthStart),
		WindowStart_2: ts(monthEnd),
	})
	if err != nil {
		return Result{}, err
	}
	charges, err := money.Parse(chargesText, wallet.Currency)
	if err != nil {
		return Result{}, fmt.Errorf("caps: parse monthly charges: %w", err)
	}
	holdsText, err := q.GetCapsOpenHolds(ctx, db.GetCapsOpenHoldsParams{
		AgentID:  in.AgentID,
		RegionID: in.RegionID,
		Currency: wallet.Currency,
	})
	if err != nil {
		return Result{}, err
	}
	openHolds, err := money.Parse(holdsText, wallet.Currency)
	if err != nil {
		return Result{}, fmt.Errorf("caps: parse open holds: %w", err)
	}
	mtd, err := charges.Add(openHolds)
	if err != nil {
		return Result{}, err
	}
	var activeLeases int64
	if in.ExcludeLeaseID != "" {
		activeLeases, err = q.CountActiveLeasesForAgentExcluding(ctx, db.CountActiveLeasesForAgentExcludingParams{
			AgentID:  in.AgentID,
			RegionID: in.RegionID,
			ID:       in.ExcludeLeaseID,
		})
	} else {
		activeLeases, err = q.CountActiveLeasesForAgent(ctx, db.CountActiveLeasesForAgentParams{
			AgentID:  in.AgentID,
			RegionID: in.RegionID,
		})
	}
	if err != nil {
		return Result{}, err
	}
	available, err := money.Parse(wallet.Balance, wallet.Currency)
	if err != nil {
		return Result{}, fmt.Errorf("caps: parse wallet balance: %w", err)
	}
	return Evaluate(limits, in.Hold, State{
		MonthToDate:     mtd,
		ActiveLeases:    int(activeLeases),
		WalletAvailable: available,
	})
}
