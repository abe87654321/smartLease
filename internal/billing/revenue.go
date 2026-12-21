// Package billing: owner revenue split and per-owner accounting (B3-08,
// IMPLEMENTATION.md §6.16, DESIGN.md §0.3 decision C).
//
// The platform sets the price and the owner gets a configured share. Every
// billable charge on a node with nodes.owner_id set splits owner/platform in
// the SAME transaction as the charge:
//
//	owner_amount    = round(charged × share_bps / 10000) to the currency's
//	                  minor units (exact decimal, half-away-from-zero — the
//	                  shared RoundToMinorUnits/roundRatDivision helpers, SI-1)
//	platform_amount = charged − owner_amount (the residual, so the two sum
//	                  EXACTLY to the charged amount — no second rounding)
//
// Absorbed/unbilled amounts accrue nothing (only actually charged amounts
// split), platform nodes (owner_id NULL) accrue nothing, and the renter
// wallet is never touched by the split. Reversals (SLA credits on the
// lease's node) re-apply the same rounding to the reversed amount and may
// drive the lessor_accounts balance negative — a tracked owner liability,
// exact decimal, no zero floor (0024 deliberately has no CHECK).
//
// Plan expiry refunds and plan guarantee credits are NOT reversed: they are
// fractions of the PREPAID plan price, and the plan purchase is never
// attributed to a node (it happens at sign, before any session lands), so
// no owner accrual exists to reverse (DECISIONS B3-08).

package billing

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/region"
)

const (
	// DefaultOwnerRevenueShareBPS is the default owner share of the revenue
	// on the owner's node, in basis points (DESIGN §0.3: 70 %). It is the
	// server-side default of OWNER_REVENUE_SHARE_BPS; the value is always
	// passed explicitly by the process entry points (never inferred from a
	// zero field).
	DefaultOwnerRevenueShareBPS = 7000

	// LedgerOwnerRevenueAccrual is the ledger kind of the owner revenue
	// accrual entry (one per billable charge on an owned node).
	LedgerOwnerRevenueAccrual = "owner.revenue_accrual"

	// LedgerOwnerRevenueReversal is the ledger kind of the owner revenue
	// reversal entry (one per node-attributed credit/refund).
	LedgerOwnerRevenueReversal = "owner.revenue_reversal"
)

// ValidateOwnerRevenueShareBPS bounds the owner share to an integer number
// of basis points in [0, 10000]. 0 is legal (the platform keeps 100 %);
// 10000 is legal (the owner gets everything, platform residual 0).
func ValidateOwnerRevenueShareBPS(shareBPS int) error {
	if shareBPS < 0 || shareBPS > 10000 {
		return fmt.Errorf("%w: owner revenue share %d out of range 0..10000", ErrInvalidInput, shareBPS)
	}
	return nil
}

// SplitOwnerRevenue splits a non-negative money event into the owner's share
// and the platform's residual: owner = round(amount × shareBPS/10000) to the
// currency's minor units (exact rational division, half-away-from-zero — the
// same single-rounding rule as the plan money paths), platform = amount −
// owner. The residual (never an independent rounding) guarantees the two sum
// EXACTLY to the amount, so no cent can leak to or from the platform.
func SplitOwnerRevenue(amount money.Amount, shareBPS int) (owner, platform money.Amount, err error) {
	if err := ValidateOwnerRevenueShareBPS(shareBPS); err != nil {
		return money.Amount{}, money.Amount{}, err
	}
	if !amount.Valid() {
		return money.Amount{}, money.Amount{}, fmt.Errorf("%w: amount currency %q", ErrInvalidInput, string(amount.Currency()))
	}
	if amount.IsNegative() {
		return money.Amount{}, money.Amount{}, fmt.Errorf("%w: revenue split amount must not be negative", ErrInvalidInput)
	}
	if shareBPS == 0 || amount.IsZero() {
		zero, err := money.Zero(amount.Currency())
		if err != nil {
			return money.Amount{}, money.Amount{}, err
		}
		return zero, amount, nil
	}
	// amount × shareBPS is an exact decimal multiplication; the single
	// division by 10000 is exact rational arithmetic rounded once,
	// half-away-from-zero, to the minor-unit scale (SI-1: no float).
	scaled := amount.Decimal().Mul(decimal.NewFromInt(int64(shareBPS)))
	owner, err = roundRatDivision(scaled, decimal.NewFromInt(10_000), amount.Currency())
	if err != nil {
		return money.Amount{}, money.Amount{}, fmt.Errorf("%w: owner share division: %v", ErrInvalidInput, err)
	}
	platform, err = amount.Sub(owner)
	if err != nil {
		return money.Amount{}, money.Amount{}, err
	}
	return owner, platform, nil
}

// OwnerRevenueWrite describes one owner revenue ledger write inside the
// caller's transaction (which must already hold the money-path row locks —
// the write appends to the ledger last, per the lock-order contract).
type OwnerRevenueWrite struct {
	// NodeID is the node the money event is attributed to (the lease's node
	// for rental/SLA events, the usage batch's node for usage charges).
	// An empty id or an unknown node fails closed (data drift).
	NodeID string
	// RegionID is the money event's region (hard rule 10): it must match the
	// node's region or the write fails closed.
	RegionID string
	// Currency is the money event's currency (must match Amount).
	Currency string
	// Amount is the actually charged (accrual) or reversed (reversal)
	// amount. Absorbed/unbilled amounts must never reach this function.
	Amount money.Amount
	// Kind is LedgerOwnerRevenueAccrual or LedgerOwnerRevenueReversal.
	Kind string
	// RefID is the id of the money event the entry refers to: the billable
	// charge id for an accrual, the credit/refund charge id for a reversal.
	RefID string
	// SourceKind names the renter-side money event the entry mirrors:
	// "rental_hour", "usage" (lease/flow/plan-overflow usage charges) or
	// "sla_credit".
	SourceKind string
	// ShareBPS is the server-configured owner share (0..10000).
	ShareBPS int
	// CreatedAt stamps the entry (the transaction's logical now).
	CreatedAt time.Time
}

// AppendOwnerRevenue attributes one money event to the owning lessor inside
// tx: it resolves the node's owner (lock-free — the node's owner cannot
// change while it serves a contract, so no new lock-order edge is introduced
// on the money path), splits the amount, appends the owner ledger entry
// (owner_id set, ref = the money event's charge) and updates the
// lessor_accounts balance in the same transaction (balance += owner share
// for an accrual, balance -= owner share for a reversal — the balance may
// go negative, a tracked owner liability with no zero floor).
//
// It returns ok=false without error (and writes nothing) when there is
// nothing to accrue: a zero amount, a zero share, or a platform node
// (owner_id NULL — the platform keeps 100 %, today's behaviour).
func AppendOwnerRevenue(ctx context.Context, tx pgx.Tx, in OwnerRevenueWrite) (int64, bool, error) {
	if tx == nil {
		return 0, false, fmt.Errorf("%w: transaction is required", ErrInvalidInput)
	}
	if err := ValidateOwnerRevenueShareBPS(in.ShareBPS); err != nil {
		return 0, false, err
	}
	if in.Kind != LedgerOwnerRevenueAccrual && in.Kind != LedgerOwnerRevenueReversal {
		return 0, false, fmt.Errorf("%w: owner revenue kind %q", ErrInvalidInput, in.Kind)
	}
	if !in.Amount.Valid() || in.Amount.IsNegative() {
		return 0, false, fmt.Errorf("%w: owner revenue amount", ErrInvalidInput)
	}
	if strings.TrimSpace(in.NodeID) == "" || strings.TrimSpace(in.RegionID) == "" {
		return 0, false, fmt.Errorf("%w: node_id and region_id are required", ErrInvalidInput)
	}
	if strings.TrimSpace(in.RefID) == "" || strings.TrimSpace(in.SourceKind) == "" {
		return 0, false, fmt.Errorf("%w: ref_id and source kind are required", ErrInvalidInput)
	}
	if err := in.Amount.CheckCurrency(money.Currency(in.Currency)); err != nil {
		return 0, false, err
	}
	if in.CreatedAt.IsZero() {
		return 0, false, fmt.Errorf("%w: created_at is required", ErrInvalidInput)
	}
	// Nothing to accrue: a zero amount or a zero share moves no owner
	// revenue (the platform keeps everything).
	if in.Amount.IsZero() || in.ShareBPS == 0 {
		return 0, false, nil
	}
	q := db.New(tx)
	node, err := q.GetNodeOwner(ctx, in.NodeID)
	if err != nil {
		return 0, false, fmt.Errorf("billing: owner revenue node lookup: %w", err)
	}
	if node.RegionID != in.RegionID {
		return 0, false, &region.RegionMismatchError{Expected: in.RegionID, Got: node.RegionID}
	}
	ownerID := strings.TrimSpace(node.OwnerID.String)
	if ownerID == "" {
		// Platform node: the platform keeps 100 % — no owner entry, no
		// account row (today's behaviour, byte-stable).
		return 0, false, nil
	}
	ownerAmount, platformAmount, err := SplitOwnerRevenue(in.Amount, in.ShareBPS)
	if err != nil {
		return 0, false, err
	}
	if ownerAmount.IsZero() {
		// The share rounded to zero (e.g. a sub-cent charge at a low
		// share): the platform keeps the full amount, nothing accrues.
		return 0, false, nil
	}
	body, err := json.Marshal(ownerRevenueBody{
		OwnerAmount:    ownerAmount.ValueString(), // exact decimal string — the owner revenue read (B3-03) sums body->>'owner_amount'
		PlatformAmount: platformAmount.ValueString(),
		Currency:       in.Currency,
		ShareBPS:       in.ShareBPS,
		OwnerID:        ownerID,
		NodeID:         in.NodeID,
		Source:         in.SourceKind,
	})
	if err != nil {
		return 0, false, fmt.Errorf("billing: owner revenue body: %w", ErrInvalidInput)
	}
	entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
		RegionID:  in.RegionID,
		Kind:      in.Kind,
		RefID:     in.RefID,
		Body:      body,
		OwnerID:   ownerID,
		CreatedAt: in.CreatedAt,
	})
	if err != nil {
		return 0, false, err
	}
	delta := ownerAmount
	if in.Kind == LedgerOwnerRevenueReversal {
		delta, err = ownerAmount.Neg()
		if err != nil {
			return 0, false, err
		}
	}
	if err := q.UpsertLessorAccountBalance(ctx, db.UpsertLessorAccountBalanceParams{
		OwnerID:   ownerID,
		RegionID:  in.RegionID,
		Currency:  in.Currency,
		Delta:     delta.ValueString(),
		UpdatedAt: ts(in.CreatedAt),
	}); err != nil {
		return 0, false, fmt.Errorf("billing: owner revenue account update: %w", err)
	}
	return entry.Seq, true, nil
}

// ownerRevenueBody is the server-built ledger body of an owner revenue
// entry. owner_amount is a BARE exact decimal string (no currency field)
// because the B3-03 owner revenue read sums (body->>'owner_amount')::numeric
// by region-local month; the currency travels separately for readability.
type ownerRevenueBody struct {
	OwnerAmount    string `json:"owner_amount"`
	PlatformAmount string `json:"platform_amount"`
	Currency       string `json:"currency"`
	ShareBPS       int    `json:"share_bps"`
	OwnerID        string `json:"owner_id"`
	NodeID         string `json:"node_id"`
	Source         string `json:"source"`
}
