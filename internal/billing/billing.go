// Package billing owns wallet holds and (in later tasks) hourly/usage charging.
// Hold reservation always runs inside the caller's transaction with the wallet
// row locked so cap checks, hold writes and balance movements commit together
// (IMPLEMENTATION.md §6.3, SI-2).
package billing

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/money"
)

var (
	// ErrInvalidInput is returned for malformed hold inputs.
	ErrInvalidInput = errors.New("billing: invalid input")
	// ErrInsufficientBalance is returned when the wallet cannot cover the hold.
	ErrInsufficientBalance = errors.New("billing: insufficient balance")
	// ErrWalletNotFound is returned when the wallet row does not exist.
	ErrWalletNotFound = errors.New("billing: wallet not found")
)

// ReserveInput is the data needed to reserve a prepay hold.
type ReserveInput struct {
	HoldID      string
	LeaseID     string
	WalletID    string
	Amount      money.Amount
	PeriodStart time.Time
	PeriodEnd   time.Time
	// PeriodDays is the calendar-day length of this hold's period. Zero
	// defaults to 1.
	PeriodDays int
}

// Hold is the persisted open hold returned by Reserve.
type Hold struct {
	ID          string
	LeaseID     string
	WalletID    string
	Amount      money.Amount
	PeriodStart time.Time
	PeriodEnd   time.Time
	Status      string
}

func validateReserveInput(in ReserveInput) error {
	if strings.TrimSpace(in.HoldID) == "" || strings.TrimSpace(in.LeaseID) == "" || strings.TrimSpace(in.WalletID) == "" {
		return fmt.Errorf("%w: hold, lease and wallet ids are required", ErrInvalidInput)
	}
	if !in.Amount.Valid() || !in.Amount.IsPositive() {
		return fmt.Errorf("%w: amount must be a positive valid amount", ErrInvalidInput)
	}
	if in.PeriodStart.IsZero() || in.PeriodEnd.IsZero() {
		return fmt.Errorf("%w: period start and end are required", ErrInvalidInput)
	}
	if !in.PeriodEnd.After(in.PeriodStart) {
		return fmt.Errorf("%w: period end must be after start", ErrInvalidInput)
	}
	if in.PeriodDays < 0 {
		return fmt.Errorf("%w: period days must not be negative", ErrInvalidInput)
	}
	return nil
}

func ts(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()}
}

// Reserve locks the wallet row FOR UPDATE, verifies available balance covers
// the hold, moves the amount from balance to held, and inserts an open hold
// row. It must run in the same transaction as caps.Check and the lease update.
func Reserve(ctx context.Context, tx pgx.Tx, in ReserveInput) (Hold, error) {
	if err := validateReserveInput(in); err != nil {
		return Hold{}, err
	}
	if tx == nil {
		return Hold{}, fmt.Errorf("%w: transaction is required", ErrInvalidInput)
	}
	q := db.New(tx)
	wallet, err := q.GetWalletByIDForUpdate(ctx, in.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Hold{}, ErrWalletNotFound
		}
		return Hold{}, err
	}
	if err := in.Amount.CheckCurrency(money.Currency(wallet.Currency)); err != nil {
		return Hold{}, err
	}
	available, err := money.Parse(wallet.Balance, wallet.Currency)
	if err != nil {
		return Hold{}, fmt.Errorf("billing: parse wallet balance: %w", err)
	}
	if cmp, err := available.Cmp(in.Amount); err != nil {
		return Hold{}, err
	} else if cmp < 0 {
		return Hold{}, fmt.Errorf("%w: need %s, have %s available", ErrInsufficientBalance, in.Amount, available)
	}
	updated, err := q.ReserveWalletHold(ctx, db.ReserveWalletHoldParams{
		ID:     in.WalletID,
		Amount: in.Amount.ValueString(),
	})
	if err != nil {
		return Hold{}, err
	}
	if updated.Currency != wallet.Currency {
		return Hold{}, &money.CurrencyMismatchError{
			Expected: money.Currency(wallet.Currency),
			Got:      money.Currency(updated.Currency),
		}
	}
	periodDays := in.PeriodDays
	if periodDays == 0 {
		periodDays = 1
	}
	if err := q.InsertHold(ctx, db.InsertHoldParams{
		ID:          in.HoldID,
		LeaseID:     in.LeaseID,
		WalletID:    in.WalletID,
		Currency:    updated.Currency,
		PeriodStart: ts(in.PeriodStart),
		PeriodEnd:   ts(in.PeriodEnd),
		Amount:      in.Amount.ValueString(),
		PeriodDays:  int32(periodDays),
	}); err != nil {
		return Hold{}, err
	}
	return Hold{
		ID:          in.HoldID,
		LeaseID:     in.LeaseID,
		WalletID:    in.WalletID,
		Amount:      in.Amount,
		PeriodStart: in.PeriodStart.UTC(),
		PeriodEnd:   in.PeriodEnd.UTC(),
		Status:      "open",
	}, nil
}
