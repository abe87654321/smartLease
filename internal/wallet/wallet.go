// Package wallet provides wallet reads and top-up orchestration over the
// wallet store and a payment rail.
package wallet

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/payments"
)

var (
	// ErrNotFound is returned when a wallet does not exist.
	ErrNotFound = errors.New("wallet not found")
	// ErrInvalidAmount is returned for a non-positive top-up amount.
	ErrInvalidAmount = errors.New("invalid topup amount")
)

// Wallet is the persisted wallet row. Balance is the spendable amount
// (excludes holds, matching IMPLEMENTATION.md §5); Held is reserved funds.
type Wallet struct {
	ID       string
	UserID   string
	RegionID string
	Currency string
	Balance  string
	Held     string
}

// Amounts returns the API wallet view: total balance (available + held), held
// and available amounts, all in the wallet currency.
func (w Wallet) Amounts() (balance, held, available money.Amount, err error) {
	available, err = money.Parse(w.Balance, w.Currency)
	if err != nil {
		return money.Amount{}, money.Amount{}, money.Amount{}, err
	}
	held, err = money.Parse(w.Held, w.Currency)
	if err != nil {
		return money.Amount{}, money.Amount{}, money.Amount{}, err
	}
	balance, err = available.Add(held)
	if err != nil {
		return money.Amount{}, money.Amount{}, money.Amount{}, err
	}
	return balance, held, available, nil
}

// TopupParams is the store input for crediting a wallet atomically with its
// audit entry.
type TopupParams struct {
	WalletID   string
	AgentID    string
	Amount     money.Amount
	Rail       string
	PaymentRef string
	At         time.Time
}

// Store is the persistence contract for wallets.
type Store interface {
	GetWalletByID(ctx context.Context, walletID string) (Wallet, error)
	TopupWallet(ctx context.Context, params TopupParams) (Wallet, error)
}

// Service implements wallet reads and top-ups.
type Service struct {
	store Store
	rail  payments.Rail
	now   func() time.Time
}

// NewService builds a wallet service.
func NewService(store Store, rail payments.Rail, now func() time.Time) (*Service, error) {
	if store == nil {
		return nil, errors.New("wallet: store is required")
	}
	if rail == nil {
		return nil, errors.New("wallet: payment rail is required")
	}
	if now == nil {
		now = time.Now
	}
	return &Service{store: store, rail: rail, now: now}, nil
}

// Get returns the wallet identified by walletID.
func (s *Service) Get(ctx context.Context, walletID string) (Wallet, error) {
	if strings.TrimSpace(walletID) == "" {
		return Wallet{}, ErrNotFound
	}
	return s.store.GetWalletByID(ctx, walletID)
}

// Topup settles amount through the configured payment rail and credits the
// wallet atomically with an audit entry. Currency must match the wallet
// currency (cross-currency top-ups are rejected before the rail is called).
func (s *Service) Topup(ctx context.Context, walletID, agentID, idempotencyKey string, amount money.Amount) (Wallet, error) {
	if _, err := money.ParseCurrency(string(amount.Currency())); err != nil {
		return Wallet{}, fmt.Errorf("%w: %v", ErrInvalidAmount, err)
	}
	if !amount.IsPositive() {
		return Wallet{}, fmt.Errorf("%w: amount must be positive", ErrInvalidAmount)
	}
	w, err := s.store.GetWalletByID(ctx, walletID)
	if err != nil {
		return Wallet{}, err
	}
	if err := amount.CheckCurrency(money.Currency(w.Currency)); err != nil {
		return Wallet{}, err
	}
	receipt, err := s.rail.Topup(ctx, payments.TopupRequest{
		WalletID:       walletID,
		AgentID:        agentID,
		Amount:         amount,
		IdempotencyKey: idempotencyKey,
	})
	if err != nil {
		return Wallet{}, err
	}
	if receipt.Rail == "" || strings.TrimSpace(receipt.PaymentRef) == "" {
		return Wallet{}, errors.New("wallet: payment receipt is incomplete")
	}
	if cmp, err := receipt.Amount.Cmp(amount); err != nil || cmp != 0 {
		return Wallet{}, errors.New("wallet: payment receipt amount mismatch")
	}
	return s.store.TopupWallet(ctx, TopupParams{
		WalletID:   walletID,
		AgentID:    agentID,
		Amount:     amount,
		Rail:       receipt.Rail,
		PaymentRef: receipt.PaymentRef,
		At:         s.now().UTC(),
	})
}
