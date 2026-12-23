// Package wallet provides wallet reads and top-up orchestration over the
// wallet store and a payment rail.
package wallet

import (
	"context"
	"errors"
	"fmt"
	"strconv"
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
	// ErrInvalidQuery is returned for a malformed wallet transaction query
	// (bad cursor, limit, or window).
	ErrInvalidQuery = errors.New("wallet: invalid query")
	// ErrPaymentConflict is returned when a payment reference (rail, payment
	// ref) was already credited to a different wallet or with a different
	// amount. One payment is never credited twice.
	ErrPaymentConflict = errors.New("wallet: payment reference already credited differently")
)

const (
	defaultTransactionLimit = 50
	maxTransactionLimit     = 100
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

// Transaction is one wallet ledger transaction (money movement). Hold and
// release entries are excluded because they move money between available and
// held without changing the wallet total.
type Transaction struct {
	ID        string
	Kind      string
	Amount    string
	Currency  string
	CreatedAt time.Time
	LedgerSeq int64
	SourceRef string
}

// ListTransactionsParams is the store query for one wallet's transactions.
type ListTransactionsParams struct {
	WalletID   string
	From       *time.Time
	To         *time.Time
	BeforeSeq  int64
	BeforeID   string
	FetchLimit int
}

// TransactionQuery is the caller input for wallet transaction listing.
type TransactionQuery struct {
	WalletID string
	From     *time.Time
	To       *time.Time
	Cursor   string // "<ledger_seq>:<id>" from a previous page
	Limit    int
}

// TransactionPage is one newest-first page of wallet transactions.
type TransactionPage struct {
	Transactions []Transaction
	NextCursor   string
}

// Store is the persistence contract for wallets.
type Store interface {
	GetWalletByID(ctx context.Context, walletID string) (Wallet, error)
	TopupWallet(ctx context.Context, params TopupParams) (Wallet, error)
	ListWalletTransactions(ctx context.Context, params ListTransactionsParams) ([]Transaction, error)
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

func parseTransactionCursor(raw string) (int64, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, "", nil
	}
	seqRaw, id, ok := strings.Cut(raw, ":")
	if !ok || strings.TrimSpace(id) == "" {
		return 0, "", fmt.Errorf("%w: invalid cursor", ErrInvalidQuery)
	}
	seq, err := strconv.ParseInt(seqRaw, 10, 64)
	if err != nil || seq <= 0 {
		return 0, "", fmt.Errorf("%w: invalid cursor", ErrInvalidQuery)
	}
	return seq, id, nil
}

// ListTransactions returns one newest-first page of the wallet's money
// movements. The cursor is (ledger_seq, id). Hold/release entries never
// appear; only charge rows in the wallet's region/currency and belonging to
// the wallet's leases or contracts are returned.
func (s *Service) ListTransactions(ctx context.Context, q TransactionQuery) (TransactionPage, error) {
	q.WalletID = strings.TrimSpace(q.WalletID)
	if q.WalletID == "" {
		return TransactionPage{}, ErrNotFound
	}
	limit := q.Limit
	if limit == 0 {
		limit = defaultTransactionLimit
	}
	if limit < 1 || limit > maxTransactionLimit {
		return TransactionPage{}, fmt.Errorf("%w: limit must be 1..%d", ErrInvalidQuery, maxTransactionLimit)
	}
	if q.From != nil && q.To != nil && !q.From.Before(*q.To) {
		return TransactionPage{}, fmt.Errorf("%w: from must be before to", ErrInvalidQuery)
	}
	beforeSeq, beforeID, err := parseTransactionCursor(q.Cursor)
	if err != nil {
		return TransactionPage{}, err
	}
	rows, err := s.store.ListWalletTransactions(ctx, ListTransactionsParams{
		WalletID: q.WalletID, From: q.From, To: q.To,
		BeforeSeq: beforeSeq, BeforeID: beforeID, FetchLimit: limit + 1,
	})
	if err != nil {
		return TransactionPage{}, err
	}
	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}
	page := TransactionPage{Transactions: rows}
	if hasMore && len(rows) > 0 {
		last := rows[len(rows)-1]
		page.NextCursor = fmt.Sprintf("%d:%s", last.LedgerSeq, last.ID)
	}
	return page, nil
}
