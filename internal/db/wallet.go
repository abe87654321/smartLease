package db

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/wallet"
)

// GetWalletByID implements wallet.Store.
func (s *Store) GetWalletByID(ctx context.Context, walletID string) (wallet.Wallet, error) {
	row, err := s.q.GetWalletByID(ctx, walletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return wallet.Wallet{}, wallet.ErrNotFound
		}
		return wallet.Wallet{}, err
	}
	return wallet.Wallet{
		ID:       row.ID,
		UserID:   row.UserID,
		RegionID: row.RegionID,
		Currency: row.Currency,
		Balance:  row.Balance,
		Held:     row.Held,
	}, nil
}

// TopupWallet implements wallet.Store. It locks the wallet row, verifies the
// currency, credits the balance and writes the audit entry in one transaction.
func (s *Store) TopupWallet(ctx context.Context, params wallet.TopupParams) (wallet.Wallet, error) {
	if _, err := money.ParseCurrency(string(params.Amount.Currency())); err != nil {
		return wallet.Wallet{}, fmt.Errorf("%w: %v", wallet.ErrInvalidAmount, err)
	}
	if !params.Amount.IsPositive() {
		return wallet.Wallet{}, fmt.Errorf("%w: amount must be positive", wallet.ErrInvalidAmount)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return wallet.Wallet{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	row, err := q.GetWalletByIDForUpdate(ctx, params.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return wallet.Wallet{}, wallet.ErrNotFound
		}
		return wallet.Wallet{}, err
	}
	if err := params.Amount.CheckCurrency(money.Currency(row.Currency)); err != nil {
		return wallet.Wallet{}, err
	}
	current, err := money.Parse(row.Balance, row.Currency)
	if err != nil {
		return wallet.Wallet{}, fmt.Errorf("wallet balance: %w", err)
	}
	next, err := current.Add(params.Amount)
	if err != nil {
		return wallet.Wallet{}, err
	}
	updated, err := q.UpdateWalletBalance(ctx, UpdateWalletBalanceParams{
		ID:      params.WalletID,
		Balance: next.ValueString(),
	})
	if err != nil {
		return wallet.Wallet{}, err
	}
	auditResult := fmt.Sprintf("topup %s via %s:%s", params.Amount.String(), params.Rail, params.PaymentRef)
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(params.AgentID),
		UserID:       nullableText(row.UserID),
		Action:       "wallet.topup",
		ParamsDigest: nil,
		Result:       nullableText(auditResult),
		CreatedAt:    ts(params.At),
	}); err != nil {
		return wallet.Wallet{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return wallet.Wallet{}, err
	}
	return wallet.Wallet{
		ID:       updated.ID,
		UserID:   updated.UserID,
		RegionID: updated.RegionID,
		Currency: updated.Currency,
		Balance:  updated.Balance,
		Held:     updated.Held,
	}, nil
}

// ListWalletTransactions implements wallet.Store. It reads charge rows joined
// to their regional ledger entry, scoped to the wallet's leases/contracts,
// region and currency; newest first by (ledger_seq, id).
func (s *Store) ListWalletTransactions(ctx context.Context, params wallet.ListTransactionsParams) ([]wallet.Transaction, error) {
	from, to := pgtype.Timestamptz{}, pgtype.Timestamptz{}
	if params.From != nil {
		from = pgtype.Timestamptz{Time: params.From.UTC(), Valid: true}
	}
	if params.To != nil {
		to = pgtype.Timestamptz{Time: params.To.UTC(), Valid: true}
	}
	rows, err := s.q.ListWalletTransactions(ctx, ListWalletTransactionsParams{
		WalletID: params.WalletID, FromAt: from, ToAt: to,
		BeforeSeq: params.BeforeSeq, BeforeID: params.BeforeID,
		FetchLimit: int32(params.FetchLimit),
	})
	if err != nil {
		return nil, err
	}
	out := make([]wallet.Transaction, 0, len(rows))
	for _, row := range rows {
		tx := wallet.Transaction{
			ID: row.ID, Kind: row.Kind, Amount: row.Amount, Currency: row.Currency,
			LedgerSeq: row.LedgerSeq, SourceRef: row.SourceRef,
		}
		if row.CreatedAt.Valid {
			tx.CreatedAt = row.CreatedAt.Time.UTC()
		}
		out = append(out, tx)
	}
	return out, nil
}
