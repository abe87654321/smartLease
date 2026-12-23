package db

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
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

// TopupWallet implements wallet.Store. In ONE transaction it locks the wallet
// row, verifies the currency, credits the balance, appends the wallet.topup
// ledger entry (RefID = the wallet_topups row id), inserts the wallet_topups
// row with that ledger seq and the same timestamp, writes the audit entry with
// ledger_seq, and commits. A repeated (rail, payment_ref) for the same wallet
// and amount is an idempotent no-op; a different wallet or amount is an error.
func (s *Store) TopupWallet(ctx context.Context, params wallet.TopupParams) (wallet.Wallet, error) {
	if _, err := money.ParseCurrency(string(params.Amount.Currency())); err != nil {
		return wallet.Wallet{}, fmt.Errorf("%w: %v", wallet.ErrInvalidAmount, err)
	}
	if !params.Amount.IsPositive() {
		return wallet.Wallet{}, fmt.Errorf("%w: amount must be positive", wallet.ErrInvalidAmount)
	}
	topupID, err := newWalletTopupID()
	if err != nil {
		return wallet.Wallet{}, err
	}
	updated, err := s.topupWalletTx(ctx, params, topupID)
	if err == nil {
		return updated, nil
	}
	if isWalletTopupPaymentConflict(err) {
		return s.resolveWalletTopupConflict(ctx, params)
	}
	return wallet.Wallet{}, err
}

func newWalletTopupID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("wallet topup id: %w", err)
	}
	return "wt_" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:]), nil
}

func isWalletTopupPaymentConflict(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "wallet_topups_payment_idx"
}

func topupMatches(existingWalletID, existingAmount, existingCurrency string, params wallet.TopupParams) bool {
	if existingWalletID != params.WalletID || strings.TrimSpace(existingCurrency) != string(params.Amount.Currency()) {
		return false
	}
	existing, err := money.Parse(strings.TrimSpace(existingAmount), string(params.Amount.Currency()))
	if err != nil {
		return false
	}
	cmp, err := existing.Cmp(params.Amount)
	return err == nil && cmp == 0
}

func (s *Store) resolveWalletTopupConflict(ctx context.Context, params wallet.TopupParams) (wallet.Wallet, error) {
	existing, err := s.q.GetWalletTopupByPaymentRef(ctx, GetWalletTopupByPaymentRefParams{
		Rail: params.Rail, PaymentRef: params.PaymentRef,
	})
	if err != nil {
		return wallet.Wallet{}, err
	}
	if !topupMatches(existing.WalletID, existing.Amount, existing.Currency, params) {
		return wallet.Wallet{}, fmt.Errorf("%w: %s:%s", wallet.ErrPaymentConflict, params.Rail, params.PaymentRef)
	}
	return s.GetWalletByID(ctx, params.WalletID)
}

func (s *Store) topupWalletTx(ctx context.Context, params wallet.TopupParams, topupID string) (wallet.Wallet, error) {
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
	// Same payment reference check after the wallet lock: same wallet + same
	// amount is an idempotent no-op; anything else is a conflict.
	existing, err := q.GetWalletTopupByPaymentRef(ctx, GetWalletTopupByPaymentRefParams{
		Rail: params.Rail, PaymentRef: params.PaymentRef,
	})
	switch {
	case err == nil:
		if !topupMatches(existing.WalletID, existing.Amount, existing.Currency, params) {
			return wallet.Wallet{}, fmt.Errorf("%w: %s:%s", wallet.ErrPaymentConflict, params.Rail, params.PaymentRef)
		}
		return wallet.Wallet{
			ID: row.ID, UserID: row.UserID, RegionID: row.RegionID, Currency: row.Currency,
			Balance: row.Balance, Held: row.Held,
		}, nil
	case !errors.Is(err, pgx.ErrNoRows):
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
	ledgerBody, err := json.Marshal(struct {
		WalletID   string `json:"wallet_id"`
		Amount     string `json:"amount"`
		Currency   string `json:"currency"`
		Rail       string `json:"rail"`
		PaymentRef string `json:"payment_ref"`
	}{
		WalletID: row.ID, Amount: params.Amount.ValueString(), Currency: row.Currency,
		Rail: params.Rail, PaymentRef: params.PaymentRef,
	})
	if err != nil {
		return wallet.Wallet{}, err
	}
	entry, err := AppendLedgerEntry(ctx, tx, LedgerAppendInput{
		RegionID:  row.RegionID,
		Kind:      "wallet.topup",
		RefID:     topupID,
		Body:      ledgerBody,
		CreatedAt: params.At,
	})
	if err != nil {
		return wallet.Wallet{}, err
	}
	if err := q.InsertWalletTopup(ctx, InsertWalletTopupParams{
		ID:         topupID,
		WalletID:   row.ID,
		RegionID:   row.RegionID,
		Currency:   row.Currency,
		Amount:     params.Amount.ValueString(),
		Rail:       params.Rail,
		PaymentRef: params.PaymentRef,
		LedgerSeq:  entry.Seq,
		CreatedAt:  pgtype.Timestamptz{Time: entry.CreatedAt, Valid: true},
	}); err != nil {
		return wallet.Wallet{}, err
	}
	auditResult := fmt.Sprintf("topup %s via %s:%s", params.Amount.String(), params.Rail, params.PaymentRef)
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(params.AgentID),
		UserID:       nullableText(row.UserID),
		Action:       "wallet.topup",
		ParamsDigest: nil,
		Result:       nullableText(auditResult),
		LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
		WalletID:     nullableText(row.ID),
		CreatedAt:    ts(entry.CreatedAt),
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
