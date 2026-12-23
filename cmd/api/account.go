package main

// Customer account console composition-root adapter
// (docs/CUSTOMER-CONSOLE-BUILD.md). internal/approval stays decoupled from
// the billing/tokenflow/pricing domains; this adapter implements the narrow
// approval.AccountData interface over the store/services and maps errors onto
// the console sentinels.

import (
	"context"
	"errors"

	"github.com/ql/compute-lease/internal/account"
	"github.com/ql/compute-lease/internal/approval"
)

type accountData struct {
	store approval.Store
	svc   *account.Service
}

func (a accountData) AccountWallets(ctx context.Context, userID string) ([]approval.AccountWallet, error) {
	rows, err := a.store.ListWalletsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]approval.AccountWallet, 0, len(rows))
	for _, w := range rows {
		out = append(out, approval.AccountWallet{
			ID:        w.ID,
			Region:    w.RegionID,
			Currency:  w.Currency,
			Available: w.Balance,
			Held:      w.Held,
		})
	}
	return out, nil
}

func mapAccountError(err error) error {
	switch {
	case errors.Is(err, account.ErrWalletNotFound):
		return approval.ErrConsoleNotFound
	case errors.Is(err, account.ErrInvalidInput):
		return approval.ErrConsoleInvalid
	case errors.Is(err, account.ErrBalanceMismatch):
		return approval.ErrConsoleConflict
	default:
		return err
	}
}

func toApprovalBilling(m account.Month) approval.AccountBilling {
	out := approval.AccountBilling{
		Month: m.Month, Timezone: m.Timezone, Currency: m.Currency,
		Wallet: approval.AccountWallet{
			ID: m.Wallet.ID, Region: m.Wallet.Region, Currency: m.Wallet.Currency,
			Available: m.Wallet.Available, Held: m.Wallet.Held,
		},
		Topups: m.Topups, Charges: m.Charges, Credits: m.Credits, Spent: m.Spent,
		OpeningBalance: m.OpeningBalance, ClosingBalance: m.ClosingBalance,
		TokensIn: m.TokensIn, TokensOut: m.TokensOut, TokensCache: m.TokensCache,
		OpenedAt: m.OpenedAt,
	}
	out.Entries = make([]approval.AccountEntry, 0, len(m.Entries))
	for _, e := range m.Entries {
		out.Entries = append(out.Entries, approval.AccountEntry{
			ID: e.ID, Kind: e.Kind, Amount: e.Amount, Currency: e.Currency,
			LeaseID: e.LeaseID, ContractID: e.ContractID, Model: e.Model,
			LedgerSeq: e.LedgerSeq, LedgerRegion: e.LedgerRegion, BookedAt: e.BookedAt,
			TokensIn: e.TokensIn, TokensOut: e.TokensOut, TokensCache: e.TokensCache,
		})
	}
	return out
}

func (a accountData) AccountBilling(ctx context.Context, userID, walletID, month string) (approval.AccountBilling, error) {
	if a.svc == nil {
		return approval.AccountBilling{}, approval.ErrConsoleNotFound
	}
	m, err := a.svc.Month(ctx, userID, walletID, month)
	if err != nil {
		return approval.AccountBilling{}, mapAccountError(err)
	}
	return toApprovalBilling(m), nil
}

func (a accountData) AccountStatement(ctx context.Context, userID, walletID, month string) (approval.AccountStatement, error) {
	if a.svc == nil {
		return approval.AccountStatement{}, approval.ErrConsoleNotFound
	}
	stmt, err := a.svc.Statement(ctx, userID, walletID, month)
	if err != nil {
		return approval.AccountStatement{}, mapAccountError(err)
	}
	return approval.AccountStatement{AccountBilling: toApprovalBilling(stmt.Month), Number: stmt.Number}, nil
}

func (a accountData) AccountStatementMonths(ctx context.Context, userID, walletID string) ([]string, error) {
	if a.svc == nil {
		return nil, approval.ErrConsoleNotFound
	}
	months, err := a.svc.StatementMonths(ctx, userID, walletID)
	if err != nil {
		return nil, mapAccountError(err)
	}
	return months, nil
}
