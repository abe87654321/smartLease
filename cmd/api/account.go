package main

// Customer account console composition-root adapter
// (docs/CUSTOMER-CONSOLE-BUILD.md). internal/approval stays decoupled from
// the billing/tokenflow/pricing domains; this adapter implements the narrow
// approval.AccountData interface over the store/services and maps errors onto
// the console sentinels.

import (
	"context"

	"github.com/ql/compute-lease/internal/approval"
)

type accountData struct {
	store approval.Store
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
