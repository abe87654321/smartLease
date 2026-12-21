package lessor

import "context"

// GetOwnerRevenue is the owner-scoped revenue read (GET
// /v1/lessors/me/revenue, §6.16): the acting user's own per-(region,
// currency) account balances plus the ledger-sourced accrual/reversal sums
// by region/month. Only the acting user's own rows are ever read (hard rule
// 10); a non-lessor gets the no-oracle ErrProfileNotFound (404).
type OwnerRevenue struct {
	LessorID string
	Accounts []OwnerAccount
	Months   []OwnerRevenueMonth
}

func (s *Service) GetOwnerRevenue(ctx context.Context, agentID string) (OwnerRevenue, error) {
	actor, err := s.actor(ctx, agentID)
	if err != nil {
		return OwnerRevenue{}, err
	}
	if _, err := s.store.GetProfile(ctx, actor.UserID); err != nil {
		return OwnerRevenue{}, err
	}
	accounts, err := s.store.ListOwnerAccounts(ctx, actor.UserID)
	if err != nil {
		return OwnerRevenue{}, err
	}
	months, err := s.store.ListOwnerRevenueByMonth(ctx, actor.UserID)
	if err != nil {
		return OwnerRevenue{}, err
	}
	return OwnerRevenue{
		LessorID: actor.UserID,
		Accounts: accounts,
		Months:   months,
	}, nil
}
