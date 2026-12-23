package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/policy"
)

// AccountAgentRecord is the Settings-page view of one agent owned by the
// session user: identity, latest policy and the cap-rule month-to-date spend
// (GetCapsMonthlyCharges: by window_start, without credits, D4).
type AccountAgentRecord struct {
	ID           string
	WalletID     string
	DisplayName  string
	KeyFp        string
	Status       string
	RegionID     string
	Currency     string
	CreatedAt    time.Time
	RevokedAt    time.Time
	HasPolicy    bool
	Policy       policy.Policy
	MonthlySpent string
}

// ListAccountAgents returns every agent across the user's wallets with its
// latest policy and month-to-date cap spend. Every query is scoped through the
// user's own wallets (hard rule 10).
func (s *Store) ListAccountAgents(ctx context.Context, userID string, now time.Time) ([]AccountAgentRecord, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	wallets, err := q.ListWalletsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]AccountAgentRecord, 0)
	for _, w := range wallets {
		tz, err := q.GetRegionTimezone(ctx, w.RegionID)
		if err != nil {
			return nil, err
		}
		loc, err := time.LoadLocation(tz)
		if err != nil {
			return nil, fmt.Errorf("account settings: timezone %q: %w", tz, err)
		}
		local := now.In(loc)
		monthStart := time.Date(local.Year(), local.Month(), 1, 0, 0, 0, 0, loc).UTC()
		monthEnd := time.Date(local.Year(), local.Month()+1, 1, 0, 0, 0, 0, loc).UTC()
		agents, err := q.ListAgentsByWallet(ctx, w.ID)
		if err != nil {
			return nil, err
		}
		for _, a := range agents {
			rec := AccountAgentRecord{
				ID: a.ID, WalletID: a.WalletID, DisplayName: a.DisplayName,
				KeyFp: a.KeyFp, Status: a.Status, RegionID: w.RegionID,
				Currency: w.Currency, CreatedAt: timeFrom(a.CreatedAt),
			}
			if a.RevokedAt.Valid {
				rec.RevokedAt = a.RevokedAt.Time.UTC()
			}
			polRow, err := q.GetLatestPolicyForAgent(ctx, a.ID)
			if err == nil {
				pol, perr := policy.Parse(polRow.Body)
				if perr != nil {
					return nil, fmt.Errorf("account settings: policy %s: %w", a.ID, perr)
				}
				rec.HasPolicy = true
				rec.Policy = pol
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return nil, err
			}
			spent, err := q.GetCapsMonthlyCharges(ctx, GetCapsMonthlyChargesParams{
				AgentID:       a.ID,
				RegionID:      w.RegionID,
				Currency:      w.Currency,
				WindowStart:   pgtype.Timestamptz{Time: monthStart, Valid: true},
				WindowStart_2: pgtype.Timestamptz{Time: monthEnd, Valid: true},
			})
			if err != nil {
				return nil, err
			}
			rec.MonthlySpent = spent
			out = append(out, rec)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}
