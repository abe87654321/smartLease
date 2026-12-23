package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/policy"
)

// AccountRunningLeaseRecord is one still-running rental of an owned agent.
type AccountRunningLeaseRecord struct {
	ID          string
	State       string
	Model       string
	PeriodStart time.Time
	PeriodEnd   time.Time
}

// AccountAgentRecord is the Settings-page view of one agent owned by the
// session user: identity, latest policy and the cap-rule month-to-date spend
// (GetCapsMonthlyCharges: by window_start, without credits, D4).
type AccountAgentRecord struct {
	ID            string
	WalletID      string
	DisplayName   string
	KeyFp         string
	Status        string
	RegionID      string
	Currency      string
	CreatedAt     time.Time
	RevokedAt     time.Time
	HasPolicy     bool
	Policy        policy.Policy
	MonthlySpent  string
	RunningLeases []AccountRunningLeaseRecord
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
			leases, err := q.ListRunningLeasesForOwnerAgent(ctx, ListRunningLeasesForOwnerAgentParams{
				AgentID: a.ID, UserID: userID,
			})
			if err != nil {
				return nil, err
			}
			for _, l := range leases {
				lr := AccountRunningLeaseRecord{ID: l.ID, State: l.State, Model: l.Model}
				if l.PeriodStart.Valid {
					lr.PeriodStart = l.PeriodStart.Time.UTC()
				}
				if l.PeriodEnd.Valid {
					lr.PeriodEnd = l.PeriodEnd.Time.UTC()
				}
				rec.RunningLeases = append(rec.RunningLeases, lr)
			}
			out = append(out, rec)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return out, nil
}

// RevokeAgentAsOwner stops one owned agent's sign-in and tokens with the
// session user's id recorded on the agent.revoked audit line (C4-03). The
// agent's running leases are not touched. A second call changes nothing and
// writes no new audit row. Unknown/other-user agent is auth.ErrNotFound.
func (s *Store) RevokeAgentAsOwner(ctx context.Context, userID, agentID string, now time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	row, err := q.GetOwnerAgentForUpdate(ctx, GetOwnerAgentForUpdateParams{
		ID: agentID, UserID: userID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrNotFound
		}
		return err
	}
	if row.Status == "revoked" {
		return tx.Commit(ctx)
	}
	if err := q.RevokeAgent(ctx, RevokeAgentParams{
		ID: agentID, WalletID: row.WalletID, RevokedAt: ts(now),
	}); err != nil {
		return err
	}
	if err := q.RevokeRefreshTokensForAgent(ctx, RevokeRefreshTokensForAgentParams{
		AgentID: agentID, UsedAt: ts(now),
	}); err != nil {
		return err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:   nullableText(agentID),
		UserID:    nullableText(userID),
		Action:    "agent.revoked",
		Result:    nullableText("revoked"),
		WalletID:  nullableText(row.WalletID),
		CreatedAt: ts(now),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
