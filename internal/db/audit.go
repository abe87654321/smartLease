package db

import (
	"context"
	"time"

	"github.com/ql/compute-lease/internal/audit"
)

// ListAuditEntries implements audit.Store: wallet-scoped audit reads ordered
// by monotonic audit_log id. Wallet membership is enforced in SQL via the
// owning agent's wallet or an explicit audit_log.wallet_id (owner/system rows
// without an acting agent; migration 0042). Rows with neither stay excluded.
func (s *Store) ListAuditEntries(ctx context.Context, p audit.ListParams) ([]audit.Entry, error) {
	if p.FetchLimit <= 0 {
		return nil, nil
	}
	rows, err := s.q.ListAuditEntriesForWallet(ctx, ListAuditEntriesForWalletParams{
		WalletID:   p.WalletID,
		Since:      ts(p.Since),
		AgentID:    nullableText(p.AgentID),
		AfterID:    p.AfterID,
		FetchLimit: int32(p.FetchLimit),
	})
	if err != nil {
		return nil, err
	}
	out := make([]audit.Entry, 0, len(rows))
	for _, row := range rows {
		entry := audit.Entry{
			ID:        row.ID,
			Action:    row.Action,
			CreatedAt: timeFrom(row.CreatedAt).UTC(),
		}
		if row.AgentID.Valid {
			entry.AgentID = row.AgentID.String
		}
		if len(row.ParamsDigest) > 0 {
			entry.ParamsDigest = append([]byte(nil), row.ParamsDigest...)
		}
		if row.Result.Valid {
			entry.Result = row.Result.String
		}
		if row.LedgerSeq.Valid {
			seq := row.LedgerSeq.Int64
			entry.LedgerSeq = &seq
		}
		out = append(out, entry)
	}
	return out, nil
}

// DeleteAuditLogBefore prunes audit rows older than cutoff (retention worker).
func (s *Store) DeleteAuditLogBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	return s.q.DeleteAuditLogBefore(ctx, ts(cutoff))
}

var _ audit.Store = (*Store)(nil)
