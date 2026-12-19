package db

import (
	"context"
	"time"

	"github.com/ql/compute-lease/internal/events"
)

// ListEventsAfter implements events.Store: wallet-scoped outbox reads ordered
// by monotonic event id.
func (s *Store) ListEventsAfter(ctx context.Context, walletID string, afterID int64, limit int) ([]events.Event, error) {
	if limit <= 0 {
		return nil, nil
	}
	rows, err := s.q.ListEventsByWalletAfter(ctx, ListEventsByWalletAfterParams{
		WalletID: walletID,
		ID:       afterID,
		Limit:    int32(limit),
	})
	if err != nil {
		return nil, err
	}
	out := make([]events.Event, 0, len(rows))
	for _, row := range rows {
		agentID := ""
		if row.AgentID.Valid {
			agentID = row.AgentID.String
		}
		out = append(out, events.Event{
			ID:        row.ID,
			WalletID:  row.WalletID,
			AgentID:   agentID,
			Type:      row.Type,
			Payload:   append([]byte(nil), row.Payload...),
			CreatedAt: timeFrom(row.CreatedAt),
		})
	}
	return out, nil
}

// DeleteEventsBefore implements events.Store retention pruning.
func (s *Store) DeleteEventsBefore(ctx context.Context, before time.Time) (int64, error) {
	return s.q.DeleteEventsBefore(ctx, ts(before))
}
