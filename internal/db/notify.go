package db

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// NotifyChannel is the notification target of one wallet derived from the
// latest approved policy carrying notify.channel_ref (with the wallet's
// region timezone for local nightly scheduling).
type NotifyChannel struct {
	WalletID   string
	RegionID   string
	Currency   string
	Timezone   string
	ChannelRef string
}

// ListLatestNotifyChannels returns one notification channel per wallet.
func (s *Store) ListLatestNotifyChannels(ctx context.Context) ([]NotifyChannel, error) {
	rows, err := s.q.ListLatestNotifyChannels(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]NotifyChannel, 0, len(rows))
	for _, row := range rows {
		out = append(out, NotifyChannel(row))
	}
	return out, nil
}

// HasNotifyNightlyDelivery reports whether a nightly summary was already
// delivered for the wallet on localDate (YYYY-MM-DD).
func (s *Store) HasNotifyNightlyDelivery(ctx context.Context, walletID, localDate string) (bool, error) {
	date, err := parseDateValue(localDate)
	if err != nil {
		return false, err
	}
	return s.q.HasNotifyNightlyDelivery(ctx, HasNotifyNightlyDeliveryParams{
		WalletID:  walletID,
		LocalDate: date,
	})
}

// RecordNotifyNightlyDelivery records a successful nightly summary delivery
// for the wallet on localDate (YYYY-MM-DD); duplicate records are ignored.
func (s *Store) RecordNotifyNightlyDelivery(ctx context.Context, walletID, localDate, channelRef string, deliveredAt time.Time) error {
	date, err := parseDateValue(localDate)
	if err != nil {
		return err
	}
	return s.q.RecordNotifyNightlyDelivery(ctx, RecordNotifyNightlyDeliveryParams{
		WalletID:    walletID,
		LocalDate:   date,
		ChannelRef:  channelRef,
		DeliveredAt: ts(deliveredAt),
	})
}

func parseDateValue(localDate string) (pgtype.Date, error) {
	t, err := time.Parse("2006-01-02", localDate)
	if err != nil {
		return pgtype.Date{}, fmt.Errorf("invalid local_date %q: %w", localDate, err)
	}
	return pgtype.Date{Time: t.UTC(), Valid: true}, nil
}
