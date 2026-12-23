package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/notify"
	"github.com/ql/compute-lease/internal/reports"
)

const (
	defaultNotifyNightlyInterval      = time.Hour
	notifyNightlyJobLockKey           = "worker:notify.nightly"
	defaultMarketDataMaxAgeDaysReport = 90
)

// runNotifyNightlyTick schedules and delivers the server-rendered nightly
// summary to each wallet whose latest approved policy configured
// notify.channel_ref. Delivery is idempotent per (wallet, local date) via
// notify_nightly_deliveries, runs under the worker:notify.nightly advisory
// lock, and is due at/after nightlyHour in the wallet's region timezone.
// The default notifier logs through the redacted worker logger; only an
// explicit "webhook:https://..." channel_ref performs outbound delivery via
// the SSRF-safe webhook stub (hard rule 12). Report content is server-built
// (hard rule 8); no agent-supplied text is included.
func runNotifyNightlyTick(
	ctx context.Context,
	pool *pgxpool.Pool,
	store *db.Store,
	reportSvc *reports.Service,
	notifier notify.Notifier,
	nightlyHour int,
	now time.Time,
	logger *slog.Logger,
) error {
	if notifier == nil || reportSvc == nil {
		return nil
	}
	if logger == nil {
		logger = slog.Default()
	}
	return runJobWithLock(ctx, pool, notifyNightlyJobLockKey, logger, func(ctx context.Context) error {
		channels, err := store.ListLatestNotifyChannels(ctx)
		if err != nil {
			return fmt.Errorf("notify.nightly: list channels: %w", err)
		}
		var failures []error
		for _, ch := range channels {
			loc, err := time.LoadLocation(ch.Timezone)
			if err != nil {
				logger.Error("notify.nightly invalid region timezone",
					"wallet_id", ch.WalletID, "timezone", ch.Timezone, "error", err)
				failures = append(failures, fmt.Errorf("wallet %s: load timezone %q: %w", ch.WalletID, ch.Timezone, err))
				continue
			}
			localDate, due := notify.NightlyDate(now, loc, nightlyHour)
			if !due {
				continue
			}
			delivered, err := store.HasNotifyNightlyDelivery(ctx, ch.WalletID, localDate)
			if err != nil {
				failures = append(failures, fmt.Errorf("wallet %s: check delivery: %w", ch.WalletID, err))
				continue
			}
			if delivered {
				continue
			}
			report, err := reportSvc.Generate(ctx, reports.Query{
				WalletID: ch.WalletID,
				Type:     reports.TypeSummary,
			})
			if err != nil {
				logger.Error("notify.nightly report failed", "wallet_id", ch.WalletID, "error", err)
				failures = append(failures, fmt.Errorf("wallet %s: generate summary: %w", ch.WalletID, err))
				continue
			}
			md, err := reports.RenderMarkdown(report)
			if err != nil {
				logger.Error("notify.nightly render failed", "wallet_id", ch.WalletID, "error", err)
				failures = append(failures, fmt.Errorf("wallet %s: render summary: %w", ch.WalletID, err))
				continue
			}
			msg := notify.Message{
				WalletID:   ch.WalletID,
				ChannelRef: ch.ChannelRef,
				Event:      "reports.nightly",
				Subject:    "Nightly summary " + localDate,
				Text:       string(md),
			}
			if err := notifier.Notify(ctx, msg); err != nil {
				logger.Error("notify.nightly delivery failed",
					"wallet_id", ch.WalletID, "channel_ref", notify.MaskChannelRef(ch.ChannelRef), "local_date", localDate, "error", err)
				failures = append(failures, fmt.Errorf("wallet %s: notify: %w", ch.WalletID, err))
				continue
			}
			if err := store.RecordNotifyNightlyDelivery(ctx, ch.WalletID, localDate, ch.ChannelRef, now); err != nil {
				failures = append(failures, fmt.Errorf("wallet %s: record delivery: %w", ch.WalletID, err))
				continue
			}
			logger.Info("notify.nightly delivered",
				"wallet_id", ch.WalletID,
				"channel_ref", notify.MaskChannelRef(ch.ChannelRef),
				"local_date", localDate,
				"event", "reports.nightly",
				"bytes", len(md))
		}
		return errors.Join(failures...)
	})
}
