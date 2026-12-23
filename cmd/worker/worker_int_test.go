package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/events"
	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/notify"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/reports"
	"github.com/ql/compute-lease/internal/sla"
)

type captureNotifier struct {
	messages []notify.Message
}

func (c *captureNotifier) Notify(_ context.Context, msg notify.Message) error {
	c.messages = append(c.messages, msg)
	return nil
}

func TestInt_RunNotifyNightlyTickSchedulesOncePerLocalDate(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	store := db.NewStore(pool)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 23, 15, 30, 0, 0, time.UTC) // 23:30 Asia/Shanghai
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT (id) DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	userID, walletID, agentID, policyID := "u_night_"+suffix, "w_night_"+suffix, "ag_night_"+suffix, "pol_night_"+suffix
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 100, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'nightly', '\x01', $3, 'active', $4)`, agentID, walletID, "fp_night_"+suffix, now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, 1, $2, $3::jsonb, '\x01', $4)`,
		policyID, agentID, `{"notify":{"channel_ref":"homebot:nightly-test","events":["lease.*"]}}`, now); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	reportSvc, err := reports.NewService(pool, pricing.DefaultCatalog(), reports.Config{
		Now: func() time.Time { return now }, MarketDataMaxAgeDays: 90,
	})
	if err != nil {
		t.Fatalf("reports.NewService: %v", err)
	}
	notifier := &captureNotifier{}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	forWallet := func() []notify.Message {
		var out []notify.Message
		for _, m := range notifier.messages {
			if m.WalletID == walletID {
				out = append(out, m)
			}
		}
		return out
	}

	// 22:00 local: before the nightly hour, nothing is sent.
	if err := runNotifyNightlyTick(ctx, pool, store, reportSvc, notifier, 23, now.Add(-90*time.Minute), logger); err != nil {
		t.Fatalf("notify tick before due: %v", err)
	}
	if got := forWallet(); len(got) != 0 {
		t.Fatalf("messages before 23:00 local = %d, want 0", len(got))
	}

	// 23:30 local: one summary marked delivered; reruns are idempotent.
	if err := runNotifyNightlyTick(ctx, pool, store, reportSvc, notifier, 23, now, logger); err != nil {
		t.Fatalf("notify tick due: %v", err)
	}
	msgs := forWallet()
	if len(msgs) != 1 {
		t.Fatalf("messages at due tick = %d, want 1", len(msgs))
	}
	msg := msgs[0]
	if msg.Event != "reports.nightly" || msg.ChannelRef != "homebot:nightly-test" ||
		!strings.Contains(msg.Subject, "2026-12-23") || !strings.Contains(msg.Text, "# Report: summary") {
		t.Fatalf("nightly message = %+v", msg)
	}
	if err := runNotifyNightlyTick(ctx, pool, store, reportSvc, notifier, 23, now, logger); err != nil {
		t.Fatalf("notify tick rerun: %v", err)
	}
	if got := forWallet(); len(got) != 1 {
		t.Fatalf("messages after same-day rerun = %d, want 1", len(got))
	}

	// Next local day: delivered again, keyed by the new local date.
	if err := runNotifyNightlyTick(ctx, pool, store, reportSvc, notifier, 23, now.Add(24*time.Hour), logger); err != nil {
		t.Fatalf("notify tick next day: %v", err)
	}
	if got := forWallet(); len(got) != 2 {
		t.Fatalf("messages after next day = %d, want 2", len(got))
	}
	var delivered int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notify_nightly_deliveries WHERE wallet_id = $1`, walletID).Scan(&delivered); err != nil || delivered != 2 {
		t.Fatalf("notify_nightly_deliveries rows = %d err=%v, want 2", delivered, err)
	}

	// Advisory lock skip: another worker holds the lock, no send/log only.
	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock conn: %v", err)
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, notifyNightlyJobLockKey).Scan(&locked); err != nil || !locked {
		t.Fatalf("acquire notify lock: %v locked=%v", err, locked)
	}
	buf.Reset()
	thirdDay := now.Add(48 * time.Hour)
	if err := runNotifyNightlyTick(ctx, pool, store, reportSvc, notifier, 23, thirdDay, logger); err != nil {
		t.Fatalf("notify tick while locked: %v", err)
	}
	if !strings.Contains(buf.String(), "notify.nightly skipped") {
		t.Fatalf("locked tick did not log skip: %s", buf.String())
	}
	if got := forWallet(); len(got) != 2 {
		t.Fatalf("messages while locked = %d, want 2", len(got))
	}
}

func TestInt_RunBillingTickSkipsWhenAdvisoryLockHeld(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{})
	if err != nil {
		t.Fatalf("billing.NewService: %v", err)
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock connection: %v", err)
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, billingJobLockKey).Scan(&locked); err != nil {
		t.Fatalf("acquire test advisory lock: %v", err)
	}
	if !locked {
		t.Fatal("test advisory lock was not acquired")
	}

	if err := runBillingTick(ctx, pool, svc, logger); err != nil {
		t.Fatalf("runBillingTick while locked: %v", err)
	}
	if !strings.Contains(buf.String(), "billing.hourly skipped") {
		t.Fatalf("locked tick did not log skip: %s", buf.String())
	}

	var unlocked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, billingJobLockKey).Scan(&unlocked); err != nil {
		t.Fatalf("release test advisory lock: %v", err)
	}
	if !unlocked {
		t.Fatal("test advisory lock was not released")
	}
	buf.Reset()
	if err := runBillingTick(ctx, pool, svc, logger); err != nil {
		t.Fatalf("runBillingTick unlocked: %v", err)
	}
	if strings.Contains(buf.String(), "billing.hourly skipped") {
		t.Fatalf("unlocked tick unexpectedly skipped: %s", buf.String())
	}
}

func TestInt_RunConfirmationsExpireTickSkipsWhenAdvisoryLockHeld(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	store := db.NewStore(pool)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock connection: %v", err)
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, confirmExpireJobLockKey).Scan(&locked); err != nil {
		t.Fatalf("acquire test advisory lock: %v", err)
	}
	if !locked {
		t.Fatal("test advisory lock was not acquired")
	}
	if err := runConfirmationsExpireTick(ctx, pool, store, now, logger); err != nil {
		t.Fatalf("runConfirmationsExpireTick while locked: %v", err)
	}
	if !strings.Contains(buf.String(), "confirmations.expire skipped") {
		t.Fatalf("locked tick did not log skip: %s", buf.String())
	}
	var unlocked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, confirmExpireJobLockKey).Scan(&unlocked); err != nil {
		t.Fatalf("release test advisory lock: %v", err)
	}
	if !unlocked {
		t.Fatal("test advisory lock was not released")
	}
	buf.Reset()
	if err := runConfirmationsExpireTick(ctx, pool, store, now, logger); err != nil {
		t.Fatalf("runConfirmationsExpireTick unlocked: %v", err)
	}
	if strings.Contains(buf.String(), "confirmations.expire skipped") {
		t.Fatalf("unlocked tick unexpectedly skipped: %s", buf.String())
	}
}

func TestInt_RunUsageIngestTickSkipsWhenAdvisoryLockHeld(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{})
	if err != nil {
		t.Fatalf("billing.NewService: %v", err)
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock connection: %v", err)
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, usageJobLockKey).Scan(&locked); err != nil {
		t.Fatalf("acquire test advisory lock: %v", err)
	}
	if !locked {
		t.Fatal("test advisory lock was not acquired")
	}
	if err := runUsageIngestTick(ctx, pool, svc, logger); err != nil {
		t.Fatalf("runUsageIngestTick while locked: %v", err)
	}
	if !strings.Contains(buf.String(), "usage.ingest skipped") {
		t.Fatalf("locked tick did not log skip: %s", buf.String())
	}
	var unlocked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, usageJobLockKey).Scan(&unlocked); err != nil {
		t.Fatalf("release test advisory lock: %v", err)
	}
	if !unlocked {
		t.Fatal("test advisory lock was not released")
	}
	buf.Reset()
	if err := runUsageIngestTick(ctx, pool, svc, logger); err != nil {
		t.Fatalf("runUsageIngestTick unlocked: %v", err)
	}
	if strings.Contains(buf.String(), "usage.ingest skipped") {
		t.Fatalf("unlocked tick unexpectedly skipped: %s", buf.String())
	}
}

func TestInt_RunEventsRetentionTickSkipsWhenAdvisoryLockHeld(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	svc, err := events.NewService(db.NewStore(pool), nil, events.Config{})
	if err != nil {
		t.Fatalf("events.NewService: %v", err)
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock connection: %v", err)
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, eventsRetentionJobLockKey).Scan(&locked); err != nil {
		t.Fatalf("acquire test advisory lock: %v", err)
	}
	if !locked {
		t.Fatal("test advisory lock was not acquired")
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	if err := runEventsRetentionTick(ctx, pool, svc, now, logger); err != nil {
		t.Fatalf("runEventsRetentionTick while locked: %v", err)
	}
	if !strings.Contains(buf.String(), "events.retention skipped") {
		t.Fatalf("locked tick did not log skip: %s", buf.String())
	}
	var unlocked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, eventsRetentionJobLockKey).Scan(&unlocked); err != nil {
		t.Fatalf("release test advisory lock: %v", err)
	}
	if !unlocked {
		t.Fatal("test advisory lock was not released")
	}
	// Seed an 8-day-old event and a fresh one; the unlocked tick prunes only the old one.
	if _, err := pool.Exec(ctx, `INSERT INTO events (wallet_id, type, payload, created_at)
		VALUES ('w_ret_old', 'lease.signed', '{}'::jsonb, $1), ('w_ret_new', 'lease.signed', '{}'::jsonb, $2)`,
		now.Add(-8*24*time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatalf("seed retention events: %v", err)
	}
	buf.Reset()
	if err := runEventsRetentionTick(ctx, pool, svc, now, logger); err != nil {
		t.Fatalf("runEventsRetentionTick unlocked: %v", err)
	}
	if strings.Contains(buf.String(), "events.retention skipped") {
		t.Fatalf("unlocked tick unexpectedly skipped: %s", buf.String())
	}
	var oldCount, newCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = 'w_ret_old'`).Scan(&oldCount); err != nil || oldCount != 0 {
		t.Fatalf("old retention events = %d err=%v, want 0", oldCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = 'w_ret_new'`).Scan(&newCount); err != nil || newCount != 1 {
		t.Fatalf("new retention events = %d err=%v, want 1", newCount, err)
	}
}

func TestInt_RunAuditPruneTickPrunesOldAndSkipsWhenLocked(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	store := db.NewStore(pool)
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock connection: %v", err)
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, auditPruneJobLockKey).Scan(&locked); err != nil {
		t.Fatalf("acquire test advisory lock: %v", err)
	}
	if !locked {
		t.Fatal("test advisory lock was not acquired")
	}
	if err := runAuditPruneTick(ctx, pool, store, 30, now, logger); err != nil {
		t.Fatalf("runAuditPruneTick while locked: %v", err)
	}
	if !strings.Contains(buf.String(), "audit.prune skipped") {
		t.Fatalf("locked tick did not log skip: %s", buf.String())
	}
	var unlocked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, auditPruneJobLockKey).Scan(&unlocked); err != nil {
		t.Fatalf("release test advisory lock: %v", err)
	}
	if !unlocked {
		t.Fatal("test advisory lock was not released")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO audit_log (action, result, created_at)
		VALUES ('audit.prune.old', 'old', $1), ('audit.prune.new', 'new', $2)`,
		now.Add(-31*24*time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatalf("seed audit rows: %v", err)
	}
	buf.Reset()
	if err := runAuditPruneTick(ctx, pool, store, 30, now, logger); err != nil {
		t.Fatalf("runAuditPruneTick unlocked: %v", err)
	}
	var oldCount, newCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'audit.prune.old'`).Scan(&oldCount); err != nil || oldCount != 0 {
		t.Fatalf("old audit rows = %d err=%v, want 0", oldCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'audit.prune.new'`).Scan(&newCount); err != nil || newCount != 1 {
		t.Fatalf("new audit rows = %d err=%v, want 1", newCount, err)
	}
}

func TestInt_RunWebhookTickSkipsWhenAdvisoryLockHeld(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	cipher := testWebhookSecretCipher()
	svc, err := events.NewWebhookService(db.NewStore(pool), events.WebhookConfig{
		Encrypter: cipher, Decrypter: cipher,
	})
	if err != nil {
		t.Fatalf("events.NewWebhookService: %v", err)
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock connection: %v", err)
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, webhookJobLockKey).Scan(&locked); err != nil {
		t.Fatalf("acquire test advisory lock: %v", err)
	}
	if !locked {
		t.Fatal("test advisory lock was not acquired")
	}
	if err := runWebhookTick(ctx, pool, svc, logger); err != nil {
		t.Fatalf("runWebhookTick while locked: %v", err)
	}
	if !strings.Contains(buf.String(), "events.webhooks skipped") {
		t.Fatalf("locked tick did not log skip: %s", buf.String())
	}
	var unlocked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, webhookJobLockKey).Scan(&unlocked); err != nil {
		t.Fatalf("release test advisory lock: %v", err)
	}
	if !unlocked {
		t.Fatal("test advisory lock was not released")
	}
	buf.Reset()
	if err := runWebhookTick(ctx, pool, svc, logger); err != nil {
		t.Fatalf("runWebhookTick unlocked: %v", err)
	}
	if strings.Contains(buf.String(), "events.webhooks skipped") {
		t.Fatalf("unlocked tick unexpectedly skipped: %s", buf.String())
	}
}

func TestInt_RunSLAProbeAndSettleTicksSkipWhenAdvisoryLockHeld(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	svc, err := sla.NewService(pool, sla.Config{})
	if err != nil {
		t.Fatalf("sla.NewService: %v", err)
	}
	for _, tc := range []struct {
		job  string
		log  string
		lock string
		run  func(context.Context, *pgxpool.Pool, *sla.Service, *slog.Logger) error
	}{
		{"sla.probe", "sla.probe skipped", slaProbeJobLockKey, runSLAProbeTick},
		{"sla.settle", "sla.settle skipped", slaSettleJobLockKey, runSLASettleTick},
	} {
		t.Run(tc.job, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			lockConn, err := pool.Acquire(ctx)
			if err != nil {
				t.Fatalf("acquire lock connection: %v", err)
			}
			defer lockConn.Release()
			var locked bool
			if err := lockConn.QueryRow(ctx,
				`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, tc.lock).Scan(&locked); err != nil {
				t.Fatalf("acquire test advisory lock: %v", err)
			}
			if !locked {
				t.Fatal("test advisory lock was not acquired")
			}
			if err := tc.run(ctx, pool, svc, logger); err != nil {
				t.Fatalf("%s while locked: %v", tc.job, err)
			}
			if !strings.Contains(buf.String(), tc.log) {
				t.Fatalf("locked tick did not log skip: %s", buf.String())
			}
			var unlocked bool
			if err := lockConn.QueryRow(ctx,
				`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, tc.lock).Scan(&unlocked); err != nil {
				t.Fatalf("release test advisory lock: %v", err)
			}
			if !unlocked {
				t.Fatal("test advisory lock was not released")
			}
			buf.Reset()
			if err := tc.run(ctx, pool, svc, logger); err != nil {
				t.Fatalf("%s unlocked: %v", tc.job, err)
			}
			if strings.Contains(buf.String(), tc.log) {
				t.Fatalf("unlocked tick unexpectedly skipped: %s", buf.String())
			}
		})
	}
}

func TestInt_RunMigrationOfferTickSkipsWhenAdvisoryLockHeld(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	svc, err := lease.NewRenewalService(pool, pricing.DefaultCatalog(), lease.Config{AppBaseURL: "https://app.ql.example"})
	if err != nil {
		t.Fatalf("lease.NewRenewalService: %v", err)
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock connection: %v", err)
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, migrationOfferJobLockKey).Scan(&locked); err != nil {
		t.Fatalf("acquire test advisory lock: %v", err)
	}
	if !locked {
		t.Fatal("test advisory lock was not acquired")
	}
	if err := runMigrationOfferTick(ctx, pool, svc, logger); err != nil {
		t.Fatalf("runMigrationOfferTick while locked: %v", err)
	}
	if !strings.Contains(buf.String(), "migration.offer skipped") {
		t.Fatalf("locked tick did not log skip: %s", buf.String())
	}
	var unlocked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, migrationOfferJobLockKey).Scan(&unlocked); err != nil {
		t.Fatalf("release test advisory lock: %v", err)
	}
	if !unlocked {
		t.Fatal("test advisory lock was not released")
	}
	buf.Reset()
	if err := runMigrationOfferTick(ctx, pool, svc, logger); err != nil {
		t.Fatalf("runMigrationOfferTick unlocked: %v", err)
	}
	if strings.Contains(buf.String(), "migration.offer skipped") {
		t.Fatalf("unlocked tick unexpectedly skipped: %s", buf.String())
	}
}

func openWorkerTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		pg, err := postgres.Run(ctx, "postgres:16",
			postgres.WithDatabase("compute_lease"),
			postgres.WithUsername("lease"),
			postgres.WithPassword("lease"),
			postgres.BasicWaitStrategies(),
		)
		if err != nil {
			t.Fatalf("start postgres container: %v", err)
		}
		testcontainers.CleanupContainer(t, pg)
		dsn, err = pg.ConnectionString(ctx, "sslmode=disable")
		if err != nil {
			t.Fatalf("postgres connection string: %v", err)
		}
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping postgres: %v", err)
	}
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose.SetDialect: %v", err)
	}
	if err := goose.UpContext(ctx, db, filepath.Join("..", "..", "db", "migrations")); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestInt_RunAuthGCTickPrunesExpiredRowsAndSkipsWhenLocked(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	store := db.NewStore(pool)
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `INSERT INTO request_nonces (agent_id, nonce, seen_at) VALUES
		('ag_gc', 'old-nonce', $1), ('ag_gc', 'fresh-nonce', $2)`, now.Add(-11*time.Minute), now.Add(-5*time.Minute)); err != nil {
		t.Fatalf("seed nonces: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO idempotency (agent_id, key, request_hash, created_at) VALUES
		('ag_gc', 'old-key', '\x01', $1), ('ag_gc', 'fresh-key', '\x02', $2)`,
		now.Add(-25*time.Hour), now.Add(-1*time.Hour)); err != nil {
		t.Fatalf("seed idempotency: %v", err)
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock connection: %v", err)
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, gcJobLockKey).Scan(&locked); err != nil || !locked {
		t.Fatalf("acquire test advisory lock: %v locked=%v", err, locked)
	}
	if err := runGCTick(ctx, pool, store, now, logger); err != nil {
		t.Fatalf("runGCTick while locked: %v", err)
	}
	if !strings.Contains(buf.String(), "auth.gc skipped") {
		t.Fatalf("locked gc tick did not log skip: %s", buf.String())
	}
	var oldKept int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM request_nonces WHERE nonce = 'old-nonce'`).Scan(&oldKept); err != nil || oldKept != 1 {
		t.Fatalf("locked gc deleted old nonce: %d err=%v", oldKept, err)
	}
	var unlocked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, gcJobLockKey).Scan(&unlocked); err != nil || !unlocked {
		t.Fatalf("release test advisory lock: %v unlocked=%v", err, unlocked)
	}
	buf.Reset()
	if err := runGCTick(ctx, pool, store, now, logger); err != nil {
		t.Fatalf("runGCTick unlocked: %v", err)
	}
	var oldNonces, freshNonces, oldIdem, freshIdem int
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM request_nonces WHERE nonce = 'old-nonce'),
		(SELECT count(*) FROM request_nonces WHERE nonce = 'fresh-nonce'),
		(SELECT count(*) FROM idempotency WHERE key = 'old-key'),
		(SELECT count(*) FROM idempotency WHERE key = 'fresh-key')`).Scan(&oldNonces, &freshNonces, &oldIdem, &freshIdem); err != nil {
		t.Fatalf("query gc rows: %v", err)
	}
	if oldNonces != 0 || freshNonces != 1 || oldIdem != 0 || freshIdem != 1 {
		t.Fatalf("gc rows oldNonces=%d freshNonces=%d oldIdem=%d freshIdem=%d, want 0/1/0/1", oldNonces, freshNonces, oldIdem, freshIdem)
	}
	if !strings.Contains(buf.String(), "auth.gc pruned rows") {
		t.Fatalf("gc tick did not log pruned rows: %s", buf.String())
	}
}

func TestInt_RunLedgerVerifyTickHealthyBrokenAndAdvisoryLock(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	region := "cn-verify-" + strings.ReplaceAll(time.Now().UTC().Format("150405.000000000"), ".", "")
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, 'CNY', 'Asia/Shanghai', 'CN', true)`, region); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	for i := 1; i <= 2; i++ {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ledger.Append(ctx, tx, ledger.AppendInput{
			RegionID: region, Kind: "lease.signed", RefID: "ls_verify",
			Body: []byte(`{"i":1}`), CreatedAt: time.Now().UTC(),
		}); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("append ledger: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := runLedgerVerifyTick(ctx, pool, logger); err != nil {
		t.Fatalf("healthy ledger verify tick: %v", err)
	}

	// Advisory-lock skip behaves like the other worker jobs.
	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, ledgerVerifyJobLockKey).Scan(&locked); err != nil || !locked {
		t.Fatalf("acquire test advisory lock: %v locked=%v", err, locked)
	}
	buf.Reset()
	if err := runLedgerVerifyTick(ctx, pool, logger); err != nil {
		t.Fatalf("runLedgerVerifyTick while locked: %v", err)
	}
	if !strings.Contains(buf.String(), "ledger.verify skipped") {
		t.Fatalf("locked ledger verify tick did not log skip: %s", buf.String())
	}
	var unlocked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, ledgerVerifyJobLockKey).Scan(&unlocked); err != nil || !unlocked {
		t.Fatalf("release test advisory lock: %v", err)
	}

	// A forged row in any region produces an ALERT and an error.
	forgedRegion := region + "_forged"
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, 'CNY', 'Asia/Shanghai', 'CN', true)`, forgedRegion); err != nil {
		t.Fatalf("seed forged region: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO ledger_entries (region_id, seq, kind, ref_id, body, prev_hash, hash, created_at)
		VALUES ($1, 1, 'lease.signed', 'ls_forged', '{}'::jsonb, $2, $3, now())`,
		forgedRegion, make([]byte, 32), make([]byte, 32)); err != nil {
		t.Fatalf("insert forged ledger row: %v", err)
	}
	buf.Reset()
	if err := runLedgerVerifyTick(ctx, pool, logger); err == nil {
		t.Fatal("runLedgerVerifyTick accepted a broken chain")
	}
	if !strings.Contains(buf.String(), "ALERT ledger chain verification FAILED") || !strings.Contains(buf.String(), forgedRegion) {
		t.Fatalf("broken chain alert log = %s", buf.String())
	}
}

// TestInt_RunPlanExpireTickSkipsWhenAdvisoryLockHeld pins the worker job
// wiring (B2-06): plan.expire runs under its own advisory lock
// (worker:plan.expire), so a second worker instance skips the tick.
func TestInt_RunPlanExpireTickSkipsWhenAdvisoryLockHeld(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{})
	if err != nil {
		t.Fatalf("billing.NewService: %v", err)
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock connection: %v", err)
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, planExpireJobLockKey).Scan(&locked); err != nil {
		t.Fatalf("acquire test advisory lock: %v", err)
	}
	if !locked {
		t.Fatal("test advisory lock was not acquired")
	}
	if err := runPlanExpireTick(ctx, pool, svc, logger); err != nil {
		t.Fatalf("runPlanExpireTick while locked: %v", err)
	}
	if !strings.Contains(buf.String(), "plan.expire skipped") {
		t.Fatalf("locked tick did not log skip: %s", buf.String())
	}
	var unlocked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, planExpireJobLockKey).Scan(&unlocked); err != nil {
		t.Fatalf("release test advisory lock: %v", err)
	}
	if !unlocked {
		t.Fatal("test advisory lock was not released")
	}
	buf.Reset()
	if err := runPlanExpireTick(ctx, pool, svc, logger); err != nil {
		t.Fatalf("runPlanExpireTick unlocked: %v", err)
	}
	if strings.Contains(buf.String(), "plan.expire skipped") {
		t.Fatalf("unlocked tick unexpectedly skipped: %s", buf.String())
	}
}

// TestInt_RunPlanGuaranteeTickSkipsWhenAdvisoryLockHeld pins the worker job
// wiring (B2-07/B2-08): plan.guarantee runs under its own advisory lock
// (worker:plan.guarantee), so a second worker instance skips the tick —
// the twin of the plan.expire test above.
func TestInt_RunPlanGuaranteeTickSkipsWhenAdvisoryLockHeld(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	svc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{})
	if err != nil {
		t.Fatalf("billing.NewService: %v", err)
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock connection: %v", err)
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, planGuaranteeJobLockKey).Scan(&locked); err != nil {
		t.Fatalf("acquire test advisory lock: %v", err)
	}
	if !locked {
		t.Fatal("test advisory lock was not acquired")
	}
	if err := runPlanGuaranteeTick(ctx, pool, svc, logger); err != nil {
		t.Fatalf("runPlanGuaranteeTick while locked: %v", err)
	}
	if !strings.Contains(buf.String(), "plan.guarantee skipped") {
		t.Fatalf("locked tick did not log skip: %s", buf.String())
	}
	var unlocked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, planGuaranteeJobLockKey).Scan(&unlocked); err != nil {
		t.Fatalf("release test advisory lock: %v", err)
	}
	if !unlocked {
		t.Fatal("test advisory lock was not released")
	}
	buf.Reset()
	if err := runPlanGuaranteeTick(ctx, pool, svc, logger); err != nil {
		t.Fatalf("runPlanGuaranteeTick unlocked: %v", err)
	}
	if strings.Contains(buf.String(), "plan.guarantee skipped") {
		t.Fatalf("unlocked tick unexpectedly skipped: %s", buf.String())
	}
}

func TestInt_RunPerfHealthTickSkipsWhenAdvisoryLockHeld(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	lockConn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire lock connection: %v", err)
	}
	defer lockConn.Release()
	var locked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, perfHealthJobLockKey).Scan(&locked); err != nil {
		t.Fatalf("acquire test advisory lock: %v", err)
	}
	if !locked {
		t.Fatal("test advisory lock was not acquired")
	}
	if err := runPerfHealthTick(ctx, pool, "", time.Now().UTC(), logger); err != nil {
		t.Fatalf("runPerfHealthTick while locked: %v", err)
	}
	if !strings.Contains(buf.String(), "perf.health skipped") {
		t.Fatalf("locked tick did not log skip: %s", buf.String())
	}
	var unlocked bool
	if err := lockConn.QueryRow(ctx,
		`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, perfHealthJobLockKey).Scan(&unlocked); err != nil {
		t.Fatalf("release test advisory lock: %v", err)
	}
	if !unlocked {
		t.Fatal("test advisory lock was not released")
	}
	buf.Reset()
	if err := runPerfHealthTick(ctx, pool, "", time.Now().UTC(), logger); err != nil {
		t.Fatalf("runPerfHealthTick unlocked: %v", err)
	}
	if strings.Contains(buf.String(), "perf.health skipped") {
		t.Fatalf("unlocked tick unexpectedly skipped: %s", buf.String())
	}
}
