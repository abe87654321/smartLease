package main

import (
	"bytes"
	"context"
	"database/sql"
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
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/sla"
)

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

func TestInt_RunWebhookTickSkipsWhenAdvisoryLockHeld(t *testing.T) {
	ctx := context.Background()
	pool := openWorkerTestPool(t)
	svc, err := events.NewWebhookService(db.NewStore(pool), events.WebhookConfig{})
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
