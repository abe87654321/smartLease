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

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/pricing"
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
