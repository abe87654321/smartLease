// Command worker runs background jobs against PostgreSQL with advisory locks
// (IMPLEMENTATION.md §4.2). Currently it runs billing.hourly.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/redact"
)

const (
	defaultBillingInterval = 5 * time.Minute
	billingJobLockKey      = "worker:billing.hourly"
)

// Config configures the worker process.
type Config struct {
	DatabaseURL string
	Interval    time.Duration
	Now         func() time.Time
	Logger      *slog.Logger
}

func main() {
	logger := redact.NewLogger(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	if err := run(logger); err != nil {
		logger.Error("worker exited", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := configFromEnv()
	if err != nil {
		return err
	}
	cfg.Logger = logger
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runLoop(ctx, cfg)
}

func configFromEnv() (Config, error) {
	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dsn == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}
	interval := defaultBillingInterval
	if raw := strings.TrimSpace(os.Getenv("BILLING_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return Config{}, errors.New("BILLING_INTERVAL must be a positive duration")
		}
		interval = d
	}
	return Config{
		DatabaseURL: dsn,
		Interval:    interval,
		Now:         time.Now,
		Logger:      slog.Default(),
	}, nil
}

func runLoop(ctx context.Context, cfg Config) error {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Interval <= 0 {
		cfg.Interval = defaultBillingInterval
	}
	poolCfg, err := pgxpool.ParseConfig(cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("parse database config: %w", err)
	}
	// Describe statements before executing so jsonb parameters are encoded as
	// raw JSON (matches cmd/api).
	poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("ping database: %w", err)
	}
	catalog, err := pricing.NewDefaultCatalog()
	if err != nil {
		return fmt.Errorf("catalog seed: %w", err)
	}
	svc, err := billing.NewService(pool, catalog, billing.Config{Now: cfg.Now})
	if err != nil {
		return err
	}

	cfg.Logger.Info("worker started", "job", "billing.hourly", "interval", cfg.Interval.String())
	if err := runBillingTick(ctx, pool, svc, cfg.Logger); err != nil && ctx.Err() == nil {
		cfg.Logger.Error("billing.hourly failed", "error", err)
	}
	ticker := time.NewTicker(cfg.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := runBillingTick(ctx, pool, svc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("billing.hourly failed", "error", err)
			}
		}
	}
}

// runBillingTick runs one billing.hourly pass while holding a session-level
// advisory lock so at most one worker instance processes the job at a time.
func runBillingTick(ctx context.Context, pool *pgxpool.Pool, svc *billing.Service, logger *slog.Logger) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire worker connection: %w", err)
	}
	defer conn.Release()

	var locked bool
	if err := conn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, billingJobLockKey).Scan(&locked); err != nil {
		return fmt.Errorf("acquire billing.hourly advisory lock: %w", err)
	}
	if !locked {
		logger.Debug("billing.hourly skipped: another worker holds the lock")
		return nil
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(unlockCtx,
			`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, billingJobLockKey); err != nil {
			logger.Warn("billing.hourly advisory unlock failed", "error", err)
		}
	}()

	results, err := svc.RunHourly(ctx)
	if err != nil {
		return err
	}
	for _, res := range results {
		logger.Info("billing.hourly settled lease",
			"lease_id", res.LeaseID,
			"hold_id", res.HoldID,
			"charged_hours", res.ChargedHours,
			"charged", res.Charged.String(),
			"captured", res.Captured.String(),
			"released", res.Released.String(),
			"period_closed", res.PeriodClosed)
	}
	return nil
}
