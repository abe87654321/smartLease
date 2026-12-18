package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/redact"
)

func main() {
	logger := redact.NewLogger(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	if err := run(logger); err != nil {
		logger.Error("server exited", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := configFromEnv()
	if err != nil {
		return err
	}
	cfg.Logger = logger
	if cfg.DevFakePayments {
		logger.Warn("DEV_FAKE_PAYMENTS is enabled: using the dev-only Fake payment rail; never enable this in production")
	}

	dsn := os.Getenv("DATABASE_URL")
	if strings.TrimSpace(dsn) == "" {
		return errors.New("DATABASE_URL is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	poolCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return fmt.Errorf("parse database config: %w", err)
	}
	// Describe statements before executing so parameter OIDs are known to pgx
	// (notably []byte values bound to jsonb columns are encoded as raw JSON,
	// not bytea hex) without relying on server-side prepared statements.
	poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("ping database: %w", err)
	}
	handler, err := NewHandler(pool, cfg)
	if err != nil {
		return err
	}
	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	errCh := make(chan error, 1)
	go func() {
		logger.Info("api listening", "addr", addr)
		errCh <- srv.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func configFromEnv() (Config, error) {
	appBase := strings.TrimSpace(os.Getenv("APP_BASE_URL"))
	if appBase == "" {
		appBase = "https://app.ql.example"
	}
	u, err := url.Parse(appBase)
	if err != nil || u.Host == "" {
		return Config{}, errors.New("APP_BASE_URL must be an absolute URL")
	}
	secret := []byte(os.Getenv("SESSION_SECRET"))
	if len(secret) < 32 {
		return Config{}, errors.New("SESSION_SECRET must be set to at least 32 bytes")
	}
	cfg := Config{
		AppBaseURL:    appBase,
		SessionSecret: secret,
		SecureCookies: strings.ToLower(strings.TrimSpace(os.Getenv("SECURE_COOKIES"))) != "false",
	}
	if rpid := strings.TrimSpace(os.Getenv("WEBAUTHN_RPID")); rpid != "" {
		cfg.RPID = rpid
	}
	if origins := strings.TrimSpace(os.Getenv("WEBAUTHN_ORIGINS")); origins != "" {
		for _, o := range strings.Split(origins, ",") {
			if o = strings.TrimSpace(o); o != "" {
				cfg.RPOrigins = append(cfg.RPOrigins, o)
			}
		}
	}
	if raw := strings.TrimSpace(os.Getenv("DEV_FAKE_PAYMENTS")); raw != "" {
		enabled, err := strconv.ParseBool(raw)
		if err != nil {
			return Config{}, errors.New("DEV_FAKE_PAYMENTS must be true or false")
		}
		cfg.DevFakePayments = enabled
	}
	if keyFile := strings.TrimSpace(os.Getenv("PLATFORM_SIGNING_KEY_FILE")); keyFile != "" {
		signer, err := contract.NewFileSigner(keyFile)
		if err != nil {
			return Config{}, fmt.Errorf("PLATFORM_SIGNING_KEY_FILE: %w", err)
		}
		cfg.PlatformSigner = signer
	}
	if raw := strings.TrimSpace(os.Getenv("DEV_EPHEMERAL_PLATFORM_SIGNER")); raw != "" {
		enabled, err := strconv.ParseBool(raw)
		if err != nil {
			return Config{}, errors.New("DEV_EPHEMERAL_PLATFORM_SIGNER must be true or false")
		}
		cfg.DevEphemeralPlatformSigner = enabled
	}
	return cfg, nil
}
