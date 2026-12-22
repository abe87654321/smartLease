// Command frps-plugin is the frps HTTP server plugin (audit M4): it verifies
// per-node frpc credentials and authorizes only the customDomains assigned to
// that node's live leases / pool deployments. Run it beside frps (default
// loopback 127.0.0.1:9001) and point frps.toml at it with [[httpPlugins]].
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/frpsauth"
	"github.com/ql/compute-lease/internal/redact"
)

type config struct {
	ListenAddr     string
	DatabaseURL    string
	EndpointDomain string
}

func main() {
	logger := redact.NewLogger(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	if err := run(logger); err != nil {
		logger.Error("frps-plugin exited", "error", err)
		os.Exit(1)
	}
}

func configFromEnv() (config, error) {
	listen := strings.TrimSpace(os.Getenv("FRPS_PLUGIN_ADDR"))
	if listen == "" {
		listen = "127.0.0.1:9001"
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return config{}, errors.New("FRPS_PLUGIN_ADDR must be host:port")
	}
	if host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return config{}, errors.New("FRPS_PLUGIN_ADDR must bind loopback (frps runs on the same host)")
	}
	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dsn == "" {
		return config{}, errors.New("DATABASE_URL is required")
	}
	domain := strings.TrimSpace(os.Getenv("ENDPOINT_DOMAIN"))
	if domain == "" {
		domain = "ep.ql.example"
	}
	return config{ListenAddr: listen, DatabaseURL: dsn, EndpointDomain: domain}, nil
}

func run(logger *slog.Logger) error {
	cfg, err := configFromEnv()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	poolCfg, err := pgxpool.ParseConfig(cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("parse database config: %w", err)
	}
	poolCfg.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeCacheDescribe
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("ping database: %w", err)
	}
	dir, err := frpsauth.NewDBDirectory(pool)
	if err != nil {
		return err
	}
	plugin, err := frpsauth.NewPlugin(frpsauth.Config{
		EndpointDomain: cfg.EndpointDomain, Directory: dir, Logger: logger,
	})
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("POST /handler", plugin)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	errCh := make(chan error, 1)
	go func() {
		logger.Info("frps auth plugin listening", "addr", ln.Addr().String(), "endpoint_domain", cfg.EndpointDomain)
		errCh <- srv.Serve(ln)
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
