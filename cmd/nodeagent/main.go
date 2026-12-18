// Command nodeagent runs the node-agent control-channel loop. In A1-11 this
// is the fake node used for tests/development: it heartbeats over mTLS,
// receives its lease assignment and reports a passing healthcheck.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/redact"
)

const defaultHeartbeatInterval = 5 * time.Second

// Config configures the node agent process.
type Config struct {
	APIURL            string
	CertFile          string
	KeyFile           string
	CAFile            string
	ServerName        string
	HeartbeatInterval time.Duration
	Now               func() time.Time
	Logger            *slog.Logger
}

func main() {
	logger := redact.NewLogger(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	if err := run(logger); err != nil {
		logger.Error("nodeagent exited", "error", err)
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
	return runNode(ctx, cfg)
}

func configFromEnv() (Config, error) {
	apiURL := strings.TrimSpace(os.Getenv("NODE_API_URL"))
	if apiURL == "" {
		return Config{}, errors.New("NODE_API_URL is required")
	}
	u, err := url.Parse(apiURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return Config{}, errors.New("NODE_API_URL must be an absolute https URL")
	}
	certFile := strings.TrimSpace(os.Getenv("NODE_CERT_FILE"))
	keyFile := strings.TrimSpace(os.Getenv("NODE_KEY_FILE"))
	caFile := strings.TrimSpace(os.Getenv("NODE_CA_FILE"))
	if certFile == "" || keyFile == "" || caFile == "" {
		return Config{}, errors.New("NODE_CERT_FILE, NODE_KEY_FILE and NODE_CA_FILE are required")
	}
	interval := defaultHeartbeatInterval
	if raw := strings.TrimSpace(os.Getenv("NODE_HEARTBEAT_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return Config{}, errors.New("NODE_HEARTBEAT_INTERVAL must be a positive duration")
		}
		interval = d
	}
	return Config{
		APIURL:            apiURL,
		CertFile:          certFile,
		KeyFile:           keyFile,
		CAFile:            caFile,
		ServerName:        strings.TrimSpace(os.Getenv("NODE_SERVER_NAME")),
		HeartbeatInterval: interval,
		Now:               time.Now,
		Logger:            slog.Default(),
	}, nil
}

func runNode(ctx context.Context, cfg Config) error {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = defaultHeartbeatInterval
	}
	tlsCfg, err := nodes.LoadClientTLSConfig(cfg.CertFile, cfg.KeyFile, cfg.CAFile, cfg.ServerName)
	if err != nil {
		return err
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	fake, err := nodes.NewFakeNode(nodes.FakeNodeConfig{BaseURL: cfg.APIURL, Client: client})
	if err != nil {
		return err
	}
	cfg.Logger.Info("nodeagent started",
		"api_url", cfg.APIURL,
		"heartbeat_interval", cfg.HeartbeatInterval.String())
	return fake.Run(ctx, cfg.HeartbeatInterval, func(step nodes.FakeNodeStep) error {
		leaseID, leaseState := "", ""
		if step.State.Assignment != nil {
			leaseID = step.State.Assignment.LeaseID
			leaseState = step.State.Assignment.State
		}
		cfg.Logger.Info("nodeagent heartbeat",
			"node_id", step.State.NodeID,
			"status", step.State.Status,
			"lease_id", leaseID,
			"lease_state", leaseState,
			"reported_healthcheck", step.ReportedHealthcheck)
		return nil
	})
}
