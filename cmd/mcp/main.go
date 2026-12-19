// Command mcp is the Compute Lease MCP server (stdio + streamable HTTP).
// It is a thin wrapper over the same internal/butler client and credential
// store as cmd/butler and exposes DESIGN.md §10.2 tools/resources with no
// approval tool.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ql/compute-lease/internal/butler"
	"github.com/ql/compute-lease/internal/mcp"
	"github.com/ql/compute-lease/internal/redact"
)

const version = "0.1.0"

type config struct {
	Transport string
	Addr      string
	APIURL    string
}

func normalizeTransport(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "stdio":
		return "stdio"
	case "http", "streamable-http", "streamable_http":
		return "http"
	default:
		return ""
	}
}

func parseConfig(args []string, getenv func(string) string) (config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	defaultTransport := strings.TrimSpace(getenv("MCP_TRANSPORT"))
	if defaultTransport == "" {
		defaultTransport = "stdio"
	}
	defaultAddr := strings.TrimSpace(getenv("MCP_HTTP_ADDR"))
	if defaultAddr == "" {
		defaultAddr = strings.TrimSpace(getenv("MCP_ADDR"))
	}
	if defaultAddr == "" {
		defaultAddr = "127.0.0.1:8765"
	}
	defaultAPI := strings.TrimSpace(getenv("BUTLER_API_URL"))
	if defaultAPI == "" {
		defaultAPI = strings.TrimSpace(getenv("MCP_API_URL"))
	}
	if defaultAPI == "" {
		defaultAPI = "http://localhost:8080"
	}

	fs := flag.NewFlagSet("compute-lease-mcp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	transportFlag := fs.String("transport", "", "MCP transport: stdio or http")
	addrFlag := fs.String("addr", "", "HTTP listen address (loopback only)")
	apiFlag := fs.String("api", "", "control-plane API base URL")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if fs.NArg() > 0 {
		return config{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	rawTransport := defaultTransport
	if set["transport"] {
		rawTransport = *transportFlag
	}
	cfg := config{Transport: normalizeTransport(rawTransport), Addr: defaultAddr, APIURL: defaultAPI}
	if cfg.Transport == "" {
		return config{}, fmt.Errorf("invalid MCP transport %q (want stdio or http)", rawTransport)
	}
	if set["addr"] {
		cfg.Addr = *addrFlag
	}
	if set["api"] {
		cfg.APIURL = *apiFlag
	}
	cfg.Addr = strings.TrimSpace(cfg.Addr)
	cfg.APIURL = strings.TrimRight(strings.TrimSpace(cfg.APIURL), "/")
	if cfg.APIURL == "" {
		return config{}, errors.New("API URL is required")
	}
	if cfg.Transport == "http" {
		if err := mcp.ValidateLoopbackAddr(cfg.Addr); err != nil {
			return config{}, err
		}
	}
	return cfg, nil
}

func run(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) error {
	cfg, err := parseConfig(args, getenv)
	if err != nil {
		return err
	}
	logger := redact.NewLogger(stderr, &slog.HandlerOptions{Level: slog.LevelInfo})
	store, err := butler.OpenSecretStore(getenv)
	if err != nil {
		return fmt.Errorf("open credentials: %w", err)
	}
	lockPath := ""
	if loc, ok := store.(interface{ LockPath() string }); ok {
		lockPath = loc.LockPath()
	}
	client, err := butler.NewClient(cfg.APIURL, store, &http.Client{Timeout: 30 * time.Second},
		time.Now, time.Sleep, 0, lockPath)
	if err != nil {
		return err
	}
	opts := mcp.Options{Version: version, Logger: logger}
	if cfg.Transport == "http" {
		// Audit M7: loopback HTTP requires a random bearer token generated on
		// first run next to the credentials; never log the token itself.
		token, err := butler.LoadOrCreateConfigToken(getenv, "mcp-http-token")
		if err != nil {
			return fmt.Errorf("load MCP HTTP auth token: %w", err)
		}
		opts.AuthToken = token
	}
	srv, err := mcp.New(client, opts)
	if err != nil {
		return err
	}
	switch cfg.Transport {
	case "stdio":
		logger.Info("mcp stdio server starting", "version", version)
		return srv.ServeStdio(ctx)
	case "http":
		logger.Info("mcp http server starting (bearer token required; token stored in config dir file mcp-http-token)", "version", version, "addr", cfg.Addr)
		return srv.ServeHTTP(ctx, cfg.Addr)
	default:
		return fmt.Errorf("unsupported MCP transport %q", cfg.Transport)
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "mcp: %v\n", err)
		os.Exit(1)
	}
}
