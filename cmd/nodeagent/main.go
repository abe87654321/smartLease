// Command nodeagent runs the node-agent control-channel loop. NODE_MODE=fake
// (default, tests/development) heartbeats over mTLS, receives its lease
// assignment and reports a passing healthcheck. NODE_MODE=real (audit H3)
// additionally assembles the real data plane: HTTP runtime supervisor, per-lease
// TLS gateway with key hashes/throttle/usage sink back to the control channel,
// and the frpc tunnel supervisor/config process.
//
// `nodeagent claim-code` runs none of that: it asks the control plane for a
// one-time code with this node's certificate, prints it and exits. The node's
// owner passes the code to POST /v1/lessors/nodes/{node_id}/claim.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/nodeagent/supervisor"
	"github.com/ql/compute-lease/nodeagent/tunnel"
)

const (
	defaultHeartbeatInterval = 5 * time.Second
	defaultRuntime           = "dev-cpu"
	defaultMode              = "fake"
	defaultGatewayAddr       = "127.0.0.1:0"
	defaultGatewayUpstream   = "http://127.0.0.1:9"
	defaultNodeID            = "nodeagent"
	defaultTunnelPort        = 7000
	claimCodeTimeout         = 30 * time.Second
)

// Config configures the node agent process.
type Config struct {
	APIURL            string
	CertFile          string
	KeyFile           string
	CAFile            string
	ServerName        string
	HeartbeatInterval time.Duration
	Runtime           string
	VLLMImage         string
	DockerBinary      string
	// Mode is "fake" (control-channel fake node + supervisor) or "real"
	// (also gateway, tunnel and usage sink wiring; audit H3).
	Mode               string
	NodeID             string
	GatewayAddr        string
	GatewayUpstreamURL string
	EndpointDomain     string
	LeaseCertDir       string
	TunnelConfigPath   string
	TunnelTokenFile    string
	TunnelServerAddr   string
	TunnelServerPort   int
	TunnelTrustedCA    string
	TunnelUseSystemCA  bool
	TunnelServerName   string
	// TunnelCredentialBroker enables the audit-M4 per-node frpc credential
	// broker mode: no shared frps token file, mTLS node certificate on the
	// frpc link, and the broker-issued credential carried in frpc metadata.
	TunnelCredentialBroker bool
	TunnelClientCertFile   string
	TunnelClientKeyFile    string
	FRPCBinary             string
	// HealthPollInterval and HealthPollTimeout bound the post-start
	// healthcheck poll on every deploy (v1.2 B0-07 fix round 3, N2): a cold
	// container can take minutes to load weights before /health answers, so
	// a single probe would fail the deploy and destroy the deployment
	// state. Zero values select the defaults (1s poll / 5m timeout) in
	// runRealNode.
	HealthPollInterval time.Duration
	HealthPollTimeout  time.Duration
	Now                func() time.Time
	Logger             *slog.Logger
	// tunnelLauncher overrides the frpc process launcher in tests.
	tunnelLauncher tunnel.Launcher
}

func main() {
	logger := redact.NewLogger(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})
	if err := run(logger, os.Args[1:], os.Stdout); err != nil {
		logger.Error("nodeagent exited", "error", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger, args []string, stdout io.Writer) error {
	claimCode := len(args) == 1 && args[0] == "claim-code"
	if len(args) > 0 && !claimCode {
		return errors.New("usage: nodeagent [claim-code]")
	}
	cfg, err := configFromEnv()
	if err != nil {
		return err
	}
	cfg.Logger = logger
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if claimCode {
		return printClaimCode(ctx, cfg, stdout)
	}
	return runNode(ctx, cfg)
}

// printClaimCode requests this node's one-time claim code and prints it for
// the operator. It goes to stdout only, never through the logger.
func printClaimCode(ctx context.Context, cfg Config, stdout io.Writer) error {
	control, err := newControlClient(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, claimCodeTimeout)
	defer cancel()
	res, err := control.RequestClaimCode(ctx)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "node_id:    %s\nclaim_code: %s\nexpires_at: %s\n",
		res.NodeID, res.ClaimCode, res.ExpiresAt.Format(time.RFC3339))
	return err
}

// newControlClient builds the mTLS control-channel client from the node
// certificate settings.
func newControlClient(cfg Config) (*nodes.FakeNode, error) {
	tlsCfg, err := nodes.LoadClientTLSConfig(cfg.CertFile, cfg.KeyFile, cfg.CAFile, cfg.ServerName)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return nodes.NewFakeNode(nodes.FakeNodeConfig{
		BaseURL: cfg.APIURL,
		Client:  client,
		OnRetry: func(err error, backoff time.Duration) {
			logger.Warn("nodeagent control-plane error; retrying", "error", err, "backoff", backoff.String())
		},
	})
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
	// B0-07 fix round 3 (N2): optional post-start healthcheck polling budget
	// for real-mode deploys. Unset keeps the real nodeagent defaults (1s
	// interval / 5m timeout); a provided value must be a positive duration.
	var healthPollInterval, healthPollTimeout time.Duration
	if raw := strings.TrimSpace(os.Getenv("NODE_HEALTH_POLL_INTERVAL")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return Config{}, errors.New("NODE_HEALTH_POLL_INTERVAL must be a positive duration")
		}
		healthPollInterval = d
	}
	if raw := strings.TrimSpace(os.Getenv("NODE_HEALTH_POLL_TIMEOUT")); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return Config{}, errors.New("NODE_HEALTH_POLL_TIMEOUT must be a positive duration")
		}
		healthPollTimeout = d
	}
	runtimeName := strings.TrimSpace(os.Getenv("NODE_RUNTIME"))
	if runtimeName == "" {
		runtimeName = defaultRuntime
	}
	switch runtimeName {
	case "dev-cpu", "docker":
	default:
		return Config{}, errors.New("NODE_RUNTIME must be dev-cpu or docker")
	}
	dockerBinary := strings.TrimSpace(os.Getenv("NODE_DOCKER_BIN"))
	if dockerBinary == "" {
		dockerBinary = "docker"
	}
	vllmImage := strings.TrimSpace(os.Getenv("NODE_VLLM_IMAGE"))
	if runtimeName == "docker" && vllmImage == "" {
		return Config{}, errors.New("NODE_VLLM_IMAGE is required when NODE_RUNTIME=docker")
	}
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("NODE_MODE")))
	if mode == "" {
		mode = defaultMode
	}
	if mode != "fake" && mode != "real" {
		return Config{}, errors.New("NODE_MODE must be fake or real")
	}
	credentialBroker := false
	if raw := strings.TrimSpace(os.Getenv("NODE_TUNNEL_CREDENTIAL_BROKER")); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return Config{}, errors.New("NODE_TUNNEL_CREDENTIAL_BROKER must be true or false")
		}
		credentialBroker = v
	}
	cfg := Config{
		APIURL:                 apiURL,
		CertFile:               certFile,
		KeyFile:                keyFile,
		CAFile:                 caFile,
		ServerName:             strings.TrimSpace(os.Getenv("NODE_SERVER_NAME")),
		HeartbeatInterval:      interval,
		HealthPollInterval:     healthPollInterval,
		HealthPollTimeout:      healthPollTimeout,
		Runtime:                runtimeName,
		VLLMImage:              vllmImage,
		DockerBinary:           dockerBinary,
		Mode:                   mode,
		NodeID:                 strings.TrimSpace(os.Getenv("NODE_ID")),
		GatewayAddr:            strings.TrimSpace(os.Getenv("NODE_GATEWAY_ADDR")),
		GatewayUpstreamURL:     strings.TrimSpace(os.Getenv("NODE_GATEWAY_UPSTREAM_URL")),
		EndpointDomain:         strings.TrimSpace(os.Getenv("NODE_ENDPOINT_DOMAIN")),
		LeaseCertDir:           strings.TrimSpace(os.Getenv("NODE_LEASE_CERT_DIR")),
		TunnelConfigPath:       strings.TrimSpace(os.Getenv("NODE_TUNNEL_CONFIG")),
		TunnelTokenFile:        strings.TrimSpace(os.Getenv("NODE_TUNNEL_TOKEN_FILE")),
		TunnelServerAddr:       strings.TrimSpace(os.Getenv("NODE_TUNNEL_SERVER_ADDR")),
		TunnelTrustedCA:        strings.TrimSpace(os.Getenv("NODE_TUNNEL_CA_FILE")),
		TunnelServerName:       strings.TrimSpace(os.Getenv("NODE_TUNNEL_SERVER_NAME")),
		TunnelCredentialBroker: credentialBroker,
		TunnelClientCertFile:   strings.TrimSpace(os.Getenv("NODE_TUNNEL_CLIENT_CERT_FILE")),
		TunnelClientKeyFile:    strings.TrimSpace(os.Getenv("NODE_TUNNEL_CLIENT_KEY_FILE")),
		FRPCBinary:             strings.TrimSpace(os.Getenv("NODE_FRPC_BIN")),
		Now:                    time.Now,
		Logger:                 slog.Default(),
	}
	if cfg.NodeID == "" {
		cfg.NodeID = defaultNodeID
	}
	if cfg.GatewayAddr == "" {
		cfg.GatewayAddr = defaultGatewayAddr
	}
	if cfg.GatewayUpstreamURL == "" {
		cfg.GatewayUpstreamURL = defaultGatewayUpstream
	}
	if cfg.EndpointDomain == "" {
		cfg.EndpointDomain = tunnel.DefaultEndpointDomain
	}
	if cfg.FRPCBinary == "" {
		cfg.FRPCBinary = tunnel.DefaultFRPCBinary
	}
	if cfg.Mode == "real" {
		if cfg.LeaseCertDir == "" {
			return Config{}, errors.New("NODE_LEASE_CERT_DIR is required when NODE_MODE=real")
		}
		if !filepath.IsAbs(cfg.LeaseCertDir) {
			return Config{}, errors.New("NODE_LEASE_CERT_DIR must be an absolute path")
		}
		if cfg.TunnelConfigPath == "" {
			return Config{}, errors.New("NODE_TUNNEL_CONFIG is required when NODE_MODE=real")
		}
		if !filepath.IsAbs(cfg.TunnelConfigPath) {
			return Config{}, errors.New("NODE_TUNNEL_CONFIG must be an absolute path")
		}
		if cfg.TunnelCredentialBroker {
			if cfg.TunnelTokenFile != "" {
				return Config{}, errors.New("NODE_TUNNEL_TOKEN_FILE must not be set when NODE_TUNNEL_CREDENTIAL_BROKER=true")
			}
			if cfg.TunnelClientCertFile == "" {
				cfg.TunnelClientCertFile = cfg.CertFile
			}
			if cfg.TunnelClientKeyFile == "" {
				cfg.TunnelClientKeyFile = cfg.KeyFile
			}
			if !filepath.IsAbs(cfg.TunnelClientCertFile) || !filepath.IsAbs(cfg.TunnelClientKeyFile) {
				return Config{}, errors.New("NODE_TUNNEL_CLIENT_CERT_FILE and NODE_TUNNEL_CLIENT_KEY_FILE (or NODE_CERT_FILE/NODE_KEY_FILE) must be absolute paths in broker mode")
			}
		} else {
			if cfg.TunnelTokenFile == "" {
				return Config{}, errors.New("NODE_TUNNEL_TOKEN_FILE is required when NODE_MODE=real and NODE_TUNNEL_CREDENTIAL_BROKER is not enabled")
			}
			if !filepath.IsAbs(cfg.TunnelTokenFile) {
				return Config{}, errors.New("NODE_TUNNEL_TOKEN_FILE must be an absolute path")
			}
			if cfg.TunnelClientCertFile != "" || cfg.TunnelClientKeyFile != "" {
				return Config{}, errors.New("NODE_TUNNEL_CLIENT_CERT_FILE/NODE_TUNNEL_CLIENT_KEY_FILE require NODE_TUNNEL_CREDENTIAL_BROKER=true")
			}
		}
		if cfg.TunnelServerAddr == "" {
			return Config{}, errors.New("NODE_TUNNEL_SERVER_ADDR is required when NODE_MODE=real")
		}
		portRaw := strings.TrimSpace(os.Getenv("NODE_TUNNEL_SERVER_PORT"))
		port := defaultTunnelPort
		if portRaw != "" {
			parsed, err := strconv.Atoi(portRaw)
			if err != nil || parsed < 1 || parsed > 65535 {
				return Config{}, errors.New("NODE_TUNNEL_SERVER_PORT must be between 1 and 65535")
			}
			port = parsed
		}
		cfg.TunnelServerPort = port
		if cfg.TunnelTrustedCA == "" {
			raw := strings.ToLower(strings.TrimSpace(os.Getenv("NODE_TUNNEL_USE_SYSTEM_CA")))
			if raw != "" {
				v, err := strconv.ParseBool(raw)
				if err != nil {
					return Config{}, errors.New("NODE_TUNNEL_USE_SYSTEM_CA must be true or false")
				}
				cfg.TunnelUseSystemCA = v
			}
		}
		if cfg.TunnelTrustedCA == "" && !cfg.TunnelUseSystemCA {
			return Config{}, errors.New("NODE_TUNNEL_CA_FILE or NODE_TUNNEL_USE_SYSTEM_CA=true is required when NODE_MODE=real")
		}
		if _, err := tunnel.LeaseDomain("ls_check", "cn-gd", cfg.EndpointDomain); err != nil {
			return Config{}, errors.New("NODE_ENDPOINT_DOMAIN is invalid")
		}
	}
	return cfg, nil
}

type stageReporter struct {
	fake   *nodes.FakeNode
	logger *slog.Logger
}

func (r stageReporter) ReportStage(ctx context.Context, leaseID string, stage supervisor.Stage) error {
	if r.logger != nil {
		r.logger.Info("nodeagent deploy.stage", "lease_id", leaseID, "stage", string(stage))
	}
	return r.fake.ReportDeployStage(ctx, leaseID, string(stage))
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
	if cfg.Mode == "" {
		cfg.Mode = defaultMode
	}
	if cfg.NodeID == "" {
		cfg.NodeID = defaultNodeID
	}
	if cfg.GatewayAddr == "" {
		cfg.GatewayAddr = defaultGatewayAddr
	}
	if cfg.GatewayUpstreamURL == "" {
		cfg.GatewayUpstreamURL = defaultGatewayUpstream
	}
	if cfg.EndpointDomain == "" {
		cfg.EndpointDomain = tunnel.DefaultEndpointDomain
	}
	if cfg.FRPCBinary == "" {
		cfg.FRPCBinary = tunnel.DefaultFRPCBinary
	}
	fake, err := newControlClient(cfg)
	if err != nil {
		return err
	}
	runtimeName := cfg.Runtime
	if runtimeName == "" {
		runtimeName = defaultRuntime
	}
	rt, err := newRuntime(cfg, runtimeName)
	if err != nil {
		return err
	}
	if cfg.Mode == "real" {
		return runRealNode(ctx, cfg, fake, rt)
	}
	cfg.Logger.Warn("nodeagent running in development fake mode: gateway, tunnel and usage sink are NOT wired; set NODE_MODE=real for the data plane")
	sup, err := supervisor.New(rt, stageReporter{fake: fake, logger: cfg.Logger})
	if err != nil {
		return err
	}
	fake.SetDeployer(func(ctx context.Context, a nodes.Assignment) error {
		_, err := sup.Deploy(ctx, supervisor.Spec{
			LeaseID: a.LeaseID, ContractID: a.ContractID, ContractHash: a.ContractHash,
			NodeID: a.NodeID, Region: a.Region, RecipeID: a.RecipeID, Model: a.Model,
			Quant: a.Quant, Engine: a.Engine, CtxIn: a.CtxIn, CtxOut: a.CtxOut,
		})
		return err
	})
	cfg.Logger.Info("nodeagent started",
		"mode", cfg.Mode,
		"api_url", cfg.APIURL,
		"heartbeat_interval", cfg.HeartbeatInterval.String(),
		"runtime", runtimeName)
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
