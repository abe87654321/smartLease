package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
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
	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/secretenc"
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
	if cfg.WebhookSecretEncrypter != nil {
		logger.Warn("DEV-only local webhook secret key-file provider is enabled; configure a KMS provider before production")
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
	errCh := make(chan error, 2)
	go func() {
		logger.Info("api listening", "addr", addr)
		errCh <- srv.ListenAndServe()
	}()
	var nodeSrv *http.Server
	if cfg.NodeControlAddr != "" {
		if cfg.NodeControlTLSConfig == nil {
			return errors.New("node control channel requires NODE_CONTROL_TLS_CERT_FILE, NODE_CONTROL_TLS_KEY_FILE and NODE_CONTROL_CLIENT_CA_FILE")
		}
		pricingCatalog, err := pricing.NewDefaultCatalog()
		if err != nil {
			return err
		}
		nodeSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{
			Now:                    cfg.Now,
			RecipeResolver:         pricingRecipeResolver{cat: pricingCatalog},
			SettleProvisioningFail: settleProvisioningFail(pricingCatalog),
		})
		if err != nil {
			return err
		}
		nodeHandler, err := nodes.NewControlHandler(nodeSvc)
		if err != nil {
			return err
		}
		nodeSrv = &http.Server{
			Addr:              cfg.NodeControlAddr,
			Handler:           nodeHandler,
			TLSConfig:         cfg.NodeControlTLSConfig,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       35 * time.Second,
			WriteTimeout:      45 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    1 << 20,
		}
		go func() {
			ln, err := net.Listen("tcp", cfg.NodeControlAddr)
			if err != nil {
				errCh <- err
				return
			}
			logger.Info("node control channel listening (mTLS)", "addr", cfg.NodeControlAddr)
			errCh <- nodeSrv.Serve(tls.NewListener(ln, cfg.NodeControlTLSConfig))
		}()
	}
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		shutdownErr := srv.Shutdown(shutdownCtx)
		if nodeSrv != nil {
			if err := nodeSrv.Shutdown(shutdownCtx); err != nil && shutdownErr == nil {
				shutdownErr = err
			}
		}
		return shutdownErr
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
	publicHost := strings.TrimSpace(os.Getenv("PUBLIC_API_HOST"))
	if publicHost != "" && !auth.ValidHost(publicHost) {
		return Config{}, errors.New("PUBLIC_API_HOST must be a host or host:port without scheme or path")
	}
	cfg := Config{
		AppBaseURL:    appBase,
		APIHost:       publicHost,
		SessionSecret: secret,
		SecureCookies: strings.ToLower(strings.TrimSpace(os.Getenv("SECURE_COOKIES"))) != "false",
		// Statement issuer details (C2-04). Empty values are allowed and
		// keep the statement page at "Statements are not ready yet.".
		CompanyLegalName: strings.TrimSpace(os.Getenv("COMPANY_LEGAL_NAME")),
		CompanyAddress:   strings.TrimSpace(os.Getenv("COMPANY_ADDRESS")),
		CompanyRegNo:     strings.TrimSpace(os.Getenv("COMPANY_REG_NO")),
	}
	// ACCOUNT_SHOW_CHECKS (C3-02): provider success/speed on the Models page
	// is DEFAULT OFF until the owner enables it after the B5-08 private run.
	if raw := strings.TrimSpace(os.Getenv("ACCOUNT_SHOW_CHECKS")); raw != "" {
		switch strings.ToLower(raw) {
		case "on", "true", "1":
			cfg.AccountShowChecks = true
		case "off", "false", "0":
		default:
			return Config{}, errors.New("ACCOUNT_SHOW_CHECKS must be on or off")
		}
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
	// Audit M5: webhook signing secrets are envelope-encrypted at rest. The
	// local key-file provider is explicitly dev-only; production KMS/IAM is a
	// launch-gate item (docs/AUDIT-M4-M5-INFRA.md).
	if keyFile := strings.TrimSpace(os.Getenv("WEBHOOK_SECRET_KEY_FILE")); keyFile != "" {
		cipher, err := secretenc.NewLocalFileCipher(keyFile)
		if err != nil {
			return Config{}, fmt.Errorf("WEBHOOK_SECRET_KEY_FILE: %w", err)
		}
		cfg.WebhookSecretEncrypter = cipher
	}
	if raw := strings.TrimSpace(os.Getenv("DEV_EPHEMERAL_PLATFORM_SIGNER")); raw != "" {
		enabled, err := strconv.ParseBool(raw)
		if err != nil {
			return Config{}, errors.New("DEV_EPHEMERAL_PLATFORM_SIGNER must be true or false")
		}
		cfg.DevEphemeralPlatformSigner = enabled
	}
	// LEASE_MIN_SLOT_HOURS (B3-05): the minimum short-slot length in whole
	// hours (DESIGN §9.3 default 4 h). normalizeConfig applies the default
	// when left unset.
	if raw := strings.TrimSpace(os.Getenv("LEASE_MIN_SLOT_HOURS")); raw != "" {
		hours, err := strconv.Atoi(raw)
		if err != nil || hours < 1 {
			return Config{}, errors.New("LEASE_MIN_SLOT_HOURS must be a positive integer number of hours")
		}
		cfg.MinSlotHours = hours
	}
	// NODE_RETIREMENT_NOTICE_DAYS (B3-07): the node retirement notice period
	// in whole days (DESIGN §9.3 default 30). The server computes
	// effective_at = now + notice; the owner never sets the effective time.
	// normalizeConfig applies the default when left unset.
	if raw := strings.TrimSpace(os.Getenv("NODE_RETIREMENT_NOTICE_DAYS")); raw != "" {
		days, err := strconv.Atoi(raw)
		if err != nil || days < 1 {
			return Config{}, errors.New("NODE_RETIREMENT_NOTICE_DAYS must be a positive integer number of days")
		}
		cfg.RetirementNoticeDays = days
	}
	// ROUTER_BEST_VALUE_WEIGHTS (B4-02, DESIGN §9.3): the four best_value
	// term weights (price, decode, reputation, uptime) as exact decimals,
	// comma-separated, non-negative and summing to EXACTLY 1 (hard rule 1:
	// never float math). normalizeConfig applies the 0.40/0.35/0.15/0.10
	// defaults when left unset.
	if raw := strings.TrimSpace(os.Getenv("ROUTER_BEST_VALUE_WEIGHTS")); raw != "" {
		parts := strings.Split(raw, ",")
		if len(parts) != 4 {
			return Config{}, errors.New("ROUTER_BEST_VALUE_WEIGHTS must be exactly 4 comma-separated decimals (price,decode,reputation,uptime)")
		}
		var w [4]decimal.Decimal
		var sum decimal.Decimal
		for i, p := range parts {
			v, err := decimal.NewFromString(strings.TrimSpace(p))
			if err != nil {
				return Config{}, fmt.Errorf("ROUTER_BEST_VALUE_WEIGHTS entry %d must be a decimal", i)
			}
			if v.IsNegative() {
				return Config{}, fmt.Errorf("ROUTER_BEST_VALUE_WEIGHTS entry %d must be non-negative", i)
			}
			w[i] = v
			sum = sum.Add(v)
		}
		if !sum.Equal(decimal.NewFromInt(1)) {
			return Config{}, fmt.Errorf("ROUTER_BEST_VALUE_WEIGHTS must sum to exactly 1 (got %s)", sum)
		}
		cfg.RouterConfig.Weights = w
	}
	// BENCHMARK_FRESHNESS_DAYS (B4-02, DESIGN §9.3): benchmark staleness
	// bound in whole days (default 90, applied by normalizeConfig).
	if raw := strings.TrimSpace(os.Getenv("BENCHMARK_FRESHNESS_DAYS")); raw != "" {
		days, err := strconv.Atoi(raw)
		if err != nil || days < 1 {
			return Config{}, errors.New("BENCHMARK_FRESHNESS_DAYS must be a positive integer number of days")
		}
		cfg.RouterConfig.BenchmarkFreshness = time.Duration(days) * 24 * time.Hour
	}
	// MARKET_DATA_MAX_AGE_DAYS (B4-03, DESIGN §9.3): the comparison report's
	// official-API baseline freshness bound in whole days (default 90,
	// applied by normalizeConfig): the newest market_price_refs entry is
	// cited only when its as_of is within the bound; a stale or missing
	// entry omits the baseline with a note (IMPLEMENTATION §6.19).
	if raw := strings.TrimSpace(os.Getenv("MARKET_DATA_MAX_AGE_DAYS")); raw != "" {
		days, err := strconv.Atoi(raw)
		if err != nil || days < 1 {
			return Config{}, errors.New("MARKET_DATA_MAX_AGE_DAYS must be a positive integer number of days")
		}
		cfg.MarketDataMaxAgeDays = days
	}
	// OWNER_REVENUE_SHARE_BPS (B3-08): the owner share of the revenue on
	// the owner's node (DESIGN §0.3 decision C), in basis points, 0..10000
	// (default 7000 = 70 %). 0 is a legal value (the platform keeps 100 %),
	// so the default is applied HERE when the variable is unset —
	// normalizeConfig must never re-default from an explicit zero.
	cfg.OwnerRevenueShareBPS = billing.DefaultOwnerRevenueShareBPS
	if raw := strings.TrimSpace(os.Getenv("OWNER_REVENUE_SHARE_BPS")); raw != "" {
		bps, err := strconv.Atoi(raw)
		if err != nil || bps < 0 || bps > 10000 {
			return Config{}, errors.New("OWNER_REVENUE_SHARE_BPS must be an integer in 0..10000")
		}
		cfg.OwnerRevenueShareBPS = bps
	}
	// PERF_PROBE_AGENT_IDS (B5-06): comma-separated agent ids allowed to
	// aim a token session at a specific deployment. Empty means nobody.
	if raw := strings.TrimSpace(os.Getenv("PERF_PROBE_AGENT_IDS")); raw != "" {
		ids := make(map[string]struct{})
		for _, part := range strings.Split(raw, ",") {
			if id := strings.TrimSpace(part); id != "" {
				ids[id] = struct{}{}
			}
		}
		if len(ids) > 0 {
			cfg.PerfProbeAgentIDs = ids
		}
	}
	if nodeAddr := strings.TrimSpace(os.Getenv("NODE_CONTROL_ADDR")); nodeAddr != "" {
		certFile := strings.TrimSpace(os.Getenv("NODE_CONTROL_TLS_CERT_FILE"))
		keyFile := strings.TrimSpace(os.Getenv("NODE_CONTROL_TLS_KEY_FILE"))
		caFile := strings.TrimSpace(os.Getenv("NODE_CONTROL_CLIENT_CA_FILE"))
		if certFile == "" || keyFile == "" || caFile == "" {
			return Config{}, errors.New("NODE_CONTROL_ADDR requires NODE_CONTROL_TLS_CERT_FILE, NODE_CONTROL_TLS_KEY_FILE and NODE_CONTROL_CLIENT_CA_FILE")
		}
		tlsCfg, err := nodes.LoadServerTLSConfig(certFile, keyFile, caFile)
		if err != nil {
			return Config{}, fmt.Errorf("node control TLS: %w", err)
		}
		cfg.NodeControlAddr = nodeAddr
		cfg.NodeControlTLSConfig = tlsCfg
	}
	return cfg, nil
}
