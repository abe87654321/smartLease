// Command api is the control-plane HTTP server.
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/account"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/audit"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/benchmarks"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/endpointkeys"
	eventbus "github.com/ql/compute-lease/internal/events"
	"github.com/ql/compute-lease/internal/idempotency"
	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/market"
	"github.com/ql/compute-lease/internal/marketdata"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/payments"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/ratelimit"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/reports"
	"github.com/ql/compute-lease/internal/requestid"
	"github.com/ql/compute-lease/internal/router"
	"github.com/ql/compute-lease/internal/secretenc"
	"github.com/ql/compute-lease/internal/sla"
	"github.com/ql/compute-lease/internal/tokenflow"
	"github.com/ql/compute-lease/internal/wallet"
)

// Config configures the API and approval web server.
type Config struct {
	AppBaseURL string
	// APIHost is the configured public API authority (host or host:port) that
	// host-bound request signatures must match. When empty it defaults to the
	// host of AppBaseURL; production should set PUBLIC_API_HOST when the API
	// host differs from the approval page host.
	APIHost            string
	RPID               string
	RPDisplayName      string
	RPOrigins          []string
	SessionSecret      []byte
	SecureCookies      bool
	Now                func() time.Time
	City               func(ip string) string
	Logger             *slog.Logger
	RateLimitPerMinute int
	CodeAttemptsPerMin int
	// MinSlotHours is the minimum B3-05 short-slot length in whole hours
	// (DESIGN §9.3: default 4 h, env LEASE_MIN_SLOT_HOURS). <= 0 uses
	// pricing.DefaultMinSlotHours.
	MinSlotHours int
	// RetirementNoticeDays is the node retirement notice period in whole
	// days (DESIGN §9.3: default 30, env NODE_RETIREMENT_NOTICE_DAYS). The
	// server computes effective_at = now + notice; the owner never sets it.
	// <= 0 uses lessor.DefaultRetirementNotice.
	RetirementNoticeDays int
	// MarketDataMaxAgeDays is the B4-03 comparison-report baseline freshness
	// bound in whole days (DESIGN §9.3: default 90, env
	// MARKET_DATA_MAX_AGE_DAYS): the newest market_price_refs entry is cited
	// only when its as_of is within the bound (IMPLEMENTATION §6.19). <= 0
	// uses 90.
	MarketDataMaxAgeDays int
	// RouterConfig configures the B4-02 strategy router (DESIGN §9.3):
	// the best_value weights (exact decimals, must sum to 1 — env
	// ROUTER_BEST_VALUE_WEIGHTS, comma-separated, defaults applied by
	// normalizeConfig) and the benchmark freshness window (env
	// BENCHMARK_FRESHNESS_DAYS, whole days >= 1). Zero/absent fields use
	// the router package defaults (0.40/0.35/0.15/0.10, 90 days).
	RouterConfig router.Config
	// OwnerRevenueShareBPS is the owner share of the revenue on the
	// owner's node, in basis points (B3-08, DESIGN §0.3 decision C; env
	// OWNER_REVENUE_SHARE_BPS, default 7000 = 70 %). 0 is a legal value
	// (the platform keeps 100 %); the range is 0..10000, validated at
	// service construction (never re-defaulted from zero).
	OwnerRevenueShareBPS int
	// DevFakePayments enables the dev-only Fake payment rail for wallet
	// top-ups. It must stay false outside development.
	DevFakePayments bool
	// PlatformSigner signs lease and token contracts as lessor. Production
	// must provide a KMS/HSM implementation or a configured file signer; the
	// ephemeral dev fallback requires an explicit DevEphemeralPlatformSigner
	// opt-in.
	PlatformSigner             contract.Signer
	DevEphemeralPlatformSigner bool
	// WebhookSecretEncrypter seals new webhook signing secrets (audit M5).
	// Production must use a KMS-backed provider; the local key-file provider
	// loaded from WEBHOOK_SECRET_KEY_FILE is explicitly dev-only. The API
	// role only needs the encrypt half.
	WebhookSecretEncrypter secretenc.Encrypter
	// NodeControlAddr enables the mTLS node control-channel listener when
	// non-empty. NodeControlTLSConfig requires verified client certificates.
	NodeControlAddr      string
	NodeControlTLSConfig *tls.Config
	// AskModel optionally overrides the reports/ask model. Nil uses the
	// built-in deterministic local model (no external calls/data egress);
	// a production provider remains an open owner decision (§12.5).
	AskModel reports.AskModel
	// PerfProbeAgentIDs are the only agents allowed to target a deployment
	// with deployment_id on POST /v1/token/sessions (B5-06, env
	// PERF_PROBE_AGENT_IDS). Empty = nobody can aim sessions.
	PerfProbeAgentIDs map[string]struct{}
	// routeChoice is the B5-11 contract route-choice / trail service
	// (satisfied by *tokenflow.Service; wired in NewHandler).
	routeChoice routeChoiceService
	// market is the B5-09 provider performance billboard read service
	// (satisfied by *market.Service; wired in NewHandler).
	market marketService
	// marketConsole is the B5-14 approval.MarketData adapter wired in
	// NewHandler (nil in unit tests that do not exercise /market).
	marketConsole approval.MarketData
	// B5-10 market board SSE stream intervals. Zero values use the
	// production defaults (5 s poll, 15 s heartbeat, 30 s token re-check).
	MarketStreamPollInterval      time.Duration
	MarketStreamHeartbeatInterval time.Duration
	MarketStreamReauthInterval    time.Duration

	nodeRegistry    freeCountProvider
	endpointService endpointService
	poolKeyService  poolKeyService
	tokenService    tokenflowService
	events          eventService
	webhooks        webhookService
	reports         reportService
	ask             reportAskService
	sla             slaService
	audit           auditService
	lessor          lessorService
	// B4-04 (C-6): the user-run benchmark service (the composition root
	// wires *benchmarks.Service with the B4 StubRunner).
	benchmark benchmarkService
	// B4-04 (C-7): the market-data feed service (the composition root
	// wires *marketdata.Service; the import runs only from the worker
	// tick, never from the API).
	marketdataFeed marketDataService
	// accountService is the customer account console read model wired by
	// NewHandler (nil in handler unit tests that don't exercise /account).
	accountService *account.Service
	// CompanyLegalName/CompanyAddress/CompanyRegNo are statement issuer
	// details (env COMPANY_LEGAL_NAME/COMPANY_ADDRESS/COMPANY_REG_NO);
	// empty values leave the statement page at "Statements are not ready yet.".
	CompanyLegalName string
	CompanyAddress   string
	CompanyRegNo     string
	// AccountShowChecks gates the Models-page provider success/speed table
	// (env ACCOUNT_SHOW_CHECKS=on|off, default off).
	AccountShowChecks bool
}

// freeCountProvider supplies per-region/node-class free node counts for the
// public catalog and lease quotes.
type freeCountProvider interface {
	FreeCounts(ctx context.Context) (map[string]int, error)
}

// NewHandler builds the full API + /link approval web handler backed by pool.
func NewHandler(pool *pgxpool.Pool, cfg Config) (http.Handler, error) {
	norm, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}
	signer := norm.PlatformSigner
	if signer == nil {
		if !norm.DevEphemeralPlatformSigner {
			return nil, errors.New("platform signing key is required: set PLATFORM_SIGNING_KEY_FILE (or configure a KMS signer); set DEV_EPHEMERAL_PLATFORM_SIGNER=true only in development")
		}
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate dev platform signing key: %w", err)
		}
		signer, err = contract.NewFileSignerFromKey(priv)
		if err != nil {
			return nil, err
		}
		norm.Logger.Warn("DEV_EPHEMERAL_PLATFORM_SIGNER is enabled: using an ephemeral dev-only platform signing key; never enable this in production")
	}
	if norm.WebhookSecretEncrypter == nil {
		return nil, errors.New("webhook secret encrypter is required: set WEBHOOK_SECRET_KEY_FILE to the dev-only local key file (production KMS is a launch-gate item)")
	}
	catalog, err := pricing.NewDefaultCatalog()
	if err != nil {
		return nil, fmt.Errorf("catalog seed: %w", err)
	}
	marketSvc, err := market.NewService(market.NewPostgresStore(pool), catalog, norm.Now)
	if err != nil {
		return nil, fmt.Errorf("market: %w", err)
	}
	norm.market = marketSvc
	leaseSvc, err := lease.NewService(pool, catalog, signer, lease.Config{
		AppBaseURL:   norm.AppBaseURL,
		Now:          norm.Now,
		MinSlotHours: norm.MinSlotHours,
		// B3-08: cancel settlement attributes owner revenue in the same
		// transaction.
		OwnerRevenueShareBPS: norm.OwnerRevenueShareBPS,
	})
	if err != nil {
		return nil, err
	}
	nodeSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{
		Now:                    norm.Now,
		RecipeResolver:         pricingRecipeResolver{cat: catalog},
		SettleProvisioningFail: settleProvisioningFail(catalog),
	})
	if err != nil {
		return nil, err
	}
	norm.nodeRegistry = nodeSvc
	store := db.NewStore(pool)
	lessorSvc, err := lessor.NewService(store, lessor.Config{
		Now:              norm.Now,
		AppBaseURL:       norm.AppBaseURL,
		Catalog:          lessorCatalog{cat: catalog},
		RetirementNotice: time.Duration(norm.RetirementNoticeDays) * 24 * time.Hour,
		// B3-08: the payout stub records requests only (no rail, no real
		// money — IMPLEMENTATION §6.16).
		PayoutRail: db.NewPayoutStub(store),
	})
	if err != nil {
		return nil, err
	}
	norm.lessor = lessorSvc
	endpointSvc, err := endpointkeys.NewService(pool, endpointkeys.Config{Now: norm.Now})
	if err != nil {
		return nil, err
	}
	norm.endpointService = endpointSvc
	// Pool keys (B1-05) are contract-scoped operations on the same service.
	norm.poolKeyService = endpointSvc
	// B4-02: the strategy router selects each session's deployment
	// (admission before ranking, exact decimal — SI-41). Its ranking seam
	// is the pricing catalog (usage prices, TOU, benchmarks) plus the
	// database (lessor profiles); admission state comes from the session
	// transaction's locked node rows, never from here.
	routerSvc, err := router.New(&routerCatalogStore{catalog: catalog, store: store}, norm.RouterConfig)
	if err != nil {
		return nil, fmt.Errorf("strategy router: %w", err)
	}
	tokenSvc, err := tokenflow.NewService(pool, catalog, signer, tokenflow.Config{
		Now:         norm.Now,
		PoolKeys:    endpointSvc,
		Deployments: nodeDeploymentLister{svc: nodeSvc},
		Router:      routerSvc,
	})
	if err != nil {
		return nil, err
	}
	norm.tokenService = tokenSvc
	norm.routeChoice = tokenSvc
	norm.marketConsole = newMarketConsole(marketSvc, tokenSvc, catalog, pool, norm.Now)
	eventSvc, err := eventbus.NewService(store, eventbus.NewPGSubscriber(pool), eventbus.Config{Now: norm.Now})
	if err != nil {
		return nil, err
	}
	norm.events = eventSvc
	webhookSvc, err := eventbus.NewWebhookService(store, eventbus.WebhookConfig{
		Now: norm.Now, Logger: norm.Logger, Encrypter: norm.WebhookSecretEncrypter,
	})
	if err != nil {
		return nil, err
	}
	norm.webhooks = webhookSvc
	reportSvc, err := reports.NewService(pool, catalog, reports.Config{
		Now:                  norm.Now,
		MarketDataMaxAgeDays: norm.MarketDataMaxAgeDays,
	})
	if err != nil {
		return nil, err
	}
	norm.reports = reportSvc
	slaSvc, err := sla.NewService(pool, sla.Config{Now: norm.Now, OwnerRevenueShareBPS: norm.OwnerRevenueShareBPS})
	if err != nil {
		return nil, err
	}
	norm.sla = slaSvc
	auditSvc, err := audit.NewService(store, audit.Config{Now: norm.Now})
	if err != nil {
		return nil, err
	}
	norm.audit = auditSvc
	// B4-04 (C-6): the user-run benchmark service. The B4 deployment is
	// the StubRunner (records without executing — no model download, no
	// execution of untrusted input, no network); a real runner is a later
	// task behind the same BenchmarkRunner interface (IMPLEMENTATION §6.20).
	benchSvc, err := benchmarks.NewService(store, benchmarks.NewStubRunner(), norm.Now)
	if err != nil {
		return nil, fmt.Errorf("benchmarks: %w", err)
	}
	norm.benchmark = benchSvc
	// B4-04 (C-7): the market-data feed service. The region gate uses the
	// same registry as the pricing catalog; the API only READS
	// (ListLatestForRegion) — the import is the worker's marketdata.import
	// tick (gated off by default), never an API surface.
	mdSvc, err := marketdata.NewService(region.DefaultRegistry(), store, norm.Now)
	if err != nil {
		return nil, fmt.Errorf("marketdata: %w", err)
	}
	norm.marketdataFeed = mdSvc
	accountSvc, err := account.NewService(pool, account.Config{Now: norm.Now})
	if err != nil {
		return nil, fmt.Errorf("account: %w", err)
	}
	norm.accountService = accountSvc
	return newHandler(store, store, store, store, db.NewIdempotencyStore(store), norm, leaseSvc)
}

func normalizeConfig(cfg Config) (Config, error) {
	u, err := url.Parse(cfg.AppBaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Config{}, errors.New("config: AppBaseURL must be an absolute http(s) URL")
	}
	cfg.AppBaseURL = strings.TrimRight(cfg.AppBaseURL, "/")
	if strings.TrimSpace(cfg.APIHost) != "" && !auth.ValidHost(cfg.APIHost) {
		return Config{}, errors.New("config: APIHost must be a bare host or host:port without scheme or path")
	}
	cfg.APIHost = auth.NormalizeHost(cfg.APIHost)
	if cfg.APIHost == "" {
		cfg.APIHost = auth.NormalizeHost(u.Host)
	}
	if cfg.RPID == "" {
		cfg.RPID = u.Hostname()
	}
	if len(cfg.RPOrigins) == 0 {
		cfg.RPOrigins = []string{u.Scheme + "://" + u.Host}
	}
	if len(cfg.SessionSecret) < 32 {
		return Config{}, errors.New("config: SessionSecret must be at least 32 bytes")
	}
	if cfg.RPDisplayName == "" {
		cfg.RPDisplayName = "smartLease"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.City == nil {
		cfg.City = func(string) string { return "unknown" }
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.MinSlotHours <= 0 {
		cfg.MinSlotHours = pricing.DefaultMinSlotHours
	}
	// B4-02: the strategy router's defaults.
	if cfg.RouterConfig.Weights == ([4]decimal.Decimal{}) {
		cfg.RouterConfig.Weights = router.DefaultBestValueWeights
	}
	if cfg.RouterConfig.BenchmarkFreshness == 0 {
		cfg.RouterConfig.BenchmarkFreshness = router.DefaultBenchmarkFreshness
	}
	if cfg.RetirementNoticeDays <= 0 {
		cfg.RetirementNoticeDays = int(lessor.DefaultRetirementNotice / (24 * time.Hour))
	}
	if cfg.MarketDataMaxAgeDays <= 0 {
		cfg.MarketDataMaxAgeDays = 90
	}
	if cfg.RateLimitPerMinute <= 0 {
		cfg.RateLimitPerMinute = 240
	}
	if cfg.CodeAttemptsPerMin <= 0 {
		cfg.CodeAttemptsPerMin = 10
	}
	if cfg.MarketStreamPollInterval <= 0 {
		cfg.MarketStreamPollInterval = 5 * time.Second
	}
	if cfg.MarketStreamHeartbeatInterval <= 0 {
		cfg.MarketStreamHeartbeatInterval = 15 * time.Second
	}
	if cfg.MarketStreamReauthInterval <= 0 {
		cfg.MarketStreamReauthInterval = 30 * time.Second
	}
	return cfg, nil
}

func newHandler(authStore auth.Store, approvalStore approval.Store, policyStore policy.Store, walletStore wallet.Store, idemStore idempotency.Store, cfg Config, leaseSvcs ...leaseService) (http.Handler, error) {
	var leaseSvc leaseService
	if len(leaseSvcs) > 0 {
		leaseSvc = leaseSvcs[0]
	}
	cfg, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}
	if walletStore == nil {
		return nil, errors.New("wallet store is required")
	}
	if idemStore == nil {
		return nil, errors.New("idempotency store is required")
	}
	authSvc, err := auth.NewService(authStore, auth.Config{
		AppBaseURL: cfg.AppBaseURL,
		APIHost:    cfg.APIHost,
		Now:        cfg.Now,
	})
	if err != nil {
		return nil, err
	}
	authMW, err := auth.NewMiddleware(authStore, cfg.Now, cfg.APIHost)
	if err != nil {
		return nil, err
	}
	approvalSvc, err := approval.NewService(approvalStore, approval.Config{
		RPID:          cfg.RPID,
		RPDisplayName: cfg.RPDisplayName,
		RPOrigins:     cfg.RPOrigins,
		Now:           cfg.Now,
		City:          cfg.City,
	})
	if err != nil {
		return nil, err
	}
	codec, err := approval.NewSessionCodec(cfg.SessionSecret, cfg.Now)
	if err != nil {
		return nil, err
	}
	codeLimiter, err := ratelimit.New(cfg.CodeAttemptsPerMin, time.Minute)
	if err != nil {
		return nil, err
	}
	linkHandler, err := approval.NewHandler(approval.HandlerConfig{
		Service:           approvalSvc,
		Codec:             codec,
		SecureCookies:     cfg.SecureCookies,
		CodeLimiter:       codeLimiter,
		Logger:            cfg.Logger,
		CompanyLegalName:  cfg.CompanyLegalName,
		CompanyAddress:    cfg.CompanyAddress,
		CompanyRegNo:      cfg.CompanyRegNo,
		AccountShowChecks: cfg.AccountShowChecks,
	})
	if err != nil {
		return nil, err
	}
	// B3-09: wire the lessor owner console + audited admin console onto the
	// approval handler (opt-in: only when the composition root has a lessor
	// service — handler tests that don't wire one serve no /owner//admin
	// routes).
	if cfg.lessor != nil {
		data := consoleData{svc: cfg.lessor}
		if sched, ok := cfg.sla.(maintenanceScheduler); ok {
			data.sla = sched
		}
		linkHandler.SetConsoleData(data)
	}
	if cfg.marketConsole != nil {
		linkHandler.SetMarketData(cfg.marketConsole)
	}
	limiter, err := ratelimit.New(cfg.RateLimitPerMinute, time.Minute)
	if err != nil {
		return nil, err
	}
	catalog, err := pricing.NewDefaultCatalog()
	if err != nil {
		return nil, fmt.Errorf("catalog seed: %w", err)
	}
	if cfg.ask == nil && cfg.reports != nil {
		model := cfg.AskModel
		if model == nil {
			model = reports.LocalAskModel{}
		}
		askSvc, err := reports.NewAskService(cfg.reports, model, reports.Config{Now: cfg.Now})
		if err != nil {
			return nil, err
		}
		cfg.ask = askSvc
	}
	walletSvc, err := wallet.NewService(walletStore, payments.NewFake(cfg.Now), cfg.Now)
	if err != nil {
		return nil, err
	}
	policySvc, err := policy.NewService(policyStore, cfg.Now)
	if err != nil {
		return nil, err
	}
	// Customer account console (C1-01): keep /account routes unregistered in
	// handler tests that pass a nil approval store; production wires the store.
	if approvalStore != nil {
		data := accountData{
			store: approvalStore, svc: cfg.accountService, catalog: catalog,
			policy: policySvc, now: cfg.Now,
		}
		if ps, ok := approvalStore.(accountPerfStore); ok {
			data.perf = ps
		}
		if as, ok := approvalStore.(accountAgentSource); ok {
			data.agents = as
		}
		if rv, ok := approvalStore.(accountAgentRevoker); ok {
			data.revoker = rv
		}
		if ts, ok := cfg.tokenService.(*tokenflow.Service); ok {
			data.tokens = ts
		} else if ts, ok := cfg.routeChoice.(*tokenflow.Service); ok {
			data.tokens = ts
		}
		linkHandler.SetAccountData(data)
	}
	idemMW, err := idempotency.New(idemStore, idempotency.Config{
		Now: cfg.Now,
		// RedactResponse: endpointkeys.RedactResponse for endpoint keys,
		// tokenflow.RedactSessionResponse for token sessions, composed with
		// eventbus.RedactWebhookResponse for webhook secrets. Persisted
		// idempotency responses never hold a show-once secret.
		RedactResponse: func(req *http.Request, status int, body []byte) []byte {
			body = endpointkeys.RedactResponse(req, status, body)
			body = tokenflow.RedactSessionResponse(req, status, body)
			return eventbus.RedactWebhookResponse(req, status, body)
		},
	})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	apiSrv := &apiServer{
		auth:                  authSvc,
		approvals:             approvalSvc,
		catalog:               catalog,
		wallets:               walletSvc,
		policies:              policySvc,
		leases:                leaseSvc,
		tokenflow:             cfg.tokenService,
		routeChoice:           cfg.routeChoice,
		market:                cfg.market,
		marketStreams:         newMarketStreamLimiter(marketStreamMaxTotal, marketStreamMaxPerAgent),
		marketStreamPoll:      cfg.MarketStreamPollInterval,
		marketStreamHeartbeat: cfg.MarketStreamHeartbeatInterval,
		marketStreamReauth:    cfg.MarketStreamReauthInterval,
		nodes:                 cfg.nodeRegistry,
		endpoints:             cfg.endpointService,
		poolkeys:              cfg.poolKeyService,
		events:                cfg.events,
		webhooks:              cfg.webhooks,
		reports:               cfg.reports,
		ask:                   cfg.ask,
		sla:                   cfg.sla,
		audit:                 cfg.audit,
		lessors:               cfg.lessor,
		benchmarks:            cfg.benchmark,
		marketdata:            cfg.marketdataFeed,
		authMW:                authMW,
		logger:                cfg.Logger,
		appBaseURL:            cfg.AppBaseURL,
		devFakePayments:       cfg.DevFakePayments,
		now:                   cfg.Now,
		minSlotHours:          cfg.MinSlotHours,
		perfProbeAgentIDs:     cfg.PerfProbeAgentIDs,
	}
	api.HandlerWithOptions(apiSrv, api.StdHTTPServerOptions{
		BaseRouter:       mux,
		ErrorHandlerFunc: handleParamError,
	})
	linkHandler.Register(mux)

	return requestid.Middleware(redact.Middleware(cfg.Logger)(limiter.Middleware(authMW.Wrap(idemMW.Wrap(mux))))), nil
}

func handleParamError(w http.ResponseWriter, _ *http.Request, err error) {
	if strings.Contains(err.Error(), "Idempotency-Key") {
		apierr.Write(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	apierr.Write(w, badRequest(err.Error()))
}

func badRequest(detail string) apierr.Error {
	e := apierr.New(apierr.CodeInternal, detail)
	e.HTTP = http.StatusBadRequest
	return e
}

type apiServer struct {
	auth                  *auth.Service
	approvals             *approval.Service
	catalog               *pricing.Catalog
	wallets               *wallet.Service
	policies              *policy.Service
	leases                leaseService
	tokenflow             tokenflowService
	routeChoice           routeChoiceService
	market                marketService
	marketStreams         *marketStreamLimiter
	marketStreamPoll      time.Duration
	marketStreamHeartbeat time.Duration
	marketStreamReauth    time.Duration
	nodes                 freeCountProvider
	endpoints             endpointService
	poolkeys              poolKeyService
	events                eventService
	webhooks              webhookService
	reports               reportService
	ask                   reportAskService
	sla                   slaService
	audit                 auditService
	lessors               lessorService
	benchmarks            benchmarkService
	marketdata            marketDataService
	authMW                *auth.Middleware
	logger                *slog.Logger
	appBaseURL            string
	devFakePayments       bool
	now                   func() time.Time
	minSlotHours          int
	perfProbeAgentIDs     map[string]struct{}
}

func (s *apiServer) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func requesterIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	return ip.String()
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// OauthDevice implements POST /v1/oauth/device.
func (s *apiServer) OauthDevice(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req api.DeviceAuthorizationRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.Write(w, badRequest("invalid JSON request body"))
		return
	}
	res, err := s.auth.StartDevice(r.Context(), req.AgentName, req.AgentPubkey, requesterIP(r))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.DeviceAuthorizationResponse{
		SpecVersion:     api.N11,
		DeviceCode:      res.DeviceCode,
		UserCode:        res.UserCode,
		VerificationUri: res.VerificationURI,
		Qr:              res.QR,
		Interval:        res.Interval,
		ExpiresIn:       res.ExpiresIn,
	})
}

// OauthToken implements POST /v1/oauth/token.
func (s *apiServer) OauthToken(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		apierr.Write(w, badRequest("request body too large or unreadable"))
		return
	}
	// Parse without consuming the raw bytes used for signature verification.
	r.Body = io.NopCloser(bytes.NewReader(body))
	var req api.TokenRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.Write(w, badRequest("invalid JSON request body"))
		return
	}
	res, err := s.auth.PollToken(r.Context(), req.DeviceCode, body, r.Header.Get("X-QL-Agent-Sig"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if res.Pending {
		interval := res.Interval
		writeJSON(w, http.StatusAccepted, api.PendingResponse{
			SpecVersion: api.N11,
			Status:      api.PendingResponseStatusPending,
			Interval:    &interval,
		})
		return
	}
	writeJSON(w, http.StatusOK, tokenResponse(*res.Token))
}

// OauthRefresh implements POST /v1/oauth/refresh.
func (s *apiServer) OauthRefresh(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		apierr.Write(w, badRequest("request body too large or unreadable"))
		return
	}
	// Parse without consuming the raw bytes used for signature verification.
	r.Body = io.NopCloser(bytes.NewReader(body))
	var req api.RefreshRequest
	if err := decodeJSON(r, &req); err != nil {
		apierr.Write(w, badRequest("invalid JSON request body"))
		return
	}
	tok, err := s.auth.RefreshToken(r.Context(), req.RefreshToken, body, r.Header.Get("X-QL-Agent-Sig"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, tokenResponse(tok))
}

func tokenResponse(tok auth.TokenGrant) api.TokenResponse {
	cur := tok.Policy.Currency
	return api.TokenResponse{
		SpecVersion:   api.N11,
		AgentId:       tok.AgentID,
		AccessToken:   tok.AccessToken,
		RefreshToken:  tok.RefreshToken,
		TokenType:     api.Bearer,
		ExpiresIn:     tok.ExpiresIn,
		Scopes:        tok.Scopes,
		PolicyVersion: tok.PolicyVersion,
		Caps: api.Caps{
			MaxConcurrentLeases:    tok.Policy.Caps.MaxConcurrentLeases,
			SpendPerLeaseMax:       api.Money{Amount: tok.Policy.Caps.SpendPerLeaseMax, Currency: cur},
			SpendPerMonthMax:       api.Money{Amount: tok.Policy.Caps.SpendPerMonthMax, Currency: cur},
			UsagePerLeasePerDayMax: api.Money{Amount: tok.Policy.Caps.UsagePerLeasePerDayMax, Currency: cur},
		},
	}
}

// ListAgents implements GET /v1/auth/agents.
func (s *apiServer) ListAgents(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	agents, err := s.auth.ListAgents(r.Context(), p.WalletID)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	out := make([]api.AgentSummary, 0, len(agents))
	for _, ag := range agents {
		item := api.AgentSummary{
			Id:          ag.ID,
			WalletId:    ag.WalletID,
			DisplayName: ag.DisplayName,
			KeyFp:       ag.KeyFP,
			Status:      api.AgentSummaryStatus(ag.Status),
			CreatedAt:   ag.CreatedAt,
		}
		if ag.Scopes != nil {
			scopes := append([]string(nil), ag.Scopes...)
			item.Scopes = &scopes
		}
		if ag.RevokedAt != nil {
			t := *ag.RevokedAt
			item.RevokedAt = &t
		}
		out = append(out, item)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, api.AgentsResponse{SpecVersion: api.N11, Agents: out})
}

// RevokeAgent implements DELETE /v1/auth/agents/{id}.
func (s *apiServer) RevokeAgent(w http.ResponseWriter, r *http.Request, id api.AgentIdPath, params api.RevokeAgentParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if strings.TrimSpace(string(params.IdempotencyKey)) == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
		return
	}
	if err := s.auth.RevokeAgent(r.Context(), p.WalletID, string(id)); err != nil {
		apierr.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
