// Command worker runs background jobs against PostgreSQL with advisory locks
// (IMPLEMENTATION.md §4.2): billing.hourly, usage.ingest, renewal.evaluate and
// lease.timers.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	eventbus "github.com/ql/compute-lease/internal/events"
	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/marketdata"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/notify"
	"github.com/ql/compute-lease/internal/perfstore"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/reports"
	"github.com/ql/compute-lease/internal/secretenc"
	"github.com/ql/compute-lease/internal/sla"
)

const (
	defaultBillingInterval         = 5 * time.Minute
	defaultUsageInterval           = time.Minute
	defaultConfirmExpireInterval   = time.Minute
	defaultNodeOfflineTimeout      = 2 * time.Minute
	defaultProvisioningTimeout     = 30 * time.Minute
	defaultAuditRetentionDays      = 365
	defaultAuditPruneInterval      = 24 * time.Hour
	defaultRenewalInterval         = 5 * time.Minute
	defaultLeaseTimerInterval      = time.Minute
	defaultEventsRetentionInterval = time.Hour
	defaultWebhookInterval         = 5 * time.Second
	defaultSLAProbeInterval        = time.Minute
	defaultSLASettleInterval       = time.Minute
	defaultMigrationOfferInterval  = time.Minute
	defaultGCInterval              = time.Hour
	defaultLedgerVerifyInterval    = time.Hour
	defaultPlanExpireInterval      = 5 * time.Minute
	defaultPlanGuaranteeInterval   = 5 * time.Minute
	defaultPerfHealthInterval      = 30 * time.Second
	defaultPerfScoreInterval       = time.Minute
	defaultPerfRetentionInterval   = 24 * time.Hour
	nonceRetention                 = 10 * time.Minute
	idempotencyRetention           = 24 * time.Hour
	gcJobLockKey                   = "worker:auth.gc"
	ledgerVerifyJobLockKey         = "worker:ledger.verify"
	billingJobLockKey              = "worker:billing.hourly"
	usageJobLockKey                = "worker:usage.ingest"
	renewalJobLockKey              = "worker:renewal.evaluate"
	leaseTimerJobLockKey           = "worker:lease.timers"
	confirmExpireJobLockKey        = "worker:confirmations.expire"
	eventsRetentionJobLockKey      = "worker:events.retention"
	auditPruneJobLockKey           = "worker:audit.prune"
	webhookJobLockKey              = "worker:events.webhooks"
	slaProbeJobLockKey             = "worker:sla.probe"
	slaSettleJobLockKey            = "worker:sla.settle"
	migrationOfferJobLockKey       = "worker:migration.offer"
	planExpireJobLockKey           = "worker:plan.expire"
	planGuaranteeJobLockKey        = "worker:plan.guarantee"
	calendarDrainJobLockKey        = "worker:calendar.drain"
	perfHealthJobLockKey           = "worker:perf.health"
	perfScoreJobLockKey            = "worker:perf.score"
	perfRetentionJobLockKey        = "worker:perf.retention"
	// lessorReputationJobLockKey guards the lessor.reputation job (B3-06):
	// every lessor profile is recomputed from scratch over the trailing
	// 30-day window under one advisory lock (IMPLEMENTATION §6.15).
	lessorReputationJobLockKey = "worker:lessor.reputation"
	// marketDataImportJobLockKey guards the marketdata.import job (B4-04,
	// C-7): the MarketDataSource snapshot import (one new immutable version
	// per region/model pair) under one advisory lock (IMPLEMENTATION §6.20).
	marketDataImportJobLockKey = "worker:marketdata.import"
	// defaultMarketDataImportInterval is the marketdata.import tick cadence
	// (IMPLEMENTATION §6.20: 1 h, env MARKETDATA_IMPORT_INTERVAL). The tick
	// itself is gated OFF by default (MARKETDATA_IMPORT — an explicit
	// operator action, never a background behaviour).
	defaultMarketDataImportInterval = time.Hour
	// defaultLessorReputationInterval is the lessor.reputation tick cadence
	// (IMPLEMENTATION §6.15: 15 min).
	defaultLessorReputationInterval = 15 * time.Minute
	// defaultCalendarDrainInterval is the calendar.drain (B3-04) tick
	// cadence. It is deliberately tighter than the 5 m spec default
	// (IMPLEMENTATION §6.15): the drain handshake must converge well inside
	// the 15 m drain lead, and every tick is a cheap guarded-UPDATE scan
	// under one advisory lock. DECISIONS B3-04 records the deviation.
	// defaultCalendarDrainLead is how early before a self-use window the
	// node must be drained (CALENDAR_DRAIN_LEAD env override).
	defaultCalendarDrainInterval = time.Minute
	defaultCalendarDrainLead     = 15 * time.Minute
	// nodeRetireJobLockKey guards the node.retire job (B3-07): effective-
	// time retirement fan-out under one advisory lock (IMPLEMENTATION §6.17).
	nodeRetireJobLockKey = "worker:node.retire"
	// defaultNodeRetireInterval is the node.retire tick cadence
	// (IMPLEMENTATION §6.17: 5 m, env NODE_RETIRE_INTERVAL).
	defaultNodeRetireInterval = 5 * time.Minute
	// defaultNodeRetirementNotice is the server-side retirement notice
	// period (DESIGN §9.3: 30 days, env NODE_RETIREMENT_NOTICE_DAYS). The
	// worker passes it through to the lessor service for parity with the API
	// (the worker never requests a retirement, but both processes share the
	// same effective-time semantics).
	defaultNodeRetirementNotice = 30
)

// Config configures the worker process.
type Config struct {
	DatabaseURL        string
	AppBaseURL         string
	EndpointDomain     string
	Interval           time.Duration
	UsageInterval      time.Duration
	RenewalInterval    time.Duration
	LeaseTimerInterval time.Duration
	// ConfirmExpireInterval is the confirmations.expire (IMPLEMENTATION
	// §4.2) job cadence: expire past-deadline pending confirmations.
	ConfirmExpireInterval time.Duration
	// NodeOfflineTimeout is how long a node may go without a heartbeat before
	// the outage sweeper marks it offline (env NODE_OFFLINE_TIMEOUT, default
	// 2 minutes).
	NodeOfflineTimeout time.Duration
	// ProvisioningTimeout is how long a lease may stay in provisioning before
	// the lease timer fails it and releases the hold in full (env
	// LEASE_PROVISIONING_TIMEOUT, default 30 minutes).
	ProvisioningTimeout time.Duration
	// UsageDeadLetterMaxAttempts is how many permanent poison failures a usage
	// batch may accumulate before dead-lettering (env
	// USAGE_DEAD_LETTER_MAX_ATTEMPTS, default 5).
	UsageDeadLetterMaxAttempts int
	// AuditRetentionDays is how many days audit_log rows are kept before the
	// audit.prune worker deletes them (env AUDIT_RETENTION_DAYS, default 365;
	// final retention period remains an owner §12 decision).
	AuditRetentionDays int
	// AuditPruneInterval is the audit.prune job cadence (env
	// AUDIT_PRUNE_INTERVAL, default 24h).
	AuditPruneInterval time.Duration
	// NotifyNightlyInterval is the notify.nightly job cadence (env
	// NOTIFY_NIGHTLY_INTERVAL, default 1h).
	NotifyNightlyInterval time.Duration
	// NotifyNightlyHour is the wallet-local hour (0..23) at/after which the
	// nightly summary is delivered (env NOTIFY_NIGHTLY_HOUR, default 23).
	NotifyNightlyHour       int
	EventsRetentionInterval time.Duration
	WebhookInterval         time.Duration
	SLAProbeInterval        time.Duration
	SLASettleInterval       time.Duration
	MigrationOfferInterval  time.Duration
	GCInterval              time.Duration
	LedgerVerifyInterval    time.Duration
	// PlanExpireInterval is the plan.expire (B2-06) settlement job cadence.
	PlanExpireInterval time.Duration
	// PlanGuaranteeInterval is the plan.guarantee (B2-07) throughput
	// credit job cadence.
	PlanGuaranteeInterval time.Duration
	// CalendarDrainInterval is the calendar.drain (B3-04) self-use drain
	// job cadence.
	CalendarDrainInterval time.Duration
	// CalendarDrainLead is the self-use drain lead: a declared self_use
	// window starts draining at starts_at - CalendarDrainLead (IMPLEMENTATION
	// §6.15, default 15 min, env CALENDAR_DRAIN_LEAD).
	CalendarDrainLead time.Duration
	// LessorReputationInterval is the lessor.reputation (B3-06) recompute
	// job cadence (IMPLEMENTATION §6.15, default 15 min, env
	// LESSOR_REPUTATION_INTERVAL).
	LessorReputationInterval time.Duration
	// NodeRetireInterval is the node.retire (B3-07) effective-time fan-out
	// job cadence (IMPLEMENTATION §6.17, default 5 min, env
	// NODE_RETIRE_INTERVAL).
	NodeRetireInterval time.Duration
	// PlatformSigner is the platform signing key; the flow usage ingest
	// branch verifies stored token contract lessor signatures with it
	// (B1-08). Nil keeps the lease paths working; contract batches fail
	// closed (DECISIONS B1-08(2)).
	PlatformSigner contract.Signer
	// WebhookSecretCipher decrypts webhook signing-secret envelopes only in
	// the delivery worker immediately before HMAC computation (audit M5).
	// Production must use a KMS-backed provider; WEBHOOK_SECRET_KEY_FILE is
	// explicitly dev-only.
	WebhookSecretCipher secretenc.Cipher
	Now                 func() time.Time
	Logger              *slog.Logger
	// RetirementNoticeDays is the node retirement notice period in whole
	// days (DESIGN §9.3, default 30, env NODE_RETIREMENT_NOTICE_DAYS).
	RetirementNoticeDays int
	// OwnerRevenueShareBPS is the owner share of the revenue on the
	// owner's node, in basis points (B3-08, DESIGN §0.3 decision C; env
	// OWNER_REVENUE_SHARE_BPS, default 7000 = 70 %). 0 is a legal value
	// (the platform keeps 100 %); the range is 0..10000.
	OwnerRevenueShareBPS int
	// MarketDataImport gates the marketdata.import tick (B4-04, C-7) —
	// env MARKETDATA_IMPORT=on|off, DEFAULT OFF: the market-data feed is
	// an explicit operator action (no live scraping or external fetches
	// in the default config, IMPLEMENTATION §6.20).
	MarketDataImport bool
	// MarketDataImportInterval is the marketdata.import tick cadence (env
	// MARKETDATA_IMPORT_INTERVAL, default 1 h).
	MarketDataImportInterval time.Duration
	// PerfEnabled gates all provider-performance jobs (B5-05): env
	// PERF_ENABLED=on|off, DEFAULT OFF.
	PerfEnabled bool
	// PerfHealthInterval is the perf.health tick cadence (env
	// PERF_HEALTH_INTERVAL, default 30 s).
	PerfHealthInterval time.Duration
	// PerfScoreInterval is the perf.score tick cadence (env
	// PERF_SCORE_INTERVAL, default 60 s).
	PerfScoreInterval time.Duration
	// PerfRetentionInterval is the perf.retention tick cadence (env
	// PERF_RETENTION_INTERVAL, default 24 h).
	PerfRetentionInterval time.Duration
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

func parsePositiveDuration(name, raw string, def time.Duration) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", name)
	}
	return d, nil
}

func configFromEnv() (Config, error) {
	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dsn == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}
	var platformSigner contract.Signer
	if keyFile := strings.TrimSpace(os.Getenv("PLATFORM_SIGNING_KEY_FILE")); keyFile != "" {
		signer, err := contract.NewFileSigner(keyFile)
		if err != nil {
			return Config{}, fmt.Errorf("PLATFORM_SIGNING_KEY_FILE: %w", err)
		}
		platformSigner = signer
	}
	var webhookSecretCipher secretenc.Cipher
	if keyFile := strings.TrimSpace(os.Getenv("WEBHOOK_SECRET_KEY_FILE")); keyFile != "" {
		cipher, err := secretenc.NewLocalFileCipher(keyFile)
		if err != nil {
			return Config{}, fmt.Errorf("WEBHOOK_SECRET_KEY_FILE: %w", err)
		}
		webhookSecretCipher = cipher
	}
	appBase := strings.TrimSpace(os.Getenv("APP_BASE_URL"))
	if appBase == "" {
		appBase = "https://app.ql.example"
	}
	interval, err := parsePositiveDuration("BILLING_INTERVAL", os.Getenv("BILLING_INTERVAL"), defaultBillingInterval)
	if err != nil {
		return Config{}, err
	}
	usageInterval, err := parsePositiveDuration("USAGE_INTERVAL", os.Getenv("USAGE_INTERVAL"), defaultUsageInterval)
	if err != nil {
		return Config{}, err
	}
	renewalInterval, err := parsePositiveDuration("RENEWAL_INTERVAL", os.Getenv("RENEWAL_INTERVAL"), defaultRenewalInterval)
	if err != nil {
		return Config{}, err
	}
	leaseTimerInterval, err := parsePositiveDuration("LEASE_TIMER_INTERVAL", os.Getenv("LEASE_TIMER_INTERVAL"), defaultLeaseTimerInterval)
	if err != nil {
		return Config{}, err
	}
	confirmationsExpireInterval, err := parsePositiveDuration("CONFIRMATIONS_EXPIRE_INTERVAL", os.Getenv("CONFIRMATIONS_EXPIRE_INTERVAL"), defaultConfirmExpireInterval)
	if err != nil {
		return Config{}, err
	}
	nodeOfflineTimeout, err := parsePositiveDuration("NODE_OFFLINE_TIMEOUT", os.Getenv("NODE_OFFLINE_TIMEOUT"), defaultNodeOfflineTimeout)
	if err != nil {
		return Config{}, err
	}
	provisioningTimeout, err := parsePositiveDuration("LEASE_PROVISIONING_TIMEOUT", os.Getenv("LEASE_PROVISIONING_TIMEOUT"), defaultProvisioningTimeout)
	if err != nil {
		return Config{}, err
	}
	usageDeadLetterMaxAttempts := billing.DefaultUsageDeadLetterMaxAttempts
	if raw := strings.TrimSpace(os.Getenv("USAGE_DEAD_LETTER_MAX_ATTEMPTS")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return Config{}, errors.New("USAGE_DEAD_LETTER_MAX_ATTEMPTS must be a positive integer")
		}
		usageDeadLetterMaxAttempts = n
	}
	auditRetentionDays := defaultAuditRetentionDays
	if raw := strings.TrimSpace(os.Getenv("AUDIT_RETENTION_DAYS")); raw != "" {
		days, err := strconv.Atoi(raw)
		if err != nil || days < 1 {
			return Config{}, errors.New("AUDIT_RETENTION_DAYS must be a positive integer")
		}
		auditRetentionDays = days
	}
	auditPruneInterval, err := parsePositiveDuration("AUDIT_PRUNE_INTERVAL", os.Getenv("AUDIT_PRUNE_INTERVAL"), defaultAuditPruneInterval)
	if err != nil {
		return Config{}, err
	}
	notifyNightlyInterval, err := parsePositiveDuration("NOTIFY_NIGHTLY_INTERVAL", os.Getenv("NOTIFY_NIGHTLY_INTERVAL"), defaultNotifyNightlyInterval)
	if err != nil {
		return Config{}, err
	}
	notifyNightlyHour := notify.DefaultNightlyHour
	if raw := strings.TrimSpace(os.Getenv("NOTIFY_NIGHTLY_HOUR")); raw != "" {
		hour, err := strconv.Atoi(raw)
		if err != nil || hour < 0 || hour > 23 {
			return Config{}, errors.New("NOTIFY_NIGHTLY_HOUR must be an integer in 0..23")
		}
		notifyNightlyHour = hour
	}
	eventsRetentionInterval, err := parsePositiveDuration("EVENTS_RETENTION_INTERVAL", os.Getenv("EVENTS_RETENTION_INTERVAL"), defaultEventsRetentionInterval)
	if err != nil {
		return Config{}, err
	}
	webhookInterval, err := parsePositiveDuration("WEBHOOK_INTERVAL", os.Getenv("WEBHOOK_INTERVAL"), defaultWebhookInterval)
	if err != nil {
		return Config{}, err
	}
	slaProbeInterval, err := parsePositiveDuration("SLA_PROBE_INTERVAL", os.Getenv("SLA_PROBE_INTERVAL"), defaultSLAProbeInterval)
	if err != nil {
		return Config{}, err
	}
	slaSettleInterval, err := parsePositiveDuration("SLA_SETTLE_INTERVAL", os.Getenv("SLA_SETTLE_INTERVAL"), defaultSLASettleInterval)
	if err != nil {
		return Config{}, err
	}
	migrationOfferInterval, err := parsePositiveDuration("MIGRATION_OFFER_INTERVAL", os.Getenv("MIGRATION_OFFER_INTERVAL"), defaultMigrationOfferInterval)
	if err != nil {
		return Config{}, err
	}
	gcInterval, err := parsePositiveDuration("GC_INTERVAL", os.Getenv("GC_INTERVAL"), defaultGCInterval)
	if err != nil {
		return Config{}, err
	}
	ledgerVerifyInterval, err := parsePositiveDuration("LEDGER_VERIFY_INTERVAL", os.Getenv("LEDGER_VERIFY_INTERVAL"), defaultLedgerVerifyInterval)
	if err != nil {
		return Config{}, err
	}
	planExpireInterval, err := parsePositiveDuration("PLAN_EXPIRE_INTERVAL", os.Getenv("PLAN_EXPIRE_INTERVAL"), defaultPlanExpireInterval)
	if err != nil {
		return Config{}, err
	}
	planGuaranteeInterval, err := parsePositiveDuration("PLAN_GUARANTEE_INTERVAL", os.Getenv("PLAN_GUARANTEE_INTERVAL"), defaultPlanGuaranteeInterval)
	if err != nil {
		return Config{}, err
	}
	calendarDrainInterval, err := parsePositiveDuration("CALENDAR_DRAIN_INTERVAL", os.Getenv("CALENDAR_DRAIN_INTERVAL"), defaultCalendarDrainInterval)
	if err != nil {
		return Config{}, err
	}
	calendarDrainLead, err := parsePositiveDuration("CALENDAR_DRAIN_LEAD", os.Getenv("CALENDAR_DRAIN_LEAD"), defaultCalendarDrainLead)
	if err != nil {
		return Config{}, err
	}
	lessorReputationInterval, err := parsePositiveDuration("LESSOR_REPUTATION_INTERVAL", os.Getenv("LESSOR_REPUTATION_INTERVAL"), defaultLessorReputationInterval)
	if err != nil {
		return Config{}, err
	}
	nodeRetireInterval, err := parsePositiveDuration("NODE_RETIRE_INTERVAL", os.Getenv("NODE_RETIRE_INTERVAL"), defaultNodeRetireInterval)
	if err != nil {
		return Config{}, err
	}
	// NODE_RETIREMENT_NOTICE_DAYS (B3-07): the node retirement notice period
	// in whole days (DESIGN §9.3 default 30). The server computes
	// effective_at = now + notice; the owner never sets the effective time.
	nodeRetirementNotice := defaultNodeRetirementNotice
	if raw := strings.TrimSpace(os.Getenv("NODE_RETIREMENT_NOTICE_DAYS")); raw != "" {
		days, err := strconv.Atoi(raw)
		if err != nil || days < 1 {
			return Config{}, errors.New("NODE_RETIREMENT_NOTICE_DAYS must be a positive integer number of days")
		}
		nodeRetirementNotice = days
	}
	// OWNER_REVENUE_SHARE_BPS (B3-08): the owner share of the revenue on
	// the owner's node (DESIGN §0.3 decision C), in basis points, 0..10000
	// (default 7000 = 70 %). 0 is a legal value — the platform keeps 100
	// % — so an unset variable (default) is distinct from an explicit 0.
	ownerRevenueShareBPS := billing.DefaultOwnerRevenueShareBPS
	if raw := strings.TrimSpace(os.Getenv("OWNER_REVENUE_SHARE_BPS")); raw != "" {
		bps, err := strconv.Atoi(raw)
		if err != nil || bps < 0 || bps > 10000 {
			return Config{}, errors.New("OWNER_REVENUE_SHARE_BPS must be an integer in 0..10000")
		}
		ownerRevenueShareBPS = bps
	}
	// MARKETDATA_IMPORT (B4-04, C-7): the marketdata.import worker gate —
	// DEFAULT OFF. The market-data feed (the B4 seed-fixture import) is an
	// explicit operator action: no live scraping, no API keys, no network
	// calls in the default config (IMPLEMENTATION §6.20).
	marketDataImport := false
	if raw := strings.TrimSpace(os.Getenv("MARKETDATA_IMPORT")); raw != "" {
		switch strings.ToLower(raw) {
		case "on", "true", "1":
			marketDataImport = true
		case "off", "false", "0":
		default:
			return Config{}, errors.New("MARKETDATA_IMPORT must be on or off")
		}
	}
	marketDataImportInterval, err := parsePositiveDuration("MARKETDATA_IMPORT_INTERVAL", os.Getenv("MARKETDATA_IMPORT_INTERVAL"), defaultMarketDataImportInterval)
	if err != nil {
		return Config{}, err
	}
	// PERF_ENABLED (B5-05): all provider-performance jobs are OFF by default.
	perfEnabled := false
	if raw := strings.TrimSpace(os.Getenv("PERF_ENABLED")); raw != "" {
		switch strings.ToLower(raw) {
		case "on", "true", "1":
			perfEnabled = true
		case "off", "false", "0":
		default:
			return Config{}, errors.New("PERF_ENABLED must be on or off")
		}
	}
	perfHealthInterval, err := parsePositiveDuration("PERF_HEALTH_INTERVAL", os.Getenv("PERF_HEALTH_INTERVAL"), defaultPerfHealthInterval)
	if err != nil {
		return Config{}, err
	}
	perfScoreInterval, err := parsePositiveDuration("PERF_SCORE_INTERVAL", os.Getenv("PERF_SCORE_INTERVAL"), defaultPerfScoreInterval)
	if err != nil {
		return Config{}, err
	}
	perfRetentionInterval, err := parsePositiveDuration("PERF_RETENTION_INTERVAL", os.Getenv("PERF_RETENTION_INTERVAL"), defaultPerfRetentionInterval)
	if err != nil {
		return Config{}, err
	}
	return Config{
		DatabaseURL:                dsn,
		AppBaseURL:                 appBase,
		EndpointDomain:             strings.TrimSpace(os.Getenv("ENDPOINT_DOMAIN")),
		PlatformSigner:             platformSigner,
		WebhookSecretCipher:        webhookSecretCipher,
		Interval:                   interval,
		UsageInterval:              usageInterval,
		RenewalInterval:            renewalInterval,
		LeaseTimerInterval:         leaseTimerInterval,
		ConfirmExpireInterval:      confirmationsExpireInterval,
		NodeOfflineTimeout:         nodeOfflineTimeout,
		ProvisioningTimeout:        provisioningTimeout,
		UsageDeadLetterMaxAttempts: usageDeadLetterMaxAttempts,
		AuditRetentionDays:         auditRetentionDays,
		AuditPruneInterval:         auditPruneInterval,
		NotifyNightlyInterval:      notifyNightlyInterval,
		NotifyNightlyHour:          notifyNightlyHour,
		EventsRetentionInterval:    eventsRetentionInterval,
		WebhookInterval:            webhookInterval,
		SLAProbeInterval:           slaProbeInterval,
		SLASettleInterval:          slaSettleInterval,
		MigrationOfferInterval:     migrationOfferInterval,
		GCInterval:                 gcInterval,
		LedgerVerifyInterval:       ledgerVerifyInterval,
		PlanExpireInterval:         planExpireInterval,
		PlanGuaranteeInterval:      planGuaranteeInterval,
		CalendarDrainInterval:      calendarDrainInterval,
		CalendarDrainLead:          calendarDrainLead,
		LessorReputationInterval:   lessorReputationInterval,
		NodeRetireInterval:         nodeRetireInterval,
		RetirementNoticeDays:       nodeRetirementNotice,
		OwnerRevenueShareBPS:       ownerRevenueShareBPS,
		MarketDataImport:           marketDataImport,
		MarketDataImportInterval:   marketDataImportInterval,
		PerfEnabled:                perfEnabled,
		PerfHealthInterval:         perfHealthInterval,
		PerfScoreInterval:          perfScoreInterval,
		PerfRetentionInterval:      perfRetentionInterval,
		Now:                        time.Now,
		Logger:                     slog.Default(),
	}, nil
}

func runLoop(ctx context.Context, cfg Config) error {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.AppBaseURL == "" {
		cfg.AppBaseURL = "https://app.ql.example"
	}
	if cfg.Interval <= 0 {
		cfg.Interval = defaultBillingInterval
	}
	if cfg.UsageInterval <= 0 {
		cfg.UsageInterval = defaultUsageInterval
	}
	if cfg.RenewalInterval <= 0 {
		cfg.RenewalInterval = defaultRenewalInterval
	}
	if cfg.LeaseTimerInterval <= 0 {
		cfg.LeaseTimerInterval = defaultLeaseTimerInterval
	}
	if cfg.ConfirmExpireInterval <= 0 {
		cfg.ConfirmExpireInterval = defaultConfirmExpireInterval
	}
	if cfg.NodeOfflineTimeout <= 0 {
		cfg.NodeOfflineTimeout = defaultNodeOfflineTimeout
	}
	if cfg.ProvisioningTimeout <= 0 {
		cfg.ProvisioningTimeout = defaultProvisioningTimeout
	}
	if cfg.AuditRetentionDays <= 0 {
		cfg.AuditRetentionDays = defaultAuditRetentionDays
	}
	if cfg.AuditPruneInterval <= 0 {
		cfg.AuditPruneInterval = defaultAuditPruneInterval
	}
	if cfg.NotifyNightlyInterval <= 0 {
		cfg.NotifyNightlyInterval = defaultNotifyNightlyInterval
	}
	if cfg.NotifyNightlyHour < 0 || cfg.NotifyNightlyHour > 23 {
		cfg.NotifyNightlyHour = notify.DefaultNightlyHour
	}
	if cfg.EventsRetentionInterval <= 0 {
		cfg.EventsRetentionInterval = defaultEventsRetentionInterval
	}
	if cfg.WebhookInterval <= 0 {
		cfg.WebhookInterval = defaultWebhookInterval
	}
	if cfg.SLAProbeInterval <= 0 {
		cfg.SLAProbeInterval = defaultSLAProbeInterval
	}
	if cfg.SLASettleInterval <= 0 {
		cfg.SLASettleInterval = defaultSLASettleInterval
	}
	if cfg.MigrationOfferInterval <= 0 {
		cfg.MigrationOfferInterval = defaultMigrationOfferInterval
	}
	if cfg.GCInterval <= 0 {
		cfg.GCInterval = defaultGCInterval
	}
	if cfg.LedgerVerifyInterval <= 0 {
		cfg.LedgerVerifyInterval = defaultLedgerVerifyInterval
	}
	if cfg.PlanExpireInterval <= 0 {
		cfg.PlanExpireInterval = defaultPlanExpireInterval
	}
	if cfg.PlanGuaranteeInterval <= 0 {
		cfg.PlanGuaranteeInterval = defaultPlanGuaranteeInterval
	}
	if cfg.CalendarDrainInterval <= 0 {
		cfg.CalendarDrainInterval = defaultCalendarDrainInterval
	}
	if cfg.CalendarDrainLead <= 0 {
		cfg.CalendarDrainLead = defaultCalendarDrainLead
	}
	if cfg.LessorReputationInterval <= 0 {
		cfg.LessorReputationInterval = defaultLessorReputationInterval
	}
	if cfg.NodeRetireInterval <= 0 {
		cfg.NodeRetireInterval = defaultNodeRetireInterval
	}
	if cfg.RetirementNoticeDays <= 0 {
		cfg.RetirementNoticeDays = defaultNodeRetirementNotice
	}
	if cfg.MarketDataImportInterval <= 0 {
		cfg.MarketDataImportInterval = defaultMarketDataImportInterval
	}
	if cfg.PerfHealthInterval <= 0 {
		cfg.PerfHealthInterval = defaultPerfHealthInterval
	}
	if cfg.PerfScoreInterval <= 0 {
		cfg.PerfScoreInterval = defaultPerfScoreInterval
	}
	if cfg.PerfRetentionInterval <= 0 {
		cfg.PerfRetentionInterval = defaultPerfRetentionInterval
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
	billingSvc, err := billing.NewService(pool, catalog, billing.Config{
		Now: cfg.Now, PlatformSigner: cfg.PlatformSigner,
		OwnerRevenueShareBPS:       cfg.OwnerRevenueShareBPS,
		UsageDeadLetterMaxAttempts: cfg.UsageDeadLetterMaxAttempts,
	})
	if err != nil {
		return err
	}
	leaseSvc, err := lease.NewRenewalService(pool, catalog, lease.Config{
		AppBaseURL: cfg.AppBaseURL,
		Now:        cfg.Now,
		// B3-08: renewal-tick / suspended-release / scheduling-fail
		// settlements attribute owner revenue in the same transaction.
		OwnerRevenueShareBPS: cfg.OwnerRevenueShareBPS,
		NodeOfflineTimeout:   cfg.NodeOfflineTimeout,
		ProvisioningTimeout:  cfg.ProvisioningTimeout,
	})
	if err != nil {
		return err
	}
	store := db.NewStore(pool)
	reportSvc, err := reports.NewService(pool, catalog, reports.Config{
		Now:                  cfg.Now,
		MarketDataMaxAgeDays: defaultMarketDataMaxAgeDaysReport,
	})
	if err != nil {
		return err
	}
	notifySvc, err := notify.NewService(cfg.Logger, &notify.WebhookNotifier{Timeout: 10 * time.Second})
	if err != nil {
		return err
	}
	lessorSvc, err := lessor.NewService(store, lessor.Config{
		AppBaseURL:       cfg.AppBaseURL,
		Catalog:          workerLessorCatalog{cat: catalog},
		Now:              cfg.Now,
		DrainLead:        cfg.CalendarDrainLead,
		RetirementNotice: time.Duration(cfg.RetirementNoticeDays) * 24 * time.Hour,
		// B3-08: the payout stub records requests only (no rail, no real
		// money — IMPLEMENTATION §6.16).
		PayoutRail: db.NewPayoutStub(store),
	})
	if err != nil {
		return err
	}
	eventsSvc, err := eventbus.NewService(store, nil, eventbus.Config{Now: cfg.Now})
	if err != nil {
		return err
	}
	if cfg.WebhookSecretCipher == nil {
		return errors.New("webhook secret cipher is required: set WEBHOOK_SECRET_KEY_FILE to the dev-only local key file (production KMS is a launch-gate item)")
	}
	cfg.Logger.Warn("DEV-only local webhook secret key-file provider is enabled; configure a KMS provider before production")
	webhookSvc, err := eventbus.NewWebhookService(store, eventbus.WebhookConfig{
		Now: cfg.Now, Logger: cfg.Logger,
		Encrypter: cfg.WebhookSecretCipher, Decrypter: cfg.WebhookSecretCipher,
	})
	if err != nil {
		return err
	}
	slaSvc, err := sla.NewService(pool, sla.Config{Now: cfg.Now, EndpointDomain: cfg.EndpointDomain, OwnerRevenueShareBPS: cfg.OwnerRevenueShareBPS})
	if err != nil {
		return err
	}

	cfg.Logger.Info("worker started",
		"billing_interval", cfg.Interval.String(),
		"usage_interval", cfg.UsageInterval.String(),
		"renewal_interval", cfg.RenewalInterval.String(),
		"lease_timer_interval", cfg.LeaseTimerInterval.String(),
		"confirmations_expire_interval", cfg.ConfirmExpireInterval.String(),
		"node_offline_timeout", cfg.NodeOfflineTimeout.String(),
		"lease_provisioning_timeout", cfg.ProvisioningTimeout.String(),
		"events_retention_interval", cfg.EventsRetentionInterval.String(),
		"audit_retention_days", cfg.AuditRetentionDays,
		"audit_prune_interval", cfg.AuditPruneInterval.String(),
		"notify_nightly_interval", cfg.NotifyNightlyInterval.String(),
		"notify_nightly_hour", cfg.NotifyNightlyHour,
		"webhook_interval", cfg.WebhookInterval.String(),
		"sla_probe_interval", cfg.SLAProbeInterval.String(),
		"sla_settle_interval", cfg.SLASettleInterval.String(),
		"migration_offer_interval", cfg.MigrationOfferInterval.String(),
		"gc_interval", cfg.GCInterval.String(),
		"ledger_verify_interval", cfg.LedgerVerifyInterval.String(),
		"plan_expire_interval", cfg.PlanExpireInterval.String(),
		"plan_guarantee_interval", cfg.PlanGuaranteeInterval.String(),
		"calendar_drain_interval", cfg.CalendarDrainInterval.String(),
		"calendar_drain_lead", cfg.CalendarDrainLead.String(),
		"lessor_reputation_interval", cfg.LessorReputationInterval.String(),
		"node_retire_interval", cfg.NodeRetireInterval.String(),
		"perf_enabled", cfg.PerfEnabled,
		"perf_health_interval", cfg.PerfHealthInterval.String(),
		"perf_score_interval", cfg.PerfScoreInterval.String(),
		"perf_retention_interval", cfg.PerfRetentionInterval.String())
	runAll := func() {
		if err := runBillingTick(ctx, pool, billingSvc, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("billing.hourly failed", "error", err)
		}
		if err := runUsageIngestTick(ctx, pool, billingSvc, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("usage.ingest failed", "error", err)
		}
		if err := runRenewalTick(ctx, pool, leaseSvc, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("renewal.evaluate failed", "error", err)
		}
		if err := runLeaseTimerTick(ctx, pool, leaseSvc, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("lease.timers failed", "error", err)
		}
		if err := runConfirmationsExpireTick(ctx, pool, store, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("confirmations.expire failed", "error", err)
		}
		if err := runEventsRetentionTick(ctx, pool, eventsSvc, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("events.retention failed", "error", err)
		}
		if err := runAuditPruneTick(ctx, pool, store, cfg.AuditRetentionDays, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("audit.prune failed", "error", err)
		}
		if err := runNotifyNightlyTick(ctx, pool, store, reportSvc, notifySvc, cfg.NotifyNightlyHour, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("notify.nightly failed", "error", err)
		}
		if err := runWebhookTick(ctx, pool, webhookSvc, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("events.webhooks failed", "error", err)
		}
		if err := runSLAProbeTick(ctx, pool, slaSvc, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("sla.probe failed", "error", err)
		}
		if err := runSLASettleTick(ctx, pool, slaSvc, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("sla.settle failed", "error", err)
		}
		if err := runMigrationOfferTick(ctx, pool, leaseSvc, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("migration.offer failed", "error", err)
		}
		if err := runGCTick(ctx, pool, store, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("auth.gc failed", "error", err)
		}
		if err := runLedgerVerifyTick(ctx, pool, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("ledger.verify failed", "error", err)
		}
		if err := runPlanExpireTick(ctx, pool, billingSvc, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("plan.expire failed", "error", err)
		}
		if err := runPlanGuaranteeTick(ctx, pool, billingSvc, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("plan.guarantee failed", "error", err)
		}
		if err := runCalendarDrainTick(ctx, pool, lessorSvc, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("calendar.drain failed", "error", err)
		}
		if err := runLessorReputationTick(ctx, pool, lessorSvc, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("lessor.reputation failed", "error", err)
		}
		if err := runNodeRetireTick(ctx, pool, lessorSvc, cfg.Logger); err != nil && ctx.Err() == nil {
			cfg.Logger.Error("node.retire failed", "error", err)
		}
		if cfg.MarketDataImport {
			if err := runMarketDataImportTick(ctx, pool, store, cfg.Now, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("marketdata.import failed", "error", err)
			}
		}
		if cfg.PerfEnabled {
			if err := runPerfHealthTick(ctx, pool, cfg.EndpointDomain, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("perf.health failed", "error", err)
			}
			if err := runPerfScoreTick(ctx, pool, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("perf.score failed", "error", err)
			}
			if err := runPerfRetentionTick(ctx, pool, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("perf.retention failed", "error", err)
			}
		}
	}
	runAll()
	billingTicker := time.NewTicker(cfg.Interval)
	defer billingTicker.Stop()
	usageTicker := time.NewTicker(cfg.UsageInterval)
	defer usageTicker.Stop()
	renewalTicker := time.NewTicker(cfg.RenewalInterval)
	defer renewalTicker.Stop()
	leaseTimerTicker := time.NewTicker(cfg.LeaseTimerInterval)
	defer leaseTimerTicker.Stop()
	confirmationsExpireTicker := time.NewTicker(cfg.ConfirmExpireInterval)
	defer confirmationsExpireTicker.Stop()
	eventsRetentionTicker := time.NewTicker(cfg.EventsRetentionInterval)
	defer eventsRetentionTicker.Stop()
	auditPruneTicker := time.NewTicker(cfg.AuditPruneInterval)
	defer auditPruneTicker.Stop()
	notifyNightlyTicker := time.NewTicker(cfg.NotifyNightlyInterval)
	defer notifyNightlyTicker.Stop()
	webhookTicker := time.NewTicker(cfg.WebhookInterval)
	defer webhookTicker.Stop()
	slaProbeTicker := time.NewTicker(cfg.SLAProbeInterval)
	defer slaProbeTicker.Stop()
	slaSettleTicker := time.NewTicker(cfg.SLASettleInterval)
	defer slaSettleTicker.Stop()
	migrationTicker := time.NewTicker(cfg.MigrationOfferInterval)
	defer migrationTicker.Stop()
	gcTicker := time.NewTicker(cfg.GCInterval)
	defer gcTicker.Stop()
	ledgerVerifyTicker := time.NewTicker(cfg.LedgerVerifyInterval)
	defer ledgerVerifyTicker.Stop()
	planExpireTicker := time.NewTicker(cfg.PlanExpireInterval)
	defer planExpireTicker.Stop()
	planGuaranteeTicker := time.NewTicker(cfg.PlanGuaranteeInterval)
	defer planGuaranteeTicker.Stop()
	calendarDrainTicker := time.NewTicker(cfg.CalendarDrainInterval)
	defer calendarDrainTicker.Stop()
	lessorReputationTicker := time.NewTicker(cfg.LessorReputationInterval)
	defer lessorReputationTicker.Stop()
	nodeRetireTicker := time.NewTicker(cfg.NodeRetireInterval)
	defer nodeRetireTicker.Stop()
	// The marketdata.import ticker is created ONLY when the gate is on:
	// the select receives from a nil channel otherwise (a nil channel
	// blocks forever — the default-off deployment never runs the feed;
	// IMPLEMENTATION §6.20).
	var marketDataTick <-chan time.Time
	if cfg.MarketDataImport {
		marketDataTicker := time.NewTicker(cfg.MarketDataImportInterval)
		defer marketDataTicker.Stop()
		marketDataTick = marketDataTicker.C
	}
	// All perf jobs are gated OFF by default (PERF_ENABLED=on turns them on);
	// the perf.health ticker exists only when the gate is on.
	var (
		perfHealthTick    <-chan time.Time
		perfScoreTick     <-chan time.Time
		perfRetentionTick <-chan time.Time
	)
	if cfg.PerfEnabled {
		perfHealthTicker := time.NewTicker(cfg.PerfHealthInterval)
		defer perfHealthTicker.Stop()
		perfHealthTick = perfHealthTicker.C
		perfScoreTicker := time.NewTicker(cfg.PerfScoreInterval)
		defer perfScoreTicker.Stop()
		perfScoreTick = perfScoreTicker.C
		perfRetentionTicker := time.NewTicker(cfg.PerfRetentionInterval)
		defer perfRetentionTicker.Stop()
		perfRetentionTick = perfRetentionTicker.C
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-billingTicker.C:
			if err := runBillingTick(ctx, pool, billingSvc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("billing.hourly failed", "error", err)
			}
		case <-usageTicker.C:
			if err := runUsageIngestTick(ctx, pool, billingSvc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("usage.ingest failed", "error", err)
			}
		case <-renewalTicker.C:
			if err := runRenewalTick(ctx, pool, leaseSvc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("renewal.evaluate failed", "error", err)
			}
		case <-leaseTimerTicker.C:
			if err := runLeaseTimerTick(ctx, pool, leaseSvc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("lease.timers failed", "error", err)
			}
		case <-confirmationsExpireTicker.C:
			if err := runConfirmationsExpireTick(ctx, pool, store, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("confirmations.expire failed", "error", err)
			}
		case <-eventsRetentionTicker.C:
			if err := runEventsRetentionTick(ctx, pool, eventsSvc, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("events.retention failed", "error", err)
			}
		case <-auditPruneTicker.C:
			if err := runAuditPruneTick(ctx, pool, store, cfg.AuditRetentionDays, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("audit.prune failed", "error", err)
			}
		case <-notifyNightlyTicker.C:
			if err := runNotifyNightlyTick(ctx, pool, store, reportSvc, notifySvc, cfg.NotifyNightlyHour, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("notify.nightly failed", "error", err)
			}
		case <-webhookTicker.C:
			if err := runWebhookTick(ctx, pool, webhookSvc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("events.webhooks failed", "error", err)
			}
		case <-slaProbeTicker.C:
			if err := runSLAProbeTick(ctx, pool, slaSvc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("sla.probe failed", "error", err)
			}
		case <-slaSettleTicker.C:
			if err := runSLASettleTick(ctx, pool, slaSvc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("sla.settle failed", "error", err)
			}
		case <-migrationTicker.C:
			if err := runMigrationOfferTick(ctx, pool, leaseSvc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("migration.offer failed", "error", err)
			}
		case <-gcTicker.C:
			if err := runGCTick(ctx, pool, store, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("auth.gc failed", "error", err)
			}
		case <-ledgerVerifyTicker.C:
			if err := runLedgerVerifyTick(ctx, pool, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("ledger.verify failed", "error", err)
			}
		case <-planExpireTicker.C:
			if err := runPlanExpireTick(ctx, pool, billingSvc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("plan.expire failed", "error", err)
			}
		case <-planGuaranteeTicker.C:
			if err := runPlanGuaranteeTick(ctx, pool, billingSvc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("plan.guarantee failed", "error", err)
			}
		case <-calendarDrainTicker.C:
			if err := runCalendarDrainTick(ctx, pool, lessorSvc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("calendar.drain failed", "error", err)
			}
		case <-lessorReputationTicker.C:
			if err := runLessorReputationTick(ctx, pool, lessorSvc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("lessor.reputation failed", "error", err)
			}
		case <-nodeRetireTicker.C:
			if err := runNodeRetireTick(ctx, pool, lessorSvc, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("node.retire failed", "error", err)
			}
		case <-marketDataTick:
			if err := runMarketDataImportTick(ctx, pool, store, cfg.Now, cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("marketdata.import failed", "error", err)
			}
		case <-perfHealthTick:
			if err := runPerfHealthTick(ctx, pool, cfg.EndpointDomain, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("perf.health failed", "error", err)
			}
		case <-perfScoreTick:
			if err := runPerfScoreTick(ctx, pool, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("perf.score failed", "error", err)
			}
		case <-perfRetentionTick:
			if err := runPerfRetentionTick(ctx, pool, cfg.Now().UTC(), cfg.Logger); err != nil && ctx.Err() == nil {
				cfg.Logger.Error("perf.retention failed", "error", err)
			}
		}
	}
}

// runPerfScoreTick runs the 'perf.score' worker (B5-07) under the
// worker:perf.score advisory lock: each board is scored in one transaction
// (lock board_state, build, snapshot, trail rows, state update).
func runPerfScoreTick(ctx context.Context, pool *pgxpool.Pool, now time.Time, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, perfScoreJobLockKey, logger, func(ctx context.Context) error {
		res, err := perfstore.RunScoreTick(ctx, perfstore.New(pool).BoardRepo(), now, logger)
		if res.Snapshots > 0 || res.Changes > 0 {
			logger.Info("perf.score tick",
				"boards", res.Boards, "snapshots", res.Snapshots, "changes", res.Changes)
		}
		return err
	})
}

// runPerfRetentionTick runs the daily 'perf.retention' worker (B5-07) under
// the worker:perf.retention advisory lock.
func runPerfRetentionTick(ctx context.Context, pool *pgxpool.Pool, now time.Time, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, perfRetentionJobLockKey, logger, func(ctx context.Context) error {
		res, err := perfstore.New(pool).RunRetentionTick(ctx, now)
		if res.PerfSamplesDeleted > 0 || res.BoardSnapshotsDeleted > 0 {
			logger.Info("perf.retention tick",
				"perf_samples_deleted", res.PerfSamplesDeleted,
				"board_snapshots_deleted", res.BoardSnapshotsDeleted)
		}
		return err
	})
}

// runPerfHealthTick runs the 'perf.health' worker (B5-05) under the
// worker:perf.health advisory lock: every active pool deployment gets an
// HTTP /health probe (any answer below 500 is good), perf.NextHealth applies
// the 2-miss / 2-good / two-failed-chat rules and deployment_health is
// updated. All-failed ticks over at least three deployments write nothing.
func runPerfHealthTick(ctx context.Context, pool *pgxpool.Pool, endpointDomain string, now time.Time, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, perfHealthJobLockKey, logger, func(ctx context.Context) error {
		res, err := perfstore.RunHealthTick(ctx, perfstore.New(pool), &sla.HTTPProber{Timeout: 5 * time.Second}, endpointDomain, now, logger)
		if err != nil {
			return err
		}
		if res.SkippedAllFailed {
			return nil
		}
		if res.Written > 0 {
			logger.Info("perf.health tick",
				"checked", res.Checked,
				"written", res.Written,
				"up", res.Up,
				"down", res.Down)
		}
		return nil
	})
}

// runLedgerVerifyTick re-verifies every region's hash chain and logs an
// explicit alert per broken region (audit M6). It never mutates the ledger.
func runLedgerVerifyTick(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, ledgerVerifyJobLockKey, logger, func(ctx context.Context) error {
		regions, err := db.New(pool).ListRegionIDs(ctx)
		if err != nil {
			return fmt.Errorf("list regions: %w", err)
		}
		var failures []error
		for _, regionID := range regions {
			tail, err := ledger.VerifyRegionTail(ctx, pool, regionID)
			if err != nil {
				logger.Error("ALERT ledger chain verification FAILED",
					"region_id", regionID, "tail_seq", tail, "error", err)
				failures = append(failures, fmt.Errorf("region %s: %w", regionID, err))
				continue
			}
			logger.Debug("ledger.verify region ok", "region_id", regionID, "tail_seq", tail)
		}
		return errors.Join(failures...)
	})
}

// runGCTick prunes expired signed-request nonces and idempotency records
// (audit L1). Nonces beyond the 300s skew window are still retained for 10
// minutes; idempotency records follow the 24h TTL.
func runGCTick(ctx context.Context, pool *pgxpool.Pool, store *db.Store, now time.Time, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, gcJobLockKey, logger, func(ctx context.Context) error {
		nonces, err := store.DeleteExpiredNonces(ctx, now.Add(-nonceRetention))
		if err != nil {
			return fmt.Errorf("delete expired nonces: %w", err)
		}
		idem, err := store.DeleteExpiredIdempotency(ctx, now.Add(-idempotencyRetention))
		if err != nil {
			return fmt.Errorf("delete expired idempotency: %w", err)
		}
		if nonces > 0 || idem > 0 {
			logger.Info("auth.gc pruned rows",
				"request_nonces_deleted", nonces,
				"idempotency_deleted", idem)
		}
		return nil
	})
}

// runJobWithLock runs fn while holding a session-level advisory lock for job,
// so at most one worker instance processes that job at a time.
func runJobWithLock(ctx context.Context, pool *pgxpool.Pool, job string, logger *slog.Logger, fn func(context.Context) error) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire worker connection: %w", err)
	}
	defer conn.Release()

	var locked bool
	if err := conn.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtextextended($1, 0))`, job).Scan(&locked); err != nil {
		return fmt.Errorf("acquire %s advisory lock: %w", job, err)
	}
	if !locked {
		logger.Debug(job + " skipped: another worker holds the lock")
		return nil
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := conn.Exec(unlockCtx,
			`SELECT pg_advisory_unlock(hashtextextended($1, 0))`, job); err != nil {
			logger.Warn(job+" advisory unlock failed", "error", err)
		}
	}()
	return fn(ctx)
}

func runUsageIngestTick(ctx context.Context, pool *pgxpool.Pool, svc *billing.Service, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, usageJobLockKey, logger, func(ctx context.Context) error {
		results, err := svc.RunUsageIngest(ctx)
		for _, res := range results {
			logger.Info("usage.ingest charged batch",
				"node_id", res.NodeID,
				"batch_id", res.BatchID,
				"lease_id", res.LeaseID,
				"tokens_in", res.TokensIn,
				"tokens_out", res.TokensOut,
				"tokens_cache", res.TokensCache,
				"charged", res.Charged.String(),
				"absorbed", res.Absorbed.String(),
				"throttled", res.Throttled,
				"events", res.Events)
		}
		return err
	})
}

func runBillingTick(ctx context.Context, pool *pgxpool.Pool, svc *billing.Service, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, billingJobLockKey, logger, func(ctx context.Context) error {
		results, err := svc.RunHourly(ctx)
		if err != nil {
			return err
		}
		for _, res := range results {
			logger.Info("billing.hourly settled lease",
				"lease_id", res.LeaseID,
				"hold_id", res.HoldID,
				"charged_hours", res.ChargedHours,
				"skipped_down_hours", res.SkippedDownHours,
				"charged", res.Charged.String(),
				"captured", res.Captured.String(),
				"released", res.Released.String(),
				"period_closed", res.PeriodClosed)
		}
		return nil
	})
}

// runPlanExpireTick settles expired plans (B2-06): the plan.expire job runs
// PLAN_EXPIRE_INTERVAL (default 5 minutes) under the worker:plan.expire
// advisory lock. Settlement is idempotent and concurrent-safe in the
// billing service (the guarded settle write is one-shot); the tick logs
// one line per settled plan. A tampered plan reports an error without
// blocking the healthy plans (see billing.RunPlanExpiry).
func runPlanExpireTick(ctx context.Context, pool *pgxpool.Pool, svc *billing.Service, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, planExpireJobLockKey, logger, func(ctx context.Context) error {
		results, err := svc.RunPlanExpiry(ctx)
		for _, res := range results {
			logger.Info("plan.expire settled plan",
				"contract_id", res.ContractID,
				"refund", res.Refund.String(),
				"currency", res.Currency,
				"charge_id", res.ChargeID,
				"ledger_seq", res.LedgerSeq,
				"revoked_keys", res.RevokedKeys,
				"revoked_sessions", res.RevokedSessions,
				"events", res.Events)
		}
		return err
	})
}

// runPlanGuaranteeTick credits breached throughput-guarantee windows
// (B2-07): the plan.guarantee job runs PLAN_GUARANTEE_INTERVAL (default 5
// minutes) under the worker:plan.guarantee advisory lock. Per-window credits
// are idempotent and concurrent-safe in the billing service (the PK-deduped
// claim insert is one-shot); the tick logs one line per credited window. A
// tampered or drifted plan reports an error without blocking the healthy
// plans (see billing.RunPlanGuarantee).
func runPlanGuaranteeTick(ctx context.Context, pool *pgxpool.Pool, svc *billing.Service, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, planGuaranteeJobLockKey, logger, func(ctx context.Context) error {
		results, err := svc.RunPlanGuarantee(ctx)
		for _, res := range results {
			logger.Info("plan.guarantee credited window",
				"contract_id", res.ContractID,
				"window_start", res.WindowStart.Format(time.RFC3339),
				"window_end", res.WindowEnd.Format(time.RFC3339),
				"tier_percent", res.TierPercent,
				"credit", res.Credit.String(),
				"currency", res.Currency,
				"charge_id", res.ChargeID,
				"ledger_seq", res.LedgerSeq)
		}
		return err
	})
}

func runRenewalTick(ctx context.Context, pool *pgxpool.Pool, svc *lease.Service, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, renewalJobLockKey, logger, func(ctx context.Context) error {
		results, err := svc.RunRenewalEvaluation(ctx)
		for _, res := range results {
			logger.Info("renewal.evaluate outcome",
				"lease_id", res.LeaseID,
				"action", res.Action,
				"mode", res.Mode,
				"reason_code", res.ReasonCode,
				"renew_period_days", res.RenewPeriodDays,
				"hold", res.Hold.String(),
				"hold_id", res.HoldID,
				"confirmation_id", res.ConfirmationID,
				"ledger_seq", res.LedgerSeq)
		}
		return err
	})
}

// runConfirmationsExpireTick runs the confirmations.expire job
// (IMPLEMENTATION §4.2) under the worker:confirmations.expire advisory lock:
// pending confirmations past their deadline become expired with a
// confirmation.expired event and audit row in one transaction per row.
func runConfirmationsExpireTick(ctx context.Context, pool *pgxpool.Pool, store *db.Store, now time.Time, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, confirmExpireJobLockKey, logger, func(ctx context.Context) error {
		expired, err := store.ExpireDueConfirmations(ctx, now.UTC())
		if len(expired) > 0 {
			logger.Info("confirmations.expire expired rows", "expired", len(expired))
		}
		return err
	})
}

func runWebhookTick(ctx context.Context, pool *pgxpool.Pool, svc *eventbus.WebhookService, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, webhookJobLockKey, logger, func(ctx context.Context) error {
		// Key rotation path (audit M5): re-encrypt rows sealed under an older
		// KEK before delivery. Decrypt failures are audited in the service and
		// the cursor advances past bad rows so rotation can converge.
		rot, rotErr := svc.ReencryptSecrets(ctx)
		if rot.Reencrypted > 0 || rot.Failed > 0 || rotErr != nil {
			logger.Info("events.webhooks secret reencrypt",
				"scanned", rot.Scanned,
				"reencrypted", rot.Reencrypted,
				"failed", rot.Failed,
				"error", rotErr)
		}
		if rotErr != nil {
			return rotErr
		}
		res, err := svc.RunDeliveries(ctx)
		if res.Enqueued > 0 || res.Delivered > 0 || res.Retried > 0 || res.Failed > 0 || err != nil {
			logger.Info("events.webhooks tick",
				"subscriptions_scanned", res.Subscriptions,
				"enqueued", res.Enqueued,
				"delivered", res.Delivered,
				"retried", res.Retried,
				"failed", res.Failed,
				"error", err)
		}
		return err
	})
}

// runAuditPruneTick deletes audit_log rows older than AUDIT_RETENTION_DAYS
// (default 365 days) under the worker:audit.prune advisory lock.
func runAuditPruneTick(ctx context.Context, pool *pgxpool.Pool, store *db.Store, retentionDays int, now time.Time, logger *slog.Logger) error {
	if retentionDays < 1 {
		retentionDays = defaultAuditRetentionDays
	}
	return runJobWithLock(ctx, pool, auditPruneJobLockKey, logger, func(ctx context.Context) error {
		cutoff := now.UTC().AddDate(0, 0, -retentionDays)
		deleted, err := store.DeleteAuditLogBefore(ctx, cutoff)
		if err != nil {
			return fmt.Errorf("audit.prune: %w", err)
		}
		if deleted > 0 {
			logger.Info("audit.prune deleted rows",
				"deleted", deleted,
				"cutoff", cutoff.Format(time.RFC3339),
				"retention_days", retentionDays)
		}
		return nil
	})
}

func runEventsRetentionTick(ctx context.Context, pool *pgxpool.Pool, svc *eventbus.Service, now time.Time, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, eventsRetentionJobLockKey, logger, func(ctx context.Context) error {
		before := now.UTC().Add(-eventbus.Retention)
		deleted, err := svc.Prune(ctx, before)
		if err != nil {
			return err
		}
		deletedDeliveries, derr := svc.PruneWebhookDeliveries(ctx, before)
		if derr != nil {
			return derr
		}
		if deleted > 0 || deletedDeliveries > 0 {
			logger.Info("events.retention pruned rows",
				"events_deleted", deleted,
				"webhook_deliveries_deleted", deletedDeliveries,
				"before", before.Format(time.RFC3339))
		}
		return nil
	})
}

func runSLAProbeTick(ctx context.Context, pool *pgxpool.Pool, svc *sla.Service, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, slaProbeJobLockKey, logger, func(ctx context.Context) error {
		results, err := svc.RunPlatformProbes(ctx)
		for _, res := range results {
			if res.StatusChanged || !res.Up {
				logger.Info("sla.probe sample",
					"lease_id", res.LeaseID,
					"up", res.Up,
					"inserted", res.Inserted,
					"sla_status", res.SLAStatus,
					"status_changed", res.StatusChanged)
			}
		}
		return err
	})
}

func runSLASettleTick(ctx context.Context, pool *pgxpool.Pool, svc *sla.Service, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, slaSettleJobLockKey, logger, func(ctx context.Context) error {
		results, err := svc.RunSettlement(ctx)
		for _, res := range results {
			if res.CreditApplied {
				logger.Info("sla.settle credit applied",
					"lease_id", res.LeaseID,
					"period_start", res.PeriodStart.Format(time.RFC3339),
					"period_end", res.PeriodEnd.Format(time.RFC3339),
					"credit_percent", res.CreditPercent.String(),
					"credit_amount", res.CreditAmount.String(),
					"charge_id", res.ChargeID,
					"ledger_seq", res.LedgerSeq)
			}
		}
		return err
	})
}

func runMigrationOfferTick(ctx context.Context, pool *pgxpool.Pool, svc *lease.Service, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, migrationOfferJobLockKey, logger, func(ctx context.Context) error {
		results, err := svc.RunOutageMigrationOffers(ctx)
		for _, res := range results {
			logger.Info("migration.offer emitted",
				"lease_id", res.LeaseID,
				"offer_id", res.OfferID,
				"source_node_id", res.SourceNodeID,
				"target_node_id", res.TargetNodeID,
				"version", res.Version,
				"ledger_seq", res.LedgerSeq,
				"outage_minutes", res.OutageMinutes,
				"migrate_offer_after_min", res.MigrateOfferAfterMin)
		}
		return err
	})
}

func runLeaseTimerTick(ctx context.Context, pool *pgxpool.Pool, svc *lease.Service, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, leaseTimerJobLockKey, logger, func(ctx context.Context) error {
		results, err := svc.RunLeaseTimers(ctx)
		for _, res := range results {
			logger.Info("lease.timers transitioned lease",
				"lease_id", res.LeaseID,
				"from", string(res.From),
				"to", string(res.To),
				"event_type", res.EventType,
				"version", res.Version,
				"ledger_seq", res.LedgerSeq)
		}
		return err
	})
}

// runCalendarDrainTick runs the 'calendar.drain' worker (B3-04, IMPLEMENTATION
// §6.15) under the worker:calendar.drain advisory lock: declared self_use
// windows due for drain flip to 'draining' (the node's desired state starts
// carrying the gateway drain flag), windows at starts_at flip to 'active'
// (node.self_use_started) and windows past ends_at flip to 'cancelled'
// (node.self_use_ended — the node is back to sale). Every transition is a
// guarded UPDATE (one winner; reruns and duplicate control reports are
// idempotent no-ops). The tick logs one line only when a window moved.
func runCalendarDrainTick(ctx context.Context, pool *pgxpool.Pool, svc *lessor.Service, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, calendarDrainJobLockKey, logger, func(ctx context.Context) error {
		res, err := svc.RunCalendarDrain(ctx)
		if err != nil {
			return err
		}
		if res.Draining > 0 || res.Started > 0 || res.Ended > 0 {
			logger.Info("calendar.drain tick",
				"draining", res.Draining,
				"started", res.Started,
				"ended", res.Ended)
		}
		return nil
	})
}

// runLessorReputationTick runs the 'lessor.reputation' worker (B3-06,
// IMPLEMENTATION §6.15) under the worker:lessor.reputation advisory lock:
// every lessor profile is recomputed FROM SCRATCH over the trailing 30-day
// window on the tick clock (raw = Σ event deltas, clamped to 0..100;
// uptime_pct per the DECISIONS B3-06 formula, NULL when no declared
// sellable seconds). Deterministic and idempotent: a no-change rerun writes
// nothing; a per-owner failure is joined without poisoning the healthy
// owners. The tick logs one line only when a profile changed.
func runLessorReputationTick(ctx context.Context, pool *pgxpool.Pool, svc *lessor.Service, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, lessorReputationJobLockKey, logger, func(ctx context.Context) error {
		res, err := svc.RunLessorReputation(ctx)
		if err != nil {
			return err
		}
		if res.Updated > 0 {
			logger.Info("lessor.reputation tick",
				"owners", res.Owners,
				"updated", res.Updated)
		}
		return nil
	})
}

// runNodeRetireTick runs the 'node.retire' worker (B3-07, IMPLEMENTATION
// §6.17) under the worker:node.retire advisory lock: for every retirement
// row whose effective_at has arrived, the effective-time fan-out runs in ONE
// idempotent transaction — same-region migration offers for the node's
// active leases, the node disabled, its pool deployment disabled, its lease
// endpoint keys and the deployment's live token sessions cascade-revoked,
// the row closed to 'retired' (node.retired event + audit). A rerun of an
// already-retired node is a no-op; a row stuck at 'retiring' (a crashed
// attempt) is completed by the retry. The tick logs one line only when a
// node retired.
func runNodeRetireTick(ctx context.Context, pool *pgxpool.Pool, svc *lessor.Service, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, nodeRetireJobLockKey, logger, func(ctx context.Context) error {
		res, err := svc.RunNodeRetire(ctx)
		if err != nil {
			return err
		}
		if res.Retired > 0 {
			logger.Info("node.retire tick",
				"retired", res.Retired,
				"migration_offers", res.MigrationOffers,
				"revoked_endpoint_keys", res.RevokedEndpointKeys,
				"revoked_sessions", res.RevokedSessions,
				"pool_deployments_disabled", res.PoolDeploymentDisabled)
		}
		return nil
	})
}

// runMarketDataImportTick runs the 'marketdata.import' worker (B4-04, C-7,
// IMPLEMENTATION §6.20) under the worker:marketdata.import advisory lock:
// fetch the MarketDataSource snapshot (the B4 deployment is the embedded
// seed fixture — NO live scraping, no API keys, no network calls),
// validate it fail-closed and import it as ONE new immutable version per
// (region, model) pair — the market_data.updated event and the audit row
// are in the same transaction (marketdata.Store). The tick is gated OFF by
// default (MARKETDATA_IMPORT). The tick logs one line only when rows were
// imported.
func runMarketDataImportTick(ctx context.Context, pool *pgxpool.Pool, store *db.Store, now func() time.Time, logger *slog.Logger) error {
	return runJobWithLock(ctx, pool, marketDataImportJobLockKey, logger, func(ctx context.Context) error {
		svc, err := marketdata.NewService(region.DefaultRegistry(), store, now)
		if err != nil {
			return err
		}
		src := marketdata.NewSeedSource()
		res, err := svc.Import(ctx, src)
		if err != nil {
			return err
		}
		if res.Imported > 0 {
			logger.Info("marketdata.import tick",
				"imported", res.Imported,
				"source", src.Name())
		}
		return nil
	})
}

// workerLessorCatalog adapts *pricing.Catalog to lessor.Catalog for the
// calendar.drain service construction. The drain tick itself never reads the
// catalog, but lessor.NewService requires a non-nil Catalog — the same
// adapter the API composition root uses (internal/lessor must not import
// internal/pricing: pricing -> nodes -> db -> lessor.Store would cycle).
type workerLessorCatalog struct {
	cat *pricing.Catalog
}

func (c workerLessorCatalog) RunnableRecipes(regionID string, nodeClasses []string) ([]lessor.RecipeRef, error) {
	recipes, err := c.cat.Recipes(regionID)
	if err != nil {
		return nil, err
	}
	benchByPair := make(map[string]struct{})
	for _, b := range c.cat.Benchmarks() {
		benchByPair[b.NodeClass+"\x00"+b.RecipeID] = struct{}{}
	}
	out := make([]lessor.RecipeRef, 0, len(recipes))
	for _, r := range recipes {
		runnable := false
		for _, nc := range nodeClasses {
			if _, ok := benchByPair[nc+"\x00"+r.RecipeID]; ok {
				runnable = true
				break
			}
		}
		if !runnable {
			continue
		}
		out = append(out, lessor.RecipeRef{
			RecipeID:      r.RecipeID,
			Model:         r.Model,
			Quant:         r.Quant,
			Engine:        r.Engine,
			EngineImage:   r.EngineImage,
			EngineVersion: r.EngineVersion,
			CtxIn:         r.CtxIn,
			CtxOut:        r.CtxOut,
			MemRequiredGB: r.MemRequiredGB.InexactFloat64(),
		})
	}
	return out, nil
}

func (c workerLessorCatalog) ListRate(regionID, nodeClass string) (money.Amount, time.Time, error) {
	lr, err := c.cat.ListRate(regionID, nodeClass)
	if err != nil {
		return money.Amount{}, time.Time{}, err
	}
	return lr.RatePerDay, lr.ValidFrom, nil
}

func (c workerLessorCatalog) TOUScheduleRef(regionID string, at time.Time) (string, bool) {
	s, err := c.cat.TOUSchedule(regionID, at)
	if err != nil {
		return "", false
	}
	return s.ID, true
}

func (c workerLessorCatalog) OffersClass(regionID, nodeClass string) bool {
	machines, err := c.cat.Machines(regionID)
	if err != nil {
		return false
	}
	for _, m := range machines {
		if m.NodeClass == nodeClass {
			return true
		}
	}
	return false
}
