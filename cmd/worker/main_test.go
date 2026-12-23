package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/notify"
	"github.com/ql/compute-lease/internal/secretenc"
)

func TestConfigFromEnvWebhookSecretKeyFile(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://lease:lease@localhost:5432/compute_lease")
	t.Setenv("WEBHOOK_SECRET_KEY_FILE", "")
	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv without webhook key: %v", err)
	}
	if cfg.WebhookSecretCipher != nil {
		t.Fatal("WebhookSecretCipher should be nil when WEBHOOK_SECRET_KEY_FILE is unset")
	}
	t.Setenv("WEBHOOK_SECRET_KEY_FILE", filepath.Join(t.TempDir(), "missing.json"))
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted missing WEBHOOK_SECRET_KEY_FILE")
	}
	path := filepath.Join(t.TempDir(), "webhook-keys.json")
	if _, err := secretenc.GenerateLocalKeyFile(path, "whk", 1); err != nil {
		t.Fatalf("GenerateLocalKeyFile: %v", err)
	}
	t.Setenv("WEBHOOK_SECRET_KEY_FILE", path)
	cfg, err = configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv with webhook key: %v", err)
	}
	if cfg.WebhookSecretCipher == nil || cfg.WebhookSecretCipher.CurrentKey().ID != "whk" {
		t.Fatalf("WebhookSecretCipher = %v", cfg.WebhookSecretCipher)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted empty DATABASE_URL")
	}

	t.Setenv("DATABASE_URL", "postgres://lease:lease@localhost:5432/compute_lease")
	t.Setenv("APP_BASE_URL", "")
	t.Setenv("BILLING_INTERVAL", "")
	t.Setenv("USAGE_INTERVAL", "")
	t.Setenv("RENEWAL_INTERVAL", "")
	t.Setenv("LEASE_TIMER_INTERVAL", "")
	t.Setenv("CONFIRMATIONS_EXPIRE_INTERVAL", "")
	t.Setenv("NODE_OFFLINE_TIMEOUT", "")
	t.Setenv("LEASE_PROVISIONING_TIMEOUT", "")
	t.Setenv("USAGE_DEAD_LETTER_MAX_ATTEMPTS", "")
	t.Setenv("AUDIT_RETENTION_DAYS", "")
	t.Setenv("AUDIT_PRUNE_INTERVAL", "")
	t.Setenv("NOTIFY_NIGHTLY_INTERVAL", "")
	t.Setenv("NOTIFY_NIGHTLY_HOUR", "")
	t.Setenv("EVENTS_RETENTION_INTERVAL", "")
	t.Setenv("WEBHOOK_INTERVAL", "")
	t.Setenv("SLA_PROBE_INTERVAL", "")
	t.Setenv("SLA_SETTLE_INTERVAL", "")
	t.Setenv("MIGRATION_OFFER_INTERVAL", "")
	t.Setenv("ENDPOINT_DOMAIN", "")
	t.Setenv("GC_INTERVAL", "")
	t.Setenv("LEDGER_VERIFY_INTERVAL", "")
	t.Setenv("PLAN_EXPIRE_INTERVAL", "")
	t.Setenv("PLAN_GUARANTEE_INTERVAL", "")
	t.Setenv("CALENDAR_DRAIN_INTERVAL", "")
	t.Setenv("CALENDAR_DRAIN_LEAD", "")
	t.Setenv("LESSOR_REPUTATION_INTERVAL", "")
	t.Setenv("NODE_RETIRE_INTERVAL", "")
	t.Setenv("NODE_RETIREMENT_NOTICE_DAYS", "")
	t.Setenv("OWNER_REVENUE_SHARE_BPS", "")
	t.Setenv("MARKETDATA_IMPORT", "")
	t.Setenv("MARKETDATA_IMPORT_INTERVAL", "")
	t.Setenv("PERF_ENABLED", "")
	t.Setenv("PERF_HEALTH_INTERVAL", "")
	t.Setenv("PERF_SCORE_INTERVAL", "")
	t.Setenv("PERF_RETENTION_INTERVAL", "")
	t.Setenv("WEBHOOK_SECRET_KEY_FILE", "")
	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv defaults: %v", err)
	}
	if cfg.Interval != defaultBillingInterval || cfg.UsageInterval != defaultUsageInterval ||
		cfg.RenewalInterval != defaultRenewalInterval ||
		cfg.LeaseTimerInterval != defaultLeaseTimerInterval ||
		cfg.ConfirmExpireInterval != defaultConfirmExpireInterval ||
		cfg.NodeOfflineTimeout != defaultNodeOfflineTimeout ||
		cfg.ProvisioningTimeout != defaultProvisioningTimeout ||
		cfg.UsageDeadLetterMaxAttempts != billing.DefaultUsageDeadLetterMaxAttempts ||
		cfg.AuditRetentionDays != defaultAuditRetentionDays ||
		cfg.AuditPruneInterval != defaultAuditPruneInterval ||
		cfg.NotifyNightlyInterval != defaultNotifyNightlyInterval ||
		cfg.NotifyNightlyHour != notify.DefaultNightlyHour ||
		cfg.EventsRetentionInterval != defaultEventsRetentionInterval ||
		cfg.WebhookInterval != defaultWebhookInterval ||
		cfg.SLAProbeInterval != defaultSLAProbeInterval ||
		cfg.SLASettleInterval != defaultSLASettleInterval ||
		cfg.MigrationOfferInterval != defaultMigrationOfferInterval ||
		cfg.GCInterval != defaultGCInterval ||
		cfg.LedgerVerifyInterval != defaultLedgerVerifyInterval ||
		cfg.PlanExpireInterval != defaultPlanExpireInterval ||
		cfg.PlanGuaranteeInterval != defaultPlanGuaranteeInterval ||
		cfg.CalendarDrainInterval != defaultCalendarDrainInterval ||
		cfg.CalendarDrainLead != defaultCalendarDrainLead ||
		cfg.LessorReputationInterval != defaultLessorReputationInterval ||
		cfg.NodeRetireInterval != defaultNodeRetireInterval ||
		cfg.RetirementNoticeDays != defaultNodeRetirementNotice ||
		cfg.OwnerRevenueShareBPS != billing.DefaultOwnerRevenueShareBPS ||
		cfg.MarketDataImport || // the market-data feed is DEFAULT OFF (C-7)
		cfg.MarketDataImportInterval != defaultMarketDataImportInterval ||
		cfg.PerfEnabled || // all perf jobs are DEFAULT OFF (B5-05)
		cfg.PerfHealthInterval != defaultPerfHealthInterval ||
		cfg.PerfScoreInterval != defaultPerfScoreInterval ||
		cfg.PerfRetentionInterval != defaultPerfRetentionInterval ||
		cfg.AppBaseURL != "https://app.ql.example" ||
		cfg.DatabaseURL == "" || cfg.Now == nil {
		t.Fatalf("config defaults = %+v", cfg)
	}

	t.Setenv("BILLING_INTERVAL", "30s")
	t.Setenv("USAGE_INTERVAL", "45s")
	t.Setenv("RENEWAL_INTERVAL", "2m")
	t.Setenv("LEASE_TIMER_INTERVAL", "15s")
	t.Setenv("CONFIRMATIONS_EXPIRE_INTERVAL", "25s")
	t.Setenv("NODE_OFFLINE_TIMEOUT", "3m")
	t.Setenv("LEASE_PROVISIONING_TIMEOUT", "45m")
	t.Setenv("USAGE_DEAD_LETTER_MAX_ATTEMPTS", "7")
	t.Setenv("AUDIT_RETENTION_DAYS", "30")
	t.Setenv("AUDIT_PRUNE_INTERVAL", "12h")
	t.Setenv("NOTIFY_NIGHTLY_INTERVAL", "30m")
	t.Setenv("NOTIFY_NIGHTLY_HOUR", "22")
	t.Setenv("EVENTS_RETENTION_INTERVAL", "10m")
	t.Setenv("WEBHOOK_INTERVAL", "2s")
	t.Setenv("SLA_PROBE_INTERVAL", "45s")
	t.Setenv("SLA_SETTLE_INTERVAL", "90s")
	t.Setenv("MIGRATION_OFFER_INTERVAL", "2m")
	t.Setenv("ENDPOINT_DOMAIN", "ep.example.test")
	t.Setenv("GC_INTERVAL", "30m")
	t.Setenv("LEDGER_VERIFY_INTERVAL", "20m")
	t.Setenv("PLAN_EXPIRE_INTERVAL", "1m30s")
	t.Setenv("PLAN_GUARANTEE_INTERVAL", "90s")
	t.Setenv("CALENDAR_DRAIN_INTERVAL", "2m")
	t.Setenv("CALENDAR_DRAIN_LEAD", "20m")
	t.Setenv("LESSOR_REPUTATION_INTERVAL", "30m")
	t.Setenv("NODE_RETIRE_INTERVAL", "1m")
	t.Setenv("NODE_RETIREMENT_NOTICE_DAYS", "7")
	t.Setenv("OWNER_REVENUE_SHARE_BPS", "6000")
	t.Setenv("MARKETDATA_IMPORT", "on")
	t.Setenv("MARKETDATA_IMPORT_INTERVAL", "30m")
	t.Setenv("PERF_ENABLED", "on")
	t.Setenv("PERF_HEALTH_INTERVAL", "45s")
	t.Setenv("PERF_SCORE_INTERVAL", "75s")
	t.Setenv("PERF_RETENTION_INTERVAL", "12h")
	t.Setenv("APP_BASE_URL", "https://app.example.test")
	cfg, err = configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv custom: %v", err)
	}
	if cfg.Interval != 30*time.Second || cfg.UsageInterval != 45*time.Second || cfg.RenewalInterval != 2*time.Minute ||
		cfg.LeaseTimerInterval != 15*time.Second || cfg.ConfirmExpireInterval != 25*time.Second || cfg.NodeOfflineTimeout != 3*time.Minute || cfg.ProvisioningTimeout != 45*time.Minute || cfg.UsageDeadLetterMaxAttempts != 7 || cfg.AuditRetentionDays != 30 || cfg.AuditPruneInterval != 12*time.Hour || cfg.NotifyNightlyInterval != 30*time.Minute || cfg.NotifyNightlyHour != 22 || cfg.EventsRetentionInterval != 10*time.Minute ||
		cfg.WebhookInterval != 2*time.Second ||
		cfg.SLAProbeInterval != 45*time.Second || cfg.SLASettleInterval != 90*time.Second ||
		cfg.MigrationOfferInterval != 2*time.Minute ||
		cfg.GCInterval != 30*time.Minute ||
		cfg.LedgerVerifyInterval != 20*time.Minute ||
		cfg.PlanExpireInterval != 90*time.Second ||
		cfg.PlanGuaranteeInterval != 90*time.Second ||
		cfg.CalendarDrainInterval != 2*time.Minute ||
		cfg.CalendarDrainLead != 20*time.Minute ||
		cfg.LessorReputationInterval != 30*time.Minute ||
		cfg.NodeRetireInterval != 1*time.Minute ||
		cfg.RetirementNoticeDays != 7 ||
		cfg.OwnerRevenueShareBPS != 6000 ||
		!cfg.MarketDataImport ||
		cfg.MarketDataImportInterval != 30*time.Minute ||
		!cfg.PerfEnabled ||
		cfg.PerfHealthInterval != 45*time.Second ||
		cfg.PerfScoreInterval != 75*time.Second ||
		cfg.PerfRetentionInterval != 12*time.Hour ||
		cfg.EndpointDomain != "ep.example.test" ||
		cfg.AppBaseURL != "https://app.example.test" {
		t.Fatalf("custom config = %+v", cfg)
	}

	// MARKETDATA_IMPORT: "off" explicitly and "on" are the only legal
	// values (case-insensitive on/off/true/false/0/1); anything else fails
	// the whole config (fail closed — the default stays OFF).
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"off", false}, {"OFF", false}, {"false", false}, {"0", false},
		{"on", true}, {"ON", true}, {"true", true}, {"1", true},
	} {
		t.Setenv("MARKETDATA_IMPORT", tc.raw)
		t.Setenv("MARKETDATA_IMPORT_INTERVAL", "")
		got, err := configFromEnv()
		if err != nil {
			t.Fatalf("configFromEnv MARKETDATA_IMPORT=%q: %v", tc.raw, err)
		}
		if got.MarketDataImport != tc.want {
			t.Fatalf("MARKETDATA_IMPORT=%q parsed %v, want %v", tc.raw, got.MarketDataImport, tc.want)
		}
	}
	for _, bad := range []string{"maybe", "yes", "2"} {
		t.Setenv("MARKETDATA_IMPORT", bad)
		if _, err := configFromEnv(); err == nil {
			t.Fatalf("configFromEnv accepted MARKETDATA_IMPORT=%q", bad)
		}
	}
	t.Setenv("MARKETDATA_IMPORT", "")

	// PERF_ENABLED gates every perf job (B5-05): default off, on/off values
	// accept the same spellings as MARKETDATA_IMPORT, anything else fails.
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"off", false}, {"OFF", false}, {"false", false}, {"0", false},
		{"on", true}, {"ON", true}, {"true", true}, {"1", true},
	} {
		t.Setenv("PERF_ENABLED", tc.raw)
		t.Setenv("PERF_HEALTH_INTERVAL", "")
		got, err := configFromEnv()
		if err != nil {
			t.Fatalf("configFromEnv PERF_ENABLED=%q: %v", tc.raw, err)
		}
		if got.PerfEnabled != tc.want {
			t.Fatalf("PERF_ENABLED=%q parsed %v, want %v", tc.raw, got.PerfEnabled, tc.want)
		}
	}
	for _, bad := range []string{"maybe", "yes", "2"} {
		t.Setenv("PERF_ENABLED", bad)
		if _, err := configFromEnv(); err == nil {
			t.Fatalf("configFromEnv accepted PERF_ENABLED=%q", bad)
		}
	}
	t.Setenv("PERF_ENABLED", "")

	for _, env := range []string{"BILLING_INTERVAL", "USAGE_INTERVAL", "RENEWAL_INTERVAL", "LEASE_TIMER_INTERVAL", "CONFIRMATIONS_EXPIRE_INTERVAL", "NODE_OFFLINE_TIMEOUT", "LEASE_PROVISIONING_TIMEOUT", "AUDIT_RETENTION_DAYS", "AUDIT_PRUNE_INTERVAL", "NOTIFY_NIGHTLY_INTERVAL", "NOTIFY_NIGHTLY_HOUR", "EVENTS_RETENTION_INTERVAL", "WEBHOOK_INTERVAL", "SLA_PROBE_INTERVAL", "SLA_SETTLE_INTERVAL", "MIGRATION_OFFER_INTERVAL", "GC_INTERVAL", "LEDGER_VERIFY_INTERVAL", "PLAN_EXPIRE_INTERVAL", "PLAN_GUARANTEE_INTERVAL", "CALENDAR_DRAIN_INTERVAL", "CALENDAR_DRAIN_LEAD", "LESSOR_REPUTATION_INTERVAL", "NODE_RETIRE_INTERVAL", "MARKETDATA_IMPORT_INTERVAL", "PERF_HEALTH_INTERVAL", "PERF_SCORE_INTERVAL", "PERF_RETENTION_INTERVAL"} {
		for _, bad := range []string{"garbage", "0s", "-5s"} {
			t.Setenv("BILLING_INTERVAL", "")
			t.Setenv("USAGE_INTERVAL", "")
			t.Setenv("RENEWAL_INTERVAL", "")
			t.Setenv("LEASE_TIMER_INTERVAL", "")
			t.Setenv("CONFIRMATIONS_EXPIRE_INTERVAL", "")
			t.Setenv("NODE_OFFLINE_TIMEOUT", "")
			t.Setenv("LEASE_PROVISIONING_TIMEOUT", "")
			t.Setenv("AUDIT_RETENTION_DAYS", "")
			t.Setenv("AUDIT_PRUNE_INTERVAL", "")
			t.Setenv("NOTIFY_NIGHTLY_INTERVAL", "")
			t.Setenv("NOTIFY_NIGHTLY_HOUR", "")
			t.Setenv("USAGE_DEAD_LETTER_MAX_ATTEMPTS", "")
			t.Setenv("EVENTS_RETENTION_INTERVAL", "")
			t.Setenv("WEBHOOK_INTERVAL", "")
			t.Setenv("SLA_PROBE_INTERVAL", "")
			t.Setenv("SLA_SETTLE_INTERVAL", "")
			t.Setenv("MIGRATION_OFFER_INTERVAL", "")
			t.Setenv("GC_INTERVAL", "")
			t.Setenv("LEDGER_VERIFY_INTERVAL", "")
			t.Setenv("PLAN_EXPIRE_INTERVAL", "")
			t.Setenv("PLAN_GUARANTEE_INTERVAL", "")
			t.Setenv("CALENDAR_DRAIN_INTERVAL", "")
			t.Setenv("CALENDAR_DRAIN_LEAD", "")
			t.Setenv("LESSOR_REPUTATION_INTERVAL", "")
			t.Setenv("NODE_RETIRE_INTERVAL", "")
			t.Setenv("NODE_RETIREMENT_NOTICE_DAYS", "")
			t.Setenv("OWNER_REVENUE_SHARE_BPS", "")
			t.Setenv("MARKETDATA_IMPORT", "")
			t.Setenv("MARKETDATA_IMPORT_INTERVAL", "")
			t.Setenv("PERF_ENABLED", "")
			t.Setenv("PERF_HEALTH_INTERVAL", "")
			t.Setenv("PERF_SCORE_INTERVAL", "")
			t.Setenv("PERF_RETENTION_INTERVAL", "")
			t.Setenv(env, bad)
			if _, err := configFromEnv(); err == nil {
				t.Errorf("configFromEnv accepted %s=%q", env, bad)
			}
		}
	}

	// Whole-number B3 envs: NODE_RETIREMENT_NOTICE_DAYS is a positive
	// integer (0 is invalid — a zero notice period is not a notice),
	// OWNER_REVENUE_SHARE_BPS is an integer in 0..10000 (both endpoints
	// legal — 0 turns the split off, it is NOT an unset sentinel).
	for env, bads := range map[string][]string{
		"NODE_RETIREMENT_NOTICE_DAYS":    {"0", "-3", "garbage", "2.5"},
		"OWNER_REVENUE_SHARE_BPS":        {"-1", "10001", "garbage"},
		"USAGE_DEAD_LETTER_MAX_ATTEMPTS": {"0", "-3", "garbage", "2.5"},
		"AUDIT_RETENTION_DAYS":           {"0", "-3", "garbage", "2.5"},
		"NOTIFY_NIGHTLY_HOUR":            {"-1", "24", "garbage", "2.5"},
	} {
		for _, bad := range bads {
			t.Setenv("NODE_RETIRE_INTERVAL", "")
			t.Setenv("NODE_RETIREMENT_NOTICE_DAYS", "")
			t.Setenv("OWNER_REVENUE_SHARE_BPS", "")
			t.Setenv("USAGE_DEAD_LETTER_MAX_ATTEMPTS", "")
			t.Setenv("AUDIT_RETENTION_DAYS", "")
			t.Setenv("NOTIFY_NIGHTLY_HOUR", "")
			t.Setenv("MARKETDATA_IMPORT", "")
			t.Setenv(env, bad)
			if _, err := configFromEnv(); err == nil {
				t.Errorf("configFromEnv accepted %s=%q", env, bad)
			}
		}
	}
}
