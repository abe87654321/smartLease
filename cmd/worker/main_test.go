package main

import (
	"testing"
	"time"
)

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
	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv defaults: %v", err)
	}
	if cfg.Interval != defaultBillingInterval || cfg.UsageInterval != defaultUsageInterval ||
		cfg.RenewalInterval != defaultRenewalInterval ||
		cfg.LeaseTimerInterval != defaultLeaseTimerInterval ||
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
		cfg.AppBaseURL != "https://app.ql.example" ||
		cfg.DatabaseURL == "" || cfg.Now == nil {
		t.Fatalf("config defaults = %+v", cfg)
	}

	t.Setenv("BILLING_INTERVAL", "30s")
	t.Setenv("USAGE_INTERVAL", "45s")
	t.Setenv("RENEWAL_INTERVAL", "2m")
	t.Setenv("LEASE_TIMER_INTERVAL", "15s")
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
	t.Setenv("APP_BASE_URL", "https://app.example.test")
	cfg, err = configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv custom: %v", err)
	}
	if cfg.Interval != 30*time.Second || cfg.UsageInterval != 45*time.Second || cfg.RenewalInterval != 2*time.Minute ||
		cfg.LeaseTimerInterval != 15*time.Second || cfg.EventsRetentionInterval != 10*time.Minute ||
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
		cfg.EndpointDomain != "ep.example.test" ||
		cfg.AppBaseURL != "https://app.example.test" {
		t.Fatalf("custom config = %+v", cfg)
	}

	for _, env := range []string{"BILLING_INTERVAL", "USAGE_INTERVAL", "RENEWAL_INTERVAL", "LEASE_TIMER_INTERVAL", "EVENTS_RETENTION_INTERVAL", "WEBHOOK_INTERVAL", "SLA_PROBE_INTERVAL", "SLA_SETTLE_INTERVAL", "MIGRATION_OFFER_INTERVAL", "GC_INTERVAL", "LEDGER_VERIFY_INTERVAL", "PLAN_EXPIRE_INTERVAL", "PLAN_GUARANTEE_INTERVAL", "CALENDAR_DRAIN_INTERVAL", "CALENDAR_DRAIN_LEAD", "LESSOR_REPUTATION_INTERVAL"} {
		for _, bad := range []string{"garbage", "0s", "-5s"} {
			t.Setenv("BILLING_INTERVAL", "")
			t.Setenv("USAGE_INTERVAL", "")
			t.Setenv("RENEWAL_INTERVAL", "")
			t.Setenv("LEASE_TIMER_INTERVAL", "")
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
			t.Setenv(env, bad)
			if _, err := configFromEnv(); err == nil {
				t.Errorf("configFromEnv accepted %s=%q", env, bad)
			}
		}
	}
}
