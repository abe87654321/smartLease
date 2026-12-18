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
	t.Setenv("BILLING_INTERVAL", "")
	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv defaults: %v", err)
	}
	if cfg.Interval != defaultBillingInterval || cfg.DatabaseURL == "" || cfg.Now == nil {
		t.Fatalf("config defaults = %+v", cfg)
	}

	t.Setenv("BILLING_INTERVAL", "30s")
	cfg, err = configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv 30s: %v", err)
	}
	if cfg.Interval != 30*time.Second {
		t.Fatalf("Interval = %v, want 30s", cfg.Interval)
	}

	for _, bad := range []string{"garbage", "0s", "-5s"} {
		t.Setenv("BILLING_INTERVAL", bad)
		if _, err := configFromEnv(); err == nil {
			t.Errorf("configFromEnv accepted BILLING_INTERVAL=%q", bad)
		}
	}
}
