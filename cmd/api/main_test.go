package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/router"
	"github.com/ql/compute-lease/internal/secretenc"
)

func TestConfigFromEnvPlatformSigningKeyFile(t *testing.T) {
	t.Setenv("APP_BASE_URL", "https://app.ql.example")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("DEV_FAKE_PAYMENTS", "")
	t.Setenv("PLATFORM_SIGNING_KEY_FILE", "")
	t.Setenv("DEV_EPHEMERAL_PLATFORM_SIGNER", "")
	t.Setenv("WEBHOOK_SECRET_KEY_FILE", "")

	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv without key file: %v", err)
	}
	if cfg.PlatformSigner != nil {
		t.Fatal("PlatformSigner should be nil when PLATFORM_SIGNING_KEY_FILE is unset")
	}

	path := filepath.Join(t.TempDir(), "platform-key.pem")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := contract.WriteKeyFile(path, priv); err != nil {
		t.Fatalf("WriteKeyFile: %v", err)
	}
	t.Setenv("PLATFORM_SIGNING_KEY_FILE", path)
	cfg, err = configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv with key file: %v", err)
	}
	if cfg.PlatformSigner == nil {
		t.Fatal("PlatformSigner is nil with PLATFORM_SIGNING_KEY_FILE set")
	}
	msg := []byte("contract-hash")
	sig, err := cfg.PlatformSigner.Sign(context.Background(), msg)
	if err != nil {
		t.Fatalf("PlatformSigner.Sign: %v", err)
	}
	pub, err := cfg.PlatformSigner.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, msg, sig) {
		t.Fatal("PlatformSigner signature does not verify")
	}

	t.Setenv("PLATFORM_SIGNING_KEY_FILE", filepath.Join(t.TempDir(), "missing.pem"))
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv succeeded with missing key file")
	}

	t.Setenv("PLATFORM_SIGNING_KEY_FILE", "")
	t.Setenv("DEV_EPHEMERAL_PLATFORM_SIGNER", "maybe")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted garbage DEV_EPHEMERAL_PLATFORM_SIGNER")
	}
	t.Setenv("DEV_EPHEMERAL_PLATFORM_SIGNER", "true")
	cfg, err = configFromEnv()
	if err != nil || !cfg.DevEphemeralPlatformSigner {
		t.Fatalf("DevEphemeralPlatformSigner = %v err=%v, want true", cfg.DevEphemeralPlatformSigner, err)
	}
}

func TestNewHandlerPlatformSignerGate(t *testing.T) {
	base := Config{
		AppBaseURL:             "https://app.ql.example",
		SessionSecret:          []byte("0123456789abcdef0123456789abcdef"),
		Logger:                 redact.NewLogger(io.Discard, nil),
		WebhookSecretEncrypter: testWebhookSecretEncrypter(),
	}
	// No signer and no explicit dev opt-in fails closed before any DB use.
	if _, err := NewHandler(nil, base); err == nil || !strings.Contains(err.Error(), "platform signing key is required") {
		t.Fatalf("NewHandler without signer error = %v, want platform signing key required", err)
	}
	// Explicit dev opt-in boots with an ephemeral signer.
	optIn := base
	optIn.DevEphemeralPlatformSigner = true
	if _, err := NewHandler(nil, optIn); err != nil {
		t.Fatalf("NewHandler with explicit dev signer opt-in: %v", err)
	}
	// An explicit PlatformSigner boots without the dev opt-in.
	signer, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	explicit := base
	explicit.PlatformSigner = signer
	if _, err := NewHandler(nil, explicit); err != nil {
		t.Fatalf("NewHandler with explicit PlatformSigner: %v", err)
	}
	// Missing webhook secret encrypter fails closed (M5: no plaintext fallback).
	noWebhook := explicit
	noWebhook.WebhookSecretEncrypter = nil
	if _, err := NewHandler(nil, noWebhook); err == nil || !strings.Contains(err.Error(), "webhook secret encrypter is required") {
		t.Fatalf("NewHandler without webhook encrypter error = %v, want webhook secret encrypter required", err)
	}
}

func TestConfigFromEnvWebhookSecretKeyFile(t *testing.T) {
	t.Setenv("APP_BASE_URL", "https://app.ql.example")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("PLATFORM_SIGNING_KEY_FILE", "")
	t.Setenv("DEV_EPHEMERAL_PLATFORM_SIGNER", "")
	t.Setenv("WEBHOOK_SECRET_KEY_FILE", "")
	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv without webhook key: %v", err)
	}
	if cfg.WebhookSecretEncrypter != nil {
		t.Fatal("WebhookSecretEncrypter should be nil when WEBHOOK_SECRET_KEY_FILE is unset")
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
	if cfg.WebhookSecretEncrypter == nil || cfg.WebhookSecretEncrypter.CurrentKey().ID != "whk" {
		t.Fatalf("WebhookSecretEncrypter = %v", cfg.WebhookSecretEncrypter)
	}
}

func TestConfigFromEnvNodeControlRequiresMTLSFiles(t *testing.T) {
	t.Setenv("APP_BASE_URL", "https://app.ql.example")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("PLATFORM_SIGNING_KEY_FILE", "")
	t.Setenv("DEV_EPHEMERAL_PLATFORM_SIGNER", "")
	t.Setenv("NODE_CONTROL_ADDR", "")
	t.Setenv("NODE_CONTROL_TLS_CERT_FILE", "")
	t.Setenv("NODE_CONTROL_TLS_KEY_FILE", "")
	t.Setenv("NODE_CONTROL_CLIENT_CA_FILE", "")

	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv without node control: %v", err)
	}
	if cfg.NodeControlAddr != "" || cfg.NodeControlTLSConfig != nil {
		t.Fatalf("node control should be disabled by default: %+v", cfg)
	}

	t.Setenv("NODE_CONTROL_ADDR", "127.0.0.1:9443")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted NODE_CONTROL_ADDR without TLS files")
	}
	t.Setenv("NODE_CONTROL_TLS_CERT_FILE", "missing-cert.pem")
	t.Setenv("NODE_CONTROL_TLS_KEY_FILE", "missing-key.pem")
	t.Setenv("NODE_CONTROL_CLIENT_CA_FILE", "missing-ca.pem")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted missing node control TLS files")
	}
}

func TestConfigFromEnvPublicAPIHostValidationAndOverride(t *testing.T) {
	t.Setenv("APP_BASE_URL", "https://app.ql.example")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("PLATFORM_SIGNING_KEY_FILE", "")
	t.Setenv("DEV_EPHEMERAL_PLATFORM_SIGNER", "")
	t.Setenv("PUBLIC_API_HOST", "https://api.ql.example")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted PUBLIC_API_HOST with scheme")
	}
	t.Setenv("PUBLIC_API_HOST", "api.ql.example/path")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted PUBLIC_API_HOST with path")
	}
	t.Setenv("PUBLIC_API_HOST", "api.ql.example:8443")
	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv custom PUBLIC_API_HOST: %v", err)
	}
	if cfg.APIHost != "api.ql.example:8443" {
		t.Fatalf("APIHost = %q", cfg.APIHost)
	}
	norm, err := normalizeConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if norm.APIHost != "api.ql.example:8443" {
		t.Fatalf("normalized APIHost = %q, want PUBLIC_API_HOST override (not APP_BASE_URL host)", norm.APIHost)
	}
}

func TestConfigFromEnvDevFakePayments(t *testing.T) {
	t.Setenv("APP_BASE_URL", "https://app.ql.example")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")

	tests := []struct {
		name    string
		value   string
		set     bool
		want    bool
		wantErr bool
	}{
		{name: "unset", set: false, want: false},
		{name: "empty", set: true, value: "", want: false},
		{name: "false", set: true, value: "false", want: false},
		{name: "zero", set: true, value: "0", want: false},
		{name: "true", set: true, value: "true", want: true},
		{name: "one", set: true, value: "1", want: true},
		{name: "garbage fails closed", set: true, value: "maybe", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.set {
				t.Setenv("DEV_FAKE_PAYMENTS", tt.value)
			} else {
				// t.Setenv cannot unset; use an empty value which config treats as unset.
				t.Setenv("DEV_FAKE_PAYMENTS", "")
			}
			cfg, err := configFromEnv()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("configFromEnv succeeded with DEV_FAKE_PAYMENTS=%q", tt.value)
				}
				return
			}
			if err != nil {
				t.Fatalf("configFromEnv: %v", err)
			}
			if cfg.DevFakePayments != tt.want {
				t.Errorf("DevFakePayments = %v, want %v", cfg.DevFakePayments, tt.want)
			}
		})
	}
}

// TestConfigFromEnvLessorSupplyEnv pins the B3-07/B3-08 server-owned money
// and lifecycle envs: NODE_RETIREMENT_NOTICE_DAYS (whole days, positive —
// the default 30 is applied by normalizeConfig, NOT here) and
// OWNER_REVENUE_SHARE_BPS (0..10000, both endpoints legal — the default
// 7000 IS applied here when unset, and an explicit 0 is never re-defaulted).
func TestConfigFromEnvLessorSupplyEnv(t *testing.T) {
	t.Setenv("APP_BASE_URL", "https://app.ql.example")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("NODE_RETIREMENT_NOTICE_DAYS", "")
	t.Setenv("OWNER_REVENUE_SHARE_BPS", "")

	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv defaults: %v", err)
	}
	if cfg.RetirementNoticeDays != 0 {
		t.Errorf("unset NODE_RETIREMENT_NOTICE_DAYS = %d, want 0 (normalizeConfig applies the default)", cfg.RetirementNoticeDays)
	}
	if cfg.OwnerRevenueShareBPS != 7000 {
		t.Errorf("unset OWNER_REVENUE_SHARE_BPS = %d, want 7000", cfg.OwnerRevenueShareBPS)
	}

	// Valid values.
	t.Setenv("NODE_RETIREMENT_NOTICE_DAYS", "7")
	t.Setenv("OWNER_REVENUE_SHARE_BPS", "0")
	cfg, err = configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv valid: %v", err)
	}
	if cfg.RetirementNoticeDays != 7 || cfg.OwnerRevenueShareBPS != 0 {
		t.Errorf("valid = (%d, %d), want (7, 0)", cfg.RetirementNoticeDays, cfg.OwnerRevenueShareBPS)
	}

	t.Setenv("NODE_RETIREMENT_NOTICE_DAYS", "30")
	t.Setenv("OWNER_REVENUE_SHARE_BPS", "10000")
	cfg, err = configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv endpoints: %v", err)
	}
	if cfg.RetirementNoticeDays != 30 || cfg.OwnerRevenueShareBPS != 10000 {
		t.Errorf("endpoints = (%d, %d), want (30, 10000)", cfg.RetirementNoticeDays, cfg.OwnerRevenueShareBPS)
	}

	// Invalid values fail closed.
	for env, bads := range map[string][]string{
		"NODE_RETIREMENT_NOTICE_DAYS": {"0", "-3", "garbage", "2.5"},
		"OWNER_REVENUE_SHARE_BPS":     {"-1", "10001", "garbage"},
	} {
		for _, bad := range bads {
			t.Setenv("NODE_RETIREMENT_NOTICE_DAYS", "")
			t.Setenv("OWNER_REVENUE_SHARE_BPS", "")
			t.Setenv(env, bad)
			if _, err := configFromEnv(); err == nil {
				t.Errorf("configFromEnv accepted %s=%q", env, bad)
			}
		}
	}
}

// TestConfigFromEnvRouterEnv pins the B4-02 strategy-router envs:
// ROUTER_BEST_VALUE_WEIGHTS (4 exact decimals, non-negative, summing to
// exactly 1 — the 0.40/0.35/0.15/0.10 default is applied by normalizeConfig,
// NOT here) and BENCHMARK_FRESHNESS_DAYS (whole days >= 1 — the 90-day
// default is applied by normalizeConfig, NOT here). Invalid values fail
// closed (hard rule 1: the weights are exact decimals, never floats).
func TestConfigFromEnvRouterEnv(t *testing.T) {
	t.Setenv("APP_BASE_URL", "https://app.ql.example")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("ROUTER_BEST_VALUE_WEIGHTS", "")
	t.Setenv("BENCHMARK_FRESHNESS_DAYS", "")

	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv defaults: %v", err)
	}
	if cfg.RouterConfig.Weights != ([4]decimal.Decimal{}) {
		t.Errorf("unset ROUTER_BEST_VALUE_WEIGHTS = %v, want zero (normalizeConfig applies the default)", cfg.RouterConfig.Weights)
	}
	if cfg.RouterConfig.BenchmarkFreshness != 0 {
		t.Errorf("unset BENCHMARK_FRESHNESS_DAYS = %v, want 0 (normalizeConfig applies the default)", cfg.RouterConfig.BenchmarkFreshness)
	}

	// normalizeConfig applies the B4-01 defaults.
	norm, err := normalizeConfig(cfg)
	if err != nil {
		t.Fatalf("normalizeConfig defaults: %v", err)
	}
	for i, w := range router.DefaultBestValueWeights {
		if !norm.RouterConfig.Weights[i].Equal(w) {
			t.Errorf("normalized weight[%d] = %s, want default %s", i, norm.RouterConfig.Weights[i], w)
		}
	}
	if norm.RouterConfig.BenchmarkFreshness != router.DefaultBenchmarkFreshness {
		t.Errorf("normalized freshness = %v, want default %v", norm.RouterConfig.BenchmarkFreshness, router.DefaultBenchmarkFreshness)
	}

	// Valid custom values.
	t.Setenv("ROUTER_BEST_VALUE_WEIGHTS", "0.30,0.30,0.30,0.10")
	t.Setenv("BENCHMARK_FRESHNESS_DAYS", "30")
	cfg, err = configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv valid: %v", err)
	}
	for i, want := range []string{"0.30", "0.30", "0.30", "0.10"} {
		if !cfg.RouterConfig.Weights[i].Equal(decimal.RequireFromString(want)) {
			t.Errorf("valid weight[%d] = %s, want %s", i, cfg.RouterConfig.Weights[i], want)
		}
	}
	if cfg.RouterConfig.BenchmarkFreshness != 30*24*time.Hour {
		t.Errorf("valid freshness = %v, want 30d", cfg.RouterConfig.BenchmarkFreshness)
	}

	// A legal all-price weighting (a zero weight is fine when the sum is
	// exactly 1).
	t.Setenv("ROUTER_BEST_VALUE_WEIGHTS", "1,0,0,0")
	cfg, err = configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv all-price weights: %v", err)
	}

	// Invalid weights fail closed (exact count, non-negative, sum == 1).
	for _, bad := range []string{
		"0.40,0.35,0.15",           // 3 values
		"0.40,0.35,0.15,0.10,0.01", // 5 values
		"-0.10,0.35,0.15,0.60",     // negative entry (sum is still 1)
		"0.40,0.35,0.15,0.11",      // sums to 1.01
		"0.40,0.35,0.15,0.09",      // sums to 0.99
		"garbage,0.35,0.15,0.10",   // non-decimal
	} {
		t.Setenv("BENCHMARK_FRESHNESS_DAYS", "")
		t.Setenv("ROUTER_BEST_VALUE_WEIGHTS", bad)
		if _, err := configFromEnv(); err == nil {
			t.Errorf("configFromEnv accepted ROUTER_BEST_VALUE_WEIGHTS=%q", bad)
		}
	}

	// Invalid freshness fails closed.
	for _, bad := range []string{"0", "-3", "garbage", "2.5"} {
		t.Setenv("ROUTER_BEST_VALUE_WEIGHTS", "")
		t.Setenv("BENCHMARK_FRESHNESS_DAYS", bad)
		if _, err := configFromEnv(); err == nil {
			t.Errorf("configFromEnv accepted BENCHMARK_FRESHNESS_DAYS=%q", bad)
		}
	}
}
