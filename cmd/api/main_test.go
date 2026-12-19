package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/redact"
)

func TestConfigFromEnvPlatformSigningKeyFile(t *testing.T) {
	t.Setenv("APP_BASE_URL", "https://app.ql.example")
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("DEV_FAKE_PAYMENTS", "")
	t.Setenv("PLATFORM_SIGNING_KEY_FILE", "")
	t.Setenv("DEV_EPHEMERAL_PLATFORM_SIGNER", "")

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
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Logger:        redact.NewLogger(io.Discard, nil),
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
