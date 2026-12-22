package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
)

func TestConfigFromEnvBrokerMode(t *testing.T) {
	dir := t.TempDir()
	abs := func(name string) string { return filepath.Join(dir, name) }
	for name, value := range map[string]string{
		"NODE_API_URL":                  "https://127.0.0.1:9443",
		"NODE_CERT_FILE":                abs("node.crt"),
		"NODE_KEY_FILE":                 abs("node.key"),
		"NODE_CA_FILE":                  abs("ca.pem"),
		"NODE_MODE":                     "real",
		"NODE_LEASE_CERT_DIR":           t.TempDir(),
		"NODE_TUNNEL_CONFIG":            abs("frpc.json"),
		"NODE_TUNNEL_SERVER_ADDR":       "frps.example.test",
		"NODE_TUNNEL_USE_SYSTEM_CA":     "true",
		"NODE_TUNNEL_CREDENTIAL_BROKER": "true",
		"NODE_TUNNEL_SERVER_PORT":       "7000",
		"NODE_TUNNEL_CLIENT_CERT_FILE":  abs("tunnel.crt"),
		"NODE_TUNNEL_CLIENT_KEY_FILE":   abs("tunnel.key"),
	} {
		t.Setenv(name, value)
	}
	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv broker: %v", err)
	}
	if !cfg.TunnelCredentialBroker || cfg.TunnelTokenFile != "" ||
		cfg.TunnelClientCertFile != abs("tunnel.crt") || cfg.TunnelClientKeyFile != abs("tunnel.key") {
		t.Fatalf("broker cfg = %+v", cfg)
	}

	t.Run("defaults client cert to node cert", func(t *testing.T) {
		t.Setenv("NODE_TUNNEL_CLIENT_CERT_FILE", "")
		t.Setenv("NODE_TUNNEL_CLIENT_KEY_FILE", "")
		cfg, err := configFromEnv()
		if err != nil {
			t.Fatalf("configFromEnv broker defaults: %v", err)
		}
		if cfg.TunnelClientCertFile != abs("node.crt") || cfg.TunnelClientKeyFile != abs("node.key") {
			t.Fatalf("client cert defaults = %q/%q", cfg.TunnelClientCertFile, cfg.TunnelClientKeyFile)
		}
	})
	t.Run("rejects shared token file", func(t *testing.T) {
		t.Setenv("NODE_TUNNEL_TOKEN_FILE", abs("shared.token"))
		if _, err := configFromEnv(); err == nil {
			t.Fatal("configFromEnv accepted a shared token file in broker mode")
		}
	})
	t.Run("rejects invalid broker flag", func(t *testing.T) {
		t.Setenv("NODE_TUNNEL_CREDENTIAL_BROKER", "maybe")
		if _, err := configFromEnv(); err == nil {
			t.Fatal("configFromEnv accepted invalid NODE_TUNNEL_CREDENTIAL_BROKER")
		}
	})
}

func TestBuildTunnelClientConfigRequestsBrokerCredential(t *testing.T) {
	const token = "qft_broker_credential_0123456789"
	var gotPath string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(nodes.TunnelCredentialResult{
			SpecVersion: nodes.SpecVersion, NodeID: "nd_broker", Token: token,
			Version: 3, IssuedAt: time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC),
		})
	}))
	defer srv.Close()
	control, err := nodes.NewFakeNode(nodes.FakeNodeConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	dir := t.TempDir()
	cfg := Config{
		EndpointDomain: "ep.ql.example", TunnelServerAddr: "frps.example.test", TunnelServerPort: 7000,
		TunnelUseSystemCA: true, TunnelCredentialBroker: true,
		TunnelClientCertFile: filepath.Join(dir, "node.crt"), TunnelClientKeyFile: filepath.Join(dir, "node.key"),
		Logger: slog.New(slog.NewTextHandler(&logs, nil)),
	}
	clientCfg, err := buildTunnelClientConfig(context.Background(), cfg, control)
	if err != nil {
		t.Fatalf("buildTunnelClientConfig: %v", err)
	}
	if gotPath != "/node/v1/tunnel-credential" {
		t.Fatalf("credential path = %q", gotPath)
	}
	if len(gotBody) != 0 {
		t.Fatalf("credential request carried body fields: %v", gotBody)
	}
	if clientCfg.NodeID != "nd_broker" || clientCfg.NodeToken != token || clientCfg.TokenFile != "" ||
		clientCfg.ClientCertFile != cfg.TunnelClientCertFile || clientCfg.ClientKeyFile != cfg.TunnelClientKeyFile {
		t.Fatalf("client config = %+v", clientCfg)
	}
	if strings.Contains(logs.String(), token) {
		t.Fatalf("broker log leaked token: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "credential_version=3") {
		t.Fatalf("broker issue not logged without token: %s", logs.String())
	}

	// Non-broker mode keeps the shared token file mode unchanged.
	cfg.TunnelCredentialBroker = false
	tokenFile := filepath.Join(t.TempDir(), "node.token")
	if err := os.WriteFile(tokenFile, []byte("dev-token-0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.TunnelTokenFile = tokenFile
	devCfg, err := buildTunnelClientConfig(context.Background(), cfg, control)
	if err != nil || devCfg.TokenFile != tokenFile || devCfg.NodeID != "" || devCfg.NodeToken != "" {
		t.Fatalf("dev client config = %+v err=%v", devCfg, err)
	}
}

func TestBuildTunnelClientConfigRejectsBadBrokerResponse(t *testing.T) {
	for name, res := range map[string]nodes.TunnelCredentialResult{
		"missing node":  {SpecVersion: nodes.SpecVersion, NodeID: "", Token: "qft_broker_credential_0123456789", Version: 1},
		"missing token": {SpecVersion: nodes.SpecVersion, NodeID: "nd_broker", Token: "", Version: 1},
		"wrong prefix":  {SpecVersion: nodes.SpecVersion, NodeID: "nd_broker", Token: "shared-token-0123456789", Version: 1},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(res)
			}))
			defer srv.Close()
			control, err := nodes.NewFakeNode(nodes.FakeNodeConfig{BaseURL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			cfg := Config{TunnelCredentialBroker: true, TunnelServerAddr: "frps.example.test", TunnelServerPort: 7000, TunnelUseSystemCA: true}
			if _, err := buildTunnelClientConfig(context.Background(), cfg, control); err == nil {
				t.Fatal("buildTunnelClientConfig accepted invalid broker response")
			}
		})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	control, _ := nodes.NewFakeNode(nodes.FakeNodeConfig{BaseURL: srv.URL})
	cfg := Config{TunnelCredentialBroker: true, TunnelServerAddr: "frps.example.test", TunnelServerPort: 7000, TunnelUseSystemCA: true}
	if _, err := buildTunnelClientConfig(context.Background(), cfg, control); err == nil {
		t.Fatal("buildTunnelClientConfig accepted broker HTTP error")
	}
}
