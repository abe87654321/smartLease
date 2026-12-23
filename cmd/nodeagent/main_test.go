package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/redact"
)

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("NODE_API_URL", "")
	t.Setenv("NODE_CERT_FILE", "")
	t.Setenv("NODE_KEY_FILE", "")
	t.Setenv("NODE_CA_FILE", "")
	t.Setenv("NODE_HEARTBEAT_INTERVAL", "")
	t.Setenv("NODE_HEALTH_POLL_INTERVAL", "")
	t.Setenv("NODE_HEALTH_POLL_TIMEOUT", "")
	t.Setenv("NODE_RUNTIME", "")
	t.Setenv("NODE_VLLM_IMAGE", "")
	t.Setenv("NODE_DOCKER_BIN", "")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted empty configuration")
	}

	t.Setenv("NODE_API_URL", "https://127.0.0.1:9443")
	t.Setenv("NODE_CERT_FILE", "node.pem")
	t.Setenv("NODE_KEY_FILE", "node-key.pem")
	t.Setenv("NODE_CA_FILE", "ca.pem")
	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv defaults: %v", err)
	}
	if cfg.APIURL != "https://127.0.0.1:9443" || cfg.CertFile != "node.pem" ||
		cfg.KeyFile != "node-key.pem" || cfg.CAFile != "ca.pem" ||
		cfg.HeartbeatInterval != defaultHeartbeatInterval || cfg.Now == nil ||
		cfg.HealthPollInterval != 0 || cfg.HealthPollTimeout != 0 ||
		cfg.Runtime != defaultRuntime || cfg.DockerBinary != "docker" {
		t.Fatalf("config defaults = %+v", cfg)
	}

	t.Setenv("NODE_HEARTBEAT_INTERVAL", "30s")
	t.Setenv("NODE_HEALTH_POLL_INTERVAL", "2s")
	t.Setenv("NODE_HEALTH_POLL_TIMEOUT", "10m")
	t.Setenv("NODE_SERVER_NAME", "api.example.test")
	cfg, err = configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv custom: %v", err)
	}
	if cfg.HeartbeatInterval != 30*time.Second || cfg.ServerName != "api.example.test" ||
		cfg.HealthPollInterval != 2*time.Second || cfg.HealthPollTimeout != 10*time.Minute {
		t.Fatalf("custom config = %+v", cfg)
	}
	for _, bad := range []string{"garbage", "0s", "-5s"} {
		t.Setenv("NODE_HEALTH_POLL_INTERVAL", bad)
		if _, err := configFromEnv(); err == nil {
			t.Errorf("configFromEnv accepted NODE_HEALTH_POLL_INTERVAL=%q", bad)
		}
		t.Setenv("NODE_HEALTH_POLL_INTERVAL", "")
		t.Setenv("NODE_HEALTH_POLL_TIMEOUT", bad)
		if _, err := configFromEnv(); err == nil {
			t.Errorf("configFromEnv accepted NODE_HEALTH_POLL_TIMEOUT=%q", bad)
		}
		t.Setenv("NODE_HEALTH_POLL_TIMEOUT", "")
	}

	t.Setenv("NODE_RUNTIME", "docker")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted NODE_RUNTIME=docker without NODE_VLLM_IMAGE")
	}
	t.Setenv("NODE_VLLM_IMAGE", "vllm/vllm-openai:test")
	t.Setenv("NODE_DOCKER_BIN", "docker-test")
	cfg, err = configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv docker: %v", err)
	}
	if cfg.Runtime != "docker" || cfg.VLLMImage != "vllm/vllm-openai:test" || cfg.DockerBinary != "docker-test" {
		t.Fatalf("docker config = %+v", cfg)
	}
	t.Setenv("NODE_RUNTIME", "bogus")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted bogus NODE_RUNTIME")
	}
	t.Setenv("NODE_RUNTIME", "")

	for _, bad := range []string{"garbage", "0s", "-5s"} {
		t.Setenv("NODE_HEARTBEAT_INTERVAL", bad)
		if _, err := configFromEnv(); err == nil {
			t.Errorf("configFromEnv accepted NODE_HEARTBEAT_INTERVAL=%q", bad)
		}
	}

	t.Setenv("NODE_HEARTBEAT_INTERVAL", "1s")
	t.Setenv("NODE_API_URL", "http://127.0.0.1:9443")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("configFromEnv accepted non-HTTPS NODE_API_URL")
	}
}

// TestRunClaimCode: `nodeagent claim-code` gets the code over mTLS, prints it
// for the operator and exits without heartbeating; the code never reaches the
// log.
func TestRunClaimCode(t *testing.T) {
	pki := newRealTestPKI(t, t.TempDir())
	var paths []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(nodes.ClaimCodeResult{
			SpecVersion: nodes.SpecVersion, NodeID: "nd_1", ClaimCode: "qnc_printed",
			ExpiresAt: time.Date(2026, 12, 21, 4, 15, 0, 0, time.UTC),
		})
	}))
	srv.TLS = pki.serverTLS
	srv.StartTLS()
	defer srv.Close()
	t.Setenv("NODE_API_URL", srv.URL)
	t.Setenv("NODE_CERT_FILE", pki.clientCertFile)
	t.Setenv("NODE_KEY_FILE", pki.clientKeyFile)
	t.Setenv("NODE_CA_FILE", pki.caFile)
	t.Setenv("NODE_SERVER_NAME", "localhost")

	var logs, out bytes.Buffer
	logger := redact.NewLogger(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})
	if err := run(logger, []string{"claim-code"}, &out); err != nil {
		t.Fatalf("run claim-code: %v", err)
	}
	if len(paths) != 1 || paths[0] != "POST /node/v1/claim-code" {
		t.Fatalf("control-channel requests = %v, want the claim-code request only", paths)
	}
	for _, want := range []string{"nd_1", "qnc_printed", "2026-12-21T04:15:00Z"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output %q is missing %q", out.String(), want)
		}
	}
	if strings.Contains(logs.String(), "qnc_") {
		t.Fatalf("claim code reached the log: %s", logs.String())
	}

	if err := run(logger, []string{"bogus"}, &out); err == nil {
		t.Fatal("run accepted an unknown command")
	}
}
