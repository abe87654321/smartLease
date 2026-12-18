package main

import (
	"testing"
	"time"
)

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("NODE_API_URL", "")
	t.Setenv("NODE_CERT_FILE", "")
	t.Setenv("NODE_KEY_FILE", "")
	t.Setenv("NODE_CA_FILE", "")
	t.Setenv("NODE_HEARTBEAT_INTERVAL", "")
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
		cfg.Runtime != defaultRuntime || cfg.DockerBinary != "docker" {
		t.Fatalf("config defaults = %+v", cfg)
	}

	t.Setenv("NODE_HEARTBEAT_INTERVAL", "30s")
	t.Setenv("NODE_SERVER_NAME", "api.example.test")
	cfg, err = configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv custom: %v", err)
	}
	if cfg.HeartbeatInterval != 30*time.Second || cfg.ServerName != "api.example.test" {
		t.Fatalf("custom config = %+v", cfg)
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
