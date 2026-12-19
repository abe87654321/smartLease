package main

import (
	"strings"
	"testing"
)

func TestParseConfigDefaultsAndEnv(t *testing.T) {
	getenv := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}
	cfg, err := parseConfig(nil, getenv(nil))
	if err != nil {
		t.Fatalf("parseConfig defaults: %v", err)
	}
	if cfg.Transport != "stdio" || cfg.APIURL != "http://localhost:8080" || cfg.Addr != "127.0.0.1:8765" {
		t.Fatalf("default config = %+v", cfg)
	}

	cfg, err = parseConfig(nil, getenv(map[string]string{
		"MCP_TRANSPORT":  "http",
		"MCP_HTTP_ADDR":  "127.0.0.1:9001",
		"BUTLER_API_URL": "http://127.0.0.1:8089",
	}))
	if err != nil {
		t.Fatalf("parseConfig env: %v", err)
	}
	if cfg.Transport != "http" || cfg.Addr != "127.0.0.1:9001" || cfg.APIURL != "http://127.0.0.1:8089" {
		t.Fatalf("env config = %+v", cfg)
	}

	cfg, err = parseConfig([]string{"--transport", "streamable-http", "--addr", "127.0.0.1:0", "--api", "http://api.local"}, getenv(nil))
	if err != nil {
		t.Fatalf("parseConfig flags: %v", err)
	}
	if cfg.Transport != "http" || cfg.Addr != "127.0.0.1:0" || cfg.APIURL != "http://api.local" {
		t.Fatalf("flag config = %+v", cfg)
	}
}

func TestParseConfigRejectsUnsafeOrInvalidValues(t *testing.T) {
	noEnv := func(string) string { return "" }
	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
		want string
	}{
		{"bad transport", []string{"--transport", "websocket"}, nil, "transport"},
		{"http non-loopback addr", []string{"--transport", "http", "--addr", "0.0.0.0:8765"}, nil, "loopback"},
		{"env non-loopback addr", nil, map[string]string{"MCP_TRANSPORT": "http", "MCP_HTTP_ADDR": ":8765"}, "loopback"},
		{"missing api", []string{"--api", " "}, nil, "api url"},
		{"unknown flag", []string{"--nope"}, nil, "flag"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			getenv := func(string) string { return "" }
			if tc.env != nil {
				getenv = func(k string) string { return tc.env[k] }
			}
			_, err := parseConfig(tc.args, getenv)
			if err == nil {
				t.Fatalf("parseConfig(%v) succeeded, want error containing %q", tc.args, tc.want)
			}
			if !strings.Contains(strings.ToLower(err.Error()), tc.want) {
				t.Fatalf("error = %q, want substring %q", err, tc.want)
			}
		})
	}
	if _, err := parseConfig(nil, noEnv); err != nil {
		t.Fatalf("empty env defaults: %v", err)
	}
}
