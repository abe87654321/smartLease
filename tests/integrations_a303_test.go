package tests

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A3-03 acceptance: docs/integrations contains usable config examples for
// opencode V2 and Claude Code, for both stdio and loopback streamable HTTP,
// with no inline secrets and no approval surface.
func TestA303ClientConfigExamples(t *testing.T) {
	dir := filepath.Join("..", "docs", "integrations")
	read := func(name string) map[string]any {
		t.Helper()
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatalf("%s is not valid JSON: %v", name, err)
		}
		if strings.Contains(string(body), "qlk_") || strings.Contains(string(body), "qht_") {
			t.Errorf("%s must not contain inline secrets", name)
		}
		return doc
	}

	object := func(t *testing.T, v any, path string) map[string]any {
		t.Helper()
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("%s is %T, want object", path, v)
		}
		return m
	}
	value := func(t *testing.T, m map[string]any, key, path string) any {
		t.Helper()
		v, ok := m[key]
		if !ok {
			t.Fatalf("%s missing %q", path, key)
		}
		return v
	}
	stringValue := func(t *testing.T, m map[string]any, key, path string) string {
		t.Helper()
		s, ok := value(t, m, key, path).(string)
		if !ok {
			t.Fatalf("%s.%s is not a string", path, key)
		}
		return s
	}
	stringList := func(t *testing.T, v any, path string) []string {
		t.Helper()
		list, ok := v.([]any)
		if !ok {
			t.Fatalf("%s is %T, want array", path, v)
		}
		out := make([]string, 0, len(list))
		for i, item := range list {
			s, ok := item.(string)
			if !ok {
				t.Fatalf("%s[%d] is not a string", path, i)
			}
			out = append(out, s)
		}
		return out
	}

	opencodeServer := func(t *testing.T, file, wantType string) map[string]any {
		t.Helper()
		doc := read(file)
		if got := stringValue(t, doc, "$schema", file); got != "https://opencode.ai/config.json" {
			t.Errorf("%s $schema = %q", file, got)
		}
		mcp := object(t, value(t, doc, "mcp", file), file+".mcp")
		servers := object(t, value(t, mcp, "servers", file+".mcp"), file+".mcp.servers")
		srv := object(t, value(t, servers, "compute-lease", file+".mcp.servers"), file+".mcp.servers.compute-lease")
		if got := stringValue(t, srv, "type", file+".mcp.servers.compute-lease"); got != wantType {
			t.Errorf("%s type = %q, want %q", file, got, wantType)
		}
		if got := stringValue(t, srv, "protocol", file+".mcp.servers.compute-lease"); got != "legacy" {
			t.Errorf("%s protocol = %q, want legacy", file, got)
		}
		return srv
	}

	// opencode stdio example.
	ocStdio := opencodeServer(t, "opencode.json", "local")
	cmd := stringList(t, value(t, ocStdio, "command", "opencode.json"), "opencode.json command")
	joined := strings.Join(cmd, " ")
	if !strings.HasSuffix(cmd[0], "mcp") || !strings.Contains(joined, "--api") || !strings.Contains(joined, "http://localhost:8080") {
		t.Errorf("opencode.json command = %v, want mcp binary with --api", cmd)
	}

	// opencode HTTP example.
	ocHTTP := opencodeServer(t, "opencode.http.json", "remote")
	if got := stringValue(t, ocHTTP, "url", "opencode.http.json"); got != "http://127.0.0.1:8765" {
		t.Errorf("opencode.http.json url = %q", got)
	}
	if got, ok := value(t, ocHTTP, "oauth", "opencode.http.json").(bool); !ok || got {
		t.Errorf("opencode.http.json oauth = %v, want false", got)
	}
	ocHeaders := object(t, value(t, ocHTTP, "headers", "opencode.http.json"), "opencode.http.json.headers")
	if got := stringValue(t, ocHeaders, "Authorization", "opencode.http.json.headers"); got != "Bearer {env:MCP_API_KEY}" {
		t.Errorf("opencode.http.json Authorization = %q", got)
	}

	claudeServer := func(t *testing.T, file string) map[string]any {
		t.Helper()
		doc := read(file)
		servers := object(t, value(t, doc, "mcpServers", file), file+".mcpServers")
		return object(t, value(t, servers, "compute-lease", file+".mcpServers"), file+".mcpServers.compute-lease")
	}

	// Claude Code stdio example.
	ccStdio := claudeServer(t, "claude-code.mcp.json")
	if got := stringValue(t, ccStdio, "command", "claude-code.mcp.json"); !strings.HasSuffix(got, "mcp") {
		t.Errorf("claude-code.mcp.json command = %q, want mcp binary", got)
	}
	args := stringList(t, value(t, ccStdio, "args", "claude-code.mcp.json"), "claude-code.mcp.json args")
	joined = strings.Join(args, " ")
	if !strings.Contains(joined, "--api") || !strings.Contains(joined, "http://localhost:8080") {
		t.Errorf("claude-code.mcp.json args = %v, want --api URL", args)
	}

	// Claude Code HTTP example.
	ccHTTP := claudeServer(t, "claude-code.http.mcp.json")
	if got := stringValue(t, ccHTTP, "type", "claude-code.http.mcp.json"); got != "http" {
		t.Errorf("claude-code.http.mcp.json type = %q, want http", got)
	}
	if got := stringValue(t, ccHTTP, "url", "claude-code.http.mcp.json"); got != "http://127.0.0.1:8765" {
		t.Errorf("claude-code.http.mcp.json url = %q", got)
	}
	ccHeaders := object(t, value(t, ccHTTP, "headers", "claude-code.http.mcp.json"), "claude-code.http.mcp.json.headers")
	if got := stringValue(t, ccHeaders, "Authorization", "claude-code.http.mcp.json.headers"); got != "Bearer ${MCP_API_KEY}" {
		t.Errorf("claude-code.http.mcp.json Authorization = %q", got)
	}

	// README documents both clients, both transports, the loopback token and
	// the no-approval-tool boundary.
	readmeBody, err := os.ReadFile(filepath.Join(dir, "README.md"))
	if err != nil {
		t.Fatalf("read README.md: %v", err)
	}
	readme := string(readmeBody)
	for _, want := range []string{
		"opencode", "Claude Code", "stdio", "streamable HTTP", "127.0.0.1:8765",
		"mcp-http-token", "MCP_API_KEY", "butler auth login", "no approval tool",
		"opencode.json", "opencode.http.json", "claude-code.mcp.json",
		"claude-code.http.mcp.json", "25 tools", "5 resources",
	} {
		if !strings.Contains(readme, want) {
			t.Errorf("docs/integrations/README.md missing %q", want)
		}
	}
}
