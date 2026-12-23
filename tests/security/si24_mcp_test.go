package security

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ql/compute-lease/internal/butler"
	mcpsrv "github.com/ql/compute-lease/internal/mcp"
)

// Security check for the MCP surface (DESIGN.md §10.2 / §5.2): the server
// exposes the documented tool/resource inventory and never an approval tool;
// its HTTP transport is loopback-only and rejects DNS-rebinding Host headers
// and cross-origin browser requests.
func TestSec_MCPNoApprovalToolAndLoopbackOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// A public client needs no credentials to construct the server or list tools.
	client, err := butler.NewPublicClient("http://127.0.0.1:1", &http.Client{Timeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const httpToken = "si24-mcp-http-bearer-token-0123456789"
	srv, err := mcpsrv.New(client, mcpsrv.Options{AuthToken: httpToken})
	if err != nil {
		t.Fatal(err)
	}

	serverTransport, clientTransport := sdk.NewInMemoryTransports()
	go func() { _ = srv.Serve(ctx, serverTransport) }()
	cs, err := sdk.NewClient(&sdk.Implementation{Name: "si-mcp", Version: "1.0"}, nil).
		Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer cs.Close()

	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	want := map[string]bool{
		"lease.search": true, "lease.quote": true, "lease.create": true, "lease.get": true,
		"lease.list": true, "lease.renew": true, "lease.cancel": true, "deploy.trigger": true,
		"deploy.status": true, "endpoint.get": true, "endpoint.key_create": true,
		"endpoint.key_revoke": true, "wallet.get": true, "wallet.topup_quote": true,
		"policy.get": true, "policy.propose": true, "reports.summary": true, "reports.query": true,
		"events.poll": true, "audit.export": true,
		"market.board": true, "market.changes": true, "route.get": true,
		"route.history": true, "route.set": true,
	}
	if len(tools.Tools) != len(want) {
		t.Fatalf("MCP tools = %d, want %d", len(tools.Tools), len(want))
	}
	for _, tool := range tools.Tools {
		if !want[tool.Name] {
			t.Errorf("unexpected MCP tool %q", tool.Name)
		}
		lower := strings.ToLower(tool.Name)
		if strings.Contains(lower, "approve") || strings.Contains(lower, "confirm") {
			t.Errorf("MCP exposes approval-like tool %q", tool.Name)
		}
	}
	if _, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "policy.approve"}); err == nil {
		t.Fatal("MCP policy.approve was callable")
	}
	if _, err := cs.CallTool(ctx, &sdk.CallToolParams{Name: "confirmations.approve"}); err == nil {
		t.Fatal("MCP confirmations.approve was callable")
	}

	resources, err := cs.ListResources(ctx, nil)
	if err != nil {
		t.Fatalf("ListResources: %v", err)
	}
	gotRes := map[string]bool{}
	for _, r := range resources.Resources {
		gotRes[r.URI] = true
	}
	for _, uri := range []string{"catalog://models", "catalog://machines", "policy://current", "report://summary"} {
		if !gotRes[uri] {
			t.Errorf("missing MCP resource %s", uri)
		}
	}
	templates, err := cs.ListResourceTemplates(ctx, nil)
	if err != nil {
		t.Fatalf("ListResourceTemplates: %v", err)
	}
	if len(templates.ResourceTemplates) != 1 || templates.ResourceTemplates[0].URITemplate != "contract://{lease_id}" {
		t.Errorf("MCP resource templates = %+v", templates.ResourceTemplates)
	}

	// Loopback-only HTTP binding.
	for _, addr := range []string{"0.0.0.0:0", ":8080", "192.168.1.5:8765", "example.com:8765", "[::]:8765"} {
		if err := srv.ServeHTTP(ctx, addr); err == nil {
			t.Errorf("ServeHTTP(%q) accepted a non-loopback address", addr)
		}
	}

	// DNS-rebinding Host and cross-origin browser requests are rejected.
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`
	// Audit M7: any local process without the bearer token is rejected.
	for _, token := range []string{"", "wrong"} {
		req, err := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("MCP HTTP token %q status = %d, want 401", token, resp.StatusCode)
		}
	}
	for _, tc := range []struct {
		name   string
		host   string
		origin string
	}{
		{"bad host", "evil.example", ""},
		{"cross origin", "", "https://evil.example"},
	} {
		req, err := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if tc.host != "" {
			req.Host = tc.host
		}
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s status = %d, want 403", tc.name, resp.StatusCode)
		}
	}
}
