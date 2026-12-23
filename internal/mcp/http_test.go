package mcp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearerTransport struct {
	base  http.RoundTripper
	token string
}

func (t bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.Header.Set("Authorization", "Bearer "+t.token)
	if t.base == nil {
		return http.DefaultTransport.RoundTrip(clone)
	}
	return t.base.RoundTrip(clone)
}

func TestValidateLoopbackAddr(t *testing.T) {
	tests := []struct {
		addr string
		ok   bool
	}{
		{"127.0.0.1:0", true},
		{"127.0.0.1:8765", true},
		{"[::1]:8765", true},
		{"localhost:8765", true},
		{"", false},
		{":8765", false},
		{"0.0.0.0:8765", false},
		{"[::]:8765", false},
		{"192.168.1.20:8765", false},
		{"example.com:8765", false},
		{"127.0.0.1", false},
		{"127.0.0.1:99999", false},
		{"127.0.0.1:http", false},
	}
	for _, tc := range tests {
		err := ValidateLoopbackAddr(tc.addr)
		if tc.ok && err != nil {
			t.Errorf("ValidateLoopbackAddr(%q) = %v, want nil", tc.addr, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("ValidateLoopbackAddr(%q) = nil, want error", tc.addr)
		}
	}
}

func TestServeHTTPRejectsNonLoopbackBeforeListening(t *testing.T) {
	fake := newFakeMCPAPI(t, testNow)
	srv := newTestServer(t, fake, true)
	for _, addr := range []string{"0.0.0.0:0", ":0", "192.0.2.10:8765"} {
		if err := srv.ServeHTTP(context.Background(), addr); err == nil {
			t.Errorf("ServeHTTP(%q) = nil, want error", addr)
		}
	}
}

func TestMCPHTTPStreamableTransportAndLocalhostProtection(t *testing.T) {
	fake := newFakeMCPAPI(t, testNow)
	srv := newTestServer(t, fake, true)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ctx := context.Background()
	client := sdk.NewClient(&sdk.Implementation{Name: "mcp-http-test", Version: "1.0"}, nil)
	authed := &http.Client{Transport: bearerTransport{base: ts.Client().Transport, token: testMCPHTTPToken}}
	cs, err := client.Connect(ctx, &sdk.StreamableClientTransport{
		Endpoint:             ts.URL,
		HTTPClient:           authed,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("HTTP connect: %v", err)
	}
	defer cs.Close()

	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("HTTP ListTools: %v", err)
	}
	if len(tools.Tools) != 25 {
		t.Fatalf("HTTP tools = %d, want 25", len(tools.Tools))
	}
	_, wallet := callToolOK(t, cs, "wallet.get", nil)
	if wallet["id"] != "w_mcp" {
		t.Errorf("HTTP wallet.get = %v", wallet)
	}
	res, err := cs.ReadResource(ctx, &sdk.ReadResourceParams{URI: "catalog://models"})
	if err != nil {
		t.Fatalf("HTTP ReadResource: %v", err)
	}
	if len(res.Contents) != 1 || !strings.Contains(res.Contents[0].Text, "DeepSeek-V4.1-Flash") {
		t.Errorf("HTTP catalog resource = %+v", res.Contents)
	}
	for _, r := range fake.take() {
		if r.Path == "/v1/wallet" && (r.Authorization == "" || r.IdempotencyKey != "") {
			t.Errorf("HTTP wallet request headers = %+v", r)
		}
	}

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`
	// Audit M7: missing or wrong bearer token is rejected before tool dispatch.
	for _, token := range []string{"", "wrong-token"} {
		req, err := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(initBody))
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
			t.Fatalf("unauth HTTP: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("token %q status = %d, want 401", token, resp.StatusCode)
		}
	}

	// DNS-rebinding protection: a loopback request with a non-localhost Host is rejected.
	req, err := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(initBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "evil.example"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("POST with bad Host: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("bad Host status = %d, want 403", resp.StatusCode)
	}

	// Cross-origin browser requests are rejected.
	req, err = http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(initBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Origin", "https://evil.example")
	resp, err = ts.Client().Do(req)
	if err != nil {
		t.Fatalf("cross-origin POST: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-origin status = %d, want 403", resp.StatusCode)
	}

	// Stateless mode has no GET SSE stream (405); a GET with a bad Host is still rejected.
	req, err = http.NewRequest(http.MethodGet, ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testMCPHTTPToken)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Origin", "https://evil.example")
	resp, err = ts.Client().Do(req)
	if err != nil {
		t.Fatalf("GET stream: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("stateless GET status = %d, want 405", resp.StatusCode)
	}
	req, err = http.NewRequest(http.MethodGet, ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "evil.example"
	req.Header.Set("Authorization", "Bearer "+testMCPHTTPToken)
	req.Header.Set("Accept", "text/event-stream")
	resp, err = ts.Client().Do(req)
	if err != nil {
		t.Fatalf("GET bad Host: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("bad Host GET status = %d, want 403", resp.StatusCode)
	}
}
