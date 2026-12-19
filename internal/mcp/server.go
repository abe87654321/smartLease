// Package mcp implements the Compute Lease MCP server (DESIGN.md §10.2): a
// thin adapter over the shared internal/butler client exposing the lease,
// deploy, endpoint, wallet, policy, report, event and audit tools plus
// read-only resources over stdio and streamable HTTP.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/butler"
)

// Options configures an MCP server.
type Options struct {
	Version string
	Logger  *slog.Logger
}

// Server is the Compute Lease MCP server. It reuses the CLI's signed client
// and credential store; it never approves anything.
type Server struct {
	client  *butler.Client
	sdk     *sdk.Server
	logger  *slog.Logger
	version string
}

// New builds the MCP server over client.
func New(client *butler.Client, opts Options) (*Server, error) {
	if client == nil {
		return nil, errors.New("mcp: client is required")
	}
	version := strings.TrimSpace(opts.Version)
	if version == "" {
		version = "0.1.0"
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := &Server{client: client, logger: logger, version: version}
	sdkServer := sdk.NewServer(&sdk.Implementation{
		Name:        "compute-lease",
		Title:       "Compute Lease",
		Version:     version,
		Description: "Agent-native compute lease control plane",
	}, &sdk.ServerOptions{
		Logger: logger,
		Instructions: "Compute Lease lets an agent search and quote machines, rent and deploy leases, manage endpoint keys, " +
			"read wallet/policy/reports/events/audit, and propose policy changes. Approvals happen only on the phone via " +
			"verification links; no tool approves anything. Tool results are JSON. A pending_confirmation result is a " +
			"normal result (not an error) carrying confirmation_id, qr and verification_uri so the agent can relay them to the user.",
	})
	s.registerTools(sdkServer)
	s.registerResources(sdkServer)
	s.sdk = sdkServer
	return s, nil
}

// Handler returns the streamable HTTP transport handler. It is stateless,
// returns JSON responses, keeps the SDK's localhost DNS-rebinding protection,
// and rejects cross-origin browser requests.
func (s *Server) Handler() http.Handler {
	h := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server {
		return s.sdk
	}, &sdk.StreamableHTTPOptions{
		Stateless:                    true,
		JSONResponse:                 true,
		Logger:                       s.logger,
		PropagateRequestCancellation: true,
	})
	return http.NewCrossOriginProtection().Handler(h)
}

// ServeStdio runs the server over newline-delimited JSON on stdin/stdout.
func (s *Server) ServeStdio(ctx context.Context) error {
	return s.Serve(ctx, &sdk.StdioTransport{})
}

// Serve runs the server over an MCP transport until the context is cancelled
// or the transport closes.
func (s *Server) Serve(ctx context.Context, transport sdk.Transport) error {
	if transport == nil {
		return errors.New("mcp: transport is required")
	}
	err := s.sdk.Run(ctx, transport)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// ValidateLoopbackAddr validates that addr is a host:port bound to a loopback
// host. The HTTP transport exposes locally stored agent credentials, so it
// must never listen on a routable interface.
func ValidateLoopbackAddr(addr string) error {
	addr = strings.TrimSpace(addr)
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("mcp: invalid listen address %q: %w", addr, err)
	}
	if host == "" {
		return fmt.Errorf("mcp: listen address %q must bind a loopback host", addr)
	}
	if !strings.EqualFold(host, "localhost") {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("mcp: listen address %q must bind a loopback host (127.0.0.1, ::1 or localhost)", addr)
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("mcp: listen address %q has an invalid port", addr)
	}
	return nil
}

// ServeHTTP listens on the loopback-only address addr and serves the
// streamable HTTP MCP transport until ctx is cancelled.
func (s *Server) ServeHTTP(ctx context.Context, addr string) error {
	if err := ValidateLoopbackAddr(addr); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("mcp: listen %s: %w", addr, err)
	}
	return s.ServeListener(ctx, ln)
}

// ServeListener serves the streamable HTTP MCP transport on an already-bound
// loopback listener.
func (s *Server) ServeListener(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("mcp: listener is required")
	}
	tcp, ok := ln.Addr().(*net.TCPAddr)
	if !ok || tcp.IP == nil || !tcp.IP.IsLoopback() {
		_ = ln.Close()
		return fmt.Errorf("mcp: listener %v is not loopback-only", ln.Addr())
	}
	s.logger.Info("mcp http listening", "addr", ln.Addr().String())
	httpSrv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- httpSrv.Serve(ln) }()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		err := <-errCh
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-errCh:
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func toolResultJSON(text string, isError bool) (*sdk.CallToolResult, any, error) {
	return &sdk.CallToolResult{
		Content: []sdk.Content{&sdk.TextContent{Text: text}},
		IsError: isError,
	}, nil, nil
}

func (s *Server) okJSON(v any) (*sdk.CallToolResult, any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return toolResultJSON(string(mustErrorEnvelope(apierr.New(apierr.CodeInternal, "failed to encode tool result"))), true)
	}
	return toolResultJSON(string(b), false)
}

func (s *Server) okRaw(body []byte) (*sdk.CallToolResult, any, error) {
	trimmed := strings.TrimSpace(string(body))
	if !json.Valid([]byte(trimmed)) {
		return toolResultJSON(string(mustErrorEnvelope(apierr.New(apierr.CodeInternal, "control-plane API returned an invalid JSON response"))), true)
	}
	return toolResultJSON(trimmed, false)
}

func mustErrorEnvelope(e apierr.Error) []byte {
	b, err := json.Marshal(apierr.Response{SpecVersion: apierr.SpecVersion, Error: e})
	if err != nil {
		return []byte(`{"spec_version":"1.1","error":{"code":"INTERNAL","http":500,"detail":"internal error","remediation":{"untrusted":false,"options":[]}}}`)
	}
	return b
}

func validationError(detail string) (*sdk.CallToolResult, any, error) {
	e := apierr.New(apierr.CodeInternal, detail)
	e.HTTP = http.StatusBadRequest
	return toolResultJSON(string(mustErrorEnvelope(e)), true)
}

// errorEnvelope converts any client error into a safe machine-readable API
// error envelope. Raw Go errors are never echoed; only controlled API error
// bodies and a few known credential messages are surfaced.
func errorEnvelope(err error) []byte {
	if status, body, ok := butler.APIErrorInfo(err); ok {
		trimmed := strings.TrimSpace(string(body))
		if trimmed != "" && json.Valid([]byte(trimmed)) {
			return []byte(trimmed)
		}
		e := apierr.New(apierr.CodeInternal, "control-plane API returned an invalid error response")
		e.HTTP = status
		if e.HTTP < 400 || e.HTTP > 599 {
			e.HTTP = http.StatusInternalServerError
		}
		return mustErrorEnvelope(e)
	}
	if butler.IsNetworkError(err) {
		e := apierr.New(apierr.CodeInternal, "control-plane API request failed",
			"check that the API is running and BUTLER_API_URL points to it")
		e.HTTP = http.StatusBadGateway
		return mustErrorEnvelope(e)
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "not logged in"):
		e := apierr.New(apierr.CodeUnauthenticated, "agent is not logged in; run `butler auth login` first",
			"run `butler auth login` to bind this agent")
		return mustErrorEnvelope(e)
	case strings.Contains(msg, "stored credentials are corrupt"), strings.Contains(msg, "stored private key is invalid"):
		e := apierr.New(apierr.CodeUnauthenticated, "stored agent credentials are invalid",
			"run `butler auth login` to re-bind this agent")
		return mustErrorEnvelope(e)
	default:
		return mustErrorEnvelope(apierr.New(apierr.CodeInternal, "tool request failed"))
	}
}

func (s *Server) fail(err error) (*sdk.CallToolResult, any, error) {
	return toolResultJSON(string(errorEnvelope(err)), true)
}
