// Package frpsauth implements the frps HTTP server plugin (audit M4): it
// verifies each node's platform-issued frpc credential and authorizes only
// the customDomains belonging to that node's assigned leases / pool
// deployments.
//
// The plugin is designed to run beside frps configured with:
//   - transport.tls.trustedCaFile requiring a node client certificate (mTLS
//     on the frpc <-> frps link), and
//   - token auth with an empty token, so no shared frps secret is configured
//     in frpc. The per-node credential carried in frpc metadatas is validated
//     here instead, and Ping re-validates it so revoked credentials drop
//     live sessions.
package frpsauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"

	"github.com/ql/compute-lease/nodeagent/tunnel"
)

const (
	// MetadataNodeIDKey / MetadataNodeTokenKey are the frpc global metadata
	// keys carried into Login, NewProxy and Ping plugin calls.
	MetadataNodeIDKey    = "ql_node_id"
	MetadataNodeTokenKey = "ql_node_token"
	// CredentialPrefix mirrors nodes.TunnelCredentialPrefix (kept local so
	// this package stays a leaf independent of internal/nodes).
	CredentialPrefix = "qft_"

	maxPluginBodyBytes = 64 << 10
)

var (
	// ErrInvalidConfig is returned for malformed plugin configuration.
	ErrInvalidConfig = errors.New("frpsauth: invalid config")
	nodeIDPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)
)

// Scope is one lease or pool deployment assigned to a node.
type Scope struct {
	ID       string
	RegionID string
}

// Directory is the control-plane data seam used by the plugin.
type Directory interface {
	// VerifyTunnelCredential reports whether nodeID has an active (not
	// revoked), non-disabled credential with the supplied SHA-256 token hash.
	VerifyTunnelCredential(ctx context.Context, nodeID string, tokenHash []byte) (bool, error)
	// ListTunnelScopes returns the live lease / pool deployment scopes
	// currently assigned to nodeID.
	ListTunnelScopes(ctx context.Context, nodeID string) ([]Scope, error)
}

// Config configures the frps HTTP plugin.
type Config struct {
	EndpointDomain string
	Directory      Directory
	Logger         *slog.Logger
}

// Plugin is the frps HTTP server plugin handler.
type Plugin struct {
	endpointDomain string
	dir            Directory
	logger         *slog.Logger
}

// NewPlugin validates cfg and builds the HTTP plugin handler.
func NewPlugin(cfg Config) (*Plugin, error) {
	if cfg.Directory == nil {
		return nil, fmt.Errorf("%w: directory is required", ErrInvalidConfig)
	}
	domain := strings.TrimSpace(cfg.EndpointDomain)
	if domain == "" {
		domain = tunnel.DefaultEndpointDomain
	}
	if _, err := tunnel.LeaseDomain("ls_check", "cn-gd", domain); err != nil {
		return nil, fmt.Errorf("%w: endpoint domain: %v", ErrInvalidConfig, err)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Plugin{
		endpointDomain: domain,
		dir:            cfg.Directory,
		logger:         logger,
	}, nil
}

type pluginRequest struct {
	Version string          `json:"version"`
	Op      string          `json:"op"`
	Content json.RawMessage `json:"content"`
}

type pluginResponse struct {
	Reject       bool   `json:"reject"`
	RejectReason string `json:"reject_reason,omitempty"`
	Unchange     bool   `json:"unchange,omitempty"`
	Content      any    `json:"content,omitempty"`
}

func reject(reason string) pluginResponse {
	return pluginResponse{Reject: true, RejectReason: reason}
}

func allowUnchanged() pluginResponse {
	return pluginResponse{Reject: false, Unchange: true}
}

func writePluginJSON(w http.ResponseWriter, res pluginResponse) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(res)
}

// ServeHTTP implements the frp HTTP server plugin protocol
// (POST /handler?version=...&op=Login|NewProxy|Ping).
func (p *Plugin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writePluginJSON(w, reject("invalid request"))
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPluginBodyBytes))
	if err != nil {
		writePluginJSON(w, reject("invalid request"))
		return
	}
	var req pluginRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writePluginJSON(w, reject("invalid request"))
		return
	}
	op := r.URL.Query().Get("op")
	if op == "" {
		op = req.Op
	} else if req.Op != "" && req.Op != op {
		writePluginJSON(w, reject("invalid request"))
		return
	}
	switch op {
	case "Login":
		writePluginJSON(w, p.handleLogin(r.Context(), req.Content))
	case "NewProxy":
		writePluginJSON(w, p.handleNewProxy(r.Context(), req.Content))
	case "Ping":
		writePluginJSON(w, p.handlePing(r.Context(), req.Content))
	default:
		writePluginJSON(w, reject("invalid request"))
	}
}

func (p *Plugin) verifyNode(ctx context.Context, metaNodeID, metaToken string) (string, bool) {
	nodeID := strings.TrimSpace(metaNodeID)
	token := strings.TrimSpace(metaToken)
	if !nodeIDPattern.MatchString(nodeID) || !strings.HasPrefix(token, CredentialPrefix) || len(token) < 16 || len(token) > 512 {
		return "", false
	}
	sum := sha256.Sum256([]byte(token))
	ok, err := p.dir.VerifyTunnelCredential(ctx, nodeID, sum[:])
	if err != nil {
		p.logger.Warn("frpsauth: credential lookup failed", "node_id", nodeID, "error", err)
		return "", false
	}
	return nodeID, ok
}

func metaString(metas map[string]any, key string) string {
	if v, ok := metas[key].(string); ok {
		return v
	}
	return ""
}

func stringMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func userMetas(content map[string]any) map[string]any {
	user := stringMap(content["user"])
	if user == nil {
		return nil
	}
	return stringMap(user["metas"])
}

func (p *Plugin) handleLogin(ctx context.Context, rawContent json.RawMessage) pluginResponse {
	var content map[string]any
	if err := json.Unmarshal(rawContent, &content); err != nil || content == nil {
		return reject("invalid request")
	}
	metas := stringMap(content["metas"])
	if _, ok := p.verifyNode(ctx, metaString(metas, MetadataNodeIDKey), metaString(metas, MetadataNodeTokenKey)); !ok {
		return reject("authentication failed")
	}
	// Do not rewrite the login: the frps auth token is empty and the frpc
	// transport is mutually authenticated with node client certificates.
	return allowUnchanged()
}

type newProxyWire struct {
	User struct {
		User  string            `json:"user"`
		Metas map[string]string `json:"metas"`
		RunID string            `json:"run_id"`
	} `json:"user"`
	ProxyName     string   `json:"proxy_name"`
	ProxyType     string   `json:"proxy_type"`
	CustomDomains []string `json:"custom_domains"`
	SubDomain     string   `json:"subdomain"`
}

func (p *Plugin) handleNewProxy(ctx context.Context, rawContent json.RawMessage) pluginResponse {
	var c newProxyWire
	if err := json.Unmarshal(rawContent, &c); err != nil {
		return reject("invalid request")
	}
	nodeID, ok := p.verifyNode(ctx, c.User.Metas[MetadataNodeIDKey], c.User.Metas[MetadataNodeTokenKey])
	if !ok {
		return reject("authentication failed")
	}
	if c.ProxyType != "https" || c.SubDomain != "" || len(c.CustomDomains) == 0 {
		return reject("proxy not authorized")
	}
	scopes, err := p.dir.ListTunnelScopes(ctx, nodeID)
	if err != nil {
		p.logger.Warn("frpsauth: scope lookup failed", "node_id", nodeID, "error", err)
		return reject("authentication failed")
	}
	allowed := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		domain, err := tunnel.LeaseDomain(scope.ID, scope.RegionID, p.endpointDomain)
		if err == nil {
			allowed[strings.ToLower(domain)] = true
		}
	}
	for _, domain := range c.CustomDomains {
		d := strings.ToLower(strings.TrimSpace(domain))
		if d == "" || !allowed[d] {
			return reject("proxy not authorized")
		}
	}
	return allowUnchanged()
}

func (p *Plugin) handlePing(ctx context.Context, rawContent json.RawMessage) pluginResponse {
	// Ping content is {user:{user,metas,run_id}, privilege_key, timestamp}.
	// Re-validating the per-node credential here means a revoked or rotated
	// credential fails the next heartbeat and frps closes the control session.
	dec := json.NewDecoder(bytes.NewReader(rawContent))
	var content map[string]any
	if err := dec.Decode(&content); err != nil || content == nil {
		return reject("invalid request")
	}
	metas := userMetas(content)
	if _, ok := p.verifyNode(ctx, metaString(metas, MetadataNodeIDKey), metaString(metas, MetadataNodeTokenKey)); !ok {
		return reject("authentication failed")
	}
	return allowUnchanged()
}
