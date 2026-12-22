// Package tunnel implements the node-side frp tunnel integration: validated
// frpc configuration writing (SNI passthrough `https` proxies, TLS to frps,
// per-node credentials in a separate 0600 credential file), per-lease
// certificate selection for the node gateway, and frpc process supervision
// (IMPLEMENTATION.md §4.5, DESIGN.md §2.3).
package tunnel

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/ql/compute-lease/internal/region"
)

const (
	// DefaultEndpointDomain is the illustrative endpoint DNS suffix from
	// DESIGN.md §2.3. The production domain/CA remains an open owner decision
	// (IMPLEMENTATION.md §12.1) and is configurable.
	DefaultEndpointDomain = "ep.ql.example"
	// DefaultLocalIP is the loopback address of the node gateway.
	DefaultLocalIP = "127.0.0.1"
	// DefaultFRPCBinary is the frpc executable name.
	DefaultFRPCBinary = "frpc"

	defaultRestartBackoff    = time.Second
	defaultMaxRestartBackoff = 30 * time.Second
	defaultStableAfter       = 30 * time.Second
	defaultStopGrace         = 5 * time.Second

	minTokenBytes = 16
	maxTokenBytes = 512
)

var (
	// ErrInvalidConfig is returned for malformed tunnel configuration,
	// certificate store entries, or unsafe file paths.
	ErrInvalidConfig = errors.New("tunnel: invalid config")
	// ErrUnknownServerName is returned when no per-lease certificate is bound
	// to the TLS ClientHello SNI.
	ErrUnknownServerName = errors.New("tunnel: unknown server name")
	// ErrInvalidCertificate is returned for expired, mismatched, or malformed
	// per-lease certificates.
	ErrInvalidCertificate = errors.New("tunnel: invalid certificate")
)

var (
	dnsLabelRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	nodeIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,127}$`)
)

func validateBrokerMetadata(nodeID, token string) error {
	if nodeID == "" && token == "" {
		return nil
	}
	if nodeID == "" || token == "" {
		return fmt.Errorf("node_id and node_token must be set together")
	}
	if !nodeIDRe.MatchString(nodeID) {
		return fmt.Errorf("node_id %q is not a valid node id", nodeID)
	}
	if err := validateToken(token); err != nil {
		return err
	}
	if !strings.HasPrefix(token, "qft_") {
		return fmt.Errorf("node_token must start with qft_")
	}
	return nil
}

func validateToken(token string) error {
	if len(token) < minTokenBytes || len(token) > maxTokenBytes {
		return fmt.Errorf("token length must be between %d and %d bytes", minTokenBytes, maxTokenBytes)
	}
	for _, r := range token {
		if r < 0x21 || r > 0x7e {
			return fmt.Errorf("token contains whitespace, control, or non-ASCII characters")
		}
	}
	return nil
}

// LeaseProxy configures one frpc `https` proxy: a lease's custom domain is
// routed by SNI (TLS passthrough) to the node gateway on loopback.
type LeaseProxy struct {
	LeaseID   string
	Region    string
	LocalIP   string // optional; defaults to 127.0.0.1; must be loopback
	LocalPort int    // node gateway TLS port
}

// ClientConfig is the desired frpc configuration for one node.
type ClientConfig struct {
	ServerAddr    string
	ServerPort    int
	TokenFile     string // dev/shared-token mode: credential file referenced by frpc auth.tokenSource
	TrustedCAFile string // CA bundle for the frpc <-> frps TLS link
	UseSystemCA   bool
	ServerName    string // TLS server name expected on the frps certificate
	// EndpointDomain defaults to DefaultEndpointDomain.
	EndpointDomain string
	// NodeID + NodeToken enable the audit-M4 per-node credential broker mode:
	// frpc uses an empty auth token (no shared frps secret), mutually
	// authenticates to frps with ClientCertFile/ClientKeyFile, carries the
	// per-node credential in metadatas for the frps auth plugin, and sends
	// heartbeats so the plugin can revoke a live session. Both empty keeps
	// the dev/shared-token behavior; setting one without the other fails
	// closed. Broker mode requires ClientCertFile+ClientKeyFile and rejects
	// TokenFile so a stale shared secret cannot silently remain in use.
	NodeID         string
	NodeToken      string
	ClientCertFile string
	ClientKeyFile  string
	Leases         []LeaseProxy
}

type frpcConfigJSON struct {
	ServerAddr string            `json:"serverAddr"`
	ServerPort int               `json:"serverPort"`
	Auth       frpcAuthJSON      `json:"auth"`
	Transport  frpcTransportJSON `json:"transport"`
	Metadatas  map[string]string `json:"metadatas,omitempty"`
	Log        frpcLogJSON       `json:"log"`
	Proxies    []frpcProxyJSON   `json:"proxies"`
}

type frpcAuthJSON struct {
	Method      string               `json:"method"`
	Token       string               `json:"token,omitempty"`
	TokenSource *frpcTokenSourceJSON `json:"tokenSource,omitempty"`
}

type frpcTokenSourceJSON struct {
	Type string             `json:"type"`
	File frpcFileSourceJSON `json:"file"`
}

type frpcFileSourceJSON struct {
	Path string `json:"path"`
}

type frpcTransportJSON struct {
	HeartbeatInterval int         `json:"heartbeatInterval,omitempty"`
	HeartbeatTimeout  int         `json:"heartbeatTimeout,omitempty"`
	TLS               frpcTLSJSON `json:"tls"`
}

type frpcTLSJSON struct {
	Enable        bool   `json:"enable"`
	TrustedCAFile string `json:"trustedCaFile,omitempty"`
	UseSystemCA   bool   `json:"useSystemCa,omitempty"`
	ServerName    string `json:"serverName,omitempty"`
	CertFile      string `json:"certFile,omitempty"`
	KeyFile       string `json:"keyFile,omitempty"`
}

type frpcLogJSON struct {
	To                string `json:"to"`
	Level             string `json:"level"`
	DisablePrintColor bool   `json:"disablePrintColor,omitempty"`
}

type frpcProxyJSON struct {
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	CustomDomains []string `json:"customDomains"`
	LocalIP       string   `json:"localIP"`
	LocalPort     int      `json:"localPort"`
}

// LeaseLabel converts a lease ID (for example ls_AB12) into a DNS-safe label
// (ls-ab12). The mapping is lowercase with underscores replaced by hyphens.
func LeaseLabel(leaseID string) (string, error) {
	if leaseID == "" || leaseID != strings.TrimSpace(leaseID) {
		return "", fmt.Errorf("%w: lease id is required", ErrInvalidConfig)
	}
	label := strings.ToLower(strings.ReplaceAll(leaseID, "_", "-"))
	if !dnsLabelRe.MatchString(label) {
		return "", fmt.Errorf("%w: lease id %q is not a valid DNS label", ErrInvalidConfig, leaseID)
	}
	return label, nil
}

// LeaseDomain returns the lease's custom endpoint domain
// `<lease>.<region>.<endpoint-domain>` (DESIGN.md §2.3).
func LeaseDomain(leaseID, regionID, endpointDomain string) (string, error) {
	label, err := LeaseLabel(leaseID)
	if err != nil {
		return "", err
	}
	regionID = strings.TrimSpace(regionID)
	if _, err := region.DefaultRegistry().Get(regionID); err != nil {
		return "", fmt.Errorf("%w: unknown region %q", ErrInvalidConfig, regionID)
	}
	suffix := strings.TrimSpace(endpointDomain)
	if suffix == "" {
		suffix = DefaultEndpointDomain
	}
	if err := validateDNSName(suffix); err != nil {
		return "", fmt.Errorf("%w: endpoint domain: %v", ErrInvalidConfig, err)
	}
	domain := label + "." + regionID + "." + suffix
	if len(domain) > 253 {
		return "", fmt.Errorf("%w: lease domain exceeds 253 bytes", ErrInvalidConfig)
	}
	return domain, nil
}

func validateDNSName(name string) error {
	if name == "" || len(name) > 253 || name != strings.TrimSpace(name) {
		return fmt.Errorf("invalid DNS name %q", name)
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if !dnsLabelRe.MatchString(label) {
			return fmt.Errorf("invalid DNS label %q", label)
		}
	}
	return nil
}

func validateServerAddr(addr string) error {
	if addr == "" || addr != strings.TrimSpace(addr) {
		return fmt.Errorf("server address is required")
	}
	if strings.ContainsAny(addr, " \t\r\n/:") {
		if net.ParseIP(addr) == nil {
			return fmt.Errorf("server address %q must be a hostname or IP without a scheme or port", addr)
		}
	}
	if net.ParseIP(addr) != nil {
		return nil
	}
	if err := validateDNSName(strings.ToLower(addr)); err != nil {
		return fmt.Errorf("server address: %v", err)
	}
	return nil
}

func validatePort(name string, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%s must be between 1 and 65535", name)
	}
	return nil
}

func validateConfigPath(name, path string) error {
	if path == "" || path != strings.TrimSpace(path) {
		return fmt.Errorf("%s is required", name)
	}
	if len(path) > 4096 || strings.ContainsRune(path, 0) {
		return fmt.Errorf("%s is invalid", name)
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s contains control characters", name)
		}
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s must be an absolute path", name)
	}
	return nil
}

// BuildClientConfig validates cfg and returns the deterministic frpc JSON
// configuration. In dev mode the shared token is read from TokenFile via
// auth.tokenSource and never embedded. In broker mode the per-node credential
// is carried in frpc metadatas (the config file is written 0600), frpc uses an
// empty auth token, and the frpc <-> frps link is mutually authenticated with
// ClientCertFile/ClientKeyFile. Every proxy is TLS-passthrough `https` with no
// plugin, and the link always has TLS enabled and verified against
// TrustedCAFile or the system CA pool.
func BuildClientConfig(cfg ClientConfig) ([]byte, error) {
	if err := validateServerAddr(cfg.ServerAddr); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	if err := validatePort("server port", cfg.ServerPort); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	if cfg.TrustedCAFile == "" && !cfg.UseSystemCA {
		return nil, fmt.Errorf("%w: trusted CA file or system CA verification is required for the frps TLS link", ErrInvalidConfig)
	}
	if cfg.TrustedCAFile != "" {
		if err := validateConfigPath("trusted CA file", cfg.TrustedCAFile); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
	}
	serverName := strings.TrimSpace(cfg.ServerName)
	if serverName != "" {
		if err := validateDNSName(strings.ToLower(serverName)); err != nil {
			return nil, fmt.Errorf("%w: server name: %v", ErrInvalidConfig, err)
		}
	}
	if err := validateBrokerMetadata(cfg.NodeID, cfg.NodeToken); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	broker := cfg.NodeID != "" || cfg.NodeToken != ""
	if broker {
		if cfg.TokenFile != "" {
			return nil, fmt.Errorf("%w: token file must not be set in per-node credential broker mode", ErrInvalidConfig)
		}
		if err := validateConfigPath("client certificate file", cfg.ClientCertFile); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
		if err := validateConfigPath("client key file", cfg.ClientKeyFile); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
	} else {
		if err := validateConfigPath("token file", cfg.TokenFile); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
		if cfg.ClientCertFile != "" || cfg.ClientKeyFile != "" {
			return nil, fmt.Errorf("%w: client certificate files require broker metadata", ErrInvalidConfig)
		}
	}

	proxies := make([]frpcProxyJSON, 0, len(cfg.Leases))
	seenLease := make(map[string]struct{}, len(cfg.Leases))
	seenDomain := make(map[string]struct{}, len(cfg.Leases))
	for i, lease := range cfg.Leases {
		domain, err := LeaseDomain(lease.LeaseID, lease.Region, cfg.EndpointDomain)
		if err != nil {
			return nil, err
		}
		if _, dup := seenLease[lease.LeaseID]; dup {
			return nil, fmt.Errorf("%w: duplicate lease %q", ErrInvalidConfig, lease.LeaseID)
		}
		seenLease[lease.LeaseID] = struct{}{}
		if _, dup := seenDomain[domain]; dup {
			return nil, fmt.Errorf("%w: duplicate lease domain %q", ErrInvalidConfig, domain)
		}
		seenDomain[domain] = struct{}{}

		if err := validatePort(fmt.Sprintf("leases[%d].local_port", i), lease.LocalPort); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
		}
		localIP := lease.LocalIP
		if localIP == "" {
			localIP = DefaultLocalIP
		}
		ip := net.ParseIP(localIP)
		if ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("%w: leases[%d].local_ip must be a loopback IP address", ErrInvalidConfig, i)
		}
		label, _ := LeaseLabel(lease.LeaseID)
		proxies = append(proxies, frpcProxyJSON{
			Name:          "ql-" + label,
			Type:          "https",
			CustomDomains: []string{domain},
			LocalIP:       localIP,
			LocalPort:     lease.LocalPort,
		})
	}

	tlsConfig := frpcTLSJSON{
		Enable:        true,
		TrustedCAFile: cfg.TrustedCAFile,
		UseSystemCA:   cfg.UseSystemCA,
		ServerName:    serverName,
	}
	auth := frpcAuthJSON{Method: "token"}
	transport := frpcTransportJSON{TLS: tlsConfig}
	if broker {
		// Empty frps auth token: no shared frpc secret. Transport identity is
		// the node mTLS certificate and the plugin validates metadatas token.
		tlsConfig.CertFile = cfg.ClientCertFile
		tlsConfig.KeyFile = cfg.ClientKeyFile
		transport.TLS = tlsConfig
		// Heartbeats let the plugin re-validate the credential and drop a
		// live session shortly after revocation/rotation.
		transport.HeartbeatInterval = 15
		transport.HeartbeatTimeout = 45
	} else {
		auth.TokenSource = &frpcTokenSourceJSON{
			Type: "file",
			File: frpcFileSourceJSON{Path: cfg.TokenFile},
		}
	}
	doc := frpcConfigJSON{
		ServerAddr: cfg.ServerAddr,
		ServerPort: cfg.ServerPort,
		Auth:       auth,
		Transport:  transport,
		Log: frpcLogJSON{
			To:                "console",
			Level:             "info",
			DisablePrintColor: true,
		},
		Proxies: proxies,
	}
	if broker {
		doc.Metadatas = map[string]string{
			"ql_node_id":    cfg.NodeID,
			"ql_node_token": cfg.NodeToken,
		}
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("%w: marshal frpc config: %v", ErrInvalidConfig, err)
	}
	return append(raw, '\n'), nil
}

// WriteClientConfig validates cfg and atomically writes the frpc JSON config
// with 0600 permissions (umask-proof before any content is written).
func WriteClientConfig(path string, cfg ClientConfig) error {
	if path == "" || path != strings.TrimSpace(path) || strings.ContainsRune(path, 0) {
		return fmt.Errorf("%w: config path is required", ErrInvalidConfig)
	}
	raw, err := BuildClientConfig(cfg)
	if err != nil {
		return err
	}
	if err := atomicWriteSecure(path, raw); err != nil {
		return fmt.Errorf("%w: write frpc config: %v", ErrInvalidConfig, err)
	}
	return nil
}

// WriteTokenFile writes a per-node frp credential to a new 0600 file and
// refuses to overwrite an existing file. The credential is trimmed by frpc,
// so whitespace/control characters and very short/permissive values are
// rejected.
func WriteTokenFile(path, token string) error {
	if path == "" || path != strings.TrimSpace(path) || strings.ContainsRune(path, 0) {
		return fmt.Errorf("%w: token file path is required", ErrInvalidConfig)
	}
	if err := validateToken(token); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("%w: create token file: %v", ErrInvalidConfig, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()
	if err := secureOpenFile(f); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	if _, err := f.WriteString(token); err != nil {
		return fmt.Errorf("%w: write token file: %v", ErrInvalidConfig, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("%w: sync token file: %v", ErrInvalidConfig, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("%w: close token file: %v", ErrInvalidConfig, err)
	}
	cleanup = false
	return nil
}

// WriteTokenFileReplacing atomically replaces path with a new 0600 token
// file. Used by the audit-M4 node credential broker on rotation; the old
// credential is removed by the atomic rename.
func WriteTokenFileReplacing(path, token string) error {
	if path == "" || path != strings.TrimSpace(path) || strings.ContainsRune(path, 0) {
		return fmt.Errorf("%w: token file path is required", ErrInvalidConfig)
	}
	if err := validateToken(token); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	if err := atomicWriteSecure(path, []byte(token)); err != nil {
		return fmt.Errorf("%w: write token file: %v", ErrInvalidConfig, err)
	}
	return nil
}

func atomicWriteSecure(path string, data []byte) error {
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("parent %q is not a directory", dir)
	}
	tmp, err := os.CreateTemp(dir, ".frpc-config-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := secureOpenFile(tmp); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
