// Package gateway implements the node-local inference gateway: it terminates
// per-lease TLS on loopback, verifies endpoint API keys against hashed key
// sets in constant time, enforces usage-cap throttling, meters tokens from the
// upstream response usage fields and emits usage batches (IMPLEMENTATION.md
// §4.5, §6.6, §6.8). It never logs request or response bodies.
package gateway

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
)

const (
	// DefaultListenAddr binds the gateway to loopback only (DESIGN.md §9.2).
	DefaultListenAddr = "127.0.0.1:0"
	// endpointKeyPrefix is the required prefix for inference endpoint keys
	// (IMPLEMENTATION.md §6.8).
	endpointKeyPrefix = "qlk_"
	// sessionKeyPrefix is the required prefix for pool session keys
	// (v1.2 Tier 2, IMPLEMENTATION.md §6.11). Only session keys authorize
	// pool deployments at the node; pool keys (qlk_) are rejected 401.
	sessionKeyPrefix = "qls_"
	// usageEmitTimeout bounds detached usage-batch emission.
	usageEmitTimeout = 5 * time.Second
	// maxRequestBodyBytes caps proxied inference request bodies.
	maxRequestBodyBytes = 4 << 20
	// maxResponseBodyBytes caps non-streaming response bodies and the total
	// bytes read from a streaming upstream response.
	maxResponseBodyBytes = 64 << 20
	// upstreamRequestTimeout bounds a detached upstream inference request so a
	// client disconnect cannot leave generation running forever.
	upstreamRequestTimeout = 10 * time.Minute
	// defaultMaxInflightPerLease bounds concurrently active upstream requests
	// per lease so a client cannot pin an unbounded number of runtime calls
	// (audit review follow-up).
	defaultMaxInflightPerLease = 16
)

// UsageBatch is one metered usage batch in the shape of the usage_batches
// table (IMPLEMENTATION.md §5). Exactly one owner is set: lease batches
// carry LeaseID; pool batches carry ContractID + SessionID with LeaseID
// empty (0022 enforces the same XOR in the database).
type UsageBatch struct {
	NodeID      string    `json:"node_id"`
	BatchID     string    `json:"batch_id"`
	LeaseID     string    `json:"lease_id,omitempty"`
	ContractID  string    `json:"contract_id,omitempty"`
	SessionID   string    `json:"session_id,omitempty"`
	TokensIn    int64     `json:"tokens_in"`
	TokensOut   int64     `json:"tokens_out"`
	TokensCache int64     `json:"tokens_cache"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	// DurationMS is the gateway-measured upstream request duration in
	// milliseconds: request start -> completion (non-streaming: response
	// body fully read; streaming: final chunk read). B2-07 throughput
	// guarantee sample (0023 usage_batches.duration_ms); 0 = not measured.
	// Gateway-clock measured — never client-controlled (DESIGN.md §4.1).
	DurationMS int64 `json:"duration_ms,omitempty"`
	// TTFTMS is the gateway-measured time to first token in milliseconds:
	// streaming: first SSE data event (content start — not the final usage
	// chunk, not [DONE]); non-streaming: response completion (equals the
	// duration). B2-07 (0023 usage_batches.ttft_ms); 0 = not measured.
	TTFTMS int64 `json:"ttft_ms,omitempty"`
	// Streaming is B5-03: true only for a streamed response (proxyStream);
	// omitted for non-streaming batches.
	Streaming bool `json:"streaming,omitempty"`
}

// UsageBatchSink receives metered usage batches. Implementations must be
// durable/idempotent by (node_id, batch_id).
type UsageBatchSink interface {
	EmitUsageBatch(ctx context.Context, batch UsageBatch) error
}

// Config configures a node gateway.
type Config struct {
	NodeID string
	// ListenAddr must be loopback; defaults to 127.0.0.1:0.
	ListenAddr string
	// UpstreamURL is the default loopback vLLM URL used by SetKeyHashes for a
	// single-lease gateway. Multi-lease gateways must bind each lease to its
	// own upstream with SetLease.
	UpstreamURL string
	// TLSConfig must contain the per-lease server certificate.
	TLSConfig *tls.Config
	Sink      UsageBatchSink
	// Client is used to proxy to upstream vLLM; redirects are never followed.
	Client *http.Client
	Now    func() time.Time
	// MaxRequestBodyBytes / MaxResponseBodyBytes optionally override the
	// default body caps (audit L3); non-positive values use the defaults.
	MaxRequestBodyBytes  int64
	MaxResponseBodyBytes int64
	// MaxInflightPerLease optionally overrides the default per-lease
	// concurrent upstream request cap; non-positive uses the default.
	MaxInflightPerLease int
	// Telemetry optionally receives one latency/error record per gateway
	// request (never bodies/keys/headers). Nil disables telemetry.
	Telemetry RequestTelemetrySink
}

type leaseState struct {
	hashes      [][]byte
	upstream    *url.URL
	usesDefault bool
	throttled   bool
	// suspended (v1.2 C-1) makes the gateway answer 503 LEASE_SUSPENDED for
	// every request of this lease, before throttling, metering or upstream
	// handling. Cleared when the lease resumes or is removed.
	suspended bool
	// meteringFailed is a sticky fail-closed flag set when a metered response
	// lacked valid non-zero usage (or a stream ended without a usage chunk).
	// Control-plane throttle updates cannot clear it; only
	// RemoveLease/rebinding resets the lease.
	meteringFailed bool
	// inflight counts concurrent upstream requests for this lease.
	inflight int
	// domain, when non-empty, binds this lease's requests to the TLS SNI
	// (per-lease endpoint domain) selected at the gateway listener.
	domain string
}

// PoolBinding is one session-key binding pushed to the gateway for a pool
// deployment (v1.2 Tier 2). KeyHash is the 32-byte SHA-256 of the `qls_`
// session key; hashes only — the plaintext key never crosses this boundary
// (it exists in exactly one API response).
type PoolBinding struct {
	KeyHash    []byte
	ContractID string
	SessionID  string
	ExpiresAt  time.Time
	// Throttled marks a plan session of a hard_stop plan whose total
	// remaining quota reached zero (B2-05): the gateway answers 429
	// CAP_REACHED before upstream, metering and slot acquisition — no usage
	// batch is emitted for a throttled request. Pushed, not sticky: every
	// desired-state rebind carries the current flag.
	Throttled bool
}

// poolBinding is the stored form of a PoolBinding.
type poolBinding struct {
	hash       []byte
	contractID string
	sessionID  string
	expiresAt  time.Time
	throttled  bool
	// meteringFailed is sticky fail-closed metering (audit H2 symmetry): a
	// metered response without valid non-zero usage 429s this session key for
	// as long as it stays bound.
	meteringFailed bool
}

// poolState is the per-deployment gateway state for one pool deployment:
// the shared loopback upstream, the SNI domain and the active session-key
// bindings. Unlike lease state there is no control-plane throttling or
// suspension concept for pool; the sticky fail-closed metering flag is kept
// per session binding, because the deployment is shared between customers.
type poolState struct {
	upstream *url.URL
	domain   string
	bindings []*poolBinding
	// inflight counts concurrent upstream requests for this deployment.
	inflight int
}

// bindingFor returns the binding of a session key hash, or nil. Caller must
// hold the gateway mutex.
func (s *poolState) bindingFor(hash []byte) *poolBinding {
	for _, b := range s.bindings {
		if subtle.ConstantTimeCompare(hash, b.hash) == 1 {
			return b
		}
	}
	return nil
}

// Gateway is the node-local TLS inference gateway.
type Gateway struct {
	nodeID          string
	listenAddr      string
	defaultUpstream *url.URL
	tlsConfig       *tls.Config
	sink            UsageBatchSink
	client          *http.Client
	now             func() time.Time
	maxRequestBody  int64
	maxResponseBody int64
	maxInflight     int
	telemetry       RequestTelemetrySink

	mu       sync.RWMutex
	leases   map[string]*leaseState
	pools    map[string]*poolState
	outcomes outcomeTracker
	// draining (B3-04, §6.15) is the gateway-wide self-use drain flag: while
	// set, every authenticated request (lease or pool key) answers 503
	// NODE_DRAINING before slot/upstream/metering. It is read once per
	// request, so in-flight requests finish normally.
	draining bool

	batchCounter uint64
}

// New validates cfg and builds the gateway.
func New(cfg Config) (*Gateway, error) {
	if strings.TrimSpace(cfg.NodeID) == "" {
		return nil, errors.New("gateway: node_id is required")
	}
	listenAddr := strings.TrimSpace(cfg.ListenAddr)
	if listenAddr == "" {
		listenAddr = DefaultListenAddr
	}
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil || !isLoopbackHost(host) {
		return nil, errors.New("gateway: ListenAddr must be a loopback host:port")
	}
	defaultUpstream, err := parseLoopbackURL(cfg.UpstreamURL)
	if err != nil {
		return nil, err
	}
	if cfg.TLSConfig == nil || (len(cfg.TLSConfig.Certificates) == 0 && cfg.TLSConfig.GetCertificate == nil) {
		return nil, errors.New("gateway: TLSConfig with a server certificate is required")
	}
	if len(cfg.TLSConfig.Certificates) > 0 {
		if len(cfg.TLSConfig.Certificates[0].Certificate) == 0 {
			return nil, errors.New("gateway: TLSConfig certificate is empty")
		}
		if _, err := x509.ParseCertificate(cfg.TLSConfig.Certificates[0].Certificate[0]); err != nil {
			return nil, fmt.Errorf("gateway: invalid TLSConfig certificate: %w", err)
		}
	}
	if cfg.Sink == nil {
		return nil, errors.New("gateway: usage batch sink is required")
	}
	tlsCfg := cfg.TLSConfig.Clone()
	if tlsCfg.MinVersion < tls.VersionTLS12 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var client *http.Client
	if cfg.Client != nil {
		c := *cfg.Client
		c.CheckRedirect = noRedirect
		client = &c
	} else {
		client = &http.Client{Timeout: 10 * time.Minute, CheckRedirect: noRedirect}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	maxReq := cfg.MaxRequestBodyBytes
	if maxReq <= 0 {
		maxReq = maxRequestBodyBytes
	}
	maxResp := cfg.MaxResponseBodyBytes
	if maxResp <= 0 {
		maxResp = maxResponseBodyBytes
	}
	maxInflight := cfg.MaxInflightPerLease
	if maxInflight <= 0 {
		maxInflight = defaultMaxInflightPerLease
	}
	return &Gateway{
		nodeID:          cfg.NodeID,
		listenAddr:      listenAddr,
		defaultUpstream: defaultUpstream,
		tlsConfig:       tlsCfg,
		sink:            cfg.Sink,
		client:          client,
		now:             now,
		maxRequestBody:  maxReq,
		maxResponseBody: maxResp,
		maxInflight:     maxInflight,
		telemetry:       cfg.Telemetry,
		leases:          make(map[string]*leaseState),
		pools:           make(map[string]*poolState),
	}, nil
}

// allowedInferencePath is the gateway's upstream path allow-list (audit L3);
// admin/debug endpoints on vLLM must never be reachable through endpoints.
func allowedInferencePath(path string) bool {
	switch path {
	case "/v1/chat/completions", "/v1/completions", "/v1/embeddings", "/v1/models":
		return true
	default:
		return false
	}
}

// allowedInferenceMethod restricts HTTP methods per allow-listed path (audit
// review follow-up): inference paths accept POST only, /v1/models accepts GET.
func allowedInferenceMethod(method, path string) bool {
	if path == "/v1/models" {
		return method == http.MethodGet
	}
	return method == http.MethodPost
}

// meteredInferencePath reports whether a 2xx response must contain valid
// non-zero usage: /v1/models is a metadata read and is exempt.
func meteredInferencePath(path string) bool {
	switch path {
	case "/v1/chat/completions", "/v1/completions", "/v1/embeddings":
		return true
	default:
		return false
	}
}

func (g *Gateway) acquireLeaseSlot(leaseID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	state, ok := g.leases[leaseID]
	if !ok {
		return false
	}
	if state.inflight >= g.maxInflight {
		return false
	}
	state.inflight++
	return true
}

func (g *Gateway) releaseLeaseSlot(leaseID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if state, ok := g.leases[leaseID]; ok && state.inflight > 0 {
		state.inflight--
	}
}

func parseLoopbackURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("gateway: UpstreamURL must be an absolute http(s) URL")
	}
	if !isLoopbackHost(u.Hostname()) {
		return nil, errors.New("gateway: UpstreamURL must target loopback")
	}
	return u, nil
}

func isLoopbackHost(host string) bool {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func copyKeyHashes(leaseID string, hashes [][]byte) ([][]byte, error) {
	copied := make([][]byte, 0, len(hashes))
	for _, h := range hashes {
		if len(h) != sha256.Size {
			return nil, fmt.Errorf("gateway: key hash for lease %q must be %d bytes", leaseID, sha256.Size)
		}
		copied = append(copied, append([]byte(nil), h...))
	}
	return copied, nil
}

// checkDuplicateHashesLocked rejects a hash already bound to another lease.
// Caller must hold g.mu.
func (g *Gateway) checkDuplicateHashesLocked(leaseID string, hashes [][]byte) error {
	for otherLease, state := range g.leases {
		if otherLease == leaseID {
			continue
		}
		for _, existing := range state.hashes {
			for _, h := range hashes {
				if subtle.ConstantTimeCompare(h, existing) == 1 {
					return fmt.Errorf("gateway: key hash already registered for lease %q", otherLease)
				}
			}
		}
	}
	return nil
}

// SetKeyHashes replaces the active endpoint-key hash set for leaseID using the
// configured default upstream. Only one lease may use the default upstream;
// multi-lease gateways must use SetLease with a per-lease upstream URL.
func (g *Gateway) SetKeyHashes(leaseID string, hashes [][]byte) error {
	if strings.TrimSpace(leaseID) == "" {
		return errors.New("gateway: lease_id is required")
	}
	copied, err := copyKeyHashes(leaseID, hashes)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkDuplicateHashesLocked(leaseID, copied); err != nil {
		return err
	}
	state, ok := g.leases[leaseID]
	if !ok || state.upstream == nil {
		if g.defaultUpstream == nil {
			return errors.New("gateway: default upstream is not configured; use SetLease")
		}
		for otherLease, other := range g.leases {
			if otherLease != leaseID && other.usesDefault {
				return fmt.Errorf("gateway: default upstream already bound to lease %q; use SetLease for per-lease upstream", otherLease)
			}
		}
		if !ok {
			state = &leaseState{}
			g.leases[leaseID] = state
		}
		state.upstream = g.defaultUpstream
		state.usesDefault = true
	}
	state.hashes = copied
	return nil
}

// SetLease binds leaseID to its own endpoint-key hash set and loopback
// upstream runtime, isolating tenants that share a gateway listener.
func (g *Gateway) SetLease(leaseID string, hashes [][]byte, upstreamURL string) error {
	if strings.TrimSpace(leaseID) == "" {
		return errors.New("gateway: lease_id is required")
	}
	copied, err := copyKeyHashes(leaseID, hashes)
	if err != nil {
		return err
	}
	upstream, err := parseLoopbackURL(upstreamURL)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.checkDuplicateHashesLocked(leaseID, copied); err != nil {
		return err
	}
	state, ok := g.leases[leaseID]
	if !ok {
		state = &leaseState{}
		g.leases[leaseID] = state
	}
	state.hashes = copied
	state.upstream = upstream
	state.usesDefault = false
	return nil
}

// SetThrottled sets or clears the usage-cap throttle flag for leaseID.
func (g *Gateway) SetThrottled(leaseID string, throttled bool) {
	if strings.TrimSpace(leaseID) == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	state, ok := g.leases[leaseID]
	if !ok {
		state = &leaseState{}
		g.leases[leaseID] = state
	}
	state.throttled = throttled
}

// SetSuspended sets or clears the lease-suspension flag for leaseID (v1.2
// C-1). While suspended the gateway answers 503 LEASE_SUSPENDED for every
// request of this lease — before throttling, metering and any upstream call —
// and suspension wins over throttling. The flag is cleared when the lease
// resumes; RemoveLease drops it with the rest of the lease state.
func (g *Gateway) SetSuspended(leaseID string, suspended bool) {
	if strings.TrimSpace(leaseID) == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	state, ok := g.leases[leaseID]
	if !ok {
		state = &leaseState{}
		g.leases[leaseID] = state
	}
	state.suspended = suspended
}

// SetDraining sets or clears the gateway-wide self-use drain flag (B3-04,
// §6.15). While draining the gateway answers 503 NODE_DRAINING for every
// authenticated request — lease keys and pool session keys alike — before
// slot acquisition, any upstream call and metering: no new work starts and
// no usage batch is emitted for a refused request. The node agent pushes the
// flag from the control-plane desired state (NodeState.Drain) and clears it
// when the window ends; it is cleared with a fresh desired state, never
// sticky.
func (g *Gateway) SetDraining(draining bool) {
	g.mu.Lock()
	g.draining = draining
	g.mu.Unlock()
}

// SetLeaseDomain binds leaseID to its per-lease TLS SNI domain. When set, a
// request authenticated with a lease's key is rejected unless the TLS
// ServerName on the connection equals domain, so a key for lease A cannot be
// used over lease B's virtual host. Layers may call this before or after
// SetLease/SetKeyHashes; an empty or malformed domain is rejected.
func (g *Gateway) SetLeaseDomain(leaseID, domain string) error {
	if strings.TrimSpace(leaseID) == "" {
		return errors.New("gateway: lease_id is required")
	}
	normalized := normalizeTLSName(domain)
	if !validSNIDomain(normalized) {
		return errors.New("gateway: invalid lease domain")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	state, ok := g.leases[leaseID]
	if !ok {
		state = &leaseState{}
		g.leases[leaseID] = state
	}
	state.domain = normalized
	return nil
}

func (g *Gateway) leaseDomain(leaseID string) string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if state, ok := g.leases[leaseID]; ok {
		return state.domain
	}
	return ""
}

func (g *Gateway) poolDomain(deploymentID string) string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if state, ok := g.pools[deploymentID]; ok {
		return state.domain
	}
	return ""
}

func (g *Gateway) domainFor(auth authScope) string {
	if auth.kind == "pool" {
		return g.poolDomain(auth.deployment)
	}
	return g.leaseDomain(auth.leaseID)
}

func normalizeTLSName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func validSNIDomain(domain string) bool {
	if domain == "" || len(domain) > 253 || net.ParseIP(domain) != nil {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return false
			}
		}
	}
	return true
}

// RemoveLease drops all key hashes, upstream binding and throttle state for
// leaseID.
func (g *Gateway) RemoveLease(leaseID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.leases, leaseID)
}

// SetPoolDeployment binds deploymentID to its loopback upstream, SNI domain
// and session-key hash set (v1.2 Tier 2 pool mode). Rebinding an existing
// deployment replaces its bindings but preserves the in-flight count of live
// requests and the metering-failed flag of every session key that is still
// bound.
func (g *Gateway) SetPoolDeployment(deploymentID, upstreamURL, domain string, bindings []PoolBinding) error {
	if strings.TrimSpace(deploymentID) == "" {
		return errors.New("gateway: deployment_id is required")
	}
	upstream, err := parseLoopbackURL(upstreamURL)
	if err != nil {
		return err
	}
	normalized := ""
	if strings.TrimSpace(domain) != "" {
		normalized = normalizeTLSName(domain)
		if !validSNIDomain(normalized) {
			return errors.New("gateway: invalid pool domain")
		}
	}
	copied := make([]*poolBinding, 0, len(bindings))
	seen := make(map[string]*poolBinding, len(bindings))
	for _, b := range bindings {
		if len(b.KeyHash) != sha256.Size {
			return fmt.Errorf("gateway: session key hash for deployment %q must be %d bytes", deploymentID, sha256.Size)
		}
		key := hex.EncodeToString(b.KeyHash)
		if _, dup := seen[key]; dup {
			return fmt.Errorf("gateway: duplicate session key hash for deployment %q", deploymentID)
		}
		binding := &poolBinding{
			hash:       append([]byte(nil), b.KeyHash...),
			contractID: b.ContractID,
			sessionID:  b.SessionID,
			expiresAt:  b.ExpiresAt,
			throttled:  b.Throttled,
		}
		seen[key] = binding
		copied = append(copied, binding)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	state, ok := g.pools[deploymentID]
	if !ok {
		state = &poolState{}
		g.pools[deploymentID] = state
	}
	state.upstream = upstream
	state.domain = normalized
	// The node agent rebinds on every desired-state refresh, so a session that
	// failed metering must stay blocked across rebinds: its flag is carried
	// over by key hash. A new session key starts clean.
	for _, prev := range state.bindings {
		if b, bound := seen[hex.EncodeToString(prev.hash)]; bound && prev.meteringFailed {
			b.meteringFailed = true
		}
	}
	state.bindings = copied
	return nil
}

// RemovePoolDeployment drops all session-key bindings, upstream binding and
// metering state for deploymentID.
func (g *Gateway) RemovePoolDeployment(deploymentID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.pools, deploymentID)
}

func (g *Gateway) acquirePoolSlot(deploymentID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	state, ok := g.pools[deploymentID]
	if !ok {
		return false
	}
	if state.inflight >= g.maxInflight {
		return false
	}
	state.inflight++
	return true
}

func (g *Gateway) releasePoolSlot(deploymentID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if state, ok := g.pools[deploymentID]; ok && state.inflight > 0 {
		state.inflight--
	}
}

// authScope is the outcome of gateway authorization for one bearer token.
// Exactly one of the lease or pool fields is populated; a pool scope never
// carries lease suspension state and vice versa. `throttled` is set by both
// scopes but from different sources: lease cap/metering state (lease) or the
// plan hard-stop quota-exhaustion flag (pool, B2-05).
type authScope struct {
	kind       string // "lease" or "pool"
	leaseID    string
	deployment string
	upstream   *url.URL
	// Lease scope.
	throttled bool
	suspended bool
	// Pool scope.
	meteringFailed bool
	keyHash        []byte
	contractID     string
	sessionID      string
}

// authorize checks the bearer token with constant-time comparisons against
// the scope selected by its prefix: `qlk_` keys match lease endpoint-key
// hashes only, `qls_` session keys match pool session-key hashes only (an
// expired session fails closed 401 at its expires_at even if control-plane
// push lags). Any other prefix, or a hash that matches no active entry, is
// rejected.
func (g *Gateway) authorize(token string) (authScope, bool) {
	var empty authScope
	if !strings.HasPrefix(token, endpointKeyPrefix) && !strings.HasPrefix(token, sessionKeyPrefix) {
		return empty, false
	}
	sum := sha256.Sum256([]byte(token))
	now := g.now()
	g.mu.RLock()
	defer g.mu.RUnlock()
	if strings.HasPrefix(token, endpointKeyPrefix) {
		var matchedLease string
		var matchedState *leaseState
		matched := 0
		for lease, state := range g.leases {
			for _, h := range state.hashes {
				if subtle.ConstantTimeCompare(sum[:], h) == 1 && matched == 0 {
					matched = 1
					matchedLease = lease
					matchedState = state
				}
			}
		}
		if matched == 0 || matchedState == nil || matchedState.upstream == nil {
			return empty, false
		}
		return authScope{
			kind:      "lease",
			leaseID:   matchedLease,
			upstream:  matchedState.upstream,
			throttled: matchedState.throttled || matchedState.meteringFailed,
			suspended: matchedState.suspended,
		}, true
	}
	var matchedDep string
	var matchedState *poolState
	var matchedBinding *poolBinding
	matched := 0
	for dep, state := range g.pools {
		for _, b := range state.bindings {
			if subtle.ConstantTimeCompare(sum[:], b.hash) == 1 && matched == 0 {
				matched = 1
				matchedDep = dep
				matchedState = state
				matchedBinding = b
			}
		}
	}
	if matched == 0 || matchedState == nil || matchedBinding == nil || matchedState.upstream == nil {
		return empty, false
	}
	if !now.Before(matchedBinding.expiresAt) {
		// Expired session key: fail closed at expires_at gateway-side.
		return empty, false
	}
	return authScope{
		kind:           "pool",
		deployment:     matchedDep,
		upstream:       matchedState.upstream,
		meteringFailed: matchedBinding.meteringFailed,
		keyHash:        matchedBinding.hash,
		// B2-05: the plan hard-stop quota-exhaustion flag rides the binding.
		throttled:  matchedBinding.throttled,
		contractID: matchedBinding.contractID,
		sessionID:  matchedBinding.sessionID,
	}, true
}

// Listen binds the configured loopback address and wraps it in TLS with the
// per-lease certificate.
func (g *Gateway) Listen() (net.Listener, error) {
	ln, err := net.Listen("tcp", g.listenAddr)
	if err != nil {
		return nil, fmt.Errorf("gateway: listen: %w", err)
	}
	return tls.NewListener(ln, g.tlsConfig), nil
}

// Serve serves the gateway on ln until ctx is cancelled.
func (g *Gateway) Serve(ctx context.Context, ln net.Listener) error {
	if ln == nil {
		return errors.New("gateway: listener is required")
	}
	srv := &http.Server{
		Handler:           g,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      10 * time.Minute,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		// Never log TLS/HTTP internals that could echo request data.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutdownCtx)
		case <-done:
		}
	}()
	err := srv.Serve(ln)
	close(done)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ServeHTTP enforces endpoint-key auth and usage-cap throttling, proxies to
// the lease's upstream inference runtime, meters usage from its response and
// emits a usage batch. Request/response bodies are never logged.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	telemetryStart := g.now().UTC()
	tw := &telemetryResponseWriter{ResponseWriter: w}
	w = tw
	var telemetryAuth authScope
	telemetryStreaming := false
	defer func() {
		if g.telemetry == nil {
			return
		}
		end := g.now().UTC()
		if end.Before(telemetryStart) {
			end = telemetryStart
		}
		status := tw.status
		if status == 0 {
			status = http.StatusOK
		}
		rec := RequestTelemetry{
			NodeID:    g.nodeID,
			Method:    r.Method,
			Path:      r.URL.Path,
			Status:    status,
			Outcome:   telemetryOutcome(status),
			LatencyMS: msBetween(telemetryStart, end),
			Streaming: telemetryStreaming,
		}
		if telemetryAuth.kind != "" {
			rec.ScopeKind = telemetryAuth.kind
			if telemetryAuth.kind == "lease" {
				rec.LeaseID = telemetryAuth.leaseID
			} else {
				rec.ContractID = telemetryAuth.contractID
				rec.DeploymentID = telemetryAuth.deployment
			}
		}
		g.telemetry.RecordRequestTelemetry(context.WithoutCancel(r.Context()), rec)
	}()
	token, ok := parseBearer(r.Header.Get("Authorization"))
	if !ok {
		writeGatewayError(w, apierr.New(apierr.CodeUnauthenticated, "invalid endpoint API key"))
		return
	}
	auth, keyOK := g.authorize(token)
	if !keyOK {
		writeGatewayError(w, apierr.New(apierr.CodeUnauthenticated, "invalid endpoint API key"))
		return
	}
	telemetryAuth = auth
	if expectedDomain := g.domainFor(auth); expectedDomain != "" {
		sni := ""
		if r.TLS != nil {
			sni = normalizeTLSName(r.TLS.ServerName)
		}
		if sni != expectedDomain {
			writeGatewayError(w, apierr.New(apierr.CodeUnauthenticated, "invalid endpoint API key"))
			return
		}
	}
	// B3-04 (§6.15): the self-use drain gate. The node is being returned to
	// its owner: every authenticated request (lease key or pool session key)
	// is refused with 503 NODE_DRAINING before slot, upstream and metering —
	// no new work starts and nothing is metered for a refused request. The
	// flag is read ONCE per request, here, after auth: in-flight requests
	// that already passed the gate finish and are metered normally (the
	// drain never cuts in-flight work). Invalid keys keep the generic 401
	// above — the drain is not an existence oracle. No SNI/TLS surface
	// change (hard rule 11).
	g.mu.RLock()
	draining := g.draining
	g.mu.RUnlock()
	if draining {
		writeGatewayError(w, apierr.New(apierr.CodeNodeDraining, "node is draining for owner self-use; in-flight requests finish, new requests are refused"))
		return
	}
	if auth.kind == "pool" {
		// Pool mode: no control-plane suspension (lease concept), and no
		// lease-style cap throttle — but the sticky fail-closed metering
		// flag of this session still applies (no unmetered tokens flow on
		// this session key again; the customer opens a new session), and
		// B2-05 adds the plan hard-stop
		// quota-exhaustion flag: a throttled plan session answers 429
		// CAP_REACHED before slot/upstream/metering — no usage batch is
		// emitted for it (DESIGN.md §5.5).
		if auth.meteringFailed {
			writeGatewayError(w, apierr.New(apierr.CodeCapReached, "usage metering failed for this session",
				"open a new token session"))
			return
		}
		if auth.throttled {
			writeGatewayError(w, apierr.New(apierr.CodeCapReached, "plan quota exhausted for this session"))
			return
		}
	} else {
		if auth.suspended {
			// v1.2 C-1: a suspended lease serves nothing — no throttle check,
			// no slot acquisition, no upstream call, no usage batch.
			// Suspension wins over throttling.
			writeGatewayError(w, apierr.New(apierr.CodeLeaseSuspended, "lease is suspended"))
			return
		}
		if auth.throttled {
			writeGatewayError(w, apierr.New(apierr.CodeCapReached, "usage cap reached for this lease"))
			return
		}
	}
	if !allowedInferencePath(r.URL.Path) {
		e := apierr.New(apierr.CodeInternal, "path is not allowed on the inference endpoint")
		e.HTTP = http.StatusNotFound
		writeGatewayError(w, e)
		return
	}
	if !allowedInferenceMethod(r.Method, r.URL.Path) {
		e := apierr.New(apierr.CodeInternal, "method is not allowed on this inference path")
		e.HTTP = http.StatusMethodNotAllowed
		writeGatewayError(w, e)
		return
	}
	if enc := strings.TrimSpace(r.Header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
		e := apierr.New(apierr.CodeInternal, "content-encoding is not supported")
		e.HTTP = http.StatusUnsupportedMediaType
		writeGatewayError(w, e)
		return
	}
	if auth.kind == "pool" {
		if !g.acquirePoolSlot(auth.deployment) {
			g.recordPoolOutcomeIf(auth, outcomeTooBusy, g.now().UTC())
			writeGatewayError(w, apierr.New(apierr.CodeRateLimited, "too many concurrent inference requests for this pool deployment",
				"retry after an in-flight request completes"))
			return
		}
		defer g.releasePoolSlot(auth.deployment)
	} else {
		if !g.acquireLeaseSlot(auth.leaseID) {
			writeGatewayError(w, apierr.New(apierr.CodeRateLimited, "too many concurrent inference requests for this lease",
				"retry after an in-flight request completes"))
			return
		}
		defer g.releaseLeaseSlot(auth.leaseID)
	}

	reqBody, err := readLimitedBody(r.Body, g.maxRequestBody)
	if err != nil {
		e := apierr.New(apierr.CodeInternal, "request body too large or unreadable")
		e.HTTP = http.StatusRequestEntityTooLarge
		writeGatewayError(w, e)
		return
	}
	upstreamBody, streamingRequested, err := prepareUpstreamBody(reqBody)
	if err != nil {
		e := apierr.New(apierr.CodeInternal, err.Error())
		e.HTTP = http.StatusBadRequest
		writeGatewayError(w, e)
		return
	}

	target := *auth.upstream
	target.Path = strings.TrimRight(auth.upstream.Path, "/") + r.URL.Path
	target.RawQuery = r.URL.RawQuery
	// Detach from the client request context so a client disconnect mid-stream
	// does not drop the final usage chunk (audit H2); a bounded timeout still
	// stops abandoned upstream work.
	upCtx, cancelUp := context.WithTimeout(context.WithoutCancel(r.Context()), upstreamRequestTimeout)
	defer cancelUp()
	outReq, err := http.NewRequestWithContext(upCtx, r.Method, target.String(), bytes.NewReader(upstreamBody))
	if err != nil {
		writeBadGateway(w, "upstream inference request failed")
		return
	}
	outReq.ContentLength = int64(len(upstreamBody))
	copyRequestHeaders(outReq.Header, r.Header)
	if streamingRequested {
		outReq.Header.Set("Content-Type", "application/json")
	}
	outReq.Header.Set("Accept-Encoding", "identity")

	start := g.now().UTC()
	resp, err := g.client.Do(outReq)
	if err != nil {
		outcome := outcomeHTTP5xx
		if isDeadlineExceeded(err, upCtx) {
			outcome = outcomeTimeout
		}
		g.recordPoolOutcomeIf(auth, outcome, g.now().UTC())
		writeBadGateway(w, "upstream inference request failed")
		return
	}
	defer resp.Body.Close()

	if isEventStream(resp) && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		telemetryStreaming = true
		g.proxyStream(w, r, resp, auth, start)
		return
	}

	body, err := readLimitedBody(resp.Body, g.maxResponseBody)
	if err != nil {
		switch {
		case resp.StatusCode >= 500:
			g.recordPoolOutcomeIf(auth, outcomeHTTP5xx, g.now().UTC())
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			g.recordPoolOutcomeIf(auth, outcomeBroken, g.now().UTC())
		}
		writeBadGateway(w, "upstream inference response failed")
		return
	}
	end := g.now().UTC()
	if end.Before(start) {
		end = start
	}
	// B2-07 throughput-guarantee sample: duration is start -> completion
	// (the response body was fully read above); the non-streaming ttft IS
	// the completion (DESIGN.md §4.1 — no first-token moment exists).
	durationMS := msBetween(start, end)
	ttftMS := durationMS

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		tokensIn, tokensOut, tokensCache, hasUsage := parseUsage(body)
		if meteredInferencePath(r.URL.Path) {
			// Non-streaming fail-closed symmetry with streaming (audit H2
			// review follow-up): a 2xx inference response without valid
			// non-zero usage must not be delivered unmetered.
			if !hasUsage || tokensIn+tokensOut+tokensCache <= 0 {
				g.flagMeteringFailure(auth)
				g.recordPoolOutcomeIf(auth, outcomeBroken, end)
				writeBadGateway(w, "upstream usage missing or invalid")
				return
			}
		}
		if hasUsage && tokensIn+tokensOut+tokensCache > 0 {
			if err := g.emitUsage(r, auth, tokensIn, tokensOut, tokensCache, durationMS, ttftMS, start, end, false); err != nil {
				g.recordPoolOutcomeIf(auth, outcomeBroken, end)
				writeBadGateway(w, "usage metering failed")
				return
			}
		}
	}

	copyResponseHeaders(w.Header(), resp.Header, len(body))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		g.recordPoolOutcomeIf(auth, outcomeOK, end)
	case resp.StatusCode >= 500:
		g.recordPoolOutcomeIf(auth, outcomeHTTP5xx, end)
	}
}

// proxyStream passes an SSE inference response through incrementally,
// flushing every chunk, and meters tokens from the final usage chunk. When a
// stream ends without a usage chunk (or the size cap is exceeded) the scope
// (lease or pool session) is flagged fail-closed so unmetered tokens
// cannot continue.
func (g *Gateway) proxyStream(w http.ResponseWriter, r *http.Request, resp *http.Response, auth authScope, start time.Time) {
	copyResponseHeaders(w.Header(), resp.Header, -1)
	w.WriteHeader(resp.StatusCode)
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}

	reader := bufio.NewReaderSize(resp.Body, 32*1024)
	var total int64
	var tokensIn, tokensOut, tokensCache int64
	hasUsage := false
	clientGone := false
	endedEarly := false
	// B2-07: firstData is when the first SSE data event (content start)
	// arrives from upstream — the streaming ttft_ms. It is read-time on the
	// gateway clock, captured whether or not the client is still attached:
	// metering must not be lost to a client disconnect. B2-08 (B2-07
	// review): the stamp is taken IMMEDIATELY after the line is read from
	// upstream, before the client write below — a slow client
	// backpressuring w.Write/Flush must not inflate ttft_ms (the stamp
	// measures the upstream, not the client).
	var firstData time.Time

	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			total += int64(len(line))
			if total > g.maxResponseBody {
				endedEarly = true
				break
			}
			if firstData.IsZero() && isSSEContentLine(line) {
				firstData = g.now().UTC()
			}
			if !clientGone {
				if r.Context().Err() != nil {
					clientGone = true
				} else if _, werr := w.Write(line); werr != nil {
					clientGone = true
				} else if flusher != nil {
					flusher.Flush()
				}
			}
			if in, out, cache, ok := parseSSEUsage(line); ok {
				tokensIn, tokensOut, tokensCache, hasUsage = in, out, cache, true
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				endedEarly = true
			}
			break
		}
	}

	end := g.now().UTC()
	if end.Before(start) {
		end = start
	}
	durationMS := msBetween(start, end)
	// B2-07: the streaming ttft is first-data-event -> start; a stream that
	// ended without any data event has no measured ttft (0), and the ttft
	// can never exceed the duration (clamped — a non-monotonic clock must
	// not produce a sample the control plane rejects).
	ttftMS := int64(0)
	if !firstData.IsZero() {
		ttftMS = msBetween(start, firstData)
		if ttftMS > durationMS {
			ttftMS = durationMS
		}
	}
	// Once the complete usage chunk has been parsed it is the authoritative
	// metering statement for the request: a later read error (upstream reset
	// after the final chunk, truncation at the size cap) must NOT drop the
	// metered tokens or sticky-block the session. The outcome still records
	// the abnormal stream end (broken), while a clean end is ok. An emit
	// failure means the parsed usage could not be stored: fail closed with
	// the sticky flag and a broken outcome (symmetric with non-streaming).
	if hasUsage && tokensIn+tokensOut+tokensCache > 0 {
		if err := g.emitUsage(r, auth, tokensIn, tokensOut, tokensCache, durationMS, ttftMS, start, end, true); err != nil {
			g.flagMeteringFailure(auth)
			g.recordPoolOutcomeIf(auth, outcomeBroken, end)
			return
		}
		if endedEarly {
			g.recordPoolOutcomeIf(auth, outcomeBroken, end)
		} else {
			g.recordPoolOutcomeIf(auth, outcomeOK, end)
		}
		return
	}
	// A 2xx streamed response with no usage chunk (or an all-zero usage
	// claim) means the upstream did not honour stream_options.include_usage.
	// Fail closed with a sticky flag: only removal of the scope clears it.
	g.flagMeteringFailure(auth)
	g.recordPoolOutcomeIf(auth, outcomeBroken, end)
}

func (g *Gateway) flagMeteringFailure(auth authScope) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if auth.kind == "pool" {
		// Only the offending session is blocked: other customers share the
		// deployment and must not lose service because of it.
		if state, ok := g.pools[auth.deployment]; ok {
			if b := state.bindingFor(auth.keyHash); b != nil {
				b.meteringFailed = true
			}
		}
		return
	}
	if state, ok := g.leases[auth.leaseID]; ok {
		state.meteringFailed = true
	}
}

func (g *Gateway) emitUsage(r *http.Request, auth authScope, tokensIn, tokensOut, tokensCache, durationMS, ttftMS int64, start, end time.Time, streaming bool) error {
	batch := UsageBatch{
		NodeID:      g.nodeID,
		BatchID:     g.newBatchID(start),
		TokensIn:    tokensIn,
		TokensOut:   tokensOut,
		TokensCache: tokensCache,
		WindowStart: start,
		WindowEnd:   end,
		DurationMS:  durationMS,
		TTFTMS:      ttftMS,
		Streaming:   streaming,
	}
	if auth.kind == "pool" {
		// Pool batches carry the contract + session (LeaseID stays empty);
		// lease batches carry the lease id.
		batch.ContractID = auth.contractID
		batch.SessionID = auth.sessionID
	} else {
		batch.LeaseID = auth.leaseID
	}
	// Metering must not be lost because the client disconnected after the
	// upstream consumed tokens.
	emitCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), usageEmitTimeout)
	defer cancel()
	return g.sink.EmitUsageBatch(emitCtx, batch)
}

// msBetween is whole milliseconds between two times, clamped at zero (the
// callers also clamp end >= start; a non-monotonic clock must never produce
// a negative sample — B2-07).
func msBetween(start, end time.Time) int64 {
	d := end.Sub(start)
	if d < 0 {
		return 0
	}
	return int64(d / time.Millisecond)
}

func readLimitedBody(rc io.Reader, limit int64) ([]byte, error) {
	if rc == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("body too large")
	}
	return data, nil
}

var (
	errBodyNotJSONObject = errors.New("request body must be a valid JSON object")
	errStreamNotBoolean  = errors.New("stream must be true or false")
)

// prepareUpstreamBody parses a client request body and returns the body to
// send upstream, forcing stream_options.include_usage=true for streaming
// inference requests so vLLM emits the final usage chunk (audit H2).
//
// Metering depends on the gateway and the upstream agreeing on whether the
// request streams, and the upstream parser is more lenient than this one: it
// also reads NaN as a number and 1 or "true" as a boolean. So a body this
// parser cannot fully interpret is refused (the returned error is safe to show
// to the client), and what is forwarded is always the re-encoded form of what
// was parsed here, never the client's original bytes (duplicate keys collapse).
func prepareUpstreamBody(body []byte) (out []byte, streaming bool, err error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return body, false, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil {
		return nil, false, errBodyNotJSONObject
	}
	// An explicit null leaves streaming false, like an absent field.
	if rawStream, ok := fields["stream"]; ok {
		if err := json.Unmarshal(rawStream, &streaming); err != nil {
			return nil, false, errStreamNotBoolean
		}
	}
	if streaming {
		options := map[string]json.RawMessage{}
		if rawOpts, ok := fields["stream_options"]; ok {
			if err := json.Unmarshal(rawOpts, &options); err != nil || options == nil {
				options = map[string]json.RawMessage{}
			}
		}
		options["include_usage"] = json.RawMessage("true")
		encodedOpts, err := json.Marshal(options)
		if err != nil {
			return nil, false, errBodyNotJSONObject
		}
		fields["stream_options"] = encodedOpts
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return nil, false, errBodyNotJSONObject
	}
	return encoded, streaming, nil
}

func isEventStream(resp *http.Response) bool {
	return resp != nil && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
}

// isSSEContentLine reports whether an SSE line is a `data:` event with a
// non-empty payload that is not the terminal [DONE] marker — for B2-07 the
// first such line of a stream is the content start (ttft_ms).
func isSSEContentLine(line []byte) bool {
	trimmed := bytes.TrimSpace(line)
	if !bytes.HasPrefix(trimmed, []byte("data:")) {
		return false
	}
	payload := bytes.TrimSpace(trimmed[len("data:"):])
	return len(payload) > 0 && !bytes.Equal(payload, []byte("[DONE]"))
}

// parseSSEUsage extracts an OpenAI-compatible final usage chunk from one SSE
// line (`data: {...}`).
func parseSSEUsage(line []byte) (tokensIn, tokensOut, tokensCache int64, ok bool) {
	if !isSSEContentLine(line) {
		return 0, 0, 0, false
	}
	return parseUsage(bytes.TrimSpace(bytes.TrimSpace(line)[len("data:"):]))
}

func parseBearer(header string) (string, bool) {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	token := strings.TrimSpace(parts[1])
	if token == "" {
		return "", false
	}
	return token, true
}

func copyRequestHeaders(dst, src http.Header) {
	for k, values := range src {
		if isHopByHop(k) || strings.EqualFold(k, "Authorization") ||
			strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range values {
			dst.Add(k, v)
		}
	}
}

// copyResponseHeaders copies non-hop-by-hop response headers. A negative
// bodyLen means streaming: Content-Length is omitted so the proxy can chunk.
func copyResponseHeaders(dst, src http.Header, bodyLen int) {
	for k, values := range src {
		if isHopByHop(k) || strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range values {
			dst.Add(k, v)
		}
	}
	if bodyLen >= 0 {
		dst.Set("Content-Length", strconv.Itoa(bodyLen))
	}
}

func isHopByHop(header string) bool {
	switch strings.ToLower(strings.TrimSpace(header)) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"proxy-connection", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func parseUsage(body []byte) (tokensIn, tokensOut, tokensCache int64, ok bool) {
	var payload struct {
		Usage *struct {
			PromptTokens        int64 `json:"prompt_tokens"`
			CompletionTokens    int64 `json:"completion_tokens"`
			PromptTokensDetails *struct {
				CachedTokens int64 `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Usage == nil {
		return 0, 0, 0, false
	}
	tokensIn = payload.Usage.PromptTokens
	tokensOut = payload.Usage.CompletionTokens
	if payload.Usage.PromptTokensDetails != nil {
		tokensCache = payload.Usage.PromptTokensDetails.CachedTokens
	}
	if tokensIn < 0 {
		tokensIn = 0
	}
	if tokensOut < 0 {
		tokensOut = 0
	}
	if tokensCache < 0 {
		tokensCache = 0
	}
	return tokensIn, tokensOut, tokensCache, true
}

func (g *Gateway) newBatchID(now time.Time) string {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err == nil {
		return "ub_" + hex.EncodeToString(raw[:])
	}
	n := atomic.AddUint64(&g.batchCounter, 1)
	return fmt.Sprintf("ub_%d_%d", now.UnixNano(), n)
}

func writeBadGateway(w http.ResponseWriter, detail string) {
	e := apierr.New(apierr.CodeInternal, detail)
	e.HTTP = http.StatusBadGateway
	writeGatewayError(w, e)
}

func writeGatewayError(w http.ResponseWriter, e apierr.Error) {
	w.Header().Set("Cache-Control", "no-store")
	apierr.Write(w, e)
}
