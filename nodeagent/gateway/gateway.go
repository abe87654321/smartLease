// Package gateway implements the node-local inference gateway: it terminates
// per-lease TLS on loopback, verifies endpoint API keys against hashed key
// sets in constant time, enforces usage-cap throttling, meters tokens from the
// upstream response usage fields and emits usage batches (IMPLEMENTATION.md
// §4.5, §6.6, §6.8). It never logs request or response bodies.
package gateway

import (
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
	// usageEmitTimeout bounds detached usage-batch emission.
	usageEmitTimeout = 5 * time.Second
)

// UsageBatch is one metered usage batch in the shape of the usage_batches
// table (IMPLEMENTATION.md §5).
type UsageBatch struct {
	NodeID      string    `json:"node_id"`
	BatchID     string    `json:"batch_id"`
	LeaseID     string    `json:"lease_id"`
	TokensIn    int64     `json:"tokens_in"`
	TokensOut   int64     `json:"tokens_out"`
	TokensCache int64     `json:"tokens_cache"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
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
}

type leaseState struct {
	hashes      [][]byte
	upstream    *url.URL
	usesDefault bool
	throttled   bool
	// domain, when non-empty, binds this lease's requests to the TLS SNI
	// (per-lease endpoint domain) selected at the gateway listener.
	domain string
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

	mu     sync.RWMutex
	leases map[string]*leaseState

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
	return &Gateway{
		nodeID:          cfg.NodeID,
		listenAddr:      listenAddr,
		defaultUpstream: defaultUpstream,
		tlsConfig:       tlsCfg,
		sink:            cfg.Sink,
		client:          client,
		now:             now,
		leases:          make(map[string]*leaseState),
	}, nil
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

// authorize checks the bearer key against every active hash using
// constant-time comparisons and returns the owning lease, its upstream and
// throttle state.
func (g *Gateway) authorize(token string) (leaseID string, upstream *url.URL, ok bool, throttled bool) {
	if !strings.HasPrefix(token, endpointKeyPrefix) {
		return "", nil, false, false
	}
	sum := sha256.Sum256([]byte(token))
	g.mu.RLock()
	defer g.mu.RUnlock()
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
		return "", nil, false, false
	}
	return matchedLease, matchedState.upstream, true, matchedState.throttled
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
	token, ok := parseBearer(r.Header.Get("Authorization"))
	if !ok {
		writeGatewayError(w, apierr.New(apierr.CodeUnauthenticated, "invalid endpoint API key"))
		return
	}
	leaseID, upstream, keyOK, throttled := g.authorize(token)
	if !keyOK {
		writeGatewayError(w, apierr.New(apierr.CodeUnauthenticated, "invalid endpoint API key"))
		return
	}
	if expectedDomain := g.leaseDomain(leaseID); expectedDomain != "" {
		sni := ""
		if r.TLS != nil {
			sni = normalizeTLSName(r.TLS.ServerName)
		}
		if sni != expectedDomain {
			writeGatewayError(w, apierr.New(apierr.CodeUnauthenticated, "invalid endpoint API key"))
			return
		}
	}
	if throttled {
		writeGatewayError(w, apierr.New(apierr.CodeCapReached, "usage cap reached for this lease"))
		return
	}

	target := *upstream
	target.Path = strings.TrimRight(upstream.Path, "/") + r.URL.Path
	target.RawQuery = r.URL.RawQuery
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), r.Body)
	if err != nil {
		writeBadGateway(w, "upstream inference request failed")
		return
	}
	copyRequestHeaders(outReq.Header, r.Header)
	outReq.Header.Set("Accept-Encoding", "identity")

	start := g.now().UTC()
	resp, err := g.client.Do(outReq)
	if err != nil {
		writeBadGateway(w, "upstream inference request failed")
		return
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		writeBadGateway(w, "upstream inference response failed")
		return
	}
	end := g.now().UTC()
	if end.Before(start) {
		end = start
	}

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		tokensIn, tokensOut, tokensCache, hasUsage := parseUsage(body)
		if hasUsage && tokensIn+tokensOut+tokensCache > 0 {
			batch := UsageBatch{
				NodeID:      g.nodeID,
				BatchID:     g.newBatchID(start),
				LeaseID:     leaseID,
				TokensIn:    tokensIn,
				TokensOut:   tokensOut,
				TokensCache: tokensCache,
				WindowStart: start,
				WindowEnd:   end,
			}
			// Metering must not be lost because the client disconnected after
			// the upstream consumed tokens.
			emitCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), usageEmitTimeout)
			err := g.sink.EmitUsageBatch(emitCtx, batch)
			cancel()
			if err != nil {
				writeBadGateway(w, "usage metering failed")
				return
			}
		}
	}

	copyResponseHeaders(w.Header(), resp.Header, len(body))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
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

func copyResponseHeaders(dst, src http.Header, bodyLen int) {
	for k, values := range src {
		if isHopByHop(k) || strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range values {
			dst.Add(k, v)
		}
	}
	dst.Set("Content-Length", strconv.Itoa(bodyLen))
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
