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
	// MaxRequestBodyBytes / MaxResponseBodyBytes optionally override the
	// default body caps (audit L3); non-positive values use the defaults.
	MaxRequestBodyBytes  int64
	MaxResponseBodyBytes int64
	// MaxInflightPerLease optionally overrides the default per-lease
	// concurrent upstream request cap; non-positive uses the default.
	MaxInflightPerLease int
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
		leases:          make(map[string]*leaseState),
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
// constant-time comparisons and returns the owning lease, its upstream,
// throttle and suspension state.
func (g *Gateway) authorize(token string) (leaseID string, upstream *url.URL, ok bool, throttled, suspended bool) {
	if !strings.HasPrefix(token, endpointKeyPrefix) {
		return "", nil, false, false, false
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
		return "", nil, false, false, false
	}
	return matchedLease, matchedState.upstream, true,
		matchedState.throttled || matchedState.meteringFailed, matchedState.suspended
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
	leaseID, upstream, keyOK, throttled, suspended := g.authorize(token)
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
	if suspended {
		// v1.2 C-1: a suspended lease serves nothing — no throttle check,
		// no slot acquisition, no upstream call, no usage batch. Suspension
		// wins over throttling.
		writeGatewayError(w, apierr.New(apierr.CodeLeaseSuspended, "lease is suspended"))
		return
	}
	if throttled {
		writeGatewayError(w, apierr.New(apierr.CodeCapReached, "usage cap reached for this lease"))
		return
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
	if !g.acquireLeaseSlot(leaseID) {
		writeGatewayError(w, apierr.New(apierr.CodeRateLimited, "too many concurrent inference requests for this lease",
			"retry after an in-flight request completes"))
		return
	}
	defer g.releaseLeaseSlot(leaseID)

	reqBody, err := readLimitedBody(r.Body, g.maxRequestBody)
	if err != nil {
		e := apierr.New(apierr.CodeInternal, "request body too large or unreadable")
		e.HTTP = http.StatusRequestEntityTooLarge
		writeGatewayError(w, e)
		return
	}
	upstreamBody, streamingRequested, err := prepareUpstreamBody(reqBody)
	if err != nil {
		writeBadGateway(w, "upstream inference request failed")
		return
	}

	target := *upstream
	target.Path = strings.TrimRight(upstream.Path, "/") + r.URL.Path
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
		writeBadGateway(w, "upstream inference request failed")
		return
	}
	defer resp.Body.Close()

	if isEventStream(resp) && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		g.proxyStream(w, r, resp, leaseID, start)
		return
	}

	body, err := readLimitedBody(resp.Body, g.maxResponseBody)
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
		if meteredInferencePath(r.URL.Path) {
			// Non-streaming fail-closed symmetry with streaming (audit H2
			// review follow-up): a 2xx inference response without valid
			// non-zero usage must not be delivered unmetered.
			if !hasUsage || tokensIn+tokensOut+tokensCache <= 0 {
				g.flagMeteringFailure(leaseID)
				writeBadGateway(w, "upstream usage missing or invalid")
				return
			}
		}
		if hasUsage && tokensIn+tokensOut+tokensCache > 0 {
			if err := g.emitUsage(r, leaseID, tokensIn, tokensOut, tokensCache, start, end); err != nil {
				writeBadGateway(w, "usage metering failed")
				return
			}
		}
	}

	copyResponseHeaders(w.Header(), resp.Header, len(body))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(body)
}

// proxyStream passes an SSE inference response through incrementally,
// flushing every chunk, and meters tokens from the final usage chunk. When a
// stream ends without a usage chunk (or the size cap is exceeded) the lease is
// throttled fail-closed so unmetered tokens cannot continue.
func (g *Gateway) proxyStream(w http.ResponseWriter, r *http.Request, resp *http.Response, leaseID string, start time.Time) {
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

	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			total += int64(len(line))
			if total > g.maxResponseBody {
				break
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
			break
		}
	}

	end := g.now().UTC()
	if end.Before(start) {
		end = start
	}
	if hasUsage && tokensIn+tokensOut+tokensCache > 0 {
		if err := g.emitUsage(r, leaseID, tokensIn, tokensOut, tokensCache, start, end); err != nil {
			g.flagMeteringFailure(leaseID)
		}
		return
	}
	// A 2xx streamed response with no usage chunk (or an all-zero usage
	// claim) means the upstream did not honour stream_options.include_usage.
	// Fail closed with a sticky flag: only lease removal/rebinding clears it.
	g.flagMeteringFailure(leaseID)
}

func (g *Gateway) flagMeteringFailure(leaseID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	state, ok := g.leases[leaseID]
	if !ok {
		return
	}
	state.meteringFailed = true
}

func (g *Gateway) emitUsage(r *http.Request, leaseID string, tokensIn, tokensOut, tokensCache int64, start, end time.Time) error {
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
	// Metering must not be lost because the client disconnected after the
	// upstream consumed tokens.
	emitCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), usageEmitTimeout)
	defer cancel()
	return g.sink.EmitUsageBatch(emitCtx, batch)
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

// prepareUpstreamBody forces stream_options.include_usage=true for streaming
// inference requests so vLLM emits the final usage chunk (audit H2).
func prepareUpstreamBody(body []byte) (out []byte, streaming bool, err error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return body, false, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		// Non-JSON bodies are passed through unchanged; they cannot request a
		// streaming chat completion.
		return body, false, nil
	}
	rawStream, ok := fields["stream"]
	if !ok {
		return body, false, nil
	}
	if err := json.Unmarshal(rawStream, &streaming); err != nil || !streaming {
		return body, false, nil
	}
	options := map[string]json.RawMessage{}
	if rawOpts, ok := fields["stream_options"]; ok && len(rawOpts) > 0 && string(rawOpts) != "null" {
		if err := json.Unmarshal(rawOpts, &options); err != nil {
			options = map[string]json.RawMessage{}
		}
	}
	options["include_usage"] = json.RawMessage("true")
	encodedOpts, err := json.Marshal(options)
	if err != nil {
		return nil, false, err
	}
	fields["stream_options"] = encodedOpts
	encoded, err := json.Marshal(fields)
	if err != nil {
		return nil, false, err
	}
	return encoded, true, nil
}

func isEventStream(resp *http.Response) bool {
	return resp != nil && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
}

// parseSSEUsage extracts an OpenAI-compatible final usage chunk from one SSE
// line (`data: {...}`).
func parseSSEUsage(line []byte) (tokensIn, tokensOut, tokensCache int64, ok bool) {
	trimmed := bytes.TrimSpace(line)
	if !bytes.HasPrefix(trimmed, []byte("data:")) {
		return 0, 0, 0, false
	}
	payload := bytes.TrimSpace(trimmed[len("data:"):])
	if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
		return 0, 0, 0, false
	}
	return parseUsage(payload)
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
