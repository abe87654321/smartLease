package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
)

const maxSignedBodyBytes = 1 << 20

// TokenRecord is an access token joined with its agent.
type TokenRecord struct {
	TokenHash   []byte
	AgentID     string
	WalletID    string
	Scopes      []string
	ExpiresAt   time.Time
	AgentPubkey []byte
	AgentStatus string
}

// TokenStore is the persistence contract used by request authentication.
type TokenStore interface {
	GetAccessTokenByHash(ctx context.Context, hash []byte) (TokenRecord, error)
	InsertNonce(ctx context.Context, agentKey, nonce string, seenAt time.Time) (bool, error)
}

// Principal is the authenticated agent attached to a protected request.
type Principal struct {
	AgentID   string
	WalletID  string
	Scopes    []string
	ExpiresAt time.Time
}

type principalKey struct{}

// PrincipalFromContext returns the authenticated principal set by Middleware.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	if !ok {
		return Principal{}, false
	}
	p.Scopes = append([]string(nil), p.Scopes...)
	return p, true
}

func withPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// Middleware authenticates protected /v1 requests using an opaque Bearer
// access token plus an X-QL-Agent-Sig signature (IMPLEMENTATION.md §6.1).
type Middleware struct {
	store      TokenStore
	now        func() time.Time
	publicHost string
}

// NewMiddleware builds the request authentication middleware. publicHost is
// the configured public API authority (host or host:port) that every signed
// request must be bound to; it must never be derived from the request Host.
func NewMiddleware(store TokenStore, now func() time.Time, publicHost string) (*Middleware, error) {
	if store == nil {
		return nil, errors.New("auth: token store is required")
	}
	if now == nil {
		now = time.Now
	}
	publicHost = NormalizeHost(publicHost)
	if !ValidHost(publicHost) {
		return nil, errors.New("auth: public API host must be a bare host or host:port without scheme or path")
	}
	return &Middleware{store: store, now: now, publicHost: publicHost}, nil
}

// bearerExemptV1Routes are the only /v1 routes that do not use bearer-token
// auth: public binding/catalog reads and the two endpoints that verify their
// own proof-of-possession signature (/v1/oauth/token, /v1/oauth/refresh).
var bearerExemptV1Routes = map[string]struct{}{
	"POST /v1/oauth/device":        {},
	"POST /v1/oauth/token":         {},
	"POST /v1/oauth/refresh":       {},
	"GET /v1/catalog/models":       {},
	"GET /v1/catalog/machines":     {},
	"GET /v1/catalog/recipes":      {},
	"GET /v1/catalog/benchmarks":   {},
	"GET /v1/catalog/market-data":  {},
	"GET /v1/token-market/catalog": {},
}

// publicLessorPath reports whether the path is the public lessor profile
// read: GET /v1/lessors/{id} where {id} is exactly one path segment that is
// NOT one of the pinned reserved lessor routes (applications, calendar,
// nodes, me — DESIGN §10.1). Multi-segment paths (/v1/lessors/me/revenue,
// /v1/lessors/nodes/{node_id}/claim) never match. Fails closed: anything
// ambiguous stays protected.
func publicLessorPath(method, path string) bool {
	if method != http.MethodGet {
		return false
	}
	const prefix = "/v1/lessors/"
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	rest := strings.TrimPrefix(path, prefix)
	if rest == "" || strings.Contains(rest, "/") {
		return false
	}
	switch rest {
	case "applications", "calendar", "nodes", "me":
		return false
	}
	return true
}

func bearerExempt(method, path string) bool {
	if publicLessorPath(method, path) {
		return true
	}
	_, ok := bearerExemptV1Routes[method+" "+path]
	return ok
}

// Wrap returns next protected by bearer-token lookup and request-signature
// verification. All /v1 routes are protected by default; non-/v1 paths
// (approval pages) are handled by their own handlers.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if !strings.HasPrefix(path, "/v1/") && path != "/v1" {
			next.ServeHTTP(w, r)
			return
		}
		if bearerExempt(r.Method, path) {
			next.ServeHTTP(w, r)
			return
		}
		m.authenticate(w, r, next)
	})
}

// CheckToken re-validates the bearer access token and agent status for an
// already-authenticated long-lived connection (SSE) without consuming a new
// request nonce. Returns the current principal or the same auth error a fresh
// protected request would receive.
func (m *Middleware) CheckToken(ctx context.Context, r *http.Request) (Principal, error) {
	token, ok := parseBearer(r.Header.Get("Authorization"))
	if !ok {
		return Principal{}, apierr.New(apierr.CodeUnauthenticated, "missing or invalid bearer token")
	}
	rec, err := m.lookupToken(ctx, token)
	if err != nil {
		return Principal{}, err
	}
	return Principal{
		AgentID:   rec.AgentID,
		WalletID:  rec.WalletID,
		Scopes:    append([]string(nil), rec.Scopes...),
		ExpiresAt: rec.ExpiresAt,
	}, nil
}

func (m *Middleware) lookupToken(ctx context.Context, token string) (TokenRecord, error) {
	hash := sha256.Sum256([]byte(token))
	rec, err := m.store.GetAccessTokenByHash(ctx, hash[:])
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return TokenRecord{}, apierr.New(apierr.CodeUnauthenticated, "invalid access token")
		}
		return TokenRecord{}, internalErr()
	}
	if !m.now().Before(rec.ExpiresAt) {
		return TokenRecord{}, apierr.New(apierr.CodeTokenExpired, "access token expired")
	}
	switch rec.AgentStatus {
	case "active":
	case "frozen":
		return TokenRecord{}, apierr.New(apierr.CodeAgentFrozen, "agent is frozen", "run `butler auth login` to re-bind this agent")
	case "revoked":
		return TokenRecord{}, apierr.New(apierr.CodeAgentRevoked, "agent is revoked", "run `butler auth login` to re-bind this agent")
	default:
		return TokenRecord{}, apierr.New(apierr.CodeAgentRevoked, "agent is not active")
	}
	return rec, nil
}

func (m *Middleware) authenticate(w http.ResponseWriter, r *http.Request, next http.Handler) {
	token, ok := parseBearer(r.Header.Get("Authorization"))
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "missing or invalid bearer token"))
		return
	}
	rec, err := m.lookupToken(r.Context(), token)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	now := m.now()

	sig, err := ParseSignatureHeader(r.Header.Get("X-QL-Agent-Sig"))
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	if sig.Agent != rec.AgentID {
		apierr.WriteError(w, invalidSignature("signature agent does not match access token"))
		return
	}
	if err := checkSignatureSkew(sig, now); err != nil {
		apierr.WriteError(w, err)
		return
	}
	body, err := readSignedBody(r)
	if err != nil {
		apierr.WriteError(w, err)
		return
	}
	// Verify the signature before consuming a nonce row (audit L1): an
	// attacker with only an access token cannot grow request_nonces with
	// invalid signatures. Valid signatures still consume their nonce exactly
	// once, so replay detection is unchanged.
	if err := verifyParsedSignature(rec.AgentPubkey, m.publicHost, r.Method, signedPath(r), body, token, sig); err != nil {
		apierr.WriteError(w, err)
		return
	}
	inserted, err := m.store.InsertNonce(r.Context(), rec.AgentID, sig.Nonce, now)
	if err != nil {
		apierr.WriteError(w, internalErr())
		return
	}
	if !inserted {
		apierr.WriteError(w, apierr.New(apierr.CodeReplayedRequest, "request nonce already used"))
		return
	}

	ctx := withPrincipal(r.Context(), Principal{
		AgentID:   rec.AgentID,
		WalletID:  rec.WalletID,
		Scopes:    append([]string(nil), rec.Scopes...),
		ExpiresAt: rec.ExpiresAt,
	})
	next.ServeHTTP(w, r.WithContext(ctx))
}

func parseBearer(header string) (string, bool) {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	token := parts[1]
	if !strings.HasPrefix(token, "qla_") || len(token) <= len("qla_") {
		return "", false
	}
	return token, true
}

func signedPath(r *http.Request) string {
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	if r.URL.RawQuery != "" {
		return path + "?" + r.URL.RawQuery
	}
	return path
}

func readSignedBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	defer func() { _ = r.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxSignedBodyBytes+1))
	if err != nil {
		e := apierr.New(apierr.CodeInternal, "invalid request body")
		e.HTTP = http.StatusBadRequest
		return nil, e
	}
	if len(body) > maxSignedBodyBytes {
		e := apierr.New(apierr.CodeInternal, "request body too large")
		e.HTTP = http.StatusRequestEntityTooLarge
		return nil, e
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}
