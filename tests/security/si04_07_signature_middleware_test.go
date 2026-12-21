package security

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
)

type si04TokenStore struct {
	mu     sync.Mutex
	tokens map[string]auth.TokenRecord
	nonces map[string]bool
}

func newSI04TokenStore() *si04TokenStore {
	return &si04TokenStore{tokens: make(map[string]auth.TokenRecord), nonces: make(map[string]bool)}
}

func (s *si04TokenStore) GetAccessTokenByHash(_ context.Context, hash []byte) (auth.TokenRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.tokens[hex.EncodeToString(hash)]
	if !ok {
		return auth.TokenRecord{}, auth.ErrNotFound
	}
	return rec, nil
}

func (s *si04TokenStore) InsertNonce(_ context.Context, agentKey, nonce string, _ time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := agentKey + "\x00" + nonce
	if s.nonces[key] {
		return false, nil
	}
	s.nonces[key] = true
	return true, nil
}

type si04Fixture struct {
	now   time.Time
	store *si04TokenStore
	mw    *auth.Middleware
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
	token string
	agent string
}

func newSI04Fixture(t *testing.T, now time.Time) *si04Fixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newSI04TokenStore()
	mw, err := auth.NewMiddleware(store, func() time.Time { return now }, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	f := &si04Fixture{
		now: now, store: store, mw: mw, pub: pub, priv: priv,
		token: "qla_si04_access_token_value", agent: "ag_si04",
	}
	hash := sha256.Sum256([]byte(f.token))
	store.tokens[hex.EncodeToString(hash[:])] = auth.TokenRecord{
		TokenHash:   hash[:],
		AgentID:     f.agent,
		Scopes:      []string{"read", "lease"},
		ExpiresAt:   now.Add(time.Hour),
		AgentPubkey: pub,
		AgentStatus: "active",
	}
	return f
}

func si04Nonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (f *si04Fixture) requestWithSig(method, target string, body []byte, sigHeader string) *http.Request {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rd)
	req.Header.Set("Authorization", "Bearer "+f.token)
	if sigHeader != "" {
		req.Header.Set("X-QL-Agent-Sig", sigHeader)
	}
	return req
}

func (f *si04Fixture) signedRequest(priv ed25519.PrivateKey, agent, method, target string, body []byte, ts int64) *http.Request {
	sig := auth.SignRequest(priv, agent, "example.com", method, target, body, f.token, ts, si04Nonce())
	return f.requestWithSig(method, target, body, sig)
}

func si04ErrCode(t *testing.T, rec *httptest.ResponseRecorder) apierr.Code {
	t.Helper()
	var resp struct {
		Error struct {
			Code apierr.Code `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode error response: %v body=%s", err, rec.Body.String())
	}
	return resp.Error.Code
}

func si04OKHandler(calls *int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		*calls++
		w.WriteHeader(http.StatusOK)
	})
}

// SI-4: every non-public OpenAPI operation requires a valid signature. The
// middleware default-denies all /v1 routes except the explicit public and
// agent-signature-only routes, which must match the OpenAPI security table.
func TestSec_SI04_EveryProtectedRouteRequiresSignature(t *testing.T) {
	swagger, err := api.GetSpec()
	if err != nil {
		t.Fatalf("api.GetSpec: %v", err)
	}
	expectedPublic := map[string]bool{
		"POST /v1/oauth/device":        true,
		"GET /v1/catalog/models":       true,
		"GET /v1/catalog/machines":     true,
		"GET /v1/catalog/recipes":      true,
		"GET /v1/catalog/benchmarks":   true,
		"GET /v1/catalog/market-data":  true,
		"GET /v1/token-market/catalog": true,
		// The public lessor profile read: GET /v1/lessors/{id} for a single
		// non-reserved {id} segment (applications/calendar/nodes/me stay
		// protected — the middleware matcher must agree with this table).
		"GET /v1/lessors/{id}": true,
	}
	expectedAgentSigOnly := map[string]bool{
		"POST /v1/oauth/token":   true,
		"POST /v1/oauth/refresh": true,
	}
	seenPublic := map[string]bool{}
	seenAgentSigOnly := map[string]bool{}
	protectedCount := 0
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)

	for _, path := range swagger.Paths.InMatchingOrder() {
		item := swagger.Paths.Find(path)
		if item == nil {
			continue
		}
		ops := []struct {
			method string
			op     *openapi3.Operation
		}{
			{http.MethodGet, item.Get},
			{http.MethodPost, item.Post},
			{http.MethodPut, item.Put},
			{http.MethodPatch, item.Patch},
			{http.MethodDelete, item.Delete},
			{http.MethodHead, item.Head},
		}
		for _, entry := range ops {
			if entry.op == nil {
				continue
			}
			sec := entry.op.Security
			if sec == nil {
				sec = &swagger.Security
			}
			isPublic := sec != nil && len(*sec) == 0
			requiresBearer, requiresAgentSig := false, false
			for _, req := range *sec {
				if _, ok := req["bearerAuth"]; ok {
					requiresBearer = true
				}
				if _, ok := req["agentSignature"]; ok {
					requiresAgentSig = true
				}
			}
			key := entry.method + " " + path
			requestPath := strings.ReplaceAll(path, "{id}", "ag_si04")
			if isPublic {
				seenPublic[key] = true
			} else if !requiresBearer && requiresAgentSig {
				seenAgentSigOnly[key] = true
			}

			f := newSI04Fixture(t, now)
			calls := 0
			h := f.mw.Wrap(si04OKHandler(&calls))
			if requiresBearer {
				protectedCount++
				// No bearer token.
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(entry.method, requestPath, nil))
				if rec.Code != http.StatusUnauthorized || si04ErrCode(t, rec) != apierr.CodeUnauthenticated {
					t.Errorf("%s without token: status=%d body=%s", key, rec.Code, rec.Body.String())
				}
				// Valid bearer token, missing signature.
				rec = httptest.NewRecorder()
				req := httptest.NewRequest(entry.method, requestPath, nil)
				req.Header.Set("Authorization", "Bearer "+f.token)
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized || si04ErrCode(t, rec) != apierr.CodeInvalidSignature {
					t.Errorf("%s without signature: status=%d body=%s", key, rec.Code, rec.Body.String())
				}
				// Valid bearer token, malformed signature.
				rec = httptest.NewRecorder()
				req = httptest.NewRequest(entry.method, requestPath, nil)
				req.Header.Set("Authorization", "Bearer "+f.token)
				req.Header.Set("X-QL-Agent-Sig", "v1; agent=ag_si04; ts=1; nonce=bad; sig=bad")
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized || si04ErrCode(t, rec) != apierr.CodeInvalidSignature {
					t.Errorf("%s with bad signature: status=%d body=%s", key, rec.Code, rec.Body.String())
				}
				if calls != 0 {
					t.Errorf("%s reached handler %d times without valid auth", key, calls)
				}
				continue
			}

			// Public and agent-signature-only routes are delegated to handlers.
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(entry.method, requestPath, nil))
			if rec.Code != http.StatusOK || calls != 1 {
				t.Errorf("%s should bypass bearer middleware: status=%d calls=%d", key, rec.Code, calls)
			}
		}
	}

	if protectedCount == 0 {
		t.Fatal("no bearer-protected routes found in OpenAPI spec")
	}
	for key := range expectedPublic {
		if !seenPublic[key] {
			t.Errorf("expected public route %s missing from OpenAPI/middleware walk", key)
		}
	}
	for key := range seenPublic {
		if !expectedPublic[key] {
			t.Errorf("unexpected public route %s in OpenAPI spec; update middleware allowlist and SI-4", key)
		}
	}
	for key := range expectedAgentSigOnly {
		if !seenAgentSigOnly[key] {
			t.Errorf("expected agent-signature-only route %s missing from OpenAPI/middleware walk", key)
		}
	}
	for key := range seenAgentSigOnly {
		if !expectedAgentSigOnly[key] {
			t.Errorf("unexpected agent-signature-only route %s; verify handler enforces signature", key)
		}
	}
}

// SI-5: a replayed nonce is rejected with 401 REPLAYED_REQUEST.
func TestSec_SI05_ReplayedNonceRejected(t *testing.T) {
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	f := newSI04Fixture(t, now)
	body := []byte(`{"node_class":"dgx-spark-128g"}`)
	target := "/v1/quotes/lease?region=cn-gd"
	sig := auth.SignRequest(f.priv, f.agent, "example.com", http.MethodPost, target, body, f.token, now.Unix(), si04Nonce())
	calls := 0
	h := f.mw.Wrap(si04OKHandler(&calls))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, f.requestWithSig(http.MethodPost, target, body, sig))
	if rec.Code != http.StatusOK || calls != 1 {
		t.Fatalf("first signed request status=%d calls=%d body=%s", rec.Code, calls, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, f.requestWithSig(http.MethodPost, target, body, sig))
	if rec.Code != http.StatusUnauthorized || si04ErrCode(t, rec) != apierr.CodeReplayedRequest {
		t.Fatalf("replayed request status=%d body=%s", rec.Code, rec.Body.String())
	}
	if calls != 1 {
		t.Errorf("handler reached on replayed nonce")
	}
}

// SI-6: signatures with |now - ts| > 300s are rejected; the 300s boundary is
// accepted.
func TestSec_SI06_SkewOver300Rejected(t *testing.T) {
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	cases := []struct {
		name       string
		ts         int64
		wantStatus int
		wantCode   apierr.Code
	}{
		{"past 301 rejected", now.Add(-301 * time.Second).Unix(), http.StatusUnauthorized, apierr.CodeClockSkew},
		{"future 301 rejected", now.Add(301 * time.Second).Unix(), http.StatusUnauthorized, apierr.CodeClockSkew},
		{"past 300 accepted", now.Add(-300 * time.Second).Unix(), http.StatusOK, ""},
		{"future 300 accepted", now.Add(300 * time.Second).Unix(), http.StatusOK, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSI04Fixture(t, now)
			calls := 0
			h := f.mw.Wrap(si04OKHandler(&calls))
			req := f.signedRequest(f.priv, f.agent, http.MethodGet, "/v1/wallet", nil, c.ts)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != c.wantStatus {
				t.Fatalf("status=%d want %d body=%s", rec.Code, c.wantStatus, rec.Body.String())
			}
			if c.wantCode != "" && si04ErrCode(t, rec) != c.wantCode {
				t.Fatalf("code=%s want %s", si04ErrCode(t, rec), c.wantCode)
			}
			if c.wantStatus == http.StatusOK && calls != 1 {
				t.Fatalf("handler calls=%d want 1", calls)
			}
		})
	}
}

// A frozen or revoked agent's still-valid access token is rejected immediately
// by the auth middleware.
func TestSec_SI07_FrozenOrRevokedAgentTokenRejected(t *testing.T) {
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	cases := []struct {
		status     string
		wantStatus int
		wantCode   apierr.Code
	}{
		{"frozen", http.StatusForbidden, apierr.CodeAgentFrozen},
		{"revoked", http.StatusUnauthorized, apierr.CodeAgentRevoked},
	}
	for _, c := range cases {
		t.Run(c.status, func(t *testing.T) {
			f := newSI04Fixture(t, now)
			hash := sha256.Sum256([]byte(f.token))
			key := hex.EncodeToString(hash[:])
			rec := f.store.tokens[key]
			rec.AgentStatus = c.status
			f.store.tokens[key] = rec
			calls := 0
			h := f.mw.Wrap(si04OKHandler(&calls))
			recorder := httptest.NewRecorder()
			h.ServeHTTP(recorder, f.signedRequest(f.priv, f.agent, http.MethodGet, "/v1/wallet", nil, now.Unix()))
			if recorder.Code != c.wantStatus || si04ErrCode(t, recorder) != c.wantCode {
				t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
			}
			if calls != 0 {
				t.Fatalf("handler called for %s agent", c.status)
			}
		})
	}
}

// SI-7: a valid access token is useless without the agent's private key.
func TestSec_SI07_TokenWithoutAgentKeyIsUseless(t *testing.T) {
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	f := newSI04Fixture(t, now)
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	h := f.mw.Wrap(si04OKHandler(&calls))

	// Valid token + signature from a different key (even claiming the agent id).
	req := f.signedRequest(otherPriv, f.agent, http.MethodGet, "/v1/wallet", nil, now.Unix())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || si04ErrCode(t, rec) != apierr.CodeInvalidSignature {
		t.Fatalf("other-key signature status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Valid token + other agent's id with other key.
	req = f.signedRequest(otherPriv, "ag_other", http.MethodGet, "/v1/wallet", nil, now.Unix())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || si04ErrCode(t, rec) != apierr.CodeInvalidSignature {
		t.Fatalf("other-agent signature status=%d body=%s", rec.Code, rec.Body.String())
	}
	if calls != 0 {
		t.Fatalf("handler called %d times for invalid signatures", calls)
	}

	// The same token signed by the real agent key succeeds.
	req = f.signedRequest(f.priv, f.agent, http.MethodGet, "/v1/wallet", nil, now.Unix())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || calls != 1 {
		t.Fatalf("valid request status=%d calls=%d body=%s", rec.Code, calls, rec.Body.String())
	}
}
