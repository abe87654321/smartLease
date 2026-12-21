package auth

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
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
)

type mwStore struct {
	mu     sync.Mutex
	tokens map[string]TokenRecord
	nonces map[string]bool
}

func newMWStore() *mwStore {
	return &mwStore{tokens: make(map[string]TokenRecord), nonces: make(map[string]bool)}
}

func (s *mwStore) GetAccessTokenByHash(_ context.Context, hash []byte) (TokenRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.tokens[hex.EncodeToString(hash)]
	if !ok {
		return TokenRecord{}, ErrNotFound
	}
	rec.Scopes = append([]string(nil), rec.Scopes...)
	return rec, nil
}

func (s *mwStore) InsertNonce(_ context.Context, agentKey, nonce string, _ time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := agentKey + "\x00" + nonce
	if s.nonces[key] {
		return false, nil
	}
	s.nonces[key] = true
	return true, nil
}

type mwFixture struct {
	now       time.Time
	store     *mwStore
	mw        *Middleware
	pub       ed25519.PublicKey
	priv      ed25519.PrivateKey
	agentID   string
	token     string
	tokenHash []byte
	nextCalls int
	lastPrinc *Principal
	lastBody  []byte
}

func newMWFixture(t *testing.T) *mwFixture {
	t.Helper()
	now := time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newMWStore()
	mw, err := NewMiddleware(store, func() time.Time { return now }, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	f := &mwFixture{
		now: now, store: store, mw: mw, pub: pub, priv: priv,
		agentID: "ag_test", token: "qla_middleware_access_token_value",
	}
	f.tokenHash = func() []byte { h := sha256.Sum256([]byte(f.token)); return h[:] }()
	store.tokens[hex.EncodeToString(f.tokenHash)] = TokenRecord{
		TokenHash:   f.tokenHash,
		AgentID:     f.agentID,
		Scopes:      []string{"read", "lease"},
		ExpiresAt:   now.Add(time.Hour),
		AgentPubkey: pub,
		AgentStatus: "active",
	}
	return f
}

func (f *mwFixture) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.nextCalls++
		if p, ok := PrincipalFromContext(r.Context()); ok {
			cp := p
			cp.Scopes = append([]string(nil), p.Scopes...)
			f.lastPrinc = &cp
		}
		body, _ := io.ReadAll(r.Body)
		f.lastBody = body
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
}

func (f *mwFixture) signedHeader(priv ed25519.PrivateKey, agent, method, path string, body []byte, ts int64) string {
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	return SignRequest(priv, agent, "example.com", method, path, body, f.token, ts, base64.RawURLEncoding.EncodeToString(nonce))
}

func (f *mwFixture) request(method, target string, body []byte, authz, sig string) *http.Request {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rd)
	if authz != "" {
		req.Header.Set("Authorization", authz)
	}
	if sig != "" {
		req.Header.Set("X-QL-Agent-Sig", sig)
	}
	return req
}

func errCodeOf(t *testing.T, rec *httptest.ResponseRecorder) apierr.Code {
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

func TestMiddlewareAcceptsValidSignedRequest(t *testing.T) {
	f := newMWFixture(t)
	body := []byte(`{"node_class":"dgx-spark-128g"}`)
	target := "/v1/quotes/lease?region=cn-gd"
	sig := f.signedHeader(f.priv, f.agentID, http.MethodPost, target, body, f.now.Unix())
	req := f.request(http.MethodPost, target, body, "Bearer "+f.token, sig)
	rec := httptest.NewRecorder()
	f.mw.Wrap(f.handler()).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if f.nextCalls != 1 {
		t.Fatalf("next calls = %d", f.nextCalls)
	}
	if f.lastPrinc == nil || f.lastPrinc.AgentID != f.agentID || len(f.lastPrinc.Scopes) != 2 || f.lastPrinc.Scopes[1] != "lease" {
		t.Errorf("principal = %+v", f.lastPrinc)
	}
	if string(f.lastBody) != string(body) {
		t.Errorf("handler body = %q, want %q", f.lastBody, body)
	}

	// A GET with no body and no query must also pass.
	f.nextCalls = 0
	sig = f.signedHeader(f.priv, f.agentID, http.MethodGet, "/v1/wallet", nil, f.now.Unix())
	req = f.request(http.MethodGet, "/v1/wallet", nil, "Bearer "+f.token, sig)
	rec = httptest.NewRecorder()
	f.mw.Wrap(f.handler()).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || f.nextCalls != 1 {
		t.Fatalf("GET status=%d calls=%d body=%s", rec.Code, f.nextCalls, rec.Body.String())
	}
}

func TestMiddlewareRejectsInvalidRequests(t *testing.T) {
	type tc struct {
		name   string
		setup  func(t *testing.T, f *mwFixture)
		req    func(t *testing.T, f *mwFixture) *http.Request
		code   apierr.Code
		status int
	}
	validReq := func(f *mwFixture) *http.Request {
		body := []byte(`{"a":1}`)
		target := "/v1/quotes/lease?x=1"
		sig := f.signedHeader(f.priv, f.agentID, http.MethodPost, target, body, f.now.Unix())
		return f.request(http.MethodPost, target, body, "Bearer "+f.token, sig)
	}
	cases := []tc{
		{"missing authorization", nil, func(_ *testing.T, f *mwFixture) *http.Request {
			body := []byte(`{"a":1}`)
			target := "/v1/quotes/lease?x=1"
			sig := f.signedHeader(f.priv, f.agentID, http.MethodPost, target, body, f.now.Unix())
			return f.request(http.MethodPost, target, body, "", sig)
		}, apierr.CodeUnauthenticated, http.StatusUnauthorized},
		{"wrong auth scheme", nil, func(_ *testing.T, f *mwFixture) *http.Request {
			return f.request(http.MethodGet, "/v1/wallet", nil, "Basic abc", "")
		}, apierr.CodeUnauthenticated, http.StatusUnauthorized},
		{"unknown token", nil, func(_ *testing.T, f *mwFixture) *http.Request {
			return f.request(http.MethodGet, "/v1/wallet", nil, "Bearer qla_unknown", "")
		}, apierr.CodeUnauthenticated, http.StatusUnauthorized},
		{"expired token", func(_ *testing.T, f *mwFixture) {
			rec := f.store.tokens[hex.EncodeToString(f.tokenHash)]
			rec.ExpiresAt = f.now
			f.store.tokens[hex.EncodeToString(f.tokenHash)] = rec
		}, func(_ *testing.T, f *mwFixture) *http.Request {
			return validReq(f)
		}, apierr.CodeTokenExpired, http.StatusUnauthorized},
		{"frozen agent", func(_ *testing.T, f *mwFixture) {
			rec := f.store.tokens[hex.EncodeToString(f.tokenHash)]
			rec.AgentStatus = "frozen"
			f.store.tokens[hex.EncodeToString(f.tokenHash)] = rec
		}, func(_ *testing.T, f *mwFixture) *http.Request {
			return validReq(f)
		}, apierr.CodeAgentFrozen, http.StatusForbidden},
		{"revoked agent", func(_ *testing.T, f *mwFixture) {
			rec := f.store.tokens[hex.EncodeToString(f.tokenHash)]
			rec.AgentStatus = "revoked"
			f.store.tokens[hex.EncodeToString(f.tokenHash)] = rec
		}, func(_ *testing.T, f *mwFixture) *http.Request {
			return validReq(f)
		}, apierr.CodeAgentRevoked, http.StatusUnauthorized},
		{"missing signature", nil, func(_ *testing.T, f *mwFixture) *http.Request {
			body := []byte(`{"a":1}`)
			return f.request(http.MethodPost, "/v1/quotes/lease?x=1", body, "Bearer "+f.token, "")
		}, apierr.CodeInvalidSignature, http.StatusUnauthorized},
		{"malformed signature", nil, func(_ *testing.T, f *mwFixture) *http.Request {
			body := []byte(`{"a":1}`)
			return f.request(http.MethodPost, "/v1/quotes/lease?x=1", body, "Bearer "+f.token, "bogus")
		}, apierr.CodeInvalidSignature, http.StatusUnauthorized},
		{"signature from other key", nil, func(t *testing.T, f *mwFixture) *http.Request {
			_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
			body := []byte(`{"a":1}`)
			target := "/v1/quotes/lease?x=1"
			sig := f.signedHeader(otherPriv, f.agentID, http.MethodPost, target, body, f.now.Unix())
			return f.request(http.MethodPost, target, body, "Bearer "+f.token, sig)
		}, apierr.CodeInvalidSignature, http.StatusUnauthorized},
		{"signature agent mismatch", nil, func(_ *testing.T, f *mwFixture) *http.Request {
			body := []byte(`{"a":1}`)
			target := "/v1/quotes/lease?x=1"
			sig := f.signedHeader(f.priv, "ag_other", http.MethodPost, target, body, f.now.Unix())
			return f.request(http.MethodPost, target, body, "Bearer "+f.token, sig)
		}, apierr.CodeInvalidSignature, http.StatusUnauthorized},
		{"tampered body", nil, func(_ *testing.T, f *mwFixture) *http.Request {
			body := []byte(`{"a":1}`)
			target := "/v1/quotes/lease?x=1"
			sig := f.signedHeader(f.priv, f.agentID, http.MethodPost, target, body, f.now.Unix())
			return f.request(http.MethodPost, target, []byte(`{"a":2}`), "Bearer "+f.token, sig)
		}, apierr.CodeInvalidSignature, http.StatusUnauthorized},
		{"tampered query", nil, func(_ *testing.T, f *mwFixture) *http.Request {
			body := []byte(`{"a":1}`)
			sig := f.signedHeader(f.priv, f.agentID, http.MethodPost, "/v1/quotes/lease", body, f.now.Unix())
			return f.request(http.MethodPost, "/v1/quotes/lease?x=1", body, "Bearer "+f.token, sig)
		}, apierr.CodeInvalidSignature, http.StatusUnauthorized},
		{"skew past 300s", nil, func(_ *testing.T, f *mwFixture) *http.Request {
			body := []byte(`{"a":1}`)
			target := "/v1/quotes/lease?x=1"
			sig := f.signedHeader(f.priv, f.agentID, http.MethodPost, target, body, f.now.Add(-301*time.Second).Unix())
			return f.request(http.MethodPost, target, body, "Bearer "+f.token, sig)
		}, apierr.CodeClockSkew, http.StatusUnauthorized},
		{"skew future 300s", nil, func(_ *testing.T, f *mwFixture) *http.Request {
			body := []byte(`{"a":1}`)
			target := "/v1/quotes/lease?x=1"
			sig := f.signedHeader(f.priv, f.agentID, http.MethodPost, target, body, f.now.Add(301*time.Second).Unix())
			return f.request(http.MethodPost, target, body, "Bearer "+f.token, sig)
		}, apierr.CodeClockSkew, http.StatusUnauthorized},
		{"method tampering", nil, func(_ *testing.T, f *mwFixture) *http.Request {
			sig := f.signedHeader(f.priv, f.agentID, http.MethodGet, "/v1/wallet", nil, f.now.Unix())
			return f.request(http.MethodPost, "/v1/wallet", nil, "Bearer "+f.token, sig)
		}, apierr.CodeInvalidSignature, http.StatusUnauthorized},
		{"access token binding tampered", nil, func(_ *testing.T, f *mwFixture) *http.Request {
			nonce := make([]byte, 16)
			_, _ = rand.Read(nonce)
			sig := SignRequest(f.priv, f.agentID, "example.com", http.MethodGet, "/v1/wallet", nil, "qla_different_valid_token", f.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
			return f.request(http.MethodGet, "/v1/wallet", nil, "Bearer "+f.token, sig)
		}, apierr.CodeInvalidSignature, http.StatusUnauthorized},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newMWFixture(t)
			if c.setup != nil {
				c.setup(t, f)
			}
			rec := httptest.NewRecorder()
			f.mw.Wrap(f.handler()).ServeHTTP(rec, c.req(t, f))
			if rec.Code != c.status {
				t.Fatalf("status = %d, want %d body=%s", rec.Code, c.status, rec.Body.String())
			}
			if code := errCodeOf(t, rec); code != c.code {
				t.Fatalf("code = %s, want %s body=%s", code, c.code, rec.Body.String())
			}
			if f.nextCalls != 0 {
				t.Errorf("handler called %d times on rejected request", f.nextCalls)
			}
		})
	}

	t.Run("replayed nonce", func(t *testing.T) {
		f := newMWFixture(t)
		body := []byte(`{"a":1}`)
		target := "/v1/quotes/lease?x=1"
		sig := f.signedHeader(f.priv, f.agentID, http.MethodPost, target, body, f.now.Unix())
		h := f.mw.Wrap(f.handler())

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, f.request(http.MethodPost, target, body, "Bearer "+f.token, sig))
		if rec.Code != http.StatusOK {
			t.Fatalf("first request status=%d body=%s", rec.Code, rec.Body.String())
		}
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, f.request(http.MethodPost, target, body, "Bearer "+f.token, sig))
		if rec.Code != http.StatusUnauthorized || errCodeOf(t, rec) != apierr.CodeReplayedRequest {
			t.Fatalf("replay status=%d body=%s", rec.Code, rec.Body.String())
		}
		if f.nextCalls != 1 {
			t.Errorf("next called %d times, want 1", f.nextCalls)
		}
	})

	t.Run("body too large", func(t *testing.T) {
		f := newMWFixture(t)
		body := bytes.Repeat([]byte("a"), (1<<20)+1)
		target := "/v1/quotes/lease"
		sig := f.signedHeader(f.priv, f.agentID, http.MethodPost, target, body, f.now.Unix())
		rec := httptest.NewRecorder()
		f.mw.Wrap(f.handler()).ServeHTTP(rec, f.request(http.MethodPost, target, body, "Bearer "+f.token, sig))
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413 body=%s", rec.Code, rec.Body.String())
		}
		if f.nextCalls != 0 {
			t.Errorf("handler called on oversized body")
		}
	})

	t.Run("bad signature does not consume nonce", func(t *testing.T) {
		f := newMWFixture(t)
		goodBody := []byte(`{"a":1}`)
		badBody := []byte(`{"a":2}`)
		target := "/v1/quotes/lease?x=1"
		// Header signed over goodBody, first sent with badBody (verification
		// fails before any nonce row is inserted; audit L1), then the same
		// signature is accepted for goodBody and replayed afterwards.
		sig := f.signedHeader(f.priv, f.agentID, http.MethodPost, target, goodBody, f.now.Unix())
		h := f.mw.Wrap(f.handler())
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, f.request(http.MethodPost, target, badBody, "Bearer "+f.token, sig))
		if rec.Code != http.StatusUnauthorized || errCodeOf(t, rec) != apierr.CodeInvalidSignature {
			t.Fatalf("tampered request status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(f.store.nonces) != 0 {
			t.Fatalf("invalid signature inserted nonce rows: %v", f.store.nonces)
		}
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, f.request(http.MethodPost, target, goodBody, "Bearer "+f.token, sig))
		if rec.Code != http.StatusOK {
			t.Fatalf("valid request after bad-signature attempt status=%d body=%s", rec.Code, rec.Body.String())
		}
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, f.request(http.MethodPost, target, goodBody, "Bearer "+f.token, sig))
		if rec.Code != http.StatusUnauthorized || errCodeOf(t, rec) != apierr.CodeReplayedRequest {
			t.Fatalf("reused nonce status=%d body=%s", rec.Code, rec.Body.String())
		}
		if f.nextCalls != 1 {
			t.Errorf("handler called %d times, want 1", f.nextCalls)
		}
	})

	t.Run("nonce is scoped per agent", func(t *testing.T) {
		f := newMWFixture(t)
		pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		const token2 = "qla_second_agent_access_token"
		hash2 := sha256.Sum256([]byte(token2))
		f.store.tokens[hex.EncodeToString(hash2[:])] = TokenRecord{
			TokenHash: hash2[:], AgentID: "ag_second", Scopes: []string{"read"},
			ExpiresAt: f.now.Add(time.Hour), AgentPubkey: pub2, AgentStatus: "active",
		}
		nonce := "AAAAAAAAAAAAAAAAAAAAAA"
		sig1 := SignRequest(f.priv, f.agentID, "example.com", http.MethodGet, "/v1/wallet", nil, f.token, f.now.Unix(), nonce)
		sig2 := SignRequest(priv2, "ag_second", "example.com", http.MethodGet, "/v1/wallet", nil, token2, f.now.Unix(), nonce)
		h := f.mw.Wrap(f.handler())

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, f.request(http.MethodGet, "/v1/wallet", nil, "Bearer "+f.token, sig1))
		if rec.Code != http.StatusOK {
			t.Fatalf("first agent status=%d body=%s", rec.Code, rec.Body.String())
		}
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, f.request(http.MethodGet, "/v1/wallet", nil, "Bearer "+token2, sig2))
		if rec.Code != http.StatusOK {
			t.Fatalf("second agent with same nonce status=%d body=%s", rec.Code, rec.Body.String())
		}
		if f.nextCalls != 2 {
			t.Errorf("next calls = %d, want 2", f.nextCalls)
		}
	})
}

func TestMiddlewareProtectsOnlyNonPublicV1Routes(t *testing.T) {
	public := []struct{ method, path string }{
		{http.MethodPost, "/v1/oauth/device"},
		{http.MethodPost, "/v1/oauth/token"},
		{http.MethodPost, "/v1/oauth/refresh"},
		{http.MethodGet, "/v1/catalog/models"},
		{http.MethodGet, "/v1/catalog/machines"},
		{http.MethodGet, "/v1/catalog/recipes"},
		{http.MethodGet, "/v1/catalog/benchmarks"},
		{http.MethodGet, "/v1/catalog/market-data"},
		{http.MethodGet, "/v1/token-market/catalog"},
		{http.MethodGet, "/link"},
		{http.MethodPost, "/link/approve/begin"},
	}
	for _, p := range public {
		t.Run("passes "+p.method+" "+p.path, func(t *testing.T) {
			f := newMWFixture(t)
			rec := httptest.NewRecorder()
			f.mw.Wrap(f.handler()).ServeHTTP(rec, f.request(p.method, p.path, nil, "", ""))
			if rec.Code != http.StatusOK || f.nextCalls != 1 {
				t.Fatalf("status=%d calls=%d body=%s", rec.Code, f.nextCalls, rec.Body.String())
			}
		})
	}

	protected := []struct{ method, path string }{
		{http.MethodGet, "/v1/oauth/device"},
		{http.MethodGet, "/v1/oauth/token"},
		{http.MethodPost, "/v1/catalog/models"},
		{http.MethodGet, "/v1/wallet"},
		{http.MethodGet, "/v1/auth/agents"},
		{http.MethodDelete, "/v1/auth/agents/ag_1"},
		{http.MethodGet, "/v1/does-not-exist"},
	}
	for _, p := range protected {
		t.Run("rejects "+p.method+" "+p.path, func(t *testing.T) {
			f := newMWFixture(t)
			rec := httptest.NewRecorder()
			f.mw.Wrap(f.handler()).ServeHTTP(rec, f.request(p.method, p.path, nil, "", ""))
			if rec.Code != http.StatusUnauthorized || errCodeOf(t, rec) != apierr.CodeUnauthenticated {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if f.nextCalls != 0 {
				t.Errorf("handler called for protected route")
			}
		})
	}
}
