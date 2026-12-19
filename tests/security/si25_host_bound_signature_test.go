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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/butler"
)

type hostTestStore struct {
	mu     sync.Mutex
	tokens map[string]auth.TokenRecord
	nonces map[string]bool
}

func newHostTestStore() *hostTestStore {
	return &hostTestStore{tokens: map[string]auth.TokenRecord{}, nonces: map[string]bool{}}
}

func (s *hostTestStore) GetAccessTokenByHash(_ context.Context, hash []byte) (auth.TokenRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.tokens[hex.EncodeToString(hash)]
	if !ok {
		return auth.TokenRecord{}, auth.ErrNotFound
	}
	return rec, nil
}

func (s *hostTestStore) InsertNonce(_ context.Context, agentKey, nonce string, _ time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := agentKey + "\x00" + nonce
	if s.nonces[key] {
		return false, nil
	}
	s.nonces[key] = true
	return true, nil
}

// A signature captured for host A must be rejected by an API configured for
// host B: the host is part of the signed string (v2), so a relayed request
// cannot be replayed against the real API.
func TestSec_HostBoundSignatureRejectsCapturedHost(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const token = "qla_host_bound_test_token"
	store := newHostTestStore()
	hash := sha256.Sum256([]byte(token))
	store.tokens[hex.EncodeToString(hash[:])] = auth.TokenRecord{
		TokenHash: hash[:], AgentID: "ag_host", Scopes: []string{"read"},
		ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	mw, err := auth.NewMiddleware(store, func() time.Time { return now }, "api.ql.example")
	if err != nil {
		t.Fatal(err)
	}
	nextCalls := 0
	handler := mw.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalls++
		w.WriteHeader(http.StatusOK)
	}))

	signAndServe := func(host string) *httptest.ResponseRecorder {
		t.Helper()
		nonce := make([]byte, 16)
		_, _ = rand.Read(nonce)
		sig := auth.SignRequest(priv, "ag_host", host, http.MethodGet, "/v1/wallet", nil, token, now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
		req := httptest.NewRequest(http.MethodGet, "/v1/wallet", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-QL-Agent-Sig", sig)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	bad := signAndServe("evil.example")
	if bad.Code != http.StatusUnauthorized || !strings.Contains(bad.Body.String(), "INVALID_SIGNATURE") {
		t.Fatalf("host A signature on host B = %d %s, want 401 INVALID_SIGNATURE", bad.Code, bad.Body.String())
	}
	if nextCalls != 0 {
		t.Fatalf("handler called %d times for wrong-host signature", nextCalls)
	}
	// An old v1 header without host binding is rejected outright.
	legacyReq := httptest.NewRequest(http.MethodGet, "/v1/wallet", nil)
	legacyReq.Header.Set("Authorization", "Bearer "+token)
	legacyReq.Header.Set("X-QL-Agent-Sig", "v1; agent=ag_host; ts=0; nonce=AAAAAAAAAAAAAAAAAAAAAA; sig=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	legacyRec := httptest.NewRecorder()
	handler.ServeHTTP(legacyRec, legacyReq)
	if legacyRec.Code != http.StatusUnauthorized {
		t.Fatalf("v1 header status = %d, want 401", legacyRec.Code)
	}
	// Port is part of the signed authority.
	if portBad := signAndServe("api.ql.example:8443"); portBad.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-port signature status = %d, want 401", portBad.Code)
	}
	good := signAndServe("API.QL.EXAMPLE")
	if good.Code != http.StatusOK {
		t.Fatalf("host B signature on host B = %d %s, want 200", good.Code, good.Body.String())
	}
}

type mapSecretStore struct {
	mu     sync.Mutex
	values map[string]string
}

func (s *mapSecretStore) Get(account string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.values[account]
	if !ok {
		return "", butler.ErrSecretNotFound
	}
	return v, nil
}

func (s *mapSecretStore) Set(account, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[account] = value
	return nil
}

func (s *mapSecretStore) Delete(account string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.values, account)
	return nil
}

// The CLI refuses to attach stored credentials to an API origin other than
// the one they were bound to at login, and refuses plain http for non-loopback
// hosts.
func TestSec_CLIRefusesCredentialOriginMismatchAndPlainHTTP(t *testing.T) {
	seed := base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SeedSize))
	creds := butler.Credentials{
		AgentID: "ag_host", APIOrigin: "https://api.ql.example", AgentName: "host test",
		PrivateKeySeed: seed, AccessToken: "qla_origin_test", RefreshToken: "qlr_origin_test",
		AccessExpiresAt: time.Now().Add(time.Hour), Scopes: []string{"read"}, PolicyVersion: 1,
	}
	raw, err := json.Marshal(creds)
	if err != nil {
		t.Fatal(err)
	}
	store := &mapSecretStore{values: map[string]string{
		"agent:ag_host": string(raw),
		"current":       "ag_host",
	}}
	var out, errOut bytes.Buffer
	app := &butler.App{
		Stdout: &out, Stderr: &errOut, Getenv: func(string) string { return "" },
		Store: store, HTTPClient: &http.Client{Timeout: time.Second},
	}
	code := app.Run(context.Background(), []string{"--api", "https://evil.example", "wallet", "get"})
	if code != butler.ExitUsage {
		t.Fatalf("mismatched origin exit = %d, want %d (stdout=%s stderr=%s)", code, butler.ExitUsage, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), "bound to https://api.ql.example") || !strings.Contains(errOut.String(), "refusing") {
		t.Fatalf("mismatch error = %q", errOut.String())
	}

	// Legacy credentials without an origin binding are refused too.
	creds.APIOrigin = ""
	raw, _ = json.Marshal(creds)
	store.values["agent:ag_host"] = string(raw)
	out.Reset()
	errOut.Reset()
	code = app.Run(context.Background(), []string{"--api", "https://api.ql.example", "wallet", "get"})
	if code != butler.ExitUsage || !strings.Contains(errOut.String(), "not bound to an API origin") {
		t.Fatalf("legacy credentials exit=%d stderr=%q", code, errOut.String())
	}

	// Port-sensitive origin binding: credentials bound to :8080 cannot be
	// used against :8081.
	creds.APIOrigin = "http://127.0.0.1:8080"
	raw, _ = json.Marshal(creds)
	store.values["agent:ag_host"] = string(raw)
	out.Reset()
	errOut.Reset()
	code = app.Run(context.Background(), []string{"--api", "http://127.0.0.1:8081", "wallet", "get"})
	if code != butler.ExitUsage || !strings.Contains(errOut.String(), "bound to http://127.0.0.1:8080") {
		t.Fatalf("wrong-port creds exit=%d stderr=%q", code, errOut.String())
	}

	// App-level plain-http rejection for a non-loopback host.
	out.Reset()
	errOut.Reset()
	code = app.Run(context.Background(), []string{"--api", "http://example.com", "wallet", "get"})
	if code != butler.ExitUsage || !strings.Contains(errOut.String(), "plain http") {
		t.Fatalf("app plain-http exit=%d stderr=%q", code, errOut.String())
	}

	if _, err := butler.NewClient("http://example.com", store, nil, nil, nil, 0, ""); err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Fatalf("NewClient(http://example.com) err = %v, want plain http rejection", err)
	}
	if _, err := butler.NewClient("http://127.0.0.1:8080", store, nil, nil, nil, 0, ""); err != nil {
		t.Fatalf("NewClient(loopback http) = %v", err)
	}
}
