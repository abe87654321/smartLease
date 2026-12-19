package security

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/idempotency"
)

// SI-9: endpoint key plaintext is returned once only. Keys are generated with
// a SHA-256 hash + last-4 for storage, metadata carries no secret/hash, and
// the idempotency middleware persists only a redacted response, so replays and
// the idempotency store never contain the plaintext key.
func TestSec_SI09_EndpointKeyShowOnceStoredHashed(t *testing.T) {
	// Key material: format, hash, last4, and no secret fields on metadata.
	gen, err := endpointkeys.GenerateKey("cn-gd")
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if !strings.HasPrefix(gen.Plaintext, "qlk_cn-gd_") || len(gen.Plaintext) < 40 {
		t.Fatalf("unexpected key format %q", gen.Plaintext)
	}
	sum := sha256.Sum256([]byte(gen.Plaintext))
	if !bytes.Equal(gen.Hash, sum[:]) {
		t.Fatal("stored hash is not SHA-256 of the plaintext key")
	}
	if gen.Last4 != gen.Plaintext[len(gen.Plaintext)-4:] {
		t.Fatal("last4 is not the key suffix")
	}
	keyType := reflect.TypeOf(endpointkeys.Key{})
	for i := 0; i < keyType.NumField(); i++ {
		name := strings.ToLower(keyType.Field(i).Name)
		if strings.Contains(name, "plaintext") || strings.Contains(name, "hash") || strings.Contains(name, "apikey") {
			t.Fatalf("Key metadata exposes secret field %q", keyType.Field(i).Name)
		}
	}
	metaJSON, _ := json.Marshal(api.EndpointResponse{
		SpecVersion: api.N11, LeaseId: "ls_1", Url: "https://ls-1.cn-gd.ep.ql.example",
		Model: "DeepSeek-V4.1-Flash", Status: "active",
		Keys: []api.EndpointKeyInfo{{KeyId: "ek_1", Last4: gen.Last4, Status: "active", CreatedAt: time.Now().UTC()}},
	})
	if bytes.Contains(metaJSON, []byte(gen.Plaintext)) || bytes.Contains(metaJSON, []byte("key_hash")) {
		t.Fatalf("endpoint metadata includes secret/hash: %s", metaJSON)
	}

	// Idempotency middleware integration: first response keeps api_key; the
	// stored record and replay only have "[REDACTED]".
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	nowFunc := func() time.Time { return now }
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const (
		token  = "qla_si09_endpoint_agent_token"
		agent  = "ag_si09"
		secret = "qlk_cn-gd_SI09_SHOW_ONCE_SECRET_0123456789"
	)
	tokenStore := newSI04TokenStore()
	tokenHash := sha256.Sum256([]byte(token))
	tokenStore.tokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: agent, WalletID: "w_si09",
		Scopes: []string{"read", "lease"}, ExpiresAt: now.Add(time.Hour),
		AgentPubkey: pub, AgentStatus: "active",
	}
	authMW, err := auth.NewMiddleware(tokenStore, nowFunc, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	idemStore := newSI13IdemStore()
	idemMW, err := idempotency.New(idemStore, idempotency.Config{
		Now:            nowFunc,
		RedactResponse: endpointkeys.RedactResponse,
	})
	if err != nil {
		t.Fatal(err)
	}
	var calls int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(api.EndpointKeyCreatedResponse{
			SpecVersion: api.N11, LeaseId: "ls_1", KeyId: "ek_1", ApiKey: secret, Last4: "6789",
			Status: "active", CreatedAt: now, Url: "https://ls-1.cn-gd.ep.ql.example",
			Model: "DeepSeek-V4.1-Flash", LeaseStatus: "active",
		})
	})
	h := authMW.Wrap(idemMW.Wrap(next))
	send := func() *httptest.ResponseRecorder {
		t.Helper()
		raw := []byte(`{"overlap_seconds":0}`)
		path := "/v1/leases/ls_1/endpoint/keys"
		sig := auth.SignRequest(priv, agent, "example.com", http.MethodPost, path, raw, token, now.Unix(), si04Nonce())
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-QL-Agent-Sig", sig)
		req.Header.Set("Idempotency-Key", "ag_si09:key-1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	first := send()
	if first.Code != http.StatusCreated || !strings.Contains(first.Body.String(), secret) {
		t.Fatalf("first response status=%d body=%s, want plaintext shown once", first.Code, first.Body.String())
	}
	replay := send()
	if replay.Code != http.StatusCreated || strings.Contains(replay.Body.String(), secret) ||
		!strings.Contains(replay.Body.String(), `"api_key":"[REDACTED]"`) {
		t.Fatalf("replay status=%d body=%s, want redacted api_key", replay.Code, replay.Body.String())
	}
	if calls != 1 {
		t.Fatalf("handler calls = %d, want 1 (replay must not re-execute)", calls)
	}
	idemStore.mu.Lock()
	for _, rec := range idemStore.records {
		if bytes.Contains(rec.ResponseBody, []byte(secret)) {
			idemStore.mu.Unlock()
			t.Fatalf("idempotency store persisted plaintext endpoint key: %s", rec.ResponseBody)
		}
		if bytes.Contains(rec.ResponseBody, []byte("qlk_")) {
			idemStore.mu.Unlock()
			t.Fatalf("idempotency store persisted key material: %s", rec.ResponseBody)
		}
	}
	idemStore.mu.Unlock()

	// Redaction hook is intentionally narrow: other paths and malformed bodies
	// behave safely.
	otherReq := httptest.NewRequest(http.MethodPost, "/v1/leases/ls_1/sign", strings.NewReader("{}"))
	if got := endpointkeys.RedactResponse(otherReq, http.StatusOK, []byte(`{"ok":true}`)); string(got) != `{"ok":true}` {
		t.Fatalf("redaction changed unrelated path: %s", got)
	}
	otherKeyReq := httptest.NewRequest(http.MethodPost, "/v1/other/leases/ls_1/endpoint/keys", strings.NewReader("{}"))
	if got := endpointkeys.RedactResponse(otherKeyReq, http.StatusCreated, []byte(`{"api_key":"x"}`)); string(got) != `{"api_key":"x"}` {
		t.Fatalf("redaction matched non-endpoint route: %s", got)
	}
	keyReq := httptest.NewRequest(http.MethodPost, "/v1/leases/ls_1/endpoint/keys", strings.NewReader("{}"))
	if got := endpointkeys.RedactResponse(keyReq, http.StatusCreated, []byte(`{"api_key":"`+secret+`"`)); got != nil {
		t.Fatalf("malformed show-once response was not dropped: %s", got)
	}

	// The API server must actually wire the redaction hook into idempotency.
	src, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "server.go"))
	if err != nil {
		t.Fatalf("read cmd/api/server.go: %v", err)
	}
	if !strings.Contains(string(src), "RedactResponse: endpointkeys.RedactResponse") {
		t.Fatal("cmd/api/server.go does not wire endpointkeys.RedactResponse into idempotency")
	}
}
