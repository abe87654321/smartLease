package security

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/idempotency"
)

type si13IdemStore struct {
	mu      sync.Mutex
	records map[string]idempotency.Record
}

func newSI13IdemStore() *si13IdemStore {
	return &si13IdemStore{records: make(map[string]idempotency.Record)}
}

func (s *si13IdemStore) key(agent, key string) string { return agent + "\x00" + key }

func (s *si13IdemStore) Get(_ context.Context, agentID, key string) (idempotency.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[s.key(agentID, key)]
	if !ok {
		return idempotency.Record{}, idempotency.ErrNotFound
	}
	rec.RequestHash = append([]byte(nil), rec.RequestHash...)
	rec.ResponseBody = append([]byte(nil), rec.ResponseBody...)
	return rec, nil
}

func (s *si13IdemStore) Insert(_ context.Context, rec idempotency.Record) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.key(rec.AgentID, rec.Key)
	if _, exists := s.records[k]; exists {
		return false, nil
	}
	rec.RequestHash = append([]byte(nil), rec.RequestHash...)
	s.records[k] = rec
	return true, nil
}

func (s *si13IdemStore) Complete(_ context.Context, agentID, key string, status int, body []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.key(agentID, key)
	rec, ok := s.records[k]
	if !ok || rec.ResponseStatus != 0 {
		return false, nil
	}
	rec.ResponseStatus = status
	rec.ResponseBody = append([]byte(nil), body...)
	s.records[k] = rec
	return true, nil
}

func (s *si13IdemStore) Delete(_ context.Context, agentID, key string, createdAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.key(agentID, key)
	rec, ok := s.records[k]
	if !ok || !rec.CreatedAt.Equal(createdAt) {
		return false, nil
	}
	delete(s.records, k)
	return true, nil
}

// SI-13: idempotency keys are scoped per agent; same key + same body returns
// the original result without re-executing; same key + different body returns
// 409 IDEMPOTENCY_KEY_REUSED; all writes require Idempotency-Key.
func TestSec_SI13_IdempotencyScopedPerAgentAndBodyMismatch(t *testing.T) {
	now := time.Date(2026, 12, 17, 14, 0, 0, 0, time.UTC)
	nowFunc := func() time.Time { return now }

	pubA, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tokenStore := newSI04TokenStore()
	tokens := []struct {
		token, agent string
		pub          ed25519.PublicKey
	}{
		{"qla_si13_agent_a_token", "ag_si13_a", pubA},
		{"qla_si13_agent_b_token", "ag_si13_b", pubB},
	}
	for _, tok := range tokens {
		hash := sha256.Sum256([]byte(tok.token))
		tokenStore.tokens[hex.EncodeToString(hash[:])] = auth.TokenRecord{
			TokenHash: hash[:], AgentID: tok.agent, WalletID: "w_si13",
			Scopes: []string{"read", "lease"}, ExpiresAt: now.Add(time.Hour),
			AgentPubkey: tok.pub, AgentStatus: "active",
		}
	}
	authMW, err := auth.NewMiddleware(tokenStore, nowFunc, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	idemMW, err := idempotency.New(newSI13IdemStore(), idempotency.Config{Now: nowFunc})
	if err != nil {
		t.Fatal(err)
	}

	var calls int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt64(&calls, 1)
		p, _ := auth.PrincipalFromContext(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"spec_version": "1.1", "agent": p.AgentID, "call": n,
		})
	})
	h := authMW.Wrap(idemMW.Wrap(next))

	send := func(agent string, priv ed25519.PrivateKey, token, body, key string) *httptest.ResponseRecorder {
		t.Helper()
		raw := []byte(body)
		sig := auth.SignRequest(priv, agent, "example.com", http.MethodPost, "/v1/wallet/topup", raw, token, now.Unix(), si04Nonce())
		req := httptest.NewRequest(http.MethodPost, "/v1/wallet/topup", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-QL-Agent-Sig", sig)
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	bodyA := `{"amount":{"amount":"50.00","currency":"CNY"}}`
	bodyReordered := `{"amount":{"currency":"CNY","amount":"50.00"}}`
	bodyDifferent := `{"amount":{"amount":"99.00","currency":"CNY"}}`

	// Agent A first call executes.
	recA := send("ag_si13_a", privA, "qla_si13_agent_a_token", bodyA, "shared-key")
	if recA.Code != http.StatusOK || !strings.Contains(recA.Body.String(), `"agent":"ag_si13_a"`) {
		t.Fatalf("agent A first call = %d %s", recA.Code, recA.Body.String())
	}
	firstABody := recA.Body.String()

	// Agent B with the same key is independent and executes its own request.
	recB := send("ag_si13_b", privB, "qla_si13_agent_b_token", bodyA, "shared-key")
	if recB.Code != http.StatusOK || !strings.Contains(recB.Body.String(), `"agent":"ag_si13_b"`) {
		t.Fatalf("agent B first call = %d %s", recB.Code, recB.Body.String())
	}
	firstBBody := recB.Body.String()
	if atomic.LoadInt64(&calls) != 2 {
		t.Fatalf("handler calls after two agents = %d, want 2", atomic.LoadInt64(&calls))
	}

	// Same key + same body for agent A replays the original result.
	replayA := send("ag_si13_a", privA, "qla_si13_agent_a_token", bodyReordered, "shared-key")
	if replayA.Code != http.StatusOK || replayA.Body.String() != firstABody {
		t.Errorf("agent A replay = %d %s, want original %s", replayA.Code, replayA.Body.String(), firstABody)
	}
	replayB := send("ag_si13_b", privB, "qla_si13_agent_b_token", bodyA, "shared-key")
	if replayB.Code != http.StatusOK || replayB.Body.String() != firstBBody {
		t.Errorf("agent B replay = %d %s, want original %s", replayB.Code, replayB.Body.String(), firstBBody)
	}
	if atomic.LoadInt64(&calls) != 2 {
		t.Errorf("replay re-executed handler: calls=%d", atomic.LoadInt64(&calls))
	}

	// Same agent + same key + different body -> 409 IDEMPOTENCY_KEY_REUSED.
	conflict := send("ag_si13_a", privA, "qla_si13_agent_a_token", bodyDifferent, "shared-key")
	if conflict.Code != http.StatusConflict {
		t.Fatalf("body mismatch status = %d body=%s, want 409", conflict.Code, conflict.Body.String())
	}
	if code := si04ErrCode(t, conflict); code != apierr.CodeIdempotencyKeyReused {
		t.Errorf("body mismatch code = %s, want IDEMPOTENCY_KEY_REUSED", code)
	}
	if atomic.LoadInt64(&calls) != 2 {
		t.Errorf("mismatch executed handler: calls=%d", atomic.LoadInt64(&calls))
	}

	// Same agent + different key executes a new request.
	fresh := send("ag_si13_a", privA, "qla_si13_agent_a_token", bodyA, "fresh-key")
	if fresh.Code != http.StatusOK {
		t.Fatalf("new key status = %d body=%s", fresh.Code, fresh.Body.String())
	}
	if atomic.LoadInt64(&calls) != 3 {
		t.Errorf("new key calls = %d, want 3", atomic.LoadInt64(&calls))
	}

	// Missing Idempotency-Key on a write is rejected before the handler.
	missing := send("ag_si13_a", privA, "qla_si13_agent_a_token", bodyA, "")
	if missing.Code != http.StatusBadRequest || si04ErrCode(t, missing) != apierr.CodeIdempotencyKeyRequired {
		t.Errorf("missing key = %d %s", missing.Code, missing.Body.String())
	}
	if atomic.LoadInt64(&calls) != 3 {
		t.Errorf("missing-key request executed handler: calls=%d", atomic.LoadInt64(&calls))
	}
}
