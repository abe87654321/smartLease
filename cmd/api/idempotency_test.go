package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/idempotency"
)

func (f *fakeAuthStore) idemKey(agentID, key string) string { return agentID + "\x00" + key }

func (f *fakeAuthStore) Get(_ context.Context, agentID, key string) (idempotency.Record, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.idem[f.idemKey(agentID, key)]
	if !ok {
		return idempotency.Record{}, idempotency.ErrNotFound
	}
	rec.RequestHash = append([]byte(nil), rec.RequestHash...)
	rec.ResponseBody = append([]byte(nil), rec.ResponseBody...)
	return rec, nil
}

func (f *fakeAuthStore) Insert(_ context.Context, rec idempotency.Record) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := f.idemKey(rec.AgentID, rec.Key)
	if _, exists := f.idem[k]; exists {
		return false, nil
	}
	rec.RequestHash = append([]byte(nil), rec.RequestHash...)
	f.idem[k] = rec
	return true, nil
}

func (f *fakeAuthStore) Complete(_ context.Context, agentID, key string, status int, body []byte) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := f.idemKey(agentID, key)
	rec, ok := f.idem[k]
	if !ok || rec.ResponseStatus != 0 {
		return false, nil
	}
	rec.ResponseStatus = status
	rec.ResponseBody = append([]byte(nil), body...)
	f.idem[k] = rec
	return true, nil
}

func (f *fakeAuthStore) Delete(_ context.Context, agentID, key string, createdAt time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := f.idemKey(agentID, key)
	rec, ok := f.idem[k]
	if !ok || !rec.CreatedAt.Equal(createdAt) {
		return false, nil
	}
	delete(f.idem, k)
	return true, nil
}

func TestWalletTopupIdempotencyThroughHandler(t *testing.T) {
	env := newWalletTestEnv(t, true)
	body := func(amount string) []byte {
		raw, _ := json.Marshal(map[string]any{"amount": map[string]string{"amount": amount, "currency": "CNY"}})
		return raw
	}

	// First call executes and credits 50.
	status, firstBody := env.do(t, http.MethodPost, "/v1/wallet/topup", body("50.00"), map[string]string{"Idempotency-Key": "topup-key-1"})
	if status != http.StatusOK {
		t.Fatalf("first topup status = %d body=%s", status, firstBody)
	}

	// Same agent + key + same body (different JSON key order) replays the exact
	// stored response without crediting again.
	reordered := []byte(`{"amount":{"currency":"CNY","amount":"50.00"}}`)
	status, replayBody := env.do(t, http.MethodPost, "/v1/wallet/topup", reordered, map[string]string{"Idempotency-Key": "topup-key-1"})
	if status != http.StatusOK {
		t.Fatalf("replay topup status = %d body=%s", status, replayBody)
	}
	if string(replayBody) != string(firstBody) {
		t.Errorf("replay body = %s, want original %s", replayBody, firstBody)
	}
	env.store.mu.Lock()
	callsAfterReplay := env.store.topupCalls
	balanceAfterReplay := env.store.wallet.Balance
	env.store.mu.Unlock()
	if callsAfterReplay != 1 || balanceAfterReplay != "150.00" {
		t.Errorf("replay re-credited: calls=%d balance=%s", callsAfterReplay, balanceAfterReplay)
	}

	// Same agent + key + different body -> 409 IDEMPOTENCY_KEY_REUSED.
	status, conflictBody := env.do(t, http.MethodPost, "/v1/wallet/topup", body("25.00"), map[string]string{"Idempotency-Key": "topup-key-1"})
	if status != http.StatusConflict {
		t.Fatalf("body mismatch status = %d body=%s, want 409", status, conflictBody)
	}
	envErr := decodeQuoteError(t, conflictBody)
	if envErr.Error.Code != "IDEMPOTENCY_KEY_REUSED" || envErr.Error.HTTP != 409 {
		t.Errorf("body mismatch error = %+v", envErr)
	}
	env.store.mu.Lock()
	if env.store.topupCalls != 1 || env.store.wallet.Balance != "150.00" {
		t.Errorf("mismatch re-credited: calls=%d balance=%s", env.store.topupCalls, env.store.wallet.Balance)
	}
	env.store.mu.Unlock()

	// Same agent + new key + same body executes again.
	status, newKeyBody := env.do(t, http.MethodPost, "/v1/wallet/topup", body("50.00"), map[string]string{"Idempotency-Key": "topup-key-2"})
	if status != http.StatusOK {
		t.Fatalf("new key topup status = %d body=%s", status, newKeyBody)
	}
	var w api.Wallet
	if err := json.Unmarshal(newKeyBody, &w); err != nil || w.Balance.Amount != "200.00" {
		t.Errorf("new key wallet = %+v err=%v", w, err)
	}

	// A different agent using the same key is independent (per-agent scope).
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const token2 = "qla_wallet2_access_token_value"
	hash2 := sha256.Sum256([]byte(token2))
	env.store.mu.Lock()
	env.store.accessTokens[hex.EncodeToString(hash2[:])] = auth.TokenRecord{
		TokenHash: hash2[:], AgentID: "ag_wallet2", WalletID: "w_1",
		Scopes: []string{"read", "lease"}, ExpiresAt: env.now.Add(time.Hour), AgentPubkey: pub2, AgentStatus: "active",
	}
	env.store.mu.Unlock()
	env.priv, env.token, env.agent = priv2, token2, "ag_wallet2"
	status, otherAgentBody := env.do(t, http.MethodPost, "/v1/wallet/topup", body("10.00"), map[string]string{"Idempotency-Key": "topup-key-1"})
	if status != http.StatusOK {
		t.Fatalf("second agent same key status = %d body=%s", status, otherAgentBody)
	}
	w = api.Wallet{}
	if err := json.Unmarshal(otherAgentBody, &w); err != nil || w.Balance.Amount != "210.00" {
		t.Errorf("second agent wallet = %+v err=%v", w, err)
	}
	env.store.mu.Lock()
	defer env.store.mu.Unlock()
	if env.store.topupCalls != 3 {
		t.Errorf("topup calls = %d, want 3", env.store.topupCalls)
	}
	if last := env.store.topupParams[len(env.store.topupParams)-1]; last.AgentID != "ag_wallet2" {
		t.Errorf("second agent topup params agent = %q", last.AgentID)
	}
}
