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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/idempotency"
	"github.com/ql/compute-lease/internal/tokenflow"
)

// SI-30 (v1.2 B1-07): POST /v1/token/sessions goes through the same security
// stack as every other /v1 operation (SI-4 default-deny signatures, SI-13
// per-agent Idempotency-Key with replay and reuse protection) and is not
// public. The qls_ session key is shown once: the database stores the
// SHA-256 hash + last4 only, node desired state carries hashes only, and the
// persisted idempotency response is redacted (same pattern as endpoint keys,
// SI-9/SI-29).
func TestSec_SI30_TokenSessionRouteSecurityStack(t *testing.T) {
	now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	nowFunc := func() time.Time { return now }
	f := newSI04Fixture(t, now)
	idemMW, err := idempotency.New(newSI13IdemStore(), idempotency.Config{Now: nowFunc})
	if err != nil {
		t.Fatal(err)
	}

	var calls int64
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"spec_version": "1.1", "ok": true, "path": r.URL.Path, "agent": f.agent,
		})
	})
	h := f.mw.Wrap(idemMW.Wrap(next))
	path := "/v1/token/sessions"
	body := []byte(`{"pool_key":"qlk_cn-gd_si30_pool_key"}`)

	// Unsigned request -> 401 INVALID_SIGNATURE, handler not reached.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, f.requestWithSig(http.MethodPost, path, body, ""))
	if rec.Code != http.StatusUnauthorized || si04ErrCode(t, rec) != apierr.CodeInvalidSignature {
		t.Fatalf("POST without signature: status=%d body=%s, want 401 INVALID_SIGNATURE",
			rec.Code, rec.Body.String())
	}

	// Signed but missing Idempotency-Key -> 400 IDEMPOTENCY_KEY_REQUIRED.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, f.signedRequest(f.priv, f.agent, http.MethodPost, path, body, now.Unix()))
	if rec.Code != http.StatusBadRequest || si04ErrCode(t, rec) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("POST signed without Idempotency-Key: status=%d body=%s, want 400 IDEMPOTENCY_KEY_REQUIRED",
			rec.Code, rec.Body.String())
	}

	// Signed + key passes the security stack to the handler.
	key := "ag_si30:session-1"
	rec = httptest.NewRecorder()
	req := f.signedRequest(f.priv, f.agent, http.MethodPost, path, body, now.Unix())
	req.Header.Set("Idempotency-Key", key)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST signed with key: status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	firstBody := rec.Body.String()

	// Same key + same path + same body replays the original response.
	before := atomic.LoadInt64(&calls)
	rec = httptest.NewRecorder()
	req = f.signedRequest(f.priv, f.agent, http.MethodPost, path, body, now.Unix())
	req.Header.Set("Idempotency-Key", key)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != firstBody {
		t.Fatalf("replay: status=%d body=%s, want original %s", rec.Code, rec.Body.String(), firstBody)
	}
	if atomic.LoadInt64(&calls) != before {
		t.Fatal("replay re-executed the handler")
	}

	// Same key + different body: bound key reuse -> 409.
	rec = httptest.NewRecorder()
	req = f.signedRequest(f.priv, f.agent, http.MethodPost, path, []byte(`{"pool_key":"qlk_cn-gd_other"}`), now.Unix())
	req.Header.Set("Idempotency-Key", key)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict || si04ErrCode(t, rec) != apierr.CodeIdempotencyKeyReused {
		t.Fatalf("key reuse: status=%d body=%s, want 409 IDEMPOTENCY_KEY_REUSED",
			rec.Code, rec.Body.String())
	}
	if atomic.LoadInt64(&calls) != before {
		t.Fatal("key reuse re-executed the handler")
	}

	// Exactly one execution: replay and reuse added none.
	if got := atomic.LoadInt64(&calls); got != 1 {
		t.Fatalf("handler executions = %d, want 1", got)
	}
}

// TestSec_SI30_TokenSessionSpecSecurity pins the spec-level invariants: the
// operation exists, is not public, inherits the global bearer + agent
// signature requirement, declares the required Idempotency-Key header
// parameter, and the 201/503 responses are declared.
func TestSec_SI30_TokenSessionSpecSecurity(t *testing.T) {
	swagger, err := api.GetSpec()
	if err != nil {
		t.Fatalf("api.GetSpec: %v", err)
	}
	item := swagger.Paths.Find("/v1/token/sessions")
	if item == nil || item.Post == nil {
		t.Fatal("POST /v1/token/sessions missing from OpenAPI spec")
	}
	op := item.Post
	sec := op.Security
	if sec == nil {
		sec = &swagger.Security
	}
	if len(*sec) == 0 {
		t.Fatal("POST /v1/token/sessions has an empty security override: the route would be public")
	}
	var requiresBearer, requiresAgentSig bool
	for _, req := range *sec {
		if _, ok := req["bearerAuth"]; ok {
			requiresBearer = true
		}
		if _, ok := req["agentSignature"]; ok {
			requiresAgentSig = true
		}
	}
	if !requiresBearer || !requiresAgentSig {
		t.Fatalf("POST /v1/token/sessions must require bearerAuth + agentSignature, got %v", *sec)
	}
	found := false
	for _, p := range op.Parameters {
		if p.Value != nil && p.Value.Name == "Idempotency-Key" && p.Value.In == "header" && p.Value.Required {
			found = true
		}
	}
	if !found {
		t.Fatal("POST /v1/token/sessions must declare the required Idempotency-Key header parameter")
	}
	if op.Responses == nil || op.Responses.Value("201") == nil {
		t.Fatal("POST /v1/token/sessions must declare the 201 response")
	}
	if op.Responses.Value("503") == nil {
		t.Fatal("POST /v1/token/sessions must declare the 503 response (NO_CAPACITY)")
	}
	// The 201 response is the session schema and must not expose the
	// deployment/last4/region extras beyond the DESIGN §3.5 field set.
	resp := op.Responses.Value("201")
	if resp == nil || resp.Value == nil || resp.Value.Content == nil || resp.Value.Content["application/json"] == nil {
		t.Fatal("POST /v1/token/sessions 201 must be application/json")
	}
	schema := resp.Value.Content["application/json"].Schema.Ref
	if !strings.Contains(schema, "TokenSessionResponse") {
		t.Fatalf("201 schema = %q, want TokenSessionResponse", schema)
	}
}

// TestSec_SI30_TokenSessionShowOnceRedaction pins that the session create
// route is covered by the idempotency redaction hook: under the real auth +
// idempotency middleware the first response shows the plaintext once, the
// persisted record and the replay carry only "[REDACTED]", and cmd/api wires
// the same composed hook in production.
func TestSec_SI30_TokenSessionShowOnceRedaction(t *testing.T) {
	now := time.Date(2026, 12, 20, 14, 30, 0, 0, time.UTC)
	nowFunc := func() time.Time { return now }
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const (
		token  = "qla_si30_session_agent_token"
		agent  = "ag_si30"
		secret = "qls_cn-gd_SI30_SESSION_SHOW_ONCE_SECRET_0123456789"
	)
	tokenStore := newSI04TokenStore()
	tokenHash := sha256.Sum256([]byte(token))
	tokenStore.tokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: agent, WalletID: "w_si30",
		Scopes: []string{"read", "lease"}, ExpiresAt: now.Add(time.Hour),
		AgentPubkey: pub, AgentStatus: "active",
	}
	authMW, err := auth.NewMiddleware(tokenStore, nowFunc, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	idemStore := newSI13IdemStore()
	idemMW, err := idempotency.New(idemStore, idempotency.Config{
		Now: nowFunc,
		// The same composition cmd/api/server.go wires in production.
		RedactResponse: func(r *http.Request, status int, body []byte) []byte {
			body = endpointkeys.RedactResponse(r, status, body)
			return tokenflow.RedactSessionResponse(r, status, body)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var calls int64
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"spec_version": "1.1", "session_id": "ts_si30",
			"contract_id": "ct_si30", "node_url": "https://pd-si30.cn-gd.ep.ql.example",
			"session_key": secret, "model": "DeepSeek-V4.1-Flash",
			"session_ttl_seconds": 3600,
		})
	})
	h := authMW.Wrap(idemMW.Wrap(next))
	path := "/v1/token/sessions"
	do := func(idemKey string) *httptest.ResponseRecorder {
		t.Helper()
		sig := auth.SignRequest(priv, agent, "example.com", http.MethodPost, path, nil, token, now.Unix(), si04Nonce())
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-QL-Agent-Sig", sig)
		if idemKey != "" {
			req.Header.Set("Idempotency-Key", idemKey)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// The write route requires an Idempotency-Key (hard rule 9).
	rec := do("")
	if rec.Code != http.StatusBadRequest || si04ErrCode(t, rec) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("session create without key: status=%d body=%s, want 400 IDEMPOTENCY_KEY_REQUIRED",
			rec.Code, rec.Body.String())
	}
	// First response shows the plaintext once.
	rec = do("ag_si30:session-1")
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("first create: status=%d body=%s, want 201 with the plaintext", rec.Code, rec.Body.String())
	}
	// The replay is redacted and the handler is not re-executed.
	if calls != 1 {
		t.Fatalf("handler executions = %d, want 1", calls)
	}
	rec = do("ag_si30:session-1")
	if rec.Code != http.StatusCreated || strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("replayed response still carries the plaintext: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"[REDACTED]"`) {
		t.Fatalf("replayed response not redacted: %s", rec.Body.String())
	}
	if calls != 1 {
		t.Fatalf("replay re-executed the handler: calls = %d", calls)
	}
	// The persisted idempotency record must hold no key material at all.
	idemStore.mu.Lock()
	for _, record := range idemStore.records {
		if bytes.Contains(record.ResponseBody, []byte(secret)) {
			idemStore.mu.Unlock()
			t.Fatalf("idempotency store persisted plaintext session key: %s", record.ResponseBody)
		}
		if bytes.Contains(record.ResponseBody, []byte("qls_")) {
			idemStore.mu.Unlock()
			t.Fatalf("idempotency store persisted key material: %s", record.ResponseBody)
		}
	}
	idemStore.mu.Unlock()

	// Direct hook checks: the session path is redacted; the pool key path is
	// untouched by the session redactor (the composition handles it).
	sessionReq := httptest.NewRequest(http.MethodPost, "/v1/token/sessions", nil)
	if got := tokenflow.RedactSessionResponse(sessionReq, http.StatusCreated, []byte(`{"session_key":"`+secret+`"}`)); got == nil || strings.Contains(string(got), secret) {
		t.Fatalf("RedactSessionResponse on the session path failed: %s", got)
	}
	poolReq := httptest.NewRequest(http.MethodPost, "/v1/token-contracts/ct_x/keys", nil)
	if got := tokenflow.RedactSessionResponse(poolReq, http.StatusCreated, []byte(`{"api_key":"`+secret+`"}`)); string(got) != `{"api_key":"`+secret+`"}` {
		t.Fatalf("session redactor must not touch the pool key path: %s", got)
	}

	// The production wiring must keep composing both redactors.
	src, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "server.go"))
	if err != nil {
		t.Fatalf("read cmd/api/server.go: %v", err)
	}
	if !strings.Contains(string(src), "RedactResponse: endpointkeys.RedactResponse") {
		t.Fatal("cmd/api/server.go does not wire endpointkeys.RedactResponse into idempotency")
	}
	if !strings.Contains(string(src), "tokenflow.RedactSessionResponse") {
		t.Fatal("cmd/api/server.go does not wire tokenflow.RedactSessionResponse into idempotency")
	}
}

// TestSec_SI30_TokenSessionSQLPinning pins the storage invariants: the
// session insert stores the hash + last4 (no column can hold the plaintext),
// the session transaction re-verifies the pool key under row locks in the
// revocation path's lock order (TOCTOU, DESIGN §3.5), and the node
// desired-state query selects the hash exclusively.
func TestSec_SI30_TokenSessionSQLPinning(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", name))
		if err != nil {
			t.Fatalf("read db/queries/%s: %v", name, err)
		}
		return strings.Join(strings.Fields(string(raw)), " ")
	}

	tf := read("tokenflow.sql")
	insert := tf[strings.Index(tf, "name: InsertTokenSession"):]
	for _, fragment := range []string{
		"INSERT INTO token_sessions (",
		"id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at",
		")",
	} {
		if !strings.Contains(insert, fragment) {
			t.Errorf("InsertTokenSession missing fragment %q", fragment)
		}
	}
	// No column named session_key (the plaintext) exists in the insert.
	if strings.Contains(insert, "session_key ,") || strings.Contains(insert, "session_key)") {
		t.Error("InsertTokenSession must not contain a plaintext session_key column")
	}

	// The session transaction re-verifies the pool key under row locks in
	// the same order the revocation path takes them (the contracts row
	// before the endpoint_keys row), closing the lookup->insert TOCTOU:
	// DESIGN §3.5 forbids new sessions once the key is revoked/expired, so
	// the insert must see revocation/rotation state changes committed
	// concurrently (a live session for a revoked key was the MEDIUM review
	// finding).
	if !strings.Contains(tf, "name: LockTokenContractForSession") ||
		!strings.Contains(tf, "name: LockPoolKeyForSession") {
		t.Fatal("tokenflow.sql is missing the session lock re-verification queries")
	}
	if strings.Index(tf, "name: LockTokenContractForSession") > strings.Index(tf, "name: LockPoolKeyForSession") {
		t.Error("session lock order must be contracts before endpoint_keys (matches RevokePoolKey)")
	}
	contractLock := tf[strings.Index(tf, "name: LockTokenContractForSession"):]
	keyLock := tf[strings.Index(tf, "name: LockPoolKeyForSession"):]
	if !strings.Contains(contractLock, "FROM contracts") || !strings.Contains(contractLock, "FOR UPDATE") {
		t.Error("LockTokenContractForSession must take the contracts row FOR UPDATE")
	}
	if !strings.Contains(keyLock, "FROM endpoint_keys") || !strings.Contains(keyLock, "FOR UPDATE") {
		t.Error("LockPoolKeyForSession must take the endpoint_keys row FOR UPDATE")
	}
	for _, fragment := range []string{
		"scope_kind IN ('flow','plan')",
		"revoked_at IS NULL",
		"expires_at IS NULL OR expires_at >",
	} {
		if !strings.Contains(keyLock, fragment) {
			t.Errorf("LockPoolKeyForSession missing predicate %q", fragment)
		}
	}

	// The desired-state binding query selects the hash exclusively.
	nodesSQL := read("nodes.sql")
	desired := nodesSQL[strings.Index(nodesSQL, "name: ListActiveTokenSessionsForDeployment"):]
	if !strings.Contains(desired, "SELECT id, contract_id, deployment_id, session_key_hash, expires_at") {
		t.Error("ListActiveTokenSessionsForDeployment must select the session key hash exclusively")
	}
	if strings.Contains(desired, "last4") {
		t.Error("ListActiveTokenSessionsForDeployment must not select last4 into desired state")
	}
}
