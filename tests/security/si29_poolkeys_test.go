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

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/idempotency"
)

// SI-29 (v1.2 B1-05): the three contract-scoped pool key routes go through
// the same security stack as every other /v1 operation (SI-4 default-deny
// signatures, SI-13 per-agent Idempotency-Key with replay and reuse
// protection). Pool keys are scope-pinned in SQL to flow/plan rows bound by
// contract_id, the plaintext is shown once and redacted from persisted
// idempotency responses (SI-9 style), and the session cascade revokes
// unexpired token sessions in the same transaction.
func TestSec_SI29_PoolKeyRoutesSecurityStack(t *testing.T) {
	now := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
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

	signed := func(method, path string, body []byte, key string) *http.Request {
		t.Helper()
		req := f.signedRequest(f.priv, f.agent, method, path, body, now.Unix())
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		return req
	}

	writeRoutes := []struct {
		method, path, reusePath string
		body, reuseBody         []byte
		key                     string
	}{
		{http.MethodPost, "/v1/token-contracts/ct_1/keys", "/v1/token-contracts/ct_1/keys",
			[]byte(`{"overlap_seconds":900}`), []byte(`{"overlap_seconds":1800}`), "si29-create-1"},
		{http.MethodDelete, "/v1/token-contracts/ct_1/keys/ek_1", "/v1/token-contracts/ct_1/keys/ek_2",
			nil, nil, "si29-revoke-1"},
	}
	for _, route := range writeRoutes {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			// Unsigned request -> 401 INVALID_SIGNATURE, handler not reached.
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, f.requestWithSig(route.method, route.path, route.body, ""))
			if rec.Code != http.StatusUnauthorized || si04ErrCode(t, rec) != apierr.CodeInvalidSignature {
				t.Fatalf("%s without signature: status=%d body=%s, want 401 INVALID_SIGNATURE",
					route.path, rec.Code, rec.Body.String())
			}

			// Signed but missing Idempotency-Key -> 400 IDEMPOTENCY_KEY_REQUIRED.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, f.signedRequest(f.priv, f.agent, route.method, route.path, route.body, now.Unix()))
			if rec.Code != http.StatusBadRequest || si04ErrCode(t, rec) != apierr.CodeIdempotencyKeyRequired {
				t.Fatalf("%s signed without Idempotency-Key: status=%d body=%s, want 400 IDEMPOTENCY_KEY_REQUIRED",
					route.path, rec.Code, rec.Body.String())
			}

			// Signed + key passes the security stack to the handler.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, signed(route.method, route.path, route.body, route.key))
			if rec.Code != http.StatusOK {
				t.Fatalf("%s signed with key: status=%d body=%s, want 200", route.path, rec.Code, rec.Body.String())
			}
			firstBody := rec.Body.String()

			// Same key + same path + same body replays the original response.
			before := atomic.LoadInt64(&calls)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, signed(route.method, route.path, route.body, route.key))
			if rec.Code != http.StatusOK || rec.Body.String() != firstBody {
				t.Fatalf("%s replay: status=%d body=%s, want original %s", route.path, rec.Code, rec.Body.String(), firstBody)
			}
			if atomic.LoadInt64(&calls) != before {
				t.Fatalf("%s replay re-executed the handler", route.path)
			}

			// Same key + different path or body: bound key reuse -> 409.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, signed(route.method, route.reusePath, route.reuseBody, route.key))
			if rec.Code != http.StatusConflict || si04ErrCode(t, rec) != apierr.CodeIdempotencyKeyReused {
				t.Fatalf("%s key reused on %s: status=%d body=%s, want 409 IDEMPOTENCY_KEY_REUSED",
					route.path, route.reusePath, rec.Code, rec.Body.String())
			}
			if atomic.LoadInt64(&calls) != before {
				t.Fatalf("%s key reuse re-executed the handler", route.path)
			}
		})
	}

	// The read route requires a valid signature but no Idempotency-Key.
	t.Run("GET /v1/token-contracts/{id}/keys", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, f.requestWithSig(http.MethodGet, "/v1/token-contracts/ct_1/keys", nil, ""))
		if rec.Code != http.StatusUnauthorized || si04ErrCode(t, rec) != apierr.CodeInvalidSignature {
			t.Fatalf("GET without signature: status=%d body=%s, want 401 INVALID_SIGNATURE",
				rec.Code, rec.Body.String())
		}
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, f.signedRequest(f.priv, f.agent, http.MethodGet, "/v1/token-contracts/ct_1/keys", nil, now.Unix()))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET signed: status=%d body=%s, want 200", rec.Code, rec.Body.String())
		}
	})

	// Exactly one execution per route: replays and reuses added none.
	if got := atomic.LoadInt64(&calls); got != 3 {
		t.Fatalf("handler executions = %d, want 3 (two writes + one read)", got)
	}
}

// TestSec_SI29_PoolKeySpecSecurity pins the spec-level invariants: all three
// pool key operations exist, are not public, inherit the global bearer +
// agent signature requirement, and the two writes declare the required
// Idempotency-Key header parameter.
func TestSec_SI29_PoolKeySpecSecurity(t *testing.T) {
	swagger, err := api.GetSpec()
	if err != nil {
		t.Fatalf("api.GetSpec: %v", err)
	}
	for _, route := range []struct {
		method, path, idem string
	}{
		{http.MethodPost, "/v1/token-contracts/{id}/keys", "Idempotency-Key"},
		{http.MethodGet, "/v1/token-contracts/{id}/keys", ""},
		{http.MethodDelete, "/v1/token-contracts/{id}/keys/{key_id}", "Idempotency-Key"},
	} {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			item := swagger.Paths.Find(route.path)
			if item == nil {
				t.Fatalf("path %s missing from OpenAPI spec", route.path)
			}
			var op *openapi3.Operation
			switch route.method {
			case http.MethodPost:
				op = item.Post
			case http.MethodGet:
				op = item.Get
			case http.MethodDelete:
				op = item.Delete
			}
			if op == nil {
				t.Fatalf("%s operation missing on %s", route.method, route.path)
			}
			sec := op.Security
			if sec == nil {
				sec = &swagger.Security
			}
			if len(*sec) == 0 {
				t.Fatalf("%s %s has an empty security override: the route would be public", route.method, route.path)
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
				t.Fatalf("%s %s must require bearerAuth + agentSignature, got %v", route.method, route.path, *sec)
			}
			if route.idem != "" {
				found := false
				for _, p := range op.Parameters {
					if p.Value != nil && p.Value.Name == route.idem && p.Value.In == "header" && p.Value.Required {
						found = true
					}
				}
				if !found {
					t.Fatalf("%s %s must declare the required %s header parameter", route.method, route.path, route.idem)
				}
			}
		})
	}
}

// TestSec_SI29_PoolKeyShowOnceRedaction pins that the pool key create route
// is covered by the idempotency redaction hook: under the real auth +
// idempotency middleware the first response shows the plaintext once, the
// persisted record and the replay carry only "[REDACTED]", and cmd/api wires
// the same hook in production.
func TestSec_SI29_PoolKeyShowOnceRedaction(t *testing.T) {
	now := time.Date(2026, 12, 20, 13, 30, 0, 0, time.UTC)
	nowFunc := func() time.Time { return now }
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const (
		token  = "qla_si29_poolkey_agent_token"
		agent  = "ag_si29"
		secret = "qlk_cn-gd_SI29_POOLKEY_SHOW_ONCE_SECRET_0123456789"
	)
	tokenStore := newSI04TokenStore()
	tokenHash := sha256.Sum256([]byte(token))
	tokenStore.tokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: agent, WalletID: "w_si29",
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
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"spec_version": "1.1", "key_id": "ek_si29", "api_key": secret,
			"last4": secret[len(secret)-4:], "scope_kind": "flow",
		})
	})
	h := authMW.Wrap(idemMW.Wrap(next))
	path := "/v1/token-contracts/ct_si29/keys"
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
		t.Fatalf("pool key create without key: status=%d body=%s, want 400 IDEMPOTENCY_KEY_REQUIRED",
			rec.Code, rec.Body.String())
	}
	// First response shows the plaintext once.
	rec = do("ag_si29:key-1")
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("first create: status=%d body=%s, want 201 with the plaintext", rec.Code, rec.Body.String())
	}
	// The replay is redacted and the handler is not re-executed.
	if calls != 1 {
		t.Fatalf("handler executions = %d, want 1", calls)
	}
	rec = do("ag_si29:key-1")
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
			t.Fatalf("idempotency store persisted plaintext pool key: %s", record.ResponseBody)
		}
		if bytes.Contains(record.ResponseBody, []byte("qlk_")) {
			idemStore.mu.Unlock()
			t.Fatalf("idempotency store persisted key material: %s", record.ResponseBody)
		}
	}
	idemStore.mu.Unlock()

	// Direct hook checks: the pool create path is redacted, the list path and
	// the lease create path behave exactly as before.
	poolReq := httptest.NewRequest(http.MethodPost, "/v1/token-contracts/ct_x/keys", nil)
	if got := endpointkeys.RedactResponse(poolReq, http.StatusCreated, []byte(`{"api_key":"`+secret+`"}`)); got == nil || strings.Contains(string(got), secret) {
		t.Fatalf("RedactResponse on pool key create path failed: %s", got)
	}
	listReq := httptest.NewRequest(http.MethodGet, "/v1/token-contracts/ct_x/keys", nil)
	if got := endpointkeys.RedactResponse(listReq, http.StatusOK, []byte(`{"keys":[]}`)); string(got) != `{"keys":[]}` {
		t.Fatalf("RedactResponse must not touch the list path: %s", got)
	}
	leaseReq := httptest.NewRequest(http.MethodPost, "/v1/leases/ls_x/endpoint/keys", nil)
	if got := endpointkeys.RedactResponse(leaseReq, http.StatusCreated, []byte(`{"api_key":"`+secret+`"}`)); got == nil || strings.Contains(string(got), secret) {
		t.Fatalf("RedactResponse regression on the lease create path: %s", got)
	}

	// The production wiring must keep composing this hook.
	src, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "server.go"))
	if err != nil {
		t.Fatalf("read cmd/api/server.go: %v", err)
	}
	if !strings.Contains(string(src), "RedactResponse: endpointkeys.RedactResponse") {
		t.Fatal("cmd/api/server.go does not wire endpointkeys.RedactResponse into idempotency")
	}
}

// TestSec_SI29_PoolKeyScopePinning pins the SQL-level scope isolation: pool
// key queries touch only flow/plan rows bound by contract_id, the insert
// scope is a parameter pinned to the contract's kind by the caller with a
// NULL lease_id, lease key queries stay lease-scoped, and the session
// cascade only revokes non-revoked, unexpired sessions.
func TestSec_SI29_PoolKeyScopePinning(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", name))
		if err != nil {
			t.Fatalf("read db/queries/%s: %v", name, err)
		}
		return strings.Join(strings.Fields(string(raw)), " ")
	}
	pool := read("poolkeys.sql")
	lease := read("endpointkeys.sql")

	// The pool key insert takes the scope as a parameter (the Go caller pins
	// it to the locked contract's kind, 'flow' or 'plan', B2-04) and an
	// explicit NULL lease_id so the 0022 ownership CHECK cannot be bypassed.
	insert := pool[strings.Index(pool, "name: InsertPoolKey"):]
	if i := strings.Index(insert, "name: "); i > 0 {
		insert = insert[:i]
	}
	stmtStart := strings.Index(insert, "INSERT INTO")
	if stmtStart < 0 {
		t.Fatal("InsertPoolKey statement not found")
	}
	stmt := insert[stmtStart:]
	if j := strings.Index(stmt, ";"); j >= 0 {
		stmt = stmt[:j+1]
	}
	if !strings.Contains(stmt, "VALUES ($1, NULL, $2, $3, $4, $5, $6, $7, $8)") {
		t.Error("InsertPoolKey must insert the scope as a parameter with NULL lease_id and the given contract_id")
	}
	for _, lit := range []string{"'flow'", "'plan'"} {
		if strings.Contains(stmt, lit) {
			t.Errorf("InsertPoolKey scope must never be a SQL literal (found %s)", lit)
		}
	}
	// Every pool key read/update is pinned to the pool scopes + contract_id.
	for _, fragment := range []string{
		"scope_kind IN ('flow','plan')",
	} {
		count := strings.Count(pool, fragment)
		// ListPoolKeysForContract, GetPoolKeyForContractForUpdate,
		// ExpireOtherPoolKeys, RevokePoolKey, GetActivePoolKeyByHash,
		// RevokePlanPoolKeys (B2-06 plan expiry, pinned by SI-33).
		if count != 6 {
			t.Errorf("pool scope filter %q appears %d times, want 6", fragment, count)
		}
	}
	for _, fragment := range []string{
		"name: ListPoolKeysForContract",
		"name: GetPoolKeyForContractForUpdate",
		"name: ExpireOtherPoolKeys",
		"name: RevokePoolKey",
		"name: GetActivePoolKeyByHash",
		"name: RevokeTokenSessionsByPoolKey",
	} {
		if !strings.Contains(pool, fragment) {
			t.Errorf("poolkeys.sql missing query %q", fragment)
		}
	}
	// The active-by-hash lookup is fail-closed: not revoked, not expired,
	// and the joined contract must be a signed flow/plan contract.
	lookup := pool[strings.Index(pool, "name: GetActivePoolKeyByHash"):]
	for _, fragment := range []string{
		"ek.key_hash = $1",
		"ek.revoked_at IS NULL",
		"(ek.expires_at IS NULL OR ek.expires_at > $2::timestamptz)",
		"c.kind IN ('flow','plan')",
		"c.lessee_sig IS NOT NULL",
		"c.lessor_sig IS NOT NULL",
		"c.ledger_seq IS NOT NULL",
	} {
		if !strings.Contains(lookup, fragment) {
			t.Errorf("GetActivePoolKeyByHash missing guard %q", fragment)
		}
	}
	// The session cascade (B1-01) runs against the pool key and only marks
	// non-revoked, unexpired sessions.
	cascade := pool[strings.Index(pool, "name: RevokeTokenSessionsByPoolKey"):]
	for _, fragment := range []string{
		"UPDATE token_sessions",
		"SET revoked_at = $2::timestamptz",
		"WHERE pool_key_id = $1",
		"revoked_at IS NULL",
		"expires_at > $2::timestamptz",
		"RETURNING id",
	} {
		if !strings.Contains(cascade, fragment) {
			t.Errorf("RevokeTokenSessionsByPoolKey missing fragment %q", fragment)
		}
	}
	// Lease key queries stay lease-scoped: they must not match by contract_id
	// (pool keys have lease_id NULL and stay invisible to them).
	if strings.Contains(lease, "contract_id") {
		t.Error("lease endpoint key queries must not reference contract_id")
	}
	for _, fragment := range []string{
		"WHERE lease_id = $1",
		"WHERE lease_id = $1 AND id = $2",
	} {
		if !strings.Contains(lease, fragment) {
			t.Errorf("lease endpoint key queries missing lease scoping %q", fragment)
		}
	}
}
