package security

import (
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
	"github.com/ql/compute-lease/internal/idempotency"
)

// SI-28 (v1.2 B1-04): the three flow token contract routes go through the
// same security stack as every other /v1 operation: a valid agent signature
// (SI-4, default-deny) and, for the two writes, a per-agent Idempotency-Key
// with replay and reuse protection (SI-13, hard rule 9). The routes are not
// public and not exempted; the token contract kind is pinned to the token
// contract rows (kind in flow/plan) so lease contracts are unreachable
// through these endpoints and vice versa.
func TestSec_SI28_TokenFlowRoutesSecurityStack(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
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
		path, reusePath string
		body, reuseBody []byte
		key             string
	}{
		// Create has no path parameter: the same key with a different body
		// is a reuse.
		{"/v1/token-contracts", "/v1/token-contracts",
			[]byte(`{"kind":"flow","region":"cn-gd","recipe_id":"rc-12"}`),
			[]byte(`{"kind":"flow","region":"cn-gd","recipe_id":"rc-99"}`), "si28-create-1"},
		{"/v1/token-contracts/ct_1/sign", "/v1/token-contracts/ct_2/sign",
			[]byte(`{"lessee_sig":"c2ln"}`),
			[]byte(`{"lessee_sig":"c2ln"}`), "si28-sign-1"},
	}
	for _, route := range writeRoutes {
		t.Run(route.path, func(t *testing.T) {
			// Unsigned request -> 401 INVALID_SIGNATURE, handler not reached.
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, f.requestWithSig(http.MethodPost, route.path, route.body, ""))
			if rec.Code != http.StatusUnauthorized || si04ErrCode(t, rec) != apierr.CodeInvalidSignature {
				t.Fatalf("%s without signature: status=%d body=%s, want 401 INVALID_SIGNATURE",
					route.path, rec.Code, rec.Body.String())
			}

			// Signed but missing Idempotency-Key -> 400 IDEMPOTENCY_KEY_REQUIRED.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, f.signedRequest(f.priv, f.agent, http.MethodPost, route.path, route.body, now.Unix()))
			if rec.Code != http.StatusBadRequest || si04ErrCode(t, rec) != apierr.CodeIdempotencyKeyRequired {
				t.Fatalf("%s signed without Idempotency-Key: status=%d body=%s, want 400 IDEMPOTENCY_KEY_REQUIRED",
					route.path, rec.Code, rec.Body.String())
			}

			// Signed + key passes the security stack to the handler.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, signed(http.MethodPost, route.path, route.body, route.key))
			if rec.Code != http.StatusOK {
				t.Fatalf("%s signed with key: status=%d body=%s, want 200", route.path, rec.Code, rec.Body.String())
			}
			firstBody := rec.Body.String()

			// Same key + same path + same body replays the original response.
			before := atomic.LoadInt64(&calls)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, signed(http.MethodPost, route.path, route.body, route.key))
			if rec.Code != http.StatusOK || rec.Body.String() != firstBody {
				t.Fatalf("%s replay: status=%d body=%s, want original %s", route.path, rec.Code, rec.Body.String(), firstBody)
			}
			if atomic.LoadInt64(&calls) != before {
				t.Fatalf("%s replay re-executed the handler", route.path)
			}

			// Same key + different path or body: the key is bound to
			// method+path+body, so the reuse is rejected with 409.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, signed(http.MethodPost, route.reusePath, route.reuseBody, route.key))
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
	t.Run("GET /v1/token-contracts/{id}", func(t *testing.T) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, f.requestWithSig(http.MethodGet, "/v1/token-contracts/ct_1", nil, ""))
		if rec.Code != http.StatusUnauthorized || si04ErrCode(t, rec) != apierr.CodeInvalidSignature {
			t.Fatalf("GET without signature: status=%d body=%s, want 401 INVALID_SIGNATURE",
				rec.Code, rec.Body.String())
		}
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, f.signedRequest(f.priv, f.agent, http.MethodGet, "/v1/token-contracts/ct_1", nil, now.Unix()))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET signed: status=%d body=%s, want 200", rec.Code, rec.Body.String())
		}
	})

	// Exactly one execution per route: replays and reuses added none.
	if got := atomic.LoadInt64(&calls); got != 3 {
		t.Fatalf("handler executions = %d, want 3 (two writes + one read)", got)
	}
}

// TestSec_SI28_TokenFlowSpecSecurity pins the spec-level invariants: all
// three token contract operations exist, are not public (no operation-level
// empty security override) and inherit the global bearer + agent signature
// requirement; both writes declare the required Idempotency-Key parameter.
func TestSec_SI28_TokenFlowSpecSecurity(t *testing.T) {
	swagger, err := api.GetSpec()
	if err != nil {
		t.Fatalf("api.GetSpec: %v", err)
	}
	for _, route := range []struct {
		method, path, idem string
	}{
		{http.MethodPost, "/v1/token-contracts", "Idempotency-Key"},
		{http.MethodGet, "/v1/token-contracts/{id}", ""},
		{http.MethodPost, "/v1/token-contracts/{id}/sign", "Idempotency-Key"},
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

// TestSec_SI28_TokenFlowKindPinning pins the SQL-level kind isolation: the
// token contract queries touch only kind flow/plan rows, so a lease contract
// id is invisible to /v1/token-contracts/{id} (404, no oracle) and flow rows
// are always inserted with lease_id NULL (migration 0022 XOR invariant).
func TestSec_SI28_TokenFlowKindPinning(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "tokenflow.sql"))
	if err != nil {
		t.Fatalf("read db/queries/tokenflow.sql: %v", err)
	}
	query := strings.Join(strings.Fields(string(raw)), " ")

	for _, want := range []string{
		"name: GetTokenContract ",
		"name: GetTokenContractForUpdate ",
	} {
		if !strings.Contains(query, want) {
			t.Fatalf("tokenflow.sql missing query %q", want)
		}
	}
	// Every token contract query is pinned to the token contract kinds.
	for _, fragment := range []string{
		"WHERE id = $1 AND kind IN ('flow','plan')",
	} {
		count := strings.Count(query, fragment)
		if count != 4 { // GetTokenContract + GetTokenContractForUpdate + UpdateTokenContractSigned + LockTokenContractForSession
			t.Errorf("kind filter %q appears %d times, want 4", fragment, count)
		}
	}
	// The update guard keeps re-signing fail-closed.
	if !strings.Contains(query, "AND lessee_sig IS NULL AND lessor_sig IS NULL AND ledger_seq IS NULL") {
		t.Error("UpdateTokenContractSigned must guard on absent signatures and ledger_seq")
	}
	// Inserts are flow-only with a NULL lease id, and every column is bound
	// through an explicit named arg (no mixed positional $n) so a future edit
	// cannot silently swap the body/body_hash columns.
	insert := query[strings.Index(query, "name: InsertFlowContract"):]
	if !strings.Contains(insert, "VALUES (sqlc.arg(id), NULL, 'flow', sqlc.arg(wallet_id), sqlc.arg(agent_id), sqlc.arg(region_id), sqlc.arg(body)::text::jsonb, sqlc.arg(body_hash))") {
		t.Error("InsertFlowContract must insert kind 'flow' with NULL lease_id via explicit named args")
	}
}
