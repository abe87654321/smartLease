package security

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/idempotency"
)

// SI-26 (v1.2 B0-06): the two new lease write routes POST /v1/leases/{id}/suspend
// and POST /v1/leases/{id}/resume go through the same security stack as every
// other /v1 write: a valid agent signature (SI-4) and a per-agent
// Idempotency-Key with replay and reuse protection (SI-13, hard rule 9).
// Cross-tenant isolation — a foreign agent cannot suspend or resume a lease it
// does not own (404, no existence oracle) — is pinned at the service level by
// TestInt_B006SuspendResumeCancel and at the HTTP mapping level by the cmd/api
// lease tests (ErrLeaseNotFound -> 404).
func TestSec_SI26_SuspendResumeRoutesSecurityStack(t *testing.T) {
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

	signedWithKey := func(path, key string) *http.Request {
		t.Helper()
		req := f.signedRequest(f.priv, f.agent, http.MethodPost, path, nil, now.Unix())
		req.Header.Set("Idempotency-Key", key)
		return req
	}

	for _, route := range []struct {
		path, otherPath, key string
	}{
		{"/v1/leases/ls_1/suspend", "/v1/leases/ls_2/suspend", "si26-suspend-1"},
		{"/v1/leases/ls_1/resume", "/v1/leases/ls_2/resume", "si26-resume-1"},
	} {
		t.Run(route.path, func(t *testing.T) {
			// Unsigned request -> 401 INVALID_SIGNATURE, handler not reached.
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, f.requestWithSig(http.MethodPost, route.path, nil, ""))
			if rec.Code != http.StatusUnauthorized || si04ErrCode(t, rec) != apierr.CodeInvalidSignature {
				t.Fatalf("%s without signature: status=%d body=%s, want 401 INVALID_SIGNATURE",
					route.path, rec.Code, rec.Body.String())
			}

			// Signed but missing Idempotency-Key -> 400 IDEMPOTENCY_KEY_REQUIRED.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, f.signedRequest(f.priv, f.agent, http.MethodPost, route.path, nil, now.Unix()))
			if rec.Code != http.StatusBadRequest || si04ErrCode(t, rec) != apierr.CodeIdempotencyKeyRequired {
				t.Fatalf("%s signed without Idempotency-Key: status=%d body=%s, want 400 IDEMPOTENCY_KEY_REQUIRED",
					route.path, rec.Code, rec.Body.String())
			}

			// Signed + key passes the security stack to the handler.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, signedWithKey(route.path, route.key))
			if rec.Code != http.StatusOK {
				t.Fatalf("%s signed with key: status=%d body=%s, want 200", route.path, rec.Code, rec.Body.String())
			}
			firstBody := rec.Body.String()

			// Same key + same path replays the original response, no re-execution.
			before := atomic.LoadInt64(&calls)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, signedWithKey(route.path, route.key))
			if rec.Code != http.StatusOK || rec.Body.String() != firstBody {
				t.Fatalf("%s replay: status=%d body=%s, want original %s", route.path, rec.Code, rec.Body.String(), firstBody)
			}
			if atomic.LoadInt64(&calls) != before {
				t.Fatalf("%s replay re-executed the handler", route.path)
			}

			// Same key + different lease id: the key is bound to method+path+body,
			// so the reuse is rejected with 409 IDEMPOTENCY_KEY_REUSED.
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, signedWithKey(route.otherPath, route.key))
			if rec.Code != http.StatusConflict || si04ErrCode(t, rec) != apierr.CodeIdempotencyKeyReused {
				t.Fatalf("%s key reused on %s: status=%d body=%s, want 409 IDEMPOTENCY_KEY_REUSED",
					route.path, route.otherPath, rec.Code, rec.Body.String())
			}
			if atomic.LoadInt64(&calls) != before {
				t.Fatalf("%s key reuse re-executed the handler", route.path)
			}
		})
	}

	// Exactly one execution per route: the replay and the reuse added none.
	if got := atomic.LoadInt64(&calls); got != 2 {
		t.Fatalf("handler executions = %d, want 2 (one per route)", got)
	}
}
