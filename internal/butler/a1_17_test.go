package butler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
)

const a117TestToken = "qla_a117_cli_access_token"

type a117Request struct {
	method    string
	path      string
	rawQuery  string
	body      []byte
	authorize string
	idem      string
}

type fakeA117API struct {
	t       *testing.T
	clock   *fakeClock
	mu      sync.Mutex
	pub     ed25519.PublicKey
	server  *httptest.Server
	reqs    []a117Request
	deployP int
}

func newFakeA117API(t *testing.T, clock *fakeClock) *fakeA117API {
	t.Helper()
	f := &fakeA117API{t: t, clock: clock}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/wallet", f.handleWallet)
	mux.HandleFunc("GET /v1/catalog/machines", f.handleCatalogMachines)
	mux.HandleFunc("GET /v1/catalog/recipes", f.handleCatalogRecipes)
	mux.HandleFunc("POST /v1/quotes/lease", f.handleQuoteLease)
	mux.HandleFunc("POST /v1/leases", f.handleCreateLease)
	mux.HandleFunc("POST /v1/leases/{id}/sign", f.handleSignLease)
	mux.HandleFunc("GET /v1/leases", f.handleListLeases)
	mux.HandleFunc("GET /v1/leases/{id}", f.handleGetLease)
	mux.HandleFunc("GET /v1/leases/{id}/contract", f.handleGetContract)
	mux.HandleFunc("POST /v1/leases/{id}/renew", f.handleRenewLease)
	mux.HandleFunc("POST /v1/leases/{id}/cancel", f.handleCancelLease)
	mux.HandleFunc("POST /v1/leases/{id}/migrate", f.handleMigrateLease)
	mux.HandleFunc("POST /v1/leases/{id}/deploy", f.handleTriggerDeploy)
	mux.HandleFunc("GET /v1/leases/{id}/deploy", f.handleDeployStatus)
	mux.HandleFunc("GET /v1/leases/{id}/endpoint", f.handleGetEndpoint)
	mux.HandleFunc("POST /v1/leases/{id}/endpoint/keys", f.handleCreateEndpointKey)
	mux.HandleFunc("DELETE /v1/leases/{id}/endpoint/keys/{key_id}", f.handleRevokeEndpointKey)
	mux.HandleFunc("GET /v1/policy", f.handleGetPolicy)
	mux.HandleFunc("POST /v1/policy/proposals", f.handleProposePolicy)
	f.server = httptest.NewServer(mux)
	return f
}

func (f *fakeA117API) Close()      { f.server.Close() }
func (f *fakeA117API) URL() string { return f.server.URL }

func (f *fakeA117API) take() []a117Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]a117Request(nil), f.reqs...)
	f.reqs = nil
	return out
}

func (f *fakeA117API) verify(w http.ResponseWriter, r *http.Request, body []byte) bool {
	f.mu.Lock()
	pub := f.pub
	f.mu.Unlock()
	if _, err := auth.VerifyRequestSignature(pub, r.Host, r.Method, r.URL.RequestURI(), body, a117TestToken, r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, err)
		return false
	}
	f.mu.Lock()
	f.reqs = append(f.reqs, a117Request{
		method: r.Method, path: r.URL.Path, rawQuery: r.URL.RawQuery,
		body: append([]byte(nil), body...), authorize: r.Header.Get("Authorization"),
		idem: r.Header.Get("Idempotency-Key"),
	})
	f.mu.Unlock()
	return true
}

func (f *fakeA117API) handleCatalogMachines(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.reqs = append(f.reqs, a117Request{method: r.Method, path: r.URL.Path, rawQuery: r.URL.RawQuery})
	f.mu.Unlock()
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1",
		"machines": []map[string]any{
			{"node_class": "dgx-spark-128g", "region": "cn-gd", "location_class": "same_city", "node_trust": "platform", "memory_gb": 128, "free_count": 28},
			{"node_class": "l40s-48g", "region": "cn-gd", "location_class": "same_city", "node_trust": "platform", "memory_gb": 48, "free_count": 4},
		},
	})
}

func (f *fakeA117API) handleCatalogRecipes(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.reqs = append(f.reqs, a117Request{method: r.Method, path: r.URL.Path, rawQuery: r.URL.RawQuery})
	f.mu.Unlock()
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1",
		"recipes": []map[string]any{{
			"recipe_id": "rc-12", "model": "DeepSeek-V4.1-Flash", "quant": "fp8", "engine": "vllm",
			"ctx_in": 300000, "ctx_out": 32768, "mem_required_gb": 110,
		}},
	})
}

func (f *fakeA117API) handleQuoteLease(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	var req struct {
		Region     string `json:"region"`
		NodeClass  string `json:"node_class"`
		RecipeId   string `json:"recipe_id"`
		PeriodDays int    `json:"period_days"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "bad body", nil)
		return
	}
	if req.NodeClass == "l40s-48g" {
		writeFakeQuoteError(w, http.StatusUnprocessableEntity, apierr.CodeWorkloadDoesNotFit,
			"recipe rc-12 does not fit l40s-48g", []string{"use node class dgx-spark-128g (128 GB)"})
		return
	}
	required, available := float32(110), float32(128)
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1", "region": req.Region, "currency": "CNY",
		"node_class": req.NodeClass, "recipe_id": req.RecipeId, "period_days": req.PeriodDays,
		"list_rate_per_day": map[string]any{"amount": "69.00", "currency": "CNY"},
		"prepay_hold":       map[string]any{"amount": "69.00", "currency": "CNY"},
		"tou_schedule_ref":  "tou-cn-gd-2026", "usage_price_ref": "usage-cn-gd-dsv41f-2026-12",
		"fit":        map[string]any{"fits": true, "required_memory_gb": required, "available_memory_gb": available},
		"benchmark":  map[string]any{"benchmark_id": "bm-2026-12-dgxspark-dsv41f-fp8", "decode_tok_s": 52, "ttft_ms": 1500},
		"free_count": 28,
	})
}

func (f *fakeA117API) handleWallet(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	writeTestJSON(w, http.StatusOK, api.Wallet{
		SpecVersion: api.N11, Id: "w_1", Region: "cn-gd", Currency: "CNY",
		Balance:   api.Money{Amount: "500.00", Currency: "CNY"},
		Held:      api.Money{Amount: "0.00", Currency: "CNY"},
		Available: api.Money{Amount: "500.00", Currency: "CNY"},
	})
}

func a117LeaseJSON(id, state string) map[string]any {
	return map[string]any{
		"spec_version":  "1.1",
		"lease_id":      id,
		"state":         state,
		"contract_hash": "sha256:" + strings.Repeat("ab", 32),
		"contract": map[string]any{
			"contract_id":   "ct_" + id,
			"spec_version":  "lease-contract/1.1",
			"region":        "cn-gd",
			"currency":      "CNY",
			"parties":       map[string]any{"lessee": map[string]any{"wallet": "w_1"}, "lessor": map[string]any{"node_class": "dgx-spark-128g"}},
			"authorization": map[string]any{"policy_id": "pol_1", "policy_version": 1},
			"node":          map[string]any{"location_class": "same_city", "node_trust": "platform"},
			"workload":      map[string]any{"model": "DeepSeek-V4.1-Flash", "recipe_id": "rc-12", "quant": "fp8", "engine": "vllm", "ctx_in": 300000, "ctx_out": 32768},
			"term":          map[string]any{"period_days": 1, "term_start": "2026-12-18T00:00:00+08:00", "period_end": "2026-12-19T00:00:00+08:00"},
			"pricing":       map[string]any{"prepay_hold": 69.0, "rental": map[string]any{"rate_per_day_list": 69.0}},
			"sla":           map[string]any{"uptime_target": 0.99},
			"data_terms":    map[string]any{"data_class_allowed": []string{"public", "internal"}},
			"termination":   map[string]any{"by_lessee": "anytime"},
		},
	}
}

func (f *fakeA117API) handleCreateLease(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	var req map[string]any
	if err := json.Unmarshal(body, &req); err != nil {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "bad body", nil)
		return
	}
	if req["node_class"] == "over-cap" {
		writeTestJSON(w, http.StatusAccepted, map[string]any{
			"spec_version": "1.1", "status": "pending_confirmation", "reason_code": "OVER_PER_LEASE_CAP",
			"note":            map[string]any{"untrusted": false, "text": "over cap"},
			"confirmation_id": "cf_1", "qr": "data:image/png;base64,AAAA",
			"verification_uri": "https://app.ql.example/confirm/cf_1",
			"deadline":         f.clock.Now().Add(15 * time.Minute).Format(time.RFC3339),
			"retry_with":       "GET /v1/confirmations/cf_1",
		})
		return
	}
	writeTestJSON(w, http.StatusCreated, a117LeaseJSON("ls_1", "draft"))
}

func (f *fakeA117API) handleSignLease(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	var req struct {
		LesseeSig string `json:"lessee_sig"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.LesseeSig == "" {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "lessee_sig required", nil)
		return
	}
	rawSig, err := base64.RawURLEncoding.DecodeString(req.LesseeSig)
	if err != nil {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "bad sig encoding", nil)
		return
	}
	hash := make([]byte, 32)
	for i := range hash {
		hash[i] = 0xab
	}
	f.mu.Lock()
	pub := f.pub
	f.mu.Unlock()
	if !ed25519.Verify(pub, hash, rawSig) {
		writeFakeQuoteError(w, http.StatusUnprocessableEntity, apierr.CodeContractSignatureInvalid, "bad signature", nil)
		return
	}
	resp := a117LeaseJSON("ls_1", "signed")
	resp["hold_id"] = "hd_1"
	resp["ledger_seq"] = 7
	writeTestJSON(w, http.StatusOK, resp)
}

func (f *fakeA117API) handleListLeases(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1",
		"leases": []map[string]any{{
			"lease_id": "ls_1", "state": "active", "region": "cn-gd",
			"contract_hash": "sha256:" + strings.Repeat("ab", 32),
			"node_class":    "dgx-spark-128g", "model": "DeepSeek-V4.1-Flash", "recipe_id": "rc-12",
			"period_days": 1, "version": 2, "sla_status": "ok",
			"created_at": f.clock.Now().Format(time.RFC3339),
		}},
	})
}

func (f *fakeA117API) handleGetLease(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	resp := a117LeaseJSON(r.PathValue("id"), "active")
	resp["version"] = 2
	resp["region"] = "cn-gd"
	resp["node_id"] = "nd_1"
	resp["sla_status"] = "ok"
	resp["period_days"] = 1
	resp["created_at"] = f.clock.Now().Format(time.RFC3339)
	writeTestJSON(w, http.StatusOK, resp)
}

func (f *fakeA117API) handleGetContract(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	lease := a117LeaseJSON(r.PathValue("id"), "active")
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1", "lease_id": r.PathValue("id"),
		"contract_id":   "ct_" + r.PathValue("id"),
		"contract_hash": lease["contract_hash"],
		"contract":      lease["contract"],
	})
}

func (f *fakeA117API) handleRenewLease(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	var req struct {
		ConfirmationID string `json:"confirmation_id"`
	}
	_ = json.Unmarshal(body, &req)
	if req.ConfirmationID == "" {
		writeTestJSON(w, http.StatusAccepted, map[string]any{
			"spec_version": "1.1", "status": "pending_confirmation", "reason_code": "RENEWAL_ASK",
			"note":            map[string]any{"untrusted": false, "text": "renewal requires human confirmation"},
			"confirmation_id": "cf_ren", "qr": "data:image/png;base64,AAAA",
			"verification_uri": "https://app.ql.example/confirm/cf_ren",
			"deadline":         f.clock.Now().Add(24 * time.Hour).Format(time.RFC3339),
			"retry_with":       "GET /v1/confirmations/cf_ren",
		})
		return
	}
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1", "lease_id": r.PathValue("id"), "action": "renewed",
		"mode": "ask", "reason_code": "RENEWAL_APPROVED", "renew_period_days": 1,
		"hold": map[string]any{"amount": "69.00", "currency": "CNY"}, "hold_id": "hd_2",
		"period_start": f.clock.Now().Format(time.RFC3339),
		"period_end":   f.clock.Now().Add(24 * time.Hour).Format(time.RFC3339),
		"ledger_seq":   11,
	})
}

func (f *fakeA117API) handleCancelLease(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1", "lease_id": r.PathValue("id"), "state": "terminated",
		"captured":   map[string]any{"amount": "3.45", "currency": "CNY"},
		"released":   map[string]any{"amount": "65.55", "currency": "CNY"},
		"ledger_seq": 12,
	})
}

func (f *fakeA117API) handleMigrateLease(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1", "lease_id": r.PathValue("id"), "state": "active",
		"migration_offered": true, "ledger_seq": 13,
	})
}

func (f *fakeA117API) handleTriggerDeploy(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	writeTestJSON(w, http.StatusAccepted, map[string]any{
		"spec_version": "1.1", "lease_id": r.PathValue("id"),
		"lease_state": "provisioning", "status": "scheduling", "node_id": "nd_1",
		"stages": []map[string]any{{"stage": "scheduling", "at": f.clock.Now().Format(time.RFC3339)}},
	})
}

func (f *fakeA117API) handleDeployStatus(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	f.mu.Lock()
	f.deployP++
	n := f.deployP
	f.mu.Unlock()
	if n == 1 {
		writeTestJSON(w, http.StatusOK, map[string]any{
			"spec_version": "1.1", "lease_id": r.PathValue("id"),
			"lease_state": "provisioning", "status": "pulling", "node_id": "nd_1",
			"stages": []map[string]any{
				{"stage": "scheduling", "at": f.clock.Now().Format(time.RFC3339)},
				{"stage": "pulling", "at": f.clock.Now().Format(time.RFC3339)},
			},
		})
		return
	}
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1", "lease_id": r.PathValue("id"),
		"lease_state": "active", "status": "ready", "node_id": "nd_1",
		"stages": []map[string]any{
			{"stage": "scheduling", "at": f.clock.Now().Format(time.RFC3339)},
			{"stage": "pulling", "at": f.clock.Now().Format(time.RFC3339)},
			{"stage": "healthcheck", "at": f.clock.Now().Format(time.RFC3339)},
			{"stage": "ready", "at": f.clock.Now().Format(time.RFC3339)},
		},
	})
}

func (f *fakeA117API) handleGetEndpoint(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1", "lease_id": r.PathValue("id"),
		"url": "https://ls_1.cn-gd.ep.ql.example", "model": "DeepSeek-V4.1-Flash",
		"status": "active",
		"keys": []map[string]any{{
			"key_id": "ek_1", "last4": "abcd", "status": "active",
			"created_at": f.clock.Now().Format(time.RFC3339),
		}},
	})
}

func (f *fakeA117API) handleCreateEndpointKey(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	resp := map[string]any{
		"spec_version": "1.1", "lease_id": r.PathValue("id"), "key_id": "ek_2",
		"api_key": "qlk_cn-gd_secret_value_abcdef", "last4": "cdef", "status": "active",
		"created_at": f.clock.Now().Format(time.RFC3339),
		"url":        "https://ls_1.cn-gd.ep.ql.example",
		"model":      "DeepSeek-V4.1-Flash", "lease_status": "active",
	}
	if len(bytes.TrimSpace(body)) > 0 {
		var req map[string]any
		if err := json.Unmarshal(body, &req); err == nil {
			if _, ok := req["overlap_seconds"]; ok {
				resp["rotated_key_ids"] = []string{"ek_1"}
			}
		}
	}
	writeTestJSON(w, http.StatusCreated, resp)
}

func (f *fakeA117API) handleRevokeEndpointKey(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeA117API) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1",
		"policy": map[string]any{
			"agent": "ag_a117", "version": 1, "currency": "CNY",
			"caps": map[string]any{
				"spend_per_lease_max":         map[string]any{"amount": "200.00", "currency": "CNY"},
				"spend_per_month_max":         map[string]any{"amount": "3000.00", "currency": "CNY"},
				"usage_per_lease_per_day_max": map[string]any{"amount": "50.00", "currency": "CNY"},
				"max_concurrent_leases":       2,
			},
			"renewal": map[string]any{
				"mode": "ask", "renew_period_days": 1,
				"max_cost_per_renewal": map[string]any{"amount": "80.00", "currency": "CNY"},
			},
		},
	})
}

func (f *fakeA117API) handleProposePolicy(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	writeTestJSON(w, http.StatusCreated, map[string]any{
		"spec_version": "1.1", "proposal_id": "pp_1", "confirmation_id": "cf_pp_1",
		"status": "pending",
		"proposed_policy": map[string]any{
			"agent": "ag_a117", "version": 2, "currency": "CNY",
			"caps": map[string]any{
				"spend_per_lease_max":         map[string]any{"amount": "250.00", "currency": "CNY"},
				"spend_per_month_max":         map[string]any{"amount": "3500.00", "currency": "CNY"},
				"usage_per_lease_per_day_max": map[string]any{"amount": "60.00", "currency": "CNY"},
				"max_concurrent_leases":       3,
			},
			"renewal": map[string]any{
				"mode": "auto", "renew_period_days": 1,
				"max_cost_per_renewal": map[string]any{"amount": "70.00", "currency": "CNY"},
			},
		},
		"changes": []map[string]any{{
			"field": "caps.spend_per_lease_max", "current": "200.00", "proposed": "250.00",
		}},
		"verification_uri": "https://app.ql.example/confirm/cf_pp_1",
		"expires_at":       f.clock.Now().Add(24 * time.Hour).Format(time.RFC3339),
		"policy_body_hash": "sha256:" + strings.Repeat("cd", 32),
	})
}

func newSignedInA117App(t *testing.T, fake *fakeA117API, clock *fakeClock) (*App, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	fake.pub = pub
	fake.mu.Unlock()
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	creds := Credentials{
		AgentID: "ag_a117", AgentName: "a117 cli",
		APIOrigin:       fake.URL(),
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     a117TestToken,
		RefreshToken:    "qlr_a117_refresh_token",
		AccessExpiresAt: clock.Now().Add(time.Hour),
		Scopes:          []string{"read", "lease"},
		PolicyVersion:   1,
	}
	if err := saveCredentials(store, creds); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	app := newQuoteCLIApp(t, fake.URL(), clock, store, &out, &errOut)
	app.Sleep = func(time.Duration) {}
	return app, &out, &errOut
}

func TestA117LeaseCreateSignsContractAndReportsPending(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	fake := newFakeA117API(t, clock)
	defer fake.Close()
	app, out, errOut := newSignedInA117App(t, fake, clock)

	code := app.Run(context.Background(), []string{
		"--api", fake.URL(), "lease", "create",
		"--node-class", "dgx-spark-128g", "--period", "1d", "--recipe", "rc-12",
	})
	if code != ExitOK {
		t.Fatalf("lease create exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode lease create output: %v (%s)", err, out.String())
	}
	if got["lease_id"] != "ls_1" || got["state"] != "signed" {
		t.Fatalf("lease create output = %v", got)
	}
	reqs := fake.take()
	if len(reqs) != 3 || reqs[0].path != "/v1/wallet" || reqs[1].method != http.MethodPost || reqs[1].path != "/v1/leases" || reqs[2].path != "/v1/leases/ls_1/sign" {
		t.Fatalf("lease create requests = %+v", reqs)
	}
	if reqs[1].idem == "" || reqs[2].idem == "" || reqs[1].idem == reqs[2].idem {
		t.Errorf("idempotency keys = %q, %q", reqs[1].idem, reqs[2].idem)
	}
	var created map[string]any
	if err := json.Unmarshal(reqs[1].body, &created); err != nil {
		t.Fatal(err)
	}
	if created["region"] != "cn-gd" || created["node_class"] != "dgx-spark-128g" || created["recipe_id"] != "rc-12" || created["period_days"] != float64(1) {
		t.Errorf("create body = %v", created)
	}

	out.Reset()
	code = app.Run(context.Background(), []string{
		"--api", fake.URL(), "lease", "create",
		"--node-class", "over-cap", "--period", "1d", "--recipe", "rc-12",
	})
	if code != ExitPendingConfirmation {
		t.Fatalf("pending lease create exit=%d want %d stderr=%s stdout=%s", code, ExitPendingConfirmation, errOut.String(), out.String())
	}
	var pending map[string]any
	if err := json.Unmarshal(out.Bytes(), &pending); err != nil {
		t.Fatalf("decode pending output: %v (%s)", err, out.String())
	}
	if pending["confirmation_id"] != "cf_1" || pending["status"] != "pending_confirmation" {
		t.Errorf("pending output = %v", pending)
	}
}

func TestA117LeaseReadRenewCancelMigrateCommands(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	fake := newFakeA117API(t, clock)
	defer fake.Close()
	app, out, errOut := newSignedInA117App(t, fake, clock)

	run := func(args ...string) (int, string) {
		out.Reset()
		code := app.Run(context.Background(), append([]string{"--api", fake.URL()}, args...))
		return code, out.String()
	}

	if code, s := run("lease", "list"); code != ExitOK || !strings.Contains(s, `"lease_id":"ls_1"`) {
		t.Fatalf("lease list exit=%d out=%s err=%s", code, s, errOut.String())
	}
	if code, s := run("lease", "get", "ls_1"); code != ExitOK || !strings.Contains(s, `"lease_id":"ls_1"`) || !strings.Contains(s, `"node_id":"nd_1"`) {
		t.Fatalf("lease get exit=%d out=%s err=%s", code, s, errOut.String())
	}
	if code, s := run("lease", "contract", "ls_1"); code != ExitOK || !strings.Contains(s, `"contract_id":"ct_ls_1"`) {
		t.Fatalf("lease contract exit=%d out=%s err=%s", code, s, errOut.String())
	}

	if code, s := run("lease", "renew", "ls_1"); code != ExitPendingConfirmation || !strings.Contains(s, `"confirmation_id":"cf_ren"`) {
		t.Fatalf("lease renew pending exit=%d out=%s err=%s", code, s, errOut.String())
	}
	if code, s := run("lease", "renew", "ls_1", "--confirmation-id", "cf_ren"); code != ExitOK || !strings.Contains(s, `"action":"renewed"`) {
		t.Fatalf("lease renew confirmed exit=%d out=%s err=%s", code, s, errOut.String())
	}
	if code, s := run("lease", "cancel", "ls_1"); code != ExitOK || !strings.Contains(s, `"state":"terminated"`) || !strings.Contains(s, `"released"`) {
		t.Fatalf("lease cancel exit=%d out=%s err=%s", code, s, errOut.String())
	}
	if code, s := run("lease", "migrate", "ls_1"); code != ExitOK || !strings.Contains(s, `"migration_offered":true`) {
		t.Fatalf("lease migrate exit=%d out=%s err=%s", code, s, errOut.String())
	}

	reqs := fake.take()
	foundRenewBody := false
	for _, rq := range reqs {
		if rq.method != http.MethodGet && rq.idem == "" {
			t.Errorf("%s %s missing idempotency key", rq.method, rq.path)
		}
		if rq.path == "/v1/leases/ls_1/renew" && rq.method == http.MethodPost {
			var body map[string]any
			_ = json.Unmarshal(rq.body, &body)
			if body["confirmation_id"] == "cf_ren" {
				foundRenewBody = true
			}
		}
	}
	if !foundRenewBody {
		t.Errorf("renew with confirmation_id body not sent: %+v", reqs)
	}
}

func TestA117DeployRunPollsUntilReady(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	fake := newFakeA117API(t, clock)
	defer fake.Close()
	app, out, errOut := newSignedInA117App(t, fake, clock)
	sleeps := 0
	app.Sleep = func(time.Duration) { sleeps++ }

	code := app.Run(context.Background(), []string{"--api", fake.URL(), "deploy", "run", "ls_1"})
	if code != ExitOK {
		t.Fatalf("deploy run exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), `"status":"ready"`) || !strings.Contains(out.String(), `"lease_state":"active"`) {
		t.Errorf("deploy run output = %s", out.String())
	}
	if sleeps < 1 {
		t.Errorf("deploy run did not poll")
	}
	reqs := fake.take()
	if len(reqs) < 3 || reqs[0].method != http.MethodPost || reqs[0].path != "/v1/leases/ls_1/deploy" || reqs[0].idem == "" {
		t.Fatalf("deploy requests = %+v", reqs)
	}

	out.Reset()
	code = app.Run(context.Background(), []string{"--api", fake.URL(), "deploy", "status", "ls_1"})
	if code != ExitOK || !strings.Contains(out.String(), `"status":"ready"`) {
		t.Fatalf("deploy status exit=%d out=%s err=%s", code, out.String(), errOut.String())
	}
}

func TestA117QuoteLeaseByModelAndBudget(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	fake := newFakeA117API(t, clock)
	defer fake.Close()
	app, out, errOut := newSignedInA117App(t, fake, clock)

	code := app.Run(context.Background(), []string{
		"--api", fake.URL(), "quote", "lease",
		"--model", "DeepSeek-V4.1-Flash", "--budget-day", "69", "--region", "cn-gd",
	})
	if code != ExitOK {
		t.Fatalf("quote lease --model exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	var quote map[string]any
	if err := json.Unmarshal(out.Bytes(), &quote); err != nil {
		t.Fatalf("decode quote: %v (%s)", err, out.String())
	}
	if quote["node_class"] != "dgx-spark-128g" || quote["recipe_id"] != "rc-12" || quote["list_rate_per_day"].(map[string]any)["amount"] != "69.00" {
		t.Fatalf("quote = %v", quote)
	}

	out.Reset()
	code = app.Run(context.Background(), []string{
		"--api", fake.URL(), "quote", "lease",
		"--model", "DeepSeek-V4.1-Flash", "--budget-day", "50", "--region", "cn-gd",
	})
	if code != ExitUsage {
		t.Fatalf("over-budget quote exit=%d want %d stdout=%s stderr=%s", code, ExitUsage, out.String(), errOut.String())
	}
}

func TestA117EndpointAndPolicyCommands(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)}
	fake := newFakeA117API(t, clock)
	defer fake.Close()
	app, out, errOut := newSignedInA117App(t, fake, clock)

	run := func(args ...string) (int, string) {
		out.Reset()
		code := app.Run(context.Background(), append([]string{"--api", fake.URL()}, args...))
		return code, out.String()
	}

	if code, s := run("endpoint", "show", "ls_1"); code != ExitOK || !strings.Contains(s, `"key_id":"ek_1"`) {
		t.Fatalf("endpoint show exit=%d out=%s err=%s", code, s, errOut.String())
	}
	if code, s := run("endpoint", "key", "create", "ls_1"); code != ExitOK || !strings.Contains(s, `"api_key":"qlk_cn-gd_secret_value_abcdef"`) {
		t.Fatalf("endpoint key create exit=%d out=%s err=%s", code, s, errOut.String())
	}
	// Lease id is optional when the agent has exactly one active lease.
	if code, s := run("endpoint", "show"); code != ExitOK || !strings.Contains(s, `"lease_id":"ls_1"`) {
		t.Fatalf("endpoint show without lease id exit=%d out=%s err=%s", code, s, errOut.String())
	}
	if code, s := run("endpoint", "key", "rotate", "ls_1", "--overlap", "0"); code != ExitOK || !strings.Contains(s, `"rotated_key_ids"`) {
		t.Fatalf("endpoint key rotate exit=%d out=%s err=%s", code, s, errOut.String())
	}
	if code, s := run("endpoint", "key", "revoke", "ls_1", "ek_1"); code != ExitOK || !strings.Contains(s, `"status":"revoked"`) {
		t.Fatalf("endpoint key revoke exit=%d out=%s err=%s", code, s, errOut.String())
	}

	if code, s := run("policy", "show"); code != ExitOK || !strings.Contains(s, `"version":1`) {
		t.Fatalf("policy show exit=%d out=%s err=%s", code, s, errOut.String())
	}
	if code, s := run("policy", "propose",
		"--spend-per-lease-max", "250", "--spend-per-month-max", "3500",
		"--usage-per-lease-per-day-max", "60", "--max-concurrent-leases", "3",
		"--renew-mode", "auto", "--renew-period-days", "1", "--max-cost-per-renewal", "70",
	); code != ExitOK || !strings.Contains(s, `"proposal_id":"pp_1"`) {
		t.Fatalf("policy propose exit=%d out=%s err=%s", code, s, errOut.String())
	}

	reqs := fake.take()
	sawRotate, sawPropose := false, false
	for _, rq := range reqs {
		if rq.method == http.MethodPost && rq.idem == "" {
			t.Errorf("%s %s missing idempotency key", rq.method, rq.path)
		}
		if rq.method == http.MethodPost && rq.path == "/v1/leases/ls_1/endpoint/keys" {
			var body map[string]any
			_ = json.Unmarshal(rq.body, &body)
			if v, ok := body["overlap_seconds"]; ok && v == float64(0) {
				sawRotate = true
			}
		}
		if rq.method == http.MethodPost && rq.path == "/v1/policy/proposals" {
			var body map[string]any
			_ = json.Unmarshal(rq.body, &body)
			caps, _ := body["caps"].(map[string]any)
			spend, _ := caps["spend_per_lease_max"].(map[string]any)
			if spend != nil && spend["amount"] != "250.00" && spend["amount"] != "250" {
				t.Errorf("proposed spend_per_lease_max = %v", spend)
			}
			if caps != nil && caps["max_concurrent_leases"] != float64(3) {
				t.Errorf("proposed caps = %v", caps)
			}
			sawPropose = true
		}
	}
	if !sawRotate {
		t.Errorf("rotate --overlap 0 did not send overlap_seconds=0: %+v", reqs)
	}
	if !sawPropose {
		t.Errorf("policy propose request missing: %+v", reqs)
	}
}
