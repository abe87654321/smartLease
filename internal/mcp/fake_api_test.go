package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"path/filepath"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/butler"
)

const fakeMCPToken = "qla_mcp_test_access_token"

type recordedRequest struct {
	Method         string
	Path           string
	RawQuery       string
	Body           []byte
	IdempotencyKey string
	Authorization  string
}

type fakeMCPAPI struct {
	t      *testing.T
	now    time.Time
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	server *httptest.Server

	mu               sync.Mutex
	reqs             []recordedRequest
	pendingCreate    bool
	pendingRenew     bool
	deniedLeaseGetID string
	routePrefs       map[string]api.RoutePreferenceResponse
}

func newFakeMCPAPI(t *testing.T, now time.Time) *fakeMCPAPI {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeMCPAPI{t: t, now: now, pub: pub, priv: priv, routePrefs: map[string]api.RoutePreferenceResponse{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/wallet", f.handleWallet)
	mux.HandleFunc("GET /v1/policy", f.handleGetPolicy)
	mux.HandleFunc("POST /v1/policy/proposals", f.handleProposePolicy)
	mux.HandleFunc("GET /v1/catalog/models", f.handleModels)
	mux.HandleFunc("GET /v1/catalog/machines", f.handleMachines)
	mux.HandleFunc("GET /v1/catalog/recipes", f.handleRecipes)
	mux.HandleFunc("GET /v1/catalog/benchmarks", f.handleBenchmarks)
	mux.HandleFunc("POST /v1/quotes/lease", f.handleQuoteLease)
	mux.HandleFunc("POST /v1/leases", f.handleCreateLease)
	mux.HandleFunc("POST /v1/leases/{id}/sign", f.handleSignLease)
	mux.HandleFunc("GET /v1/leases", f.handleListLeases)
	mux.HandleFunc("GET /v1/leases/{id}", f.handleGetLease)
	mux.HandleFunc("GET /v1/leases/{id}/contract", f.handleGetContract)
	mux.HandleFunc("POST /v1/leases/{id}/renew", f.handleRenewLease)
	mux.HandleFunc("POST /v1/leases/{id}/cancel", f.handleCancelLease)
	mux.HandleFunc("POST /v1/leases/{id}/deploy", f.handleTriggerDeploy)
	mux.HandleFunc("GET /v1/leases/{id}/deploy", f.handleDeployStatus)
	mux.HandleFunc("GET /v1/leases/{id}/endpoint", f.handleGetEndpoint)
	mux.HandleFunc("POST /v1/leases/{id}/endpoint/keys", f.handleCreateEndpointKey)
	mux.HandleFunc("DELETE /v1/leases/{id}/endpoint/keys/{key_id}", f.handleRevokeEndpointKey)
	mux.HandleFunc("GET /v1/reports/{kind}", f.handleReport)
	mux.HandleFunc("GET /v1/events", f.handleEvents)
	mux.HandleFunc("GET /v1/audit", f.handleAudit)
	mux.HandleFunc("GET /v1/market/models/{model}/board", f.handleMarketBoard)
	mux.HandleFunc("GET /v1/market/models/{model}/changes", f.handleMarketChanges)
	mux.HandleFunc("GET /v1/token-contracts/{id}/route-preference", f.handleGetRoutePreference)
	mux.HandleFunc("PUT /v1/token-contracts/{id}/route-preference", f.handlePutRoutePreference)
	mux.HandleFunc("GET /v1/token-contracts/{id}/route-changes", f.handleRouteChanges)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeMCPAPI) URL() string { return f.server.URL }

func (f *fakeMCPAPI) setPendingCreate(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pendingCreate = v
}

func (f *fakeMCPAPI) setPendingRenew(v bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pendingRenew = v
}

func (f *fakeMCPAPI) setDeniedLeaseGet(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deniedLeaseGetID = id
}

func (f *fakeMCPAPI) take() []recordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]recordedRequest(nil), f.reqs...)
	f.reqs = nil
	return out
}

func writeFakeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeMCPAPI) recordPublic(r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, recordedRequest{
		Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery,
		Authorization: r.Header.Get("Authorization"),
	})
}

func (f *fakeMCPAPI) verify(w http.ResponseWriter, r *http.Request, body []byte) bool {
	if got := r.Header.Get("Authorization"); got != "Bearer "+fakeMCPToken {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "missing bearer token"))
		return false
	}
	if _, err := auth.VerifyRequestSignature(f.pub, r.Host, r.Method, r.URL.RequestURI(), body, fakeMCPToken, r.Header.Get("X-QL-Agent-Sig"), f.now); err != nil {
		apierr.WriteError(w, err)
		return false
	}
	f.mu.Lock()
	f.reqs = append(f.reqs, recordedRequest{
		Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery,
		Body: append([]byte(nil), body...), IdempotencyKey: r.Header.Get("Idempotency-Key"),
		Authorization: r.Header.Get("Authorization"),
	})
	f.mu.Unlock()
	return true
}

func readBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	defer r.Body.Close()
	return io.ReadAll(r.Body)
}

func (f *fakeMCPAPI) handleModels(w http.ResponseWriter, r *http.Request) {
	f.recordPublic(r)
	ctxIn, ctxOut := 300000, 32768
	writeFakeJSON(w, http.StatusOK, api.CatalogModelsResponse{
		SpecVersion: api.N11,
		Models: []api.Model{
			{Model: "DeepSeek-V4.1-Flash", ContextIn: &ctxIn, ContextOut: &ctxOut},
			{Model: "Other-Model"},
		},
	})
}

func (f *fakeMCPAPI) handleMachines(w http.ResponseWriter, r *http.Request) {
	f.recordPublic(r)
	if reg := r.URL.Query().Get("region"); reg != "" && reg != "cn-gd" && reg != "us-east" {
		e := apierr.New(apierr.CodeInternal, "unknown region")
		e.HTTP = http.StatusBadRequest
		apierr.WriteError(w, e)
		return
	}
	regGD, regUS := "cn-gd", "us-east"
	free := 4
	mem128, mem48 := 128, 48
	loc, trust := api.SameCity, api.MachineNodeTrustPlatform
	machines := []api.Machine{
		{NodeClass: "dgx-spark-128g", Region: &regGD, MemoryGb: &mem128, FreeCount: &free, LocationClass: &loc, NodeTrust: &trust},
		{NodeClass: "l40s-48g", Region: &regGD, MemoryGb: &mem48, FreeCount: &free, LocationClass: &loc, NodeTrust: &trust},
		{NodeClass: "dgx-spark-128g", Region: &regUS, MemoryGb: &mem128, FreeCount: &free, LocationClass: &loc, NodeTrust: &trust},
	}
	if reg := r.URL.Query().Get("region"); reg != "" {
		filtered := machines[:0]
		for _, m := range machines {
			if m.Region != nil && *m.Region == reg {
				filtered = append(filtered, m)
			}
		}
		machines = filtered
	}
	writeFakeJSON(w, http.StatusOK, api.CatalogMachinesResponse{SpecVersion: api.N11, Machines: machines})
}

func (f *fakeMCPAPI) handleRecipes(w http.ResponseWriter, r *http.Request) {
	f.recordPublic(r)
	ctxIn, ctxOut := 300000, 32768
	mem := float32(110)
	recipes := []api.Recipe{
		{RecipeId: "rc-12", Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm", CtxIn: &ctxIn, CtxOut: &ctxOut, MemRequiredGb: &mem},
		{RecipeId: "rc-other", Model: "Other-Model", Quant: "fp8", Engine: "vllm"},
	}
	if reg := r.URL.Query().Get("region"); reg != "" {
		switch reg {
		case "cn-gd":
		case "us-east":
			recipes = nil
		default:
			e := apierr.New(apierr.CodeInternal, "unknown region")
			e.HTTP = http.StatusBadRequest
			apierr.WriteError(w, e)
			return
		}
	}
	writeFakeJSON(w, http.StatusOK, api.CatalogRecipesResponse{SpecVersion: api.N11, Recipes: recipes})
}

func (f *fakeMCPAPI) handleBenchmarks(w http.ResponseWriter, r *http.Request) {
	f.recordPublic(r)
	writeFakeJSON(w, http.StatusOK, api.CatalogBenchmarksResponse{
		SpecVersion: api.N11,
		Benchmarks: []api.Benchmark{
			{BenchmarkId: "bm-2026-12-dgxspark-dsv41f-fp8", NodeClass: "dgx-spark-128g", RecipeId: "rc-12", CtxIn: 300000, DecodeTokS: 52, TtftMs: 1500, MeasuredAt: f.now},
			{BenchmarkId: "bm-other", NodeClass: "l40s-48g", RecipeId: "rc-other", CtxIn: 1024, DecodeTokS: 10, TtftMs: 500, MeasuredAt: f.now},
		},
	})
}

func (f *fakeMCPAPI) handleWallet(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	writeFakeJSON(w, http.StatusOK, api.Wallet{
		SpecVersion: api.N11, Id: "w_mcp", Region: "cn-gd", Currency: "CNY",
		Balance:   api.Money{Amount: "500.00", Currency: "CNY"},
		Held:      api.Money{Amount: "0.00", Currency: "CNY"},
		Available: api.Money{Amount: "500.00", Currency: "CNY"},
	})
}

func fakePolicy() api.Policy {
	money := func(v string) api.Money { return api.Money{Amount: v, Currency: "CNY"} }
	return api.Policy{
		Agent: "ag_mcp", Version: 3, Currency: "CNY",
		Caps: api.Caps{
			SpendPerLeaseMax: money("200.00"), SpendPerMonthMax: money("3000.00"),
			UsagePerLeasePerDayMax: money("50.00"), MaxConcurrentLeases: 2,
		},
		Renewal: api.PolicyRenewal{Mode: api.PolicyRenewalModeAuto, RenewPeriodDays: 1, MaxCostPerRenewal: money("80.00")},
		Topup:   &api.PolicyTopup{Enabled: true, IfBalanceBelow: money("100.00"), MaxTopup: money("500.00")},
	}
}

func (f *fakeMCPAPI) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	writeFakeJSON(w, http.StatusOK, api.PolicyResponse{SpecVersion: api.N11, Policy: fakePolicy()})
}

func (f *fakeMCPAPI) handleProposePolicy(w http.ResponseWriter, r *http.Request) {
	body, _ := readBody(r)
	if !f.verify(w, r, body) {
		return
	}
	pol := fakePolicy()
	writeFakeJSON(w, http.StatusCreated, api.PolicyProposalResponse{
		SpecVersion: api.N11, ProposalId: "pp_mcp1", ConfirmationId: "cf_pol1",
		Status:         api.PolicyProposalResponseStatusPending,
		ProposedPolicy: pol,
		Changes: []api.PolicyChange{
			{Field: "caps.spend_per_lease_max", Current: "200.00 CNY", Proposed: "250.00 CNY"},
		},
		VerificationUri: "https://app.ql.example/confirm/cf_pol1",
		ExpiresAt:       f.now.Add(24 * time.Hour),
		PolicyBodyHash:  "sha256:" + strings.Repeat("cd", 32),
	})
}

func (f *fakeMCPAPI) handleQuoteLease(w http.ResponseWriter, r *http.Request) {
	body, _ := readBody(r)
	if !f.verify(w, r, body) {
		return
	}
	var req api.QuoteLeaseRequest
	if err := json.Unmarshal(body, &req); err != nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, "bad body"))
		return
	}
	if req.NodeClass == "l40s-48g" {
		e := apierr.New(apierr.CodeWorkloadDoesNotFit, "recipe rc-12 does not fit l40s-48g", "use node class dgx-spark-128g (128 GB)")
		apierr.WriteError(w, e)
		return
	}
	reqMem, availMem := float32(110), float32(128)
	free := 4
	gen := f.now
	periodDays := 1
	if req.PeriodDays != nil {
		periodDays = *req.PeriodDays
	}
	writeFakeJSON(w, http.StatusOK, api.LeaseQuote{
		SpecVersion: api.N11, Region: req.Region, Currency: "CNY",
		NodeClass: req.NodeClass, RecipeId: req.RecipeId, PeriodDays: periodDays,
		ListRatePerDay: api.Money{Amount: "69.00", Currency: "CNY"},
		PrepayHold:     api.Money{Amount: "69.00", Currency: "CNY"},
		TouScheduleRef: ptr("tou-cn-gd-2026"), UsagePriceRef: ptr("usage-cn-gd-dsv41f-2026-12"),
		Fit:       api.QuoteFit{Fits: true, RequiredMemoryGb: &reqMem, AvailableMemoryGb: &availMem},
		Benchmark: api.QuoteBenchmark{BenchmarkId: "bm-2026-12-dgxspark-dsv41f-fp8", DecodeTokS: 52, TtftMs: 1500},
		FreeCount: &free, GeneratedAt: &gen,
	})
}

func ptr[T any](v T) *T { return &v }

func fakeContract() api.LeaseContract {
	return api.LeaseContract{
		ContractId: "ct_ls_mcp_1", SpecVersion: "lease-contract/1.1", Region: "cn-gd", Currency: "CNY",
		Parties: map[string]any{"lessee": map[string]any{"wallet": "w_mcp"}},
		Authorization: map[string]any{
			"policy_id": "pol_mcp", "policy_version": 3,
		},
		Node:        map[string]any{"node_class": "dgx-spark-128g"},
		Workload:    map[string]any{"model": "DeepSeek-V4.1-Flash", "recipe_id": "rc-12"},
		Term:        map[string]any{"period_days": 1},
		Pricing:     map[string]any{"prepay_hold": 69},
		Sla:         map[string]any{"uptime_target": 0.99},
		DataTerms:   map[string]any{"data_class_allowed": []any{"public", "internal"}},
		Termination: map[string]any{"by_lessee": "anytime"},
	}
}

func fakeLeaseResponse(state string) api.LeaseResponse {
	resp := api.LeaseResponse{
		SpecVersion: api.N11, LeaseId: "ls_mcp_1", State: state,
		Contract: fakeContract(), ContractHash: "sha256:" + strings.Repeat("ab", 32),
	}
	if state == "signed" {
		resp.HoldId = ptr("h_mcp_1")
		resp.LedgerSeq = ptr(1)
	}
	return resp
}

func (f *fakeMCPAPI) handleCreateLease(w http.ResponseWriter, r *http.Request) {
	body, _ := readBody(r)
	if !f.verify(w, r, body) {
		return
	}
	var req api.CreateLeaseRequest
	if err := json.Unmarshal(body, &req); err != nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, "bad body"))
		return
	}
	f.mu.Lock()
	pending := f.pendingCreate
	f.mu.Unlock()
	if pending {
		writeFakeJSON(w, http.StatusAccepted, api.PendingConfirmationResponse{
			SpecVersion: api.N11, Status: api.PendingConfirmation,
			ReasonCode:     "OVER_PER_LEASE_CAP",
			Note:           api.Note{Untrusted: false, Text: "lease prepay 69.00 exceeds per-lease cap 50.00"},
			ConfirmationId: "cf_mcp_1", Qr: "data:image/png;base64,AAAA",
			VerificationUri: "https://app.ql.example/confirm/cf_mcp_1",
			Deadline:        f.now.Add(15 * time.Minute),
			RetryWith:       "GET /v1/confirmations/cf_mcp_1",
		})
		return
	}
	writeFakeJSON(w, http.StatusCreated, fakeLeaseResponse("draft"))
}

func (f *fakeMCPAPI) handleSignLease(w http.ResponseWriter, r *http.Request) {
	body, _ := readBody(r)
	if !f.verify(w, r, body) {
		return
	}
	var req api.SignLeaseRequest
	if err := json.Unmarshal(body, &req); err != nil || req.LesseeSig == "" {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, "bad signature request"))
		return
	}
	writeFakeJSON(w, http.StatusOK, fakeLeaseResponse("signed"))
}

func (f *fakeMCPAPI) handleListLeases(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	nodeClass, model, recipe := "dgx-spark-128g", "DeepSeek-V4.1-Flash", "rc-12"
	writeFakeJSON(w, http.StatusOK, api.LeaseListResponse{
		SpecVersion: api.N11,
		Leases: []api.LeaseSummary{{
			LeaseId: "ls_mcp_1", State: "active", Region: "cn-gd",
			NodeClass: &nodeClass, Model: &model, RecipeId: &recipe,
			ContractHash: "sha256:" + strings.Repeat("ab", 32), PeriodDays: 1,
			Version: 2, CreatedAt: f.now,
		}},
	})
}

func (f *fakeMCPAPI) handleGetLease(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	id := r.PathValue("id")
	f.mu.Lock()
	denied := f.deniedLeaseGetID != "" && id == f.deniedLeaseGetID
	f.mu.Unlock()
	if denied {
		apierr.WriteError(w, apierr.New(apierr.CodeInsufficientBalance, "need 69.00, have 0.00 after holds", "butler wallet topup 100", "butler lease create --period 1d"))
		return
	}
	nodeClass, model, recipe, region, cid := "dgx-spark-128g", "DeepSeek-V4.1-Flash", "rc-12", "cn-gd", "ct_ls_mcp_1"
	writeFakeJSON(w, http.StatusOK, api.LeaseDetailResponse{
		SpecVersion: api.N11, LeaseId: id, State: "active", Region: &region,
		ContractId: &cid, Contract: fakeContract(), ContractHash: "sha256:" + strings.Repeat("ab", 32),
		NodeClass: &nodeClass, Model: &model, RecipeId: &recipe, PeriodDays: 1,
		Version: 2, CreatedAt: f.now,
	})
}

func (f *fakeMCPAPI) handleGetContract(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	id := r.PathValue("id")
	writeFakeJSON(w, http.StatusOK, api.LeaseContractResponse{
		SpecVersion: api.N11, LeaseId: id, ContractId: "ct_ls_mcp_1",
		ContractHash: "sha256:" + strings.Repeat("ab", 32), Contract: fakeContract(),
	})
}

func (f *fakeMCPAPI) handleRenewLease(w http.ResponseWriter, r *http.Request) {
	body, _ := readBody(r)
	if !f.verify(w, r, body) {
		return
	}
	f.mu.Lock()
	pending := f.pendingRenew
	f.mu.Unlock()
	if pending {
		writeFakeJSON(w, http.StatusAccepted, api.PendingConfirmationResponse{
			SpecVersion: api.N11, Status: api.PendingConfirmation,
			ReasonCode:      "RENEWAL_REQUIRES_CONFIRMATION",
			Note:            api.Note{Untrusted: false, Text: "renewal requires approval"},
			ConfirmationId:  "cf_renew_1",
			Qr:              "data:image/png;base64,BBBB",
			VerificationUri: "https://app.ql.example/confirm/cf_renew_1",
			Deadline:        f.now.Add(15 * time.Minute),
			RetryWith:       "GET /v1/confirmations/cf_renew_1",
		})
		return
	}
	writeFakeJSON(w, http.StatusOK, api.LeaseRenewalResponse{
		SpecVersion: api.N11, LeaseId: r.PathValue("id"), Action: "not_due", Mode: "off",
		RenewPeriodDays: 0, Hold: api.Money{Amount: "0.00", Currency: "CNY"},
		PeriodStart: f.now, PeriodEnd: f.now.Add(24 * time.Hour),
	})
}

func (f *fakeMCPAPI) handleCancelLease(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	writeFakeJSON(w, http.StatusOK, api.LeaseCancelResponse{
		SpecVersion: api.N11, LeaseId: r.PathValue("id"), State: "terminated",
		Captured: api.Money{Amount: "0.00", Currency: "CNY"}, Released: api.Money{Amount: "69.00", Currency: "CNY"},
		Version: 3, LedgerSeq: ptr(5),
	})
}

func fakeDeployStatus(leaseID, status string) api.DeployStatusResponse {
	return api.DeployStatusResponse{
		SpecVersion: api.N11, LeaseId: leaseID, LeaseState: "active", Status: status,
		NodeId: ptr("nd_mcp_1"),
		Stages: []api.DeployStage{
			{Stage: "scheduling", At: time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)},
			{Stage: status, At: time.Date(2026, 12, 19, 0, 1, 0, 0, time.UTC)},
		},
	}
}

func (f *fakeMCPAPI) handleTriggerDeploy(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	writeFakeJSON(w, http.StatusAccepted, fakeDeployStatus(r.PathValue("id"), "scheduling"))
}

func (f *fakeMCPAPI) handleDeployStatus(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	writeFakeJSON(w, http.StatusOK, fakeDeployStatus(r.PathValue("id"), "ready"))
}

func (f *fakeMCPAPI) handleGetEndpoint(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	writeFakeJSON(w, http.StatusOK, api.EndpointResponse{
		SpecVersion: api.N11, LeaseId: r.PathValue("id"), Url: "https://ls_mcp_1.cn-gd.ep.ql.example",
		Model: "DeepSeek-V4.1-Flash", Status: "active",
		Keys: []api.EndpointKeyInfo{{
			KeyId: "ek_1", Last4: "abcd", Status: "active", CreatedAt: f.now,
		}},
	})
}

func (f *fakeMCPAPI) handleCreateEndpointKey(w http.ResponseWriter, r *http.Request) {
	body, _ := readBody(r)
	if !f.verify(w, r, body) {
		return
	}
	writeFakeJSON(w, http.StatusCreated, api.EndpointKeyCreatedResponse{
		SpecVersion: api.N11, LeaseId: r.PathValue("id"), KeyId: "ek_1",
		ApiKey: "qlk_cn-gd_test_plaintext_secret", Last4: "cret", Status: "active",
		CreatedAt: f.now, Url: "https://ls_mcp_1.cn-gd.ep.ql.example",
		Model: "DeepSeek-V4.1-Flash", LeaseStatus: "active",
	})
}

func (f *fakeMCPAPI) handleRevokeEndpointKey(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeMCPAPI) handleReport(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	kind := r.PathValue("kind")
	if kind != "summary" && kind != "usage" && kind != "cost" && kind != "performance" && kind != "sla" && kind != "anomalies" {
		e := apierr.New(apierr.CodeInternal, "unknown report type")
		e.HTTP = http.StatusBadRequest
		apierr.WriteError(w, e)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"spec_version": "1.1",
		"report_type":  kind,
		"generated_at": f.now.Format(time.RFC3339),
		"region":       "cn-gd",
		"currency":     "CNY",
		"data":         map[string]any{"kind": kind},
		"source_refs":  map[string]string{"data." + kind: "metric:" + kind},
	})
}

func (f *fakeMCPAPI) handleEvents(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"spec_version":"1.1","events":[{"spec_version":"1.1","id":7,"type":"lease.ready","payload":{"amount":"69.00","big":12345678901234567890},"created_at":"2026-12-19T00:00:00Z"}],"next_cursor":7,"has_more":false}`)
}

func (f *fakeMCPAPI) handleAudit(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	writeFakeJSON(w, http.StatusOK, api.AuditResponse{
		SpecVersion: api.N11,
		Entries: []api.AuditEntry{{
			SpecVersion: api.N11, Id: 11, AgentId: ptr("ag_mcp"), Action: "lease.signed",
			Result: ptr("ok"), LedgerSeq: ptr(int64(1)), CreatedAt: f.now,
		}},
		NextCursor: 11, HasMore: false,
	})
}

func (f *fakeMCPAPI) marketBoard() api.MarketBoardResponse {
	now := f.now
	computed := now.Add(-time.Minute)
	rank := 1
	typical, slow := int64(7900), int64(9000)
	return api.MarketBoardResponse{
		SpecVersion: api.N11, Model: "DeepSeek-V4.1-Flash", Region: "cn-gd",
		RequestType: "chat", Sort: "answer_time",
		Variants: []api.MarketBoardVariant{{
			RecipeId: "rc-12", Quant: "fp8", ComputedAt: &computed,
			SnapshotId: 7, SettingsVersion: "2026-12-1",
			Rows: []api.MarketBoardRow{{
				OfferId: "of_a", Provider: api.Note{Text: "Lessor B", Untrusted: true},
				NodeClass: "dgx-spark-128g", NodeCount: 2, NodesUp: 2,
				Rank: &rank, Recommended: true, State: api.MarketBoardRowStateRanked,
				Status: api.MarketBoardRowStatusUp, TypicalMs: &typical, SlowCaseMs: &slow,
				SuccessPct: "100.0", Checks: 288, Rounds: 288,
				Price:       api.Money{Amount: "0.0044", Currency: "CNY"},
				Switch:      api.MarketSwitch{SameContract: true},
				Reasons:     []api.MarketReason{{Code: api.MarketReasonCodeLeads, Text: "leads by 10%", Untrusted: true}},
				StatusSince: now.Add(-time.Hour), LastCheckAt: computed,
			}},
		}},
	}
}

func (f *fakeMCPAPI) handleMarketBoard(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	writeFakeJSON(w, http.StatusOK, f.marketBoard())
}

func (f *fakeMCPAPI) handleMarketChanges(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	now := f.now
	writeFakeJSON(w, http.StatusOK, api.MarketChangesResponse{
		SpecVersion: api.N11, Model: r.PathValue("model"), Region: "cn-gd",
		RequestType: "chat",
		Changes: []api.MarketBoardChange{{
			Id: "bc_1", At: now, RecipeId: "rc-12", Kind: api.LeaderChanged, OfferId: ptr("of_a"),
			Reason:        api.MarketChangeReason{Code: "first_leader", Text: "Lessor B is the first recommended provider on this board.", Params: map[string]string{"to": "Lessor B"}, Untrusted: true},
			SnapshotAfter: 7,
		}},
		NextBefore: 0, HasMore: false,
	})
}

func (f *fakeMCPAPI) handleGetRoutePreference(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	id := r.PathValue("id")
	if id == "ct_locked" {
		apierr.WriteError(w, apierr.New(apierr.CodeHumanApprovalRequired, "route choice is locked by the owner; only the owner web page can change it"))
		return
	}
	f.mu.Lock()
	pref, ok := f.routePrefs[id]
	f.mu.Unlock()
	if !ok {
		pref = api.RoutePreferenceResponse{
			SpecVersion: api.N11, ContractId: id, Mode: "default",
			Fallback: "next_best", RequestType: "chat", Version: 0,
		}
	}
	writeFakeJSON(w, http.StatusOK, pref)
}

func (f *fakeMCPAPI) handlePutRoutePreference(w http.ResponseWriter, r *http.Request) {
	body, _ := readBody(r)
	if !f.verify(w, r, body) {
		return
	}
	id := r.PathValue("id")
	if id == "ct_locked" {
		apierr.WriteError(w, apierr.New(apierr.CodeHumanApprovalRequired, "route choice is locked by the owner; only the owner web page can change it"))
		return
	}
	var req api.RoutePreferenceUpdateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, "bad body"))
		return
	}
	fallback := "next_best"
	if req.Fallback != nil {
		fallback = string(*req.Fallback)
	}
	requestType := "chat"
	if req.RequestType != nil {
		requestType = string(*req.RequestType)
	}
	now := f.now
	resp := api.RoutePreferenceResponse{
		SpecVersion: api.N11, ContractId: id,
		Mode:        api.RoutePreferenceResponseMode(req.Mode),
		Fallback:    api.RoutePreferenceResponseFallback(fallback),
		RequestType: api.RoutePreferenceResponseRequestType(requestType),
		OwnerLocked: false,
		Version:     req.ExpectedVersion + 1,
		UpdatedAt:   &now,
		SetByKind:   ptr(api.RoutePreferenceResponseSetByKindAgent),
		SetById:     ptr("ag_mcp"),
	}
	if req.OfferId != nil {
		offer := *req.OfferId
		resp.OfferId = &offer
	}
	f.mu.Lock()
	f.routePrefs[id] = resp
	f.mu.Unlock()
	writeFakeJSON(w, http.StatusOK, resp)
}

func (f *fakeMCPAPI) handleRouteChanges(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	id := r.PathValue("id")
	now := f.now
	resp := api.RouteChangesResponse{SpecVersion: api.N11, ContractId: id}
	if r.URL.Query().Get("before") == "10" {
		resp.Changes = []api.RouteChange{{
			Id: "rc_5", At: now.Add(-time.Hour), Kind: "provider_selected",
			Actor:  api.RouteActor{Kind: api.RouteActorKindSystem},
			To:     &api.RouteOfferRef{OfferId: "of_a", Provider: &api.Note{Text: "Lessor B", Untrusted: true}},
			Reason: api.RouteReason{Code: "first_session", Text: "First session for this contract. Lessor B was selected by the rule \"cheapest\".", Params: map[string]string{"to": "Lessor B", "strategy": "cheapest"}, Untrusted: true},
		}}
		writeFakeJSON(w, http.StatusOK, resp)
		return
	}
	resp.Changes = []api.RouteChange{{
		Id: "rc_12", At: now, Kind: "provider_changed",
		Actor: api.RouteActor{Kind: api.RouteActorKindAgent, Id: ptr("ag_mcp")},
		From:  &api.RouteOfferRef{OfferId: "of_b", Provider: &api.Note{Text: "Lessor A", Untrusted: true}},
		To:    &api.RouteOfferRef{OfferId: "of_a", Provider: &api.Note{Text: "Lessor B", Untrusted: true}},
		Reason: api.RouteReason{
			Code: "requested", Text: "Changed from Lessor A to Lessor B because this session asked for Lessor B.",
			Params: map[string]string{"from": "Lessor A", "to": "Lessor B"}, Untrusted: true,
		},
		Note: &api.Note{Untrusted: true, Text: "note"}, SessionId: ptr("ts_1"), BoardSnapshotId: ptr(int64(7)),
	}}
	resp.NextBefore = 10
	resp.HasMore = true
	writeFakeJSON(w, http.StatusOK, resp)
}

func encodeSeed(seed []byte) string {
	return base64.RawURLEncoding.EncodeToString(seed)
}

func newTestMCPClient(t *testing.T, fake *fakeMCPAPI, withCreds bool) *butler.Client {
	t.Helper()
	store := butler.NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	if withCreds {
		creds := butler.Credentials{
			AgentID: "ag_mcp", APIOrigin: fake.URL(), AgentName: "mcp test agent",
			PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(fake.priv.Seed()),
			AccessToken:     fakeMCPToken,
			RefreshToken:    "",
			AccessExpiresAt: fake.now.Add(time.Hour),
			Scopes:          []string{"read", "lease"},
			PolicyVersion:   3,
		}
		raw, err := json.Marshal(creds)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Set("agent:ag_mcp", string(raw)); err != nil {
			t.Fatal(err)
		}
		if err := store.Set("current", "ag_mcp"); err != nil {
			t.Fatal(err)
		}
	}
	client, err := butler.NewClient(fake.URL(), store, &http.Client{Timeout: 5 * time.Second},
		func() time.Time { return fake.now }, func(time.Duration) {}, 0, filepath.Join(t.TempDir(), "refresh.lock"))
	if err != nil {
		t.Fatal(err)
	}
	return client
}
