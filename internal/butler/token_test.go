package butler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/tokencontract"
)

const tokenTestToken = "qla_token_cli_access_token"

// fakeWorkloadBenchmark is the pinned benchmark of the fake recipe workload.
const fakeWorkloadBenchmark = "bm-2026-12-dgxspark-dsv41f-fp8"

// fakeBuildInput is the server-side build input the fake uses for both flow
// and plan creates (the same valid token-contract/2.0 context).
func (f *fakeTokenAPI) fakeBuildInput(model, recipeID string) tokencontract.BuildInput {
	return tokencontract.BuildInput{
		ContractID: "ct_test01",
		Region:     "cn-gd",
		Parties: tokencontract.Parties{
			Wallet: "w_1", Agent: "ag_1",
			AgentKeyFP: "ed25519:1111111111111111",
			Platform:   contract.Platform,
		},
		Authorization: tokencontract.Authorization{
			PolicyRef: "pol_1", PolicyVersion: 1,
			PolicyHash: "sha256:" + strings.Repeat("22", 32),
			ApprovedBy: "human_token (passkey) 2026-12-20T09:00:00+08:00",
		},
		Workload: tokencontract.Workload{
			Model: model, Quant: "fp8", Engine: "vllm",
			RecipeID:    recipeID,
			EngineImage: "ghcr.io/vllm/vllm-openai", EngineVersion: "0.9.0",
			CtxIn: 300000, CtxOut: 32768,
			BenchmarkID: fakeWorkloadBenchmark,
		},
		UsagePriceRef: "usage-cn-gd-dsv41f-2026-12",
	}
}

type tokenRequest struct {
	method    string
	path      string
	body      []byte
	idem      string
	authorize string
}

// fakeTokenAPI is a signed control-plane fake for the token flow routes:
// it verifies X-QL-Agent-Sig on every request (like the real middleware),
// builds a genuinely valid token-contract/2.0 body via tokencontract.Build
// and verifies the lessee Ed25519 signature over the JCS body hash on sign.
type fakeTokenAPI struct {
	t      *testing.T
	clock  *fakeClock
	mu     sync.Mutex
	pub    ed25519.PublicKey
	server *httptest.Server
	reqs   []tokenRequest

	contract tokencontract.TokenContract
	hashStr  string
	signed   bool

	// Fail-closed sign knobs (B1-09): applied at create time so the stored
	// contract/hash are what the GET at sign time returns.
	tamperHash    bool
	malformedHash bool
	corruptBody   func(*tokencontract.TokenContract)

	poolKeys   map[string]bool
	poolKeySeq int
	sessionSeq int
}

func newFakeTokenAPI(t *testing.T, clock *fakeClock) *fakeTokenAPI {
	t.Helper()
	f := &fakeTokenAPI{t: t, clock: clock, poolKeys: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/token-contracts", f.handleCreateTokenContract)
	mux.HandleFunc("GET /v1/token-contracts/{id}", f.handleGetTokenContract)
	mux.HandleFunc("POST /v1/token-contracts/{id}/sign", f.handleSignTokenContract)
	mux.HandleFunc("POST /v1/token-contracts/{id}/keys", f.handleCreatePoolKey)
	mux.HandleFunc("GET /v1/token-contracts/{id}/keys", f.handleListPoolKeys)
	mux.HandleFunc("DELETE /v1/token-contracts/{id}/keys/{key_id}", f.handleRevokePoolKey)
	mux.HandleFunc("POST /v1/token/sessions", f.handleCreateTokenSession)
	f.server = httptest.NewServer(mux)
	return f
}

func (f *fakeTokenAPI) Close()      { f.server.Close() }
func (f *fakeTokenAPI) URL() string { return f.server.URL }

func (f *fakeTokenAPI) take() []tokenRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]tokenRequest(nil), f.reqs...)
	f.reqs = nil
	return out
}

func (f *fakeTokenAPI) verify(w http.ResponseWriter, r *http.Request, body []byte) bool {
	f.t.Helper()
	f.mu.Lock()
	pub := f.pub
	f.mu.Unlock()
	if _, err := auth.VerifyRequestSignature(pub, r.Host, r.Method, r.URL.RequestURI(), body, tokenTestToken, r.Header.Get("X-QL-Agent-Sig"), f.clock.Now()); err != nil {
		apierr.WriteError(w, err)
		return false
	}
	f.mu.Lock()
	f.reqs = append(f.reqs, tokenRequest{
		method: r.Method, path: r.URL.Path,
		body:      append([]byte(nil), body...),
		idem:      r.Header.Get("Idempotency-Key"),
		authorize: r.Header.Get("Authorization"),
	})
	f.mu.Unlock()
	return true
}

// contractResponse renders the stored contract as the API's
// TokenContractResponse JSON (map-based so it round-trips regardless of the
// generated struct field set).
func (f *fakeTokenAPI) contractResponse(state string, ledgerSeq *int) map[string]any {
	body, err := json.Marshal(f.contract)
	if err != nil {
		f.t.Fatalf("marshal contract: %v", err)
	}
	var contractJSON any
	if err := json.Unmarshal(body, &contractJSON); err != nil {
		f.t.Fatalf("unmarshal contract: %v", err)
	}
	resp := map[string]any{
		"spec_version":  "1.1",
		"contract_id":   f.contract.ContractID,
		"kind":          f.contract.Kind,
		"state":         state,
		"contract":      contractJSON,
		"contract_hash": f.hashStr,
	}
	if ledgerSeq != nil {
		resp["ledger_seq"] = *ledgerSeq
	}
	// Plan state is present only for a signed kind-plan contract (B2-04).
	if state == "signed" && f.contract.Kind == tokencontract.KindPlan {
		resp["plan_state"] = f.planStateResponse()
	}
	return resp
}

// planStateResponse renders the purchased state of the stored signed plan
// contract in the API's plan_state shape (B2-04): plan_quotas counters at
// purchase (remaining == total), lifetime purchased_at + valid_days, and the
// signed guarantee with exact decimal strings (SI-1).
func (f *fakeTokenAPI) planStateResponse() map[string]any {
	f.mu.Lock()
	plan := f.contract.Plan
	purchased := f.clock.Now()
	f.mu.Unlock()
	tiers := make([]map[string]any, 0, len(plan.ThroughputGuarantee.CreditTiers))
	for _, t := range plan.ThroughputGuarantee.CreditTiers {
		tiers = append(tiers, map[string]any{
			"metric": t.Metric, "threshold": t.Threshold.String(), "credit_pct": t.CreditPct,
		})
	}
	return map[string]any{
		"quota_in_total":        plan.Quota.In,
		"quota_in_remaining":    plan.Quota.In,
		"quota_out_total":       plan.Quota.Out,
		"quota_out_remaining":   plan.Quota.Out,
		"quota_cache_total":     plan.Quota.Cache,
		"quota_cache_remaining": plan.Quota.Cache,
		"valid_until":           purchased.AddDate(0, 0, plan.ValidDays).UTC().Format(time.RFC3339),
		"purchased_at":          purchased.UTC().Format(time.RFC3339),
		"throttled":             false,
		"overflow_policy":       plan.OverflowPolicy,
		"max_concurrency":       plan.MaxConcurrency,
		"max_context":           plan.MaxContext,
		"guarantee": map[string]any{
			"benchmark_id":     plan.ThroughputGuarantee.BenchmarkID,
			"min_decode_tok_s": plan.ThroughputGuarantee.MinDecodeTokS.String(),
			"max_ttft_ms":      plan.ThroughputGuarantee.MaxTTFTMs.String(),
			"window_minutes":   plan.ThroughputGuarantee.WindowMinutes,
			"credit_tiers":     tiers,
		},
	}
}

func (f *fakeTokenAPI) handleCreateTokenContract(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	var req api.TokenContractCreateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "invalid JSON request body", nil)
		return
	}
	kind := string(req.Kind)
	if kind != "flow" && kind != "plan" {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, `kind must be "flow" or "plan"`, nil)
		return
	}
	if req.Region != "cn-gd" || strings.TrimSpace(req.RecipeId) == "" {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "region cn-gd and recipe_id are required", nil)
		return
	}
	if kind == "plan" && (req.QuotaIn == nil || req.QuotaOut == nil || req.QuotaCache == nil ||
		req.ValidDays == nil || req.MaxConcurrency == nil || req.MaxContext == nil || req.OverflowPolicy == nil) {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "the plan term fields are required for kind=plan", nil)
		return
	}
	model := "DeepSeek-V4.1-Flash"
	if req.Model != nil && strings.TrimSpace(*req.Model) != "" {
		model = *req.Model
	}
	var (
		c   tokencontract.TokenContract
		err error
	)
	switch kind {
	case "flow":
		c, err = tokencontract.Build(f.fakeBuildInput(model, req.RecipeId))
	default: // plan
		benchmarkID := fakeWorkloadBenchmark
		if req.BenchmarkId != nil && strings.TrimSpace(*req.BenchmarkId) != "" {
			benchmarkID = strings.TrimSpace(*req.BenchmarkId)
			if benchmarkID != fakeWorkloadBenchmark {
				writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "benchmark_id does not match the workload's pinned benchmark", nil)
				return
			}
		}
		// The price is server-computed (the client can never set it) — here
		// a fixed catalog-style value, signed into the plan term.
		c, err = tokencontract.BuildPlan(tokencontract.PlanBuildInput{
			BuildInput: f.fakeBuildInput(model, req.RecipeId),
			Plan: tokencontract.Plan{
				Quota:          tokencontract.Quota{In: *req.QuotaIn, Out: *req.QuotaOut, Cache: *req.QuotaCache},
				ValidDays:      *req.ValidDays,
				MaxConcurrency: *req.MaxConcurrency,
				MaxContext:     *req.MaxContext,
				Price:          money.MustParse("69.00", "CNY"),
				OverflowPolicy: string(*req.OverflowPolicy),
				ThroughputGuarantee: tokencontract.ThroughputGuarantee{
					BenchmarkID:   benchmarkID,
					MinDecodeTokS: contract.MustDecimal("98.5"),
					MaxTTFTMs:     contract.MustDecimal("12.5"),
					// WindowMinutes 0: BuildPlan signs in the default (60),
					// like the real service.
					CreditTiers: tokencontract.StandardCreditTiers,
				},
			},
		})
	}
	if err != nil {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, err.Error(), nil)
		return
	}
	hash, err := tokencontract.HashString(c)
	if err != nil {
		writeFakeQuoteError(w, http.StatusInternalServerError, apierr.CodeInternal, "hash: "+err.Error(), nil)
		return
	}
	if f.tamperHash {
		hash = flipLastHexChar(hash)
	}
	if f.malformedHash {
		hash = "sha256:" + strings.Repeat("a", 63)
	}
	if f.corruptBody != nil {
		f.corruptBody(&c)
	}
	f.mu.Lock()
	f.contract = c
	f.hashStr = hash
	f.signed = false
	f.mu.Unlock()
	writeTestJSON(w, http.StatusCreated, f.contractResponse("draft", nil))
}

func (f *fakeTokenAPI) handleGetTokenContract(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	if r.PathValue("id") != "ct_test01" {
		writeFakeQuoteError(w, http.StatusNotFound, apierr.CodeInternal, "token contract not found", nil)
		return
	}
	f.mu.Lock()
	signed := f.signed
	f.mu.Unlock()
	if signed {
		seq := 1
		writeTestJSON(w, http.StatusOK, f.contractResponse("signed", &seq))
		return
	}
	writeTestJSON(w, http.StatusOK, f.contractResponse("draft", nil))
}

func (f *fakeTokenAPI) handleSignTokenContract(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	if r.PathValue("id") != "ct_test01" {
		writeFakeQuoteError(w, http.StatusNotFound, apierr.CodeInternal, "token contract not found", nil)
		return
	}
	var req api.TokenContractSignRequest
	if err := json.Unmarshal(body, &req); err != nil || strings.TrimSpace(req.LesseeSig) == "" {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "lessee_sig is required", nil)
		return
	}
	f.mu.Lock()
	c, signed, pub := f.contract, f.signed, f.pub
	f.mu.Unlock()
	if signed {
		writeFakeQuoteError(w, http.StatusConflict, apierr.CodeInvalidStateTransition, "token contract is not in the required state", nil)
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(req.LesseeSig)
	if err != nil || len(raw) != ed25519.SignatureSize {
		writeFakeQuoteError(w, http.StatusUnprocessableEntity, apierr.CodeContractSignatureInvalid, "bad signature encoding", nil)
		return
	}
	// The signature must verify over the 32-byte JCS body hash (not the
	// hex string or the raw body).
	hash, err := tokencontract.Hash(c)
	if err != nil {
		writeFakeQuoteError(w, http.StatusInternalServerError, apierr.CodeInternal, "hash: "+err.Error(), nil)
		return
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), hash[:], raw) {
		writeFakeQuoteError(w, http.StatusUnprocessableEntity, apierr.CodeContractSignatureInvalid, "lessee signature does not verify over the contract hash", nil)
		return
	}
	seq := 1
	f.mu.Lock()
	f.signed = true
	f.mu.Unlock()
	writeTestJSON(w, http.StatusOK, f.contractResponse("signed", &seq))
}

func (f *fakeTokenAPI) requireSignedContract(w http.ResponseWriter, r *http.Request) bool {
	if r.PathValue("id") != "ct_test01" {
		writeFakeQuoteError(w, http.StatusNotFound, apierr.CodeInternal, "token contract not found", nil)
		return false
	}
	f.mu.Lock()
	signed := f.signed
	f.mu.Unlock()
	if !signed {
		writeFakeQuoteError(w, http.StatusConflict, apierr.CodeInvalidStateTransition, "token contract is not in the required state", nil)
		return false
	}
	return true
}

func (f *fakeTokenAPI) handleCreatePoolKey(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	if !f.requireSignedContract(w, r) {
		return
	}
	var req api.PoolKeyCreateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "invalid JSON request body", nil)
		return
	}
	f.mu.Lock()
	f.poolKeySeq++
	seq := f.poolKeySeq
	key := fmt.Sprintf("qlk_cn-gd_FAKE_POOL_KEY_%04d", seq)
	f.poolKeys[key] = true
	scopeKind := f.contract.Kind // the pool key's scope equals the contract's kind (B2-04)
	f.mu.Unlock()
	resp := map[string]any{
		"spec_version": "1.1",
		"key_id":       fmt.Sprintf("ek_%04d", seq),
		"api_key":      key,
		"last4":        "4321",
		"scope_kind":   scopeKind,
		"contract_id":  "ct_test01",
		"region":       "cn-gd",
		"created_at":   f.clock.Now().UTC().Format(time.RFC3339),
	}
	if req.OverlapSeconds != nil {
		resp["overlap_seconds"] = *req.OverlapSeconds
	}
	if req.ExpiresAt != nil {
		resp["expires_at"] = req.ExpiresAt.UTC().Format(time.RFC3339)
	}
	writeTestJSON(w, http.StatusCreated, resp)
}

func (f *fakeTokenAPI) handleListPoolKeys(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	if !f.requireSignedContract(w, r) {
		return
	}
	f.mu.Lock()
	seq := f.poolKeySeq
	scopeKind := f.contract.Kind // the pool key's scope equals the contract's kind (B2-04)
	f.mu.Unlock()
	keys := []map[string]any{}
	for i := 1; i <= seq; i++ {
		keys = append(keys, map[string]any{
			"key_id":     fmt.Sprintf("ek_%04d", i),
			"last4":      "4321",
			"scope_kind": scopeKind,
			"status":     "active",
			"created_at": f.clock.Now().UTC().Format(time.RFC3339),
		})
	}
	writeTestJSON(w, http.StatusOK, map[string]any{
		"spec_version": "1.1",
		"contract_id":  "ct_test01",
		"region":       "cn-gd",
		"scope_kind":   scopeKind,
		"keys":         keys,
	})
}

func (f *fakeTokenAPI) handleRevokePoolKey(w http.ResponseWriter, r *http.Request) {
	if !f.verify(w, r, nil) {
		return
	}
	if !f.requireSignedContract(w, r) {
		return
	}
	if strings.TrimSpace(r.Header.Get("Idempotency-Key")) == "" {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeIdempotencyKeyRequired, "missing key", nil)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (f *fakeTokenAPI) handleCreateTokenSession(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if !f.verify(w, r, body) {
		return
	}
	var req api.TokenSessionCreateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeFakeQuoteError(w, http.StatusBadRequest, apierr.CodeInternal, "invalid JSON request body", nil)
		return
	}
	poolKey := strings.TrimSpace(req.PoolKey)
	f.mu.Lock()
	known := poolKey != "" && strings.HasPrefix(poolKey, "qlk_") && f.poolKeys[poolKey]
	f.mu.Unlock()
	if !known {
		// Unknown, revoked, expired and foreign pool keys collapse into one
		// generic 401 (no existence oracle); the key never appears in the
		// error.
		writeFakeQuoteError(w, http.StatusUnauthorized, apierr.CodeUnauthenticated, "pool key rejected", nil)
		return
	}
	f.mu.Lock()
	f.sessionSeq++
	seq := f.sessionSeq
	model := f.contract.Workload.Model
	strategy := "cheapest" // the server-side default (decision D2)
	if req.Strategy != nil {
		strategy = string(*req.Strategy)
	}
	f.mu.Unlock()
	writeTestJSON(w, http.StatusCreated, map[string]any{
		"spec_version":        "1.1",
		"session_id":          fmt.Sprintf("ts_%04d", seq),
		"contract_id":         "ct_test01",
		"node_url":            "https://pd-01.cn-gd.ep.ql.example",
		"session_key":         fmt.Sprintf("qls_cn-gd_FAKE_SESSION_KEY_%04d", seq),
		"model":               model,
		"strategy":            strategy,
		"expires_at":          f.clock.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"session_ttl_seconds": 3600,
	})
}

func newSignedInTokenApp(t *testing.T, fake *fakeTokenAPI, clock *fakeClock, stdout, stderr *bytes.Buffer) *App {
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
		AgentID: "ag_1", AgentName: "token cli",
		APIOrigin:       fake.URL(),
		PrivateKeySeed:  base64.RawURLEncoding.EncodeToString(priv.Seed()),
		AccessToken:     tokenTestToken,
		RefreshToken:    "qlr_token_cli_refresh",
		AccessExpiresAt: clock.Now().Add(time.Hour),
		Scopes:          []string{"read", "lease"},
		PolicyVersion:   1,
	}
	if err := saveCredentials(store, creds); err != nil {
		t.Fatal(err)
	}
	return newTestApp(t, store, clock, stdout, stderr)
}

func assertTokenIdemKey(t *testing.T, idem string) {
	t.Helper()
	const prefix = "ag_1:"
	if !strings.HasPrefix(idem, prefix) {
		t.Fatalf("idempotency key = %q, want prefix %q", idem, prefix)
	}
	parsed, err := uuid.Parse(strings.TrimPrefix(idem, prefix))
	if err != nil || parsed.Version() != 7 {
		t.Fatalf("idempotency key suffix %q is not UUIDv7: %v", idem, err)
	}
}

func TestCLITokenContractCreateSignGet(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)}
	fake := newFakeTokenAPI(t, clock)
	defer fake.Close()
	var out, errOut bytes.Buffer
	app := newSignedInTokenApp(t, fake, clock, &out, &errOut)
	ctx := context.Background()

	// Create (JSON): signed POST with a fresh per-agent idempotency key.
	code := app.Run(ctx, []string{
		"--api", fake.URL(), "token", "contract", "create",
		"--region", "cn-gd", "--recipe", "rc-12", "--model", "DeepSeek-V4.1-Flash",
	})
	if code != ExitOK {
		t.Fatalf("create exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var created api.TokenContractResponse
	if err := json.Unmarshal(out.Bytes(), &created); err != nil {
		t.Fatalf("decode create JSON: %v (%s)", err, out.String())
	}
	if created.SpecVersion != api.N11 || created.ContractId != "ct_test01" ||
		string(created.Kind) != "flow" || created.State != "draft" ||
		created.Contract.SpecVersion != tokencontract.SpecVersion ||
		created.Contract.Region != "cn-gd" || created.Contract.Currency != "CNY" ||
		created.Contract.Workload.Model != "DeepSeek-V4.1-Flash" ||
		created.Contract.Pricing.Usage.Unit != tokencontract.UsageUnit ||
		created.LedgerSeq != nil ||
		!strings.HasPrefix(created.ContractHash, "sha256:") || len(created.ContractHash) != len("sha256:")+64 {
		t.Fatalf("create result = %+v", created)
	}
	reqs := fake.take()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	if reqs[0].method != http.MethodPost || reqs[0].path != "/v1/token-contracts" {
		t.Fatalf("request = %s %s, want POST /v1/token-contracts", reqs[0].method, reqs[0].path)
	}
	if reqs[0].authorize != "Bearer "+tokenTestToken {
		t.Fatalf("authorization = %q", reqs[0].authorize)
	}
	assertTokenIdemKey(t, reqs[0].idem)
	var createBody api.TokenContractCreateRequest
	if err := json.Unmarshal(reqs[0].body, &createBody); err != nil {
		t.Fatalf("decode create body: %v", err)
	}
	if string(createBody.Kind) != "flow" || createBody.Region != "cn-gd" || createBody.RecipeId != "rc-12" ||
		createBody.Model == nil || *createBody.Model != "DeepSeek-V4.1-Flash" {
		t.Fatalf("create body = %+v", createBody)
	}

	// Sign: fetch + Ed25519 lessee signature over the JCS body hash.
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "contract", "sign", "ct_test01"})
	if code != ExitOK {
		t.Fatalf("sign exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var signed api.TokenContractResponse
	if err := json.Unmarshal(out.Bytes(), &signed); err != nil {
		t.Fatalf("decode sign JSON: %v (%s)", err, out.String())
	}
	if signed.State != "signed" || signed.LedgerSeq == nil || int64(*signed.LedgerSeq) != 1 {
		t.Fatalf("sign result = %+v", signed)
	}
	reqs = fake.take()
	if len(reqs) != 2 || reqs[0].method != http.MethodGet || reqs[0].path != "/v1/token-contracts/ct_test01" ||
		reqs[1].method != http.MethodPost || reqs[1].path != "/v1/token-contracts/ct_test01/sign" {
		t.Fatalf("sign requests = %+v", reqs)
	}
	assertTokenIdemKey(t, reqs[1].idem)
	var signBody api.TokenContractSignRequest
	if err := json.Unmarshal(reqs[1].body, &signBody); err != nil {
		t.Fatalf("decode sign body: %v", err)
	}
	rawSig, err := base64.RawURLEncoding.DecodeString(signBody.LesseeSig)
	if err != nil || len(rawSig) != ed25519.SignatureSize {
		t.Fatalf("lessee_sig malformed: %v", err)
	}
	fake.mu.Lock()
	pub := fake.pub
	fake.mu.Unlock()
	bodyHash, err := tokencontract.Hash(fake.contract)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), bodyHash[:], rawSig) {
		t.Fatal("lessee_sig does not verify over the JCS body hash with the stored agent key")
	}

	// Signing an already-signed contract is an API error (409).
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "contract", "sign", "ct_test01"})
	if code != ExitAPIError {
		t.Fatalf("re-sign exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"code":"INVALID_STATE_TRANSITION"`) {
		t.Fatalf("re-sign error output = %s", out.String())
	}
	if strings.TrimSpace(errOut.String()) != "" {
		t.Errorf("API error also written to stderr: %s", errOut.String())
	}

	// Get (JSON).
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "contract", "get", "ct_test01"})
	if code != ExitOK {
		t.Fatalf("get exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var got api.TokenContractResponse
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode get JSON: %v (%s)", err, out.String())
	}
	if got.ContractId != "ct_test01" || got.State != "signed" || got.ContractHash != created.ContractHash {
		t.Fatalf("get result = %+v", got)
	}

	// Get (md).
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "--format", "md", "token", "contract", "get", "ct_test01"})
	if code != ExitOK {
		t.Fatalf("get md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "# Token contract ct_test01") || !strings.Contains(out.String(), "- State: signed") {
		t.Fatalf("get md output = %s", out.String())
	}

	// Create (md): draft state, sign instructions, table-cell escaping.
	out.Reset()
	code = app.Run(ctx, []string{
		"--api", fake.URL(), "--format", "md", "token", "contract", "create",
		"--region", "cn-gd", "--recipe", "rc-12", "--model", "evil | model",
	})
	if code != ExitOK {
		t.Fatalf("create md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "# Token contract ct_test01") ||
		!strings.Contains(out.String(), "- State: draft") ||
		!strings.Contains(out.String(), "evil \\| model") ||
		!strings.Contains(out.String(), "butler token contract sign ct_test01") {
		t.Fatalf("create md output = %s", out.String())
	}
	if strings.Contains(out.String(), "evil | model") {
		t.Fatalf("create md contains unescaped model: %s", out.String())
	}

	// Get of a contract the agent does not own: API 404, exit 4.
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "contract", "get", "ct_unknown"})
	if code != ExitAPIError {
		t.Fatalf("unknown get exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"http":404`) || !strings.Contains(out.String(), `"code":"INTERNAL"`) {
		t.Fatalf("unknown get error output = %s", out.String())
	}
	if strings.TrimSpace(errOut.String()) != "" {
		t.Errorf("API error also written to stderr: %s", errOut.String())
	}
}

func TestCLITokenPlanContractCreateSignGet(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)}
	fake := newFakeTokenAPI(t, clock)
	defer fake.Close()
	var out, errOut bytes.Buffer
	app := newSignedInTokenApp(t, fake, clock, &out, &errOut)
	ctx := context.Background()

	planArgs := []string{
		"--kind", "plan", "--region", "cn-gd", "--recipe", "rc-12",
		"--quota-in", "100000000", "--quota-out", "10000000", "--quota-cache", "3000",
		"--valid-days", "30", "--max-concurrency", "4", "--max-context", "300000",
		"--overflow-policy", "hard_stop", "--benchmark-id", fakeWorkloadBenchmark,
	}

	// Create (JSON): signed POST carrying the signed plan term; the request
	// never carries a price or plan-object field (the price is
	// server-computed and signed in at create).
	code := app.Run(ctx, append([]string{"--api", fake.URL(), "token", "contract", "create"}, planArgs...))
	if code != ExitOK {
		t.Fatalf("plan create exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var created api.TokenContractResponse
	if err := json.Unmarshal(out.Bytes(), &created); err != nil {
		t.Fatalf("decode plan create JSON: %v (%s)", err, out.String())
	}
	if string(created.Kind) != "plan" || created.State != "draft" ||
		created.PlanState != nil || created.LedgerSeq != nil {
		t.Fatalf("plan create result = %+v", created)
	}
	p := created.Contract.Plan
	if p == nil {
		t.Fatalf("plan create response has no plan term: %+v", created)
	}
	if p.Quota.In != 100000000 || p.Quota.Out != 10000000 || p.Quota.Cache != 3000 ||
		p.ValidDays != 30 || p.MaxConcurrency != 4 || p.MaxContext != 300000 ||
		string(p.OverflowPolicy) != "hard_stop" ||
		p.Price.Amount != "69.00" || p.Price.Currency != "CNY" ||
		p.ThroughputGuarantee.BenchmarkId != fakeWorkloadBenchmark ||
		p.ThroughputGuarantee.WindowMinutes != 60 ||
		len(p.ThroughputGuarantee.CreditTiers) != 5 {
		t.Fatalf("plan term = %+v", p)
	}
	reqs := fake.take()
	if len(reqs) != 1 || reqs[0].method != http.MethodPost || reqs[0].path != "/v1/token-contracts" {
		t.Fatalf("plan create requests = %+v", reqs)
	}
	assertTokenIdemKey(t, reqs[0].idem)
	var bodyMap map[string]any
	if err := json.Unmarshal(reqs[0].body, &bodyMap); err != nil {
		t.Fatalf("decode plan create body: %v", err)
	}
	for _, banned := range []string{"price", "plan"} {
		if _, ok := bodyMap[banned]; ok {
			t.Fatalf("plan create request body carries a %q key: %s", banned, reqs[0].body)
		}
	}
	var createBody api.TokenContractCreateRequest
	if err := json.Unmarshal(reqs[0].body, &createBody); err != nil {
		t.Fatalf("decode plan create body into struct: %v", err)
	}
	if string(createBody.Kind) != "plan" || createBody.Region != "cn-gd" || createBody.RecipeId != "rc-12" ||
		createBody.QuotaIn == nil || *createBody.QuotaIn != 100000000 ||
		createBody.QuotaOut == nil || *createBody.QuotaOut != 10000000 ||
		createBody.QuotaCache == nil || *createBody.QuotaCache != 3000 ||
		createBody.ValidDays == nil || *createBody.ValidDays != 30 ||
		createBody.MaxConcurrency == nil || *createBody.MaxConcurrency != 4 ||
		createBody.MaxContext == nil || *createBody.MaxContext != 300000 ||
		createBody.OverflowPolicy == nil || string(*createBody.OverflowPolicy) != "hard_stop" ||
		createBody.BenchmarkId == nil || *createBody.BenchmarkId != fakeWorkloadBenchmark {
		t.Fatalf("plan create body = %+v", createBody)
	}

	// Create (md): draft plan, plan-term section with the server-computed
	// price, sign instructions; a draft has no plan state section.
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, append([]string{"--api", fake.URL(), "--format", "md", "token", "contract", "create"}, planArgs...))
	if code != ExitOK {
		t.Fatalf("plan create md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	md := out.String()
	for _, want := range []string{
		"# Token contract ct_test01", "- Kind: plan", "- State: draft",
		"## Plan term (draft)",
		"- Price: 69.00 CNY (server-computed, signed at sign; purchase happens at sign)",
		"- Quota: in 100000000 / out 10000000 / cache 3000",
		"- Valid days: 30", "- Max concurrency: 4", "- Max context: 300000",
		"- Overflow policy: hard_stop",
		"window 60 min, benchmark " + fakeWorkloadBenchmark,
		"min decode 98.5 tok/s, max TTFT 12.5 ms",
		"butler token contract sign ct_test01",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("plan create md missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "## Plan state") {
		t.Fatalf("draft plan md must not show a plan state section:\n%s", md)
	}
	fake.take()

	// Sign: the local JCS hash recomputed over the fetched plan body must
	// match the server-reported hash (fail-closed otherwise); the plan
	// purchase happens at sign, so the response carries the plan state.
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "contract", "sign", "ct_test01"})
	if code != ExitOK {
		t.Fatalf("plan sign exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var signed api.TokenContractResponse
	if err := json.Unmarshal(out.Bytes(), &signed); err != nil {
		t.Fatalf("decode plan sign JSON: %v (%s)", err, out.String())
	}
	signOut := out.String()
	if signed.State != "signed" || signed.LedgerSeq == nil || int64(*signed.LedgerSeq) != 1 {
		t.Fatalf("plan sign result = %+v", signed)
	}
	ps := signed.PlanState
	if ps == nil {
		t.Fatalf("plan sign response has no plan_state: %+v", signed)
	}
	if ps.QuotaInTotal != 100000000 || ps.QuotaInRemaining != 100000000 ||
		ps.QuotaOutTotal != 10000000 || ps.QuotaOutRemaining != 10000000 ||
		ps.QuotaCacheTotal != 3000 || ps.QuotaCacheRemaining != 3000 ||
		!ps.ValidUntil.Equal(clock.Now().AddDate(0, 0, 30)) ||
		!ps.PurchasedAt.Equal(clock.Now()) || ps.Throttled ||
		string(ps.OverflowPolicy) != "hard_stop" || ps.MaxConcurrency != 4 || ps.MaxContext != 300000 {
		t.Fatalf("plan state = %+v", ps)
	}
	g := ps.Guarantee
	if g == nil || g.WindowMinutes != 60 || g.BenchmarkId == nil || *g.BenchmarkId != fakeWorkloadBenchmark ||
		g.MinDecodeTokS == nil || *g.MinDecodeTokS != "98.5" ||
		g.MaxTtftMs == nil || *g.MaxTtftMs != "12.5" ||
		g.CreditTiers == nil || len(*g.CreditTiers) != 5 {
		t.Fatalf("plan guarantee = %+v", ps.Guarantee)
	}
	reqs = fake.take()
	if len(reqs) != 2 || reqs[0].method != http.MethodGet || reqs[0].path != "/v1/token-contracts/ct_test01" ||
		reqs[1].method != http.MethodPost || reqs[1].path != "/v1/token-contracts/ct_test01/sign" {
		t.Fatalf("plan sign requests = %+v", reqs)
	}
	assertTokenIdemKey(t, reqs[1].idem)
	var signBody api.TokenContractSignRequest
	if err := json.Unmarshal(reqs[1].body, &signBody); err != nil {
		t.Fatalf("decode plan sign body: %v", err)
	}
	rawSig, err := base64.RawURLEncoding.DecodeString(signBody.LesseeSig)
	if err != nil || len(rawSig) != ed25519.SignatureSize {
		t.Fatalf("plan lessee_sig malformed: %v", err)
	}
	// Independent re-verification: the lessee signature must cover the JCS
	// hash of the FULL plan body (quota, limits, price, guarantee included).
	fake.mu.Lock()
	planBody, pub := fake.contract, fake.pub
	fake.mu.Unlock()
	planHash, err := tokencontract.Hash(planBody)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), planHash[:], rawSig) {
		t.Fatal("plan lessee_sig does not verify over the JCS hash of the plan body")
	}

	// Get (JSON): raw response including plan_state.
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "contract", "get", "ct_test01"})
	if code != ExitOK {
		t.Fatalf("plan get exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var got api.TokenContractResponse
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode plan get JSON: %v (%s)", err, out.String())
	}
	getOut := out.String()
	if got.ContractId != "ct_test01" || got.State != "signed" ||
		got.PlanState == nil || got.Contract.Plan == nil ||
		got.PlanState.QuotaInRemaining != 100000000 || got.PlanState.QuotaCacheRemaining != 3000 {
		t.Fatalf("plan get result = %+v", got)
	}

	// Get (md): plan term + plan state sections (quota remaining, valid_until,
	// throttled, guarantee).
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "--format", "md", "token", "contract", "get", "ct_test01"})
	if code != ExitOK {
		t.Fatalf("plan get md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	md = out.String()
	for _, want := range []string{
		"# Token contract ct_test01", "- Kind: plan", "- State: signed",
		"## Plan term (signed)",
		"- Price: 69.00 CNY (server-computed; signed and purchased at sign)",
		"## Plan state",
		"- Purchased at: " + clock.Now().UTC().Format(time.RFC3339),
		"- Valid until: " + clock.Now().AddDate(0, 0, 30).UTC().Format(time.RFC3339),
		"- Quota remaining: in 100000000/100000000, out 10000000/10000000, cache 3000/3000",
		"- Throttled: no", "- Overflow policy: hard_stop",
		"- Max concurrency: 4", "- Max context: 300000",
		"- Guarantee: window 60 min, benchmark " + fakeWorkloadBenchmark + ", min decode 98.5 tok/s, max TTFT 12.5 ms",
		"decode_shortfall_pct≥0→10%", "ttft_ratio≥1.1→25%", "ttft_ratio≥1.25→50%",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("plan get md missing %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "Refunded at") {
		t.Fatalf("live plan md must not show a refund:\n%s", md)
	}
	fake.take()

	// Plan pool keys/sessions use the unchanged B1 commands: the key scope
	// equals the contract kind.
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "key", "create", "ct_test01"})
	if code != ExitOK {
		t.Fatalf("plan key create exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var issued api.PoolKeyIssuedResponse
	if err := json.Unmarshal(out.Bytes(), &issued); err != nil {
		t.Fatalf("decode plan key create: %v (%s)", err, out.String())
	}
	if issued.ApiKey != "qlk_cn-gd_FAKE_POOL_KEY_0001" || string(issued.ScopeKind) != "plan" || issued.ContractId != "ct_test01" {
		t.Fatalf("plan key create result = %+v", issued)
	}
	poolKey := issued.ApiKey
	reqs = fake.take()
	assertTokenIdemKey(t, reqs[0].idem)

	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "session", "--pool-key", poolKey})
	if code != ExitOK {
		t.Fatalf("plan session exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var sess api.TokenSessionResponse
	if err := json.Unmarshal(out.Bytes(), &sess); err != nil {
		t.Fatalf("decode plan session: %v (%s)", err, out.String())
	}
	if sess.SessionId != "ts_0001" || sess.ContractId != "ct_test01" || sess.SessionKey != "qls_cn-gd_FAKE_SESSION_KEY_0001" {
		t.Fatalf("plan session result = %+v", sess)
	}
	if n := strings.Count(out.String(), sess.SessionKey); n != 1 {
		t.Fatalf("plan session_key appears %d times, want exactly 1:\n%s", n, out.String())
	}
	fake.take()

	// No secret material in the contract outputs (pool keys and session
	// keys are show-once values of their own commands).
	for name, stream := range map[string]string{
		"sign": signOut, "get": getOut, "get md": md,
	} {
		for _, prefix := range []string{"qlk_", "qls_"} {
			if strings.Contains(stream, prefix) {
				t.Fatalf("plan %s output leaked secret material %q:\n%s", name, prefix, stream)
			}
		}
	}
	if strings.Contains(errOut.String(), "qlk_") || strings.Contains(errOut.String(), "qls_") {
		t.Fatalf("plan stderr leaked secret material: %s", errOut.String())
	}

	// Plan create with the minimal combination: explicit --quota-cache 0,
	// no --benchmark-id (server uses the workload's pinned benchmark),
	// overflow flow.
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, []string{
		"--api", fake.URL(), "token", "contract", "create",
		"--kind", "plan", "--region", "cn-gd", "--recipe", "rc-12",
		"--quota-in", "1000", "--quota-out", "100", "--quota-cache", "0",
		"--valid-days", "1", "--max-concurrency", "1", "--max-context", "1",
		"--overflow-policy", "flow",
	})
	if code != ExitOK {
		t.Fatalf("plan create minimal exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var created2 api.TokenContractResponse
	if err := json.Unmarshal(out.Bytes(), &created2); err != nil {
		t.Fatalf("decode minimal plan create: %v (%s)", err, out.String())
	}
	if created2.Contract.Plan == nil || created2.Contract.Plan.Quota.Cache != 0 ||
		string(created2.Contract.Plan.OverflowPolicy) != "flow" ||
		created2.Contract.Plan.ThroughputGuarantee.BenchmarkId != fakeWorkloadBenchmark ||
		created2.Contract.Plan.Price.Amount != "69.00" {
		t.Fatalf("minimal plan create result = %+v", created2)
	}
	reqs = fake.take()
	var bodyMap2 map[string]any
	if err := json.Unmarshal(reqs[0].body, &bodyMap2); err != nil {
		t.Fatalf("decode minimal plan body: %v", err)
	}
	if _, ok := bodyMap2["benchmark_id"]; ok {
		t.Fatalf("minimal plan create sent a benchmark_id: %s", reqs[0].body)
	}
	if v, ok := bodyMap2["quota_cache"]; !ok || v != float64(0) {
		t.Fatalf("minimal plan create quota_cache = %v (%s), want 0 present", v, reqs[0].body)
	}
}

// TestPlanStateMDThrottledCopy pins the B2-10 fix-round-1 copy: `throttled`
// is GATEWAY-ONLY — session admission still accepts sessions for a throttled
// plan (the admission predicate never reads plan_quotas.throttled), while the
// gateway answers 429 CAP_REACHED to requests from the plan's sessions until
// the plan is settled (the flag clears at settlement). The md must not claim
// "sessions are rejected".
func TestPlanStateMDThrottledCopy(t *testing.T) {
	var r api.TokenContractResponse
	body := `{
		"plan_state": {
			"purchased_at": "2026-12-20T04:00:00Z",
			"valid_until": "2027-01-19T04:00:00Z",
			"quota_in_remaining": 0, "quota_in_total": 100,
			"quota_out_remaining": 0, "quota_out_total": 200,
			"quota_cache_remaining": 0, "quota_cache_total": 300,
			"overflow_policy": "hard_stop",
			"max_concurrency": 4,
			"max_context": 32768,
			"throttled": true
		}
	}`
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatalf("decode plan state: %v", err)
	}
	if r.PlanState == nil || !r.PlanState.Throttled {
		t.Fatalf("plan state = %+v, want throttled=true", &r)
	}
	var b strings.Builder
	writePlanStateMD(&b, &r)
	out := b.String()
	const want = "- Throttled: yes (zero remaining; requests from this plan's sessions get 429 CAP_REACHED until settlement)"
	if !strings.Contains(out, want) {
		t.Fatalf("throttled md line missing %q in:\n%s", want, out)
	}
	if strings.Contains(out, "sessions are rejected") {
		t.Fatalf("md still claims sessions are rejected:\n%s", out)
	}
}

func TestCLITokenKeyLifecycle(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)}
	fake := newFakeTokenAPI(t, clock)
	defer fake.Close()
	var out, errOut bytes.Buffer
	app := newSignedInTokenApp(t, fake, clock, &out, &errOut)
	ctx := context.Background()

	if code := app.Run(ctx, []string{
		"--api", fake.URL(), "token", "contract", "create",
		"--region", "cn-gd", "--recipe", "rc-12",
	}); code != ExitOK {
		t.Fatalf("create exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}

	// Pool keys require a signed contract.
	out.Reset()
	errOut.Reset()
	code := app.Run(ctx, []string{"--api", fake.URL(), "token", "key", "create", "ct_test01"})
	if code != ExitAPIError {
		t.Fatalf("key create before sign exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"code":"INVALID_STATE_TRANSITION"`) {
		t.Fatalf("key create before sign error = %s", out.String())
	}
	fake.take()

	if code := app.Run(ctx, []string{"--api", fake.URL(), "token", "contract", "sign", "ct_test01"}); code != ExitOK {
		t.Fatalf("sign exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	fake.take()

	// Key create with overlap + expiry (JSON): plaintext api_key shown once.
	future := clock.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, []string{
		"--api", fake.URL(), "token", "key", "create", "ct_test01",
		"--overlap-seconds", "3600", "--expires-at", future,
	})
	if code != ExitOK {
		t.Fatalf("key create exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var issued api.PoolKeyIssuedResponse
	if err := json.Unmarshal(out.Bytes(), &issued); err != nil {
		t.Fatalf("decode key create JSON: %v (%s)", err, out.String())
	}
	const key1 = "qlk_cn-gd_FAKE_POOL_KEY_0001"
	if issued.ApiKey != key1 || issued.KeyId != "ek_0001" || issued.Last4 != "4321" ||
		string(issued.ScopeKind) != "flow" || issued.ContractId != "ct_test01" || issued.Region != "cn-gd" ||
		issued.OverlapSeconds == nil || *issued.OverlapSeconds != 3600 || issued.ExpiresAt == nil {
		t.Fatalf("key create result = %+v", issued)
	}
	if n := strings.Count(out.String(), key1); n != 1 {
		t.Fatalf("api_key appears %d times in output, want exactly 1:\n%s", n, out.String())
	}
	reqs := fake.take()
	if len(reqs) != 1 || reqs[0].method != http.MethodPost || reqs[0].path != "/v1/token-contracts/ct_test01/keys" {
		t.Fatalf("key create requests = %+v", reqs)
	}
	assertTokenIdemKey(t, reqs[0].idem)
	var keyBody api.PoolKeyCreateRequest
	if err := json.Unmarshal(reqs[0].body, &keyBody); err != nil {
		t.Fatalf("decode key create body: %v", err)
	}
	if keyBody.OverlapSeconds == nil || *keyBody.OverlapSeconds != 3600 || keyBody.ExpiresAt == nil {
		t.Fatalf("key create body = %+v", keyBody)
	}
	wantExp, _ := time.Parse(time.RFC3339, future)
	if !keyBody.ExpiresAt.UTC().Equal(wantExp) {
		t.Fatalf("key create expires_at = %v, want %v", keyBody.ExpiresAt.UTC(), wantExp)
	}

	// Key create with no flags: server defaults (no overlap/expires sent).
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "key", "create", "ct_test01"})
	if code != ExitOK {
		t.Fatalf("key create default exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var issued2 api.PoolKeyIssuedResponse
	if err := json.Unmarshal(out.Bytes(), &issued2); err != nil {
		t.Fatalf("decode key create default: %v", err)
	}
	if issued2.ApiKey != "qlk_cn-gd_FAKE_POOL_KEY_0002" || issued2.OverlapSeconds != nil || issued2.ExpiresAt != nil {
		t.Fatalf("key create default result = %+v", issued2)
	}
	reqs = fake.take()
	var keyBody2 api.PoolKeyCreateRequest
	if err := json.Unmarshal(reqs[0].body, &keyBody2); err != nil {
		t.Fatalf("decode default body: %v", err)
	}
	if keyBody2.OverlapSeconds != nil || keyBody2.ExpiresAt != nil {
		t.Fatalf("default body = %+v, want no overlap/expires", keyBody2)
	}

	// Key create (md): labelled shown-once, key appears exactly once.
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "--format", "md", "token", "key", "create", "ct_test01"})
	if code != ExitOK {
		t.Fatalf("key create md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	const key3 = "qlk_cn-gd_FAKE_POOL_KEY_0003"
	if !strings.Contains(out.String(), "# Pool key ek_0003") ||
		!strings.Contains(out.String(), "shown once") ||
		!strings.Contains(out.String(), key3) ||
		!strings.Contains(out.String(), "butler token session --pool-key") {
		t.Fatalf("key create md output = %s", out.String())
	}
	if n := strings.Count(out.String(), key3); n != 1 {
		t.Fatalf("md api_key appears %d times, want exactly 1:\n%s", n, out.String())
	}
	fake.take()

	// Key list (JSON): metadata only, no secret material.
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "key", "list", "ct_test01"})
	if code != ExitOK {
		t.Fatalf("key list exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var listed api.PoolKeyListResponse
	if err := json.Unmarshal(out.Bytes(), &listed); err != nil {
		t.Fatalf("decode key list JSON: %v (%s)", err, out.String())
	}
	if listed.ContractId != "ct_test01" || listed.Region != "cn-gd" || string(listed.ScopeKind) != "flow" ||
		len(listed.Keys) != 3 || listed.Keys[0].KeyId != "ek_0001" || listed.Keys[0].Last4 != "4321" {
		t.Fatalf("key list result = %+v", listed)
	}
	for _, secret := range []string{key1, "qlk_cn-gd_FAKE_POOL_KEY_0002", key3, "api_key"} {
		if strings.Contains(out.String(), secret) {
			t.Fatalf("key list output leaked %q:\n%s", secret, out.String())
		}
	}

	// Key list (md): table, still no secrets.
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "--format", "md", "token", "key", "list", "ct_test01"})
	if code != ExitOK {
		t.Fatalf("key list md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "# Pool keys for ct_test01") ||
		!strings.Contains(out.String(), "| ek_0001 |") ||
		!strings.Contains(out.String(), "flow") {
		t.Fatalf("key list md output = %s", out.String())
	}
	fake.take()

	// Key revoke (JSON): signed DELETE with Idempotency-Key.
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "key", "revoke", "ct_test01", "ek_0001"})
	if code != ExitOK {
		t.Fatalf("key revoke exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"status":"revoked"`) ||
		!strings.Contains(out.String(), `"contract_id":"ct_test01"`) ||
		!strings.Contains(out.String(), `"key_id":"ek_0001"`) {
		t.Fatalf("key revoke output = %s", out.String())
	}
	reqs = fake.take()
	if len(reqs) != 1 || reqs[0].method != http.MethodDelete ||
		reqs[0].path != "/v1/token-contracts/ct_test01/keys/ek_0001" {
		t.Fatalf("key revoke requests = %+v", reqs)
	}
	assertTokenIdemKey(t, reqs[0].idem)

	// Key revoke (md).
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "--format", "md", "token", "key", "revoke", "ct_test01", "ek_0001"})
	if code != ExitOK {
		t.Fatalf("key revoke md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "Revoked pool key ek_0001 on contract ct_test01") {
		t.Fatalf("key revoke md output = %s", out.String())
	}
}

func TestCLITokenSession(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)}
	fake := newFakeTokenAPI(t, clock)
	defer fake.Close()
	var out, errOut bytes.Buffer
	app := newSignedInTokenApp(t, fake, clock, &out, &errOut)
	ctx := context.Background()

	if code := app.Run(ctx, []string{
		"--api", fake.URL(), "token", "contract", "create",
		"--region", "cn-gd", "--recipe", "rc-12",
	}); code != ExitOK {
		t.Fatalf("create exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if code := app.Run(ctx, []string{"--api", fake.URL(), "token", "contract", "sign", "ct_test01"}); code != ExitOK {
		t.Fatalf("sign exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	out.Reset()
	code := app.Run(ctx, []string{"--api", fake.URL(), "token", "key", "create", "ct_test01"})
	if code != ExitOK {
		t.Fatalf("key create exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	const poolKey = "qlk_cn-gd_FAKE_POOL_KEY_0001"
	if !strings.Contains(out.String(), poolKey) {
		t.Fatalf("key create output missing pool key: %s", out.String())
	}
	fake.take()

	// Session (JSON): signed POST /v1/token/sessions, session key shown once.
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "session", "--pool-key", poolKey})
	if code != ExitOK {
		t.Fatalf("session exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	var sess api.TokenSessionResponse
	if err := json.Unmarshal(out.Bytes(), &sess); err != nil {
		t.Fatalf("decode session JSON: %v (%s)", err, out.String())
	}
	const sessKey = "qls_cn-gd_FAKE_SESSION_KEY_0001"
	if sess.SessionId != "ts_0001" || sess.ContractId != "ct_test01" ||
		sess.NodeUrl != "https://pd-01.cn-gd.ep.ql.example" || sess.SessionKey != sessKey ||
		sess.Model != "DeepSeek-V4.1-Flash" || sess.SessionTtlSeconds != 3600 ||
		!sess.ExpiresAt.Equal(clock.Now().Add(time.Hour)) {
		t.Fatalf("session result = %+v", sess)
	}
	if n := strings.Count(out.String(), sessKey); n != 1 {
		t.Fatalf("session_key appears %d times in output, want exactly 1:\n%s", n, out.String())
	}
	reqs := fake.take()
	if len(reqs) != 1 || reqs[0].method != http.MethodPost || reqs[0].path != "/v1/token/sessions" {
		t.Fatalf("session requests = %+v", reqs)
	}
	assertTokenIdemKey(t, reqs[0].idem)
	var sessBody api.TokenSessionCreateRequest
	if err := json.Unmarshal(reqs[0].body, &sessBody); err != nil {
		t.Fatalf("decode session body: %v", err)
	}
	if sessBody.PoolKey != poolKey || sessBody.TtlSeconds != nil || sessBody.Strategy != nil {
		t.Fatalf("session body = %+v, want pool key only — the strategy field is omitted when the flag is absent", sessBody)
	}

	// Session (md): OpenAI-compatible export, key shown once.
	out.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "--format", "md", "token", "session", "--pool-key", poolKey})
	if code != ExitOK {
		t.Fatalf("session md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	const sessKey2 = "qls_cn-gd_FAKE_SESSION_KEY_0002"
	if !strings.Contains(out.String(), "# Token session ts_0002") ||
		!strings.Contains(out.String(), "- Model: DeepSeek-V4.1-Flash") ||
		!strings.Contains(out.String(), "shown once") ||
		!strings.Contains(out.String(), "export OPENAI_BASE_URL=https://pd-01.cn-gd.ep.ql.example") ||
		!strings.Contains(out.String(), "export OPENAI_API_KEY="+sessKey2) {
		t.Fatalf("session md output = %s", out.String())
	}
	if n := strings.Count(out.String(), sessKey2); n != 1 {
		t.Fatalf("md session_key appears %d times, want exactly 1:\n%s", n, out.String())
	}

	// Rejected pool key: generic API 401, exit 4, no key material in output.
	out.Reset()
	errOut.Reset()
	const rejected = "qlk_cn-gd_REJECTED_POOL_KEY_9999"
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "session", "--pool-key", rejected})
	if code != ExitAPIError {
		t.Fatalf("rejected session exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), `"code":"UNAUTHENTICATED"`) {
		t.Fatalf("rejected session error output = %s", out.String())
	}
	for _, stream := range []string{out.String(), errOut.String()} {
		if strings.Contains(stream, rejected) {
			t.Fatalf("rejected pool key leaked into output: %s", stream)
		}
	}
	if strings.TrimSpace(errOut.String()) != "" {
		t.Errorf("API error also written to stderr: %s", errOut.String())
	}

	// The strategy flag (DESIGN §8.8/§10.3, decision D2): each valid value
	// is sent in the request body (session-sticky — it applies at creation
	// only); the omitted case (the field absent) is asserted on the first
	// session above.
	drained := fake.take() // the md + rejected requests above
	if len(drained) != 2 {
		t.Fatalf("drain requests = %d, want 2", len(drained))
	}
	for _, want := range []string{"cheapest", "best_value", "strongest", "fastest"} {
		out.Reset()
		errOut.Reset()
		code = app.Run(ctx, []string{"--api", fake.URL(), "token", "session", "--pool-key", poolKey, "--strategy", want})
		if code != ExitOK {
			t.Fatalf("strategy %s exit=%d stdout=%s stderr=%s", want, code, out.String(), errOut.String())
		}
		stratReqs := fake.take()
		if len(stratReqs) != 1 || stratReqs[0].method != http.MethodPost || stratReqs[0].path != "/v1/token/sessions" {
			t.Fatalf("strategy %s requests = %+v", want, stratReqs)
		}
		var stratBody api.TokenSessionCreateRequest
		if err := json.Unmarshal(stratReqs[0].body, &stratBody); err != nil {
			t.Fatalf("strategy %s decode body: %v (%s)", want, err, stratReqs[0].body)
		}
		if stratBody.PoolKey != poolKey || stratBody.Strategy == nil || string(*stratBody.Strategy) != want {
			t.Fatalf("strategy %s body = %+v, want the flag value sent in the body", want, stratBody)
		}
	}
	// md: the server-echoed strategy is rendered (DESIGN §10.3).
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "--format", "md", "token", "session", "--pool-key", poolKey, "--strategy", "strongest"})
	if code != ExitOK {
		t.Fatalf("strategy md exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "- Strategy: strongest") {
		t.Fatalf("md output missing the strategy line: %s", out.String())
	}
	if reqs := fake.take(); len(reqs) != 1 || reqs[0].path != "/v1/token/sessions" {
		t.Fatalf("md strategy requests = %+v, want the one session request", reqs)
	}
	// Invalid strategy: local error, exit 2, nothing signed or sent.
	out.Reset()
	errOut.Reset()
	code = app.Run(ctx, []string{"--api", fake.URL(), "token", "session", "--pool-key", poolKey, "--strategy", "pinned"})
	if code != ExitUsage {
		t.Fatalf("invalid strategy exit=%d, want %d; stderr=%s stdout=%s", code, ExitUsage, errOut.String(), out.String())
	}
	if !strings.Contains(errOut.String(), `--strategy must be "cheapest", "best_value", "strongest" or "fastest"`) {
		t.Fatalf("invalid strategy stderr = %q", errOut.String())
	}
	if reqs := fake.take(); len(reqs) != 0 {
		t.Fatalf("invalid strategy must not send a request: %+v", reqs)
	}
}

func TestCLITokenLocalValidationExitCodes(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)}
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	var out, errOut bytes.Buffer
	app := newTestApp(t, store, clock, &out, &errOut)
	ctx := context.Background()

	// Plan-flag combinations (B2-09): the base plan flag set plus helpers to
	// drop one required flag or override one value.
	planFlags := []string{"--quota-in", "100", "--quota-out", "100", "--quota-cache", "0",
		"--valid-days", "30", "--max-concurrency", "1", "--max-context", "100",
		"--overflow-policy", "flow"}
	planBase := []string{"token", "contract", "create", "--region", "cn-gd", "--recipe", "rc-1", "--kind", "plan"}
	dropFlag := func(name string) []string {
		out := append([]string(nil), planBase...)
		for i := 0; i < len(planFlags); i++ {
			if planFlags[i] == name {
				i++
				continue
			}
			out = append(out, planFlags[i])
		}
		return out
	}
	withFlag := func(name, value string) []string {
		out := append([]string(nil), planBase...)
		for i := 0; i < len(planFlags); i++ {
			if planFlags[i] == name {
				out = append(out, name, value)
				i++
				continue
			}
			out = append(out, planFlags[i])
		}
		return out
	}

	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"create missing flags", []string{"token", "contract", "create"}, "--region is required"},
		{"create missing recipe", []string{"token", "contract", "create", "--region", "cn-gd"}, "--recipe is required"},
		{"sign missing id", []string{"token", "contract", "sign"}, "arg(s)"},
		{"get missing id", []string{"token", "contract", "get"}, "arg(s)"},
		{"key create missing id", []string{"token", "key", "create"}, "arg(s)"},
		{"key create overlap too large", []string{"token", "key", "create", "ct_1", "--overlap-seconds", "86401"}, "0 and 86400"},
		{"key create overlap negative", []string{"token", "key", "create", "ct_1", "--overlap-seconds", "-1"}, "0 and 86400"},
		{"key create bad overlap", []string{"token", "key", "create", "ct_1", "--overlap-seconds", "abc"}, "invalid argument"},
		{"key create bad expires format", []string{"token", "key", "create", "ct_1", "--expires-at", "notatime"}, "RFC3339"},
		{"key create past expires", []string{"token", "key", "create", "ct_1", "--expires-at", "2000-01-01T00:00:00Z"}, "future"},
		{"key list missing id", []string{"token", "key", "list"}, "arg(s)"},
		{"key revoke one arg", []string{"token", "key", "revoke", "ct_1"}, "arg(s)"},
		{"session missing pool key", []string{"token", "session"}, "--pool-key is required"},
		{"session empty pool key", []string{"token", "session", "--pool-key", "  "}, "--pool-key is required"},
		{"session not a pool key", []string{"token", "session", "--pool-key", "qla_notapoolkey_1234567890"}, "qlk_"},
		{"session not logged in", []string{"token", "session", "--pool-key", "qlk_cn-gd_VALIDLOOKING_0123456789"}, "not logged in"},
		{"session bad strategy", []string{"token", "session", "--pool-key", "qlk_cn-gd_VALIDLOOKING_0123456789", "--strategy", "pinned"}, `--strategy must be "cheapest", "best_value", "strongest" or "fastest"`},
		// B2-09: plan kind + plan flag validation (all exit 2, no request sent).
		{"bad kind", []string{"token", "contract", "create", "--region", "cn-gd", "--recipe", "rc-1", "--kind", "rental"}, `--kind must be "flow" or "plan"`},
		{"plan missing quota-in", dropFlag("--quota-in"), "--quota-in is required with --kind plan"},
		{"plan missing quota-out", dropFlag("--quota-out"), "--quota-out is required with --kind plan"},
		{"plan missing quota-cache", dropFlag("--quota-cache"), "--quota-cache is required with --kind plan"},
		{"plan missing valid-days", dropFlag("--valid-days"), "--valid-days is required with --kind plan"},
		{"plan missing max-concurrency", dropFlag("--max-concurrency"), "--max-concurrency is required with --kind plan"},
		{"plan missing max-context", dropFlag("--max-context"), "--max-context is required with --kind plan"},
		{"plan missing overflow-policy", dropFlag("--overflow-policy"), "--overflow-policy is required with --kind plan"},
		{"plan quota-in zero", withFlag("--quota-in", "0"), "--quota-in must be between 1 and 1000000000000"},
		{"plan quota-in too big", withFlag("--quota-in", "1000000000001"), "--quota-in must be between 1 and 1000000000000"},
		{"plan quota-out zero", withFlag("--quota-out", "0"), "--quota-out must be between 1 and 1000000000000"},
		{"plan quota-cache negative", withFlag("--quota-cache", "-1"), "--quota-cache must be between 0 and 1000000000000"},
		{"plan valid-days zero", withFlag("--valid-days", "0"), "--valid-days must be between 1 and 365"},
		{"plan valid-days too big", withFlag("--valid-days", "366"), "--valid-days must be between 1 and 365"},
		{"plan max-concurrency zero", withFlag("--max-concurrency", "0"), "--max-concurrency must be between 1 and 1024"},
		{"plan max-concurrency too big", withFlag("--max-concurrency", "1025"), "--max-concurrency must be between 1 and 1024"},
		{"plan max-context zero", withFlag("--max-context", "0"), "--max-context must be at least 1"},
		{"plan bad overflow policy", withFlag("--overflow-policy", "bounce"), `--overflow-policy must be "flow" or "hard_stop"`},
		{"plan flag with flow kind", []string{"token", "contract", "create", "--region", "cn-gd", "--recipe", "rc-1", "--kind", "flow", "--quota-in", "100"}, "require --kind plan"},
		{"plan flag with default kind", []string{"token", "contract", "create", "--region", "cn-gd", "--recipe", "rc-1", "--quota-in", "100"}, "require --kind plan"},
		{"benchmark-id with flow kind", []string{"token", "contract", "create", "--region", "cn-gd", "--recipe", "rc-1", "--benchmark-id", "bm-1"}, "require --kind plan"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out.Reset()
			errOut.Reset()
			code := app.Run(ctx, append([]string{"--api", "http://127.0.0.1:9"}, tc.args...))
			if code != ExitUsage {
				t.Fatalf("exit=%d, want %d; stderr=%s stdout=%s", code, ExitUsage, errOut.String(), out.String())
			}
			if tc.wantErr != "" && !strings.Contains(errOut.String(), tc.wantErr) {
				t.Fatalf("stderr = %q, want it to contain %q", errOut.String(), tc.wantErr)
			}
			// Local validation must never echo the (secret) pool key.
			if strings.Contains(out.String()+errOut.String(), "notapoolkey_1234567890") ||
				strings.Contains(out.String()+errOut.String(), "VALIDLOOKING_0123456789") {
				t.Fatalf("pool key echoed in output: stdout=%s stderr=%s", out.String(), errOut.String())
			}
		})
	}
}

// flipLastHexChar returns the same well-formed "sha256:<64 hex>" string with
// its last hex digit changed, so the result still decodes to 32 bytes but is
// a different hash.
func flipLastHexChar(s string) string {
	if s[len(s)-1] == 'a' {
		return s[:len(s)-1] + "b"
	}
	return s[:len(s)-1] + "a"
}

// TestCLITokenSignFailClosed (v1.2 B1-09 follow-up): SignTokenContract must
// fail closed — never POST /v1/token-contracts/{id}/sign — when the
// server-reported hash is tampered with or malformed, or the fetched
// contract body does not validate. Error output is fixed and never echoes
// server-supplied material (hard rule 7: responses carry no instructions;
// untrusted text is not echoed).
func TestCLITokenSignFailClosed(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(f *fakeTokenAPI)
		wantErr string
	}{
		{
			name:    "tampered server hash",
			mutate:  func(f *fakeTokenAPI) { f.tamperHash = true },
			wantErr: "butler: contract hash mismatch between the fetched contract body and the server-reported hash; refusing to sign",
		},
		{
			name:    "malformed server hash",
			mutate:  func(f *fakeTokenAPI) { f.malformedHash = true },
			wantErr: "butler: the server-reported contract hash is malformed; refusing to sign",
		},
		{
			name: "invalid contract body",
			mutate: func(f *fakeTokenAPI) {
				f.corruptBody = func(c *tokencontract.TokenContract) { c.SpecVersion = "9.9" }
			},
			wantErr: "butler: the fetched contract body does not validate; refusing to sign",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := &fakeClock{t: time.Date(2026, 12, 20, 16, 0, 0, 0, time.UTC)}
			fake := newFakeTokenAPI(t, clock)
			defer fake.Close()
			tc.mutate(fake)
			var out, errOut bytes.Buffer
			app := newSignedInTokenApp(t, fake, clock, &out, &errOut)
			ctx := context.Background()

			code := app.Run(ctx, []string{
				"--api", fake.URL(), "token", "contract", "create",
				"--region", "cn-gd", "--recipe", "rc-12",
			})
			if code != ExitOK {
				t.Fatalf("create exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
			}
			fake.take() // Discard the create request; only sign requests count below.

			out.Reset()
			errOut.Reset()
			code = app.Run(ctx, []string{"--api", fake.URL(), "token", "contract", "sign", "ct_test01"})
			if code != ExitUsage {
				t.Fatalf("sign exit=%d, want %d (fail closed); stdout=%s stderr=%s", code, ExitUsage, out.String(), errOut.String())
			}
			if strings.TrimSpace(out.String()) != "" {
				t.Fatalf("failing sign wrote to stdout: %s", out.String())
			}
			if !strings.Contains(errOut.String(), tc.wantErr) {
				t.Fatalf("stderr = %q, want it to contain %q", errOut.String(), tc.wantErr)
			}
			// Server-supplied material is never echoed: the reported hash
			// string, and any body field value the server stuffed in.
			fake.mu.Lock()
			hashStr, specVersion := fake.hashStr, fake.contract.SpecVersion
			fake.mu.Unlock()
			if strings.Contains(errOut.String(), hashStr) {
				t.Fatalf("server-reported hash echoed in stderr: %s", errOut.String())
			}
			if specVersion == "9.9" && strings.Contains(errOut.String(), specVersion) {
				t.Fatalf("contract body material echoed in stderr: %s", errOut.String())
			}
			// Exactly one request may reach the server: the GET. No POST
			// /sign is ever issued.
			reqs := fake.take()
			if len(reqs) != 1 || reqs[0].method != http.MethodGet || reqs[0].path != "/v1/token-contracts/ct_test01" {
				t.Fatalf("sign issued requests %+v, want exactly [GET /v1/token-contracts/ct_test01]", reqs)
			}
		})
	}
}
