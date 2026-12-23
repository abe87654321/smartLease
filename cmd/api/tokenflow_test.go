package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/router"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

type fakeTokenflowService struct {
	createInputs []tokenflow.CreateInput
	createResult tokenflow.CreateResult
	createErr    error

	planCreateInputs []tokenflow.PlanCreateInput
	planCreateResult tokenflow.CreateResult
	planCreateErr    error

	signInputs []tokenflow.SignInput
	signResult tokenflow.SignResult
	signErr    error

	getInputs []tokenflow.GetInput
	getDetail tokenflow.Detail
	getErr    error

	sessionInputs []tokenflow.SessionInput
	sessionResult tokenflow.SessionResult
	sessionErr    error

	prefGetInputs []tokenflow.GetInput
	prefGetResult tokenflow.PreferenceView
	prefGetErr    error

	prefSetInputs []tokenflow.SetPreferenceInput
	prefSetResult tokenflow.PreferenceView
	prefSetErr    error

	changesInputs []tokenflow.RouteChangesInput
	changesResult tokenflow.RouteChangesResult
	changesErr    error
}

func (f *fakeTokenflowService) CreateFlow(_ context.Context, in tokenflow.CreateInput) (tokenflow.CreateResult, error) {
	f.createInputs = append(f.createInputs, in)
	return f.createResult, f.createErr
}
func (f *fakeTokenflowService) CreatePlan(_ context.Context, in tokenflow.PlanCreateInput) (tokenflow.CreateResult, error) {
	f.planCreateInputs = append(f.planCreateInputs, in)
	return f.planCreateResult, f.planCreateErr
}
func (f *fakeTokenflowService) Sign(_ context.Context, in tokenflow.SignInput) (tokenflow.SignResult, error) {
	f.signInputs = append(f.signInputs, in)
	return f.signResult, f.signErr
}
func (f *fakeTokenflowService) Get(_ context.Context, in tokenflow.GetInput) (tokenflow.Detail, error) {
	f.getInputs = append(f.getInputs, in)
	return f.getDetail, f.getErr
}
func (f *fakeTokenflowService) CreateSession(_ context.Context, in tokenflow.SessionInput) (tokenflow.SessionResult, error) {
	f.sessionInputs = append(f.sessionInputs, in)
	return f.sessionResult, f.sessionErr
}

func (f *fakeTokenflowService) GetRoutePreference(_ context.Context, in tokenflow.GetInput) (tokenflow.PreferenceView, error) {
	f.prefGetInputs = append(f.prefGetInputs, in)
	return f.prefGetResult, f.prefGetErr
}

func (f *fakeTokenflowService) SetRoutePreference(_ context.Context, in tokenflow.SetPreferenceInput) (tokenflow.PreferenceView, error) {
	f.prefSetInputs = append(f.prefSetInputs, in)
	return f.prefSetResult, f.prefSetErr
}

func (f *fakeTokenflowService) ListRouteChanges(_ context.Context, in tokenflow.RouteChangesInput) (tokenflow.RouteChangesResult, error) {
	f.changesInputs = append(f.changesInputs, in)
	return f.changesResult, f.changesErr
}

type tokenFlowTestEnv struct {
	handler http.Handler
	svc     *fakeTokenflowService
	priv    ed25519.PrivateKey
	token   string
	agent   string
	now     time.Time
}

func newTokenFlowTestEnv(t *testing.T, scopes ...string) *tokenFlowTestEnv {
	t.Helper()
	if len(scopes) == 0 {
		scopes = []string{"read", "lease"}
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeAuthStore()
	const token = "qla_tokenflow_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_tokenflow", WalletID: "w_tokenflow",
		Scopes: scopes, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	svc := &fakeTokenflowService{getErr: tokenflow.ErrContractNotFound}
	cfg := Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
	}
	cfg.tokenService = svc
	cfg.routeChoice = svc
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, cfg)
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &tokenFlowTestEnv{handler: h, svc: svc, priv: priv, token: token, agent: "ag_tokenflow", now: now}
}

func (e *tokenFlowTestEnv) do(t *testing.T, method, path string, raw []byte, headers map[string]string) (int, []byte) {
	t.Helper()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sig := auth.SignRequest(e.priv, e.agent, "app.ql.example", method, path, raw, e.token, e.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	var body io.Reader
	if raw != nil {
		body = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, body)
	if raw != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("X-QL-Agent-Sig", sig)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// doRec is do, but returns the full recorder for header assertions.
func (e *tokenFlowTestEnv) doRec(t *testing.T, method, path string, raw []byte, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sig := auth.SignRequest(e.priv, e.agent, "app.ql.example", method, path, raw, e.token, e.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	var body io.Reader
	if raw != nil {
		body = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, body)
	if raw != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("X-QL-Agent-Sig", sig)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func tokenFlowCreateRequestJSON(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"kind":      "flow",
		"region":    "cn-gd",
		"recipe_id": "rc-12",
		"model":     "DeepSeek-V4.1-Flash",
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sampleTokenContract() tokencontract.TokenContract {
	return tokencontract.TokenContract{
		ContractID:  "ct_flow1",
		SpecVersion: tokencontract.SpecVersion,
		Kind:        tokencontract.KindFlow,
		Region:      "cn-gd",
		Currency:    "CNY",
	}
}

func samplePlanContract() tokencontract.TokenContract {
	c := sampleTokenContract()
	c.ContractID = "ct_plan1"
	c.Kind = tokencontract.KindPlan
	return c
}

func TestCreateTokenContractEndpointDraft(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	env.svc.createResult = tokenflow.CreateResult{
		ContractID:   "ct_flow1",
		State:        tokenflow.StateDraft,
		Contract:     sampleTokenContract(),
		ContractHash: "sha256:" + strings.Repeat("ab", 32),
	}
	raw := tokenFlowCreateRequestJSON(t)
	status, body := env.do(t, http.MethodPost, "/v1/token-contracts", raw, map[string]string{"Idempotency-Key": "ag_tokenflow:create-1"})
	if status != http.StatusCreated {
		t.Fatalf("POST /v1/token-contracts status=%d body=%s", status, body)
	}
	var resp struct {
		SpecVersion  string                      `json:"spec_version"`
		ContractID   string                      `json:"contract_id"`
		Kind         string                      `json:"kind"`
		State        string                      `json:"state"`
		Contract     tokencontract.TokenContract `json:"contract"`
		ContractHash string                      `json:"contract_hash"`
		LedgerSeq    *int64                      `json:"ledger_seq"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode response: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || resp.ContractID != "ct_flow1" || resp.Kind != "flow" ||
		resp.State != "draft" || resp.Contract.ContractID != "ct_flow1" ||
		resp.ContractHash != "sha256:"+strings.Repeat("ab", 32) || resp.LedgerSeq != nil {
		t.Fatalf("response = %+v", resp)
	}
	if len(env.svc.createInputs) != 1 {
		t.Fatalf("create calls = %d", len(env.svc.createInputs))
	}
	in := env.svc.createInputs[0]
	if in.AgentID != "ag_tokenflow" || in.WalletID != "w_tokenflow" || in.Region != "cn-gd" ||
		in.RecipeID != "rc-12" || in.Model != "DeepSeek-V4.1-Flash" {
		t.Fatalf("create input = %+v", in)
	}
}

func TestSignTokenContractEndpoint(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	env.svc.signResult = tokenflow.SignResult{
		ContractID:   "ct_flow1",
		State:        tokenflow.StateSigned,
		Contract:     sampleTokenContract(),
		ContractHash: "sha256:" + strings.Repeat("cd", 32),
		LedgerSeq:    7,
	}
	raw, _ := json.Marshal(map[string]string{"lessee_sig": "c2lnYXR1cmU"})
	status, body := env.do(t, http.MethodPost, "/v1/token-contracts/ct_flow1/sign", raw, map[string]string{"Idempotency-Key": "ag_tokenflow:sign-1"})
	if status != http.StatusOK {
		t.Fatalf("POST sign status=%d body=%s", status, body)
	}
	var resp struct {
		SpecVersion  string `json:"spec_version"`
		ContractID   string `json:"contract_id"`
		State        string `json:"state"`
		ContractHash string `json:"contract_hash"`
		LedgerSeq    *int64 `json:"ledger_seq"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode response: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || resp.ContractID != "ct_flow1" || resp.State != "signed" ||
		resp.ContractHash != "sha256:"+strings.Repeat("cd", 32) || resp.LedgerSeq == nil || *resp.LedgerSeq != 7 {
		t.Fatalf("response = %+v", resp)
	}
	if len(env.svc.signInputs) != 1 {
		t.Fatalf("sign calls = %d", len(env.svc.signInputs))
	}
	in := env.svc.signInputs[0]
	if in.ContractID != "ct_flow1" || in.AgentID != "ag_tokenflow" || in.WalletID != "w_tokenflow" || in.LesseeSig != "c2lnYXR1cmU" {
		t.Fatalf("sign input = %+v", in)
	}

	// Missing lessee_sig -> 400 and service not called.
	status, body = env.do(t, http.MethodPost, "/v1/token-contracts/ct_flow1/sign", []byte(`{}`), map[string]string{"Idempotency-Key": "ag_tokenflow:sign-empty"})
	if status != http.StatusBadRequest || len(env.svc.signInputs) != 1 {
		t.Fatalf("empty sig status=%d body=%s calls=%d", status, body, len(env.svc.signInputs))
	}
}

func TestGetTokenContractEndpoint(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	env.svc.getErr = nil
	env.svc.getDetail = tokenflow.Detail{
		ContractID:   "ct_flow1",
		Kind:         "flow",
		State:        tokenflow.StateSigned,
		Contract:     sampleTokenContract(),
		ContractHash: "sha256:" + strings.Repeat("ef", 32),
		LedgerSeq:    3,
	}
	status, body := env.do(t, http.MethodGet, "/v1/token-contracts/ct_flow1", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", status, body)
	}
	var resp struct {
		ContractID   string `json:"contract_id"`
		Kind         string `json:"kind"`
		State        string `json:"state"`
		ContractHash string `json:"contract_hash"`
		LedgerSeq    *int64 `json:"ledger_seq"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode response: %v body=%s", err, body)
	}
	if resp.ContractID != "ct_flow1" || resp.Kind != "flow" || resp.State != "signed" ||
		resp.LedgerSeq == nil || *resp.LedgerSeq != 3 {
		t.Fatalf("response = %+v", resp)
	}
	if len(env.svc.getInputs) != 1 || env.svc.getInputs[0].ContractID != "ct_flow1" ||
		env.svc.getInputs[0].AgentID != "ag_tokenflow" || env.svc.getInputs[0].WalletID != "w_tokenflow" {
		t.Fatalf("get input = %+v", env.svc.getInputs)
	}

	// Cross-agent reads surface as 404.
	env.svc.getErr = tokenflow.ErrContractNotFound
	status, body = env.do(t, http.MethodGet, "/v1/token-contracts/ct_other", nil, nil)
	if status != http.StatusNotFound || decodeAPIErrorCode(t, body) != apierr.CodeInternal {
		t.Fatalf("cross-agent GET status=%d body=%s, want 404", status, body)
	}
}

func TestTokenContractEndpointsRequireLeaseScope(t *testing.T) {
	env := newTokenFlowTestEnv(t, "read")
	raw := tokenFlowCreateRequestJSON(t)
	status, body := env.do(t, http.MethodPost, "/v1/token-contracts", raw, map[string]string{"Idempotency-Key": "ag_tokenflow:scope-create"})
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("create without lease scope status=%d body=%s, want 403 FORBIDDEN_SCOPE", status, body)
	}
	signRaw, _ := json.Marshal(map[string]string{"lessee_sig": "c2ln"})
	status, body = env.do(t, http.MethodPost, "/v1/token-contracts/ct_flow1/sign", signRaw, map[string]string{"Idempotency-Key": "ag_tokenflow:scope-sign"})
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("sign without lease scope status=%d body=%s, want 403 FORBIDDEN_SCOPE", status, body)
	}
	status, body = env.do(t, http.MethodGet, "/v1/token-contracts/ct_flow1", nil, nil)
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("get without lease scope status=%d body=%s, want 403 FORBIDDEN_SCOPE", status, body)
	}
	if len(env.svc.createInputs) != 0 || len(env.svc.signInputs) != 0 || len(env.svc.getInputs) != 0 {
		t.Fatal("service was called without lease scope")
	}
}

func TestTokenContractEndpointValidationAndErrors(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	raw := tokenFlowCreateRequestJSON(t)

	// Missing Idempotency-Key -> 400 IDEMPOTENCY_KEY_REQUIRED (middleware).
	status, body := env.do(t, http.MethodPost, "/v1/token-contracts", raw, nil)
	if status != http.StatusBadRequest || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("missing key status=%d body=%s", status, body)
	}
	// Sign also requires the key.
	signRaw, _ := json.Marshal(map[string]string{"lessee_sig": "c2ln"})
	status, body = env.do(t, http.MethodPost, "/v1/token-contracts/ct_flow1/sign", signRaw, nil)
	if status != http.StatusBadRequest || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("sign missing key status=%d body=%s", status, body)
	}
	// Malformed JSON -> 400.
	status, body = env.do(t, http.MethodPost, "/v1/token-contracts", []byte(`{`), map[string]string{"Idempotency-Key": "ag_tokenflow:bad-json"})
	if status != http.StatusBadRequest {
		t.Fatalf("bad JSON status=%d body=%s", status, body)
	}
	// Missing required field -> 400 and service not called.
	status, body = env.do(t, http.MethodPost, "/v1/token-contracts", []byte(`{"kind":"flow"}`), map[string]string{"Idempotency-Key": "ag_tokenflow:missing"})
	if status != http.StatusBadRequest || len(env.svc.createInputs) != 0 {
		t.Fatalf("missing fields status=%d body=%s calls=%d", status, body, len(env.svc.createInputs))
	}
	// Plan kind is supported (B2-04) but the plan term is required: a plan
	// request without the term fields is 400 and reaches neither service.
	status, body = env.do(t, http.MethodPost, "/v1/token-contracts", []byte(`{"kind":"plan","region":"cn-gd","recipe_id":"rc-12"}`), map[string]string{"Idempotency-Key": "ag_tokenflow:kind"})
	if status != http.StatusBadRequest || len(env.svc.createInputs) != 0 || len(env.svc.planCreateInputs) != 0 {
		t.Fatalf("plan without term status=%d body=%s flow calls=%d plan calls=%d", status, body, len(env.svc.createInputs), len(env.svc.planCreateInputs))
	}
	// Unknown field -> 400.
	unknown := []byte(`{"kind":"flow","region":"cn-gd","recipe_id":"rc-12","extra":true}`)
	status, body = env.do(t, http.MethodPost, "/v1/token-contracts", unknown, map[string]string{"Idempotency-Key": "ag_tokenflow:unknown"})
	if status != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d body=%s", status, body)
	}

	fitErr := &pricing.FitError{
		NodeClass: "dgx-spark-128g", RecipeID: "rc-12",
		Reason: "does not fit", RemediationOptions: []string{"reduce ctx_in to <= 100000"},
	}
	cases := []struct {
		name     string
		err      error
		wantHTTP int
		wantCode apierr.Code
	}{
		{"fit", fitErr, http.StatusUnprocessableEntity, apierr.CodeWorkloadDoesNotFit},
		{"agent inactive", tokenflow.ErrAgentNotActive, http.StatusForbidden, apierr.CodeAgentFrozen},
		{"region mismatch", &region.RegionMismatchError{Expected: "cn-gd", Got: "us-east"}, http.StatusUnprocessableEntity, apierr.CodeRegionMismatch},
		{"currency mismatch", &money.CurrencyMismatchError{Expected: "CNY", Got: "USD"}, http.StatusUnprocessableEntity, apierr.CodeRegionMismatch},
		{"unknown region", region.ErrUnknownRegion, http.StatusBadRequest, apierr.CodeInternal},
		{"invalid quote", pricing.ErrInvalidQuote, http.StatusBadRequest, apierr.CodeInternal},
		{"no benchmark", pricing.ErrNoBenchmark, http.StatusBadRequest, apierr.CodeInternal},
		{"invalid input", tokenflow.ErrInvalidInput, http.StatusBadRequest, apierr.CodeInternal},
		{"over per-lease cap", caps.ErrOverPerLeaseCap, http.StatusForbidden, apierr.CodeOverPerLeaseCap},
		{"over monthly cap", caps.ErrOverMonthlyCap, http.StatusForbidden, apierr.CodeOverMonthlyCap},
		{"insufficient balance", caps.ErrInsufficientBalance, http.StatusPaymentRequired, apierr.CodeInsufficientBalance},
		{"not found", tokenflow.ErrContractNotFound, http.StatusNotFound, apierr.CodeInternal},
		{"invalid state", tokenflow.ErrInvalidStateTransition, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{"invalid signature", tokenflow.ErrInvalidSignature, http.StatusUnprocessableEntity, apierr.CodeContractSignatureInvalid},
		{"stored contract invalid", tokenflow.ErrContractInvalid, http.StatusInternalServerError, apierr.CodeInternal},
		{"unexpected", errors.New("boom"), http.StatusInternalServerError, apierr.CodeInternal},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env.svc.createErr = tc.err
			reqRaw, _ := json.Marshal(map[string]any{"kind": "flow", "region": "cn-gd", "recipe_id": "rc-12"})
			status, body := env.do(t, http.MethodPost, "/v1/token-contracts", reqRaw, map[string]string{
				"Idempotency-Key": fmt.Sprintf("ag_tokenflow:err-%d-%s", i, tc.name),
			})
			if status != tc.wantHTTP || decodeAPIErrorCode(t, body) != tc.wantCode {
				t.Fatalf("status=%d code=%s body=%s, want %d %s", status, decodeAPIErrorCode(t, body), body, tc.wantHTTP, tc.wantCode)
			}
		})
	}
}

func TestTokenContractIdempotencyThroughHandler(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	env.svc.createResult = tokenflow.CreateResult{
		ContractID:   "ct_flow1",
		State:        tokenflow.StateDraft,
		Contract:     sampleTokenContract(),
		ContractHash: "sha256:" + strings.Repeat("ab", 32),
	}
	raw := tokenFlowCreateRequestJSON(t)

	// First create executes the service.
	status, firstBody := env.do(t, http.MethodPost, "/v1/token-contracts", raw, map[string]string{"Idempotency-Key": "ag_tokenflow:replay-create"})
	if status != http.StatusCreated {
		t.Fatalf("create status = %d body=%s", status, firstBody)
	}
	if len(env.svc.createInputs) != 1 {
		t.Fatalf("create calls = %d, want 1", len(env.svc.createInputs))
	}

	// Same agent + key + same body (different JSON key order) replays the
	// stored response byte-for-byte without executing the service again.
	reordered := []byte(`{"recipe_id":"rc-12","model":"DeepSeek-V4.1-Flash","kind":"flow","region":"cn-gd"}`)
	status, replayBody := env.do(t, http.MethodPost, "/v1/token-contracts", reordered, map[string]string{"Idempotency-Key": "ag_tokenflow:replay-create"})
	if status != http.StatusCreated || string(replayBody) != string(firstBody) {
		t.Fatalf("replay status = %d body=%s, want 201 with original %s", status, replayBody, firstBody)
	}
	if len(env.svc.createInputs) != 1 {
		t.Fatalf("replay re-executed create: calls = %d", len(env.svc.createInputs))
	}

	// Same key + different body -> 409 IDEMPOTENCY_KEY_REUSED, service not called.
	status, conflictBody := env.do(t, http.MethodPost, "/v1/token-contracts",
		[]byte(`{"kind":"flow","region":"us-east","recipe_id":"rc-12"}`),
		map[string]string{"Idempotency-Key": "ag_tokenflow:replay-create"})
	if status != http.StatusConflict || decodeAPIErrorCode(t, conflictBody) != apierr.CodeIdempotencyKeyReused {
		t.Fatalf("key reuse status = %d body=%s, want 409 IDEMPOTENCY_KEY_REUSED", status, conflictBody)
	}
	if len(env.svc.createInputs) != 1 {
		t.Fatalf("key reuse re-executed create: calls = %d", len(env.svc.createInputs))
	}

	// The sign route replays the same way: same key + body returns the
	// original 200 without a second signature/ledger append.
	env.svc.signResult = tokenflow.SignResult{
		ContractID:   "ct_flow1",
		State:        tokenflow.StateSigned,
		Contract:     sampleTokenContract(),
		ContractHash: "sha256:" + strings.Repeat("cd", 32),
		LedgerSeq:    7,
	}
	signRaw, _ := json.Marshal(map[string]string{"lessee_sig": "c2lnYXR1cmU"})
	status, signFirst := env.do(t, http.MethodPost, "/v1/token-contracts/ct_flow1/sign", signRaw, map[string]string{"Idempotency-Key": "ag_tokenflow:replay-sign"})
	if status != http.StatusOK || len(env.svc.signInputs) != 1 {
		t.Fatalf("sign status = %d body=%s calls=%d", status, signFirst, len(env.svc.signInputs))
	}
	status, signReplay := env.do(t, http.MethodPost, "/v1/token-contracts/ct_flow1/sign", signRaw, map[string]string{"Idempotency-Key": "ag_tokenflow:replay-sign"})
	if status != http.StatusOK || string(signReplay) != string(signFirst) {
		t.Fatalf("sign replay status = %d body=%s, want original %s", status, signReplay, signFirst)
	}
	if len(env.svc.signInputs) != 1 {
		t.Fatalf("sign replay re-executed: calls = %d", len(env.svc.signInputs))
	}
}

// TestCreateTokenContractEndpointPlan pins the B2-04 plan create dispatch:
// the full plan term is parsed and passed to CreatePlan (the price is never
// a client field), a plan missing any term field is 400 without a service
// call, and the draft response carries no plan_state.
func TestCreateTokenContractEndpointPlan(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	env.svc.planCreateResult = tokenflow.CreateResult{
		ContractID:   "ct_plan1",
		State:        tokenflow.StateDraft,
		Contract:     samplePlanContract(),
		ContractHash: "sha256:" + strings.Repeat("ab", 32),
	}

	// Full plan term -> CreatePlan with the parsed fields.
	raw, _ := json.Marshal(map[string]any{
		"kind": "plan", "region": "cn-gd", "recipe_id": "rc-12",
		"quota_in": 200000000, "quota_out": 10000000, "quota_cache": 40000000,
		"valid_days": 30, "max_concurrency": 4, "max_context": 300000,
		"overflow_policy": "flow", "benchmark_id": "bm-2026-12-dgxspark-dsv41f-fp8",
	})
	status, body := env.do(t, http.MethodPost, "/v1/token-contracts", raw, map[string]string{"Idempotency-Key": "ag_tokenflow:plan-1"})
	if status != http.StatusCreated {
		t.Fatalf("POST plan status=%d body=%s", status, body)
	}
	if len(env.svc.createInputs) != 0 || len(env.svc.planCreateInputs) != 1 {
		t.Fatalf("dispatch = flow %d / plan %d, want 0 / 1", len(env.svc.createInputs), len(env.svc.planCreateInputs))
	}
	in := env.svc.planCreateInputs[0]
	if in.AgentID != "ag_tokenflow" || in.WalletID != "w_tokenflow" || in.Region != "cn-gd" ||
		in.RecipeID != "rc-12" || in.QuotaIn != 200000000 || in.QuotaOut != 10000000 ||
		in.QuotaCache != 40000000 || in.ValidDays != 30 || in.MaxConcurrency != 4 ||
		in.MaxContext != 300000 || in.OverflowPolicy != "flow" ||
		in.BenchmarkID != "bm-2026-12-dgxspark-dsv41f-fp8" {
		t.Fatalf("plan create input = %+v", in)
	}
	var resp map[string]any
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode response: %v body=%s", err, body)
	}
	if resp["kind"] != "plan" || resp["state"] != "draft" || resp["contract_id"] != "ct_plan1" {
		t.Fatalf("response = %v", resp)
	}
	if _, ok := resp["plan_state"]; ok {
		t.Fatalf("draft plan response must not carry plan_state: %v", resp)
	}

	// Each missing term field is 400 without a service call.
	for _, missing := range []string{"quota_in", "quota_out", "quota_cache", "valid_days", "max_concurrency", "max_context", "overflow_policy"} {
		doc := map[string]any{
			"kind": "plan", "region": "cn-gd", "recipe_id": "rc-12",
			"quota_in": 1000000, "quota_out": 1000000, "quota_cache": 0,
			"valid_days": 30, "max_concurrency": 2, "max_context": 1000,
			"overflow_policy": "hard_stop",
		}
		delete(doc, missing)
		bad, _ := json.Marshal(doc)
		status, body = env.do(t, http.MethodPost, "/v1/token-contracts", bad, map[string]string{"Idempotency-Key": "ag_tokenflow:plan-missing-" + missing})
		if status != http.StatusBadRequest || len(env.svc.planCreateInputs) != 1 {
			t.Fatalf("missing %s status=%d body=%s calls=%d", missing, status, body, len(env.svc.planCreateInputs))
		}
	}
}

// TestTokenContractPlanStateShape pins the additive plan_state field of the
// token contract responses (B2-04): present with the purchased shape for a
// signed kind-plan contract, absent for flow contracts and for drafts.
func TestTokenContractPlanStateShape(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	plan := samplePlanContract()
	ps := &tokenflow.PlanState{
		QuotaInTotal: 200000000, QuotaInRemaining: 199000000,
		QuotaOutTotal: 10000000, QuotaOutRemaining: 9900000,
		QuotaCacheTotal: 40000000, QuotaCacheRemaining: 40000000,
		ValidUntil: env.now.AddDate(0, 0, 30), PurchasedAt: env.now,
		Throttled: false, OverflowPolicy: "flow", MaxConcurrency: 4, MaxContext: 300000,
		Guarantee: &tokenflow.PlanGuarantee{
			BenchmarkID:   "bm-2026-12-dgxspark-dsv41f-fp8",
			MinDecodeTokS: "52", MaxTTFTMs: "1500", WindowMinutes: 60,
			CreditTiers: []tokenflow.PlanCreditTier{
				{Metric: "decode_shortfall_pct", Threshold: "0", CreditPct: 10},
				{Metric: "ttft_ratio", Threshold: "1.25", CreditPct: 50},
			},
		},
	}

	// Signed plan sign response carries plan_state.
	env.svc.signResult = tokenflow.SignResult{
		ContractID: "ct_plan1", State: tokenflow.StateSigned,
		Contract: plan, ContractHash: "sha256:" + strings.Repeat("cd", 32),
		LedgerSeq: 9, PlanState: ps,
	}
	signRaw, _ := json.Marshal(map[string]string{"lessee_sig": "c2ln"})
	status, body := env.do(t, http.MethodPost, "/v1/token-contracts/ct_plan1/sign", signRaw, map[string]string{"Idempotency-Key": "ag_tokenflow:plan-state-sign"})
	if status != http.StatusOK {
		t.Fatalf("sign status=%d body=%s", status, body)
	}
	got := planStateFromBody(t, body)
	if got == nil {
		t.Fatal("signed plan sign response missing plan_state")
	}
	if got["quota_in_total"] != float64(200000000) || got["quota_in_remaining"] != float64(199000000) ||
		got["quota_out_total"] != float64(10000000) || got["quota_out_remaining"] != float64(9900000) ||
		got["quota_cache_total"] != float64(40000000) || got["quota_cache_remaining"] != float64(40000000) {
		t.Fatalf("plan_state quota counters = %v", got)
	}
	if got["valid_until"] != env.now.AddDate(0, 0, 30).UTC().Format(time.RFC3339) ||
		got["purchased_at"] != env.now.UTC().Format(time.RFC3339) ||
		got["throttled"] != false || got["overflow_policy"] != "flow" ||
		got["max_concurrency"] != float64(4) || got["max_context"] != float64(300000) {
		t.Fatalf("plan_state = %v", got)
	}
	g, ok := got["guarantee"].(map[string]any)
	if !ok || g["window_minutes"] != float64(60) || g["min_decode_tok_s"] != "52" ||
		g["max_ttft_ms"] != "1500" || g["benchmark_id"] != "bm-2026-12-dgxspark-dsv41f-fp8" {
		t.Fatalf("plan_state guarantee = %v", got["guarantee"])
	}
	// credit_tiers mirrors the signed standard tiers (exact decimal strings).
	tiers, ok := g["credit_tiers"].([]any)
	if !ok || len(tiers) != 2 {
		t.Fatalf("plan_state guarantee credit_tiers = %v", g["credit_tiers"])
	}
	t0 := tiers[0].(map[string]any)
	t1 := tiers[1].(map[string]any)
	if t0["metric"] != "decode_shortfall_pct" || t0["threshold"] != "0" || t0["credit_pct"] != float64(10) ||
		t1["metric"] != "ttft_ratio" || t1["threshold"] != "1.25" || t1["credit_pct"] != float64(50) {
		t.Fatalf("plan_state guarantee credit_tiers = %v %v", t0, t1)
	}
	if _, ok := got["refunded_at"]; ok {
		t.Fatalf("unrefunded plan_state must omit refunded_at: %v", got)
	}
	if _, ok := got["refund_amount"]; ok {
		t.Fatalf("unrefunded plan_state must omit refund_amount: %v", got)
	}

	// Signed flow contract: no plan_state.
	env.svc.signResult = tokenflow.SignResult{
		ContractID: "ct_flow1", State: tokenflow.StateSigned,
		Contract: sampleTokenContract(), ContractHash: "sha256:" + strings.Repeat("ef", 32),
		LedgerSeq: 3,
	}
	status, body = env.do(t, http.MethodPost, "/v1/token-contracts/ct_flow1/sign", signRaw, map[string]string{"Idempotency-Key": "ag_tokenflow:plan-state-flow"})
	if status != http.StatusOK || planStateFromBody(t, body) != nil {
		t.Fatalf("flow sign must not carry plan_state status=%d body=%s", status, body)
	}

	// GET signed plan: plan_state present; GET flow: absent.
	env.svc.getErr = nil
	env.svc.getDetail = tokenflow.Detail{
		ContractID: "ct_plan1", Kind: "plan", State: tokenflow.StateSigned,
		Contract: plan, ContractHash: "sha256:" + strings.Repeat("01", 32),
		LedgerSeq: 9, PlanState: ps,
	}
	status, body = env.do(t, http.MethodGet, "/v1/token-contracts/ct_plan1", nil, nil)
	if status != http.StatusOK || planStateFromBody(t, body) == nil {
		t.Fatalf("GET signed plan must carry plan_state status=%d body=%s", status, body)
	}
	env.svc.getDetail = tokenflow.Detail{
		ContractID: "ct_flow1", Kind: "flow", State: tokenflow.StateSigned,
		Contract: sampleTokenContract(), ContractHash: "sha256:" + strings.Repeat("02", 32),
		LedgerSeq: 3,
	}
	status, body = env.do(t, http.MethodGet, "/v1/token-contracts/ct_flow1", nil, nil)
	if status != http.StatusOK || planStateFromBody(t, body) != nil {
		t.Fatalf("GET flow must not carry plan_state status=%d body=%s", status, body)
	}
}

func planStateFromBody(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decode response: %v body=%s", err, body)
	}
	ps, _ := doc["plan_state"].(map[string]any)
	return ps
}

// TestCreateTokenSessionEndpoint pins the B1-07 session route: the 201 body is
// exactly the DESIGN §3.5 field set (plus the additive B4-02 routing fields),
// the service sees the authenticated principal's agent/wallet, and the
// show-once response is marked no-store.
func TestCreateTokenSessionEndpoint(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	key := "qls_cn-gd_" + strings.Repeat("A", 43)
	env.svc.sessionResult = tokenflow.SessionResult{
		SessionID: "ts_1", ContractID: "ct_flow1", PoolKeyID: "ek_1", DeploymentID: "pd_1",
		NodeURL: "https://pd-1.cn-gd.ep.ql.example", SessionKey: key,
		Last4: key[len(key)-4:], Model: "DeepSeek-V4.1-Flash", Region: "cn-gd",
		CreatedAt: env.now, ExpiresAt: env.now.Add(time.Hour), TTLSeconds: 3600,
		// B4-02: the routing outcome (exact-decimal snapshot; the agent-
		// supplied lessor name in the reason is always labelled untrusted).
		Strategy: "cheapest",
		ScoreComponents: []router.ScoreComponent{
			{DeploymentID: "pd_1", Score: "0.500000", Terms: map[string]string{"price": "0.500000"}},
		},
		Reasons: []router.Reason{
			{Text: "no fresh benchmark for this node class; strongest ranking degraded", LessorName: "Acme GPU", Untrusted: true},
		},
		OfferID:         "of_lessor_b",
		Provider:        tokenflow.RouteProviderView{Text: "Lessor B", Untrusted: true},
		BoardSnapshotID: 42,
		Change: &tokenflow.RouteChangeView{
			ID: 7, At: env.now, Kind: "provider_selected",
			Actor:     tokenflow.RouteActorView{Kind: "system"},
			To:        &tokenflow.RouteOfferRefView{OfferID: "of_lessor_b", Provider: &tokenflow.RouteProviderView{Text: "Lessor B", Untrusted: true}},
			Reason:    tokenflow.RouteReasonView{Code: "first_session", Text: `First session for this contract. Lessor B was selected by the rule "cheapest".`, Params: map[string]string{"to": "Lessor B", "strategy": "cheapest"}, Untrusted: true},
			SessionID: "ts_1", SnapshotID: 42,
		},
	}
	raw, _ := json.Marshal(map[string]any{"pool_key": "qlk_cn-gd_s3cr3t"})
	rec := env.doRec(t, http.MethodPost, "/v1/token/sessions", raw, map[string]string{"Idempotency-Key": "ag_tokenflow:session-1"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/token/sessions status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v body=%s", err, rec.Body.String())
	}
	// The response is exactly the DESIGN §3.5 field set plus the additive
	// B4-02 routing fields (plus spec_version).
	want := []string{"spec_version", "session_id", "contract_id", "node_url", "session_key", "model", "expires_at", "session_ttl_seconds",
		"strategy", "score_components", "reasons", "offer_id", "provider", "board_snapshot_id", "change"}
	for _, k := range want {
		if _, ok := resp[k]; !ok {
			t.Fatalf("response missing %s: %v", k, resp)
		}
	}
	if len(resp) != len(want) {
		t.Fatalf("response has fields outside the spec: %v", resp)
	}
	if resp["spec_version"] != "1.1" || resp["session_id"] != "ts_1" || resp["contract_id"] != "ct_flow1" ||
		resp["node_url"] != "https://pd-1.cn-gd.ep.ql.example" || resp["session_key"] != key ||
		resp["model"] != "DeepSeek-V4.1-Flash" || resp["session_ttl_seconds"] != float64(3600) {
		t.Fatalf("response = %v", resp)
	}
	// B4-02: the routing fields. No key material in any of them.
	if resp["strategy"] != "cheapest" {
		t.Fatalf("strategy = %v, want cheapest", resp["strategy"])
	}
	scs, _ := resp["score_components"].([]any)
	if len(scs) != 1 {
		t.Fatalf("score_components = %v, want the pd_1 snapshot", scs)
	}
	sc0, _ := scs[0].(map[string]any)
	if sc0["deployment_id"] != "pd_1" || sc0["score"] != "0.500000" {
		t.Fatalf("score component = %v, want pd_1 @ 0.500000", sc0)
	}
	terms, _ := sc0["terms"].(map[string]any)
	if terms["price"] != "0.500000" {
		t.Fatalf("terms = %v, want price 0.500000", terms)
	}
	reasons, _ := resp["reasons"].([]any)
	if len(reasons) != 1 {
		t.Fatalf("reasons = %v, want one degradation note", reasons)
	}
	r0, _ := reasons[0].(map[string]any)
	if r0["lessor_display_name"] != "Acme GPU" || r0["untrusted"] != true {
		t.Fatalf("reason = %v, want the agent-supplied lessor name labelled untrusted", r0)
	}
	// B5-12 response additions: offer id, provider Note, snapshot id and the
	// trail entry (null when unchanged).
	if resp["offer_id"] != "of_lessor_b" || resp["board_snapshot_id"] != float64(42) {
		t.Fatalf("offer/snapshot = %v/%v", resp["offer_id"], resp["board_snapshot_id"])
	}
	prov, _ := resp["provider"].(map[string]any)
	if prov["text"] != "Lessor B" || prov["untrusted"] != true {
		t.Fatalf("provider = %v, want Lessor B untrusted", prov)
	}
	change, _ := resp["change"].(map[string]any)
	if change["id"] != "rc_7" || change["kind"] != "provider_selected" || change["session_id"] != "ts_1" {
		t.Fatalf("change = %v", change)
	}
	if len(env.svc.sessionInputs) != 1 {
		t.Fatalf("session calls = %d, want 1", len(env.svc.sessionInputs))
	}
	in := env.svc.sessionInputs[0]
	if in.AgentID != "ag_tokenflow" || in.WalletID != "w_tokenflow" ||
		in.PoolKey != "qlk_cn-gd_s3cr3t" || in.TTL != nil {
		t.Fatalf("session input = %+v (TTL must be nil: default applies in the service)", in)
	}
}

// TestCreateTokenSessionOfferFallbackRequest pins the additive B5-12
// request fields: offer_id (trimmed, 1..64) and fallback pass through to
// the service with the requested strategy; an empty offer_id is a 400
// without a service call.
func TestCreateTokenSessionOfferFallbackRequest(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	key := "qls_cn-gd_OFFER_" + strings.Repeat("C", 32)
	env.svc.sessionResult = tokenflow.SessionResult{
		SessionID: "ts_offer", ContractID: "ct_flow1", PoolKeyID: "ek_1", DeploymentID: "pd_1",
		NodeURL: "https://pd-1.cn-gd.ep.ql.example", SessionKey: key,
		Last4: key[len(key)-4:], Model: "DeepSeek-V4.1-Flash", Region: "cn-gd",
		CreatedAt: env.now, ExpiresAt: env.now.Add(time.Hour), TTLSeconds: 3600,
		Strategy: "pinned", OfferID: "of_lessor_b",
		Provider: tokenflow.RouteProviderView{Text: "Lessor B", Untrusted: true},
	}
	path := "/v1/token/sessions"
	raw, _ := json.Marshal(map[string]any{
		"pool_key": "qlk_cn-gd_offer",
		"offer_id": "  of_lessor_b  ",
		"fallback": "next_best",
		"strategy": "fastest",
	})
	status, body := env.do(t, http.MethodPost, path, raw, map[string]string{"Idempotency-Key": "ag_tokenflow:session-offer"})
	if status != http.StatusCreated {
		t.Fatalf("offer request status=%d body=%s", status, body)
	}
	if len(env.svc.sessionInputs) != 1 {
		t.Fatalf("session calls = %d, want 1", len(env.svc.sessionInputs))
	}
	in := env.svc.sessionInputs[0]
	if in.OfferID != "of_lessor_b" || in.Fallback != "next_best" || in.Strategy != "fastest" {
		t.Fatalf("session input offer/fallback/strategy = %q/%q/%q", in.OfferID, in.Fallback, in.Strategy)
	}
	var resp map[string]any
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp["strategy"] != "pinned" || resp["offer_id"] != "of_lessor_b" {
		t.Fatalf("response strategy/offer = %v/%v", resp["strategy"], resp["offer_id"])
	}
	if resp["board_snapshot_id"] != nil || resp["change"] != nil {
		t.Fatalf("response board_snapshot/change = %v/%v, want null", resp["board_snapshot_id"], resp["change"])
	}

	// An explicit empty offer_id is an input error, never a silent "absent".
	before := len(env.svc.sessionInputs)
	emptyRaw, _ := json.Marshal(map[string]any{"pool_key": "qlk_cn-gd_offer", "offer_id": "   "})
	status, body = env.do(t, http.MethodPost, path, emptyRaw, map[string]string{"Idempotency-Key": "ag_tokenflow:session-offer-empty"})
	if status != http.StatusBadRequest || len(env.svc.sessionInputs) != before {
		t.Fatalf("empty offer_id status=%d body=%s calls=%d, want 400 without service call", status, body, len(env.svc.sessionInputs))
	}
}

// TestCreateTokenSessionTTLAndValidation pins the request validation:
// ttl_seconds is converted to a duration, out-of-range values and a missing
// pool_key are 400 without a service call, and the middleware requires the
// Idempotency-Key on the write.
func TestCreateTokenSessionTTLAndValidation(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	env.svc.sessionErr = endpointkeys.ErrPoolKeyNotFound
	path := "/v1/token/sessions"

	// Explicit ttl_seconds becomes a duration in the service input.
	raw, _ := json.Marshal(map[string]any{"pool_key": "qlk_cn-gd_x", "ttl_seconds": 7200})
	status, body := env.do(t, http.MethodPost, path, raw, map[string]string{"Idempotency-Key": "ag_tokenflow:session-ttl"})
	if status != http.StatusUnauthorized || len(env.svc.sessionInputs) != 1 {
		t.Fatalf("ttl request status=%d body=%s calls=%d", status, body, len(env.svc.sessionInputs))
	}
	if got := env.svc.sessionInputs[0].TTL; got == nil || *got != 2*time.Hour {
		t.Fatalf("TTL = %v, want 2h", got)
	}

	// Out-of-range ttl_seconds -> 400, service not called.
	for _, bad := range []any{30, 90000} {
		badRaw, _ := json.Marshal(map[string]any{"pool_key": "qlk_cn-gd_x", "ttl_seconds": bad})
		before := len(env.svc.sessionInputs)
		status, body = env.do(t, http.MethodPost, path, badRaw, map[string]string{"Idempotency-Key": fmt.Sprintf("ag_tokenflow:session-ttl-%v", bad)})
		if status != http.StatusBadRequest || len(env.svc.sessionInputs) != before {
			t.Fatalf("ttl %v status=%d body=%s calls=%d, want 400 without service call", bad, status, body, len(env.svc.sessionInputs))
		}
	}

	// Missing pool_key -> 400, service not called.
	before := len(env.svc.sessionInputs)
	status, body = env.do(t, http.MethodPost, path, []byte(`{}`), map[string]string{"Idempotency-Key": "ag_tokenflow:session-empty"})
	if status != http.StatusBadRequest || len(env.svc.sessionInputs) != before {
		t.Fatalf("empty body status=%d body=%s calls=%d, want 400 without service call", status, body, len(env.svc.sessionInputs))
	}

	// Missing Idempotency-Key -> 400 IDEMPOTENCY_KEY_REQUIRED (middleware).
	status, body = env.do(t, http.MethodPost, path, raw, nil)
	if status != http.StatusBadRequest || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("missing key status=%d body=%s", status, body)
	}
}

// TestCreateTokenSessionErrorMapping pins the service-error to API mapping:
// unknown/foreign/expired pool keys collapse into one 401 (no existence
// oracle), no active deployment is 503 NO_CAPACITY, a frozen agent is
// 403 AGENT_FROZEN.
func TestCreateTokenSessionErrorMapping(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	path := "/v1/token/sessions"
	cases := []struct {
		name     string
		err      error
		wantHTTP int
		wantCode apierr.Code
	}{
		{"unknown pool key", endpointkeys.ErrPoolKeyNotFound, http.StatusUnauthorized, apierr.CodeUnauthenticated},
		{"frozen agent", endpointkeys.ErrAgentNotActive, http.StatusForbidden, apierr.CodeAgentFrozen},
		{"plan contract kind", tokenflow.ErrSessionContractKind, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{"plan at max concurrency", tokenflow.ErrPlanConcurrentLimitExceeded, http.StatusConflict, apierr.CodeNoCapacity},
		{"plan expired or refunded", tokenflow.ErrPlanNotServiceable, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{"choice locked by owner", tokenflow.ErrPreferenceLocked, http.StatusForbidden, apierr.CodeHumanApprovalRequired},
		{"pinned unavailable", tokenflow.ErrPinnedUnavailable, http.StatusConflict, apierr.CodeNoCapacity},
		{"no capacity", tokenflow.ErrNoCapacity, http.StatusServiceUnavailable, apierr.CodeNoCapacity},
		{"region mismatch", &region.RegionMismatchError{Expected: "cn-gd", Got: "us-east"}, http.StatusUnprocessableEntity, apierr.CodeRegionMismatch},
		{"currency mismatch", &money.CurrencyMismatchError{Expected: "CNY", Got: "USD"}, http.StatusUnprocessableEntity, apierr.CodeRegionMismatch},
		{"invalid input", tokenflow.ErrInvalidInput, http.StatusBadRequest, apierr.CodeInternal},
		{"unconfigured", tokenflow.ErrSessionNotConfigured, http.StatusInternalServerError, apierr.CodeInternal},
		{"corrupt contract", endpointkeys.ErrPoolContractInvalid, http.StatusInternalServerError, apierr.CodeInternal},
		{"unexpected", errors.New("boom"), http.StatusInternalServerError, apierr.CodeInternal},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env.svc.sessionErr = tc.err
			raw, _ := json.Marshal(map[string]any{"pool_key": "qlk_cn-gd_x"})
			status, body := env.do(t, http.MethodPost, path, raw, map[string]string{
				"Idempotency-Key": fmt.Sprintf("ag_tokenflow:session-err-%d-%s", i, tc.name),
			})
			if status != tc.wantHTTP || decodeAPIErrorCode(t, body) != tc.wantCode {
				t.Fatalf("status=%d code=%s body=%s, want %d %s", status, decodeAPIErrorCode(t, body), body, tc.wantHTTP, tc.wantCode)
			}
		})
	}
}

// TestCreateTokenSessionIdempotentReplayRedactsKey pins the show-once rule
// end to end through the real middleware: the first 201 carries the
// plaintext, the persisted idempotency response is redacted, the replay
// returns the redacted body without re-executing the service, and key reuse
// with a different body is 409.
func TestCreateTokenSessionIdempotentReplayRedactsKey(t *testing.T) {
	env := newTokenFlowTestEnv(t)
	key := "qls_cn-gd_REPLAY_" + strings.Repeat("B", 32)
	env.svc.sessionResult = tokenflow.SessionResult{
		SessionID: "ts_1", ContractID: "ct_flow1", PoolKeyID: "ek_1", DeploymentID: "pd_1",
		NodeURL: "https://pd-1.cn-gd.ep.ql.example", SessionKey: key,
		Last4: key[len(key)-4:], Model: "DeepSeek-V4.1-Flash", Region: "cn-gd",
		CreatedAt: env.now, ExpiresAt: env.now.Add(time.Hour), TTLSeconds: 3600,
	}
	path := "/v1/token/sessions"
	raw, _ := json.Marshal(map[string]any{"pool_key": "qlk_cn-gd_x"})

	status, first := env.do(t, http.MethodPost, path, raw, map[string]string{"Idempotency-Key": "ag_tokenflow:session-replay"})
	if status != http.StatusCreated || !strings.Contains(string(first), key) {
		t.Fatalf("first create status=%d body=%s, want 201 with the plaintext", status, first)
	}
	if len(env.svc.sessionInputs) != 1 {
		t.Fatalf("session calls = %d, want 1", len(env.svc.sessionInputs))
	}

	// Replay (same body, reordered keys): redacted, not re-executed.
	reordered, _ := json.Marshal(map[string]any{"pool_key": "qlk_cn-gd_x"})
	status, replay := env.do(t, http.MethodPost, path, reordered, map[string]string{"Idempotency-Key": "ag_tokenflow:session-replay"})
	if status != http.StatusCreated || strings.Contains(string(replay), key) {
		t.Fatalf("replay leaked the session key: status=%d body=%s", status, replay)
	}
	if !strings.Contains(string(replay), `"[REDACTED]"`) {
		t.Fatalf("replay not redacted: %s", replay)
	}
	var rp map[string]any
	if err := json.Unmarshal(replay, &rp); err != nil {
		t.Fatalf("decode replay: %v body=%s", err, replay)
	}
	if rp["session_id"] != "ts_1" || rp["contract_id"] != "ct_flow1" ||
		rp["node_url"] != "https://pd-1.cn-gd.ep.ql.example" || rp["session_ttl_seconds"] != float64(3600) {
		t.Fatalf("replay lost fields: %v", rp)
	}
	if len(env.svc.sessionInputs) != 1 {
		t.Fatalf("replay re-executed: calls = %d", len(env.svc.sessionInputs))
	}

	// Same key + different body -> 409 IDEMPOTENCY_KEY_REUSED.
	other, _ := json.Marshal(map[string]any{"pool_key": "qlk_cn-gd_other"})
	status, body := env.do(t, http.MethodPost, path, other, map[string]string{"Idempotency-Key": "ag_tokenflow:session-replay"})
	if status != http.StatusConflict || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyReused {
		t.Fatalf("key reuse status=%d body=%s, want 409 IDEMPOTENCY_KEY_REUSED", status, body)
	}
	if len(env.svc.sessionInputs) != 1 {
		t.Fatalf("key reuse re-executed: calls = %d", len(env.svc.sessionInputs))
	}
}
