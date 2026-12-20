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
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

type fakeTokenflowService struct {
	createInputs []tokenflow.CreateInput
	createResult tokenflow.CreateResult
	createErr    error

	signInputs []tokenflow.SignInput
	signResult tokenflow.SignResult
	signErr    error

	getInputs []tokenflow.GetInput
	getDetail tokenflow.Detail
	getErr    error
}

func (f *fakeTokenflowService) CreateFlow(_ context.Context, in tokenflow.CreateInput) (tokenflow.CreateResult, error) {
	f.createInputs = append(f.createInputs, in)
	return f.createResult, f.createErr
}
func (f *fakeTokenflowService) Sign(_ context.Context, in tokenflow.SignInput) (tokenflow.SignResult, error) {
	f.signInputs = append(f.signInputs, in)
	return f.signResult, f.signErr
}
func (f *fakeTokenflowService) Get(_ context.Context, in tokenflow.GetInput) (tokenflow.Detail, error) {
	f.getInputs = append(f.getInputs, in)
	return f.getDetail, f.getErr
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
	// Unsupported kind -> 400 and service not called.
	status, body = env.do(t, http.MethodPost, "/v1/token-contracts", []byte(`{"kind":"plan","region":"cn-gd","recipe_id":"rc-12"}`), map[string]string{"Idempotency-Key": "ag_tokenflow:kind"})
	if status != http.StatusBadRequest || len(env.svc.createInputs) != 0 {
		t.Fatalf("bad kind status=%d body=%s calls=%d", status, body, len(env.svc.createInputs))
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
