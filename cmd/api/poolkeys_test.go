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
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/region"
)

type fakePoolKeyService struct {
	createInputs []endpointkeys.PoolKeyCreateInput
	createResult endpointkeys.PoolKeyCreateResult
	createErr    error

	listInputs []endpointkeys.ListPoolKeysInput
	listResult endpointkeys.PoolKeyList
	listErr    error

	revokeInputs []endpointkeys.RevokePoolKeyInput
	revokeResult endpointkeys.PoolKeyRevokeResult
	revokeErr    error
}

func (f *fakePoolKeyService) CreatePoolKey(_ context.Context, in endpointkeys.PoolKeyCreateInput) (endpointkeys.PoolKeyCreateResult, error) {
	f.createInputs = append(f.createInputs, in)
	res := f.createResult
	// Mirror the real service: report the effective expiry and overlap.
	if in.ExpiresAt != nil {
		t := *in.ExpiresAt
		res.ExpiresAt = &t
	} else {
		res.ExpiresAt = nil
	}
	if in.Overlap != nil {
		ov := int64(*in.Overlap / time.Second)
		res.OverlapSeconds = ov
	}
	return res, f.createErr
}

func (f *fakePoolKeyService) ListPoolKeys(_ context.Context, in endpointkeys.ListPoolKeysInput) (endpointkeys.PoolKeyList, error) {
	f.listInputs = append(f.listInputs, in)
	return f.listResult, f.listErr
}

func (f *fakePoolKeyService) RevokePoolKey(_ context.Context, in endpointkeys.RevokePoolKeyInput) (endpointkeys.PoolKeyRevokeResult, error) {
	f.revokeInputs = append(f.revokeInputs, in)
	return f.revokeResult, f.revokeErr
}

type poolKeyTestEnv struct {
	handler http.Handler
	svc     *fakePoolKeyService
	priv    ed25519.PrivateKey
	token   string
	agent   string
	wallet  string
	now     time.Time
}

func newPoolKeyTestEnv(t *testing.T, scopes ...string) *poolKeyTestEnv {
	t.Helper()
	if len(scopes) == 0 {
		scopes = []string{"read", "lease"}
	}
	now := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeAuthStore()
	const token = "qla_poolkey_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_poolkey", WalletID: "w_poolkey",
		Scopes: scopes, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	svc := &fakePoolKeyService{}
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, Config{
		AppBaseURL:     "https://app.ql.example",
		SessionSecret:  []byte("0123456789abcdef0123456789abcdef"),
		Now:            func() time.Time { return now },
		Logger:         redact.NewLogger(io.Discard, nil),
		poolKeyService: svc,
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &poolKeyTestEnv{
		handler: h, svc: svc, priv: priv, token: token,
		agent: "ag_poolkey", wallet: "w_poolkey", now: now,
	}
}

// do signs the request with the env's agent key and returns status, headers
// and body.
func (e *poolKeyTestEnv) do(t *testing.T, method, path string, raw []byte, headers map[string]string) (int, http.Header, []byte) {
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
	return rec.Code, rec.Header(), rec.Body.Bytes()
}

func poolKeyCreateResult(secret string) endpointkeys.PoolKeyCreateResult {
	rotated := []string{"ek_old1"}
	return endpointkeys.PoolKeyCreateResult{
		KeyID: "ek_new", APIKey: secret, Last4: secret[len(secret)-4:],
		ScopeKind: "flow", ContractID: "ct_flow1", Region: "cn-gd",
		CreatedAt:      time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC),
		OverlapSeconds: 3600, RotatedKeyIDs: rotated,
	}
}

// TestCreatePoolKeyEndpoint pins the create route: show-once api_key in the
// 201 body, no-store caching, the parsed overlap/expires inputs, and the
// additive response fields.
func TestCreatePoolKeyEndpoint(t *testing.T) {
	env := newPoolKeyTestEnv(t)
	secret := "qlk_cn-gd_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	env.svc.createResult = poolKeyCreateResult(secret)
	created := env.now
	expires := env.now.Add(time.Hour)
	raw, _ := json.Marshal(map[string]any{
		"overlap_seconds": 900,
		"expires_at":      expires.Format(time.RFC3339),
	})
	status, headers, body := env.do(t, http.MethodPost, "/v1/token-contracts/ct_flow1/keys", raw,
		map[string]string{"Idempotency-Key": "ag_poolkey:create-1"})
	if status != http.StatusCreated {
		t.Fatalf("POST status=%d body=%s", status, body)
	}
	if headers.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", headers.Get("Cache-Control"))
	}
	var resp struct {
		SpecVersion    string     `json:"spec_version"`
		KeyId          string     `json:"key_id"`
		ContractId     string     `json:"contract_id"`
		ScopeKind      string     `json:"scope_kind"`
		ApiKey         string     `json:"api_key"`
		Last4          string     `json:"last4"`
		Region         string     `json:"region"`
		CreatedAt      time.Time  `json:"created_at"`
		ExpiresAt      *time.Time `json:"expires_at"`
		OverlapSeconds *int       `json:"overlap_seconds"`
		RotatedKeyIds  *[]string  `json:"rotated_key_ids"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || resp.KeyId != "ek_new" || resp.ContractId != "ct_flow1" ||
		resp.ScopeKind != "flow" || resp.ApiKey != secret || resp.Last4 != secret[len(secret)-4:] ||
		resp.Region != "cn-gd" || !resp.CreatedAt.Equal(created) ||
		resp.ExpiresAt == nil || !resp.ExpiresAt.Equal(expires) ||
		resp.OverlapSeconds == nil || *resp.OverlapSeconds != 900 ||
		resp.RotatedKeyIds == nil || len(*resp.RotatedKeyIds) != 1 || (*resp.RotatedKeyIds)[0] != "ek_old1" {
		t.Fatalf("response = %+v", resp)
	}
	if len(env.svc.createInputs) != 1 {
		t.Fatalf("create calls = %d", len(env.svc.createInputs))
	}
	in := env.svc.createInputs[0]
	if in.ContractID != "ct_flow1" || in.AgentID != env.agent || in.WalletID != env.wallet ||
		in.Overlap == nil || *in.Overlap != 900*time.Second || in.ExpiresAt == nil || !in.ExpiresAt.Equal(expires) {
		t.Fatalf("create input = %+v", in)
	}

	// Empty body: defaults apply (no overlap, no expiry in the input).
	status, _, body = env.do(t, http.MethodPost, "/v1/token-contracts/ct_flow1/keys", nil,
		map[string]string{"Idempotency-Key": "ag_poolkey:create-empty"})
	if status != http.StatusCreated {
		t.Fatalf("empty body status=%d body=%s", status, body)
	}
	if len(env.svc.createInputs) != 2 || env.svc.createInputs[1].Overlap != nil || env.svc.createInputs[1].ExpiresAt != nil {
		t.Fatalf("empty body input = %+v", env.svc.createInputs[1])
	}
}

// TestListPoolKeysEndpoint pins the metadata-only list: no api_key and no
// key_hash material in the response, statuses and timestamps preserved.
func TestListPoolKeysEndpoint(t *testing.T) {
	env := newPoolKeyTestEnv(t)
	expires := env.now.Add(time.Hour)
	revoked := env.now.Add(-time.Hour)
	env.svc.listResult = endpointkeys.PoolKeyList{
		ContractID: "ct_flow1", ScopeKind: "flow", Region: "cn-gd",
		Keys: []endpointkeys.PoolKey{
			{ID: "ek_a", ContractID: "ct_flow1", ScopeKind: "flow", Last4: "aaaa",
				CreatedAt: env.now, ExpiresAt: &expires, Status: "active"},
			{ID: "ek_b", ContractID: "ct_flow1", ScopeKind: "flow", Last4: "bbbb",
				CreatedAt: env.now, RevokedAt: &revoked, Status: "revoked"},
		},
	}
	status, _, body := env.do(t, http.MethodGet, "/v1/token-contracts/ct_flow1/keys", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", status, body)
	}
	var resp struct {
		SpecVersion string `json:"spec_version"`
		ContractId  string `json:"contract_id"`
		ScopeKind   string `json:"scope_kind"`
		Region      string `json:"region"`
		Keys        []struct {
			KeyId     string     `json:"key_id"`
			Last4     string     `json:"last4"`
			ScopeKind string     `json:"scope_kind"`
			Status    string     `json:"status"`
			CreatedAt time.Time  `json:"created_at"`
			ExpiresAt *time.Time `json:"expires_at"`
			RevokedAt *time.Time `json:"revoked_at"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || resp.ContractId != "ct_flow1" || resp.ScopeKind != "flow" ||
		resp.Region != "cn-gd" || len(resp.Keys) != 2 ||
		resp.Keys[0].KeyId != "ek_a" || resp.Keys[0].Status != "active" || resp.Keys[0].RevokedAt != nil ||
		resp.Keys[1].KeyId != "ek_b" || resp.Keys[1].Status != "revoked" || resp.Keys[1].ExpiresAt != nil {
		t.Fatalf("list response = %+v", resp)
	}
	if strings.Contains(string(body), "api_key") || strings.Contains(string(body), "key_hash") {
		t.Fatalf("list response carries secret material: %s", body)
	}
	if len(env.svc.listInputs) != 1 || env.svc.listInputs[0].ContractID != "ct_flow1" ||
		env.svc.listInputs[0].AgentID != env.agent || env.svc.listInputs[0].WalletID != env.wallet {
		t.Fatalf("list input = %+v", env.svc.listInputs)
	}

	// Cross-agent / unknown contract: 404 no-oracle.
	env.svc.listErr = endpointkeys.ErrPoolContractNotFound
	status, _, body = env.do(t, http.MethodGet, "/v1/token-contracts/ct_other/keys", nil, nil)
	if status != http.StatusNotFound || decodeAPIErrorCode(t, body) != apierr.CodeInternal {
		t.Fatalf("cross-agent GET status=%d body=%s, want 404", status, body)
	}
}

// TestRevokePoolKeyEndpoint pins the revoke route: 204 with no body, the
// principal-bound input, and 400 on a missing key id.
func TestRevokePoolKeyEndpoint(t *testing.T) {
	env := newPoolKeyTestEnv(t)
	revoked := env.now
	env.svc.revokeResult = endpointkeys.PoolKeyRevokeResult{
		Key: endpointkeys.PoolKey{ID: "ek_a", Status: "revoked", RevokedAt: &revoked},
	}
	status, _, body := env.do(t, http.MethodDelete, "/v1/token-contracts/ct_flow1/keys/ek_a", nil,
		map[string]string{"Idempotency-Key": "ag_poolkey:revoke-1"})
	if status != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("DELETE status=%d body=%s, want 204 empty", status, body)
	}
	if len(env.svc.revokeInputs) != 1 {
		t.Fatalf("revoke calls = %d", len(env.svc.revokeInputs))
	}
	in := env.svc.revokeInputs[0]
	if in.ContractID != "ct_flow1" || in.KeyID != "ek_a" || in.AgentID != env.agent || in.WalletID != env.wallet {
		t.Fatalf("revoke input = %+v", in)
	}

	// Idempotent at the route level: a second DELETE succeeds the same way.
	status, _, _ = env.do(t, http.MethodDelete, "/v1/token-contracts/ct_flow1/keys/ek_a", nil,
		map[string]string{"Idempotency-Key": "ag_poolkey:revoke-1-idem"})
	if status != http.StatusNoContent {
		t.Fatalf("replay DELETE status=%d, want 204", status)
	}

	// Unknown key: 404 no-oracle.
	env.svc.revokeErr = endpointkeys.ErrPoolKeyNotFound
	status, _, body = env.do(t, http.MethodDelete, "/v1/token-contracts/ct_flow1/keys/ek_missing", nil,
		map[string]string{"Idempotency-Key": "ag_poolkey:revoke-missing"})
	if status != http.StatusNotFound || decodeAPIErrorCode(t, body) != apierr.CodeInternal {
		t.Fatalf("unknown key DELETE status=%d body=%s, want 404", status, body)
	}
}

// TestPoolKeyEndpointsRequireLeaseScope pins that all three pool key routes
// reject tokens without the lease scope before touching the service.
func TestPoolKeyEndpointsRequireLeaseScope(t *testing.T) {
	env := newPoolKeyTestEnv(t, "read")
	status, body := env.do2(t, http.MethodPost, "/v1/token-contracts/ct_flow1/keys", nil,
		map[string]string{"Idempotency-Key": "ag_poolkey:scope-create"})
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("create without lease scope status=%d body=%s, want 403 FORBIDDEN_SCOPE", status, body)
	}
	status, body = env.do2(t, http.MethodGet, "/v1/token-contracts/ct_flow1/keys", nil, nil)
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("list without lease scope status=%d body=%s, want 403", status, body)
	}
	status, body = env.do2(t, http.MethodDelete, "/v1/token-contracts/ct_flow1/keys/ek_a", nil,
		map[string]string{"Idempotency-Key": "ag_poolkey:scope-revoke"})
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("revoke without lease scope status=%d body=%s, want 403", status, body)
	}
	if len(env.svc.createInputs) != 0 || len(env.svc.listInputs) != 0 || len(env.svc.revokeInputs) != 0 {
		t.Fatal("service was called without the lease scope")
	}
}

func (e *poolKeyTestEnv) do2(t *testing.T, method, path string, raw []byte, headers map[string]string) (int, []byte) {
	status, _, body := e.do(t, method, path, raw, headers)
	return status, body
}

// TestPoolKeyEndpointValidationAndErrors pins the route-level validation and
// the full service-error -> apierr mapping.
func TestPoolKeyEndpointValidationAndErrors(t *testing.T) {
	env := newPoolKeyTestEnv(t)

	// Missing Idempotency-Key on both writes -> 400 IDEMPOTENCY_KEY_REQUIRED.
	status, body := env.do2(t, http.MethodPost, "/v1/token-contracts/ct_flow1/keys", nil, nil)
	if status != http.StatusBadRequest || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("create without key status=%d body=%s", status, body)
	}
	status, body = env.do2(t, http.MethodDelete, "/v1/token-contracts/ct_flow1/keys/ek_a", nil, nil)
	if status != http.StatusBadRequest || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("revoke without key status=%d body=%s", status, body)
	}

	// The GET route needs no Idempotency-Key.
	env.svc.listResult = endpointkeys.PoolKeyList{ContractID: "ct_flow1", ScopeKind: "flow", Region: "cn-gd"}
	status, _, _ = env.do(t, http.MethodGet, "/v1/token-contracts/ct_flow1/keys", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET without key status=%d, want 200", status)
	}

	// Malformed JSON body -> 400, service not called.
	status, _, _ = env.do(t, http.MethodPost, "/v1/token-contracts/ct_flow1/keys", []byte(`{`),
		map[string]string{"Idempotency-Key": "ag_poolkey:bad-json"})
	if status != http.StatusBadRequest || len(env.svc.createInputs) != 0 {
		t.Fatalf("bad JSON status=%d calls=%d", status, len(env.svc.createInputs))
	}
	// Unknown field -> 400.
	status, _, _ = env.do(t, http.MethodPost, "/v1/token-contracts/ct_flow1/keys",
		[]byte(`{"overlap_seconds":60,"extra":true}`),
		map[string]string{"Idempotency-Key": "ag_poolkey:unknown"})
	if status != http.StatusBadRequest || len(env.svc.createInputs) != 0 {
		t.Fatalf("unknown field status=%d calls=%d", status, len(env.svc.createInputs))
	}
	// Out-of-range overlap -> 400, service not called.
	for _, bad := range []int{-1, 86401} {
		raw, _ := json.Marshal(map[string]any{"overlap_seconds": bad})
		status, _, _ = env.do(t, http.MethodPost, "/v1/token-contracts/ct_flow1/keys", raw,
			map[string]string{"Idempotency-Key": fmt.Sprintf("ag_poolkey:overlap-%d", bad)})
		if status != http.StatusBadRequest || len(env.svc.createInputs) != 0 {
			t.Fatalf("overlap %d status=%d calls=%d", bad, status, len(env.svc.createInputs))
		}
	}

	// Service error mapping.
	cases := []struct {
		name     string
		err      error
		wantHTTP int
		wantCode apierr.Code
	}{
		{"invalid input", endpointkeys.ErrInvalidInput, http.StatusBadRequest, apierr.CodeInternal},
		{"contract not found", endpointkeys.ErrPoolContractNotFound, http.StatusNotFound, apierr.CodeInternal},
		{"pool key not found", endpointkeys.ErrPoolKeyNotFound, http.StatusNotFound, apierr.CodeInternal},
		{"contract unsigned", endpointkeys.ErrPoolContractUnsigned, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{"contract kind", endpointkeys.ErrPoolContractKind, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{"plan expired or refunded", endpointkeys.ErrPoolContractNotServiceable, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{"agent inactive", endpointkeys.ErrAgentNotActive, http.StatusForbidden, apierr.CodeAgentFrozen},
		{"region mismatch", &region.RegionMismatchError{Expected: "cn-gd", Got: "us-east"}, http.StatusUnprocessableEntity, apierr.CodeRegionMismatch},
		{"currency mismatch", &money.CurrencyMismatchError{Expected: "CNY", Got: "USD"}, http.StatusUnprocessableEntity, apierr.CodeRegionMismatch},
		{"contract data invalid", endpointkeys.ErrPoolContractInvalid, http.StatusInternalServerError, apierr.CodeInternal},
		{"unexpected", errors.New("boom"), http.StatusInternalServerError, apierr.CodeInternal},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env.svc.createErr = tc.err
			status, body := env.do2(t, http.MethodPost, "/v1/token-contracts/ct_flow1/keys", nil,
				map[string]string{"Idempotency-Key": fmt.Sprintf("ag_poolkey:err-%d-%s", i, tc.name)})
			if status != tc.wantHTTP || decodeAPIErrorCode(t, body) != tc.wantCode {
				t.Fatalf("status=%d code=%s body=%s, want %d %s", status, decodeAPIErrorCode(t, body), body, tc.wantHTTP, tc.wantCode)
			}
		})
	}
}

// TestPoolKeyIdempotencyReplayRedactsKey pins show-once through the real
// idempotency middleware: the first response carries the plaintext, the
// persisted (replayed) response is redacted, and the service runs once.
func TestPoolKeyIdempotencyReplayRedactsKey(t *testing.T) {
	env := newPoolKeyTestEnv(t)
	secret := "qlk_cn-gd_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	env.svc.createResult = poolKeyCreateResult(secret)

	status, firstBody := env.do2(t, http.MethodPost, "/v1/token-contracts/ct_flow1/keys", nil,
		map[string]string{"Idempotency-Key": "ag_poolkey:replay-create"})
	if status != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", status, firstBody)
	}
	if !strings.Contains(string(firstBody), secret) {
		t.Fatalf("first response must carry the plaintext key: %s", firstBody)
	}
	if len(env.svc.createInputs) != 1 {
		t.Fatalf("create calls = %d, want 1", len(env.svc.createInputs))
	}

	// Exact replay: same agent + key + body returns the stored response,
	// with the api_key redacted before persistence.
	status, replayBody := env.do2(t, http.MethodPost, "/v1/token-contracts/ct_flow1/keys", nil,
		map[string]string{"Idempotency-Key": "ag_poolkey:replay-create"})
	if status != http.StatusCreated {
		t.Fatalf("replay status=%d body=%s", status, replayBody)
	}
	if !strings.Contains(string(replayBody), `"[REDACTED]"`) || strings.Contains(string(replayBody), secret) {
		t.Fatalf("replay response not redacted: %s", replayBody)
	}
	if len(env.svc.createInputs) != 1 {
		t.Fatalf("replay re-executed create: calls = %d", len(env.svc.createInputs))
	}

	// Same key + different body -> 409 IDEMPOTENCY_KEY_REUSED, no re-run.
	status, conflictBody := env.do2(t, http.MethodPost, "/v1/token-contracts/ct_flow1/keys",
		[]byte(`{"overlap_seconds":120}`),
		map[string]string{"Idempotency-Key": "ag_poolkey:replay-create"})
	if status != http.StatusConflict || decodeAPIErrorCode(t, conflictBody) != apierr.CodeIdempotencyKeyReused {
		t.Fatalf("key reuse status=%d body=%s, want 409 IDEMPOTENCY_KEY_REUSED", status, conflictBody)
	}
	if len(env.svc.createInputs) != 1 {
		t.Fatalf("key reuse re-executed create: calls = %d", len(env.svc.createInputs))
	}

	// The DELETE route replays the same way (204, no body to redact).
	revoked := env.now
	env.svc.revokeResult = endpointkeys.PoolKeyRevokeResult{
		Key: endpointkeys.PoolKey{ID: "ek_a", Status: "revoked", RevokedAt: &revoked},
	}
	status, _ = env.do2(t, http.MethodDelete, "/v1/token-contracts/ct_flow1/keys/ek_a", nil,
		map[string]string{"Idempotency-Key": "ag_poolkey:replay-revoke"})
	if status != http.StatusNoContent {
		t.Fatalf("revoke status=%d", status)
	}
	status, _ = env.do2(t, http.MethodDelete, "/v1/token-contracts/ct_flow1/keys/ek_a", nil,
		map[string]string{"Idempotency-Key": "ag_poolkey:replay-revoke"})
	if status != http.StatusNoContent || len(env.svc.revokeInputs) != 1 {
		t.Fatalf("revoke replay status=%d calls=%d, want 204 with one service call", status, len(env.svc.revokeInputs))
	}
}
