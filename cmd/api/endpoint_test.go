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
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/redact"
)

type fakeEndpointService struct {
	createInputs []endpointkeys.CreateInput
	createResult endpointkeys.CreateResult
	createErr    error

	getInputs []endpointkeys.GetInput
	getResult endpointkeys.Endpoint
	getErr    error

	revokeInputs []endpointkeys.RevokeInput
	revokeResult endpointkeys.RevokeResult
	revokeErr    error
}

func (f *fakeEndpointService) CreateKey(_ context.Context, in endpointkeys.CreateInput) (endpointkeys.CreateResult, error) {
	f.createInputs = append(f.createInputs, in)
	return f.createResult, f.createErr
}

func (f *fakeEndpointService) GetEndpoint(_ context.Context, in endpointkeys.GetInput) (endpointkeys.Endpoint, error) {
	f.getInputs = append(f.getInputs, in)
	return f.getResult, f.getErr
}

func (f *fakeEndpointService) RevokeKey(_ context.Context, in endpointkeys.RevokeInput) (endpointkeys.RevokeResult, error) {
	f.revokeInputs = append(f.revokeInputs, in)
	return f.revokeResult, f.revokeErr
}

type endpointTestEnv struct {
	handler http.Handler
	svc     *fakeEndpointService
	store   *fakeAuthStore
	priv    ed25519.PrivateKey
	token   string
	agent   string
	wallet  string
	now     time.Time
}

func newEndpointTestEnv(t *testing.T, scopes ...string) *endpointTestEnv {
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
	const token = "qla_endpoint_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_endpoint", WalletID: "w_endpoint",
		Scopes: scopes, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	svc := &fakeEndpointService{}
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, Config{
		AppBaseURL:      "https://app.ql.example",
		SessionSecret:   []byte("0123456789abcdef0123456789abcdef"),
		Now:             func() time.Time { return now },
		Logger:          redact.NewLogger(io.Discard, nil),
		endpointService: svc,
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &endpointTestEnv{
		handler: h, svc: svc, store: store, priv: priv, token: token,
		agent: "ag_endpoint", wallet: "w_endpoint", now: now,
	}
}

func (e *endpointTestEnv) do(t *testing.T, method, path string, raw []byte, headers map[string]string) (int, []byte) {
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

func decodeEndpointError(t *testing.T, body []byte) apierr.Code {
	t.Helper()
	var resp apierr.Response
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode error body %s: %v", body, err)
	}
	return resp.Error.Code
}

func TestGetLeaseEndpointMetadata(t *testing.T) {
	env := newEndpointTestEnv(t)
	expires := env.now.Add(time.Hour)
	env.svc.getResult = endpointkeys.Endpoint{
		LeaseID: "ls_1", Region: "cn-gd", URL: "https://ls-1.cn-gd.ep.ql.example",
		Model: "DeepSeek-V4.1-Flash", Status: "active",
		Keys: []endpointkeys.Key{{
			ID: "ek_1", LeaseID: "ls_1", Last4: "wxyz", CreatedAt: env.now, ExpiresAt: &expires,
			Status: "active", IPAllow: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		}},
	}
	status, body := env.do(t, http.MethodGet, "/v1/leases/ls_1/endpoint", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET endpoint status=%d body=%s", status, body)
	}
	var resp struct {
		SpecVersion string `json:"spec_version"`
		LeaseID     string `json:"lease_id"`
		URL         string `json:"url"`
		Model       string `json:"model"`
		Status      string `json:"status"`
		Keys        []struct {
			KeyID     string   `json:"key_id"`
			Last4     string   `json:"last4"`
			Status    string   `json:"status"`
			CreatedAt string   `json:"created_at"`
			ExpiresAt string   `json:"expires_at"`
			IPAllow   []string `json:"ip_allow"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || resp.LeaseID != "ls_1" || resp.URL != "https://ls-1.cn-gd.ep.ql.example" ||
		resp.Model != "DeepSeek-V4.1-Flash" || resp.Status != "active" || len(resp.Keys) != 1 ||
		resp.Keys[0].KeyID != "ek_1" || resp.Keys[0].Last4 != "wxyz" || resp.Keys[0].Status != "active" ||
		len(resp.Keys[0].IPAllow) != 1 || resp.Keys[0].IPAllow[0] != "10.0.0.0/8" {
		t.Fatalf("response = %+v", resp)
	}
	if strings.Contains(string(body), "api_key") || strings.Contains(string(body), "key_hash") || strings.Contains(string(body), "qlk_") {
		t.Fatalf("GET endpoint leaked secret fields: %s", body)
	}
	if len(env.svc.getInputs) != 1 || env.svc.getInputs[0] != (endpointkeys.GetInput{LeaseID: "ls_1", AgentID: env.agent, WalletID: env.wallet}) {
		t.Fatalf("get inputs = %+v", env.svc.getInputs)
	}

	// Error mappings.
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantCode   apierr.Code
	}{
		{"lease missing", endpointkeys.ErrLeaseNotFound, http.StatusNotFound, apierr.CodeInternal},
		{"agent frozen", endpointkeys.ErrAgentNotActive, http.StatusForbidden, apierr.CodeAgentFrozen},
		{"invalid", endpointkeys.ErrInvalidInput, http.StatusBadRequest, apierr.CodeInternal},
		{"ip_allow unsupported", endpointkeys.ErrIPAllowUnsupported, http.StatusBadRequest, apierr.CodeInternal},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env.svc.getErr = tc.err
			status, body := env.do(t, http.MethodGet, "/v1/leases/ls_1/endpoint", nil, nil)
			if status != tc.wantStatus || decodeEndpointError(t, body) != tc.wantCode {
				t.Fatalf("status=%d body=%s, want %d %s", status, body, tc.wantStatus, tc.wantCode)
			}
		})
	}
}

func TestCreateLeaseEndpointKeyShowOnceAndRedactedReplay(t *testing.T) {
	env := newEndpointTestEnv(t)
	const secret = "qlk_cn-gd_SHOW_ONCE_SECRET_0123456789abcdef"
	expires := env.now.Add(24 * time.Hour)
	env.svc.createResult = endpointkeys.CreateResult{
		Key: endpointkeys.Key{
			ID: "ek_new", LeaseID: "ls_1", Last4: "cdef", CreatedAt: env.now, ExpiresAt: &expires,
			Status: "active", IPAllow: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		},
		APIKey: secret, URL: "https://ls-1.cn-gd.ep.ql.example", Model: "DeepSeek-V4.1-Flash",
		LeaseStatus: "active", RotatedKeyIDs: []string{"ek_old"},
	}
	reqBody := []byte(`{"overlap_seconds":0}`)
	idemHeaders := map[string]string{"Idempotency-Key": "ag_endpoint:key-1"}
	status, body := env.do(t, http.MethodPost, "/v1/leases/ls_1/endpoint/keys", reqBody, idemHeaders)
	if status != http.StatusCreated {
		t.Fatalf("POST endpoint key status=%d body=%s", status, body)
	}
	var created struct {
		SpecVersion   string   `json:"spec_version"`
		LeaseID       string   `json:"lease_id"`
		KeyID         string   `json:"key_id"`
		APIKey        string   `json:"api_key"`
		Last4         string   `json:"last4"`
		Status        string   `json:"status"`
		URL           string   `json:"url"`
		Model         string   `json:"model"`
		LeaseStatus   string   `json:"lease_status"`
		RotatedKeyIDs []string `json:"rotated_key_ids"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("decode created: %v body=%s", err, body)
	}
	if created.SpecVersion != "1.1" || created.LeaseID != "ls_1" || created.KeyID != "ek_new" || created.APIKey != secret ||
		created.Last4 != "cdef" || created.Status != "active" || created.LeaseStatus != "active" ||
		len(created.RotatedKeyIDs) != 1 || created.RotatedKeyIDs[0] != "ek_old" {
		t.Fatalf("created response = %+v", created)
	}
	if len(env.svc.createInputs) != 1 {
		t.Fatalf("create calls = %d", len(env.svc.createInputs))
	}
	in := env.svc.createInputs[0]
	if in.LeaseID != "ls_1" || in.AgentID != env.agent || in.WalletID != env.wallet ||
		in.Overlap == nil || *in.Overlap != 0 || len(in.IPAllow) != 0 {
		t.Fatalf("create input = %+v", in)
	}
	// Non-empty ip_allow is rejected explicitly until gateway enforcement exists (audit M1).
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/endpoint/keys",
		[]byte(`{"ip_allow":["10.0.0.0/8"]}`), map[string]string{"Idempotency-Key": "ag_endpoint:ipallow-rejected"})
	if status != http.StatusBadRequest || !strings.Contains(string(body), "ip_allow is not enforced") {
		t.Fatalf("ip_allow rejection status=%d body=%s", status, body)
	}
	if len(env.svc.createInputs) != 1 {
		t.Fatalf("rejected ip_allow request reached service: calls=%d", len(env.svc.createInputs))
	}

	// Same Idempotency-Key + same body replays a redacted response and does not
	// re-execute the handler; the persisted body never contains the secret.
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/endpoint/keys", reqBody, idemHeaders)
	if status != http.StatusCreated {
		t.Fatalf("replay status=%d body=%s", status, body)
	}
	if len(env.svc.createInputs) != 1 {
		t.Fatalf("replay re-executed handler: calls=%d", len(env.svc.createInputs))
	}
	var replay map[string]any
	if err := json.Unmarshal(body, &replay); err != nil {
		t.Fatalf("decode replay: %v body=%s", err, body)
	}
	if replay["api_key"] != "[REDACTED]" || replay["key_id"] != "ek_new" {
		t.Fatalf("replay body = %s", body)
	}
	if strings.Contains(string(body), secret) {
		t.Fatal("replay leaked the plaintext endpoint key")
	}
	env.store.mu.Lock()
	for _, rec := range env.store.idem {
		if bytes.Contains(rec.ResponseBody, []byte(secret)) {
			env.store.mu.Unlock()
			t.Fatalf("idempotency store persisted plaintext api_key: %s", rec.ResponseBody)
		}
	}
	env.store.mu.Unlock()

	// Same key + different body conflicts.
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/endpoint/keys", []byte(`{"overlap_seconds":5}`), idemHeaders)
	if status != http.StatusConflict || decodeEndpointError(t, body) != apierr.CodeIdempotencyKeyReused {
		t.Fatalf("mismatch status=%d body=%s", status, body)
	}

	// Input validation and scope checks never reach the service.
	badBodies := []string{`{"overlap_seconds":-1}`, `{"overlap_seconds":86401}`, `{"ip_allow":["not-a-cidr"]}`, `{"unknown":true}`}
	for _, raw := range badBodies {
		status, body := env.do(t, http.MethodPost, "/v1/leases/ls_1/endpoint/keys", []byte(raw),
			map[string]string{"Idempotency-Key": "ag_endpoint:bad-" + raw})
		if status != http.StatusBadRequest {
			t.Fatalf("bad body %s status=%d body=%s, want 400", raw, status, body)
		}
	}
	if len(env.svc.createInputs) != 1 {
		t.Fatalf("invalid requests reached service: %d", len(env.svc.createInputs))
	}
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/endpoint/keys", nil, nil)
	if status != http.StatusBadRequest || decodeEndpointError(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("missing idempotency status=%d body=%s", status, body)
	}

	// Request body is optional (defaults: default overlap, no expiry/IP allow).
	emptyBodyEnv := newEndpointTestEnv(t)
	emptyBodyEnv.svc.createResult = env.svc.createResult
	status, body = emptyBodyEnv.do(t, http.MethodPost, "/v1/leases/ls_1/endpoint/keys", nil,
		map[string]string{"Idempotency-Key": "ag_endpoint:empty-body"})
	if status != http.StatusCreated {
		t.Fatalf("empty body status=%d body=%s", status, body)
	}
	if len(emptyBodyEnv.svc.createInputs) != 1 || emptyBodyEnv.svc.createInputs[0].Overlap != nil ||
		emptyBodyEnv.svc.createInputs[0].ExpiresAt != nil || len(emptyBodyEnv.svc.createInputs[0].IPAllow) != 0 {
		t.Fatalf("empty body input = %+v", emptyBodyEnv.svc.createInputs)
	}

	noScope := newEndpointTestEnv(t, "read")
	status, body = noScope.do(t, http.MethodPost, "/v1/leases/ls_1/endpoint/keys", nil,
		map[string]string{"Idempotency-Key": "ag_endpoint:noscope"})
	if status != http.StatusForbidden || decodeEndpointError(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("missing scope status=%d body=%s", status, body)
	}
	if len(noScope.svc.createInputs) != 0 {
		t.Fatal("missing scope reached service")
	}

	// Service error mappings.
	for _, tc := range []struct {
		err        error
		wantStatus int
		wantCode   apierr.Code
	}{
		{endpointkeys.ErrLeaseNotFound, http.StatusNotFound, apierr.CodeInternal},
		{endpointkeys.ErrAgentNotActive, http.StatusForbidden, apierr.CodeAgentFrozen},
		{endpointkeys.ErrLeaseNotActive, http.StatusConflict, apierr.CodeInvalidStateTransition},
	} {
		errEnv := newEndpointTestEnv(t)
		errEnv.svc.createErr = tc.err
		status, body := errEnv.do(t, http.MethodPost, "/v1/leases/ls_1/endpoint/keys", nil,
			map[string]string{"Idempotency-Key": "ag_endpoint:err-" + string(tc.wantCode)})
		if status != tc.wantStatus || decodeEndpointError(t, body) != tc.wantCode {
			t.Fatalf("err=%v status=%d body=%s, want %d %s", tc.err, status, body, tc.wantStatus, tc.wantCode)
		}
	}
}

func TestRevokeLeaseEndpointKey(t *testing.T) {
	env := newEndpointTestEnv(t)
	headers := map[string]string{"Idempotency-Key": "ag_endpoint:revoke-1"}
	status, body := env.do(t, http.MethodDelete, "/v1/leases/ls_1/endpoint/keys/ek_1", nil, headers)
	if status != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("DELETE status=%d body=%s", status, body)
	}
	if len(env.svc.revokeInputs) != 1 || env.svc.revokeInputs[0] != (endpointkeys.RevokeInput{
		LeaseID: "ls_1", KeyID: "ek_1", AgentID: env.agent, WalletID: env.wallet,
	}) {
		t.Fatalf("revoke inputs = %+v", env.svc.revokeInputs)
	}
	// Replay returns 204 without re-invoking the service.
	status, body = env.do(t, http.MethodDelete, "/v1/leases/ls_1/endpoint/keys/ek_1", nil, headers)
	if status != http.StatusNoContent || len(body) != 0 {
		t.Fatalf("DELETE replay status=%d body=%s", status, body)
	}
	if len(env.svc.revokeInputs) != 1 {
		t.Fatalf("revoke replay re-executed handler: %d", len(env.svc.revokeInputs))
	}

	// Errors.
	env.svc.revokeErr = errors.New("boom")
	status, body = env.do(t, http.MethodDelete, "/v1/leases/ls_1/endpoint/keys/ek_2", nil,
		map[string]string{"Idempotency-Key": "ag_endpoint:revoke-boom"})
	if status != http.StatusInternalServerError || decodeEndpointError(t, body) != apierr.CodeInternal {
		t.Fatalf("internal error status=%d body=%s", status, body)
	}
	notFoundEnv := newEndpointTestEnv(t)
	notFoundEnv.svc.revokeErr = endpointkeys.ErrKeyNotFound
	status, body = notFoundEnv.do(t, http.MethodDelete, "/v1/leases/ls_1/endpoint/keys/ek_missing", nil, headers)
	if status != http.StatusNotFound {
		t.Fatalf("key not found status=%d body=%s", status, body)
	}
	if fake := decodeEndpointError(t, body); fake != apierr.CodeInternal {
		t.Fatalf("key not found code=%s", fake)
	}
	noScope := newEndpointTestEnv(t, "read")
	status, body = noScope.do(t, http.MethodDelete, "/v1/leases/ls_1/endpoint/keys/ek_1", nil, headers)
	if status != http.StatusForbidden || decodeEndpointError(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("missing scope status=%d body=%s", status, body)
	}
	missingKeyEnv := newEndpointTestEnv(t)
	status, body = missingKeyEnv.do(t, http.MethodDelete, "/v1/leases/ls_1/endpoint/keys/ek_1", nil, nil)
	if status != http.StatusBadRequest || decodeEndpointError(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("missing idempotency status=%d body=%s", status, body)
	}
}
