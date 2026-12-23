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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/idempotency"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/wallet"
)

type fakeAuthStore struct {
	mu            sync.Mutex
	device        map[string]auth.DeviceRequest
	nonces        map[string]bool
	refreshTokens map[string]auth.RefreshTokenRecord
	accessTokens  map[string]auth.TokenRecord
	agents        []auth.AgentSummary
	policyBody    []byte
	policyVer     int
	scopes        []string
	completed     int
	rotated       int
	wallet        *wallet.Wallet
	topupCalls    int
	topupParams   []wallet.TopupParams
	transactions  []wallet.Transaction
	idem          map[string]idempotency.Record
}

func newFakeAuthStore() *fakeAuthStore {
	return &fakeAuthStore{
		device:        make(map[string]auth.DeviceRequest),
		nonces:        make(map[string]bool),
		refreshTokens: make(map[string]auth.RefreshTokenRecord),
		accessTokens:  make(map[string]auth.TokenRecord),
		idem:          make(map[string]idempotency.Record),
	}
}

func (f *fakeAuthStore) ListAgentsByWallet(_ context.Context, walletID string) ([]auth.AgentSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]auth.AgentSummary, 0, len(f.agents))
	for _, ag := range f.agents {
		if ag.WalletID == walletID {
			ag.Scopes = append([]string(nil), ag.Scopes...)
			out = append(out, ag)
		}
	}
	return out, nil
}

func (f *fakeAuthStore) RevokeAgent(_ context.Context, walletID, agentID string, now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.agents {
		if f.agents[i].ID == agentID && f.agents[i].WalletID == walletID {
			if f.agents[i].Status != "revoked" {
				f.agents[i].Status = "revoked"
				t := now
				f.agents[i].RevokedAt = &t
			}
			return nil
		}
	}
	return auth.ErrNotFound
}

func (f *fakeAuthStore) GetAccessTokenByHash(_ context.Context, hash []byte) (auth.TokenRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.accessTokens[hex.EncodeToString(hash)]
	if !ok {
		return auth.TokenRecord{}, auth.ErrNotFound
	}
	return rec, nil
}

func (f *fakeAuthStore) InsertDeviceRequest(_ context.Context, req auth.DeviceRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.device[hex.EncodeToString(req.DeviceCodeHash)] = req
	return nil
}

func (f *fakeAuthStore) GetDeviceRequestByCodeHash(_ context.Context, hash []byte) (auth.DeviceRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	req, ok := f.device[hex.EncodeToString(hash)]
	if !ok {
		return auth.DeviceRequest{}, auth.ErrNotFound
	}
	return req, nil
}

func (f *fakeAuthStore) MarkDeviceRequestExpired(_ context.Context, hash []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := hex.EncodeToString(hash)
	req, ok := f.device[key]
	if ok && req.Status == auth.StatusPending {
		req.Status = auth.StatusExpired
		f.device[key] = req
	}
	return nil
}

func (f *fakeAuthStore) InsertNonce(_ context.Context, agentKey, nonce string, _ time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := agentKey + "\x00" + nonce
	if f.nonces[key] {
		return false, nil
	}
	f.nonces[key] = true
	return true, nil
}

func (f *fakeAuthStore) CompleteDeviceAuthorization(_ context.Context, params auth.CompleteParams) (auth.Completion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := hex.EncodeToString(params.DeviceCodeHash)
	req, ok := f.device[key]
	if !ok || req.Status != auth.StatusApproved {
		return auth.Completion{}, auth.ErrDeviceUnavailable
	}
	req.Status = auth.StatusConsumed
	f.device[key] = req
	f.completed++
	return auth.Completion{
		AgentID:       req.AgentID,
		Scopes:        f.scopes,
		PolicyVersion: f.policyVer,
		PolicyBody:    f.policyBody,
	}, nil
}

func (f *fakeAuthStore) GetRefreshTokenByHash(_ context.Context, hash []byte) (auth.RefreshTokenRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.refreshTokens[hex.EncodeToString(hash)]
	if !ok {
		return auth.RefreshTokenRecord{}, auth.ErrNotFound
	}
	return rec, nil
}

func (f *fakeAuthStore) RotateRefreshToken(_ context.Context, params auth.RotateParams) (auth.Completion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := hex.EncodeToString(params.TokenHash)
	rec, ok := f.refreshTokens[key]
	if !ok {
		return auth.Completion{}, auth.ErrNotFound
	}
	if rec.UsedAt != nil {
		return auth.Completion{}, auth.ErrRefreshReuse
	}
	usedAt := params.Now
	rec.UsedAt = &usedAt
	f.refreshTokens[key] = rec
	next := rec
	next.TokenHash = append([]byte(nil), params.RefreshTokenHash...)
	next.ExpiresAt = params.RefreshExpiresAt
	f.refreshTokens[hex.EncodeToString(params.RefreshTokenHash)] = next
	f.rotated++
	return auth.Completion{
		AgentID:       rec.AgentID,
		Scopes:        rec.Scopes,
		PolicyVersion: f.policyVer,
		PolicyBody:    f.policyBody,
	}, nil
}

func TestOauthRefreshEndpoint(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store := newFakeAuthStore()
	pol := policy.Policy{
		Agent: "ag_refresh", Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "3000.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
	}
	body, _, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatal(err)
	}
	store.policyBody = body
	store.policyVer = 1
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const refreshPlain = "qlr_handler_refresh_token"
	hash := sha256.Sum256([]byte(refreshPlain))
	store.refreshTokens[hex.EncodeToString(hash[:])] = auth.RefreshTokenRecord{
		TokenHash: hash[:], AgentID: "ag_refresh", FamilyID: "rf_handler",
		ExpiresAt: now.Add(24 * time.Hour), Scopes: []string{"read", "lease"},
		AgentPubkey: pub, AgentStatus: "active",
	}
	svc, err := auth.NewService(store, auth.Config{AppBaseURL: "https://app.ql.example", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	srv := &apiServer{auth: svc}

	signedCall := func(refreshToken string) *httptest.ResponseRecorder {
		t.Helper()
		reqBody := []byte(`{"refresh_token":"` + refreshToken + `"}`)
		nonce := make([]byte, 16)
		_, _ = rand.Read(nonce)
		sig := auth.SignRequest(priv, "ag_refresh", "app.ql.example", http.MethodPost, "/v1/oauth/refresh", reqBody, "", now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
		req := httptest.NewRequest(http.MethodPost, "/v1/oauth/refresh", bytes.NewReader(reqBody))
		req.Header.Set("X-QL-Agent-Sig", sig)
		rec := httptest.NewRecorder()
		srv.OauthRefresh(rec, req)
		return rec
	}

	rec := signedCall(refreshPlain)
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh status = %d body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	var resp api.TokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode refresh response: %v", err)
	}
	if resp.SpecVersion != api.N11 || resp.AgentId != "ag_refresh" || resp.TokenType != api.Bearer ||
		!strings.HasPrefix(resp.AccessToken, "qla_") || !strings.HasPrefix(resp.RefreshToken, "qlr_") ||
		resp.RefreshToken == refreshPlain || resp.ExpiresIn != 3600 || resp.PolicyVersion != 1 ||
		len(resp.Scopes) != 2 || resp.Caps.SpendPerLeaseMax.Amount != "200.00" || resp.Caps.SpendPerLeaseMax.Currency != "CNY" {
		t.Fatalf("refresh response = %+v", resp)
	}
	if store.rotated != 1 {
		t.Errorf("rotated = %d, want 1", store.rotated)
	}

	// Reusing the old refresh token is rejected with AGENT_FROZEN.
	reuse := signedCall(refreshPlain)
	if reuse.Code != http.StatusForbidden || !strings.Contains(reuse.Body.String(), "AGENT_FROZEN") {
		t.Fatalf("reuse status = %d body=%s", reuse.Code, reuse.Body.String())
	}

	// Missing signature is a 401 INVALID_SIGNATURE.
	unsignedBody := []byte(`{"refresh_token":"` + refreshPlain + `"}`)
	unsigned := httptest.NewRequest(http.MethodPost, "/v1/oauth/refresh", bytes.NewReader(unsignedBody))
	unsignedRec := httptest.NewRecorder()
	srv.OauthRefresh(unsignedRec, unsigned)
	if unsignedRec.Code != http.StatusUnauthorized || !strings.Contains(unsignedRec.Body.String(), "INVALID_SIGNATURE") {
		t.Fatalf("unsigned refresh status = %d body=%s", unsignedRec.Code, unsignedRec.Body.String())
	}

	// Malformed JSON is a 400.
	badReq := httptest.NewRequest(http.MethodPost, "/v1/oauth/refresh", strings.NewReader("{bad"))
	badRec := httptest.NewRecorder()
	srv.OauthRefresh(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("bad refresh status = %d", badRec.Code)
	}
}

type stubApprovalStore struct{}

func (stubApprovalStore) CreateUserWithPasskey(context.Context, string, webauthn.Credential, [][]byte, time.Time) error {
	return errors.New("not implemented")
}
func (stubApprovalStore) GetUser(context.Context, string) (*approval.User, error) {
	return nil, auth.ErrNotFound
}
func (stubApprovalStore) UpdatePasskey(context.Context, webauthn.Credential) error {
	return errors.New("not implemented")
}
func (stubApprovalStore) SetRecoveryCodes(context.Context, string, [][]byte, time.Time) error {
	return errors.New("not implemented")
}
func (stubApprovalStore) LookupActiveRecoveryCodeByHash(context.Context, []byte) (approval.RecoveryCode, error) {
	return approval.RecoveryCode{}, approval.ErrRecoveryCodeInvalid
}
func (stubApprovalStore) ConsumeRecoveryCodeAndAddPasskey(context.Context, string, int64, webauthn.Credential, time.Time) error {
	return errors.New("not implemented")
}
func (stubApprovalStore) GetDeviceRequestByUserCode(context.Context, string) (auth.DeviceRequest, error) {
	return auth.DeviceRequest{}, auth.ErrNotFound
}
func (stubApprovalStore) ListWalletsByUser(context.Context, string) ([]approval.Wallet, error) {
	return nil, nil
}
func (stubApprovalStore) GetWalletForUser(context.Context, string, string) (approval.Wallet, error) {
	return approval.Wallet{}, approval.ErrWalletNotFound
}
func (stubApprovalStore) ApproveDeviceRequest(context.Context, approval.ApproveParams) error {
	return errors.New("not implemented")
}
func (stubApprovalStore) GetConfirmation(context.Context, string) (approval.Confirmation, error) {
	return approval.Confirmation{}, approval.ErrConfirmationNotFound
}
func (stubApprovalStore) ApproveConfirmation(context.Context, approval.ApproveConfirmationParams) (approval.Confirmation, error) {
	return approval.Confirmation{}, errors.New("not implemented")
}
func (stubApprovalStore) ConsumeHumanToken(context.Context, approval.ConsumeHumanTokenParams) (approval.Confirmation, error) {
	return approval.Confirmation{}, errors.New("not implemented")
}
func (stubApprovalStore) RotateRecoveryCodes(context.Context, string, int64, [][]byte, time.Time) error {
	return errors.New("not implemented")
}
func (stubApprovalStore) CountUnusedRecoveryCodes(context.Context, string) (int, error) {
	return 0, nil
}
func (stubApprovalStore) HighestRecoveryCodeID(context.Context, string) (int64, error) {
	return 0, nil
}
func (stubApprovalStore) ListPasskeysForUser(context.Context, string) ([]approval.PasskeyInfo, error) {
	return nil, nil
}
func (stubApprovalStore) AddPasskeyForUser(context.Context, string, webauthn.Credential, time.Time) error {
	return errors.New("not implemented")
}
func (stubApprovalStore) RemovePasskeyForUser(context.Context, string, []byte, time.Time) error {
	return errors.New("not implemented")
}

type stubPolicyStore struct{}

func (stubPolicyStore) GetPolicyAgentContext(context.Context, string) (policy.AgentContext, error) {
	return policy.AgentContext{}, policy.ErrNotFound
}
func (stubPolicyStore) GetLatestPolicy(context.Context, string) (policy.PolicyRecord, error) {
	return policy.PolicyRecord{}, policy.ErrNotFound
}
func (stubPolicyStore) CreateProposal(context.Context, policy.CreateProposalParams) error {
	return errors.New("not implemented")
}
func (stubPolicyStore) ApproveProposal(context.Context, policy.ApproveProposalParams) (policy.PolicyRecord, error) {
	return policy.PolicyRecord{}, errors.New("not implemented")
}
func (stubPolicyStore) SetPolicyAsOwner(context.Context, policy.SetPolicyAsOwnerParams) (policy.PolicyRecord, error) {
	return policy.PolicyRecord{}, errors.New("not implemented")
}

func TestOauthDeviceAndTokenEndpoints(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store := newFakeAuthStore()
	svc, err := auth.NewService(store, auth.Config{AppBaseURL: "https://app.ql.example", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	srv := &apiServer{auth: svc}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)
	deviceReq := map[string]string{"agent_name": "agent one", "agent_pubkey": pubB64}
	body, _ := json.Marshal(deviceReq)
	req := httptest.NewRequest(http.MethodPost, "/v1/oauth/device", bytes.NewReader(body))
	req.RemoteAddr = "203.0.113.5:43210"
	rec := httptest.NewRecorder()
	srv.OauthDevice(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("device status = %d body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	var devResp api.DeviceAuthorizationResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &devResp); err != nil {
		t.Fatalf("decode device response: %v", err)
	}
	if devResp.SpecVersion != api.N11 || devResp.DeviceCode == "" || devResp.UserCode == "" ||
		!strings.HasPrefix(devResp.Qr, "data:image/png;base64,") || devResp.Interval != 5 || devResp.ExpiresIn != 600 ||
		devResp.VerificationUri != "https://app.ql.example/link" {
		t.Errorf("device response = %+v", devResp)
	}

	// Malformed request -> structured ErrorResponse.
	req = httptest.NewRequest(http.MethodPost, "/v1/oauth/device", strings.NewReader("{bad"))
	rec = httptest.NewRecorder()
	srv.OauthDevice(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad device request status = %d", rec.Code)
	}
	var errResp struct {
		SpecVersion string `json:"spec_version"`
		Error       struct {
			Code string `json:"code"`
			HTTP int    `json:"http"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil || errResp.SpecVersion != "1.1" || errResp.Error.HTTP != 400 {
		t.Fatalf("bad device error body = %s err=%v", rec.Body.String(), err)
	}

	// Poll before approval -> 202 pending.
	tokenBody := []byte(`{"device_code":"` + devResp.DeviceCode + `"}`)
	nonceBytes := make([]byte, 16)
	_, _ = rand.Read(nonceBytes)
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	sig := auth.SignRequest(priv, "ag_pending", "app.ql.example", http.MethodPost, "/v1/oauth/token", tokenBody, "", now.Unix(), nonce)
	req = httptest.NewRequest(http.MethodPost, "/v1/oauth/token", bytes.NewReader(tokenBody))
	req.Header.Set("X-QL-Agent-Sig", sig)
	rec = httptest.NewRecorder()
	srv.OauthToken(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("pending token status = %d body=%s", rec.Code, rec.Body.String())
	}
	var pending api.PendingResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &pending); err != nil || pending.Status != api.PendingResponseStatusPending || pending.SpecVersion != api.N11 ||
		pending.Interval == nil || *pending.Interval != 5 {
		t.Fatalf("pending response = %s", rec.Body.String())
	}

	// Replay -> 401 REPLAYED_REQUEST.
	req = httptest.NewRequest(http.MethodPost, "/v1/oauth/token", bytes.NewReader(tokenBody))
	req.Header.Set("X-QL-Agent-Sig", sig)
	rec = httptest.NewRecorder()
	srv.OauthToken(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "REPLAYED_REQUEST") {
		t.Fatalf("replay response = %d %s", rec.Code, rec.Body.String())
	}

	// Bad signature -> 401 INVALID_SIGNATURE.
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	nonce2 := make([]byte, 16)
	_, _ = rand.Read(nonce2)
	badSig := auth.SignRequest(otherPriv, "ag_pending", "app.ql.example", http.MethodPost, "/v1/oauth/token", tokenBody, "", now.Unix(), base64.RawURLEncoding.EncodeToString(nonce2))
	req = httptest.NewRequest(http.MethodPost, "/v1/oauth/token", bytes.NewReader(tokenBody))
	req.Header.Set("X-QL-Agent-Sig", badSig)
	rec = httptest.NewRecorder()
	srv.OauthToken(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "INVALID_SIGNATURE") {
		t.Fatalf("bad sig response = %d %s", rec.Code, rec.Body.String())
	}

	// Approve the device request and issue tokens.
	pol := policy.Policy{
		Agent: "ag_e2e", Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "3000.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
	}
	polBody, _, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatal(err)
	}
	store.mu.Lock()
	codeHash := sha256.Sum256([]byte(devResp.DeviceCode))
	d := store.device[hex.EncodeToString(codeHash[:])]
	d.Status = auth.StatusApproved
	d.AgentID = "ag_e2e"
	store.device[hex.EncodeToString(codeHash[:])] = d
	store.policyBody = polBody
	store.policyVer = 1
	store.scopes = []string{"read", "lease"}
	store.mu.Unlock()

	nonce3 := make([]byte, 16)
	_, _ = rand.Read(nonce3)
	sig3 := auth.SignRequest(priv, "ag_pending", "app.ql.example", http.MethodPost, "/v1/oauth/token", tokenBody, "", now.Unix(), base64.RawURLEncoding.EncodeToString(nonce3))
	req = httptest.NewRequest(http.MethodPost, "/v1/oauth/token", bytes.NewReader(tokenBody))
	req.Header.Set("X-QL-Agent-Sig", sig3)
	rec = httptest.NewRecorder()
	srv.OauthToken(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("token status = %d body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("token Cache-Control = %q", got)
	}
	var tok api.TokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &tok); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	if tok.SpecVersion != api.N11 || tok.AgentId != "ag_e2e" || tok.TokenType != api.Bearer ||
		!strings.HasPrefix(tok.AccessToken, "qla_") || !strings.HasPrefix(tok.RefreshToken, "qlr_") ||
		tok.ExpiresIn != 3600 || tok.PolicyVersion != 1 || len(tok.Scopes) != 2 {
		t.Errorf("token response = %+v", tok)
	}
	if tok.Caps.SpendPerLeaseMax.Amount != "200.00" || tok.Caps.SpendPerLeaseMax.Currency != "CNY" ||
		tok.Caps.MaxConcurrentLeases != 2 {
		t.Errorf("caps = %+v", tok.Caps)
	}
}

func TestNewHandlerWiringAndMiddleware(t *testing.T) {
	cfg := Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		SecureCookies: false,
		Logger:        redact.NewLogger(io.Discard, nil),
		City:          func(string) string { return "Test City" },
	}
	store := newFakeAuthStore()
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, cfg)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/link", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /link status = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(requestidHeader) == "" {
		t.Error("X-Request-ID header missing")
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Errorf("CSP = %q", rec.Header().Get("Content-Security-Policy"))
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{
		"agent_name":   "agent",
		"agent_pubkey": base64.RawURLEncoding.EncodeToString(pub),
	})
	req = httptest.NewRequest(http.MethodPost, "/v1/oauth/device", bytes.NewReader(body))
	req.RemoteAddr = "203.0.113.5:43210"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/oauth/device status = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-RateLimit-Limit") == "" {
		t.Error("rate limit headers missing")
	}

	// A protected /v1 route without credentials is rejected by auth middleware.
	req = httptest.NewRequest(http.MethodGet, "/v1/wallet", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"code":"UNAUTHENTICATED"`) {
		t.Fatalf("unauthenticated wallet status = %d body=%s", rec.Code, rec.Body.String())
	}

	// A protected wallet route, once authenticated and signed, returns a
	// spec-versioned API error when the token has no resolvable wallet.
	const token = "qla_wiring_access_token_value"
	now := time.Now()
	tokenHash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_wire", Scopes: []string{"read"},
		ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	sig := auth.SignRequest(priv, "ag_wire", "app.ql.example", http.MethodGet, "/v1/wallet/transactions", nil, token, now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	req = httptest.NewRequest(http.MethodGet, "/v1/wallet/transactions", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-QL-Agent-Sig", sig)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("wallet transactions status = %d, want 404 body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"spec_version":"1.1"`) {
		t.Errorf("wallet transactions error body = %s", rec.Body.String())
	}
}

func TestListAgentsAndRevokeEndpoint(t *testing.T) {
	now := time.Date(2026, 12, 17, 15, 0, 0, 0, time.UTC)
	store := newFakeAuthStore()
	created := now.Add(-time.Hour)
	store.agents = []auth.AgentSummary{
		{ID: "ag_1", WalletID: "w_1", DisplayName: "agent one", KeyFP: "ed25519:11111111", Status: "active", Scopes: []string{"read", "lease"}, CreatedAt: created},
		{ID: "ag_2", WalletID: "w_1", DisplayName: "agent two", KeyFP: "ed25519:22222222", Status: "active", Scopes: []string{"read"}, CreatedAt: created},
		{ID: "ag_other", WalletID: "w_2", DisplayName: "other wallet", KeyFP: "ed25519:33333333", Status: "active", CreatedAt: created},
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const token = "qla_agents_access_token"
	tokenHash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_1", WalletID: "w_1",
		Scopes: []string{"read"}, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	signed := func(method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		var bodyBytes []byte
		if body != "" {
			bodyBytes = []byte(body)
		}
		nonce := make([]byte, 16)
		_, _ = rand.Read(nonce)
		sig := auth.SignRequest(priv, "ag_1", "app.ql.example", method, path, bodyBytes, token, now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
		req := httptest.NewRequest(method, path, bytes.NewReader(bodyBytes))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-QL-Agent-Sig", sig)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := signed(http.MethodGet, "/v1/auth/agents", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list agents status=%d body=%s", rec.Code, rec.Body.String())
	}
	var list api.AgentsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode agents: %v", err)
	}
	if list.SpecVersion != api.N11 || len(list.Agents) != 2 || list.Agents[0].Id != "ag_1" || list.Agents[1].Id != "ag_2" ||
		list.Agents[0].DisplayName != "agent one" || list.Agents[0].Status != api.AgentSummaryStatusActive ||
		list.Agents[0].Scopes == nil || len(*list.Agents[0].Scopes) != 2 || (*list.Agents[0].Scopes)[0] != "read" {
		t.Fatalf("agents response = %+v", list)
	}

	// Revoke requires Idempotency-Key.
	rec = signed(http.MethodDelete, "/v1/auth/agents/ag_2", "", nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("revoke without key status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = signed(http.MethodDelete, "/v1/auth/agents/ag_2", "", map[string]string{"Idempotency-Key": "   "})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("revoke whitespace key status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Another wallet's agent is not visible/revocable.
	rec = signed(http.MethodDelete, "/v1/auth/agents/ag_other", "", map[string]string{"Idempotency-Key": "ag_1:key-1"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("revoke other wallet status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = signed(http.MethodDelete, "/v1/auth/agents/ag_2", "", map[string]string{"Idempotency-Key": "ag_1:key-2"})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("revoke status=%d body=%s", rec.Code, rec.Body.String())
	}
	if store.agents[1].Status != "revoked" || store.agents[1].RevokedAt == nil || !store.agents[1].RevokedAt.Equal(now) {
		t.Errorf("revoked agent = %+v", store.agents[1])
	}
	// Revocation is idempotent.
	rec = signed(http.MethodDelete, "/v1/auth/agents/ag_2", "", map[string]string{"Idempotency-Key": "ag_1:key-2"})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("repeat revoke status=%d body=%s", rec.Code, rec.Body.String())
	}
}

const requestidHeader = "X-Request-ID"
