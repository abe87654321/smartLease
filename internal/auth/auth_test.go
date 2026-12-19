package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/policy"
)

func testPolicy() policy.Policy {
	return policy.Policy{
		Agent:    "ag_test",
		Version:  1,
		Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax:       "200.00",
			SpendPerMonthMax:       "3000.00",
			UsagePerLeasePerDayMax: "50.00",
			MaxConcurrentLeases:    2,
		},
		Renewal: policy.Renewal{
			Mode:              "ask",
			RenewPeriodDays:   1,
			MaxCostPerRenewal: "80.00",
		},
	}
}

func wantCode(t *testing.T, err error, code apierr.Code, status int) {
	t.Helper()
	if err == nil {
		t.Fatalf("got nil error, want %s (%d)", code, status)
	}
	var ae apierr.Error
	if !errors.As(err, &ae) {
		var aep *apierr.Error
		if errors.As(err, &aep) && aep != nil {
			ae = *aep
		} else {
			t.Fatalf("error %v is not apierr.Error", err)
		}
	}
	if ae.Code != code || ae.HTTP != status {
		t.Fatalf("error = %s/%d (%v), want %s/%d", ae.Code, ae.HTTP, err, code, status)
	}
}

func TestKeyFingerprint(t *testing.T) {
	a := KeyFingerprint([]byte("pubkey-a"))
	b := KeyFingerprint([]byte("pubkey-a"))
	c := KeyFingerprint([]byte("pubkey-b"))
	if a != b || a == c {
		t.Fatalf("fingerprints a=%q b=%q c=%q", a, b, c)
	}
	if !strings.HasPrefix(a, "ed25519:") || len(a) != len("ed25519:")+8 {
		t.Fatalf("fingerprint format = %q", a)
	}
}

func TestUserCodeFormat(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		code, err := GenerateUserCode()
		if err != nil {
			t.Fatalf("GenerateUserCode: %v", err)
		}
		if len(code) != 9 || code[4] != '-' {
			t.Fatalf("code format = %q", code)
		}
		for _, r := range strings.ReplaceAll(code, "-", "") {
			if !strings.ContainsRune("ABCDEFGHJKMNPQRSTUVWXYZ23456789", r) {
				t.Fatalf("code %q contains ambiguous/invalid rune %q", code, r)
			}
		}
		if seen[code] {
			t.Fatalf("duplicate code %q", code)
		}
		seen[code] = true
	}
}

func TestSignatureVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	body := []byte(`{"device_code":"abc"}`)
	nonceBytes := make([]byte, 16)
	_, _ = rand.Read(nonceBytes)
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	header := SignRequest(priv, "ag_pending", "app.ql.example", http.MethodPost, "/v1/oauth/token", body, "", now.Unix(), nonce)

	sig, err := VerifyRequestSignature(pub, "app.ql.example", http.MethodPost, "/v1/oauth/token", body, "", header, now)
	if err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	if sig.Agent != "ag_pending" || sig.Nonce != nonce || sig.Timestamp != now.Unix() {
		t.Errorf("parsed signature = %+v", sig)
	}
	if _, err := VerifyRequestSignature(pub, "app.ql.example", http.MethodPost, "/v1/oauth/token", append(body, ' '), "", header, now); err == nil {
		t.Error("tampered body accepted")
	} else {
		wantCode(t, err, apierr.CodeInvalidSignature, http.StatusUnauthorized)
	}
	if _, err := VerifyRequestSignature(pub, "app.ql.example", http.MethodPost, "/v1/oauth/token", body, "some-token", header, now); err == nil {
		t.Error("access token mismatch accepted")
	}
	if _, err := VerifyRequestSignature(pub, "app.ql.example", http.MethodPost, "/v1/oauth/token", body, "", header, now.Add(301*time.Second)); err == nil {
		t.Error("skew > 300s accepted")
	} else {
		wantCode(t, err, apierr.CodeClockSkew, http.StatusUnauthorized)
	}
	if _, err := VerifyRequestSignature(pub, "app.ql.example", http.MethodPost, "/v1/oauth/token", body, "", "bogus", now); err == nil {
		t.Error("malformed header accepted")
	} else {
		wantCode(t, err, apierr.CodeInvalidSignature, http.StatusUnauthorized)
	}
}

func TestStartDeviceSuccess(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store := newFakeStore()
	svc, err := NewService(store, Config{
		AppBaseURL: "https://app.ql.example",
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pubB64 := base64.RawURLEncoding.EncodeToString(pub)

	res, err := svc.StartDevice(context.Background(), "my agent", pubB64, "203.0.113.9")
	if err != nil {
		t.Fatalf("StartDevice: %v", err)
	}
	if res.DeviceCode == "" || res.VerificationURI != "https://app.ql.example/link" {
		t.Errorf("result = %+v", res)
	}
	if !strings.HasPrefix(res.QR, "data:image/png;base64,") || len(res.QR) < 100 {
		t.Errorf("qr not a PNG data URL: %.60q", res.QR)
	}
	if res.Interval != 5 || res.ExpiresIn != 600 {
		t.Errorf("interval=%d expires_in=%d", res.Interval, res.ExpiresIn)
	}
	if len(store.requests) != 1 {
		t.Fatalf("stored requests = %d", len(store.requests))
	}
	var got DeviceRequest
	for _, r := range store.requests {
		got = r
	}
	if got.UserCode != res.UserCode || got.AgentName != "my agent" || string(got.AgentPubkey) != string(pub) {
		t.Errorf("stored request = %+v", got)
	}
	if got.Status != "pending" || got.RequesterIP != "203.0.113.9" {
		t.Errorf("stored status/ip = %s/%s", got.Status, got.RequesterIP)
	}
	if !got.ExpiresAt.Equal(now.Add(10*time.Minute)) || !got.CreatedAt.Equal(now) {
		t.Errorf("times = %v / %v", got.ExpiresAt, got.CreatedAt)
	}
	h := sha256.Sum256([]byte(res.DeviceCode))
	if hex.EncodeToString(got.DeviceCodeHash) != hex.EncodeToString(h[:]) {
		t.Error("stored device code hash does not match returned device_code")
	}
}

func TestStartDeviceValidation(t *testing.T) {
	store := newFakeStore()
	svc, err := NewService(store, Config{AppBaseURL: "https://app.ql.example"})
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	validPub := base64.RawURLEncoding.EncodeToString(pub)
	cases := []struct {
		name, agent, pubkey, ip string
	}{
		{"empty name", "", validPub, "203.0.113.9"},
		{"long name", strings.Repeat("a", 121), validPub, "203.0.113.9"},
		{"bad pubkey b64", "agent", "not base64!", "203.0.113.9"},
		{"short pubkey", "agent", base64.RawURLEncoding.EncodeToString([]byte("short")), "203.0.113.9"},
		{"bad ip", "agent", validPub, "not-an-ip"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.StartDevice(context.Background(), tc.agent, tc.pubkey, tc.ip); err == nil {
				t.Fatal("StartDevice accepted invalid input")
			} else {
				var ae apierr.Error
				if !errors.As(err, &ae) || ae.HTTP != http.StatusBadRequest {
					t.Fatalf("error = %v, want HTTP 400 apierr", err)
				}
			}
		})
	}
	if len(store.requests) != 0 {
		t.Fatalf("invalid requests were persisted: %d", len(store.requests))
	}
}

func TestStartDeviceRetriesUserCodeCollision(t *testing.T) {
	store := newFakeStore()
	store.collisions = 1
	svc, err := NewService(store, Config{AppBaseURL: "https://app.ql.example"})
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := svc.StartDevice(context.Background(), "agent", base64.RawURLEncoding.EncodeToString(pub), "203.0.113.9"); err != nil {
		t.Fatalf("StartDevice: %v", err)
	}
	if store.insertAttempts != 2 {
		t.Errorf("insert attempts = %d, want 2", store.insertAttempts)
	}
}

func TestPollTokenPendingAndValidation(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store := newFakeStore()
	svc, err := NewService(store, Config{AppBaseURL: "https://app.ql.example", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	body := []byte(`{"device_code":"devcode"}`)
	hash := sha256.Sum256([]byte("devcode"))
	store.requests[hex.EncodeToString(hash[:])] = DeviceRequest{
		DeviceCodeHash: hash[:],
		UserCode:       "ABCD-2345",
		AgentName:      "agent",
		AgentPubkey:    pub,
		RequesterIP:    "203.0.113.9",
		Status:         "pending",
		ExpiresAt:      now.Add(10 * time.Minute),
		CreatedAt:      now,
	}
	nonce := func() string {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	// A signature captured for a different host is rejected.
	wrongHost := SignRequest(priv, "ag_pending", "evil.example", http.MethodPost, "/v1/oauth/token", body, "", now.Unix(), nonce())
	if _, err := svc.PollToken(context.Background(), "devcode", body, wrongHost); err == nil {
		t.Fatal("wrong-host poll signature accepted")
	} else {
		wantCode(t, err, apierr.CodeInvalidSignature, http.StatusUnauthorized)
	}
	header := SignRequest(priv, "ag_pending", "app.ql.example", http.MethodPost, "/v1/oauth/token", body, "", now.Unix(), nonce())

	res, err := svc.PollToken(context.Background(), "devcode", body, header)
	if err != nil {
		t.Fatalf("PollToken pending: %v", err)
	}
	if !res.Pending || res.Token != nil || res.Interval != 5 {
		t.Fatalf("pending result = %+v", res)
	}

	// Replaying the exact signed request (same nonce) must be rejected.
	if _, err := svc.PollToken(context.Background(), "devcode", body, header); err == nil {
		t.Fatal("replayed nonce accepted")
	} else {
		wantCode(t, err, apierr.CodeReplayedRequest, http.StatusUnauthorized)
	}

	// Unknown device code.
	otherBody := []byte(`{"device_code":"unknown"}`)
	otherHeader := SignRequest(priv, "ag_pending", "app.ql.example", http.MethodPost, "/v1/oauth/token", otherBody, "", now.Unix(), nonce())
	if _, err := svc.PollToken(context.Background(), "unknown", otherBody, otherHeader); err == nil {
		t.Fatal("unknown device code accepted")
	} else {
		wantCode(t, err, apierr.CodeUnauthenticated, http.StatusUnauthorized)
	}

	// Expired pending request returns 400 CONFIRMATION_EXPIRED and marks it expired.
	now = now.Add(11 * time.Minute)
	expBody := []byte(`{"device_code":"devcode"}`)
	expHeader := SignRequest(priv, "ag_pending", "app.ql.example", http.MethodPost, "/v1/oauth/token", expBody, "", now.Unix(), nonce())
	if _, err := svc.PollToken(context.Background(), "devcode", expBody, expHeader); err == nil {
		t.Fatal("expired device code accepted")
	} else {
		wantCode(t, err, apierr.CodeConfirmationExpired, http.StatusBadRequest)
	}
	if store.requests[hex.EncodeToString(hash[:])].Status != "expired" {
		t.Error("expired device request not marked expired")
	}
}

func TestPollTokenApprovedIssuesTokens(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	store := newFakeStore()
	pol := testPolicy()
	pol.Agent = "ag_abc123"
	bodyBytes, _, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatal(err)
	}
	store.policyBody = bodyBytes
	store.policyVersion = 1
	store.scopes = []string{"read", "lease"}

	svc, err := NewService(store, Config{AppBaseURL: "https://app.ql.example", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	body := []byte(`{"device_code":"devcode"}`)
	hash := sha256.Sum256([]byte("devcode"))
	store.requests[hex.EncodeToString(hash[:])] = DeviceRequest{
		DeviceCodeHash: hash[:],
		UserCode:       "ABCD-2345",
		AgentName:      "agent",
		AgentPubkey:    pub,
		RequesterIP:    "203.0.113.9",
		Status:         "approved",
		AgentID:        "ag_abc123",
		Scopes:         []string{"read", "lease"},
		ExpiresAt:      now.Add(10 * time.Minute),
		CreatedAt:      now,
	}
	nonceBytes := make([]byte, 16)
	_, _ = rand.Read(nonceBytes)
	header := SignRequest(priv, "ag_pending", "app.ql.example", http.MethodPost, "/v1/oauth/token", body, "", now.Unix(), base64.RawURLEncoding.EncodeToString(nonceBytes))

	res, err := svc.PollToken(context.Background(), "devcode", body, header)
	if err != nil {
		t.Fatalf("PollToken approved: %v", err)
	}
	if res.Pending || res.Token == nil {
		t.Fatalf("result = %+v", res)
	}
	tok := res.Token
	if !strings.HasPrefix(tok.AccessToken, "qla_") || !strings.HasPrefix(tok.RefreshToken, "qlr_") {
		t.Errorf("token prefixes: access=%q refresh=%q", tok.AccessToken, tok.RefreshToken)
	}
	if tok.AgentID != "ag_abc123" || tok.ExpiresIn != 3600 || tok.PolicyVersion != 1 {
		t.Errorf("token metadata = %+v", tok)
	}
	if len(tok.Scopes) != 2 || tok.Scopes[0] != "read" || tok.Scopes[1] != "lease" {
		t.Errorf("scopes = %v", tok.Scopes)
	}
	if tok.Policy.Caps.SpendPerLeaseMax != "200.00" || tok.Policy.Currency != "CNY" {
		t.Errorf("policy = %+v", tok.Policy)
	}
	if len(store.lastComplete) == 0 || store.completeCount != 1 {
		t.Fatalf("complete params missing/count=%d", store.completeCount)
	}
	cp := store.lastCompleteParams
	wantAccess := sha256.Sum256([]byte(tok.AccessToken))
	wantRefresh := sha256.Sum256([]byte(tok.RefreshToken))
	if hex.EncodeToString(cp.AccessTokenHash) != hex.EncodeToString(wantAccess[:]) {
		t.Error("access token hash mismatch")
	}
	if hex.EncodeToString(cp.RefreshTokenHash) != hex.EncodeToString(wantRefresh[:]) {
		t.Error("refresh token hash mismatch")
	}
	if !cp.AccessExpiresAt.Equal(now.Add(time.Hour)) || !cp.RefreshExpiresAt.Equal(now.Add(90*24*time.Hour)) {
		t.Errorf("expiries = %v / %v", cp.AccessExpiresAt, cp.RefreshExpiresAt)
	}
	if cp.RefreshFamilyID == "" {
		t.Error("empty refresh family id")
	}

	// Second poll after consumption is rejected.
	body2 := []byte(`{"device_code":"devcode"}`)
	nonce2 := make([]byte, 16)
	_, _ = rand.Read(nonce2)
	header2 := SignRequest(priv, "ag_pending", "app.ql.example", http.MethodPost, "/v1/oauth/token", body2, "", now.Unix(), base64.RawURLEncoding.EncodeToString(nonce2))
	if _, err := svc.PollToken(context.Background(), "devcode", body2, header2); err == nil {
		t.Fatal("consumed device code issued tokens twice")
	} else {
		wantCode(t, err, apierr.CodeUnauthenticated, http.StatusBadRequest)
	}
}

type fakeStore struct {
	mu                 sync.Mutex
	requests           map[string]DeviceRequest // key: hex(device_code_hash)
	nonces             map[string]bool
	insertAttempts     int
	collisions         int
	policyBody         []byte
	policyVersion      int
	scopes             []string
	completeCount      int
	lastComplete       []byte
	lastCompleteParams CompleteParams
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		requests: make(map[string]DeviceRequest),
		nonces:   make(map[string]bool),
	}
}

func (f *fakeStore) InsertDeviceRequest(_ context.Context, req DeviceRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.insertAttempts++
	if f.collisions > 0 {
		f.collisions--
		return ErrUserCodeCollision
	}
	f.requests[hex.EncodeToString(req.DeviceCodeHash)] = req
	return nil
}

func (f *fakeStore) GetDeviceRequestByCodeHash(_ context.Context, hash []byte) (DeviceRequest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	req, ok := f.requests[hex.EncodeToString(hash)]
	if !ok {
		return DeviceRequest{}, ErrNotFound
	}
	return req, nil
}

func (f *fakeStore) MarkDeviceRequestExpired(_ context.Context, hash []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := hex.EncodeToString(hash)
	req, ok := f.requests[key]
	if !ok {
		return ErrNotFound
	}
	if req.Status == "pending" {
		req.Status = "expired"
		f.requests[key] = req
	}
	return nil
}

func (f *fakeStore) InsertNonce(_ context.Context, agentKey, nonce string, _ time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := agentKey + "\x00" + nonce
	if f.nonces[key] {
		return false, nil
	}
	f.nonces[key] = true
	return true, nil
}

func (f *fakeStore) GetRefreshTokenByHash(context.Context, []byte) (RefreshTokenRecord, error) {
	return RefreshTokenRecord{}, ErrNotFound
}

func (f *fakeStore) GetAccessTokenByHash(context.Context, []byte) (TokenRecord, error) {
	return TokenRecord{}, ErrNotFound
}

func (f *fakeStore) ListAgentsByWallet(context.Context, string) ([]AgentSummary, error) {
	return nil, nil
}

func (f *fakeStore) RevokeAgent(context.Context, string, string, time.Time) error {
	return ErrNotFound
}

func (f *fakeStore) RotateRefreshToken(context.Context, RotateParams) (Completion, error) {
	return Completion{}, ErrNotFound
}

func (f *fakeStore) CompleteDeviceAuthorization(_ context.Context, params CompleteParams) (Completion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.completeCount++
	if len(f.lastComplete) > 0 && string(f.lastComplete) == string(params.DeviceCodeHash) {
		return Completion{}, ErrDeviceUnavailable
	}
	key := hex.EncodeToString(params.DeviceCodeHash)
	req, ok := f.requests[key]
	if !ok || req.Status != "approved" {
		return Completion{}, ErrDeviceUnavailable
	}
	req.Status = "consumed"
	f.requests[key] = req
	f.lastComplete = append([]byte(nil), params.DeviceCodeHash...)
	f.lastCompleteParams = params
	return Completion{
		AgentID:       req.AgentID,
		Scopes:        req.Scopes,
		PolicyVersion: f.policyVersion,
		PolicyBody:    f.policyBody,
	}, nil
}
