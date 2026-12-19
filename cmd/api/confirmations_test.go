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
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/redact"
)

type fakeConfirmToken struct {
	confirmationID string
	userID         string
	used           bool
	expiresAt      time.Time
}

type fakeConfirmStore struct {
	stubApprovalStore
	confirmations map[string]approval.Confirmation
	tokens        map[string]fakeConfirmToken
}

func (f *fakeConfirmStore) GetConfirmation(_ context.Context, id string) (approval.Confirmation, error) {
	c, ok := f.confirmations[id]
	if !ok {
		return approval.Confirmation{}, approval.ErrConfirmationNotFound
	}
	c.Subject = append([]byte(nil), c.Subject...)
	return c, nil
}
func (f *fakeConfirmStore) ApproveConfirmation(context.Context, approval.ApproveConfirmationParams) (approval.Confirmation, error) {
	return approval.Confirmation{}, approval.ErrConfirmationNotPending
}
func (f *fakeConfirmStore) ConsumeHumanToken(_ context.Context, p approval.ConsumeHumanTokenParams) (approval.Confirmation, error) {
	c, ok := f.confirmations[p.ConfirmationID]
	if !ok {
		return approval.Confirmation{}, approval.ErrConfirmationNotFound
	}
	if c.AgentID != p.AgentID {
		return approval.Confirmation{}, approval.ErrConfirmationNotFound
	}
	if !p.Now.Before(c.Deadline) {
		return approval.Confirmation{}, approval.ErrConfirmationExpired
	}
	tok, ok := f.tokens[hex.EncodeToString(p.TokenHash)]
	if !ok {
		return approval.Confirmation{}, approval.ErrHumanTokenInvalid
	}
	if tok.confirmationID != c.ID {
		return approval.Confirmation{}, approval.ErrConfirmationMismatch
	}
	if tok.used {
		return approval.Confirmation{}, approval.ErrHumanTokenUsed
	}
	if !p.Now.Before(tok.expiresAt) {
		return approval.Confirmation{}, approval.ErrHumanTokenExpired
	}
	if tok.userID != c.WalletUserID {
		return approval.Confirmation{}, approval.ErrConfirmationForbidden
	}
	if c.Status != approval.ConfirmationApproved {
		return approval.Confirmation{}, approval.ErrConfirmationNotPending
	}
	tok.used = true
	f.tokens[hex.EncodeToString(p.TokenHash)] = tok
	c.Status = approval.ConfirmationConsumed
	f.confirmations[c.ID] = c
	c.Subject = append([]byte(nil), c.Subject...)
	return c, nil
}

type confirmTestEnv struct {
	handler             http.Handler
	store               *fakeConfirmStore
	auth                *fakeAuthStore
	priv                ed25519.PrivateKey
	token               string
	agent               string
	now                 time.Time
	validTokenForTest   string
	otherTokenForTest   string
	expiredTokenForTest string
}

func newConfirmTestEnv(t *testing.T) *confirmTestEnv {
	t.Helper()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	hashToken := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])
	}
	const validToken = "qht_valid_confirmation_token_1234567890"
	const otherToken = "qht_other_confirmation_token_0987654321"
	const expiredToken = "qht_expired_confirmation_token_1122334455"
	confStore := &fakeConfirmStore{
		confirmations: map[string]approval.Confirmation{
			"cf_own": {
				ID: "cf_own", AgentID: "ag_confirm", Kind: "cap_raise",
				Subject: []byte(`{"action":"cap_raise"}`), Status: approval.ConfirmationApproved,
				Deadline: now.Add(time.Hour), ApprovedAt: now, CreatedAt: now,
				WalletUserID: "u_confirm",
			},
			"cf_other": {
				ID: "cf_other", AgentID: "ag_other", Kind: "cap_raise",
				Subject: []byte(`{"action":"cap_raise"}`), Status: approval.ConfirmationApproved,
				Deadline: now.Add(time.Hour), ApprovedAt: now, CreatedAt: now,
				WalletUserID: "u_confirm",
			},
			"cf_exp": {
				ID: "cf_exp", AgentID: "ag_confirm", Kind: "cap_raise",
				Subject: []byte(`{"action":"cap_raise"}`), Status: approval.ConfirmationApproved,
				Deadline: now.Add(time.Hour), ApprovedAt: now, CreatedAt: now,
				WalletUserID: "u_confirm",
			},
		},
		tokens: map[string]fakeConfirmToken{
			hashToken(validToken):   {confirmationID: "cf_own", userID: "u_confirm", expiresAt: now.Add(15 * time.Minute)},
			hashToken(otherToken):   {confirmationID: "cf_other", userID: "u_confirm", expiresAt: now.Add(15 * time.Minute)},
			hashToken(expiredToken): {confirmationID: "cf_exp", userID: "u_confirm", expiresAt: now.Add(-time.Minute)},
		},
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authStore := newFakeAuthStore()
	const token = "qla_confirm_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	authStore.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_confirm", WalletID: "w_confirm",
		Scopes: []string{"read", "lease"}, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	h, err := newHandler(authStore, confStore, stubPolicyStore{}, authStore, authStore, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &confirmTestEnv{
		handler: h, store: confStore, auth: authStore,
		priv: priv, token: token, agent: "ag_confirm", now: now,
		validTokenForTest: validToken, otherTokenForTest: otherToken, expiredTokenForTest: expiredToken,
	}
}

func (e *confirmTestEnv) do(t *testing.T, method, path string, raw []byte, headers map[string]string) (int, []byte) {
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

func decodeAPIErrorCode(t *testing.T, body []byte) apierr.Code {
	t.Helper()
	var resp struct {
		Error struct {
			Code apierr.Code `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode error: %v body=%s", err, body)
	}
	return resp.Error.Code
}

func TestConfirmationsAPIAndHumanTokenBinding(t *testing.T) {
	env := newConfirmTestEnv(t)

	// GET own confirmation returns metadata only; another agent's confirmation is 404.
	status, body := env.do(t, http.MethodGet, "/v1/confirmations/cf_own", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET confirmation status=%d body=%s", status, body)
	}
	var conf api.ConfirmationResponse
	if err := json.Unmarshal(body, &conf); err != nil {
		t.Fatalf("decode confirmation: %v", err)
	}
	if conf.SpecVersion != api.N11 || conf.ConfirmationId != "cf_own" || conf.Kind != "cap_raise" ||
		conf.Status != "approved" || conf.VerificationUri == nil || *conf.VerificationUri != "https://app.ql.example/confirm/cf_own" {
		t.Fatalf("confirmation response = %+v", conf)
	}
	status, body = env.do(t, http.MethodGet, "/v1/confirmations/cf_other", nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("GET other confirmation status=%d body=%s, want 404", status, body)
	}

	approve := func(id, humanToken, key string) (int, []byte) {
		raw, _ := json.Marshal(map[string]string{"human_token": humanToken})
		return env.do(t, http.MethodPost, "/v1/confirmations/"+id+"/approve", raw, map[string]string{"Idempotency-Key": key})
	}

	// Agent credentials alone -> 403.
	status, body = approve("cf_own", "", "ag_confirm:app-1")
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeHumanApprovalRequired {
		t.Fatalf("agent approval status=%d body=%s, want 403 HUMAN_APPROVAL_REQUIRED", status, body)
	}

	// Token bound to another confirmation -> 403 and token remains unused.
	status, body = approve("cf_own", env.otherTokenForTest, "ag_confirm:app-2")
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeHumanApprovalRequired {
		t.Fatalf("wrong-confirmation token status=%d body=%s, want 403", status, body)
	}
	if env.store.tokens[hex.EncodeToString(sha256sum(env.otherTokenForTest))].used {
		t.Fatal("wrong-confirmation token was consumed")
	}

	// Same Idempotency-Key + different body -> 409 IDEMPOTENCY_KEY_REUSED.
	status, body = approve("cf_own", env.validTokenForTest, "ag_confirm:app-2")
	if status != http.StatusConflict || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyReused {
		t.Fatalf("idempotency mismatch status=%d body=%s, want 409 IDEMPOTENCY_KEY_REUSED", status, body)
	}

	// Expired token -> 410.
	status, body = approve("cf_exp", env.expiredTokenForTest, "ag_confirm:app-3")
	if status != http.StatusGone || decodeAPIErrorCode(t, body) != apierr.CodeConfirmationExpired {
		t.Fatalf("expired token status=%d body=%s, want 410 CONFIRMATION_EXPIRED", status, body)
	}

	// Valid token consumes confirmation and token once; reuse -> 403.
	status, body = approve("cf_own", env.validTokenForTest, "ag_confirm:app-4")
	if status != http.StatusOK {
		t.Fatalf("valid token status=%d body=%s", status, body)
	}
	conf = api.ConfirmationResponse{}
	if err := json.Unmarshal(body, &conf); err != nil || conf.Status != "consumed" {
		t.Fatalf("approved confirmation = %+v err=%v", conf, err)
	}
	status, body = approve("cf_own", env.validTokenForTest, "ag_confirm:app-5")
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeHumanApprovalRequired {
		t.Fatalf("reused token status=%d body=%s, want 403", status, body)
	}

	// Missing Idempotency-Key -> 400.
	raw, _ := json.Marshal(map[string]string{"human_token": env.validTokenForTest})
	status, body = env.do(t, http.MethodPost, "/v1/confirmations/cf_own/approve", raw, nil)
	if status != http.StatusBadRequest || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("missing idempotency status=%d body=%s", status, body)
	}
}

func sha256sum(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}
