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

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	eventbus "github.com/ql/compute-lease/internal/events"
	"github.com/ql/compute-lease/internal/redact"
)

type fakeWebhookService struct {
	mu           sync.Mutex
	createInputs []eventbus.CreateSubscriptionInput
	createResult eventbus.SubscriptionResult
	createErr    error
	createCalls  int
	listWallet   []string
	listResult   []eventbus.WebhookSubscription
	listErr      error
	revokeInputs []string
	revokeResult eventbus.WebhookSubscription
	revokeErr    error
}

func (f *fakeWebhookService) CreateSubscription(_ context.Context, in eventbus.CreateSubscriptionInput) (eventbus.SubscriptionResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createInputs = append(f.createInputs, in)
	f.createCalls++
	return f.createResult, f.createErr
}

func (f *fakeWebhookService) ListSubscriptions(_ context.Context, walletID string) ([]eventbus.WebhookSubscription, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listWallet = append(f.listWallet, walletID)
	return f.listResult, f.listErr
}

func (f *fakeWebhookService) RevokeSubscription(_ context.Context, walletID, subscriptionID string) (eventbus.WebhookSubscription, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokeInputs = append(f.revokeInputs, walletID+"/"+subscriptionID)
	return f.revokeResult, f.revokeErr
}

type webhookAPIEnv struct {
	handler http.Handler
	svc     *fakeWebhookService
	store   *fakeAuthStore
	priv    ed25519.PrivateKey
	token   string
	agent   string
	wallet  string
	now     time.Time
}

func newWebhookAPIEnv(t *testing.T, svc *fakeWebhookService, withService bool) *webhookAPIEnv {
	t.Helper()
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeAuthStore()
	const token = "qla_webhooks_api_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_wh", WalletID: "w_wh",
		Scopes: []string{"read", "lease"}, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	cfg := Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
	}
	if withService {
		cfg.webhooks = svc
	}
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, cfg)
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &webhookAPIEnv{handler: h, svc: svc, store: store, priv: priv, token: token, agent: "ag_wh", wallet: "w_wh", now: now}
}

func (e *webhookAPIEnv) do(t *testing.T, method, path string, body []byte, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sig := auth.SignRequest(e.priv, e.agent, "app.ql.example", method, path, body, e.token, e.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != nil {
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

func TestCreateEventSubscriptionEndpointShowsSecretOnceAndRedactsReplay(t *testing.T) {
	created := time.Date(2026, 12, 18, 9, 30, 0, 0, time.UTC)
	svc := &fakeWebhookService{
		createResult: eventbus.SubscriptionResult{
			Subscription: eventbus.WebhookSubscription{
				ID: "whs_abc123", WalletID: "w_wh", AgentID: "ag_wh",
				URL: "https://hooks.example.com/events", EventGlobs: []string{"lease.*", "invoice.issued"},
				Status: eventbus.WebhookSubscriptionActive, CreatedAt: created,
			},
			Secret: "whsec_SUPERSECRET",
		},
	}
	env := newWebhookAPIEnv(t, svc, true)
	raw, _ := json.Marshal(apiSubscriptionRequest{Url: "https://hooks.example.com/events", EventGlobs: []string{"lease.*", "invoice.issued"}})
	headers := map[string]string{"Idempotency-Key": "ag_wh:key-1"}
	code, respHeaders, body := env.do(t, http.MethodPost, "/v1/events/subscriptions", raw, headers)
	if code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", code, body)
	}
	if respHeaders.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control=%q", respHeaders.Get("Cache-Control"))
	}
	var resp struct {
		SpecVersion  string `json:"spec_version"`
		Subscription struct {
			ID         string    `json:"id"`
			URL        string    `json:"url"`
			EventGlobs []string  `json:"event_globs"`
			Status     string    `json:"status"`
			CreatedAt  time.Time `json:"created_at"`
		} `json:"subscription"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode response: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || resp.Subscription.ID != "whs_abc123" ||
		resp.Subscription.URL != "https://hooks.example.com/events" ||
		strings.Join(resp.Subscription.EventGlobs, ",") != "lease.*,invoice.issued" ||
		resp.Subscription.Status != "active" || !resp.Subscription.CreatedAt.Equal(created) ||
		resp.Secret != "whsec_SUPERSECRET" {
		t.Fatalf("response = %+v", resp)
	}
	svc.mu.Lock()
	if len(svc.createInputs) != 1 {
		t.Fatalf("create inputs = %+v", svc.createInputs)
	}
	in := svc.createInputs[0]
	svc.mu.Unlock()
	if in.WalletID != "w_wh" || in.AgentID != "ag_wh" || in.URL != "https://hooks.example.com/events" ||
		strings.Join(in.EventGlobs, ",") != "lease.*,invoice.issued" {
		t.Fatalf("create input = %+v", in)
	}

	// Replay with same key+body must return the persisted redacted response and not call the service again.
	code, _, replayBody := env.do(t, http.MethodPost, "/v1/events/subscriptions", raw, headers)
	if code != http.StatusCreated {
		t.Fatalf("replay status=%d body=%s", code, replayBody)
	}
	if strings.Contains(string(replayBody), "whsec_SUPERSECRET") || !strings.Contains(string(replayBody), `"[REDACTED]"`) {
		t.Fatalf("replay body = %s, want redacted secret", replayBody)
	}
	svc.mu.Lock()
	calls := svc.createCalls
	svc.mu.Unlock()
	if calls != 1 {
		t.Fatalf("service create calls = %d, want 1 (replay must not execute)", calls)
	}
	env.store.mu.Lock()
	rec, ok := env.store.idem[env.store.idemKey("ag_wh", "ag_wh:key-1")]
	env.store.mu.Unlock()
	if !ok || strings.Contains(string(rec.ResponseBody), "whsec_SUPERSECRET") || !strings.Contains(string(rec.ResponseBody), "[REDACTED]") {
		t.Fatalf("persisted idempotency body = %s ok=%v", rec.ResponseBody, ok)
	}
}

type apiSubscriptionRequest struct {
	Url        string   `json:"url"`
	EventGlobs []string `json:"event_globs"`
}

func TestCreateEventSubscriptionErrorsAndValidation(t *testing.T) {
	env := newWebhookAPIEnv(t, &fakeWebhookService{}, true)
	headers := map[string]string{"Idempotency-Key": "ag_wh:key-err"}
	t.Run("invalid JSON", func(t *testing.T) {
		code, _, body := env.do(t, http.MethodPost, "/v1/events/subscriptions", []byte("{bad"), headers)
		if code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s, want 400", code, body)
		}
	})
	t.Run("missing idempotency key", func(t *testing.T) {
		raw := []byte(`{"url":"https://hooks.example.com/x","event_globs":["*"]}`)
		code, _, body := env.do(t, http.MethodPost, "/v1/events/subscriptions", raw, nil)
		if code != http.StatusBadRequest || decodeErrorCode(t, body) != apierr.CodeIdempotencyKeyRequired {
			t.Fatalf("status=%d body=%s, want 400 IDEMPOTENCY_KEY_REQUIRED", code, body)
		}
	})
	t.Run("URL rejected", func(t *testing.T) {
		svc := &fakeWebhookService{createErr: eventbus.ErrWebhookURLRejected}
		e := newWebhookAPIEnv(t, svc, true)
		raw := []byte(`{"url":"https://127.0.0.1/hook","event_globs":["*"]}`)
		code, _, body := e.do(t, http.MethodPost, "/v1/events/subscriptions", raw, headers)
		if code != http.StatusBadRequest || decodeErrorCode(t, body) != apierr.CodeWebhookURLRejected {
			t.Fatalf("status=%d body=%s, want 400 WEBHOOK_URL_REJECTED", code, body)
		}
		if !strings.Contains(string(body), "no subscription was created") {
			t.Fatalf("URL rejection remediation did not clarify no subscription was created: %s", body)
		}
	})
	t.Run("invalid globs", func(t *testing.T) {
		svc := &fakeWebhookService{createErr: eventbus.ErrInvalidEventGlobs}
		e := newWebhookAPIEnv(t, svc, true)
		raw := []byte(`{"url":"https://hooks.example.com/x","event_globs":[]}`)
		code, _, body := e.do(t, http.MethodPost, "/v1/events/subscriptions", raw, headers)
		if code != http.StatusBadRequest || decodeErrorCode(t, body) != apierr.CodeInternal {
			t.Fatalf("status=%d body=%s, want 400 INTERNAL", code, body)
		}
	})
	t.Run("unexpected service error is generic 500", func(t *testing.T) {
		svc := &fakeWebhookService{createErr: errors.New("db exploded: secret detail")}
		e := newWebhookAPIEnv(t, svc, true)
		raw := []byte(`{"url":"https://hooks.example.com/x","event_globs":["*"]}`)
		code, _, body := e.do(t, http.MethodPost, "/v1/events/subscriptions", raw, headers)
		if code != http.StatusInternalServerError || decodeErrorCode(t, body) != apierr.CodeInternal {
			t.Fatalf("status=%d body=%s, want 500 INTERNAL", code, body)
		}
		if strings.Contains(string(body), "db exploded") {
			t.Fatalf("raw error leaked: %s", body)
		}
	})
	t.Run("subscription limit maps 429", func(t *testing.T) {
		svc := &fakeWebhookService{createErr: eventbus.ErrWebhookSubscriptionLimit}
		e := newWebhookAPIEnv(t, svc, true)
		raw := []byte(`{"url":"https://hooks.example.com/x","event_globs":["*"]}`)
		code, _, body := e.do(t, http.MethodPost, "/v1/events/subscriptions", raw, headers)
		if code != http.StatusTooManyRequests || decodeErrorCode(t, body) != apierr.CodeRateLimited {
			t.Fatalf("status=%d body=%s, want 429 RATE_LIMITED", code, body)
		}
		if !strings.Contains(string(body), "butler events revoke") || !strings.Contains(string(body), "not a transient rate limit") {
			t.Fatalf("limit remediation missing revoke guidance: %s", body)
		}
	})
	t.Run("nil service is 500", func(t *testing.T) {
		e := newWebhookAPIEnv(t, nil, false)
		raw := []byte(`{"url":"https://hooks.example.com/x","event_globs":["*"]}`)
		code, _, body := e.do(t, http.MethodPost, "/v1/events/subscriptions", raw, headers)
		if code != http.StatusInternalServerError || decodeErrorCode(t, body) != apierr.CodeInternal {
			t.Fatalf("status=%d body=%s, want 500 INTERNAL", code, body)
		}
	})
}

func TestRevokeEventSubscriptionEndpoint(t *testing.T) {
	svc := &fakeWebhookService{
		revokeResult: eventbus.WebhookSubscription{
			ID: "whs_1", WalletID: "w_wh", AgentID: "ag_wh", URL: "https://hooks.example.com/a",
			EventGlobs: []string{"lease.*"}, Status: eventbus.WebhookSubscriptionRevoked,
			CreatedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC),
		},
	}
	env := newWebhookAPIEnv(t, svc, true)
	headers := map[string]string{"Idempotency-Key": "ag_wh:revoke-1"}
	code, respHeaders, body := env.do(t, http.MethodDelete, "/v1/events/subscriptions/whs_1", nil, headers)
	if code != http.StatusOK {
		t.Fatalf("status=%d body=%s", code, body)
	}
	if respHeaders.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control=%q", respHeaders.Get("Cache-Control"))
	}
	var resp api.EventSubscriptionResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode revoke: %v body=%s", err, body)
	}
	if resp.SpecVersion != api.N11 || resp.Subscription.Id != "whs_1" || resp.Subscription.Status != "revoked" {
		t.Fatalf("revoke response = %+v", resp)
	}
	svc.mu.Lock()
	inputs := append([]string(nil), svc.revokeInputs...)
	svc.mu.Unlock()
	if len(inputs) != 1 || inputs[0] != "w_wh/whs_1" {
		t.Fatalf("revoke inputs = %v", inputs)
	}

	// Missing subscription -> 404; unknown errors -> generic 500.
	svc.mu.Lock()
	svc.revokeErr = eventbus.ErrWebhookSubscriptionNotFound
	svc.mu.Unlock()
	code, _, body = env.do(t, http.MethodDelete, "/v1/events/subscriptions/whs_missing", nil, map[string]string{"Idempotency-Key": "ag_wh:revoke-2"})
	if code != http.StatusNotFound {
		t.Fatalf("missing revoke status=%d body=%s, want 404", code, body)
	}
	svc.mu.Lock()
	svc.revokeErr = errors.New("boom secret detail")
	svc.mu.Unlock()
	code, _, body = env.do(t, http.MethodDelete, "/v1/events/subscriptions/whs_1", nil, map[string]string{"Idempotency-Key": "ag_wh:revoke-3"})
	if code != http.StatusInternalServerError || decodeErrorCode(t, body) != apierr.CodeInternal || strings.Contains(string(body), "boom") {
		t.Fatalf("unexpected revoke error status=%d body=%s", code, body)
	}
	// Missing Idempotency-Key is enforced.
	code, _, body = env.do(t, http.MethodDelete, "/v1/events/subscriptions/whs_1", nil, nil)
	if code != http.StatusBadRequest || decodeErrorCode(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("missing idempotency status=%d body=%s", code, body)
	}
}

func TestListEventSubscriptionsEndpoint(t *testing.T) {
	svc := &fakeWebhookService{
		listResult: []eventbus.WebhookSubscription{
			{
				ID: "whs_1", WalletID: "w_wh", AgentID: "ag_wh", URL: "https://hooks.example.com/a",
				EventGlobs: []string{"lease.*"}, Status: eventbus.WebhookSubscriptionActive,
				CreatedAt: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC),
			},
			{
				ID: "whs_2", WalletID: "w_wh", AgentID: "ag_wh", URL: "https://hooks.example.com/b",
				EventGlobs: []string{"cap.*", "invoice.*"}, Status: eventbus.WebhookSubscriptionRevoked,
				CreatedAt: time.Date(2026, 12, 18, 9, 5, 0, 0, time.UTC),
			},
		},
	}
	env := newWebhookAPIEnv(t, svc, true)
	code, headers, body := env.do(t, http.MethodGet, "/v1/events/subscriptions?wallet_id=w_other", nil, nil)
	if code != http.StatusOK {
		t.Fatalf("status=%d body=%s", code, body)
	}
	if headers.Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control=%q", headers.Get("Cache-Control"))
	}
	if strings.Contains(string(body), "secret") || strings.Contains(string(body), "whsec_") {
		t.Fatalf("list body leaked secret material: %s", body)
	}
	var resp struct {
		SpecVersion   string `json:"spec_version"`
		Subscriptions []struct {
			ID         string   `json:"id"`
			URL        string   `json:"url"`
			EventGlobs []string `json:"event_globs"`
			Status     string   `json:"status"`
		} `json:"subscriptions"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode list: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || len(resp.Subscriptions) != 2 ||
		resp.Subscriptions[0].ID != "whs_1" || resp.Subscriptions[0].Status != "active" ||
		resp.Subscriptions[0].URL != "https://hooks.example.com/a" ||
		strings.Join(resp.Subscriptions[1].EventGlobs, ",") != "cap.*,invoice.*" {
		t.Fatalf("list response = %+v", resp)
	}
	svc.mu.Lock()
	wallets := append([]string(nil), svc.listWallet...)
	svc.mu.Unlock()
	if len(wallets) != 1 || wallets[0] != "w_wh" {
		t.Fatalf("list wallets = %v, want principal wallet w_wh only", wallets)
	}
}
