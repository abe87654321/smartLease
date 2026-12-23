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
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/redact"
)

type fakePolicyStore struct {
	agent      policy.AgentContext
	current    policy.PolicyRecord
	created    []policy.CreateProposalParams
	approved   []policy.ApproveProposalParams
	nextBody   []byte
	nextHash   [32]byte
	nextVer    int
	validToken string
	proposeErr error
	approveErr error
}

func (f *fakePolicyStore) GetPolicyAgentContext(context.Context, string) (policy.AgentContext, error) {
	return f.agent, nil
}
func (f *fakePolicyStore) GetLatestPolicy(context.Context, string) (policy.PolicyRecord, error) {
	return f.current, nil
}
func (f *fakePolicyStore) CreateProposal(_ context.Context, p policy.CreateProposalParams) error {
	if f.proposeErr != nil {
		return f.proposeErr
	}
	f.created = append(f.created, p)
	return nil
}
func (f *fakePolicyStore) ApproveProposal(_ context.Context, p policy.ApproveProposalParams) (policy.PolicyRecord, error) {
	if f.approveErr != nil {
		return policy.PolicyRecord{}, f.approveErr
	}
	if f.validToken != "" {
		h := sha256.Sum256([]byte(f.validToken))
		if string(h[:]) != string(p.TokenHash) {
			return policy.PolicyRecord{}, policy.ErrHumanTokenInvalid
		}
	}
	f.approved = append(f.approved, p)
	ver := f.nextVer
	if ver == 0 {
		ver = f.current.Version + 1
	}
	return policy.PolicyRecord{ID: f.current.ID, Version: ver, AgentID: f.agent.AgentID, Body: f.nextBody, BodyHash: f.nextHash, ApprovedAt: time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)}, nil
}

func (f *fakePolicyStore) SetPolicyAsOwner(context.Context, policy.SetPolicyAsOwnerParams) (policy.PolicyRecord, error) {
	return policy.PolicyRecord{}, errors.New("not implemented")
}

type policyTestEnv struct {
	handler http.Handler
	auth    *fakeAuthStore
	pol     *fakePolicyStore
	priv    ed25519.PrivateKey
	token   string
	agent   string
	now     time.Time
}

func newPolicyTestEnv(t *testing.T) *policyTestEnv {
	t.Helper()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	current := policy.Policy{
		Agent: "ag_policy", Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "3000.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
	}
	body, hash, err := policy.CanonicalBody(current)
	if err != nil {
		t.Fatal(err)
	}
	next := current
	next.Version = 2
	next.Caps.SpendPerMonthMax = "3500.00"
	nextBody, nextHash, err := policy.CanonicalBody(next)
	if err != nil {
		t.Fatal(err)
	}
	polStore := &fakePolicyStore{
		agent:      policy.AgentContext{AgentID: "ag_policy", WalletID: "w_policy", UserID: "u_policy", Currency: "CNY", AgentStatus: "active"},
		current:    policy.PolicyRecord{ID: "pol_1", Version: 1, AgentID: "ag_policy", Body: body, BodyHash: hash, ApprovedAt: now},
		nextBody:   nextBody,
		nextHash:   nextHash,
		nextVer:    2,
		validToken: "hut_valid_human_token_1234",
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authStore := newFakeAuthStore()
	const token = "qla_policy_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	authStore.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_policy", WalletID: "w_policy",
		Scopes: []string{"read", "lease"}, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	h, err := newHandler(authStore, stubApprovalStore{}, polStore, authStore, authStore, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &policyTestEnv{handler: h, auth: authStore, pol: polStore, priv: priv, token: token, agent: "ag_policy", now: now}
}

func (e *policyTestEnv) do(t *testing.T, method, path string, raw []byte, headers map[string]string) (int, []byte) {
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

func proposalRequestJSON(t *testing.T) []byte {
	t.Helper()
	money := func(amount, currency string) map[string]string {
		return map[string]string{"amount": amount, "currency": currency}
	}
	payload := map[string]any{
		"caps": map[string]any{
			"spend_per_lease_max":         money("200.00", "CNY"),
			"spend_per_month_max":         money("3500.00", "CNY"),
			"usage_per_lease_per_day_max": money("50.00", "CNY"),
			"max_concurrent_leases":       2,
		},
		"renewal": map[string]any{
			"mode":                 "ask",
			"renew_period_days":    1,
			"max_cost_per_renewal": money("80.00", "CNY"),
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPolicyGetEndpoint(t *testing.T) {
	env := newPolicyTestEnv(t)
	status, body := env.do(t, http.MethodGet, "/v1/policy", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /v1/policy status=%d body=%s", status, body)
	}
	var resp api.PolicyResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode policy: %v (%s)", err, body)
	}
	if resp.SpecVersion != api.N11 || resp.Policy.Agent != "ag_policy" || resp.Policy.Version != 1 ||
		resp.Policy.Currency != "CNY" || resp.Policy.Caps.SpendPerLeaseMax.Amount != "200.00" ||
		resp.Policy.Caps.SpendPerLeaseMax.Currency != "CNY" || resp.Policy.Renewal.Mode != api.PolicyRenewalModeAsk ||
		resp.Policy.Renewal.MaxCostPerRenewal.Amount != "80.00" {
		t.Fatalf("policy response = %+v", resp)
	}
}

func TestProposePolicyEndpoint(t *testing.T) {
	env := newPolicyTestEnv(t)
	raw := proposalRequestJSON(t)
	status, body := env.do(t, http.MethodPost, "/v1/policy/proposals", raw, map[string]string{"Idempotency-Key": "ag_policy:prop-1"})
	if status != http.StatusCreated {
		t.Fatalf("POST /v1/policy/proposals status=%d body=%s", status, body)
	}
	var resp api.PolicyProposalResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode proposal: %v (%s)", err, body)
	}
	if resp.SpecVersion != api.N11 || !strings.HasPrefix(resp.ProposalId, "pp_") || resp.ConfirmationId != resp.ProposalId ||
		resp.Status != api.PolicyProposalResponseStatusPending || resp.ProposedPolicy.Version != 2 ||
		resp.ProposedPolicy.Caps.SpendPerMonthMax.Amount != "3500.00" ||
		!strings.HasPrefix(resp.VerificationUri, "https://app.ql.example/confirm/") ||
		!strings.HasPrefix(resp.PolicyBodyHash, "sha256:") || resp.ExpiresAt.IsZero() {
		t.Fatalf("proposal response = %+v", resp)
	}
	if len(resp.Changes) != 1 || resp.Changes[0].Field != "caps.spend_per_month_max" ||
		resp.Changes[0].Current != "3000.00" || resp.Changes[0].Proposed != "3500.00" {
		t.Fatalf("changes = %+v", resp.Changes)
	}
	if len(env.pol.created) != 1 || env.pol.created[0].AgentID != "ag_policy" ||
		env.pol.created[0].WalletID != "w_policy" || env.pol.created[0].ExpectedPolicyVersion != 1 {
		t.Fatalf("store created = %+v", env.pol.created)
	}

	// Missing Idempotency-Key is rejected.
	status, body = env.do(t, http.MethodPost, "/v1/policy/proposals", raw, nil)
	if status != http.StatusBadRequest || !strings.Contains(string(body), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("missing idempotency status=%d body=%s", status, body)
	}

	// Currency mismatch across money fields is rejected.
	bad := []byte(`{"caps":{"spend_per_lease_max":{"amount":"200.00","currency":"USD"},"spend_per_month_max":{"amount":"3000.00","currency":"CNY"},"usage_per_lease_per_day_max":{"amount":"50.00","currency":"CNY"},"max_concurrent_leases":2},"renewal":{"mode":"ask","renew_period_days":1,"max_cost_per_renewal":{"amount":"80.00","currency":"CNY"}}}`)
	status, body = env.do(t, http.MethodPost, "/v1/policy/proposals", bad, map[string]string{"Idempotency-Key": "ag_policy:prop-2"})
	if status != http.StatusBadRequest {
		t.Fatalf("mismatched currency status=%d body=%s, want 400", status, body)
	}
}

func TestApprovePolicyProposalRejectsAgentCredentials(t *testing.T) {
	env := newPolicyTestEnv(t)
	// Agent auth alone with no human token -> 403 HUMAN_APPROVAL_REQUIRED.
	status, body := env.do(t, http.MethodPost, "/v1/policy/proposals/pp_1/approve", []byte(`{}`), map[string]string{"Idempotency-Key": "ag_policy:app-1"})
	if status != http.StatusForbidden || !strings.Contains(string(body), "HUMAN_APPROVAL_REQUIRED") {
		t.Fatalf("agent approve status=%d body=%s, want 403 HUMAN_APPROVAL_REQUIRED", status, body)
	}
	if len(env.pol.approved) != 0 {
		t.Fatal("store approval called for agent credentials")
	}

	// Invalid human token -> still 403 (not approved).
	status, body = env.do(t, http.MethodPost, "/v1/policy/proposals/pp_1/approve", []byte(`{"human_token":"not-a-real-human-token"}`), map[string]string{"Idempotency-Key": "ag_policy:app-2"})
	if status != http.StatusForbidden || !strings.Contains(string(body), "HUMAN_APPROVAL_REQUIRED") {
		t.Fatalf("invalid human token status=%d body=%s, want 403 HUMAN_APPROVAL_REQUIRED", status, body)
	}
	if len(env.pol.approved) != 0 {
		t.Fatal("store approval called for invalid human token")
	}

	// Valid human token path reaches store and returns the new policy version.
	status, body = env.do(t, http.MethodPost, "/v1/policy/proposals/pp_1/approve", []byte(`{"human_token":"hut_valid_human_token_1234"}`), map[string]string{"Idempotency-Key": "ag_policy:app-3", "Authorization": "Bearer " + env.token})
	if status != http.StatusOK {
		t.Fatalf("valid human token status=%d body=%s", status, body)
	}
	var resp api.PolicyResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode approved policy: %v", err)
	}
	if resp.Policy.Version != 2 || resp.Policy.Caps.SpendPerMonthMax.Amount != "3500.00" {
		t.Fatalf("approved policy = %+v", resp.Policy)
	}
	if len(env.pol.approved) != 1 || len(env.pol.approved[0].TokenHash) != 32 {
		t.Fatalf("approve calls = %+v", env.pol.approved)
	}
}
