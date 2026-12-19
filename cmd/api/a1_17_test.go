package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/redact"
)

// a117LeaseService implements the extended lease API surface used by A1-17.
type a117LeaseService struct {
	fakeLeaseService

	listResult     []lease.Summary
	listErr        error
	getResult      lease.Detail
	getErr         error
	contractResult lease.ContractResult
	contractErr    error

	renewResult   lease.RenewalResult
	renewErr      error
	renewInputs   []lease.RenewInput
	requestInputs []string

	cancelResult lease.CancelResult
	cancelErr    error
	cancelInputs []lease.CancelInput

	migrateResult lease.TransitionResult
	migrateErr    error
	migrateInputs []string

	deployResult  lease.DeployStatus
	deployErr     error
	deployInputs  []lease.DeployInput
	triggerInputs []lease.DeployInput
	triggerResult lease.DeployStatus
	triggerErr    error
}

func (f *a117LeaseService) List(_ context.Context, _ lease.ListInput) ([]lease.Summary, error) {
	return f.listResult, f.listErr
}
func (f *a117LeaseService) Get(_ context.Context, _ lease.LeaseInput) (lease.Detail, error) {
	return f.getResult, f.getErr
}
func (f *a117LeaseService) GetContract(_ context.Context, _ lease.LeaseInput) (lease.ContractResult, error) {
	return f.contractResult, f.contractErr
}
func (f *a117LeaseService) RequestRenewal(_ context.Context, leaseID, agentID string) (lease.RenewalResult, error) {
	f.requestInputs = append(f.requestInputs, leaseID+"/"+agentID)
	return f.renewResult, f.renewErr
}
func (f *a117LeaseService) Renew(_ context.Context, in lease.RenewInput) (lease.RenewalResult, error) {
	f.renewInputs = append(f.renewInputs, in)
	return f.renewResult, f.renewErr
}
func (f *a117LeaseService) Cancel(_ context.Context, in lease.CancelInput) (lease.CancelResult, error) {
	f.cancelInputs = append(f.cancelInputs, in)
	return f.cancelResult, f.cancelErr
}
func (f *a117LeaseService) RequestMigration(_ context.Context, leaseID, agentID string) (lease.TransitionResult, error) {
	f.migrateInputs = append(f.migrateInputs, leaseID+"/"+agentID)
	return f.migrateResult, f.migrateErr
}
func (f *a117LeaseService) DeployStatus(_ context.Context, in lease.DeployInput) (lease.DeployStatus, error) {
	f.deployInputs = append(f.deployInputs, in)
	return f.deployResult, f.deployErr
}
func (f *a117LeaseService) TriggerDeploy(_ context.Context, in lease.DeployInput) (lease.DeployStatus, error) {
	f.triggerInputs = append(f.triggerInputs, in)
	return f.triggerResult, f.triggerErr
}

type a117APIEnv struct {
	handler http.Handler
	svc     *a117LeaseService
	priv    ed25519.PrivateKey
	token   string
	agent   string
	now     time.Time
}

func newA117APIEnv(t *testing.T, scopes ...string) *a117APIEnv {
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
	const token = "qla_a117_api_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_a117", WalletID: "w_a117",
		Scopes: scopes, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	svc := &a117LeaseService{}
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
	}, svc)
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &a117APIEnv{handler: h, svc: svc, priv: priv, token: token, agent: "ag_a117", now: now}
}

func (e *a117APIEnv) do(t *testing.T, method, path string, raw []byte, headers map[string]string) (int, []byte) {
	t.Helper()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sig := auth.SignRequest(e.priv, e.agent, "app.ql.example", method, path, raw, e.token, e.now.Unix(), base64RawURL(nonce))
	var body io.Reader
	if raw != nil {
		body = strings.NewReader(string(raw))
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

func base64RawURL(b []byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var out strings.Builder
	for i := 0; i < len(b); i += 3 {
		var n uint32
		rem := len(b) - i
		n = uint32(b[i]) << 16
		if rem > 1 {
			n |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			n |= uint32(b[i+2])
		}
		out.WriteByte(alphabet[(n>>18)&63])
		out.WriteByte(alphabet[(n>>12)&63])
		if rem > 1 {
			out.WriteByte(alphabet[(n>>6)&63])
		}
		if rem > 2 {
			out.WriteByte(alphabet[n&63])
		}
	}
	return out.String()
}

func a117SampleContract() contract.Contract {
	return contract.Contract{
		ContractID:  "ct_ls_1",
		SpecVersion: contract.SpecVersion,
		Region:      "cn-gd",
		Currency:    "CNY",
		Workload: contract.Workload{
			Model: "DeepSeek-V4.1-Flash", RecipeID: "rc-12", Quant: "fp8", Engine: "vllm",
		},
	}
}

func TestA117ReadLeaseEndpoints(t *testing.T) {
	env := newA117APIEnv(t)
	periodStart := env.now
	periodEnd := env.now.Add(24 * time.Hour)
	env.svc.listResult = []lease.Summary{{
		LeaseID: "ls_1", State: "active", Region: "cn-gd", ContractID: "ct_ls_1",
		ContractHash: "sha256:" + strings.Repeat("ab", 32),
		NodeClass:    "dgx-spark-128g", Model: "DeepSeek-V4.1-Flash", RecipeID: "rc-12",
		PeriodStart: periodStart, PeriodEnd: periodEnd, PeriodDays: 1, Version: 2,
		SLAStatus: "ok", CreatedAt: env.now,
	}}
	status, body := env.do(t, http.MethodGet, "/v1/leases", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /v1/leases status=%d body=%s", status, body)
	}
	var listResp struct {
		SpecVersion string `json:"spec_version"`
		Leases      []struct {
			LeaseID      string `json:"lease_id"`
			State        string `json:"state"`
			NodeClass    string `json:"node_class"`
			Model        string `json:"model"`
			ContractHash string `json:"contract_hash"`
			Version      int    `json:"version"`
		} `json:"leases"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		t.Fatalf("decode list: %v body=%s", err, body)
	}
	if listResp.SpecVersion != "1.1" || len(listResp.Leases) != 1 || listResp.Leases[0].LeaseID != "ls_1" ||
		listResp.Leases[0].NodeClass != "dgx-spark-128g" || listResp.Leases[0].Version != 2 {
		t.Fatalf("list response = %+v", listResp)
	}
	if strings.Contains(string(body), "qla_") || strings.Contains(string(body), "api_key") {
		t.Errorf("list response leaked secret-like field: %s", body)
	}

	detail := lease.Detail{
		LeaseID: "ls_1", State: "active", Region: "cn-gd", AgentID: "ag_a117", WalletID: "w_a117",
		ContractID: "ct_ls_1", ContractHash: "sha256:" + strings.Repeat("ab", 32),
		NodeClass: "dgx-spark-128g", Model: "DeepSeek-V4.1-Flash", RecipeID: "rc-12",
		PeriodStart: periodStart, PeriodEnd: periodEnd, PeriodDays: 1, Version: 2,
		SLAStatus: "ok", CreatedAt: env.now, Contract: a117SampleContract(),
	}
	env.svc.getResult = detail
	status, body = env.do(t, http.MethodGet, "/v1/leases/ls_1", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /v1/leases/ls_1 status=%d body=%s", status, body)
	}
	var getResp struct {
		LeaseID string `json:"lease_id"`
		State   string `json:"state"`
		Version int    `json:"version"`
		NodeID  string `json:"node_id"`
	}
	if err := json.Unmarshal(body, &getResp); err != nil || getResp.LeaseID != "ls_1" || getResp.State != "active" || getResp.Version != 2 {
		t.Fatalf("get response = %+v err=%v body=%s", getResp, err, body)
	}

	env.svc.contractResult = lease.ContractResult{
		LeaseID: "ls_1", ContractID: "ct_ls_1",
		ContractHash: "sha256:" + strings.Repeat("ab", 32),
		Contract:     a117SampleContract(),
	}
	status, body = env.do(t, http.MethodGet, "/v1/leases/ls_1/contract", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("GET /v1/leases/ls_1/contract status=%d body=%s", status, body)
	}
	var contractResp struct {
		LeaseID      string `json:"lease_id"`
		ContractID   string `json:"contract_id"`
		ContractHash string `json:"contract_hash"`
	}
	if err := json.Unmarshal(body, &contractResp); err != nil || contractResp.ContractID != "ct_ls_1" || contractResp.LeaseID != "ls_1" {
		t.Fatalf("contract response = %+v err=%v body=%s", contractResp, err, body)
	}

	env.svc.getErr = lease.ErrLeaseNotFound
	status, body = env.do(t, http.MethodGet, "/v1/leases/ls_missing", nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("GET missing lease status=%d body=%s want 404", status, body)
	}
}

func TestA117RenewCancelMigrateEndpoints(t *testing.T) {
	env := newA117APIEnv(t)
	idem := map[string]string{"Idempotency-Key": "ag_a117:key-1"}

	// Pending renewal -> 202 with server-built confirmation fields.
	env.svc.renewResult = lease.RenewalResult{
		LeaseID: "ls_1", Action: "pending_confirmation", Mode: "ask",
		ReasonCode: lease.ReasonRenewalAsk, RenewPeriodDays: 1,
		Hold: mustAmount(t, "69.00", "CNY"), PeriodStart: env.now, PeriodEnd: env.now.Add(24 * time.Hour),
		ConfirmationID: "cf_ren", Note: "renewal requires human confirmation: RENEWAL_ASK",
		Deadline: env.now.Add(24 * time.Hour), VerificationURI: "https://app.ql.example/confirm/cf_ren",
		QR: "data:image/png;base64,AAAA",
	}
	status, body := env.do(t, http.MethodPost, "/v1/leases/ls_1/renew", []byte(`{}`), idem)
	if status != http.StatusAccepted {
		t.Fatalf("POST renew status=%d body=%s", status, body)
	}
	var pending api.PendingConfirmationResponse
	if err := json.Unmarshal(body, &pending); err != nil {
		t.Fatalf("decode pending: %v body=%s", err, body)
	}
	if pending.Status != api.PendingConfirmation || pending.ConfirmationId != "cf_ren" || pending.ReasonCode != lease.ReasonRenewalAsk {
		t.Fatalf("pending renewal = %+v", pending)
	}

	// Confirmed renewal -> Renew with confirmation_id/human_token.
	env.svc.renewResult = lease.RenewalResult{
		LeaseID: "ls_1", Action: "renewed", Mode: "ask", ReasonCode: lease.ReasonRenewalApproved,
		RenewPeriodDays: 1, Hold: mustAmount(t, "69.00", "CNY"), HoldID: "hd_2",
		PeriodStart: env.now, PeriodEnd: env.now.Add(24 * time.Hour), LedgerSeq: 11,
	}
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/renew",
		[]byte(`{"confirmation_id":"cf_ren","human_token":"qht_tok"}`), map[string]string{"Idempotency-Key": "ag_a117:key-2"})
	if status != http.StatusOK {
		t.Fatalf("POST renew confirmed status=%d body=%s", status, body)
	}
	if len(env.svc.renewInputs) != 1 || env.svc.renewInputs[0].ConfirmationID != "cf_ren" || env.svc.renewInputs[0].HumanToken != "qht_tok" {
		t.Fatalf("renew inputs = %+v", env.svc.renewInputs)
	}
	if !strings.Contains(string(body), `"action":"renewed"`) || !strings.Contains(string(body), `"ledger_seq":11`) {
		t.Fatalf("renew response = %s", body)
	}

	// Cancel requires lease scope; a read-only token is rejected with FORBIDDEN_SCOPE.
	readEnv := newA117APIEnv(t, "read")
	status, body = readEnv.do(t, http.MethodPost, "/v1/leases/ls_1/cancel", nil, idem)
	if status != http.StatusForbidden || !strings.Contains(string(body), "FORBIDDEN_SCOPE") {
		t.Fatalf("cancel without lease scope status=%d body=%s", status, body)
	}

	env.svc.cancelResult = lease.CancelResult{
		LeaseID: "ls_1", State: lease.StateTerminated,
		Captured: mustAmount(t, "3.45", "CNY"), Released: mustAmount(t, "65.55", "CNY"),
		LedgerSeq: 12, Version: 4,
	}
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/cancel", nil, map[string]string{"Idempotency-Key": "ag_a117:key-3"})
	if status != http.StatusOK {
		t.Fatalf("POST cancel status=%d body=%s", status, body)
	}
	if !strings.Contains(string(body), `"state":"terminated"`) || !strings.Contains(string(body), `"amount":"65.55"`) {
		t.Fatalf("cancel response = %s", body)
	}
	if len(env.svc.cancelInputs) != 1 || env.svc.cancelInputs[0].AgentID != "ag_a117" || env.svc.cancelInputs[0].WalletID != "w_a117" {
		t.Fatalf("cancel inputs = %+v", env.svc.cancelInputs)
	}

	env.svc.migrateResult = lease.TransitionResult{
		LeaseID: "ls_1", From: lease.StateActive, To: lease.StateActive,
		Version: 5, EventType: "lease.migration_offered", LedgerSeq: 13,
	}
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/migrate", nil, map[string]string{"Idempotency-Key": "ag_a117:key-4"})
	if status != http.StatusOK {
		t.Fatalf("POST migrate status=%d body=%s", status, body)
	}
	if !strings.Contains(string(body), `"migration_offered":true`) || !strings.Contains(string(body), `"state":"active"`) {
		t.Fatalf("migrate response = %s", body)
	}
	if len(env.svc.migrateInputs) != 1 || env.svc.migrateInputs[0] != "ls_1/ag_a117" {
		t.Fatalf("migrate inputs = %+v", env.svc.migrateInputs)
	}

	// Missing Idempotency-Key on a write -> 400 IDEMPOTENCY_KEY_REQUIRED.
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/cancel", nil, nil)
	if status != http.StatusBadRequest || !strings.Contains(string(body), "IDEMPOTENCY_KEY_REQUIRED") {
		t.Fatalf("cancel missing idempotency status=%d body=%s", status, body)
	}
}

func TestA117DeployEndpoints(t *testing.T) {
	env := newA117APIEnv(t)
	env.svc.triggerResult = lease.DeployStatus{
		LeaseID: "ls_1", LeaseState: "provisioning", Status: "scheduling", NodeID: "nd_1",
		Stages: []lease.DeployStage{{Stage: "scheduling", At: env.now}},
	}
	status, body := env.do(t, http.MethodPost, "/v1/leases/ls_1/deploy", nil, map[string]string{"Idempotency-Key": "ag_a117:deploy-1"})
	if status != http.StatusAccepted {
		t.Fatalf("POST deploy status=%d body=%s", status, body)
	}
	if !strings.Contains(string(body), `"status":"scheduling"`) || !strings.Contains(string(body), `"lease_state":"provisioning"`) {
		t.Fatalf("deploy response = %s", body)
	}
	if len(env.svc.triggerInputs) != 1 || env.svc.triggerInputs[0].LeaseID != "ls_1" {
		t.Fatalf("trigger inputs = %+v", env.svc.triggerInputs)
	}

	env.svc.deployResult = lease.DeployStatus{
		LeaseID: "ls_1", LeaseState: "active", Status: "ready", NodeID: "nd_1",
		Stages: []lease.DeployStage{
			{Stage: "scheduling", At: env.now},
			{Stage: "pulling", At: env.now},
			{Stage: "healthcheck", At: env.now},
			{Stage: "ready", At: env.now},
		},
	}
	status, body = env.do(t, http.MethodGet, "/v1/leases/ls_1/deploy", nil, nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"status":"ready"`) || !strings.Contains(string(body), `"stage":"ready"`) {
		t.Fatalf("GET deploy status=%d body=%s", status, body)
	}

	env.svc.deployErr = lease.ErrLeaseNotFound
	status, body = env.do(t, http.MethodGet, "/v1/leases/ls_missing/deploy", nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("GET missing deploy status=%d body=%s", status, body)
	}

	env.svc.triggerErr = lease.ErrInvalidStateTransition
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/deploy", nil, map[string]string{"Idempotency-Key": "ag_a117:deploy-2"})
	if status != http.StatusConflict || !strings.Contains(string(body), "INVALID_STATE_TRANSITION") {
		t.Fatalf("POST deploy invalid state status=%d body=%s", status, body)
	}
}

func TestA117RenewPendingConfirmationCannotBeApprovedByAgent(t *testing.T) {
	env := newA117APIEnv(t)
	env.svc.renewErr = lease.ErrConfirmationNotApproved
	status, body := env.do(t, http.MethodPost, "/v1/leases/ls_1/renew",
		[]byte(`{"confirmation_id":"cf_ren"}`),
		map[string]string{"Idempotency-Key": "ag_a117:renew-unapproved"})
	if status != http.StatusForbidden || !strings.Contains(string(body), "HUMAN_APPROVAL_REQUIRED") {
		t.Fatalf("renew with unapproved confirmation status=%d body=%s", status, body)
	}
	if len(env.svc.renewInputs) != 1 || env.svc.renewInputs[0].ConfirmationID != "cf_ren" {
		t.Fatalf("renew inputs = %+v", env.svc.renewInputs)
	}
}

func TestA117RenewNotDueResponse(t *testing.T) {
	env := newA117APIEnv(t)
	env.svc.renewResult = lease.RenewalResult{
		LeaseID: "ls_1", Action: "not_due", Hold: mustAmount(t, "0", "CNY"),
		PeriodStart: env.now, PeriodEnd: env.now.Add(24 * time.Hour),
	}
	status, body := env.do(t, http.MethodPost, "/v1/leases/ls_1/renew", []byte(`{}`),
		map[string]string{"Idempotency-Key": "ag_a117:renew-not-due"})
	if status != http.StatusOK {
		t.Fatalf("renew not_due status=%d body=%s", status, body)
	}
	var resp struct {
		Action string `json:"action"`
		Hold   struct {
			Amount   string `json:"amount"`
			Currency string `json:"currency"`
		} `json:"hold"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode not_due: %v body=%s", err, body)
	}
	if resp.Action != "not_due" || resp.Hold.Amount != "0.00" || resp.Hold.Currency != "CNY" {
		t.Fatalf("not_due response = %+v", resp)
	}
}

func TestA117WriteIdempotencyReplayAndMismatch(t *testing.T) {
	env := newA117APIEnv(t)
	env.svc.cancelResult = lease.CancelResult{
		LeaseID: "ls_1", State: lease.StateTerminated,
		Captured: mustAmount(t, "3.45", "CNY"), Released: mustAmount(t, "65.55", "CNY"),
		Version: 4,
	}
	key := map[string]string{"Idempotency-Key": "ag_a117:replay-1"}
	status, first := env.do(t, http.MethodPost, "/v1/leases/ls_1/cancel", nil, key)
	if status != http.StatusOK {
		t.Fatalf("first cancel status=%d body=%s", status, first)
	}
	status, replay := env.do(t, http.MethodPost, "/v1/leases/ls_1/cancel", nil, key)
	if status != http.StatusOK || string(replay) != string(first) {
		t.Fatalf("replayed cancel status=%d body=%s first=%s", status, replay, first)
	}
	if len(env.svc.cancelInputs) != 1 {
		t.Fatalf("cancel executed %d times, want 1", len(env.svc.cancelInputs))
	}
	status, body := env.do(t, http.MethodPost, "/v1/leases/ls_1/renew", []byte(`{}`), key)
	if status != http.StatusConflict || !strings.Contains(string(body), "IDEMPOTENCY_KEY_REUSED") {
		t.Fatalf("same key different request status=%d body=%s", status, body)
	}
}

func mustAmount(t *testing.T, value, currency string) money.Amount {
	t.Helper()
	a, err := money.Parse(value, currency)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

var _ = policy.Policy{}
