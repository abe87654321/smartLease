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
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/region"
)

type fakeLeaseService struct {
	createInputs []lease.CreateInput
	createResult lease.CreateResult
	createErr    error

	signInputs []lease.SignInput
	signResult lease.SignResult
	signErr    error

	getCalls  int
	getDetail lease.Detail
	getErr    error

	suspendInputs []lease.LeaseInput
	suspendResult lease.TransitionResult
	suspendErr    error

	resumeInputs []lease.LeaseInput
	resumeResult lease.TransitionResult
	resumeErr    error
}

func (f *fakeLeaseService) Create(_ context.Context, in lease.CreateInput) (lease.CreateResult, error) {
	f.createInputs = append(f.createInputs, in)
	return f.createResult, f.createErr
}

func (f *fakeLeaseService) Sign(_ context.Context, in lease.SignInput) (lease.SignResult, error) {
	f.signInputs = append(f.signInputs, in)
	return f.signResult, f.signErr
}

func (f *fakeLeaseService) List(context.Context, lease.ListInput) ([]lease.Summary, error) {
	return nil, nil
}
func (f *fakeLeaseService) Get(_ context.Context, in lease.LeaseInput) (lease.Detail, error) {
	f.getCalls++
	return f.getDetail, f.getErr
}
func (f *fakeLeaseService) GetContract(context.Context, lease.LeaseInput) (lease.ContractResult, error) {
	return lease.ContractResult{}, lease.ErrLeaseNotFound
}
func (f *fakeLeaseService) RequestRenewal(context.Context, string, string) (lease.RenewalResult, error) {
	return lease.RenewalResult{}, lease.ErrInvalidStateTransition
}
func (f *fakeLeaseService) Renew(context.Context, lease.RenewInput) (lease.RenewalResult, error) {
	return lease.RenewalResult{}, lease.ErrInvalidStateTransition
}
func (f *fakeLeaseService) Cancel(context.Context, lease.CancelInput) (lease.CancelResult, error) {
	return lease.CancelResult{}, lease.ErrInvalidStateTransition
}
func (f *fakeLeaseService) Suspend(_ context.Context, leaseID, agentID string) (lease.TransitionResult, error) {
	f.suspendInputs = append(f.suspendInputs, lease.LeaseInput{LeaseID: leaseID, AgentID: agentID})
	return f.suspendResult, f.suspendErr
}
func (f *fakeLeaseService) Resume(_ context.Context, leaseID, agentID string) (lease.TransitionResult, error) {
	f.resumeInputs = append(f.resumeInputs, lease.LeaseInput{LeaseID: leaseID, AgentID: agentID})
	return f.resumeResult, f.resumeErr
}
func (f *fakeLeaseService) RequestMigration(context.Context, string, string) (lease.TransitionResult, error) {
	return lease.TransitionResult{}, lease.ErrInvalidStateTransition
}
func (f *fakeLeaseService) DeployStatus(context.Context, lease.DeployInput) (lease.DeployStatus, error) {
	return lease.DeployStatus{}, lease.ErrInvalidStateTransition
}
func (f *fakeLeaseService) TriggerDeploy(context.Context, lease.DeployInput) (lease.DeployStatus, error) {
	return lease.DeployStatus{}, lease.ErrInvalidStateTransition
}

type leaseTestEnv struct {
	handler http.Handler
	svc     *fakeLeaseService
	priv    ed25519.PrivateKey
	token   string
	agent   string
	now     time.Time
}

func newLeaseTestEnv(t *testing.T, scopes ...string) *leaseTestEnv {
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
	const token = "qla_lease_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_lease", WalletID: "w_lease",
		Scopes: scopes, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	svc := &fakeLeaseService{getErr: lease.ErrLeaseNotFound}
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
	}, svc)
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &leaseTestEnv{handler: h, svc: svc, priv: priv, token: token, agent: "ag_lease", now: now}
}

func (e *leaseTestEnv) do(t *testing.T, method, path string, raw []byte, headers map[string]string) (int, []byte) {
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

func leaseCreateRequestJSON(t *testing.T) []byte {
	t.Helper()
	payload := map[string]any{
		"region":      "cn-gd",
		"node_class":  "dgx-spark-128g",
		"recipe_id":   "rc-12",
		"period_days": 1,
		"ctx_in":      300000,
		"ctx_out":     32768,
		"renewal": map[string]any{
			"mode":                                  "ask",
			"renew_period_days":                     2,
			"max_cost_per_renewal":                  map[string]string{"amount": "75.00", "currency": "CNY"},
			"if_last_period_actual_cost_per_day_le": map[string]string{"amount": "60.00", "currency": "CNY"},
			"if_sla_rolling_7d_ge":                  "0.995",
			"stop_after":                            "2027-02-01",
			"notice_hours_before_expiry":            12,
		},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sampleContract() contract.Contract {
	return contract.Contract{
		ContractID:  "ct_lease1",
		SpecVersion: contract.SpecVersion,
		Region:      "cn-gd",
		Currency:    "CNY",
	}
}

func TestCreateLeaseEndpointDraft(t *testing.T) {
	env := newLeaseTestEnv(t)
	env.svc.createResult = lease.CreateResult{
		LeaseID:      "ls_1",
		State:        lease.StateDraft,
		Contract:     sampleContract(),
		ContractHash: "sha256:" + strings.Repeat("ab", 32),
	}
	raw := leaseCreateRequestJSON(t)
	status, body := env.do(t, http.MethodPost, "/v1/leases", raw, map[string]string{"Idempotency-Key": "ag_lease:lease-1"})
	if status != http.StatusCreated {
		t.Fatalf("POST /v1/leases status=%d body=%s", status, body)
	}
	var resp struct {
		SpecVersion  string            `json:"spec_version"`
		LeaseID      string            `json:"lease_id"`
		State        string            `json:"state"`
		Contract     contract.Contract `json:"contract"`
		ContractHash string            `json:"contract_hash"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode response: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || resp.LeaseID != "ls_1" || resp.State != "draft" ||
		resp.Contract.ContractID != "ct_lease1" || resp.ContractHash != "sha256:"+strings.Repeat("ab", 32) {
		t.Fatalf("response = %+v", resp)
	}
	if len(env.svc.createInputs) != 1 {
		t.Fatalf("create calls = %d", len(env.svc.createInputs))
	}
	in := env.svc.createInputs[0]
	if in.AgentID != "ag_lease" || in.Region != "cn-gd" || in.NodeClass != "dgx-spark-128g" ||
		in.RecipeID != "rc-12" || in.PeriodDays != 1 || in.CtxIn != 300000 || in.CtxOut != 32768 {
		t.Fatalf("create input = %+v", in)
	}
	if in.Renewal == nil || in.Renewal.Mode == nil || *in.Renewal.Mode != "ask" ||
		in.Renewal.RenewPeriodDays == nil || *in.Renewal.RenewPeriodDays != 2 ||
		in.Renewal.MaxCostPerRenewal == nil || in.Renewal.MaxCostPerRenewal.ValueString() != "75.00" ||
		in.Renewal.IfLastPeriodActualCostPerDayLe == nil || in.Renewal.IfLastPeriodActualCostPerDayLe.ValueString() != "60.00" ||
		in.Renewal.IfSLARolling7dGe == nil || *in.Renewal.IfSLARolling7dGe != "0.995" ||
		in.Renewal.StopAfter == nil || *in.Renewal.StopAfter != "2027-02-01" ||
		in.Renewal.NoticeHoursBeforeExpiry == nil || *in.Renewal.NoticeHoursBeforeExpiry != 12 {
		t.Fatalf("renewal override = %+v", in.Renewal)
	}
}

func TestCreateLeaseEndpointPendingConfirmation(t *testing.T) {
	env := newLeaseTestEnv(t)
	deadline := env.now.Add(15 * time.Minute)
	env.svc.createResult = lease.CreateResult{
		Pending:         true,
		ConfirmationID:  "cf_1",
		ReasonCode:      "OVER_PER_LEASE_CAP",
		Note:            "lease prepay 690 exceeds per-lease cap 200",
		Deadline:        deadline,
		VerificationURI: "https://app.ql.example/confirm/cf_1",
		QR:              "data:image/png;base64,abc",
	}
	raw, _ := json.Marshal(map[string]any{
		"region": "cn-gd", "node_class": "dgx-spark-128g", "recipe_id": "rc-12", "period_days": 1,
	})
	status, body := env.do(t, http.MethodPost, "/v1/leases", raw, map[string]string{"Idempotency-Key": "ag_lease:lease-pending"})
	if status != http.StatusAccepted {
		t.Fatalf("POST /v1/leases status=%d body=%s, want 202", status, body)
	}
	var resp struct {
		SpecVersion     string    `json:"spec_version"`
		Status          string    `json:"status"`
		ReasonCode      string    `json:"reason_code"`
		Note            api.Note  `json:"note"`
		ConfirmationID  string    `json:"confirmation_id"`
		QR              string    `json:"qr"`
		VerificationURI string    `json:"verification_uri"`
		Deadline        time.Time `json:"deadline"`
		RetryWith       string    `json:"retry_with"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode pending: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || resp.Status != "pending_confirmation" || resp.ReasonCode != "OVER_PER_LEASE_CAP" ||
		resp.Note.Untrusted || resp.Note.Text != "lease prepay 690 exceeds per-lease cap 200" ||
		resp.ConfirmationID != "cf_1" || resp.QR != "data:image/png;base64,abc" ||
		resp.VerificationURI != "https://app.ql.example/confirm/cf_1" || !resp.Deadline.Equal(deadline) ||
		resp.RetryWith != "GET /v1/confirmations/cf_1" {
		t.Fatalf("pending response = %+v", resp)
	}
	if got := env.svc.createInputs[0]; got.ConfirmationID != "" || got.HumanToken != "" {
		t.Fatalf("pending request should not set confirmation fields: %+v", got)
	}
}

func TestCreateLeaseEndpointValidationAndErrors(t *testing.T) {
	env := newLeaseTestEnv(t)
	raw := leaseCreateRequestJSON(t)

	// Missing Idempotency-Key -> 400 IDEMPOTENCY_KEY_REQUIRED (middleware).
	status, body := env.do(t, http.MethodPost, "/v1/leases", raw, nil)
	if status != http.StatusBadRequest || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("missing key status=%d body=%s", status, body)
	}
	// Malformed JSON -> 400.
	status, body = env.do(t, http.MethodPost, "/v1/leases", []byte(`{`), map[string]string{"Idempotency-Key": "ag_lease:bad-json"})
	if status != http.StatusBadRequest || decodeAPIErrorCode(t, body) != apierr.CodeInternal {
		t.Fatalf("bad JSON status=%d body=%s", status, body)
	}
	// Missing required field -> 400 and service not called.
	status, body = env.do(t, http.MethodPost, "/v1/leases", []byte(`{"region":"cn-gd"}`), map[string]string{"Idempotency-Key": "ag_lease:missing"})
	if status != http.StatusBadRequest || len(env.svc.createInputs) != 0 {
		t.Fatalf("missing fields status=%d body=%s calls=%d", status, body, len(env.svc.createInputs))
	}
	// Invalid renewal money -> 400.
	badMoney := []byte(`{"region":"cn-gd","node_class":"dgx-spark-128g","recipe_id":"rc-12","period_days":1,"renewal":{"max_cost_per_renewal":{"amount":"abc","currency":"CNY"}}}`)
	status, body = env.do(t, http.MethodPost, "/v1/leases", badMoney, map[string]string{"Idempotency-Key": "ag_lease:bad-money"})
	if status != http.StatusBadRequest {
		t.Fatalf("bad money status=%d body=%s", status, body)
	}
	// Unknown field -> 400.
	unknown := []byte(`{"region":"cn-gd","node_class":"dgx-spark-128g","recipe_id":"rc-12","period_days":1,"extra":true}`)
	status, body = env.do(t, http.MethodPost, "/v1/leases", unknown, map[string]string{"Idempotency-Key": "ag_lease:unknown"})
	if status != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d body=%s", status, body)
	}

	fitErr := &pricing.FitError{
		NodeClass: "dgx-spark-128g", RecipeID: "rc-12",
		Reason: "does not fit", RemediationOptions: []string{"reduce ctx_in to <= 100000"},
	}
	mismatch := money.MustParse("69.00", "USD")
	cases := []struct {
		name     string
		err      error
		wantHTTP int
		wantCode apierr.Code
	}{
		{"fit", fitErr, http.StatusUnprocessableEntity, apierr.CodeWorkloadDoesNotFit},
		{"over per lease", caps.ErrOverPerLeaseCap, http.StatusForbidden, apierr.CodeOverPerLeaseCap},
		{"over monthly", caps.ErrOverMonthlyCap, http.StatusForbidden, apierr.CodeOverMonthlyCap},
		{"max concurrent", caps.ErrMaxConcurrentLeases, http.StatusConflict, apierr.CodeMaxConcurrentLeases},
		{"insufficient", caps.ErrInsufficientBalance, http.StatusPaymentRequired, apierr.CodeInsufficientBalance},
		{"billing insufficient", billing.ErrInsufficientBalance, http.StatusPaymentRequired, apierr.CodeInsufficientBalance},
		{"agent inactive", caps.ErrAgentNotActive, http.StatusForbidden, apierr.CodeAgentFrozen},
		{"lease agent inactive", lease.ErrAgentNotActive, http.StatusForbidden, apierr.CodeAgentFrozen},
		{"policy stale", caps.ErrPolicyStale, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{"region mismatch", &region.RegionMismatchError{Expected: "cn-gd", Got: "us-east"}, http.StatusUnprocessableEntity, apierr.CodeRegionMismatch},
		{"currency mismatch", &money.CurrencyMismatchError{Expected: "CNY", Got: "USD"}, http.StatusUnprocessableEntity, apierr.CodeRegionMismatch},
		{"invalid input", lease.ErrInvalidInput, http.StatusBadRequest, apierr.CodeInternal},
		{"contract invalid", contract.ErrInvalidContract, http.StatusBadRequest, apierr.CodeInternal},
		{"no benchmark", pricing.ErrNoBenchmark, http.StatusBadRequest, apierr.CodeInternal},
		{"confirmation not approved", lease.ErrConfirmationNotApproved, http.StatusForbidden, apierr.CodeHumanApprovalRequired},
		{"confirmation expired", lease.ErrConfirmationExpired, http.StatusGone, apierr.CodeConfirmationExpired},
		{"confirmation mismatch", lease.ErrConfirmationMismatch, http.StatusConflict, apierr.CodeConfirmationMismatch},
		{"human token invalid", lease.ErrHumanTokenInvalid, http.StatusForbidden, apierr.CodeHumanApprovalRequired},
		{"human token used", lease.ErrHumanTokenUsed, http.StatusForbidden, apierr.CodeHumanApprovalRequired},
		{"human token expired", lease.ErrHumanTokenExpired, http.StatusGone, apierr.CodeConfirmationExpired},
		{"invalid signature", lease.ErrInvalidSignature, http.StatusUnprocessableEntity, apierr.CodeContractSignatureInvalid},
		{"draft expired", lease.ErrDraftExpired, http.StatusGone, apierr.CodeDraftExpired},
		{"invalid state", lease.ErrInvalidStateTransition, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{"version conflict", lease.ErrVersionConflict, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{"not found", lease.ErrLeaseNotFound, http.StatusNotFound, apierr.CodeInternal},
		{"confirmation not found", lease.ErrConfirmationNotFound, http.StatusNotFound, apierr.CodeInternal},
		{"unexpected", errors.New("boom"), http.StatusInternalServerError, apierr.CodeInternal},
	}
	_ = mismatch
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env.svc.createErr = tc.err
			reqRaw, _ := json.Marshal(map[string]any{
				"region": "cn-gd", "node_class": "dgx-spark-128g", "recipe_id": "rc-12", "period_days": 1,
			})
			status, body := env.do(t, http.MethodPost, "/v1/leases", reqRaw, map[string]string{
				"Idempotency-Key": "ag_lease:err-" + tc.name + "-" + string(rune('a'+i%26)),
			})
			if status != tc.wantHTTP || decodeAPIErrorCode(t, body) != tc.wantCode {
				t.Fatalf("status=%d code=%s body=%s, want %d %s", status, decodeAPIErrorCode(t, body), body, tc.wantHTTP, tc.wantCode)
			}
		})
	}
}

func TestLeaseEndpointsRequireLeaseScope(t *testing.T) {
	env := newLeaseTestEnv(t, "read")
	raw := leaseCreateRequestJSON(t)
	status, body := env.do(t, http.MethodPost, "/v1/leases", raw, map[string]string{"Idempotency-Key": "ag_lease:scope-create"})
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("create without lease scope status=%d body=%s, want 403 FORBIDDEN_SCOPE", status, body)
	}
	signRaw, _ := json.Marshal(map[string]string{"lessee_sig": "c2ln"})
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/sign", signRaw, map[string]string{"Idempotency-Key": "ag_lease:scope-sign"})
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("sign without lease scope status=%d body=%s, want 403 FORBIDDEN_SCOPE", status, body)
	}
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/suspend", nil, map[string]string{"Idempotency-Key": "ag_lease:scope-suspend"})
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("suspend without lease scope status=%d body=%s, want 403 FORBIDDEN_SCOPE", status, body)
	}
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/resume", nil, map[string]string{"Idempotency-Key": "ag_lease:scope-resume"})
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("resume without lease scope status=%d body=%s, want 403 FORBIDDEN_SCOPE", status, body)
	}
	if len(env.svc.createInputs) != 0 || len(env.svc.signInputs) != 0 ||
		len(env.svc.suspendInputs) != 0 || len(env.svc.resumeInputs) != 0 {
		t.Fatal("service was called without lease scope")
	}
}

func TestSignLeaseEndpoint(t *testing.T) {
	env := newLeaseTestEnv(t)
	env.svc.signResult = lease.SignResult{
		LeaseID:      "ls_1",
		State:        lease.StateSigned,
		Contract:     sampleContract(),
		ContractHash: "sha256:" + strings.Repeat("ab", 32),
		HoldID:       "hd_1",
		LedgerSeq:    7,
	}
	raw, _ := json.Marshal(map[string]string{"lessee_sig": "c2ln"})
	status, body := env.do(t, http.MethodPost, "/v1/leases/ls_1/sign", raw, map[string]string{"Idempotency-Key": "ag_lease:sign-1"})
	if status != http.StatusOK {
		t.Fatalf("POST sign status=%d body=%s", status, body)
	}
	var resp struct {
		SpecVersion  string            `json:"spec_version"`
		LeaseID      string            `json:"lease_id"`
		State        string            `json:"state"`
		Contract     contract.Contract `json:"contract"`
		ContractHash string            `json:"contract_hash"`
		HoldID       string            `json:"hold_id"`
		LedgerSeq    int64             `json:"ledger_seq"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode sign response: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || resp.LeaseID != "ls_1" || resp.State != "signed" ||
		resp.ContractHash != "sha256:"+strings.Repeat("ab", 32) || resp.HoldID != "hd_1" || resp.LedgerSeq != 7 {
		t.Fatalf("sign response = %+v", resp)
	}
	if len(env.svc.signInputs) != 1 {
		t.Fatalf("sign calls = %d", len(env.svc.signInputs))
	}
	in := env.svc.signInputs[0]
	if in.LeaseID != "ls_1" || in.AgentID != "ag_lease" || in.LesseeSig != "c2ln" {
		t.Fatalf("sign input = %+v", in)
	}

	// Missing Idempotency-Key -> 400.
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/sign", raw, nil)
	if status != http.StatusBadRequest || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyRequired {
		t.Fatalf("sign missing key status=%d body=%s", status, body)
	}
	// Missing lessee_sig -> 400 and service not called again.
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/sign", []byte(`{}`), map[string]string{"Idempotency-Key": "ag_lease:sign-empty"})
	if status != http.StatusBadRequest || len(env.svc.signInputs) != 1 {
		t.Fatalf("sign missing sig status=%d body=%s calls=%d", status, body, len(env.svc.signInputs))
	}
	// Invalid JSON -> 400.
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/sign", []byte(`{`), map[string]string{"Idempotency-Key": "ag_lease:sign-bad-json"})
	if status != http.StatusBadRequest {
		t.Fatalf("sign bad JSON status=%d body=%s", status, body)
	}

	for _, tc := range []struct {
		name     string
		err      error
		wantHTTP int
		wantCode apierr.Code
	}{
		{"invalid signature", lease.ErrInvalidSignature, http.StatusUnprocessableEntity, apierr.CodeContractSignatureInvalid},
		{"draft expired", lease.ErrDraftExpired, http.StatusGone, apierr.CodeDraftExpired},
		{"not found", lease.ErrLeaseNotFound, http.StatusNotFound, apierr.CodeInternal},
		{"invalid state", lease.ErrInvalidStateTransition, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{"version conflict", lease.ErrVersionConflict, http.StatusConflict, apierr.CodeInvalidStateTransition},
		{"over cap", caps.ErrOverPerLeaseCap, http.StatusForbidden, apierr.CodeOverPerLeaseCap},
		{"insufficient", billing.ErrInsufficientBalance, http.StatusPaymentRequired, apierr.CodeInsufficientBalance},
		{"agent inactive", lease.ErrAgentNotActive, http.StatusForbidden, apierr.CodeAgentFrozen},
		{"confirmation not approved", lease.ErrConfirmationNotApproved, http.StatusForbidden, apierr.CodeHumanApprovalRequired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env.svc.signErr = tc.err
			status, body := env.do(t, http.MethodPost, "/v1/leases/ls_1/sign", raw, map[string]string{
				"Idempotency-Key": "ag_lease:sign-err-" + tc.name,
			})
			if status != tc.wantHTTP || decodeAPIErrorCode(t, body) != tc.wantCode {
				t.Fatalf("status=%d code=%s body=%s, want %d %s", status, decodeAPIErrorCode(t, body), body, tc.wantHTTP, tc.wantCode)
			}
		})
	}
}

func TestSuspendResumeLeaseEndpoints(t *testing.T) {
	env := newLeaseTestEnv(t)
	suspendedAt := env.now
	releaseAt := env.now.Add(48 * time.Hour)

	type suspendResumeResponse struct {
		SpecVersion      string     `json:"spec_version"`
		LeaseID          string     `json:"lease_id"`
		State            string     `json:"state"`
		LedgerSeq        int64      `json:"ledger_seq"`
		Version          int        `json:"version"`
		SuspendedAt      *time.Time `json:"suspended_at"`
		SuspendReleaseAt *time.Time `json:"suspend_release_at"`
	}

	// POST /v1/leases/{id}/suspend -> 200 with the committed state and the
	// suspension window. The window timestamps come from the committed
	// TransitionResult (written in the same transaction as the state change),
	// so the handler must not re-fetch the lease: a concurrent resume or
	// release between commit and re-read could race the response.
	env.svc.suspendResult = lease.TransitionResult{
		LeaseID: "ls_1", From: lease.StateActive, To: lease.StateSuspended,
		Version: 5, EventType: "lease.suspended", LedgerSeq: 11,
		SuspendedAt: &suspendedAt, SuspendReleaseAt: &releaseAt,
	}
	env.svc.getErr = lease.ErrLeaseNotFound
	status, body := env.do(t, http.MethodPost, "/v1/leases/ls_1/suspend", nil,
		map[string]string{"Idempotency-Key": "ag_lease:suspend-1"})
	if status != http.StatusOK {
		t.Fatalf("POST suspend status=%d body=%s", status, body)
	}
	if env.svc.getCalls != 0 {
		t.Fatalf("suspend re-fetched the lease %d times, want 0 (response built from the committed result)", env.svc.getCalls)
	}
	var resp suspendResumeResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode suspend response: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || resp.LeaseID != "ls_1" || resp.State != string(lease.StateSuspended) ||
		resp.LedgerSeq != 11 || resp.Version != 5 {
		t.Fatalf("suspend response = %+v", resp)
	}
	if resp.SuspendedAt == nil || !resp.SuspendedAt.Equal(suspendedAt) ||
		resp.SuspendReleaseAt == nil || !resp.SuspendReleaseAt.Equal(releaseAt) {
		t.Fatalf("suspend window = %v/%v, want %v/%v", resp.SuspendedAt, resp.SuspendReleaseAt, suspendedAt, releaseAt)
	}
	if len(env.svc.suspendInputs) != 1 || env.svc.suspendInputs[0].LeaseID != "ls_1" ||
		env.svc.suspendInputs[0].AgentID != "ag_lease" {
		t.Fatalf("suspend inputs = %+v", env.svc.suspendInputs)
	}

	// POST /v1/leases/{id}/resume -> 200, suspension window cleared (no
	// timestamps in the response, also built from the committed result).
	env.svc.resumeResult = lease.TransitionResult{
		LeaseID: "ls_1", From: lease.StateSuspended, To: lease.StateActive,
		Version: 6, EventType: "lease.resumed", LedgerSeq: 12,
	}
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_1/resume", nil,
		map[string]string{"Idempotency-Key": "ag_lease:resume-1"})
	if env.svc.getCalls != 0 {
		t.Fatalf("resume re-fetched the lease %d times, want 0", env.svc.getCalls)
	}
	if status != http.StatusOK {
		t.Fatalf("POST resume status=%d body=%s", status, body)
	}
	var resumeResp suspendResumeResponse
	if err := json.Unmarshal(body, &resumeResp); err != nil {
		t.Fatalf("decode resume response: %v body=%s", err, body)
	}
	resp = resumeResp
	if resp.State != string(lease.StateActive) || resp.LedgerSeq != 12 || resp.Version != 6 {
		t.Fatalf("resume response = %+v", resp)
	}
	if resp.SuspendedAt != nil || resp.SuspendReleaseAt != nil {
		t.Fatalf("resume window = %v/%v, want cleared", resp.SuspendedAt, resp.SuspendReleaseAt)
	}
	if len(env.svc.resumeInputs) != 1 || env.svc.resumeInputs[0].LeaseID != "ls_1" ||
		env.svc.resumeInputs[0].AgentID != "ag_lease" {
		t.Fatalf("resume inputs = %+v", env.svc.resumeInputs)
	}

	// Missing Idempotency-Key -> 400 IDEMPOTENCY_KEY_REQUIRED, service not called.
	for _, path := range []string{"/v1/leases/ls_1/suspend", "/v1/leases/ls_1/resume"} {
		status, body = env.do(t, http.MethodPost, path, nil, nil)
		if status != http.StatusBadRequest || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyRequired {
			t.Fatalf("%s missing key status=%d body=%s", path, status, body)
		}
	}
	if len(env.svc.suspendInputs) != 1 || len(env.svc.resumeInputs) != 1 {
		t.Fatal("service was called without Idempotency-Key")
	}

	// Service errors map to the documented responses: wrong state 409,
	// foreign lease (agent isolation) 404.
	for _, tc := range []struct {
		name     string
		path     string
		err      error
		setErr   func(*fakeLeaseService)
		wantHTTP int
		wantCode apierr.Code
	}{
		{
			"suspend invalid state", "/v1/leases/ls_1/suspend", lease.ErrInvalidStateTransition,
			func(f *fakeLeaseService) { f.suspendErr = lease.ErrInvalidStateTransition },
			http.StatusConflict, apierr.CodeInvalidStateTransition,
		},
		{
			"suspend foreign lease", "/v1/leases/ls_1/suspend", lease.ErrLeaseNotFound,
			func(f *fakeLeaseService) { f.suspendErr = lease.ErrLeaseNotFound },
			http.StatusNotFound, apierr.CodeInternal,
		},
		{
			"resume invalid state", "/v1/leases/ls_1/resume", lease.ErrInvalidStateTransition,
			func(f *fakeLeaseService) { f.resumeErr = lease.ErrInvalidStateTransition },
			http.StatusConflict, apierr.CodeInvalidStateTransition,
		},
		{
			"resume foreign lease", "/v1/leases/ls_1/resume", lease.ErrLeaseNotFound,
			func(f *fakeLeaseService) { f.resumeErr = lease.ErrLeaseNotFound },
			http.StatusNotFound, apierr.CodeInternal,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.setErr(env.svc)
			status, body := env.do(t, http.MethodPost, tc.path, nil,
				map[string]string{"Idempotency-Key": "ag_lease:" + tc.name})
			if status != tc.wantHTTP || decodeAPIErrorCode(t, body) != tc.wantCode {
				t.Fatalf("status=%d code=%s body=%s, want %d %s", status, decodeAPIErrorCode(t, body), body, tc.wantHTTP, tc.wantCode)
			}
		})
	}
}

// TestSuspendResumeIdempotencyReplayAndReuse pins the per-route
// Idempotency-Key semantics of the two new write routes (hard rule 9): same
// key + same path replays the committed response without re-executing; same
// key for a different lease id is 409 IDEMPOTENCY_KEY_REUSED; keys are
// scoped per agent and per route.
func TestSuspendResumeIdempotencyReplayAndReuse(t *testing.T) {
	env := newLeaseTestEnv(t)
	suspendedAt := env.now
	releaseAt := env.now.Add(48 * time.Hour)
	env.svc.suspendResult = lease.TransitionResult{
		LeaseID: "ls_1", From: lease.StateActive, To: lease.StateSuspended,
		Version: 5, EventType: "lease.suspended", LedgerSeq: 11,
		SuspendedAt: &suspendedAt, SuspendReleaseAt: &releaseAt,
	}
	env.svc.resumeResult = lease.TransitionResult{
		LeaseID: "ls_1", From: lease.StateSuspended, To: lease.StateActive,
		Version: 6, EventType: "lease.resumed", LedgerSeq: 12,
	}

	// Suspend: first call executes; same key + same path replays byte-identical.
	key := map[string]string{"Idempotency-Key": "ag_lease:suspend-replay"}
	status, first := env.do(t, http.MethodPost, "/v1/leases/ls_1/suspend", nil, key)
	if status != http.StatusOK {
		t.Fatalf("first suspend status=%d body=%s", status, first)
	}
	status, replay := env.do(t, http.MethodPost, "/v1/leases/ls_1/suspend", nil, key)
	if status != http.StatusOK || !bytes.Equal(replay, first) {
		t.Fatalf("suspend replay status=%d body=%s, want original %s", status, replay, first)
	}
	if len(env.svc.suspendInputs) != 1 {
		t.Fatalf("suspend executed %d times, want 1", len(env.svc.suspendInputs))
	}
	// Same key, different lease id -> 409 IDEMPOTENCY_KEY_REUSED, no execution.
	status, body := env.do(t, http.MethodPost, "/v1/leases/ls_2/suspend", nil, key)
	if status != http.StatusConflict || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyReused {
		t.Fatalf("suspend key reuse status=%d body=%s, want 409 IDEMPOTENCY_KEY_REUSED", status, body)
	}
	if len(env.svc.suspendInputs) != 1 {
		t.Fatalf("key reuse executed suspend: %d calls", len(env.svc.suspendInputs))
	}

	// Resume follows the same rules on its own key space.
	rkey := map[string]string{"Idempotency-Key": "ag_lease:resume-replay"}
	status, firstR := env.do(t, http.MethodPost, "/v1/leases/ls_1/resume", nil, rkey)
	if status != http.StatusOK {
		t.Fatalf("first resume status=%d body=%s", status, firstR)
	}
	status, replayR := env.do(t, http.MethodPost, "/v1/leases/ls_1/resume", nil, rkey)
	if status != http.StatusOK || !bytes.Equal(replayR, firstR) {
		t.Fatalf("resume replay status=%d body=%s, want original %s", status, replayR, firstR)
	}
	if len(env.svc.resumeInputs) != 1 {
		t.Fatalf("resume executed %d times, want 1", len(env.svc.resumeInputs))
	}
	status, body = env.do(t, http.MethodPost, "/v1/leases/ls_2/resume", nil, rkey)
	if status != http.StatusConflict || decodeAPIErrorCode(t, body) != apierr.CodeIdempotencyKeyReused {
		t.Fatalf("resume key reuse status=%d body=%s, want 409 IDEMPOTENCY_KEY_REUSED", status, body)
	}
	if len(env.svc.resumeInputs) != 1 {
		t.Fatalf("key reuse executed resume: %d calls", len(env.svc.resumeInputs))
	}
}
