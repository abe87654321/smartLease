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

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/sla"
)

type fakeSLAService struct {
	mu    sync.Mutex
	calls []sla.ClientProbeInput
	fn    func(context.Context, sla.ClientProbeInput) (sla.ProbeRecord, error)
}

func (f *fakeSLAService) RecordClientProbe(ctx context.Context, in sla.ClientProbeInput) (sla.ProbeRecord, error) {
	f.mu.Lock()
	f.calls = append(f.calls, in)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, in)
	}
	return sla.ProbeRecord{
		LeaseID: in.LeaseID, At: in.At, Source: "client", Up: in.Up, RTTMs: in.RTTMs,
		Inserted: true, SLAStatus: "ok",
	}, nil
}

func (f *fakeSLAService) snapshotCalls() []sla.ClientProbeInput {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sla.ClientProbeInput(nil), f.calls...)
}

type slaAPIEnv struct {
	handler http.Handler
	svc     *fakeSLAService
	priv    ed25519.PrivateKey
	token   string
	agent   string
	now     time.Time
}

func newSLAAPIEnv(t *testing.T, svc *fakeSLAService, scopes []string) *slaAPIEnv {
	t.Helper()
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeAuthStore()
	const token = "qla_sla_api_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	if scopes == nil {
		scopes = []string{"read", "lease"}
	}
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_sla", WalletID: "w_sla",
		Scopes: scopes, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	var slaSvc slaService
	if svc != nil {
		slaSvc = svc
	}
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
		sla:           slaSvc,
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &slaAPIEnv{handler: h, svc: svc, priv: priv, token: token, agent: "ag_sla", now: now}
}

func (e *slaAPIEnv) do(t *testing.T, method, path string, body []byte, headers map[string]string) (int, http.Header, []byte) {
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
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("X-QL-Agent-Sig", sig)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Header(), rec.Body.Bytes()
}

func TestCreateSlaProbeEndpoint(t *testing.T) {
	svc := &fakeSLAService{}
	env := newSLAAPIEnv(t, svc, nil)
	at := env.now.Add(-time.Minute).Format(time.RFC3339)
	body := []byte(`{"lease_id":"ls_1","at":"` + at + `","up":true,"rtt_ms":"12.5"}`)
	code, headers, respBody := env.do(t, http.MethodPost, "/v1/sla/probes", body, map[string]string{
		"Idempotency-Key": "ag_sla:probe-1",
	})
	if code != http.StatusCreated {
		t.Fatalf("status = %d body=%s", code, respBody)
	}
	if headers.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", headers.Get("Cache-Control"))
	}
	var resp apiProbeResp
	if err := json.Unmarshal(respBody, &resp); err != nil {
		t.Fatalf("decode: %v body=%s", err, respBody)
	}
	if resp.SpecVersion != "1.1" || resp.LeaseId != "ls_1" || resp.Source != "client" || !resp.Up ||
		!resp.Inserted || resp.SlaStatus != "ok" || resp.RttMs != "12.5" {
		t.Fatalf("response = %+v", resp)
	}
	if !resp.At.Equal(env.now.Add(-time.Minute)) {
		t.Errorf("at = %s", resp.At)
	}
	calls := svc.snapshotCalls()
	if len(calls) != 1 {
		t.Fatalf("calls = %d", len(calls))
	}
	wantRTT := decimal.RequireFromString("12.5")
	if calls[0].AgentID != "ag_sla" || calls[0].WalletID != "w_sla" || calls[0].LeaseID != "ls_1" ||
		!calls[0].Up || calls[0].RTTMs == nil || !calls[0].RTTMs.Equal(wantRTT) ||
		!calls[0].At.Equal(env.now.Add(-time.Minute)) {
		t.Fatalf("service input = %+v", calls[0])
	}

	// Same idempotency key + same body replays the stored response without
	// re-executing, even with a fresh request signature.
	code, _, replayBody := env.do(t, http.MethodPost, "/v1/sla/probes", body, map[string]string{
		"Idempotency-Key": "ag_sla:probe-1",
	})
	if code != http.StatusCreated {
		t.Fatalf("replay status = %d body=%s", code, replayBody)
	}
	if len(svc.snapshotCalls()) != 1 {
		t.Errorf("replay executed service again")
	}

	// Same key + different body -> 409.
	other := []byte(`{"lease_id":"ls_1","up":false}`)
	code, _, conflictBody := env.do(t, http.MethodPost, "/v1/sla/probes", other, map[string]string{
		"Idempotency-Key": "ag_sla:probe-1",
	})
	if code != http.StatusConflict {
		t.Fatalf("conflict status = %d body=%s", code, conflictBody)
	}

	// Down probe without rtt_ms is valid.
	code, _, respBody = env.do(t, http.MethodPost, "/v1/sla/probes", []byte(`{"lease_id":"ls_1","up":false}`), map[string]string{
		"Idempotency-Key": "ag_sla:probe-2",
	})
	if code != http.StatusCreated {
		t.Fatalf("down probe status = %d body=%s", code, respBody)
	}
	var down apiProbeResp
	if err := json.Unmarshal(respBody, &down); err != nil || down.Up || down.RttMs != "" {
		t.Fatalf("down response = %s err=%v", respBody, err)
	}
}

type apiProbeResp struct {
	SpecVersion string    `json:"spec_version"`
	LeaseId     string    `json:"lease_id"`
	At          time.Time `json:"at"`
	Source      string    `json:"source"`
	Up          bool      `json:"up"`
	RttMs       string    `json:"rtt_ms"`
	Inserted    bool      `json:"inserted"`
	SlaStatus   string    `json:"sla_status"`
}

func TestCreateSlaProbeValidationAndErrors(t *testing.T) {
	svc := &fakeSLAService{}
	env := newSLAAPIEnv(t, svc, nil)

	cases := []struct {
		name string
		body string
		code int
	}{
		{"missing key", `{"lease_id":"ls_1","up":false}`, http.StatusBadRequest},
		{"missing lease", `{"up":false}`, http.StatusBadRequest},
		{"bad rtt", `{"lease_id":"ls_1","up":true,"rtt_ms":"abc"}`, http.StatusBadRequest},
		{"negative rtt", `{"lease_id":"ls_1","up":true,"rtt_ms":"-1"}`, http.StatusBadRequest},
		{"invalid json", `{"lease_id":`, http.StatusBadRequest},
		{"unknown field", `{"lease_id":"ls_1","up":false,"extra":1}`, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hdrs := map[string]string{"Idempotency-Key": "ag_sla:probe-val-" + strings.ReplaceAll(tc.name, " ", "-")}
			if tc.name == "missing key" {
				delete(hdrs, "Idempotency-Key")
			}
			code, _, body := env.do(t, http.MethodPost, "/v1/sla/probes", []byte(tc.body), hdrs)
			if code != tc.code {
				t.Fatalf("status = %d, want %d body=%s", code, tc.code, body)
			}
		})
	}

	// Missing lease scope -> 403 FORBIDDEN_SCOPE.
	readOnly := newSLAAPIEnv(t, svc, []string{"read"})
	code, _, body := readOnly.do(t, http.MethodPost, "/v1/sla/probes",
		[]byte(`{"lease_id":"ls_1","up":false}`), map[string]string{"Idempotency-Key": "ag_sla:probe-scope"})
	if code != http.StatusForbidden || !bytes.Contains(body, []byte(`FORBIDDEN_SCOPE`)) {
		t.Fatalf("read-only scope status = %d body=%s", code, body)
	}

	// Service error mapping.
	errCases := []struct {
		name string
		err  error
		code int
		want string
	}{
		{"clock skew", sla.ErrProbeClockSkew, http.StatusBadRequest, "INTERNAL"},
		{"invalid rtt", sla.ErrInvalidRTT, http.StatusBadRequest, "INTERNAL"},
		{"invalid input", sla.ErrInvalidInput, http.StatusBadRequest, "INTERNAL"},
		{"lease not found", sla.ErrLeaseNotFound, http.StatusNotFound, "INTERNAL"},
		{"not probeable", sla.ErrLeaseNotProbeable, http.StatusConflict, "INVALID_STATE_TRANSITION"},
		{"region mismatch", &region.RegionMismatchError{Expected: "cn-gd", Got: "us-east"}, http.StatusUnprocessableEntity, "REGION_MISMATCH"},
		{"contract invalid", sla.ErrContractInvalid, http.StatusInternalServerError, "INTERNAL"},
		{"contract not found", sla.ErrContractNotFound, http.StatusInternalServerError, "INTERNAL"},
	}
	for i, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			svc.fn = func(context.Context, sla.ClientProbeInput) (sla.ProbeRecord, error) {
				return sla.ProbeRecord{}, tc.err
			}
			code, _, body := env.do(t, http.MethodPost, "/v1/sla/probes",
				[]byte(`{"lease_id":"ls_1","up":false}`),
				map[string]string{"Idempotency-Key": "ag_sla:probe-err-" + tc.name + string(rune('a'+i))})
			if code != tc.code {
				t.Fatalf("status = %d, want %d body=%s", code, tc.code, body)
			}
			if !bytes.Contains(body, []byte(`"`+tc.want+`"`)) {
				t.Errorf("body = %s, want code %s", body, tc.want)
			}
			if tc.code == http.StatusInternalServerError && (bytes.Contains(body, []byte("body_hash")) || bytes.Contains(body, []byte("contract"))) {
				t.Errorf("internal error leaked contract detail: %s", body)
			}
		})
	}

	// Nil service -> 500.
	envNil := newSLAAPIEnv(t, nil, nil)
	code, _, _ = envNil.do(t, http.MethodPost, "/v1/sla/probes",
		[]byte(`{"lease_id":"ls_1","up":false}`), map[string]string{"Idempotency-Key": "ag_sla:probe-nil"})
	if code != http.StatusInternalServerError {
		t.Errorf("nil sla service status = %d, want 500", code)
	}

	// Unauthenticated request -> 401 (middleware).
	req := httptest.NewRequest(http.MethodPost, "/v1/sla/probes", strings.NewReader(`{"lease_id":"ls_1","up":false}`))
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("unauthenticated status = %d, want 401", rec.Code)
	}
	_ = errors.Is
	_ = apierr.CodeInternal
}

// TestCreateSlaProbeCannotForgePlatformSource pins the C-5 billing-skip input
// boundary (DESIGN.md §4.3): billing skips hours based on
// sla_samples with source='platform', and those rows are written only by the
// worker's in-region platform probe. The agent route POST /v1/sla/probes must
// never be able to create or influence a platform sample: the request schema
// has no source field (additionalProperties: false, enforced by
// decodeJSON's DisallowUnknownFields), and the service layer records agent
// probes exclusively as source='client'.
func TestCreateSlaProbeCannotForgePlatformSource(t *testing.T) {
	svc := &fakeSLAService{}
	env := newSLAAPIEnv(t, svc, nil)

	// Forging "source" in the body is an unknown field -> 400, and the
	// request never reaches the SLA service (no sample of any source).
	code, _, body := env.do(t, http.MethodPost, "/v1/sla/probes",
		[]byte(`{"lease_id":"ls_1","up":false,"source":"platform"}`),
		map[string]string{"Idempotency-Key": "ag_sla:forge-1"})
	if code != http.StatusBadRequest {
		t.Fatalf("forged source status = %d body=%s, want 400 (unknown field)", code, body)
	}
	if n := len(svc.snapshotCalls()); n != 0 {
		t.Fatalf("forged request reached the SLA service %d times, want 0", n)
	}

	// A legitimate probe is recorded through RecordClientProbe, which can
	// only ever produce a client sample.
	code, _, respBody := env.do(t, http.MethodPost, "/v1/sla/probes",
		[]byte(`{"lease_id":"ls_1","up":false}`),
		map[string]string{"Idempotency-Key": "ag_sla:probe-3"})
	if code != http.StatusCreated {
		t.Fatalf("client probe status = %d body=%s, want 201", code, respBody)
	}
	var resp apiProbeResp
	if err := json.Unmarshal(respBody, &resp); err != nil || resp.Source != "client" {
		t.Fatalf("probe response = %s err=%v, want source %q", respBody, err, "client")
	}
	calls := svc.snapshotCalls()
	if len(calls) != 1 || calls[0].LeaseID != "ls_1" || calls[0].Up {
		t.Fatalf("service input = %+v, want single client probe for ls_1", calls)
	}
}
