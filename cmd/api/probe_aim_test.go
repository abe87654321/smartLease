package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/tokenflow"
)

func newProbeAimTestEnv(t *testing.T, probeIDs map[string]struct{}) (*tokenFlowTestEnv, *fakeTokenflowService) {
	t.Helper()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeAuthStore()
	const token = "qla_probe_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_probe_listed", WalletID: "w_probe",
		Scopes: []string{"read", "lease"}, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	svc := &fakeTokenflowService{getErr: tokenflow.ErrContractNotFound}
	cfg := Config{
		AppBaseURL:        "https://app.ql.example",
		SessionSecret:     []byte("0123456789abcdef0123456789abcdef"),
		Now:               func() time.Time { return now },
		Logger:            redact.NewLogger(io.Discard, nil),
		PerfProbeAgentIDs: probeIDs,
	}
	cfg.tokenService = svc
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, cfg)
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &tokenFlowTestEnv{handler: h, svc: svc, priv: priv, token: token, agent: "ag_probe_listed", now: now}, svc
}

func TestCreateTokenSessionDeploymentAimGate(t *testing.T) {
	env, svc := newProbeAimTestEnv(t, map[string]struct{}{"ag_probe_listed": {}})
	raw, _ := json.Marshal(map[string]any{
		"pool_key":      "qlk_cn-gd_aim",
		"deployment_id": "pd_target",
	})
	// A non-probe agent (principal is ag_probe_listed, but only ag_other is
	// listed in this env) gets 403 before any service lookup.
	nonProbeEnv, nonProbeSvc := newProbeAimTestEnv(t, map[string]struct{}{"ag_other": {}})
	status, body := nonProbeEnv.do(t, http.MethodPost, "/v1/token/sessions", raw,
		map[string]string{"Idempotency-Key": "ag_probe_listed:aim-denied"})
	if status != http.StatusForbidden || decodeAPIErrorCode(t, body) != apierr.CodeForbiddenScope {
		t.Fatalf("non-probe aim status=%d body=%s, want 403 FORBIDDEN_SCOPE", status, body)
	}
	if len(nonProbeSvc.sessionInputs) != 0 {
		t.Fatalf("non-probe aim reached the service: %+v", nonProbeSvc.sessionInputs)
	}

	// The listed probe agent reaches the service with the trimmed target.
	status, body = env.do(t, http.MethodPost, "/v1/token/sessions", raw,
		map[string]string{"Idempotency-Key": "ag_probe_listed:aim-ok"})
	if status != http.StatusCreated {
		t.Fatalf("probe aim status=%d body=%s, want 201", status, body)
	}
	if len(svc.sessionInputs) != 1 || svc.sessionInputs[0].DeploymentID != "pd_target" {
		t.Fatalf("session inputs = %+v", svc.sessionInputs)
	}

	// A whitespace-only target for a listed probe agent is un-aimed.
	blank, _ := json.Marshal(map[string]any{"pool_key": "qlk_cn-gd_aim", "deployment_id": "   "})
	status, body = env.do(t, http.MethodPost, "/v1/token/sessions", blank,
		map[string]string{"Idempotency-Key": "ag_probe_listed:aim-blank"})
	if status != http.StatusCreated {
		t.Fatalf("blank aim status=%d body=%s, want 201", status, body)
	}
	if len(svc.sessionInputs) != 2 || svc.sessionInputs[1].DeploymentID != "" {
		t.Fatalf("blank aim session inputs = %+v", svc.sessionInputs)
	}
}

func TestConfigFromEnvPerfProbeAgentIDs(t *testing.T) {
	t.Setenv("SESSION_SECRET", "0123456789abcdef0123456789abcdef")
	t.Setenv("PERF_PROBE_AGENT_IDS", " ag_1, ag_2 ,,ag_3 ")
	cfg, err := configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv: %v", err)
	}
	for _, id := range []string{"ag_1", "ag_2", "ag_3"} {
		if _, ok := cfg.PerfProbeAgentIDs[id]; !ok {
			t.Fatalf("PERF_PROBE_AGENT_IDS missing %q: %+v", id, cfg.PerfProbeAgentIDs)
		}
	}
	if len(cfg.PerfProbeAgentIDs) != 3 {
		t.Fatalf("PERF_PROBE_AGENT_IDS = %+v", cfg.PerfProbeAgentIDs)
	}
	t.Setenv("PERF_PROBE_AGENT_IDS", "")
	cfg, err = configFromEnv()
	if err != nil {
		t.Fatalf("configFromEnv empty: %v", err)
	}
	if len(cfg.PerfProbeAgentIDs) != 0 {
		t.Fatalf("empty PERF_PROBE_AGENT_IDS = %+v", cfg.PerfProbeAgentIDs)
	}
}
