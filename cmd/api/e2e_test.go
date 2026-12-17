package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/tests/testauth"
)

var csrfInputRe = regexp.MustCompile(`name="_csrf" value="([^"]+)"`)

func TestInt_A007DeviceFlowEndToEnd(t *testing.T) {
	ctx := context.Background()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		pg, err := postgres.Run(ctx, "postgres:16",
			postgres.WithDatabase("compute_lease"),
			postgres.WithUsername("lease"),
			postgres.WithPassword("lease"),
			postgres.BasicWaitStrategies(),
		)
		if err != nil {
			t.Fatalf("start postgres container: %v", err)
		}
		testcontainers.CleanupContainer(t, pg)
		dsn, err = pg.ConnectionString(ctx, "sslmode=disable")
		if err != nil {
			t.Fatalf("postgres connection string: %v", err)
		}
	}

	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer sqlDB.Close()
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.UpContext(ctx, sqlDB, filepath.Join("..", "..", "db", "migrations")); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	defer pool.Close()

	ts := httptest.NewUnstartedServer(nil)
	base := "http://" + ts.Listener.Addr().String()
	handler, err := NewHandler(pool, Config{
		AppBaseURL:    base,
		RPID:          "localhost",
		RPOrigins:     []string{base},
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		SecureCookies: false,
		City:          func(string) string { return "Test City" },
		Logger:        redact.NewLogger(io.Discard, nil),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	ts.Config.Handler = handler
	ts.Start()
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	phone := &http.Client{Jar: jar, Timeout: 10 * time.Second}

	// --- agent starts device flow ---
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentName := `e2e agent <script>alert(1)</script>`
	deviceBody, _ := json.Marshal(map[string]string{
		"agent_name":   agentName,
		"agent_pubkey": base64.RawURLEncoding.EncodeToString(pub),
	})
	resp, err := http.Post(ts.URL+"/v1/oauth/device", "application/json", bytes.NewReader(deviceBody))
	if err != nil {
		t.Fatalf("POST /v1/oauth/device: %v", err)
	}
	var devResp api.DeviceAuthorizationResponse
	if err := json.NewDecoder(resp.Body).Decode(&devResp); err != nil {
		t.Fatalf("decode device response: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || devResp.DeviceCode == "" || devResp.UserCode == "" {
		t.Fatalf("device response status=%d body=%+v", resp.StatusCode, devResp)
	}
	if !strings.HasSuffix(devResp.VerificationUri, "/link") || strings.Contains(devResp.VerificationUri, devResp.UserCode) {
		t.Fatalf("verification_uri = %q", devResp.VerificationUri)
	}

	poll := func() (*http.Response, []byte) {
		t.Helper()
		body := []byte(`{"device_code":"` + devResp.DeviceCode + `"}`)
		nonce := make([]byte, 16)
		_, _ = rand.Read(nonce)
		sig := auth.SignRequest(priv, "ag_pending", http.MethodPost, "/v1/oauth/token", body, "", time.Now().Unix(), base64.RawURLEncoding.EncodeToString(nonce))
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/oauth/token", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-QL-Agent-Sig", sig)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("poll token: %v", err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res, raw
	}
	if res, raw := poll(); res.StatusCode != http.StatusAccepted {
		t.Fatalf("pending poll status=%d body=%s", res.StatusCode, raw)
	}

	// --- phone: enter code, register passkey, approve ---
	res, err := phone.Get(ts.URL + "/link")
	if err != nil {
		t.Fatalf("GET /link: %v", err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /link status=%d", res.StatusCode)
	}
	match := csrfInputRe.FindSubmatch(page)
	if len(match) != 2 {
		t.Fatalf("no csrf token in /link page: %s", page)
	}
	csrf := string(match[1])

	res, err = phone.PostForm(ts.URL+"/link/code", url.Values{"_csrf": {csrf}, "user_code": {devResp.UserCode}})
	if err != nil {
		t.Fatalf("POST /link/code: %v", err)
	}
	page, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("POST /link/code status=%d body=%s", res.StatusCode, page)
	}

	beginReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/link/passkey/register/begin", nil)
	beginReq.Header.Set("X-CSRF-Token", csrf)
	res, err = phone.Do(beginReq)
	if err != nil {
		t.Fatalf("register/begin: %v", err)
	}
	creationJSON, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("register/begin status=%d body=%s", res.StatusCode, creationJSON)
	}
	challenge, userHandle, err := testauth.ParseCreationOptions(creationJSON)
	if err != nil {
		t.Fatalf("ParseCreationOptions: %v", err)
	}
	authenticator, err := testauth.New("localhost", base)
	if err != nil {
		t.Fatal(err)
	}
	regResp, err := authenticator.RegistrationResponse(challenge)
	if err != nil {
		t.Fatal(err)
	}
	finishReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/link/passkey/register/finish", bytes.NewReader(regResp))
	finishReq.Header.Set("Content-Type", "application/json")
	finishReq.Header.Set("X-CSRF-Token", csrf)
	res, err = phone.Do(finishReq)
	if err != nil {
		t.Fatalf("register/finish: %v", err)
	}
	finishBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("register/finish status=%d body=%s", res.StatusCode, finishBody)
	}

	// Seed a wallet for the freshly registered user.
	var userID string
	if err := pool.QueryRow(ctx, `SELECT id FROM users ORDER BY created_at DESC LIMIT 1`).Scan(&userID); err != nil {
		t.Fatalf("select new user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	walletID := "w_e2e_" + userID
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 100, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}

	res, err = phone.Get(ts.URL + "/link/approve")
	if err != nil {
		t.Fatalf("GET /link/approve: %v", err)
	}
	pageBytes, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /link/approve status=%d body=%s", res.StatusCode, pageBytes)
	}
	approvePage := string(pageBytes)
	if strings.Contains(approvePage, "<script>alert(1)</script>") ||
		!strings.Contains(approvePage, "&lt;script&gt;alert(1)&lt;/script&gt;") ||
		!strings.Contains(approvePage, "name chosen by the agent") ||
		!strings.Contains(approvePage, auth.KeyFingerprint(pub)) ||
		!strings.Contains(approvePage, "Only continue if you asked an agent to connect in the last 10 minutes") {
		t.Fatalf("SI-15 approval page check failed:\n%s", approvePage)
	}

	form := url.Values{
		"wallet_id":                   {walletID},
		"scopes":                      {"read", "lease"},
		"spend_per_lease_max":         {"200"},
		"spend_per_month_max":         {"3000.00"},
		"usage_per_lease_per_day_max": {"50"},
		"max_concurrent_leases":       {"2"},
		"renewal_mode":                {"auto"},
		"renew_period_days":           {"1"},
		"max_cost_per_renewal":        {"80"},
	}
	approveBegin, _ := http.NewRequest(http.MethodPost, ts.URL+"/link/approve/begin", strings.NewReader(form.Encode()))
	approveBegin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	approveBegin.Header.Set("X-CSRF-Token", csrf)
	res, err = phone.Do(approveBegin)
	if err != nil {
		t.Fatalf("approve/begin: %v", err)
	}
	assertionJSON, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("approve/begin status=%d body=%s", res.StatusCode, assertionJSON)
	}
	assertChallenge, err := testauth.ParseRequestOptions(assertionJSON)
	if err != nil {
		t.Fatalf("ParseRequestOptions: %v", err)
	}
	assertionResp, err := authenticator.AssertionResponse(assertChallenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	approveFinish, _ := http.NewRequest(http.MethodPost, ts.URL+"/link/approve/finish", bytes.NewReader(assertionResp))
	approveFinish.Header.Set("Content-Type", "application/json")
	approveFinish.Header.Set("X-CSRF-Token", csrf)
	res, err = phone.Do(approveFinish)
	if err != nil {
		t.Fatalf("approve/finish: %v", err)
	}
	approveBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("approve/finish status=%d body=%s", res.StatusCode, approveBody)
	}

	// --- agent polls and receives tokens ---
	res, raw := poll()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("final poll status=%d body=%s", res.StatusCode, raw)
	}
	var tok api.TokenResponse
	if err := json.Unmarshal(raw, &tok); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if !strings.HasPrefix(tok.AccessToken, "qla_") || !strings.HasPrefix(tok.RefreshToken, "qlr_") ||
		tok.AgentId == "" || tok.PolicyVersion != 1 || len(tok.Scopes) != 2 ||
		tok.Caps.SpendPerLeaseMax.Amount != "200.00" || tok.Caps.SpendPerLeaseMax.Currency != "CNY" {
		t.Fatalf("token response = %+v", tok)
	}

	// --- persistence checks ---
	var status, agentID sql.NullString
	if err := pool.QueryRow(ctx, `SELECT status, agent_id FROM device_requests WHERE user_code = $1`, devResp.UserCode).Scan(&status, &agentID); err != nil {
		t.Fatalf("query device request: %v", err)
	}
	if status.String != auth.StatusConsumed || agentID.String != tok.AgentId {
		t.Errorf("device request after flow: status=%q agent_id=%q", status.String, agentID.String)
	}
	var agentCount, policyCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM agents WHERE id = $1`, tok.AgentId).Scan(&agentCount); err != nil || agentCount != 1 {
		t.Errorf("agents count=%d err=%v", agentCount, err)
	}
	var policyBody []byte
	var policyHash []byte
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM policies WHERE agent_id = $1 AND version = 1`, tok.AgentId).Scan(&policyCount); err != nil || policyCount != 1 {
		t.Errorf("policies count=%d err=%v", policyCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT body, body_hash FROM policies WHERE agent_id = $1 AND version = 1`, tok.AgentId).Scan(&policyBody, &policyHash); err != nil {
		t.Fatalf("query policy: %v", err)
	}
	parsedPolicy, err := policy.Parse(policyBody)
	if err != nil {
		t.Fatalf("parse stored policy: %v", err)
	}
	if parsedPolicy.Agent != tok.AgentId || parsedPolicy.Version != 1 || parsedPolicy.Currency != "CNY" ||
		parsedPolicy.Caps.SpendPerLeaseMax != "200.00" || parsedPolicy.Renewal.Mode != "auto" {
		t.Errorf("stored policy = %+v", parsedPolicy)
	}
	_, wantHash, err := policy.CanonicalBody(parsedPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(policyHash) != hex.EncodeToString(wantHash[:]) {
		t.Error("stored policy hash mismatch")
	}
	accessHash := sha256.Sum256([]byte(tok.AccessToken))
	refreshHash := sha256.Sum256([]byte(tok.RefreshToken))
	var tokenCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM access_tokens WHERE agent_id = $1 AND token_hash = $2`, tok.AgentId, accessHash[:]).Scan(&tokenCount); err != nil || tokenCount != 1 {
		t.Errorf("access token row count=%d err=%v", tokenCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE agent_id = $1 AND token_hash = $2`, tok.AgentId, refreshHash[:]).Scan(&tokenCount); err != nil || tokenCount != 1 {
		t.Errorf("refresh token row count=%d err=%v", tokenCount, err)
	}

	// --- A0-08: refresh rotation and reuse detection (SI-8) ---
	doRefresh := func(refreshToken string) (*http.Response, []byte) {
		t.Helper()
		body := []byte(`{"refresh_token":"` + refreshToken + `"}`)
		nonce := make([]byte, 16)
		_, _ = rand.Read(nonce)
		sig := auth.SignRequest(priv, tok.AgentId, http.MethodPost, "/v1/oauth/refresh", body, "", time.Now().Unix(), base64.RawURLEncoding.EncodeToString(nonce))
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/oauth/refresh", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-QL-Agent-Sig", sig)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /v1/oauth/refresh: %v", err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res, raw
	}

	var oldFamily string
	if err := pool.QueryRow(ctx, `SELECT family_id FROM refresh_tokens WHERE token_hash = $1`, refreshHash[:]).Scan(&oldFamily); err != nil {
		t.Fatalf("query refresh family: %v", err)
	}

	res, raw = doRefresh(tok.RefreshToken)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("refresh status=%d body=%s", res.StatusCode, raw)
	}
	var rotated api.TokenResponse
	if err := json.Unmarshal(raw, &rotated); err != nil {
		t.Fatalf("decode refresh response: %v", err)
	}
	if !strings.HasPrefix(rotated.AccessToken, "qla_") || !strings.HasPrefix(rotated.RefreshToken, "qlr_") ||
		rotated.RefreshToken == tok.RefreshToken || rotated.AgentId != tok.AgentId || rotated.PolicyVersion != tok.PolicyVersion {
		t.Fatalf("rotated token response = %+v", rotated)
	}
	var oldUsedAt sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT used_at FROM refresh_tokens WHERE token_hash = $1`, refreshHash[:]).Scan(&oldUsedAt); err != nil || !oldUsedAt.Valid {
		t.Fatalf("old refresh token used_at=%v err=%v", oldUsedAt, err)
	}
	rotatedRefreshHash := sha256.Sum256([]byte(rotated.RefreshToken))
	rotatedAccessHash := sha256.Sum256([]byte(rotated.AccessToken))
	var newFamily string
	var newUsedAt sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT family_id, used_at FROM refresh_tokens WHERE token_hash = $1`, rotatedRefreshHash[:]).Scan(&newFamily, &newUsedAt); err != nil {
		t.Fatalf("query rotated refresh token: %v", err)
	}
	if newFamily != oldFamily || newUsedAt.Valid {
		t.Errorf("rotated refresh family=%q used_at=%v (old family %q)", newFamily, newUsedAt, oldFamily)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM access_tokens WHERE agent_id = $1 AND token_hash = $2`, tok.AgentId, rotatedAccessHash[:]).Scan(&tokenCount); err != nil || tokenCount != 1 {
		t.Errorf("rotated access token row count=%d err=%v", tokenCount, err)
	}

	// --- A0-09: authenticated middleware, nonce replay and frozen-agent rejection ---
	signedGet := func(accessToken string) (*http.Request, string) {
		t.Helper()
		nonce := make([]byte, 16)
		_, _ = rand.Read(nonce)
		sig := auth.SignRequest(priv, tok.AgentId, http.MethodGet, "/v1/wallet", nil, accessToken, time.Now().Unix(), base64.RawURLEncoding.EncodeToString(nonce))
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/wallet", nil)
		req.Header.Set("Authorization", "Bearer "+accessToken)
		req.Header.Set("X-QL-Agent-Sig", sig)
		return req, sig
	}
	walletReq, walletSig := signedGet(tok.AccessToken)
	res, err = http.DefaultClient.Do(walletReq)
	if err != nil {
		t.Fatalf("signed GET /v1/wallet: %v", err)
	}
	walletBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusNotImplemented {
		t.Fatalf("signed GET /v1/wallet status=%d body=%s (want 501 after successful auth)", res.StatusCode, walletBody)
	}
	replayReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/wallet", nil)
	replayReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	replayReq.Header.Set("X-QL-Agent-Sig", walletSig)
	res, err = http.DefaultClient.Do(replayReq)
	if err != nil {
		t.Fatalf("replayed GET /v1/wallet: %v", err)
	}
	replayBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(string(replayBody), "REPLAYED_REQUEST") {
		t.Fatalf("replayed GET status=%d body=%s", res.StatusCode, replayBody)
	}

	// Reusing the old refresh token must freeze the agent and revoke the family.
	res, raw = doRefresh(tok.RefreshToken)
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(raw), "AGENT_FROZEN") {
		t.Fatalf("refresh reuse status=%d body=%s", res.StatusCode, raw)
	}
	var agentStatus, frozenReason sql.NullString
	if err := pool.QueryRow(ctx, `SELECT status, frozen_reason FROM agents WHERE id = $1`, tok.AgentId).Scan(&agentStatus, &frozenReason); err != nil {
		t.Fatalf("query frozen agent: %v", err)
	}
	if agentStatus.String != "frozen" || frozenReason.String != "REFRESH_REUSE" {
		t.Errorf("agent status=%q reason=%q", agentStatus.String, frozenReason.String)
	}
	var unrevoked int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE family_id = $1 AND used_at IS NULL`, oldFamily).Scan(&unrevoked); err != nil || unrevoked != 0 {
		t.Errorf("unrevoked family tokens=%d err=%v", unrevoked, err)
	}
	var eventCount, auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND agent_id = $2 AND type = 'agent.frozen' AND payload->>'reason' = 'REFRESH_REUSE'`, walletID, tok.AgentId).Scan(&eventCount); err != nil || eventCount != 1 {
		t.Errorf("agent.frozen event count=%d err=%v", eventCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'agent.frozen' AND result = 'REFRESH_REUSE'`, tok.AgentId).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Errorf("agent.frozen audit count=%d err=%v", auditCount, err)
	}

	// The frozen agent's access token is rejected by the auth middleware.
	frozenReq, _ := signedGet(tok.AccessToken)
	res, err = http.DefaultClient.Do(frozenReq)
	if err != nil {
		t.Fatalf("frozen GET /v1/wallet: %v", err)
	}
	frozenBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden || !strings.Contains(string(frozenBody), "AGENT_FROZEN") {
		t.Fatalf("frozen GET status=%d body=%s", res.StatusCode, frozenBody)
	}
}
