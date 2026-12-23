package main

import (
	"bufio"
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
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/butler"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/tests/testauth"
)

var csrfInputRe = regexp.MustCompile(`name="_csrf" value="([^"]+)"`)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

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

	var logBuf lockedBuffer
	ts := httptest.NewUnstartedServer(nil)
	base := "http://" + ts.Listener.Addr().String()
	handler, err := NewHandler(pool, Config{
		AppBaseURL:                 base,
		RPID:                       "localhost",
		RPOrigins:                  []string{base},
		SessionSecret:              []byte("0123456789abcdef0123456789abcdef"),
		SecureCookies:              false,
		City:                       func(string) string { return "Test City" },
		Logger:                     redact.NewLogger(&logBuf, nil),
		DevFakePayments:            true,
		DevEphemeralPlatformSigner: true,
		WebhookSecretEncrypter:     testWebhookSecretEncrypter(),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	ts.Config.Handler = handler
	ts.Start()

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
		sig := auth.SignRequest(priv, "ag_pending", strings.TrimPrefix(base, "http://"), http.MethodPost, "/v1/oauth/token", body, "", time.Now().Unix(), base64.RawURLEncoding.EncodeToString(nonce))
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
		"topup_enabled":               {"on"},
		"topup_if_balance_below":      {"100"},
		"topup_max_topup":             {"500"},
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
		sig := auth.SignRequest(priv, tok.AgentId, strings.TrimPrefix(base, "http://"), http.MethodPost, "/v1/oauth/refresh", body, "", time.Now().Unix(), base64.RawURLEncoding.EncodeToString(nonce))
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

	// A corrupt stored policy must fail rotation without burning the old token.
	var validPolicyBody []byte
	if err := pool.QueryRow(ctx, `SELECT body FROM policies WHERE agent_id = $1 AND version = 1`, tok.AgentId).Scan(&validPolicyBody); err != nil {
		t.Fatalf("query policy body: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE policies SET body = '{"bad":true}'::jsonb WHERE agent_id = $1`, tok.AgentId); err != nil {
		t.Fatalf("corrupt policy: %v", err)
	}
	badRes, badRaw := doRefresh(tok.RefreshToken)
	if badRes.StatusCode != http.StatusInternalServerError {
		t.Fatalf("refresh with corrupt policy status=%d body=%s", badRes.StatusCode, badRaw)
	}
	var usedAfterBad sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT used_at FROM refresh_tokens WHERE token_hash = $1`, refreshHash[:]).Scan(&usedAfterBad); err != nil || usedAfterBad.Valid {
		t.Fatalf("old refresh token burned on policy failure: used_at=%v err=%v", usedAfterBad, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE policies SET body = $2::jsonb WHERE agent_id = $1`, tok.AgentId, string(validPolicyBody)); err != nil {
		t.Fatalf("restore policy: %v", err)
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
		sig := auth.SignRequest(priv, tok.AgentId, strings.TrimPrefix(base, "http://"), http.MethodGet, "/v1/wallet", nil, accessToken, time.Now().Unix(), base64.RawURLEncoding.EncodeToString(nonce))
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
	if res.StatusCode != http.StatusOK {
		t.Fatalf("signed GET /v1/wallet status=%d body=%s", res.StatusCode, walletBody)
	}
	var walletResp api.Wallet
	if err := json.Unmarshal(walletBody, &walletResp); err != nil {
		t.Fatalf("decode wallet: %v body=%s", err, walletBody)
	}
	if walletResp.SpecVersion != api.N11 || walletResp.Id != walletID || walletResp.Region != "cn-gd" ||
		walletResp.Currency != "CNY" || walletResp.Balance.Amount != "100.00" ||
		walletResp.Held.Amount != "0.00" || walletResp.Available.Amount != "100.00" {
		t.Fatalf("wallet response = %+v", walletResp)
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

	// Concurrent duplicate nonce on Postgres: exactly one request reaches the handler.
	_, dupSig := signedGet(tok.AccessToken)
	doDup := func() (int, string, error) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/wallet", nil)
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
		req.Header.Set("X-QL-Agent-Sig", dupSig)
		r, e := http.DefaultClient.Do(req)
		if e != nil {
			return 0, "", e
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		return r.StatusCode, string(b), nil
	}
	type dupResult struct {
		status int
		body   string
		err    error
	}
	dupCh := make(chan dupResult, 2)
	for i := 0; i < 2; i++ {
		go func() {
			status, body, e := doDup()
			dupCh <- dupResult{status: status, body: body, err: e}
		}()
	}
	dupOK, dupReplay := 0, 0
	for i := 0; i < 2; i++ {
		r := <-dupCh
		if r.err != nil {
			t.Fatalf("concurrent duplicate GET: %v", r.err)
		}
		switch {
		case r.status == http.StatusOK:
			dupOK++
		case r.status == http.StatusUnauthorized && strings.Contains(r.body, "REPLAYED_REQUEST"):
			dupReplay++
		default:
			t.Errorf("concurrent duplicate status=%d body=%s", r.status, r.body)
		}
	}
	if dupOK != 1 || dupReplay != 1 {
		t.Errorf("concurrent duplicate results ok=%d replay=%d, want 1/1", dupOK, dupReplay)
	}

	// --- A0-13: signed top-up through the dev-only Fake rail ---
	topupBody := []byte(`{"amount":{"amount":"50.00","currency":"CNY"}}`)
	topupNonce := make([]byte, 16)
	_, _ = rand.Read(topupNonce)
	topupSig := auth.SignRequest(priv, tok.AgentId, strings.TrimPrefix(base, "http://"), http.MethodPost, "/v1/wallet/topup", topupBody, tok.AccessToken, time.Now().Unix(), base64.RawURLEncoding.EncodeToString(topupNonce))
	topupReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/wallet/topup", bytes.NewReader(topupBody))
	topupReq.Header.Set("Content-Type", "application/json")
	topupReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	topupReq.Header.Set("X-QL-Agent-Sig", topupSig)
	topupReq.Header.Set("Idempotency-Key", tok.AgentId+":topup-e2e")
	res, err = http.DefaultClient.Do(topupReq)
	if err != nil {
		t.Fatalf("POST /v1/wallet/topup: %v", err)
	}
	topupRespBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("topup status=%d body=%s", res.StatusCode, topupRespBody)
	}
	var topupWallet api.Wallet
	if err := json.Unmarshal(topupRespBody, &topupWallet); err != nil {
		t.Fatalf("decode topup wallet: %v body=%s", err, topupRespBody)
	}
	if topupWallet.Balance.Amount != "150.00" || topupWallet.Available.Amount != "150.00" || topupWallet.Held.Amount != "0.00" {
		t.Fatalf("topup wallet = %+v", topupWallet)
	}
	var storedBalance string
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, walletID).Scan(&storedBalance); err != nil || storedBalance != "150.000000" {
		t.Errorf("stored wallet balance=%q err=%v, want 150.000000", storedBalance, err)
	}
	var topupAuditCount int
	var topupAuditUser, topupAuditResult string
	if err := pool.QueryRow(ctx, `SELECT count(*),
		COALESCE(max(user_id), ''), COALESCE(max(result), '')
		FROM audit_log WHERE agent_id = $1 AND action = 'wallet.topup'`, tok.AgentId).Scan(&topupAuditCount, &topupAuditUser, &topupAuditResult); err != nil || topupAuditCount != 1 {
		t.Errorf("wallet.topup audit count=%d err=%v", topupAuditCount, err)
	} else if topupAuditUser != userID || !strings.Contains(topupAuditResult, "topup 50.00 CNY via fake:fake_") {
		t.Errorf("wallet.topup audit user=%q result=%q", topupAuditUser, topupAuditResult)
	}

	// The same nonce value is scoped per agent: a second active agent can use it.
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const agent2ID = "ag_e2e_second"
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'second agent', $3, $4, 'active', now())`, agent2ID, walletID, pub2, auth.KeyFingerprint(pub2)); err != nil {
		t.Fatalf("seed second agent: %v", err)
	}
	const token2 = "qla_e2e_second_agent_access_token"
	token2Hash := sha256.Sum256([]byte(token2))
	if _, err := pool.Exec(ctx, `INSERT INTO access_tokens (token_hash, agent_id, scopes, expires_at)
		VALUES ($1, $2, ARRAY['read'], now() + interval '1 hour')`, token2Hash[:], agent2ID); err != nil {
		t.Fatalf("seed second access token: %v", err)
	}
	sharedNonce := make([]byte, 16)
	_, _ = rand.Read(sharedNonce)
	nonceB64 := base64.RawURLEncoding.EncodeToString(sharedNonce)
	agent1Sig := auth.SignRequest(priv, tok.AgentId, strings.TrimPrefix(base, "http://"), http.MethodGet, "/v1/wallet", nil, tok.AccessToken, time.Now().Unix(), nonceB64)
	agent2Sig := auth.SignRequest(priv2, agent2ID, strings.TrimPrefix(base, "http://"), http.MethodGet, "/v1/wallet", nil, token2, time.Now().Unix(), nonceB64)
	for _, pair := range []struct{ token, sig string }{{tok.AccessToken, agent1Sig}, {token2, agent2Sig}} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/wallet", nil)
		req.Header.Set("Authorization", "Bearer "+pair.token)
		req.Header.Set("X-QL-Agent-Sig", pair.sig)
		r, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatalf("per-agent nonce GET: %v", e)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("per-agent nonce status=%d body=%s (want 200)", r.StatusCode, b)
		}
	}

	// Concurrent reuse of the old refresh token: both requests are rejected,
	// the agent is frozen once, the family revoked and exactly one event emitted.
	type reuseResult struct {
		status int
		body   string
		err    error
	}
	reuseCh := make(chan reuseResult, 2)
	for i := 0; i < 2; i++ {
		go func() {
			body := []byte(`{"refresh_token":"` + tok.RefreshToken + `"}`)
			nonce := make([]byte, 16)
			if _, e := rand.Read(nonce); e != nil {
				reuseCh <- reuseResult{err: e}
				return
			}
			sig := auth.SignRequest(priv, tok.AgentId, strings.TrimPrefix(base, "http://"), http.MethodPost, "/v1/oauth/refresh", body, "", time.Now().Unix(), base64.RawURLEncoding.EncodeToString(nonce))
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/oauth/refresh", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-QL-Agent-Sig", sig)
			r, e := http.DefaultClient.Do(req)
			if e != nil {
				reuseCh <- reuseResult{err: e}
				return
			}
			b, _ := io.ReadAll(r.Body)
			r.Body.Close()
			reuseCh <- reuseResult{status: r.StatusCode, body: string(b)}
		}()
	}
	for i := 0; i < 2; i++ {
		r := <-reuseCh
		if r.err != nil {
			t.Fatalf("concurrent refresh reuse: %v", r.err)
		}
		if r.status != http.StatusForbidden || !strings.Contains(r.body, "AGENT_FROZEN") {
			t.Errorf("refresh reuse status=%d body=%s", r.status, r.body)
		}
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

	// --- SI-10: captured logs must not contain token secrets ---
	ts.Close()
	logs := logBuf.String()
	if logBuf.Len() == 0 {
		t.Fatal("no logs captured for SI-10 scan")
	}
	tokenPattern := regexp.MustCompile(`\b(?:qla_|qlr_|qlk_)[A-Za-z0-9_-]{4,}`)
	if match := tokenPattern.FindString(logs); match != "" {
		t.Errorf("SI-10 token leaked in e2e logs: %s", match)
	}
	passkeyPattern := regexp.MustCompile(`(?i)(?:client_data_json|clientDataJSON|attestation_object|attestationObject|authenticator_data|authenticatorData)["'\s:=]+[A-Za-z0-9+/=_-]{8,}`)
	if match := passkeyPattern.FindString(logs); match != "" {
		t.Errorf("SI-10 passkey data leaked in e2e logs: %s", match)
	}
	for _, secret := range []string{
		tok.AccessToken, tok.RefreshToken, rotated.AccessToken, rotated.RefreshToken,
		token2, "-----BEGIN PRIVATE KEY-----",
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("SI-10 raw secret leaked in e2e logs")
		}
	}
}

func TestInt_A010CLIEndToEnd(t *testing.T) {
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
		AppBaseURL:                 base,
		RPID:                       "localhost",
		RPOrigins:                  []string{base},
		SessionSecret:              []byte("0123456789abcdef0123456789abcdef"),
		SecureCookies:              false,
		City:                       func(string) string { return "Test City" },
		Logger:                     redact.NewLogger(io.Discard, nil),
		DevEphemeralPlatformSigner: true,
		WebhookSecretEncrypter:     testWebhookSecretEncrypter(),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	ts.Config.Handler = handler
	ts.Start()
	defer ts.Close()

	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ('u_cli', now())`); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ('w_cli', 'u_cli', 'cn-gd', 'CNY', 100, 0)`); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}

	t.Setenv("BUTLER_KEYCHAIN", "file")
	configHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configHome)

	// --- CLI login: emit prompt, simulated phone approval, receive tokens ---
	pr, pw := io.Pipe()
	loginCtx, cancelLogin := context.WithTimeout(ctx, 20*time.Second)
	defer cancelLogin()
	loginApp := butler.NewApp()
	loginApp.Stdout = pw
	loginApp.Stderr = io.Discard
	loginApp.PollInterval = 20 * time.Millisecond
	loginDone := make(chan int, 1)
	go func() {
		code := loginApp.Run(loginCtx, []string{"--api", base, "auth", "login", "--name", "cli e2e agent"})
		_ = pw.Close()
		loginDone <- code
	}()
	reader := bufio.NewReader(pr)
	firstLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read login prompt: %v", err)
	}
	var prompt struct {
		Status          string `json:"status"`
		AgentName       string `json:"agent_name"`
		KeyFingerprint  string `json:"key_fingerprint"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		QR              string `json:"qr"`
	}
	if err := json.Unmarshal([]byte(firstLine), &prompt); err != nil {
		t.Fatalf("decode login prompt: %v line=%s", err, firstLine)
	}
	if prompt.Status != "pending" || prompt.UserCode == "" || prompt.QR == "" ||
		prompt.AgentName != "cli e2e agent" || !strings.HasSuffix(prompt.VerificationURI, "/link") {
		t.Fatalf("login prompt = %+v", prompt)
	}

	var pubkey []byte
	if err := pool.QueryRow(ctx, `SELECT agent_pubkey FROM device_requests WHERE user_code = $1`, prompt.UserCode).Scan(&pubkey); err != nil {
		t.Fatalf("query device request: %v", err)
	}
	if auth.KeyFingerprint(pubkey) != prompt.KeyFingerprint {
		t.Errorf("prompt fingerprint=%q want %q", prompt.KeyFingerprint, auth.KeyFingerprint(pubkey))
	}
	const cliAgentID = "ag_cli_e2e"
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, 'w_cli', 'cli e2e agent', $2, $3, 'active', now())`,
		cliAgentID, pubkey, auth.KeyFingerprint(pubkey)); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	cliPolicy := policy.Policy{
		Agent: cliAgentID, Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "3000.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "auto", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
		Topup:   &policy.Topup{Enabled: true, IfBalanceBelow: "100.00", MaxTopup: "500.00"},
	}
	policyBody, policyHash, err := policy.CanonicalBody(cliPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ('pol_cli', 1, $1, $2::jsonb, $3, now())`, cliAgentID, string(policyBody), policyHash[:]); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE device_requests SET status = 'approved', agent_id = $1, scopes = ARRAY['read','lease'] WHERE user_code = $2`,
		cliAgentID, prompt.UserCode); err != nil {
		t.Fatalf("approve device request: %v", err)
	}

	secondLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read login result: %v", err)
	}
	var linked struct {
		Status        string   `json:"status"`
		AgentID       string   `json:"agent_id"`
		Scopes        []string `json:"scopes"`
		PolicyVersion int      `json:"policy_version"`
	}
	if err := json.Unmarshal([]byte(secondLine), &linked); err != nil {
		t.Fatalf("decode login result: %v line=%s", err, secondLine)
	}
	if linked.Status != "linked" || linked.AgentID != cliAgentID || len(linked.Scopes) != 2 || linked.PolicyVersion != 1 {
		t.Fatalf("login result = %+v", linked)
	}
	if code := <-loginDone; code != butler.ExitOK {
		t.Fatalf("login exit=%d", code)
	}
	if tokenRe := regexp.MustCompile(`\b(?:qla_|qlr_|qlk_)[A-Za-z0-9_-]{4,}`); tokenRe.MatchString(firstLine + secondLine) {
		t.Errorf("login output leaked token material")
	}

	runCLI := func(args ...string) (int, string, string) {
		t.Helper()
		var out, errOut bytes.Buffer
		app := butler.NewApp()
		app.Stdout = &out
		app.Stderr = &errOut
		code := app.Run(ctx, append([]string{"--api", base}, args...))
		return code, out.String(), errOut.String()
	}

	// --- whoami and agents ---
	code, whoOut, whoErr := runCLI("auth", "whoami")
	if code != butler.ExitOK {
		t.Fatalf("whoami exit=%d stdout=%s stderr=%s", code, whoOut, whoErr)
	}
	var who butler.WhoAmIResult
	if err := json.Unmarshal([]byte(whoOut), &who); err != nil {
		t.Fatalf("decode whoami: %v body=%s", err, whoOut)
	}
	if who.AgentID != cliAgentID || who.WalletID != "w_cli" || who.DisplayName != "cli e2e agent" ||
		who.Status != "active" || len(who.Scopes) != 2 || who.PolicyVersion != 1 {
		t.Fatalf("whoami = %+v", who)
	}
	code, agentsOut, agentsErr := runCLI("auth", "agents")
	if code != butler.ExitOK {
		t.Fatalf("agents exit=%d stdout=%s stderr=%s", code, agentsOut, agentsErr)
	}
	var agents api.AgentsResponse
	if err := json.Unmarshal([]byte(agentsOut), &agents); err != nil {
		t.Fatalf("decode agents: %v", err)
	}
	if len(agents.Agents) != 1 || agents.Agents[0].Id != cliAgentID || agents.Agents[0].Status != api.AgentSummaryStatusActive {
		t.Fatalf("agents = %+v", agents)
	}

	// --- revoke self, then next call returns 401 ---
	code, revokeOut, revokeErr := runCLI("auth", "revoke", cliAgentID)
	if code != butler.ExitOK {
		t.Fatalf("revoke exit=%d stdout=%s stderr=%s", code, revokeOut, revokeErr)
	}
	var agentStatus string
	var revokedAt sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT status, revoked_at FROM agents WHERE id = $1`, cliAgentID).Scan(&agentStatus, &revokedAt); err != nil {
		t.Fatalf("query revoked agent: %v", err)
	}
	if agentStatus != "revoked" || !revokedAt.Valid {
		t.Errorf("agent status=%q revoked_at=%v", agentStatus, revokedAt)
	}
	var unrevoked int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE agent_id = $1 AND used_at IS NULL`, cliAgentID).Scan(&unrevoked); err != nil || unrevoked != 0 {
		t.Errorf("unrevoked refresh tokens=%d err=%v", unrevoked, err)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'agent.revoked'`, cliAgentID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Errorf("agent.revoked audit count=%d err=%v", auditCount, err)
	}

	code, afterOut, afterErr := runCLI("auth", "whoami")
	if code != butler.ExitAPIError {
		t.Fatalf("whoami after revoke exit=%d stdout=%s stderr=%s", code, afterOut, afterErr)
	}
	var apiErr api.ErrorResponse
	if err := json.Unmarshal([]byte(afterOut), &apiErr); err != nil {
		t.Fatalf("decode revoked error: %v body=%s", err, afterOut)
	}
	if apiErr.Error.Code != api.AGENTREVOKED || apiErr.Error.Http != http.StatusUnauthorized {
		t.Fatalf("revoked error = %+v", apiErr.Error)
	}
	if _, err := os.Stat(filepath.Join(configHome, "butler", "credentials.json")); err != nil {
		t.Errorf("expected keychain fallback file: %v", err)
	}
}
