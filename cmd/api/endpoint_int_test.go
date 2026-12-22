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
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/redact"
)

func TestInt_EndpointKeysEndToEndShowOnceRedactedInDB(t *testing.T) {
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

	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	nowFunc := func() time.Time { return now }
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	suffix := time.Now().Format("150405.000000000")
	userID, walletID, agentID := "u_ekint_"+suffix, "w_ekint_"+suffix, "ag_ekint_"+suffix
	leaseID := "ls_EKINT" + strings.ReplaceAll(suffix, ".", "")
	const token = "qla_endpoint_int_access_token"
	tokenHash := sha256.Sum256([]byte(token))
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 1000, 0)`, walletID, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'endpoint int agent', $3, $4, 'active', $5)`,
		agentID, walletID, []byte(pub), auth.KeyFingerprint(pub), now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO access_tokens (token_hash, agent_id, scopes, expires_at)
		VALUES ($1, $2, ARRAY['read','lease'], $3)`, tokenHash[:], agentID, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end, version, created_at, period_days)
		VALUES ($1, $2, $3, 'cn-gd', 'active', $4, $5, 1, $4, 1)`,
		leaseID, walletID, agentID, now, now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	body := `{"workload":{"model":"DeepSeek-V4.1-Flash"}}`
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1, $2, 'lease', $3, $4, 'cn-gd', $5::jsonb, $6)`, "ct_"+suffix, leaseID, walletID, agentID, body, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}

	handler, err := NewHandler(pool, Config{
		AppBaseURL:                 "https://app.ql.example",
		SessionSecret:              []byte("0123456789abcdef0123456789abcdef"),
		Now:                        nowFunc,
		Logger:                     redact.NewLogger(io.Discard, nil),
		DevEphemeralPlatformSigner: true,
		WebhookSecretEncrypter:     testWebhookSecretEncrypter(),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	do := func(method, path string, raw []byte, headers map[string]string) (int, []byte) {
		t.Helper()
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			t.Fatal(err)
		}
		sig := auth.SignRequest(priv, agentID, "app.ql.example", method, path, raw, token, now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
		var rdr io.Reader
		if raw != nil {
			rdr = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(method, path, rdr)
		if raw != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-QL-Agent-Sig", sig)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes()
	}

	createPath := "/v1/leases/" + leaseID + "/endpoint/keys"
	idem := map[string]string{"Idempotency-Key": agentID + ":create-1"}
	reqBody := []byte(`{}`)
	status, bodyRaw := do(http.MethodPost, createPath, reqBody, idem)
	if status != http.StatusCreated {
		t.Fatalf("POST endpoint keys status=%d body=%s", status, bodyRaw)
	}
	var created struct {
		KeyID  string `json:"key_id"`
		APIKey string `json:"api_key"`
		Last4  string `json:"last4"`
	}
	if err := json.Unmarshal(bodyRaw, &created); err != nil {
		t.Fatalf("decode created: %v body=%s", err, bodyRaw)
	}
	if !strings.HasPrefix(created.APIKey, "qlk_cn-gd_") || created.Last4 != created.APIKey[len(created.APIKey)-4:] {
		t.Fatalf("created key = %+v", created)
	}
	var idemBody string
	if err := pool.QueryRow(ctx, `SELECT response_body::text FROM idempotency WHERE agent_id = $1 AND key = $2`, agentID, idem["Idempotency-Key"]).Scan(&idemBody); err != nil {
		t.Fatalf("query idempotency row: %v", err)
	}
	if strings.Contains(idemBody, created.APIKey) || !strings.Contains(idemBody, "[REDACTED]") {
		t.Fatalf("persisted idempotency response_body = %s, want redacted api_key", idemBody)
	}
	var storedHash []byte
	if err := pool.QueryRow(ctx, `SELECT key_hash FROM endpoint_keys WHERE id = $1`, created.KeyID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(created.APIKey))
	if !bytes.Equal(storedHash, sum[:]) {
		t.Fatal("endpoint_keys.key_hash is not the SHA-256 of the plaintext")
	}
	var leaks int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM (
		SELECT row_to_json(e)::text AS t FROM endpoint_keys e WHERE e.id = $2
		UNION ALL SELECT payload::text FROM events WHERE agent_id = $1
		UNION ALL SELECT coalesce(result,'') || ' ' || coalesce(encode(params_digest,'hex'),'') FROM audit_log WHERE agent_id = $1
	) rows WHERE t LIKE '%' || $3 || '%'`, agentID, created.KeyID, created.APIKey).Scan(&leaks); err != nil {
		t.Fatal(err)
	}
	if leaks != 0 {
		t.Fatalf("plaintext endpoint key found in %d DB rows", leaks)
	}

	// Replay with the same idempotency key/body returns the redacted response
	// without creating a second key.
	status, replayRaw := do(http.MethodPost, createPath, reqBody, idem)
	if status != http.StatusCreated {
		t.Fatalf("replay status=%d body=%s", status, replayRaw)
	}
	var replay map[string]any
	if err := json.Unmarshal(replayRaw, &replay); err != nil {
		t.Fatalf("decode replay: %v", err)
	}
	if replay["api_key"] != "[REDACTED]" || strings.Contains(string(replayRaw), created.APIKey) {
		t.Fatalf("replay body = %s, want redacted api_key only", replayRaw)
	}
	var keyCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM endpoint_keys WHERE lease_id = $1`, leaseID).Scan(&keyCount); err != nil || keyCount != 1 {
		t.Fatalf("key rows after replay = %d err=%v, want 1", keyCount, err)
	}

	// GET metadata has no secret; DELETE revokes immediately.
	status, getRaw := do(http.MethodGet, "/v1/leases/"+leaseID+"/endpoint", nil, nil)
	if status != http.StatusOK || strings.Contains(string(getRaw), created.APIKey) || strings.Contains(string(getRaw), "qlk_") ||
		!strings.Contains(string(getRaw), created.KeyID) || !strings.Contains(string(getRaw), `"status":"active"`) {
		t.Fatalf("GET endpoint status=%d body=%s", status, getRaw)
	}
	status, delRaw := do(http.MethodDelete, createPath+"/"+created.KeyID, nil,
		map[string]string{"Idempotency-Key": agentID + ":revoke-1"})
	if status != http.StatusNoContent || len(delRaw) != 0 {
		t.Fatalf("DELETE endpoint key status=%d body=%s", status, delRaw)
	}
	status, getRaw = do(http.MethodGet, "/v1/leases/"+leaseID+"/endpoint", nil, nil)
	if status != http.StatusOK || !strings.Contains(string(getRaw), `"status":"revoked"`) {
		t.Fatalf("GET endpoint after revoke status=%d body=%s", status, getRaw)
	}
	// Idempotency row for the POST still contains no plaintext.
	if err := pool.QueryRow(ctx, `SELECT response_body::text FROM idempotency WHERE agent_id = $1 AND key = $2`, agentID, idem["Idempotency-Key"]).Scan(&idemBody); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(idemBody, created.APIKey) {
		t.Fatal("plaintext key appeared in idempotency row after subsequent requests")
	}
	var hashHex string
	if err := pool.QueryRow(ctx, `SELECT encode(key_hash,'hex') FROM endpoint_keys WHERE id = $1`, created.KeyID).Scan(&hashHex); err != nil {
		t.Fatal(err)
	}
	if hashHex != hex.EncodeToString(sum[:]) {
		t.Fatalf("stored hash hex = %s, want %x", hashHex, sum)
	}
}
