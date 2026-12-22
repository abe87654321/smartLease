package endpointkeys_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/endpointkeys"
)

func openEndpointTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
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
	if err := sqlDB.PingContext(ctx); err != nil {
		t.Fatalf("ping postgres: %v", err)
	}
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
	t.Cleanup(pool.Close)
	return pool
}

type endpointLeaseFixture struct {
	agentID  string
	walletID string
	leaseID  string
}

func seedEndpointLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix string, now time.Time, state string) endpointLeaseFixture {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	userID := "u_" + suffix
	walletID := "w_" + suffix
	agentID := "ag_" + suffix
	leaseID := "ls_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 1000, 0)`, walletID, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'endpoint test agent', $3, $4, 'active', $5)`,
		agentID, walletID, []byte{1, 2, 3}, "ed25519:01234567", now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end, version, created_at, period_days)
		VALUES ($1, $2, $3, 'cn-gd', $4, $5, $6, 0, $5, 1)`,
		leaseID, walletID, agentID, state, now, now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	body := `{"contract_id":"ct_` + suffix + `","workload":{"model":"DeepSeek-V4.1-Flash"}}`
	hash := make([]byte, 32)
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1, $2, 'lease', $3, $4, 'cn-gd', $5::jsonb, $6)`, "ct_"+suffix, leaseID, walletID, agentID, body, hash); err != nil {
		t.Fatal(err)
	}
	return endpointLeaseFixture{agentID: agentID, walletID: walletID, leaseID: leaseID}
}

// SI-9 integration: the plaintext endpoint key is returned only in the
// CreateKey result; every database row written by the lifecycle (endpoint_keys,
// events, audit_log) contains only the SHA-256 hash/last4 metadata.
func TestInt_SI09_EndpointKeyPlaintextNeverStored(t *testing.T) {
	ctx := context.Background()
	pool := openEndpointTestPool(t)
	now := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("si09_%d", time.Now().UnixNano())
	f := seedEndpointLease(t, ctx, pool, suffix, now, "active")
	svc, err := endpointkeys.NewService(pool, endpointkeys.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.CreateKey(ctx, endpointkeys.CreateInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	if res.APIKey == "" {
		t.Fatal("CreateKey returned empty plaintext")
	}
	sum := sha256.Sum256([]byte(res.APIKey))
	var hash []byte
	var last4 string
	if err := pool.QueryRow(ctx, `SELECT key_hash, last4 FROM endpoint_keys WHERE id = $1`, res.Key.ID).Scan(&hash, &last4); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hash, sum[:]) || last4 != res.Key.Last4 {
		t.Fatalf("stored key material = hash %x last4 %q, want sha256+last4", hash, last4)
	}
	for _, query := range []string{
		`SELECT count(*) FROM endpoint_keys WHERE row_to_json(endpoint_keys)::text LIKE '%' || $1 || '%'`,
		`SELECT count(*) FROM events WHERE wallet_id = $2 AND payload::text LIKE '%' || $1 || '%'`,
		`SELECT count(*) FROM audit_log WHERE agent_id = $2 AND (coalesce(result,'') LIKE '%' || $1 || '%' OR coalesce(encode(params_digest,'hex'),'') LIKE '%' || $1 || '%')`,
	} {
		var leaks int
		args := []any{res.APIKey}
		switch {
		case strings.Contains(query, "wallet_id = $2"):
			args = append(args, f.walletID)
		case strings.Contains(query, "agent_id = $2"):
			args = append(args, f.agentID)
		}
		if err := pool.QueryRow(ctx, query, args...).Scan(&leaks); err != nil {
			t.Fatalf("scan query: %v", err)
		}
		if leaks != 0 {
			t.Fatalf("plaintext key leaked into DB: %s", query)
		}
	}
}

func TestInt_EndpointKeysCreateListRotateRevoke(t *testing.T) {
	ctx := context.Background()
	pool := openEndpointTestPool(t)
	now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("ek_%d", time.Now().UnixNano())
	f := seedEndpointLease(t, ctx, pool, suffix, now, "active")
	other := seedEndpointLease(t, ctx, pool, suffix+"_other", now, "active")
	svc, err := endpointkeys.NewService(pool, endpointkeys.Config{
		Now:            func() time.Time { return now },
		EndpointDomain: "ep.ql.example",
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	create := func(overlap *time.Duration) endpointkeys.CreateResult {
		t.Helper()
		res, err := svc.CreateKey(ctx, endpointkeys.CreateInput{
			LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID, Overlap: overlap,
		})
		if err != nil {
			t.Fatalf("CreateKey: %v", err)
		}
		return res
	}

	// Create: plaintext returned once, DB stores only the hash + last4.
	first := create(nil)
	if !strings.HasPrefix(first.APIKey, "qlk_cn-gd_") || !strings.HasPrefix(first.Key.ID, "ek_") ||
		first.Key.Last4 != first.APIKey[len(first.APIKey)-4:] || first.Key.Status != "active" ||
		first.Model != "DeepSeek-V4.1-Flash" || first.LeaseStatus != "active" ||
		first.URL != "https://"+strings.ReplaceAll(f.leaseID, "_", "-")+".cn-gd.ep.ql.example" {
		t.Fatalf("first create result = %+v", first)
	}
	if len(first.RotatedKeyIDs) != 0 {
		t.Fatalf("first create rotated keys = %v", first.RotatedKeyIDs)
	}
	sum := sha256.Sum256([]byte(first.APIKey))
	var storedHash []byte
	var storedLast4 string
	if err := pool.QueryRow(ctx, `SELECT key_hash, last4 FROM endpoint_keys WHERE id = $1`, first.Key.ID).
		Scan(&storedHash, &storedLast4); err != nil {
		t.Fatalf("query key row: %v", err)
	}
	if !bytes.Equal(storedHash, sum[:]) || storedLast4 != first.Key.Last4 {
		t.Fatalf("stored hash/last4 mismatch")
	}
	var rowText string
	if err := pool.QueryRow(ctx, `SELECT row_to_json(e)::text FROM endpoint_keys e WHERE id = $1`, first.Key.ID).Scan(&rowText); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rowText, first.APIKey) {
		t.Fatal("endpoint_keys row contains plaintext key")
	}
	var leakCount int
	for _, query := range []string{
		`SELECT count(*) FROM events WHERE payload::text LIKE '%' || $1 || '%'`,
		`SELECT count(*) FROM audit_log WHERE coalesce(result,'') LIKE '%' || $1 || '%' OR encode(coalesce(params_digest, '\x'::bytea), 'hex') LIKE '%' || $1 || '%'`,
	} {
		if err := pool.QueryRow(ctx, query, first.APIKey).Scan(&leakCount); err != nil {
			t.Fatal(err)
		}
		if leakCount != 0 {
			t.Fatalf("plaintext endpoint key leaked into DB row (%s)", query)
		}
	}
	var issuedEvents, issuedAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.issued' AND payload->>'key_id' = $1`, first.Key.ID).Scan(&issuedEvents); err != nil || issuedEvents != 1 {
		t.Fatalf("endpoint.issued events = %d err=%v", issuedEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE payload->>'key_id' = $1 AND payload ? 'api_key'`, first.Key.ID).Scan(&issuedEvents); err != nil || issuedEvents != 0 {
		t.Fatalf("endpoint.issued payload has api_key field: %d err=%v", issuedEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'endpoint.issued'`, f.agentID).Scan(&issuedAudits); err != nil || issuedAudits != 1 {
		t.Fatalf("endpoint.issued audits = %d err=%v", issuedAudits, err)
	}

	// GET metadata never includes the secret and enforces ownership/agent state.
	endpoint, err := svc.GetEndpoint(ctx, endpointkeys.GetInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("GetEndpoint: %v", err)
	}
	if endpoint.URL != first.URL || endpoint.Model != first.Model || endpoint.Status != "active" || len(endpoint.Keys) != 1 ||
		endpoint.Keys[0].ID != first.Key.ID || endpoint.Keys[0].Status != "active" {
		t.Fatalf("GetEndpoint = %+v", endpoint)
	}
	rawEndpoint, _ := json.Marshal(endpoint)
	if bytes.Contains(rawEndpoint, []byte(first.APIKey)) || bytes.Contains(rawEndpoint, []byte("key_hash")) {
		t.Fatalf("endpoint metadata leaked secret/material: %s", rawEndpoint)
	}
	if _, err := svc.GetEndpoint(ctx, endpointkeys.GetInput{LeaseID: f.leaseID, AgentID: other.agentID, WalletID: other.walletID}); !errors.Is(err, endpointkeys.ErrLeaseNotFound) {
		t.Fatalf("foreign GetEndpoint err = %v, want ErrLeaseNotFound", err)
	}
	if _, err := svc.CreateKey(ctx, endpointkeys.CreateInput{LeaseID: f.leaseID, AgentID: other.agentID, WalletID: other.walletID}); !errors.Is(err, endpointkeys.ErrLeaseNotFound) {
		t.Fatalf("foreign CreateKey err = %v, want ErrLeaseNotFound", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE agents SET status = 'frozen' WHERE id = $1`, f.agentID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GetEndpoint(ctx, endpointkeys.GetInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID}); !errors.Is(err, endpointkeys.ErrAgentNotActive) {
		t.Fatalf("frozen GetEndpoint err = %v, want ErrAgentNotActive", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE agents SET status = 'active' WHERE id = $1`, f.agentID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'draft' WHERE id = $1`, f.leaseID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateKey(ctx, endpointkeys.CreateInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID}); !errors.Is(err, endpointkeys.ErrLeaseNotActive) {
		t.Fatalf("draft CreateKey err = %v, want ErrLeaseNotActive", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'active' WHERE id = $1`, f.leaseID); err != nil {
		t.Fatal(err)
	}

	// Rotation: default overlap 1h shortens the old key; old stays valid until then.
	now = now.Add(10 * time.Minute)
	second := create(nil)
	if len(second.RotatedKeyIDs) != 1 || second.RotatedKeyIDs[0] != first.Key.ID || second.Key.ID == first.Key.ID {
		t.Fatalf("rotation result = %+v", second)
	}
	var oldExpires time.Time
	if err := pool.QueryRow(ctx, `SELECT expires_at FROM endpoint_keys WHERE id = $1`, first.Key.ID).Scan(&oldExpires); err != nil {
		t.Fatal(err)
	}
	wantExpiry := now.Add(endpointkeys.DefaultOverlap)
	if !oldExpires.UTC().Equal(wantExpiry) {
		t.Fatalf("old key expires_at = %v, want %v", oldExpires.UTC(), wantExpiry)
	}
	var rotatedEvents, rotatedAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.key_rotated' AND payload->>'key_id' = $1`, second.Key.ID).Scan(&rotatedEvents); err != nil || rotatedEvents != 1 {
		t.Fatalf("endpoint.key_rotated events = %d err=%v", rotatedEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'endpoint.key_rotated'`, f.agentID).Scan(&rotatedAudits); err != nil || rotatedAudits != 1 {
		t.Fatalf("endpoint.key_rotated audits = %d err=%v", rotatedAudits, err)
	}
	endpoint, err = svc.GetEndpoint(ctx, endpointkeys.GetInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatal(err)
	}
	if len(endpoint.Keys) != 2 || endpoint.Keys[0].Status != "active" || endpoint.Keys[1].Status != "active" {
		t.Fatalf("keys during overlap = %+v", endpoint.Keys)
	}
	now = wantExpiry.Add(time.Second)
	endpoint, _ = svc.GetEndpoint(ctx, endpointkeys.GetInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID})
	if endpoint.Keys[0].Status != "expired" || endpoint.Keys[1].Status != "active" {
		t.Fatalf("keys after overlap = %+v", endpoint.Keys)
	}
	var activeHashes int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM endpoint_keys WHERE lease_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $2)`, f.leaseID, now).Scan(&activeHashes); err != nil || activeHashes != 1 {
		t.Fatalf("active hashes after overlap = %d err=%v", activeHashes, err)
	}

	// Overlap 0 expires old keys immediately.
	zero := time.Duration(0)
	third := create(&zero)
	if len(third.RotatedKeyIDs) != 1 || third.RotatedKeyIDs[0] != second.Key.ID {
		t.Fatalf("zero-overlap rotation = %+v", third)
	}
	endpoint, _ = svc.GetEndpoint(ctx, endpointkeys.GetInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID})
	if endpoint.Keys[1].Status != "expired" || endpoint.Keys[2].Status != "active" {
		t.Fatalf("keys after zero-overlap = %+v", endpoint.Keys)
	}

	// Revoke is immediate and idempotent without duplicate events.
	revoked, err := svc.RevokeKey(ctx, endpointkeys.RevokeInput{LeaseID: f.leaseID, KeyID: third.Key.ID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	if revoked.Key.Status != "revoked" || revoked.Key.RevokedAt == nil || revoked.Idempotent {
		t.Fatalf("revoke result = %+v", revoked)
	}
	again, err := svc.RevokeKey(ctx, endpointkeys.RevokeInput{LeaseID: f.leaseID, KeyID: third.Key.ID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil || !again.Idempotent || again.Key.RevokedAt == nil || !again.Key.RevokedAt.Equal(*revoked.Key.RevokedAt) {
		t.Fatalf("idempotent revoke = %+v err=%v", again, err)
	}
	var revokedEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.key_revoked' AND payload->>'key_id' = $1 AND payload->>'reason' = 'revoked'`, third.Key.ID).Scan(&revokedEvents); err != nil || revokedEvents != 1 {
		t.Fatalf("endpoint.key_revoked events = %d err=%v", revokedEvents, err)
	}
	if _, err := svc.RevokeKey(ctx, endpointkeys.RevokeInput{LeaseID: f.leaseID, KeyID: "ek_missing", AgentID: f.agentID, WalletID: f.walletID}); !errors.Is(err, endpointkeys.ErrKeyNotFound) {
		t.Fatalf("unknown key revoke err = %v", err)
	}
	if _, err := svc.RevokeKey(ctx, endpointkeys.RevokeInput{LeaseID: other.leaseID, KeyID: third.Key.ID, AgentID: other.agentID, WalletID: other.walletID}); !errors.Is(err, endpointkeys.ErrKeyNotFound) {
		t.Fatalf("cross-lease key revoke err = %v", err)
	}
	if _, err := svc.RevokeKey(ctx, endpointkeys.RevokeInput{LeaseID: f.leaseID, KeyID: first.Key.ID, AgentID: other.agentID, WalletID: other.walletID}); !errors.Is(err, endpointkeys.ErrLeaseNotFound) {
		t.Fatalf("foreign revoke err = %v", err)
	}

	// Key hashes are unique at the database level.
	var existingHash []byte
	if err := pool.QueryRow(ctx, `SELECT key_hash FROM endpoint_keys WHERE id = $1`, first.Key.ID).Scan(&existingHash); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO endpoint_keys (id, lease_id, key_hash, last4, created_at)
		VALUES ('ek_dup_' || $2, $1, $3, 'dupe', $4)`, f.leaseID, suffix, existingHash, now); err == nil {
		t.Fatal("duplicate endpoint key hash was accepted")
	}

	// Lease end revokes remaining keys automatically and emits endpoint.key_revoked.
	fourth := create(nil)
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'terminated' WHERE id = $1`, f.leaseID); err != nil {
		t.Fatal(err)
	}
	var revokedAt sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM endpoint_keys WHERE id = $1`, fourth.Key.ID).Scan(&revokedAt); err != nil || !revokedAt.Valid {
		t.Fatalf("lease-end key revoked_at = %v valid=%v err=%v", revokedAt, revokedAt.Valid, err)
	}
	var leaseEndEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.key_revoked' AND payload->>'key_id' = $1 AND payload->>'reason' = 'lease_ended'`, fourth.Key.ID).Scan(&leaseEndEvents); err != nil || leaseEndEvents != 1 {
		t.Fatalf("lease-end revoked events = %d err=%v", leaseEndEvents, err)
	}
	var leaseEndAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'endpoint.key_revoked' AND result = $2`, f.agentID, fourth.Key.ID).Scan(&leaseEndAudits); err != nil || leaseEndAudits != 1 {
		t.Fatalf("lease-end revoked audits = %d err=%v", leaseEndAudits, err)
	}
	if _, err := svc.CreateKey(ctx, endpointkeys.CreateInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID}); !errors.Is(err, endpointkeys.ErrLeaseNotActive) {
		t.Fatalf("terminated lease CreateKey err = %v", err)
	}

	// Failed leases also revoke keys via the trigger.
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end, version, created_at, period_days)
		SELECT 'ls_fail_' || $2, wallet_id, agent_id, region_id, 'active', period_start, period_end, version, created_at, period_days
		FROM leases WHERE id = $1`, other.leaseID, suffix); err != nil {
		t.Fatal(err)
	}
	failedLease := "ls_fail_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		SELECT 'ct_fail_' || $2, $1, 'lease', wallet_id, agent_id, region_id, body, body_hash
		FROM contracts WHERE lease_id = $3`, failedLease, suffix, other.leaseID); err != nil {
		t.Fatal(err)
	}
	failedKey, err := svc.CreateKey(ctx, endpointkeys.CreateInput{LeaseID: failedLease, AgentID: other.agentID, WalletID: other.walletID})
	if err != nil {
		t.Fatalf("CreateKey for failed fixture: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'failed' WHERE id = $1`, failedLease); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM endpoint_keys WHERE id = $1`, failedKey.Key.ID).Scan(&revokedAt); err != nil || !revokedAt.Valid {
		t.Fatalf("failed lease key revoked_at valid=%v err=%v", revokedAt.Valid, err)
	}
}

// TestInt_EndpointStatusSuspendedListsKeysUntilRelease (v1.2 C-1): while a
// lease is suspended the endpoint reports status "suspended" and still lists
// its keys — the keys stay provisioned (the node gateway answers 503) until
// the lease is released, at which point the lease-end trigger revokes them.
func TestInt_EndpointStatusSuspendedListsKeysUntilRelease(t *testing.T) {
	ctx := context.Background()
	pool := openEndpointTestPool(t)
	now := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("eksusp_%d", time.Now().UnixNano())
	f := seedEndpointLease(t, ctx, pool, suffix, now, "active")
	svc, err := endpointkeys.NewService(pool, endpointkeys.Config{
		Now:            func() time.Time { return now },
		EndpointDomain: "ep.ql.example",
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	created, err := svc.CreateKey(ctx, endpointkeys.CreateInput{
		LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}

	// Suspend the lease (B0-06 writes the window in the same transition).
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'suspended',
		suspended_at = $2, suspend_release_at = $2::timestamptz + 48 * interval '1 hour', version = version + 1
		WHERE id = $1`, f.leaseID, now); err != nil {
		t.Fatalf("suspend lease: %v", err)
	}
	endpoint, err := svc.GetEndpoint(ctx, endpointkeys.GetInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("GetEndpoint suspended: %v", err)
	}
	if endpoint.Status != "suspended" || len(endpoint.Keys) != 1 || endpoint.Keys[0].Status != "active" {
		t.Fatalf("suspended endpoint = %+v, want status suspended with the key still active", endpoint)
	}
	rawEndpoint, _ := json.Marshal(endpoint)
	if bytes.Contains(rawEndpoint, []byte(created.APIKey)) {
		t.Fatalf("endpoint metadata leaked the plaintext key: %s", rawEndpoint)
	}

	// Release (suspended -> terminated) revokes the key via the lease-end
	// trigger; the endpoint then reports terminated with the key revoked.
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'terminated' WHERE id = $1`, f.leaseID); err != nil {
		t.Fatalf("terminate lease: %v", err)
	}
	var revokedAt sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM endpoint_keys WHERE id = $1`, created.Key.ID).Scan(&revokedAt); err != nil || !revokedAt.Valid {
		t.Fatalf("released key revoked_at valid=%v err=%v, want revoked", revokedAt.Valid, err)
	}
	endpoint, err = svc.GetEndpoint(ctx, endpointkeys.GetInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("GetEndpoint released: %v", err)
	}
	if endpoint.Status != "terminated" || len(endpoint.Keys) != 1 || endpoint.Keys[0].Status != "revoked" {
		t.Fatalf("released endpoint = %+v, want status terminated with the key revoked", endpoint)
	}
}

func TestInt_EndpointKeysExplicitExpiryTerminatingAndExpiredRevoke(t *testing.T) {
	ctx := context.Background()
	pool := openEndpointTestPool(t)
	now := time.Date(2026, 12, 18, 7, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("ekexp_%d", time.Now().UnixNano())
	f := seedEndpointLease(t, ctx, pool, suffix, now, "active")
	svc, err := endpointkeys.NewService(pool, endpointkeys.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	expires := now.Add(30 * time.Minute)
	created, err := svc.CreateKey(ctx, endpointkeys.CreateInput{
		LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID, ExpiresAt: &expires,
	})
	if err != nil {
		t.Fatalf("CreateKey with expiry: %v", err)
	}
	if created.Key.ExpiresAt == nil || !created.Key.ExpiresAt.Equal(expires) || created.Key.Status != "active" {
		t.Fatalf("created expiry = %+v", created.Key)
	}
	var storedExpires time.Time
	if err := pool.QueryRow(ctx, `SELECT expires_at FROM endpoint_keys WHERE id = $1`, created.Key.ID).Scan(&storedExpires); err != nil {
		t.Fatal(err)
	}
	if !storedExpires.UTC().Equal(expires) {
		t.Fatalf("stored expires_at = %v, want %v", storedExpires.UTC(), expires)
	}

	// terminating leases no longer accept new keys (existing keys stay until termination).
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'terminating' WHERE id = $1`, f.leaseID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateKey(ctx, endpointkeys.CreateInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID}); !errors.Is(err, endpointkeys.ErrLeaseNotActive) {
		t.Fatalf("terminating CreateKey err = %v, want ErrLeaseNotActive", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'active' WHERE id = $1`, f.leaseID); err != nil {
		t.Fatal(err)
	}

	// Past expires_at the key is expired and omitted from active node hashes.
	now = expires.Add(time.Millisecond)
	endpoint, err := svc.GetEndpoint(ctx, endpointkeys.GetInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil || len(endpoint.Keys) != 1 || endpoint.Keys[0].Status != "expired" {
		t.Fatalf("expired endpoint = %+v err=%v", endpoint, err)
	}
	var activeHashes int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM endpoint_keys WHERE lease_id = $1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $2)`, f.leaseID, now).Scan(&activeHashes); err != nil || activeHashes != 0 {
		t.Fatalf("active hashes after expiry = %d err=%v", activeHashes, err)
	}

	// An expired key can still be revoked explicitly; the revoke is immediate,
	// single-event and idempotent.
	revoked, err := svc.RevokeKey(ctx, endpointkeys.RevokeInput{LeaseID: f.leaseID, KeyID: created.Key.ID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("RevokeKey expired: %v", err)
	}
	if revoked.Key.Status != "revoked" || revoked.Key.RevokedAt == nil || revoked.Idempotent {
		t.Fatalf("revoke expired result = %+v", revoked)
	}
	again, err := svc.RevokeKey(ctx, endpointkeys.RevokeInput{LeaseID: f.leaseID, KeyID: created.Key.ID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil || !again.Idempotent {
		t.Fatalf("revoke expired replay = %+v err=%v", again, err)
	}
	var events, audits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.key_revoked' AND payload->>'key_id' = $1 AND payload->>'reason' = 'revoked'`, created.Key.ID).Scan(&events); err != nil || events != 1 {
		t.Fatalf("revoked events = %d err=%v", events, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'endpoint.key_revoked' AND result = $2`, f.agentID, created.Key.ID).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("revoked audits = %d err=%v", audits, err)
	}
}

func TestInt_EndpointKeysConcurrentCreateRevokeAndLeaseEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool := openEndpointTestPool(t)
	now := time.Date(2026, 12, 18, 8, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("ekrace_%d", time.Now().UnixNano())
	f := seedEndpointLease(t, ctx, pool, suffix, now, "active")
	svc, err := endpointkeys.NewService(pool, endpointkeys.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := svc.CreateKey(ctx, endpointkeys.CreateInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("seed key: %v", err)
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	start := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 3; j++ {
				res, err := svc.CreateKey(ctx, endpointkeys.CreateInput{LeaseID: f.leaseID, AgentID: f.agentID, WalletID: f.walletID})
				if errors.Is(err, endpointkeys.ErrLeaseNotActive) {
					return
				}
				if err != nil {
					errCh <- fmt.Errorf("create: %w", err)
					return
				}
				if _, err := svc.RevokeKey(ctx, endpointkeys.RevokeInput{LeaseID: f.leaseID, KeyID: res.Key.ID, AgentID: f.agentID, WalletID: f.walletID}); err != nil {
					errCh <- fmt.Errorf("revoke: %w", err)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		time.Sleep(2 * time.Millisecond)
		if _, err := svc.RevokeKey(ctx, endpointkeys.RevokeInput{LeaseID: f.leaseID, KeyID: seed.Key.ID, AgentID: f.agentID, WalletID: f.walletID}); err != nil {
			errCh <- fmt.Errorf("revoke seed: %w", err)
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		time.Sleep(5 * time.Millisecond)
		if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'terminated' WHERE id = $1`, f.leaseID); err != nil {
			errCh <- fmt.Errorf("terminate: %w", err)
		}
	}()
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent endpoint key operation failed: %v", err)
	}
	var totalKeys, revokedKeys, events, audits int
	if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE revoked_at IS NOT NULL) FROM endpoint_keys WHERE lease_id = $1`, f.leaseID).Scan(&totalKeys, &revokedKeys); err != nil {
		t.Fatal(err)
	}
	if totalKeys == 0 || revokedKeys != totalKeys {
		t.Fatalf("keys total=%d revoked=%d; lease-end termination must revoke every key", totalKeys, revokedKeys)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.key_revoked' AND payload->>'lease_id' = $1`, f.leaseID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != totalKeys {
		t.Fatalf("endpoint.key_revoked events = %d, want one per key (%d)", events, totalKeys)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'endpoint.key_revoked' AND result IN (SELECT id FROM endpoint_keys WHERE lease_id = $2)`, f.agentID, f.leaseID).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != totalKeys {
		t.Fatalf("endpoint.key_revoked audits = %d, want one per key (%d)", audits, totalKeys)
	}
}
