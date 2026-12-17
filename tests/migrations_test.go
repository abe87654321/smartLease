package tests

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

func TestInt_Migrations0001UpDown(t *testing.T) {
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

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping postgres: %v", err)
	}

	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose.SetDialect: %v", err)
	}
	dir := filepath.Join("..", "db", "migrations")

	expectedTables := []string{
		"regions",
		"users",
		"passkeys",
		"wallets",
		"agents",
		"device_requests",
		"access_tokens",
		"refresh_tokens",
		"request_nonces",
		"audit_log",
		"policies",
		"events",
		"idempotency",
	}

	// Migrate to 0002, seed a pre-0003 refresh token with broader access-token
	// scopes, then run 0003 to verify the scope backfill.
	if err := goose.UpToContext(ctx, db, dir, 2); err != nil {
		t.Fatalf("goose up to 2: %v", err)
	}
	mustExec(t, ctx, db, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled) VALUES ('cn-bf', 'CNY', 'Asia/Shanghai', 'CN', true)`)
	mustExec(t, ctx, db, `INSERT INTO users (id, created_at) VALUES ('u_bf', now())`)
	mustExec(t, ctx, db, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES ('w_bf', 'u_bf', 'cn-bf', 'CNY', 0, 0)`)
	mustExec(t, ctx, db, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at) VALUES ('ag_bf', 'w_bf', 'agent', '\x00', 'ed25519:00000000', 'active', now())`)
	mustExec(t, ctx, db, `INSERT INTO access_tokens (token_hash, agent_id, scopes, expires_at) VALUES ('\x0a', 'ag_bf', ARRAY['read','lease'], now() + interval '1 hour')`)
	mustExec(t, ctx, db, `INSERT INTO refresh_tokens (token_hash, agent_id, family_id, expires_at) VALUES ('\x0b', 'ag_bf', 'rf_bf', now() + interval '30 days')`)

	if err := goose.UpContext(ctx, db, dir); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	var backfilled []string
	if err := db.QueryRowContext(ctx, `SELECT scopes FROM refresh_tokens WHERE token_hash = '\x0b'`).Scan(&backfilled); err != nil {
		t.Fatalf("query backfilled refresh scopes: %v", err)
	}
	if len(backfilled) != 2 || backfilled[0] != "read" || backfilled[1] != "lease" {
		t.Fatalf("backfilled refresh scopes = %v, want [read lease]", backfilled)
	}
	for _, table := range expectedTables {
		assertTableExists(t, ctx, db, table, true)
	}

	// Smoke-test the schema constraints that protect money and auth state.
	mustExec(t, ctx, db, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled) VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true)`)
	mustExec(t, ctx, db, `INSERT INTO users (id, created_at) VALUES ('u_1', now())`)
	mustExec(t, ctx, db, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES ('w_1', 'u_1', 'cn-gd', 'CNY', 100, 10)`)
	if _, err := db.ExecContext(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES ('w_2', 'u_1', 'cn-gd', 'CNY', -1, 0)`); err == nil {
		t.Fatal("negative wallet balance was accepted, want CHECK violation")
	}
	mustExec(t, ctx, db, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at) VALUES ('ag_1', 'w_1', 'agent', '\x00', 'ed25519:00000000', 'active', now())`)
	if _, err := db.ExecContext(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at) VALUES ('ag_2', 'w_1', 'agent', '\x00', 'ed25519:00000000', 'bogus', now())`); err == nil {
		t.Fatal("invalid agent status was accepted, want CHECK violation")
	}
	mustExec(t, ctx, db, `INSERT INTO refresh_tokens (token_hash, agent_id, family_id, expires_at) VALUES ('\x01', 'ag_1', 'rf_1', now())`)
	var refreshScopes []string
	if err := db.QueryRowContext(ctx, `SELECT scopes FROM refresh_tokens WHERE token_hash = '\x01'`).Scan(&refreshScopes); err != nil {
		t.Fatalf("query refresh scopes: %v", err)
	}
	if len(refreshScopes) != 1 || refreshScopes[0] != "read" {
		t.Fatalf("refresh scopes default = %v, want [read]", refreshScopes)
	}
	mustExec(t, ctx, db, `INSERT INTO events (wallet_id, agent_id, type, payload, created_at) VALUES ('w_1', 'ag_1', 'agent.frozen', '{"reason":"REFRESH_REUSE"}', now())`)

	if err := goose.DownContext(ctx, db, dir); err != nil {
		t.Fatalf("goose down: %v", err)
	}
	for _, table := range expectedTables {
		assertTableExists(t, ctx, db, table, false)
	}

	// Up/down must be repeatable.
	if err := goose.UpContext(ctx, db, dir); err != nil {
		t.Fatalf("goose up after down: %v", err)
	}
	for _, table := range expectedTables {
		assertTableExists(t, ctx, db, table, true)
	}
	if err := goose.DownContext(ctx, db, dir); err != nil {
		t.Fatalf("second goose down: %v", err)
	}
}

func mustExec(t *testing.T, ctx context.Context, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(ctx, query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func assertTableExists(t *testing.T, ctx context.Context, db *sql.DB, table string, want bool) {
	t.Helper()
	var regclass sql.NullString
	if err := db.QueryRowContext(ctx, `SELECT to_regclass($1)`, "public."+table).Scan(&regclass); err != nil {
		t.Fatalf("to_regclass(%s): %v", table, err)
	}
	if regclass.Valid != want {
		t.Fatalf("table %s exists = %v, want %v", table, regclass.Valid, want)
	}
}
