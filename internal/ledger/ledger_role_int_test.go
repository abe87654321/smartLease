package ledger

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

// TestInt_LedgerAppendUnderRestrictedAppRole pins that the ledger append path
// works for the production application role.
//
// Migration 0018 grants the app group role lease_app only SELECT + INSERT on
// ledger_entries: the table is append-only, so UPDATE/DELETE/TRUNCATE are
// revoked on purpose (the immutability trigger is the second line of defence,
// not the first). Every /v1 write that touches money — lease sign, billing
// capture, renewal, plan purchase — ends in a ledger append, so the append
// path must work with exactly those privileges.
//
// The tail read that computes the next seq and the chained prev_hash must
// therefore not require a privilege the role does not have: a row-locking
// clause (FOR UPDATE / FOR SHARE / ...) on ledger_entries needs UPDATE
// privilege on the table and fails with "permission denied for table
// ledger_entries" for this role. The per-region advisory transaction lock
// (LockLedgerRegion) already serialises appends for a region, so the tail
// read does not need a row lock of its own.
//
// Regression test for the deployed configuration: with the owner/superuser
// role used by the testcontainers default, the old FOR UPDATE tail read
// passed unnoticed and every lease sign failed at runtime with HTTP 500.
func TestInt_LedgerAppendUnderRestrictedAppRole(t *testing.T) {
	ctx := context.Background()
	owner, dsn := ledgerTestEnv(t)
	region := fmt.Sprintf("cn-restricted-%d", time.Now().UnixNano())
	seedLedgerRegion(t, ctx, owner, region)

	// The app role: SELECT + INSERT on the ledger, full DML elsewhere, and
	// NO UPDATE/DELETE/TRUNCATE on ledger_entries (migration 0018).
	appRole := "ledger_app_role_test"
	if _, err := owner.Exec(ctx, fmt.Sprintf(`DROP ROLE IF EXISTS %s`, appRole)); err != nil {
		t.Fatalf("drop stale app role: %v", err)
	}
	if _, err := owner.Exec(ctx, fmt.Sprintf(`CREATE ROLE %s NOLOGIN`, appRole)); err != nil {
		t.Fatalf("create app role: %v", err)
	}
	defer func() {
		_, _ = owner.Exec(ctx, fmt.Sprintf(`DROP OWNED BY %s`, appRole))
		_, _ = owner.Exec(ctx, fmt.Sprintf(`DROP ROLE IF EXISTS %s`, appRole))
	}()
	grant := fmt.Sprintf(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %s`, appRole)
	if _, err := owner.Exec(ctx, grant); err != nil {
		t.Fatalf("grant dml to app role: %v", err)
	}
	if _, err := owner.Exec(ctx, fmt.Sprintf(`GRANT USAGE ON SCHEMA public TO %s`, appRole)); err != nil {
		t.Fatalf("grant schema usage to app role: %v", err)
	}
	// The append-only posture: no UPDATE on the ledger for the app role.
	if _, err := owner.Exec(ctx, fmt.Sprintf(`REVOKE ALL ON TABLE ledger_entries FROM %s`, appRole)); err != nil {
		t.Fatalf("revoke ledger privileges: %v", err)
	}
	if _, err := owner.Exec(ctx, fmt.Sprintf(`GRANT SELECT, INSERT ON TABLE ledger_entries TO %s`, appRole)); err != nil {
		t.Fatalf("grant ledger privileges: %v", err)
	}

	// The append must succeed as the restricted role.
	app := openLedgerTestPoolDSN(t, dsn)
	entry := appendAsRole(t, ctx, app, appRole, AppendInput{
		RegionID:  region,
		Kind:      "lease.signed",
		RefID:     "ls_restricted",
		Body:      json.RawMessage(`{"n":1}`),
		CreatedAt: time.Date(2026, 12, 17, 13, 0, 0, 0, time.UTC),
	})
	if entry.Seq != 1 {
		t.Fatalf("seq = %d, want 1", entry.Seq)
	}

	// A second append chains onto the first (prev_hash + next seq) under the
	// same restricted role.
	entry2 := appendAsRole(t, ctx, app, appRole, AppendInput{
		RegionID:  region,
		Kind:      "lease.signed",
		RefID:     "ls_restricted_2",
		Body:      json.RawMessage(`{"n":2}`),
		CreatedAt: time.Date(2026, 12, 17, 13, 1, 0, 0, time.UTC),
	})
	if entry2.Seq != 2 {
		t.Fatalf("seq = %d, want 2", entry2.Seq)
	}
	if entry2.PrevHash != entry.Hash {
		t.Fatalf("prev_hash = %x, want %x", entry2.PrevHash, entry.Hash)
	}

	// Concurrency under the restricted role: the per-region advisory lock
	// must keep the chain gapless when appends race — the property the old
	// FOR UPDATE clause was never actually providing to this role (it failed
	// before locking anything).
	const racers = 8
	type raceResult struct {
		seq int64
		err error
	}
	resCh := make(chan raceResult, racers)
	for i := 0; i < racers; i++ {
		i := i
		go func() {
			e, err := appendAsRoleErr(ctx, app, appRole, AppendInput{
				RegionID:  region,
				Kind:      "lease.signed",
				RefID:     fmt.Sprintf("ls_race_%d", i),
				Body:      json.RawMessage(fmt.Sprintf(`{"n":%d}`, i)),
				CreatedAt: time.Date(2026, 12, 17, 13, 2, 0, 0, time.UTC),
			})
			resCh <- raceResult{seq: e.Seq, err: err}
		}()
	}
	seen := make(map[int64]bool, racers)
	for i := 0; i < racers; i++ {
		r := <-resCh
		if r.err != nil {
			t.Fatalf("concurrent append as %s: %v", appRole, r.err)
		}
		if r.seq < 3 || r.seq > 10 || seen[r.seq] {
			t.Fatalf("concurrent seqs not gapless in 3..10: got %d (seen %v)", r.seq, seen)
		}
		seen[r.seq] = true
	}
	if err := VerifyRegion(ctx, owner, region, 1, 10); err != nil {
		t.Fatalf("VerifyRegion after concurrent restricted-role appends: %v", err)
	}

	// The role still cannot mutate the ledger.
	tamper, err := app.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire tamper-probe connection: %v", err)
	}
	defer func() {
		_, _ = tamper.Exec(ctx, `RESET ROLE`)
		tamper.Release()
	}()
	if _, err := tamper.Exec(ctx, fmt.Sprintf(`SET ROLE %s`, appRole)); err != nil {
		t.Fatalf("set role for tamper probe: %v", err)
	}
	if _, err := tamper.Exec(ctx, `UPDATE ledger_entries SET ref_id = ref_id WHERE region_id = $1 AND seq = 1`, region); err == nil {
		t.Fatal("restricted role UPDATE on ledger_entries was accepted, want permission denied")
	}
}

// appendAsRole runs one ledger append as the given role, failing the test on
// error (test-goroutine only — use appendAsRoleErr from concurrent racers).
func appendAsRole(t *testing.T, ctx context.Context, pool *pgxpool.Pool, role string, in AppendInput) Entry {
	t.Helper()
	entry, err := appendAsRoleErr(ctx, pool, role, in)
	if err != nil {
		t.Fatalf("Append as %s: %v", role, err)
	}
	return entry
}

// appendAsRoleErr runs one ledger append inside a transaction executed as
// the given role, on a dedicated pooled connection, returning the error
// instead of failing the test.
func appendAsRoleErr(ctx context.Context, pool *pgxpool.Pool, role string, in AppendInput) (Entry, error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return Entry{}, fmt.Errorf("acquire connection: %w", err)
	}
	// SET ROLE is session-scoped: reset it before the connection goes back
	// to the pool so no later test runs as the restricted role by accident.
	defer func() {
		_, _ = conn.Exec(ctx, `RESET ROLE`)
		conn.Release()
	}()
	if _, err := conn.Exec(ctx, fmt.Sprintf(`SET ROLE %s`, role)); err != nil {
		return Entry{}, fmt.Errorf("set role %s: %w", role, err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return Entry{}, fmt.Errorf("begin tx: %w", err)
	}
	entry, err := Append(ctx, tx, in)
	if err != nil {
		_ = tx.Rollback(ctx)
		return Entry{}, fmt.Errorf("append: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Entry{}, fmt.Errorf("commit tx: %w", err)
	}
	return entry, nil
}

// ledgerTestEnv returns a pool with all migrations applied plus the DSN it
// used: TEST_DATABASE_URL when set, otherwise a fresh testcontainers
// Postgres (same image and credentials as openLedgerTestPool). The
// restricted-role setup below only needs a superuser-ish connection that may
// CREATE ROLE, which both options provide.
func ledgerTestEnv(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	ctx := context.Background()
	if dsn := os.Getenv("TEST_DATABASE_URL"); dsn != "" {
		return openLedgerTestPoolDSN(t, dsn), dsn
	}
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
	dsn, err := pg.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("postgres connection string: %v", err)
	}
	return openLedgerTestPoolDSN(t, dsn), dsn
}

// openLedgerTestPoolDSN opens a pool for an explicit DSN, applying the
// migrations first (the role split needs migration 0018 to exist).
func openLedgerTestPoolDSN(t *testing.T, dsn string) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer sqlDB.Close()
	if err := sqlDB.PingContext(ctx); err != nil {
		t.Fatalf("ping postgres: %v", err)
	}
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose.SetDialect: %v", err)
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
