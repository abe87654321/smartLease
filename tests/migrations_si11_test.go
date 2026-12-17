package tests

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

// SI-11: ledger_entries is append-only at the database level. INSERT is
// allowed; UPDATE and DELETE must fail and leave the original row intact.
func TestInt_SI11_LedgerEntriesImmutable(t *testing.T) {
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
	if err := goose.UpContext(ctx, db, filepath.Join("..", "db", "migrations")); err != nil {
		t.Fatalf("goose up: %v", err)
	}

	regionID := "cn-si11"

	prevHash := make([]byte, 32)
	hash := make([]byte, 32)
	hash[0] = 0xaa
	if _, err := db.ExecContext(ctx, `INSERT INTO ledger_entries (region_id, seq, kind, ref_id, body, prev_hash, hash, created_at)
		VALUES ($1, 1, 'lease.signed', 'ls_si11', '{"ok":true}'::jsonb, $2, $3, now())`,
		regionID, prevHash, hash); err != nil {
		t.Fatalf("insert ledger entry: %v", err)
	}

	if _, err := db.ExecContext(ctx, `UPDATE ledger_entries SET kind = 'tampered' WHERE region_id = $1 AND seq = 1`, regionID); err == nil {
		t.Fatal("UPDATE on ledger_entries succeeded, want immutability trigger error")
	} else if !strings.Contains(strings.ToLower(err.Error()), "append-only") {
		t.Fatalf("UPDATE error = %q, want append-only trigger error", err)
	}

	if _, err := db.ExecContext(ctx, `DELETE FROM ledger_entries WHERE region_id = $1 AND seq = 1`, regionID); err == nil {
		t.Fatal("DELETE on ledger_entries succeeded, want immutability trigger error")
	} else if !strings.Contains(strings.ToLower(err.Error()), "append-only") {
		t.Fatalf("DELETE error = %q, want append-only trigger error", err)
	}

	if _, err := db.ExecContext(ctx, `TRUNCATE ledger_entries`); err == nil {
		t.Fatal("TRUNCATE on ledger_entries succeeded, want immutability trigger error")
	} else if !strings.Contains(strings.ToLower(err.Error()), "append-only") {
		t.Fatalf("TRUNCATE error = %q, want append-only trigger error", err)
	}

	var kind string
	if err := db.QueryRowContext(ctx, `SELECT kind FROM ledger_entries WHERE region_id = $1 AND seq = 1`, regionID).Scan(&kind); err != nil {
		t.Fatalf("read ledger entry after rejected mutations: %v", err)
	}
	if kind != "lease.signed" {
		t.Fatalf("ledger entry kind = %q, want lease.signed (row must be unchanged)", kind)
	}
}
