package billing_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/money"
)

func TestInt_ReserveHoldValidationBalanceAndCurrency(t *testing.T) {
	ctx := context.Background()
	pool := openBillingTestPool(t)
	suffix := fmt.Sprintf("bill_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	userID := "u_" + suffix
	walletID := "w_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 100, 0)`, walletID, userID); err != nil {
		t.Fatal(err)
	}
	assertWallet := func(wantBalance, wantHeld string) {
		t.Helper()
		var balance, held string
		if err := pool.QueryRow(ctx, `SELECT balance::text, held::text FROM wallets WHERE id = $1`, walletID).Scan(&balance, &held); err != nil {
			t.Fatalf("query wallet: %v", err)
		}
		if balance != wantBalance || held != wantHeld {
			t.Fatalf("wallet balance=%s held=%s, want %s / %s", balance, held, wantBalance, wantHeld)
		}
	}
	assertNoHolds := func() {
		t.Helper()
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE wallet_id = $1`, walletID).Scan(&count); err != nil || count != 0 {
			t.Fatalf("holds count = %d err=%v, want 0", count, err)
		}
	}
	reserve := func(tx pgx.Tx, amount money.Amount) (billing.Hold, error) {
		return billing.Reserve(ctx, tx, billing.ReserveInput{
			HoldID: "hd_" + suffix, LeaseID: "ls_" + suffix, WalletID: walletID,
			Amount: amount, PeriodStart: now, PeriodEnd: now.Add(24 * time.Hour),
		})
	}

	// Wrong currency rejected before any wallet movement.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reserve(tx, money.MustParse("69.00", "USD")); !errors.Is(err, money.ErrCurrencyMismatch) {
		t.Fatalf("currency mismatch err = %v, want ErrCurrencyMismatch", err)
	}
	_ = tx.Rollback(ctx)
	assertWallet("100.000000", "0.000000")
	assertNoHolds()

	// Insufficient available balance rejected without movement.
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reserve(tx, money.MustParse("150.00", "CNY")); !errors.Is(err, billing.ErrInsufficientBalance) {
		t.Fatalf("insufficient balance err = %v, want ErrInsufficientBalance", err)
	}
	_ = tx.Rollback(ctx)
	assertWallet("100.000000", "0.000000")
	assertNoHolds()

	// Successful reservation moves balance to held and inserts an open hold.
	tx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hold, err := reserve(tx, money.MustParse("69.00", "CNY"))
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	if hold.Status != "open" || hold.Amount.ValueString() != "69.00" {
		t.Fatalf("hold = %+v", hold)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertWallet("31.000000", "69.000000")
	var status, amount, currency string
	if err := pool.QueryRow(ctx, `SELECT status, amount::text, currency FROM holds WHERE id = $1`, hold.ID).Scan(&status, &amount, &currency); err != nil {
		t.Fatalf("query hold: %v", err)
	}
	if status != "open" || amount != "69.000000" || currency != "CNY" {
		t.Fatalf("stored hold = %s %s %s", status, amount, currency)
	}
}

func openBillingTestPool(t *testing.T) *pgxpool.Pool {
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
	if err := goose.UpContext(ctx, db, filepath.Join("..", "..", "db", "migrations")); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}
