package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/wallet"
)

// TestInt_WalletTopupStore verifies the Postgres wallet store: row-locked
// concurrent credits without lost updates, in-transaction currency checks,
// and the audit_log write inside the same transaction.
func TestInt_WalletTopupStore(t *testing.T) {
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

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	userID := "u_int_wallet_" + suffix
	walletID := "w_int_wallet_" + suffix
	agentID := "ag_int_wallet_" + suffix
	concAgentID := "ag_int_wallet_conc_" + suffix
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 100, 20)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}

	store := NewStore(pool)
	updated, err := store.TopupWallet(ctx, wallet.TopupParams{
		WalletID: walletID, AgentID: agentID, Amount: money.MustParse("50.00", "CNY"),
		Rail: "fake", PaymentRef: "fake_pay_1", At: now,
	})
	if err != nil {
		t.Fatalf("TopupWallet: %v", err)
	}
	gotBalance, err := money.Parse(updated.Balance, updated.Currency)
	if err != nil || gotBalance.ValueString() != "150.00" {
		t.Errorf("updated balance = %q (%v), want 150.00", updated.Balance, err)
	}
	if updated.Held == "" || updated.RegionID != "cn-gd" {
		t.Errorf("updated wallet = %+v", updated)
	}

	var storedBalance string
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, walletID).Scan(&storedBalance); err != nil {
		t.Fatalf("query wallet balance: %v", err)
	}
	if storedBalance != "150.000000" {
		t.Errorf("stored balance = %q, want 150.000000", storedBalance)
	}
	var auditAgent, auditUser, auditResult string
	if err := pool.QueryRow(ctx, `SELECT agent_id, COALESCE(user_id, ''), COALESCE(result, '')
		FROM audit_log WHERE action = 'wallet.topup' AND agent_id = $1`, agentID).Scan(&auditAgent, &auditUser, &auditResult); err != nil {
		t.Fatalf("query topup audit: %v", err)
	}
	if auditUser != userID || auditResult != "topup 50.00 CNY via fake:fake_pay_1" {
		t.Errorf("audit user=%q result=%q", auditUser, auditResult)
	}

	// Currency mismatch is rejected inside the transaction without updating
	// balance or writing an audit row.
	if _, err := store.TopupWallet(ctx, wallet.TopupParams{
		WalletID: walletID, AgentID: agentID, Amount: money.MustParse("5.00", "USD"),
		Rail: "fake", PaymentRef: "fake_usd", At: now,
	}); !errors.Is(err, money.ErrCurrencyMismatch) {
		t.Errorf("currency mismatch error = %v, want ErrCurrencyMismatch", err)
	}
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, walletID).Scan(&storedBalance); err != nil || storedBalance != "150.000000" {
		t.Errorf("balance after mismatch = %q err=%v, want 150.000000", storedBalance, err)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'wallet.topup' AND agent_id = $1`, agentID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Errorf("audit count after mismatch = %d err=%v, want 1", auditCount, err)
	}

	// Concurrent top-ups on one wallet must serialize under FOR UPDATE with no
	// lost updates.
	const workers = 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := store.TopupWallet(ctx, wallet.TopupParams{
				WalletID: walletID, AgentID: concAgentID, Amount: money.MustParse("10.00", "CNY"),
				Rail: "fake", PaymentRef: fmt.Sprintf("fake_conc_%d", i), At: now,
			})
			if err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("concurrent TopupWallet: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, walletID).Scan(&storedBalance); err != nil || storedBalance != "250.000000" {
		t.Errorf("balance after concurrent topups = %q err=%v, want 250.000000", storedBalance, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'wallet.topup' AND agent_id = $1`, concAgentID).Scan(&auditCount); err != nil || auditCount != workers {
		t.Errorf("concurrent audit count = %d err=%v, want %d", auditCount, err, workers)
	}
}
