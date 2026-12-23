package db

import (
	"context"
	"database/sql"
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

	"github.com/ql/compute-lease/internal/wallet"
)

func openWalletTxTestPool(t *testing.T) *pgxpool.Pool {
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

func TestInt_WalletTransactionsScopedFilteredAndPaged(t *testing.T) {
	ctx := context.Background()
	pool := openWalletTxTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	base := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled) VALUES
		('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true),
		('us-east', 'USD', 'America/New_York', 'US', true)
		ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed regions: %v", err)
	}
	u1, u2 := "u_wtx_"+suffix, "u_wtx2_"+suffix
	w1, w2 := "w_wtx_"+suffix, "w_wtx2_"+suffix
	ag1, ag2 := "ag_wtx_"+suffix, "ag_wtx2_"+suffix
	l1, l2 := "ls_wtx_"+suffix, "ls_wtx2_"+suffix
	ct1, ctPlan, ct2 := "ct_wtx_"+suffix, "ct_wtxplan_"+suffix, "ct_wtx2_"+suffix
	for _, u := range []string{u1, u2} {
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, u, base); err != nil {
			t.Fatalf("seed user: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 100, 0), ($3, $4, 'cn-gd', 'CNY', 100, 0)`, w1, u1, w2, u2); err != nil {
		t.Fatalf("seed wallets: %v", err)
	}
	for i, ag := range []string{ag1, ag2} {
		w := w1
		if i == 1 {
			w = w2
		}
		if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
			VALUES ($1, $2, 'agent', $3, $4, 'active', $5)`, ag, w, []byte{1}, "ed25519:wtx"+ag, base); err != nil {
			t.Fatalf("seed agent: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end, version)
		VALUES ($1, $2, $3, 'cn-gd', 'active', $4::timestamptz, $4::timestamptz + interval '1 day', 0),
		       ($5, $6, $7, 'cn-gd', 'active', $4::timestamptz, $4::timestamptz + interval '1 day', 0)`,
		l1, w1, ag1, base, l2, w2, ag2); err != nil {
		t.Fatalf("seed leases: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1, NULL, 'flow', $2, $3, 'cn-gd', '{}'::jsonb, $4),
		       ($5, NULL, 'plan', $2, $3, 'cn-gd', '{}'::jsonb, $4),
		       ($6, NULL, 'flow', $7, $8, 'cn-gd', '{}'::jsonb, $4)`,
		ct1, w1, ag1, []byte{0}, ctPlan, ct2, w2, ag2); err != nil {
		t.Fatalf("seed contracts: %v", err)
	}
	// Ledger rows: seq 1 is a hold (lease.signed, excluded), seq 2..7 are
	// money movements, one of them belongs to another wallet.
	led := []struct {
		seq     int64
		kind    string
		ref     string
		created time.Time
	}{
		{1, "lease.signed", l1, base.Add(-2 * time.Hour)},
		{2, "billing.rental_hour", l1, base.Add(-time.Hour)},
		{3, "billing.usage", ct1, base.Add(-50 * time.Minute)},
		{4, "sla.credit", l1, base.Add(-40 * time.Minute)},
		{5, "billing.plan_purchase", ctPlan, base.Add(-30 * time.Minute)},
		{6, "billing.plan_refund", ctPlan, base.Add(-20 * time.Minute)},
		{7, "billing.usage", l2, base.Add(-10 * time.Minute)},
	}
	for _, e := range led {
		if _, err := pool.Exec(ctx, `INSERT INTO ledger_entries
			(region_id, seq, kind, ref_id, body, prev_hash, hash, created_at)
			VALUES ('cn-gd', $1, $2, $3, '{}'::jsonb, $4, $4, $5)`,
			e.seq, e.kind, e.ref, make([]byte, 32), e.created); err != nil {
			t.Fatalf("seed ledger %d: %v", e.seq, err)
		}
	}
	// Charges: w1's lease/flow/plan movements + another wallet's movement +
	// a wrong-currency row that must be filtered out.
	charges := []struct {
		id, kind string
		lease    any
		contract any
		amount   string
		currency string
		seq      int64
	}{
		{"ch_wtx_2", "rental_hour", l1, nil, "10.000000", "CNY", 2},
		{"ch_wtx_3", "usage", nil, ct1, "2.500000", "CNY", 3},
		{"ch_wtx_4", "credit", l1, nil, "1.000000", "CNY", 4},
		{"ch_wtx_5", "plan_purchase", nil, ctPlan, "20.000000", "CNY", 5},
		{"ch_wtx_6", "refund", nil, ctPlan, "5.000000", "CNY", 6},
		{"ch_wtx_7", "usage", l2, nil, "9.000000", "CNY", 7},
		{"ch_wtx_badcur", "usage", l1, nil, "4.000000", "USD", 2},
	}
	for _, c := range charges {
		if _, err := pool.Exec(ctx, `INSERT INTO charges
			(id, lease_id, contract_id, kind, amount, currency, window_start, window_end, ledger_seq)
			VALUES ($1, $2, $3, $4, $5::numeric, $6, $7, $7, $8)`,
			c.id, c.lease, c.contract, c.kind, c.amount, c.currency, base, c.seq); err != nil {
			t.Fatalf("seed charge %s: %v", c.id, err)
		}
	}

	store := NewStore(pool)
	rows, err := store.ListWalletTransactions(ctx, wallet.ListTransactionsParams{
		WalletID: w1, FetchLimit: 10,
	})
	if err != nil {
		t.Fatalf("ListWalletTransactions: %v", err)
	}
	if len(rows) != 5 {
		t.Fatalf("w1 transactions = %d %+v, want 5 (hold and other wallet/currency excluded)", len(rows), rows)
	}
	wantIDs := []string{"ch_wtx_6", "ch_wtx_5", "ch_wtx_4", "ch_wtx_3", "ch_wtx_2"}
	wantKinds := []string{"refund", "plan_purchase", "credit", "usage", "rental_hour"}
	for i, row := range rows {
		if row.ID != wantIDs[i] || row.Kind != wantKinds[i] || row.Currency != "CNY" {
			t.Fatalf("row %d = %+v, want id %s kind %s", i, row, wantIDs[i], wantKinds[i])
		}
	}
	if rows[0].LedgerSeq != 6 || rows[0].Amount != "5.000000" || rows[0].SourceRef != ctPlan ||
		!rows[0].CreatedAt.Equal(base.Add(-20*time.Minute)) {
		t.Fatalf("newest row = %+v", rows[0])
	}

	// Cursor page: limit 2 -> next cursor is (seq, id) of the last returned row.
	page1, err := store.ListWalletTransactions(ctx, wallet.ListTransactionsParams{
		WalletID: w1, BeforeSeq: 0, BeforeID: "", FetchLimit: 3,
	})
	if err != nil || len(page1) != 3 {
		t.Fatalf("store page1 = %+v err=%v", page1, err)
	}
	page2, err := store.ListWalletTransactions(ctx, wallet.ListTransactionsParams{
		WalletID: w1, BeforeSeq: page1[2].LedgerSeq, BeforeID: page1[2].ID, FetchLimit: 3,
	})
	if err != nil || len(page2) != 2 || page2[0].ID != "ch_wtx_3" || page2[1].ID != "ch_wtx_2" {
		t.Fatalf("store page2 = %+v err=%v", page2, err)
	}
	// Half-open time window filters by ledger created_at.
	from, to := base.Add(-45*time.Minute), base.Add(-15*time.Minute)
	window, err := store.ListWalletTransactions(ctx, wallet.ListTransactionsParams{
		WalletID: w1, From: &from, To: &to, FetchLimit: 10,
	})
	if err != nil || len(window) != 3 || window[0].ID != "ch_wtx_6" || window[2].ID != "ch_wtx_4" {
		t.Fatalf("window rows = %+v err=%v", window, err)
	}
	// Unknown wallet returns no rows (never another wallet's rows).
	if rows, err := store.ListWalletTransactions(ctx, wallet.ListTransactionsParams{
		WalletID: "w_missing_" + suffix, FetchLimit: 10,
	}); err != nil || len(rows) != 0 {
		t.Fatalf("missing wallet rows = %+v err=%v", rows, err)
	}
}
