package account_test

import (
	"context"
	"database/sql"
	"errors"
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

	"github.com/ql/compute-lease/internal/account"
)

func openAccountTestPool(t *testing.T) *pgxpool.Pool {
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

type accountFixture struct {
	region, currency, timezone, user, wallet, agent, contract string
}

func seedAccountFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix, currency, timezone string, openingBalance, held string) accountFixture {
	t.Helper()
	region := "cn-acct" + suffix
	if currency == "USD" {
		region = "us-acct" + suffix
	}
	f := accountFixture{
		region: region, currency: currency, timezone: timezone,
		user: "u_acct_" + suffix, wallet: "w_acct_" + suffix,
		agent: "ag_acct_" + suffix, contract: "ct_acct_" + suffix,
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, $2, $3, 'CN', true) ON CONFLICT (id) DO NOTHING`, f.region, currency, timezone); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, f.user, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, $3, $4, $5::numeric, $6::numeric)`, f.wallet, f.user, f.region, currency, openingBalance, held); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'account test', '\x01', $3, 'active', $4)`, f.agent, f.wallet, "ed25519:acct"+suffix, now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1, NULL, 'flow', $2, $3, $4, $5::jsonb, $6)`,
		f.contract, f.wallet, f.agent, f.region, `{"workload":{"model":"DeepSeek-V4.1-Flash"}}`, []byte{0}); err != nil {
		t.Fatalf("seed contract: %v", err)
	}
	return f
}

func insertLedger(t *testing.T, ctx context.Context, pool *pgxpool.Pool, region string, seq int64, kind, ref string, at time.Time) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO ledger_entries
		(region_id, seq, kind, ref_id, body, prev_hash, hash, created_at)
		VALUES ($1, $2, $3, $4, '{}'::jsonb, $5, $5, $6)`,
		region, seq, kind, ref, make([]byte, 32), at); err != nil {
		t.Fatalf("insert ledger %d: %v", seq, err)
	}
}

func insertCharge(t *testing.T, ctx context.Context, pool *pgxpool.Pool, f accountFixture, id, kind, amount string, windowStart time.Time, seq int64) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO charges
		(id, lease_id, contract_id, kind, amount, currency, window_start, window_end, ledger_seq)
		VALUES ($1, NULL, $2, $3, $4::numeric, $5, $6, $6, $7)`,
		id, f.contract, kind, amount, f.currency, windowStart, seq); err != nil {
		t.Fatalf("insert charge %s: %v", id, err)
	}
}

func TestInt_AccountLocalMidnightAndTotalsEqual(t *testing.T) {
	ctx := context.Background()
	pool := openAccountTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	f := seedAccountFixture(t, ctx, pool, suffix, "CNY", "Asia/Shanghai", "1000", "0")
	// seq1: 2026-11-30 23:59:59 Asia/Shanghai (15:59:59Z) = November.
	// seq2: 2026-12-01 00:00:00 Asia/Shanghai (16:00:00Z) = December.
	// seq3: credit in December; seq4: top-up in December.
	insertLedger(t, ctx, pool, f.region, 1, "billing.rental_hour", f.contract, time.Date(2026, 11, 30, 15, 59, 59, 0, time.UTC))
	insertCharge(t, ctx, pool, f, "ch_acct_1", "rental_hour", "10.00", time.Date(2026, 11, 30, 15, 0, 0, 0, time.UTC), 1)
	insertLedger(t, ctx, pool, f.region, 2, "billing.rental_hour", f.contract, time.Date(2026, 11, 30, 16, 0, 0, 0, time.UTC))
	insertCharge(t, ctx, pool, f, "ch_acct_2", "rental_hour", "20.00", time.Date(2026, 11, 30, 16, 0, 0, 0, time.UTC), 2)
	insertLedger(t, ctx, pool, f.region, 3, "sla.credit", f.contract, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	insertCharge(t, ctx, pool, f, "ch_acct_3", "credit", "5.00", time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), 3)
	insertLedger(t, ctx, pool, f.region, 4, "wallet.topup", "wt_acct_1", time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	if _, err := pool.Exec(ctx, `INSERT INTO wallet_topups
		(id, wallet_id, region_id, kind, amount, currency, rail, payment_ref, ledger_seq, created_at)
		VALUES ('wt_acct_1_' || $1, $2, $3, 'topup', 50, $4, 'fake', 'pay_acct', 4, $5)`,
		suffix, f.wallet, f.region, f.currency, time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("insert topup: %v", err)
	}
	// wallet total: 1000 - 10 - 20 + 5 + 50 = 1025.
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = 1025 WHERE id = $1`, f.wallet); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	svc, err := account.NewService(pool, account.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}

	nov, err := svc.Month(ctx, f.user, f.wallet, "2026-11")
	if err != nil {
		t.Fatalf("Month Nov: %v", err)
	}
	if len(nov.Entries) != 1 || nov.Entries[0].ID != "ch_acct_1" || nov.Charges != "10.00" || nov.Credits != "0.00" ||
		nov.Topups != "0.00" || nov.Spent != "10.00" {
		t.Fatalf("November = %+v", nov)
	}
	dec, err := svc.Month(ctx, f.user, f.wallet, "2026-12")
	if err != nil {
		t.Fatalf("Month Dec: %v", err)
	}
	if len(dec.Entries) != 3 ||
		dec.Entries[0].ID != "wt_acct_1_"+suffix || dec.Entries[0].Kind != "topup" ||
		dec.Entries[1].ID != "ch_acct_3" || dec.Entries[1].Kind != "credit" ||
		dec.Entries[2].ID != "ch_acct_2" || dec.Entries[2].Kind != "rental_hour" {
		t.Fatalf("December entries = %+v", dec.Entries)
	}
	if dec.OpeningBalance != "990.00" || dec.ClosingBalance != "1025.00" ||
		dec.Topups != "50.00" || dec.Charges != "20.00" || dec.Credits != "5.00" || dec.Spent != "15.00" {
		t.Fatalf("December totals = %+v", dec)
	}
	if !dec.From.Equal(time.Date(2026, 11, 30, 16, 0, 0, 0, time.UTC)) ||
		!dec.To.Equal(time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)) {
		t.Fatalf("December window = %v..%v", dec.From, dec.To)
	}
	if dec.Entries[0].LedgerRegion != f.region || dec.Entries[0].Currency != "CNY" {
		t.Fatalf("entry scope = %+v", dec.Entries[0])
	}

	// Month, Entries and Statement totals are equal for the same month.
	entries, err := svc.Entries(ctx, f.user, f.wallet, "2026-12")
	if err != nil {
		t.Fatalf("Entries: %v", err)
	}
	stmt, err := svc.Statement(ctx, f.user, f.wallet, "2026-12")
	if err != nil {
		t.Fatalf("Statement: %v", err)
	}
	if entries.Topups != dec.Topups || entries.Charges != dec.Charges || entries.Credits != dec.Credits ||
		stmt.Topups != dec.Topups || stmt.Charges != dec.Charges || stmt.Credits != dec.Credits ||
		stmt.ClosingBalance != dec.ClosingBalance || stmt.OpeningBalance != dec.OpeningBalance {
		t.Fatalf("totals differ: month=%+v entries=%+v statement=%+v", dec, entries, stmt)
	}
	if stmt.Number != f.region+"/2026-12/"+f.wallet {
		t.Fatalf("statement number = %q", stmt.Number)
	}
	// A completed month statement must use the closing balance at the end of
	// that month, not the current wallet total (December activity exists).
	novStmt, err := svc.Statement(ctx, f.user, f.wallet, "2026-11")
	if err != nil {
		t.Fatalf("Statement Nov after later activity: %v", err)
	}
	if novStmt.OpeningBalance != "1000.00" || novStmt.Charges != "10.00" ||
		novStmt.Topups != "0.00" || novStmt.Credits != "0.00" || novStmt.ClosingBalance != "990.00" {
		t.Fatalf("November statement totals = %+v, want opening 1000.00 charge 10.00 closing 990.00", novStmt.Month)
	}
	// Manual wallet tamper is still caught for a completed-month statement.
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = balance + 1 WHERE id = $1`, f.wallet); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Statement(ctx, f.user, f.wallet, "2026-11"); !errors.Is(err, account.ErrBalanceMismatch) {
		t.Fatalf("Statement Nov after manual balance change = %v, want ErrBalanceMismatch", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = balance - 1 WHERE id = $1`, f.wallet); err != nil {
		t.Fatal(err)
	}

	// Entries filter: charges only; topups only; credits only.
	chargesOnly, err := svc.Entries(ctx, f.user, f.wallet, "2026-12", account.WithFilter(account.FilterCharges))
	if err != nil || len(chargesOnly.Entries) != 1 || chargesOnly.Entries[0].ID != "ch_acct_2" {
		t.Fatalf("charges filter = %+v err=%v", chargesOnly.Entries, err)
	}
	topupsOnly, err := svc.Entries(ctx, f.user, f.wallet, "2026-12", account.WithFilter(account.FilterTopups))
	if err != nil || len(topupsOnly.Entries) != 1 || topupsOnly.Entries[0].Kind != "topup" {
		t.Fatalf("topups filter = %+v err=%v", topupsOnly.Entries, err)
	}
	creditsOnly, err := svc.Entries(ctx, f.user, f.wallet, "2026-12", account.WithFilter(account.FilterCredits))
	if err != nil || len(creditsOnly.Entries) != 1 || creditsOnly.Entries[0].Kind != "credit" {
		t.Fatalf("credits filter = %+v err=%v", creditsOnly.Entries, err)
	}
}

func TestInt_AccountUSMonthWithDSTClockChange(t *testing.T) {
	ctx := context.Background()
	pool := openAccountTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	f := seedAccountFixture(t, ctx, pool, suffix, "USD", "America/New_York", "100", "0")
	// March 2026 starts at 05:00Z (EST, -5) and ends at 04:00Z on Apr 1 (EDT, -4).
	insertLedger(t, ctx, pool, f.region, 1, "billing.rental_hour", f.contract, time.Date(2026, 4, 1, 3, 59, 59, 0, time.UTC))
	insertCharge(t, ctx, pool, f, "ch_dst_mar", "rental_hour", "10.00", time.Date(2026, 3, 31, 23, 0, 0, 0, time.UTC), 1)
	insertLedger(t, ctx, pool, f.region, 2, "billing.rental_hour", f.contract, time.Date(2026, 4, 1, 4, 0, 0, 0, time.UTC))
	insertCharge(t, ctx, pool, f, "ch_dst_apr", "rental_hour", "20.00", time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC), 2)
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = 70 WHERE id = $1`, f.wallet); err != nil {
		t.Fatal(err)
	}
	svc, err := account.NewService(pool, account.Config{Now: func() time.Time { return time.Date(2026, 4, 2, 0, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	mar, err := svc.Month(ctx, f.user, f.wallet, "2026-03")
	if err != nil {
		t.Fatalf("Month Mar: %v", err)
	}
	wantFrom := time.Date(2026, 3, 1, 5, 0, 0, 0, time.UTC)
	wantTo := time.Date(2026, 4, 1, 4, 0, 0, 0, time.UTC)
	if !mar.From.Equal(wantFrom) || !mar.To.Equal(wantTo) {
		t.Fatalf("US March window = %v..%v, want %v..%v", mar.From, mar.To, wantFrom, wantTo)
	}
	if len(mar.Entries) != 1 || mar.Entries[0].ID != "ch_dst_mar" {
		t.Fatalf("March entries = %+v, want only the 23:59:59 EDT charge", mar.Entries)
	}
	apr, err := svc.Month(ctx, f.user, f.wallet, "2026-04")
	if err != nil {
		t.Fatalf("Month Apr: %v", err)
	}
	if len(apr.Entries) != 1 || apr.Entries[0].ID != "ch_dst_apr" {
		t.Fatalf("April entries = %+v", apr.Entries)
	}
}

func TestInt_AccountUsageRecordedNextMonthBelongsToLedgerMonthAndTokensMatchMoney(t *testing.T) {
	ctx := context.Background()
	pool := openAccountTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	f := seedAccountFixture(t, ctx, pool, suffix, "CNY", "Asia/Shanghai", "100", "0")
	// window_start is Nov 30, but the ledger records it on Dec 1 -> December.
	insertLedger(t, ctx, pool, f.region, 1, "billing.usage", f.contract, time.Date(2026, 12, 1, 0, 30, 0, 0, time.UTC))
	insertCharge(t, ctx, pool, f, "ch_usage_dec", "usage", "12.50", time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC), 1)
	if _, err := pool.Exec(ctx, `INSERT INTO usage_batches
		(node_id, batch_id, lease_id, contract_id, tokens_in, tokens_out, tokens_cache, window_start, window_end, ingested_at, charge_id)
		VALUES ('nd_acc', $1, NULL, $2, 1000, 250, 200, $3, $3, $4, 'ch_usage_dec')`,
		"suffix_batch_"+suffix, f.contract, time.Date(2026, 11, 30, 23, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 0, 30, 0, 0, time.UTC)); err != nil {
		t.Fatalf("insert usage batch: %v", err)
	}
	// Another batch outside December must not affect December's tokens.
	insertLedger(t, ctx, pool, f.region, 2, "billing.usage", f.contract, time.Date(2026, 11, 30, 14, 0, 0, 0, time.UTC))
	insertCharge(t, ctx, pool, f, "ch_usage_nov", "usage", "1.00", time.Date(2026, 11, 30, 13, 0, 0, 0, time.UTC), 2)
	if _, err := pool.Exec(ctx, `INSERT INTO usage_batches
		(node_id, batch_id, lease_id, contract_id, tokens_in, tokens_out, tokens_cache, window_start, window_end, ingested_at, charge_id)
		VALUES ('nd_acc', $1, NULL, $2, 9999, 9999, 9999, $3, $3, $4, 'ch_usage_nov')`,
		"suffix_batch_nov_"+suffix, f.contract, time.Date(2026, 11, 30, 13, 0, 0, 0, time.UTC), time.Date(2026, 11, 30, 14, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("insert nov usage batch: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = 86.50 WHERE id = $1`, f.wallet); err != nil {
		t.Fatal(err)
	}
	svc, err := account.NewService(pool, account.Config{Now: func() time.Time { return time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	nov, err := svc.Month(ctx, f.user, f.wallet, "2026-11")
	if err != nil {
		t.Fatalf("Month Nov: %v", err)
	}
	if len(nov.Entries) != 1 || nov.Entries[0].ID != "ch_usage_nov" || nov.TokensIn != 9999 || nov.Charges != "1.00" {
		t.Fatalf("November = entries %+v tokens_in %d charges %q", nov.Entries, nov.TokensIn, nov.Charges)
	}
	dec, err := svc.Month(ctx, f.user, f.wallet, "2026-12")
	if err != nil {
		t.Fatalf("Month Dec: %v", err)
	}
	if len(dec.Entries) != 1 || dec.Entries[0].ID != "ch_usage_dec" || dec.TokensIn != 1000 ||
		dec.TokensOut != 250 || dec.TokensCache != 200 || dec.Charges != "12.50" || dec.Spent != "12.50" {
		t.Fatalf("December = entries %+v tokens %d/%d/%d charges %q spent %q", dec.Entries, dec.TokensIn, dec.TokensOut, dec.TokensCache, dec.Charges, dec.Spent)
	}
	if dec.Entries[0].Model != "DeepSeek-V4.1-Flash" {
		t.Fatalf("usage entry model = %q", dec.Entries[0].Model)
	}
}

func TestInt_AccountForeignWalletNotFound(t *testing.T) {
	ctx := context.Background()
	pool := openAccountTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	f := seedAccountFixture(t, ctx, pool, suffix, "CNY", "Asia/Shanghai", "100", "0")
	svc, err := account.NewService(pool, account.Config{Now: func() time.Time { return time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range []func() error{
		func() error { _, err := svc.Month(ctx, "u_other_"+suffix, f.wallet, "2026-12"); return err },
		func() error { _, err := svc.Entries(ctx, "u_other_"+suffix, f.wallet, "2026-12"); return err },
		func() error { _, err := svc.Statement(ctx, "u_other_"+suffix, f.wallet, "2026-12"); return err },
		func() error { _, err := svc.Month(ctx, f.user, "w_missing_"+suffix, "2026-12"); return err },
		func() error { _, err := svc.Month(ctx, f.user, f.wallet, "not-a-month"); return err },
	} {
		if err := call(); !errors.Is(err, account.ErrWalletNotFound) && !errors.Is(err, account.ErrInvalidInput) {
			t.Fatalf("error = %v, want ErrWalletNotFound or ErrInvalidInput", err)
		}
	}
	if _, err := svc.Month(ctx, f.user, f.wallet, "not-a-month"); !errors.Is(err, account.ErrInvalidInput) {
		t.Fatalf("invalid month error = %v, want ErrInvalidInput", err)
	}
}

func TestInt_AccountStatementRefusesWhenWalletBalanceChanged(t *testing.T) {
	ctx := context.Background()
	pool := openAccountTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	f := seedAccountFixture(t, ctx, pool, suffix, "CNY", "Asia/Shanghai", "100", "0")
	insertLedger(t, ctx, pool, f.region, 1, "billing.rental_hour", f.contract, time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC))
	insertCharge(t, ctx, pool, f, "ch_stmt_1", "rental_hour", "10.00", time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC), 1)
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = 90 WHERE id = $1`, f.wallet); err != nil {
		t.Fatal(err)
	}
	svc, err := account.NewService(pool, account.Config{Now: func() time.Time { return time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	// Valid before the manual change (including a completed month with no
	// movements after the opening row).
	if _, err := svc.Statement(ctx, f.user, f.wallet, "2026-12"); err != nil {
		t.Fatalf("Statement before tamper: %v", err)
	}
	if _, err := svc.Statement(ctx, f.user, f.wallet, "2026-11"); err != nil {
		t.Fatalf("Completed-month Statement before tamper: %v", err)
	}
	// Someone edits wallets.balance by hand: balance_now != balance + held.
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = balance + 1 WHERE id = $1`, f.wallet); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Statement(ctx, f.user, f.wallet, "2026-12"); !errors.Is(err, account.ErrBalanceMismatch) {
		t.Fatalf("Statement after manual balance change = %v, want ErrBalanceMismatch", err)
	}
	if _, err := svc.Statement(ctx, f.user, f.wallet, "2026-11"); !errors.Is(err, account.ErrBalanceMismatch) {
		t.Fatalf("Completed-month Statement after manual balance change = %v, want ErrBalanceMismatch", err)
	}
	// Restore balance, then tamper only wallets.held: balance + held no longer
	// equals balance_now, so both current and completed statements refuse.
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = balance - 1 WHERE id = $1`, f.wallet); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Statement(ctx, f.user, f.wallet, "2026-12"); err != nil {
		t.Fatalf("Statement after restoring balance: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE wallets SET held = held + 1 WHERE id = $1`, f.wallet); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Statement(ctx, f.user, f.wallet, "2026-12"); !errors.Is(err, account.ErrBalanceMismatch) {
		t.Fatalf("Statement after held-only change = %v, want ErrBalanceMismatch", err)
	}
	if _, err := svc.Statement(ctx, f.user, f.wallet, "2026-11"); !errors.Is(err, account.ErrBalanceMismatch) {
		t.Fatalf("Completed-month Statement after held-only change = %v, want ErrBalanceMismatch", err)
	}
}
