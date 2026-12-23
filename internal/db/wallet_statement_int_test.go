package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/wallet"
)

// C2-01: top-ups are recorded in wallet_topups + the append-only ledger in the
// same transaction as the balance credit, idempotent per payment reference,
// and the opening-row trigger covers wallets created outside the app.
func TestInt_WalletTopupRecordsLedgerRowAndOpeningRows(t *testing.T) {
	ctx := context.Background()
	pool := openWalletTxTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 23, 11, 0, 0, 123456789, time.UTC)
	region, userID, walletID, agentID := "cn-ws"+suffix, "u_ws_"+suffix, "w_ws_"+suffix, "ag_ws_"+suffix
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`, region); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, $3, 'CNY', 100, 20)`, walletID, userID, region); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	// The wallet INSERT trigger creates the opening row (balance + held).
	var openKind, openCurrency, openAmount string
	var openSeq int64
	if err := pool.QueryRow(ctx, `SELECT kind, currency, amount::text, ledger_seq FROM wallet_topups
		WHERE wallet_id = $1`, walletID).Scan(&openKind, &openCurrency, &openAmount, &openSeq); err != nil {
		t.Fatalf("opening row: %v", err)
	}
	if openKind != "opening" || openCurrency != "CNY" || !decimalEqual(t, openAmount, "120") || openSeq != 0 {
		t.Fatalf("opening row = kind %q currency %q amount %q ledger_seq %d, want opening/CNY/120/0", openKind, openCurrency, openAmount, openSeq)
	}

	store := NewStore(pool)
	updated, err := store.TopupWallet(ctx, wallet.TopupParams{
		WalletID: walletID, AgentID: agentID, Amount: money.MustParse("50.00", "CNY"),
		Rail: "fake", PaymentRef: "pay_ws_1_" + suffix, At: now,
	})
	if err != nil {
		t.Fatalf("TopupWallet: %v", err)
	}
	if !decimalEqual(t, updated.Balance, "150") || !decimalEqual(t, updated.Held, "20") {
		t.Fatalf("updated wallet = %+v, want balance 150 held 20", updated)
	}

	// wallet_topups row, ledger entry and audit row are present and linked.
	var topupID, topupKind, topupAmount, topupCurrency, rail, payRef string
	var topupSeq int64
	var topupAt time.Time
	if err := pool.QueryRow(ctx, `SELECT id, kind, amount::text, currency, rail, payment_ref, ledger_seq, created_at
		FROM wallet_topups WHERE wallet_id = $1 AND kind = 'topup'`, walletID).
		Scan(&topupID, &topupKind, &topupAmount, &topupCurrency, &rail, &payRef, &topupSeq, &topupAt); err != nil {
		t.Fatalf("topup row: %v", err)
	}
	if !strings.HasPrefix(topupID, "wt_") || topupKind != "topup" || !decimalEqual(t, topupAmount, "50") ||
		topupCurrency != "CNY" || rail != "fake" || payRef != "pay_ws_1_"+suffix || topupSeq != 1 {
		t.Fatalf("topup row = id %q kind %q amount %q cur %q rail %q ref %q seq %d", topupID, topupKind, topupAmount, topupCurrency, rail, payRef, topupSeq)
	}
	var ledKind, ledRef, ledBody string
	var ledSeq int64
	var ledAt time.Time
	if err := pool.QueryRow(ctx, `SELECT seq, kind, ref_id, body::text, created_at FROM ledger_entries
		WHERE region_id = $1 AND seq = $2`, region, topupSeq).
		Scan(&ledSeq, &ledKind, &ledRef, &ledBody, &ledAt); err != nil {
		t.Fatalf("ledger entry: %v", err)
	}
	if ledKind != "wallet.topup" || ledRef != topupID || !ledAt.Equal(topupAt) {
		t.Fatalf("ledger entry = kind %q ref %q at %v (topup at %v), want wallet.topup/%s/same time", ledKind, ledRef, ledAt, topupAt, topupID)
	}
	var body struct {
		WalletID   string `json:"wallet_id"`
		Amount     string `json:"amount"`
		Currency   string `json:"currency"`
		Rail       string `json:"rail"`
		PaymentRef string `json:"payment_ref"`
	}
	if err := json.Unmarshal([]byte(ledBody), &body); err != nil {
		t.Fatalf("decode ledger body: %v (%s)", err, ledBody)
	}
	if body.WalletID != walletID || body.Amount != "50.00" || body.Currency != "CNY" || body.Rail != "fake" || body.PaymentRef != "pay_ws_1_"+suffix {
		t.Fatalf("ledger body = %+v (raw %s)", body, ledBody)
	}
	var auditSeq int64
	var auditWallet string
	if err := pool.QueryRow(ctx, `SELECT COALESCE(ledger_seq, -1), COALESCE(wallet_id, '')
		FROM audit_log WHERE action = 'wallet.topup' AND agent_id = $1`, agentID).
		Scan(&auditSeq, &auditWallet); err != nil {
		t.Fatalf("audit row: %v", err)
	}
	if auditSeq != topupSeq || auditWallet != walletID {
		t.Fatalf("audit ledger_seq=%d wallet_id=%q, want %d/%s", auditSeq, auditWallet, topupSeq, walletID)
	}
	verifyLedgerChain(t, ctx, pool, region)
	// The wallet transaction read model now includes the recorded top-up.
	txs, err := store.ListWalletTransactions(ctx, wallet.ListTransactionsParams{WalletID: walletID, FetchLimit: 10})
	if err != nil {
		t.Fatalf("ListWalletTransactions: %v", err)
	}
	if len(txs) != 1 || txs[0].ID != topupID || txs[0].Kind != "topup" || txs[0].LedgerSeq != topupSeq ||
		!decimalEqual(t, txs[0].Amount, "50") || !txs[0].CreatedAt.Equal(topupAt) {
		t.Fatalf("wallet transactions = %+v, want the topup row", txs)
	}

	// Same payment reference + same amount: idempotent no-op returning the wallet.
	again, err := store.TopupWallet(ctx, wallet.TopupParams{
		WalletID: walletID, AgentID: agentID, Amount: money.MustParse("50.00", "CNY"),
		Rail: "fake", PaymentRef: "pay_ws_1_" + suffix, At: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("idempotent TopupWallet: %v", err)
	}
	if !decimalEqual(t, again.Balance, "150") {
		t.Fatalf("idempotent wallet balance = %q, want 150", again.Balance)
	}
	assertCount(t, ctx, pool, `SELECT count(*) FROM wallet_topups WHERE wallet_id = $1 AND kind = 'topup'`, 1, walletID)
	assertCount(t, ctx, pool, `SELECT count(*) FROM ledger_entries WHERE region_id = $1 AND kind = 'wallet.topup'`, 1, region)
	assertCount(t, ctx, pool, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'wallet.topup'`, 1, agentID)

	// Same payment reference with a different amount is an error, no movement.
	if _, err := store.TopupWallet(ctx, wallet.TopupParams{
		WalletID: walletID, AgentID: agentID, Amount: money.MustParse("51.00", "CNY"),
		Rail: "fake", PaymentRef: "pay_ws_1_" + suffix, At: now,
	}); err == nil {
		t.Fatal("same payment ref with different amount succeeded")
	}
	// Same payment reference on another wallet is an error, no movement there.
	userB, walletB := "u_wsb_"+suffix, "w_wsb_"+suffix
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userB, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, $3, 'CNY', 0, 0)`, walletB, userB, region); err != nil {
		t.Fatal(err)
	}
	if _, err := store.TopupWallet(ctx, wallet.TopupParams{
		WalletID: walletB, AgentID: agentID, Amount: money.MustParse("50.00", "CNY"),
		Rail: "fake", PaymentRef: "pay_ws_1_" + suffix, At: now,
	}); err == nil {
		t.Fatal("same payment ref on another wallet succeeded")
	}
	// New wallet after ledger seq 1 gets its opening row with ledger_seq = max seq.
	var openBSeq int64
	if err := pool.QueryRow(ctx, `SELECT ledger_seq FROM wallet_topups WHERE wallet_id = $1 AND kind = 'opening'`, walletB).Scan(&openBSeq); err != nil || openBSeq != 1 {
		t.Fatalf("new wallet opening ledger_seq = %d err=%v, want 1", openBSeq, err)
	}

	// wallet_topups is append-only even for the owner role.
	for _, q := range []string{
		`UPDATE wallet_topups SET amount = amount WHERE wallet_id = $1`,
		`DELETE FROM wallet_topups WHERE wallet_id = $1`,
		`TRUNCATE wallet_topups`,
	} {
		if _, err := pool.Exec(ctx, q, walletID); err == nil {
			t.Errorf("wallet_topups mutation succeeded: %s", q)
		}
	}
}

func TestInt_WalletTopupSamePaymentParallelCreditsOnce(t *testing.T) {
	ctx := context.Background()
	pool := openWalletTxTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 23, 11, 30, 0, 0, time.UTC)
	region, userID, walletID := "cn-wsp"+suffix, "u_wsp_"+suffix, "w_wsp_"+suffix
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`, region); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, $3, 'CNY', 0, 0)`, walletID, userID, region); err != nil {
		t.Fatal(err)
	}
	store := NewStore(pool)
	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := store.TopupWallet(ctx, wallet.TopupParams{
				WalletID: walletID, AgentID: "ag_same_pay", Amount: money.MustParse("25.00", "CNY"),
				Rail: "fake", PaymentRef: "pay_parallel_same_" + suffix, At: now,
			}); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("parallel same-payment TopupWallet: %v", err)
	}
	var balance string
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, walletID).Scan(&balance); err != nil || !decimalEqual(t, balance, "25") {
		t.Fatalf("balance after parallel same-payment = %q err=%v, want 25", balance, err)
	}
	assertCount(t, ctx, pool, `SELECT count(*) FROM wallet_topups WHERE wallet_id = $1 AND kind = 'topup'`, 1, walletID)
	assertCount(t, ctx, pool, `SELECT count(*) FROM ledger_entries WHERE region_id = $1 AND kind = 'wallet.topup'`, 1, region)
	verifyLedgerChain(t, ctx, pool, region)
}

func TestInt_WalletTopupTenParallelDistinctAddUp(t *testing.T) {
	ctx := context.Background()
	pool := openWalletTxTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	region, userID, walletID := "cn-ws10"+suffix, "u_ws10_"+suffix, "w_ws10_"+suffix
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`, region); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, $3, 'CNY', 0, 0)`, walletID, userID, region); err != nil {
		t.Fatal(err)
	}
	store := NewStore(pool)
	const workers = 10
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := store.TopupWallet(ctx, wallet.TopupParams{
				WalletID: walletID, AgentID: "ag_ten", Amount: money.MustParse("10.00", "CNY"),
				Rail: "fake", PaymentRef: fmt.Sprintf("pay10_%s_%d", suffix, i), At: now,
			}); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("parallel topup: %v", err)
	}
	var balance string
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, walletID).Scan(&balance); err != nil || !decimalEqual(t, balance, "100") {
		t.Fatalf("balance after ten topups = %q err=%v, want 100", balance, err)
	}
	assertCount(t, ctx, pool, `SELECT count(*) FROM wallet_topups WHERE wallet_id = $1 AND kind = 'topup'`, workers, walletID)
	assertCount(t, ctx, pool, `SELECT count(*) FROM ledger_entries WHERE region_id = $1 AND kind = 'wallet.topup'`, workers, region)
	verifyLedgerChain(t, ctx, pool, region)
}

func TestInt_WalletTopupDifferentWalletsSamePaymentRace(t *testing.T) {
	ctx := context.Background()
	pool := openWalletTxTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 23, 13, 0, 0, 0, time.UTC)
	region := "cn-wsr" + suffix
	userA, walletA := "u_wsra_"+suffix, "w_wsra_"+suffix
	userB, walletB := "u_wsrb_"+suffix, "w_wsrb_"+suffix
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, 'CNY', 'Asia/Shanghai', 'CN', true)`, region); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{userA, userB} {
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, u, now); err != nil {
			t.Fatal(err)
		}
	}
	for _, w := range [][2]string{{walletA, userA}, {walletB, userB}} {
		if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
			VALUES ($1, $2, $3, 'CNY', 0, 0)`, w[0], w[1], region); err != nil {
			t.Fatal(err)
		}
	}
	store := NewStore(pool)
	payRef := "pay_race_" + suffix
	start := make(chan struct{})
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i, walletID := range []string{walletA, walletB} {
		wg.Add(1)
		go func(i int, walletID string) {
			defer wg.Done()
			<-start
			_, errs[i] = store.TopupWallet(ctx, wallet.TopupParams{
				WalletID: walletID, AgentID: "ag_race", Amount: money.MustParse("25.00", "CNY"),
				Rail: "fake", PaymentRef: payRef, At: now,
			})
		}(i, walletID)
	}
	close(start)
	wg.Wait()
	var okCount, conflictCount int
	for _, err := range errs {
		switch {
		case err == nil:
			okCount++
		case errors.Is(err, wallet.ErrPaymentConflict):
			conflictCount++
		default:
			t.Errorf("unexpected race error: %v", err)
		}
	}
	if okCount != 1 || conflictCount != 1 {
		t.Fatalf("race outcomes ok=%d conflict=%d (errs=%v), want one winner and one ErrPaymentConflict", okCount, conflictCount, errs)
	}
	assertCount(t, ctx, pool, `SELECT count(*) FROM wallet_topups WHERE region_id = $1 AND kind = 'topup'`, 1, region)
	assertCount(t, ctx, pool, `SELECT count(*) FROM ledger_entries WHERE region_id = $1 AND kind = 'wallet.topup'`, 1, region)
	var total string
	if err := pool.QueryRow(ctx, `SELECT (COALESCE(sum(balance),0) + COALESCE(sum(held),0))::text FROM wallets WHERE region_id = $1`, region).Scan(&total); err != nil || !decimalEqual(t, total, "25") {
		t.Fatalf("total balance across both wallets = %q err=%v, want 25 (credited once)", total, err)
	}
	verifyLedgerChain(t, ctx, pool, region)
}

func TestInt_WalletTopupConflictFromUniqueViolation(t *testing.T) {
	ctx := context.Background()
	pool := openWalletTxTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 23, 12, 30, 0, 0, time.UTC)
	region, u1, w1, u2, w2 := "cn-wsc"+suffix, "u_wsc1_"+suffix, "w_wsc1_"+suffix, "u_wsc2_"+suffix, "w_wsc2_"+suffix
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`, region); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{u1, u2} {
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, u, now); err != nil {
			t.Fatal(err)
		}
	}
	for _, w := range [][2]string{{w1, u1}, {w2, u2}} {
		if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
			VALUES ($1, $2, $3, 'CNY', 0, 0)`, w[0], w[1], region); err != nil {
			t.Fatal(err)
		}
	}
	// Seed a used payment reference directly for w2, then try to credit w1
	// with the same reference: the app-level check finds the existing row.
	if _, err := pool.Exec(ctx, `INSERT INTO wallet_topups (id, wallet_id, region_id, kind, amount, currency, rail, payment_ref, ledger_seq, created_at)
		VALUES ($1, $2, $3, 'topup', 5, 'CNY', 'fake', $4, 1, $5)`,
		"wt_seed_"+suffix, w2, region, "pay_conflict_"+suffix, now); err != nil {
		t.Fatal(err)
	}
	store := NewStore(pool)
	_, err := store.TopupWallet(ctx, wallet.TopupParams{
		WalletID: w1, AgentID: "ag_conflict", Amount: money.MustParse("5.00", "CNY"),
		Rail: "fake", PaymentRef: "pay_conflict_" + suffix, At: now,
	})
	if err == nil {
		t.Fatal("TopupWallet accepted a payment reference already used by another wallet")
	}
	var bal string
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, w1).Scan(&bal); err != nil || !decimalEqual(t, bal, "0") {
		t.Fatalf("w1 balance after conflict = %q err=%v, want 0", bal, err)
	}
	assertCount(t, ctx, pool, `SELECT count(*) FROM ledger_entries WHERE region_id = $1 AND kind = 'wallet.topup'`, 0, region)
}

func decimalEqual(t *testing.T, got, want string) bool {
	t.Helper()
	g, err := money.Parse(got, "CNY")
	if err != nil {
		t.Fatalf("parse decimal %q: %v", got, err)
	}
	w, err := money.Parse(want, "CNY")
	if err != nil {
		t.Fatalf("parse decimal %q: %v", want, err)
	}
	return g.ValueString() == w.ValueString()
}

func assertCount(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string, want int, args ...any) {
	t.Helper()
	var got int
	if err := pool.QueryRow(ctx, query, args...).Scan(&got); err != nil {
		t.Fatalf("count query %q: %v", query, err)
	}
	if got != want {
		t.Fatalf("count query %q = %d, want %d", query, got, want)
	}
}

func verifyLedgerChain(t *testing.T, ctx context.Context, pool *pgxpool.Pool, region string) {
	t.Helper()
	rows, err := pool.Query(ctx, `SELECT seq, kind, ref_id, body::text, prev_hash, hash, created_at
		FROM ledger_entries WHERE region_id = $1 ORDER BY seq`, region)
	if err != nil {
		t.Fatalf("query ledger chain: %v", err)
	}
	defer rows.Close()
	var prev [32]byte
	for rows.Next() {
		var seq int64
		var kind, ref, body string
		var prevHash, hash []byte
		var at time.Time
		if err := rows.Scan(&seq, &kind, &ref, &body, &prevHash, &hash, &at); err != nil {
			t.Fatalf("scan ledger chain: %v", err)
		}
		if !bytes.Equal(prevHash, prev[:]) {
			t.Fatalf("ledger seq %d prev_hash mismatch", seq)
		}
		calc, err := ComputeLedgerHash(prev, seq, kind, ref, json.RawMessage(body), at)
		if err != nil {
			t.Fatalf("ledger seq %d hash: %v", seq, err)
		}
		if !bytes.Equal(hash, calc[:]) {
			t.Fatalf("ledger seq %d hash mismatch", seq)
		}
		prev = calc
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("ledger chain rows: %v", err)
	}
}
