package caps_test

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

	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/region"
)

func TestInt_SI02_ConcurrentCapsCheckAndHoldWrite(t *testing.T) {
	ctx := context.Background()
	pool := openCapsTestPool(t)
	suffix := time.Now().UnixNano()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	userID := fmt.Sprintf("u_caps_%d", suffix)
	walletID := fmt.Sprintf("w_caps_%d", suffix)
	agentID := fmt.Sprintf("ag_caps_%d", suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 1000, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'caps agent', $3, 'ed25519:00000003', 'active', $4)`, agentID, walletID, []byte{3}, now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	pol := policy.Policy{
		Agent: agentID, Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "200.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 100,
		},
		Renewal: policy.Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
	}
	seedCapsPolicy(t, ctx, pool, fmt.Sprintf("pol_caps_%d", suffix), agentID, pol, now)
	holdAmount, err := money.Parse("69.00", "CNY")
	if err != nil {
		t.Fatal(err)
	}
	const workers = 50
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	successCh := make(chan string, workers)
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			tx, err := pool.Begin(ctx)
			if err != nil {
				errCh <- fmt.Errorf("begin %d: %w", i, err)
				return
			}
			defer func() { _ = tx.Rollback(ctx) }()
			res, err := caps.Check(ctx, tx, caps.CheckInput{
				AgentID:  agentID,
				WalletID: walletID,
				RegionID: "cn-gd",
				Policy:   pol,
				Hold:     holdAmount,
				Now:      now,
			})
			if err != nil {
				if !errors.Is(err, caps.ErrOverMonthlyCap) {
					errCh <- fmt.Errorf("check %d: %w", i, err)
				}
				return
			}
			if res.MonthToDateAfter.String() == "" {
				errCh <- fmt.Errorf("check %d: empty result", i)
				return
			}
			leaseID := fmt.Sprintf("ls_caps_%d_%d", suffix, i)
			holdID := fmt.Sprintf("hd_caps_%d_%d", suffix, i)
			if _, err := tx.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end)
				VALUES ($1, $2, $3, 'cn-gd', 'signed', $4, $5)`, leaseID, walletID, agentID, now, now.Add(24*time.Hour)); err != nil {
				errCh <- fmt.Errorf("insert lease %d: %w", i, err)
				return
			}
			if _, err := tx.Exec(ctx, `INSERT INTO holds (id, lease_id, wallet_id, amount, currency, period_start, period_end, status)
				VALUES ($1, $2, $3, $4::numeric, 'CNY', $5, $6, 'open')`,
				holdID, leaseID, walletID, holdAmount.ValueString(), now, now.Add(24*time.Hour)); err != nil {
				errCh <- fmt.Errorf("insert hold %d: %w", i, err)
				return
			}
			if _, err := tx.Exec(ctx, `UPDATE wallets
				SET balance = balance - $2::numeric, held = held + $2::numeric
				WHERE id = $1`, walletID, holdAmount.ValueString()); err != nil {
				errCh <- fmt.Errorf("reserve hold %d: %w", i, err)
				return
			}
			if err := tx.Commit(ctx); err != nil {
				errCh <- fmt.Errorf("commit %d: %w", i, err)
				return
			}
			successCh <- holdID
		}()
	}
	wg.Wait()
	close(errCh)
	close(successCh)
	for err := range errCh {
		t.Fatal(err)
	}
	successes := 0
	for range successCh {
		successes++
	}
	if successes != 2 {
		t.Fatalf("successful holds = %d, want 2", successes)
	}
	var openTotal, heldTotal, balance string
	if err := pool.QueryRow(ctx, `SELECT COALESCE(SUM(amount), 0)::text FROM holds WHERE wallet_id = $1 AND status = 'open'`, walletID).Scan(&openTotal); err != nil {
		t.Fatalf("query open holds total: %v", err)
	}
	openAmt, _ := money.Parse(openTotal, "CNY")
	if openAmt.ValueString() != "138.00" {
		t.Fatalf("open holds total = %s, want 138.00 (<= monthly cap 200.00)", openTotal)
	}
	if err := pool.QueryRow(ctx, `SELECT held::text, balance::text FROM wallets WHERE id = $1`, walletID).Scan(&heldTotal, &balance); err != nil {
		t.Fatalf("query wallet: %v", err)
	}
	if heldTotal != "138.000000" || balance != "862.000000" {
		t.Fatalf("wallet held=%s balance=%s, want 138.000000 / 862.000000", heldTotal, balance)
	}

	// Frozen and revoked agents are rejected.
	for _, status := range []string{"frozen", "revoked"} {
		if _, err := pool.Exec(ctx, `UPDATE agents SET status = $2 WHERE id = $1`, agentID, status); err != nil {
			t.Fatalf("set agent %s: %v", status, err)
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = caps.Check(ctx, tx, caps.CheckInput{
			AgentID: agentID, WalletID: walletID, RegionID: "cn-gd",
			Policy: pol, Hold: holdAmount, Now: now,
		})
		_ = tx.Rollback(ctx)
		if !errors.Is(err, caps.ErrAgentNotActive) {
			t.Fatalf("%s agent Check err = %v, want ErrAgentNotActive", status, err)
		}
	}
}

func TestInt_CapsCheckLocalMonthAndCounts(t *testing.T) {
	ctx := context.Background()
	pool := openCapsTestPool(t)
	suffix := time.Now().UnixNano()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	now := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)
	userID := fmt.Sprintf("u_caps_month_%d", suffix)
	walletID := fmt.Sprintf("w_caps_month_%d", suffix)
	agentID := fmt.Sprintf("ag_caps_month_%d", suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 351, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'caps month agent', $3, 'ed25519:00000004', 'active', $4)`, agentID, walletID, []byte{4}, now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	pol := policy.Policy{
		Agent: agentID, Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "300.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
	}
	seedCapsPolicy(t, ctx, pool, fmt.Sprintf("pol_caps_month_%d", suffix), agentID, pol, now)
	otherAgentID := fmt.Sprintf("ag_other_%d", suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'other caps agent', $3, 'ed25519:00000006', 'active', $4)`, otherAgentID, walletID, []byte{6}, now); err != nil {
		t.Fatalf("seed other agent: %v", err)
	}
	leaseID := fmt.Sprintf("ls_caps_month_%d", suffix)
	otherLeaseID := fmt.Sprintf("ls_caps_month_other_%d", suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end)
		VALUES ($1, $2, $3, 'cn-gd', 'active', $4, $5)`, leaseID, walletID, agentID, now, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("seed lease: %v", err)
	}
	// Foreign-currency charges/holds on the same lease must be excluded by the
	// region/currency filters in caps.sql.
	if _, err := pool.Exec(ctx, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq)
		VALUES ($1, $2, 'rental_hour', 1000, 'USD', $3, $4, 4)`, fmt.Sprintf("ch_usd_%d", suffix), leaseID, now, now.Add(time.Hour)); err != nil {
		t.Fatalf("seed USD charge: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO holds (id, lease_id, wallet_id, amount, currency, period_start, period_end, status)
		VALUES ($1, $2, $3, 1000, 'USD', $4, $5, 'open')`, fmt.Sprintf("hd_usd_%d", suffix), leaseID, walletID, now.Add(-time.Hour), now); err != nil {
		t.Fatalf("seed USD hold: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq)
		VALUES ($1, $2, 'rental_hour', 99, 'CNY', $3, $4, 1)`, fmt.Sprintf("ch_old_%d", suffix), leaseID,
		time.Date(2026, 12, 31, 15, 59, 0, 0, time.UTC), time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("seed old charge: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq)
		VALUES ($1, $2, 'rental_hour', 40, 'CNY', $3, $4, 2)`, fmt.Sprintf("ch_new_%d", suffix), leaseID,
		time.Date(2026, 12, 31, 16, 0, 0, 0, time.UTC), time.Date(2026, 12, 31, 17, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("seed new charge: %v", err)
	}
	// SLA credit/refund adjustments are stored as positive charge rows but must
	// not consume monthly-cap headroom (audit M2).
	if _, err := pool.Exec(ctx, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq)
		VALUES ($1, $2, 'credit', 250, 'CNY', $3, $4, 5), ($5, $2, 'refund', 10, 'CNY', $3, $4, 6)`,
		fmt.Sprintf("ch_credit_%d", suffix), leaseID,
		time.Date(2026, 12, 31, 16, 30, 0, 0, time.UTC), time.Date(2026, 12, 31, 17, 0, 0, 0, time.UTC),
		fmt.Sprintf("ch_refund_%d", suffix)); err != nil {
		t.Fatalf("seed credit/refund charges: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO holds (id, lease_id, wallet_id, amount, currency, period_start, period_end, status)
		VALUES ($1, $2, $3, 60, 'CNY', $4, $5, 'open'), ($6, $2, $3, 500, 'CNY', $4, $5, 'released')`,
		fmt.Sprintf("hd_open_%d", suffix), leaseID, walletID, now, now.Add(time.Hour), fmt.Sprintf("hd_rel_%d", suffix)); err != nil {
		t.Fatalf("seed holds: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end)
		VALUES ($1, $2, $3, 'cn-gd', 'active', $4, $5)`, otherLeaseID, walletID, otherAgentID, now, now.Add(time.Hour)); err != nil {
		t.Fatalf("seed other lease: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq)
		VALUES ($1, $2, 'rental_hour', 100, 'CNY', $3, $4, 3)`, fmt.Sprintf("ch_other_%d", suffix), otherLeaseID, now, now.Add(time.Hour)); err != nil {
		t.Fatalf("seed other charge: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO holds (id, lease_id, wallet_id, amount, currency, period_start, period_end, status)
		VALUES ($1, $2, $3, 100, 'CNY', $4, $5, 'open')`, fmt.Sprintf("hd_other_%d", suffix), otherLeaseID, walletID, now, now.Add(time.Hour)); err != nil {
		t.Fatalf("seed other hold: %v", err)
	}

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	hold198, _ := money.Parse("198.00", "CNY")
	res, err := caps.Check(ctx, tx, caps.CheckInput{
		AgentID: agentID, WalletID: walletID, RegionID: "cn-gd",
		Policy: pol, Hold: hold198, Now: now,
	})
	if err != nil {
		t.Fatalf("Check allowed edge: %v", err)
	}
	if res.MonthToDate.ValueString() != "100.00" || res.MonthToDateAfter.ValueString() != "298.00" || res.ActiveLeases != 1 {
		t.Fatalf("Check result = %+v", res)
	}
	hold201, _ := money.Parse("201.00", "CNY")
	if _, err := caps.Check(ctx, tx, caps.CheckInput{
		AgentID: agentID, WalletID: walletID, RegionID: "cn-gd",
		Policy: pol, Hold: hold201, Now: now,
	}); !errors.Is(err, caps.ErrOverPerLeaseCap) {
		t.Fatalf("Check over per-lease err = %v, want ErrOverPerLeaseCap", err)
	}
	hold200, _ := money.Parse("200.00", "CNY")
	if _, err := caps.Check(ctx, tx, caps.CheckInput{
		AgentID: agentID, WalletID: walletID, RegionID: "cn-gd",
		Policy: pol, Hold: hold200, Now: now,
	}); err != nil {
		t.Fatalf("Check exact monthly edge: %v", err)
	}
	hold20001, _ := money.Parse("200.01", "CNY")
	if _, err := caps.Check(ctx, tx, caps.CheckInput{
		AgentID: agentID, WalletID: walletID, RegionID: "cn-gd",
		Policy: pol, Hold: hold20001, Now: now,
	}); !errors.Is(err, caps.ErrOverPerLeaseCap) {
		t.Fatalf("Check over per-lease err = %v, want ErrOverPerLeaseCap", err)
	}
	// Seed inside tx: Check holds the wallet row lock there, so an insert on
	// another connection would wait for it forever.
	if _, err := tx.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end)
		VALUES ($1, $2, $3, 'cn-gd', 'signed', $4, $5)`, fmt.Sprintf("ls_caps_second_%d", suffix), walletID, agentID, now, now.Add(time.Hour)); err != nil {
		t.Fatalf("seed second active lease: %v", err)
	}
	if _, err := caps.Check(ctx, tx, caps.CheckInput{
		AgentID: agentID, WalletID: walletID, RegionID: "cn-gd",
		Policy: pol, Hold: hold200, Now: now,
	}); !errors.Is(err, caps.ErrMaxConcurrentLeases) {
		t.Fatalf("Check max concurrent err = %v, want ErrMaxConcurrentLeases", err)
	}
}

func TestInt_CapsCheckInsufficientBalance(t *testing.T) {
	ctx := context.Background()
	pool := openCapsTestPool(t)
	suffix := time.Now().UnixNano()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	userID := fmt.Sprintf("u_caps_bal_%d", suffix)
	walletID := fmt.Sprintf("w_caps_bal_%d", suffix)
	agentID := fmt.Sprintf("ag_caps_bal_%d", suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 50, 0)`, walletID, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'caps bal agent', $3, 'ed25519:00000005', 'active', $4)`, agentID, walletID, []byte{5}, now); err != nil {
		t.Fatal(err)
	}
	pol := policy.Policy{
		Agent: agentID, Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "300.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
	}
	seedCapsPolicy(t, ctx, pool, fmt.Sprintf("pol_caps_bal_%d", suffix), agentID, pol, now)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	hold, _ := money.Parse("69.00", "CNY")
	if _, err := caps.Check(ctx, tx, caps.CheckInput{
		AgentID: agentID, WalletID: walletID, RegionID: "cn-gd",
		Policy: pol, Hold: hold, Now: now,
	}); !errors.Is(err, caps.ErrInsufficientBalance) {
		t.Fatalf("Check insufficient balance err = %v, want ErrInsufficientBalance", err)
	}
	if _, err := caps.Check(ctx, tx, caps.CheckInput{
		AgentID: agentID, WalletID: walletID, RegionID: "us-east",
		Policy: pol, Hold: hold, Now: now,
	}); !errors.Is(err, region.ErrRegionMismatch) {
		t.Fatalf("region mismatch err = %v, want ErrRegionMismatch", err)
	}

	// Agent/wallet ownership mismatch is rejected.
	otherUser := fmt.Sprintf("u_caps_bal_other_%d", suffix)
	otherWallet := fmt.Sprintf("w_caps_bal_other_%d", suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, otherUser, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 500, 0)`, otherWallet, otherUser); err != nil {
		t.Fatal(err)
	}
	tx2, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx2.Rollback(ctx) }()
	if _, err := caps.Check(ctx, tx2, caps.CheckInput{
		AgentID: agentID, WalletID: otherWallet, RegionID: "cn-gd",
		Policy: pol, Hold: hold, Now: now,
	}); !errors.Is(err, caps.ErrInvalidInput) {
		t.Fatalf("agent/wallet mismatch err = %v, want ErrInvalidInput", err)
	}
}

func TestInt_CapsCheckRejectsStalePolicy(t *testing.T) {
	ctx := context.Background()
	pool := openCapsTestPool(t)
	suffix := time.Now().UnixNano()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	userID := fmt.Sprintf("u_caps_stale_%d", suffix)
	walletID := fmt.Sprintf("w_caps_stale_%d", suffix)
	agentID := fmt.Sprintf("ag_caps_stale_%d", suffix)
	policyID := fmt.Sprintf("pol_caps_stale_%d", suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 100, 0)`, walletID, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'caps stale agent', $3, 'ed25519:00000007', 'active', $4)`, agentID, walletID, []byte{7}, now); err != nil {
		t.Fatal(err)
	}
	oldPol := policy.Policy{
		Agent: agentID, Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "300.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
	}
	seedCapsPolicy(t, ctx, pool, policyID, agentID, oldPol, now)
	newPol := oldPol
	newPol.Version = 2
	newPol.Caps.SpendPerMonthMax = "100.00"
	if body, hash, err := policy.CanonicalBody(newPol); err != nil {
		t.Fatal(err)
	} else if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, 2, $2, $3::jsonb, $4, $5)`, policyID, agentID, string(body), hash[:], now); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	hold, _ := money.Parse("80.00", "CNY")
	if _, err := caps.Check(ctx, tx, caps.CheckInput{
		AgentID: agentID, WalletID: walletID, RegionID: "cn-gd",
		Policy: oldPol, Hold: hold, Now: now,
	}); !errors.Is(err, caps.ErrPolicyStale) {
		t.Fatalf("stale policy err = %v, want ErrPolicyStale", err)
	}
	if _, err := caps.Check(ctx, tx, caps.CheckInput{
		AgentID: agentID, WalletID: walletID, RegionID: "cn-gd",
		Policy: newPol, Hold: hold, Now: now,
	}); err != nil {
		t.Fatalf("current policy Check: %v", err)
	}
}

// TestInt_CapsSuspendedLeaseCountsTowardConcurrency (v1.2 C-1): a suspended
// lease keeps its hold and its concurrency slot until it is released or
// cancelled, so it counts toward max_concurrent_leases like an active one.
func TestInt_CapsSuspendedLeaseCountsTowardConcurrency(t *testing.T) {
	ctx := context.Background()
	pool := openCapsTestPool(t)
	suffix := fmt.Sprintf("capsusp%d", time.Now().UnixNano())
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	userID := "u_" + suffix
	walletID := "w_" + suffix
	agentID := "ag_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 500, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'caps suspend agent', $3, 'ed25519:00000009', 'active', $4)`, agentID, walletID, []byte{9}, now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	pol := policy.Policy{
		Agent: agentID, Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "1000.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
	}
	seedCapsPolicy(t, ctx, pool, "pol_"+suffix, agentID, pol, now)
	seedLease := func(leaseID, state string) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end)
			VALUES ($1, $2, $3, 'cn-gd', $4, $5, $6)`, leaseID, walletID, agentID, state, now, now.Add(24*time.Hour)); err != nil {
			t.Fatalf("seed lease %s: %v", leaseID, err)
		}
		if state == "suspended" {
			if _, err := pool.Exec(ctx, `UPDATE leases SET suspended_at = $2, suspend_release_at = $2::timestamptz + 48 * interval '1 hour' WHERE id = $1`,
				leaseID, now); err != nil {
				t.Fatalf("seed suspension window %s: %v", leaseID, err)
			}
		}
	}
	hold, err := money.Parse("69.00", "CNY")
	if err != nil {
		t.Fatal(err)
	}
	check := func(excludeLeaseID string) (caps.Result, error) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return caps.Check(ctx, tx, caps.CheckInput{
			AgentID: agentID, WalletID: walletID, RegionID: "cn-gd",
			Policy: pol, Hold: hold, Now: now, ExcludeLeaseID: excludeLeaseID,
		})
	}

	// One active lease: a second lease is allowed (1 < 2).
	seedLease("ls_"+suffix+"_a1", "active")
	if res, err := check(""); err != nil || res.ActiveLeases != 1 {
		t.Fatalf("1 active Check = %+v err=%v, want ok with 1 counted", res, err)
	}

	// A suspended lease consumes the last slot: 2 >= 2.
	seedLease("ls_"+suffix+"_s1", "suspended")
	if _, err := check(""); !errors.Is(err, caps.ErrMaxConcurrentLeases) {
		t.Fatalf("1 active + 1 suspended Check err = %v, want ErrMaxConcurrentLeases", err)
	}

	// Renewal of the suspended lease excludes its own slot and passes.
	if res, err := check("ls_" + suffix + "_s1"); err != nil || res.ActiveLeases != 1 {
		t.Fatalf("excluding suspended Check = %+v err=%v, want ok with 1 counted", res, err)
	}

	// Once the suspended lease is terminated it frees the slot again.
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'terminated' WHERE id = $1`, "ls_"+suffix+"_s1"); err != nil {
		t.Fatalf("terminate suspended lease: %v", err)
	}
	if res, err := check(""); err != nil || res.ActiveLeases != 1 {
		t.Fatalf("after release Check = %+v err=%v, want ok with 1 counted", res, err)
	}
}

func seedCapsPolicy(t *testing.T, ctx context.Context, pool *pgxpool.Pool, policyID, agentID string, pol policy.Policy, now time.Time) {
	t.Helper()
	body, hash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatalf("canonical policy: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6)`, policyID, pol.Version, agentID, string(body), hash[:], now); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
}

func openCapsTestPool(t *testing.T) *pgxpool.Pool {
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
