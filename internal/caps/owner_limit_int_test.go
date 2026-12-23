package caps_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
)

// C4-02: after the owner changes limits directly, the next rental cap check
// uses the new version/limits.
func TestInt_OwnerLimitChangeAppliesToNextRental(t *testing.T) {
	ctx := context.Background()
	pool := openCapsTestPool(t)
	suffix := time.Now().UnixNano()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	userID := fmt.Sprintf("u_ownerlim_%d", suffix)
	walletID := fmt.Sprintf("w_ownerlim_%d", suffix)
	agentID := fmt.Sprintf("ag_ownerlim_%d", suffix)
	policyID := fmt.Sprintf("pol_ownerlim_%d", suffix)
	leaseID := fmt.Sprintf("ls_ownerlim_%d", suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 1000, 0)`, walletID, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'owner limit agent', $3, $4, 'active', $5)`,
		agentID, walletID, []byte{3}, fmt.Sprintf("ed25519:ownerlim%d", suffix), now); err != nil {
		t.Fatal(err)
	}
	pol := policy.Policy{
		Agent: agentID, Version: 1, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax: "50.00", SpendPerMonthMax: "100.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: policy.Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
	}
	seedCapsPolicy(t, ctx, pool, policyID, agentID, pol, now)
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end)
		VALUES ($1, $2, $3, 'cn-gd', 'active', $4, $5)`, leaseID, walletID, agentID, now, now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq)
		VALUES ($1, $2, 'rental_hour', 80, 'CNY', $3, $4, 1)`,
		fmt.Sprintf("ch_ownerlim_%d", suffix), leaseID, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	store := db.NewStore(pool)
	svc, err := policy.NewService(store, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	check := func(p policy.Policy, hold string) error {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		_, err = caps.Check(ctx, tx, caps.CheckInput{
			AgentID: agentID, WalletID: walletID, RegionID: "cn-gd",
			Policy: p, Hold: money.MustParse(hold, "CNY"), Now: now,
		})
		return err
	}
	// Old monthly limit 100: month-to-date 80 + hold 30 is over the cap.
	if err := check(pol, "30.00"); !errors.Is(err, caps.ErrOverMonthlyCap) {
		t.Fatalf("old limit check err = %v, want ErrOverMonthlyCap", err)
	}
	updated, err := svc.SetPolicyAsOwner(ctx, policy.SetPolicyAsOwnerParams{
		UserID: userID, AgentID: agentID, ExpectedVersion: 1,
		SpendPerMonthMax: "500", SpendPerLeaseMax: "250",
		UsagePerLeasePerDayMax: "50", MaxConcurrentLeases: 2,
		RenewalMode: policy.RenewalAuto, Now: now,
	})
	if err != nil {
		t.Fatalf("SetPolicyAsOwner: %v", err)
	}
	if updated.Version != 2 || updated.Caps.SpendPerMonthMax != "500.00" {
		t.Fatalf("updated policy = %+v", updated)
	}
	// The next rental check with the new policy passes the same hold.
	if err := check(updated, "30.00"); err != nil {
		t.Fatalf("new limit check err = %v, want pass", err)
	}
}
