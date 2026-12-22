package reports

// B3-08 integration test (Docker/testcontainers; `make test-int`): the
// ?group_by=lessor additive grouping (DESIGN §6.1). The by_lessor section
// appears only when the parameter is present AND the wallet has
// owner-attributed rows; the per-owner lines appear on owner-attributed
// rows with or without the parameter; wallets without owner nodes stay
// byte-identical (no owner lines at all).

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/pricing"
)

func TestInt_ReportsGroupByLessor(t *testing.T) {
	ctx := context.Background()
	pool := openReportsTestPool(t)
	suffix := fmt.Sprintf("rptl_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC) // 2026-12-18 18:00 Asia/Shanghai

	ownerID := "u_own_" + suffix
	w1, w2 := "w_l1_"+suffix, "w_l2_"+suffix
	u1, u2 := "u_l1_"+suffix, "u_l2_"+suffix
	ag1, ag2 := "ag_l1_"+suffix, "ag_l2_"+suffix
	ls1, ls2 := "ls_l1_"+suffix, "ls_l2_"+suffix
	ndOwn, ndPlat := "nd_own_"+suffix, "nd_plat_"+suffix

	mustExec(t, pool, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`)
	mustExec(t, pool, `INSERT INTO users (id, created_at) VALUES ($1, $2), ($3, $2), ($4, $2)`, ownerID, now, u1, u2)
	mustExec(t, pool, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES
		($1, $2, 'cn-gd', 'CNY', 500, 0), ($3, $4, 'cn-gd', 'CNY', 500, 0)`, w1, u1, w2, u2)
	mustExec(t, pool, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at) VALUES
		($1, $2, 'agent1', '\x01', $3, 'active', $4),
		($5, $6, 'agent2', '\x02', $7, 'active', $4)`,
		ag1, w1, "fp1_"+suffix, now, ag2, w2, "fp2_"+suffix)
	// The lessor's public profile (agent-supplied display name, hard rule 7).
	mustExec(t, pool, `INSERT INTO lessor_profiles (user_id, display_name, region_id, status, created_at, updated_at)
		VALUES ($1, 'Owner Alice', 'cn-gd', 'active', $2, $2)`, ownerID, now)
	// One owned node, one platform node.
	mustExec(t, pool, `INSERT INTO nodes
		(id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat, owner_id) VALUES
		($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', $2, 'active', NULL, $3),
		($4, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $5, 'active', NULL, NULL)`,
		ndOwn, "sha256:own_"+suffix, ownerID, ndPlat, "sha256:plat_"+suffix)

	periodStart := time.Date(2026, 12, 2, 2, 0, 0, 0, time.UTC)
	periodEnd := time.Date(2027, 1, 2, 2, 0, 0, 0, time.UTC)
	insertLease := func(id, wallet, agent, nodeID, contractID string) {
		mustExec(t, pool, `INSERT INTO leases
			(id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status, period_start, period_end, created_at)
			VALUES ($1, $2, $3, 'cn-gd', $4, $5, 'active', 'ok', $6, $7, $6)`,
			id, wallet, agent, nodeID, contractID, periodStart, periodEnd)
		mustExec(t, pool, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
			VALUES ($1, $2, 'lease', $3, $4, 'cn-gd', $5::text::jsonb, sha256(convert_to($5::text, 'UTF8')))`,
			contractID, id, wallet, agent, contractBody(contractID, "DeepSeek-V4.1-Flash", "rc-12", "bm-2026-12-dgxspark-dsv41f-fp8"))
	}
	insertLease(ls1, w1, ag1, ndOwn, "ct_l1_"+suffix)
	insertLease(ls2, w2, ag2, ndPlat, "ct_l2_"+suffix)

	winStart := time.Date(2026, 12, 17, 2, 0, 0, 0, time.UTC)
	mustExec(t, pool, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq) VALUES
		($1, $2, 'rental_hour', 40.00, 'CNY', $3, $3::timestamptz + interval '1 hour', 1),
		($4, $2, 'usage', 10.00, 'CNY', $3, $3::timestamptz + interval '1 hour', 2),
		($5, $6, 'rental_hour', 20.00, 'CNY', $3, $3::timestamptz + interval '1 hour', 3)`,
		"ch_l1_rent_"+suffix, ls1, winStart, "ch_l1_use_"+suffix, "ch_l2_rent_"+suffix, ls2)
	// The per-lease owner line comes from the owner's revenue accruals.
	mustExec(t, pool, `INSERT INTO ledger_entries (region_id, seq, kind, ref_id, body, prev_hash, hash, created_at, owner_id)
		VALUES ('cn-gd', 1, 'owner.revenue_accrual', $1, '{}', '\x00', '\x01', $2, $3)`,
		"ch_l1_rent_"+suffix, winStart.Add(time.Hour), ownerID)
	ingested := winStart.Add(time.Hour)
	mustExec(t, pool, `INSERT INTO usage_batches
		(node_id, batch_id, lease_id, tokens_in, tokens_out, tokens_cache, window_start, window_end, ingested_at) VALUES
		($1, $2, $3, 1000, 500, 200, $4, $4::timestamptz + interval '1 minute', $5),
		($1, $6, $3, 100, 50, 0, $4, $4::timestamptz + interval '1 minute', NULL),
		($7, $8, $9, 400, 300, 0, $4, $4::timestamptz + interval '1 minute', $5)`,
		ndOwn, "b_l1_"+suffix, ls1, winStart, ingested, "b_l1p_"+suffix, ndPlat, "b_l2_"+suffix, ls2)

	cat := pricing.DefaultCatalog()
	svc, err := NewService(pool, cat, Config{Now: func() time.Time { return now }, MarketDataMaxAgeDays: 90})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	gen := func(typ Type, wallet, groupBy string) (Report, error) {
		t.Helper()
		return svc.Generate(ctx, Query{WalletID: wallet, Type: typ, GroupBy: groupBy})
	}

	// Validation: unknown values and non-usage/cost types are 400, never
	// silently ignored.
	if _, err := gen(TypeUsage, w1, "bogus"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("group_by=bogus err = %v, want ErrInvalidInput", err)
	}
	if _, err := gen(TypeSummary, w1, GroupByLessor); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("summary group_by=lessor err = %v, want ErrInvalidInput", err)
	}

	// --- w1 (owner-attributed rows) ---
	withGroup, err := gen(TypeUsage, w1, GroupByLessor)
	if err != nil {
		t.Fatalf("usage group_by=lessor: %v", err)
	}
	base := "by_lessor/" + ownerID
	assertInt(t, withGroup.Data, base+"/tokens_in", 1100)
	assertInt(t, withGroup.Data, base+"/tokens_out", 550)
	assertInt(t, withGroup.Data, base+"/tokens_cache", 200)
	assertInt(t, withGroup.Data, base+"/batches", 2)
	assertInt(t, withGroup.Data, base+"/pending_batches", 1)
	assertString(t, withGroup.Data, base+"/display_name/text", "Owner Alice")
	if v, ok := lookup(withGroup.Data, base+"/display_name/untrusted"); !ok || v != true {
		t.Fatalf("by_lessor display_name untrusted = %#v, want true (hard rule 7)", v)
	}
	if v, ok := lookup(withGroup.Data, base+"/source_ref"); !ok || v == "" {
		t.Fatalf("by_lessor source_ref missing or empty")
	}
	// Additive per-owner line on the owner-attributed lease row.
	assertString(t, withGroup.Data, "by_lease/"+ls1+"/lessor/id", ownerID)
	assertString(t, withGroup.Data, "by_lease/"+ls1+"/lessor/display_name/text", "Owner Alice")

	// Without the parameter: no by_lessor section, but the per-owner line
	// is still present (additive, byte-identical otherwise).
	plain, err := gen(TypeUsage, w1, "")
	if err != nil {
		t.Fatalf("usage without group_by: %v", err)
	}
	if v, ok := lookup(plain.Data, "by_lessor"); ok && v != nil {
		t.Fatalf("usage without group_by must not contain by_lessor (got %#v)", v)
	}
	assertString(t, plain.Data, "by_lease/"+ls1+"/lessor/id", ownerID)

	// --- w2 (platform node): no owner lines at all ---
	w2Group, err := gen(TypeUsage, w2, GroupByLessor)
	if err != nil {
		t.Fatalf("w2 usage group_by=lessor: %v", err)
	}
	if v, ok := lookup(w2Group.Data, "by_lessor"); ok && v != nil {
		t.Fatalf("platform wallet must not contain by_lessor (got %#v)", v)
	}
	if v, ok := lookup(w2Group.Data, "by_lease/"+ls2+"/lessor"); ok && v != nil {
		t.Fatalf("platform lease row must not carry a lessor line (got %#v)", v)
	}

	// --- cost report ---
	costGroup, err := gen(TypeCost, w1, GroupByLessor)
	if err != nil {
		t.Fatalf("cost group_by=lessor: %v", err)
	}
	assertMoney(t, costGroup.Data, base+"/rental", "40.00", "CNY")
	assertMoney(t, costGroup.Data, base+"/usage", "10.00", "CNY")
	assertMoney(t, costGroup.Data, base+"/credits", "0.00", "CNY")
	assertMoney(t, costGroup.Data, base+"/net", "50.00", "CNY")
	assertString(t, costGroup.Data, base+"/display_name/text", "Owner Alice")
	assertString(t, costGroup.Data, "by_lease/"+ls1+"/lessor/id", ownerID)

	w2Cost, err := gen(TypeCost, w2, GroupByLessor)
	if err != nil {
		t.Fatalf("w2 cost group_by=lessor: %v", err)
	}
	if v, ok := lookup(w2Cost.Data, "by_lessor"); ok && v != nil {
		t.Fatalf("platform wallet cost must not contain by_lessor (got %#v)", v)
	}
}
