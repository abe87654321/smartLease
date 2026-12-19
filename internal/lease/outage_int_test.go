package lease_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
)

func outageContract(t *testing.T, walletID, agentID, contractID, nodeClass string, start time.Time, migrateAfterMin int) ([]byte, []byte) {
	t.Helper()
	reg := region.Region{ID: "cn-gd", Currency: "CNY", Timezone: "Asia/Shanghai", Jurisdiction: "CN", Enabled: true}
	profile := contract.DefaultSLA(nodes.LocationSameCity)
	if migrateAfterMin > 0 {
		profile.SiteOutage.MigrateOfferAfterMin = migrateAfterMin
		profile.SiteOutage.SameRegionOnly = true
	}
	c, err := contract.Build(contract.BuildInput{
		ContractID:    contractID,
		Region:        reg,
		WalletID:      walletID,
		AgentID:       agentID,
		AgentKeyFP:    "ed25519:0123456789abcdef",
		NodeClass:     nodeClass,
		NodeTrust:     nodes.TrustPlatform,
		LocationClass: nodes.LocationSameCity,
		Network:       contract.Network{Mode: "frp", TunnelRegion: "cn-gd", TLS: "passthrough_sni"},
		PolicyRef:     "pol_test",
		PolicyVersion: 1,
		PolicyHash:    "sha256:" + strings.Repeat("ab", 32),
		ApprovedAt:    start,
		Workload: contract.Workload{
			Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm", RecipeID: "rc-12",
			CtxIn: 300000, CtxOut: 32768, BenchmarkID: "bm-2026-12-dgxspark-dsv41f-fp8",
		},
		Term: contract.TermInput{
			Start: start, PeriodDays: 1,
			Renewal: contract.RenewalInput{
				Mode: "auto", RenewPeriodDays: 1,
				MaxCostPerRenewal:       money.MustParse("80.00", "CNY"),
				NoticeHoursBeforeExpiry: 24,
			},
		},
		Pricing: contract.PricingInput{
			RatePerDayList:   money.MustParse("69.00", "CNY"),
			TOUEnabled:       true,
			TOUScheduleRef:   "tou-cn-gd-2026",
			UsageEnabled:     true,
			UsagePriceRef:    "usage-cn-gd-dsv41f-2026-12",
			PrepayHold:       money.MustParse("69.00", "CNY"),
			MinBillableHours: 1,
		},
		SLA: &profile,
	})
	if err != nil {
		t.Fatalf("contract.Build: %v", err)
	}
	c.Signatures = nil
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := contract.Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	return body, hash[:]
}

func outageExec(t *testing.T, ctx context.Context, pool *pgxpool.Pool, sqlText string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(ctx, sqlText, args...); err != nil {
		t.Fatalf("exec %q: %v", sqlText, err)
	}
}

// Local unit check that both node-class contract fixtures (and the custom
// 90-minute outage threshold) build and hash cleanly without Docker.
func TestOutageContractFixtureBuilds(t *testing.T) {
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		nodeClass string
		min       int
	}{
		{"dgx-spark-128g", 0},
		{"l40s-48g", 0},
		{"dgx-spark-128g", 90},
	} {
		body, hash := outageContract(t, "w_fixture", "ag_fixture", "ct_fixture", tc.nodeClass, start, tc.min)
		if len(body) == 0 || len(hash) != 32 {
			t.Fatalf("%s/%d: body=%d hash=%d", tc.nodeClass, tc.min, len(body), len(hash))
		}
	}
}

func TestInt_SiteOutageMigrationOfferSameRegion(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	t0 := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	clock := t0.Add(59 * time.Minute)

	outageExec(t, ctx, pool, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled) VALUES
		('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true), ('us-east', 'USD', 'America/New_York', 'US', true)
		ON CONFLICT DO NOTHING`)

	userID, walletID, agentID := "u_out_"+suffix, "w_out_"+suffix, "ag_out_"+suffix
	outageExec(t, ctx, pool, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, t0)
	outageExec(t, ctx, pool, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES ($1, $2, 'cn-gd', 'CNY', 0, 0)`, walletID, userID)
	outageExec(t, ctx, pool, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'outage test', '\x01', 'ed25519:0123456789abcdef', 'active', $3)`, agentID, walletID, t0)

	fp := func(n int) string { return fmt.Sprintf("sha256:%064x", n) }
	seedNode := func(id, regionID, nodeClass, status, certFp string, hb *time.Time) {
		outageExec(t, ctx, pool, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat)
			VALUES ($1, $2, $3, 'same_city', 'platform', $4, $5, $6)`,
			id, regionID, nodeClass, certFp, status, hb)
	}
	hbDown := t0
	hbFresh := t0.Add(58 * time.Minute)
	ndDown, ndDownL40 := "nd_down_"+suffix, "nd_down_l40_"+suffix
	ndUp, ndOtherRegion := "nd_up_"+suffix, "aa_us_east_"+suffix
	seedNode(ndDown, "cn-gd", "dgx-spark-128g", "active", fp(1), &hbDown)
	seedNode(ndDownL40, "cn-gd", "l40s-48g", "active", fp(2), &hbDown)
	seedNode(ndUp, "cn-gd", "dgx-spark-128g", "available", fp(3), &hbFresh)
	seedNode(ndOtherRegion, "us-east", "dgx-spark-128g", "available", fp(4), &hbFresh)

	seedLease := func(leaseID, contractID, nodeID, state string, migrateAfterMin int) {
		body, hash := outageContract(t, walletID, agentID, contractID, map[bool]string{true: "l40s-48g", false: "dgx-spark-128g"}[nodeID == ndDownL40], t0, migrateAfterMin)
		outageExec(t, ctx, pool, `INSERT INTO contracts (id, lease_id, body, body_hash) VALUES ($1, $2, $3::jsonb, $4)`,
			contractID, leaseID, string(body), hash)
		outageExec(t, ctx, pool, `INSERT INTO leases
			(id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status, period_start, period_end, version, created_at)
			VALUES ($1, $2, $3, 'cn-gd', $4, $5, $6, 'ok', $7, $8, 0, $7)`,
			leaseID, walletID, agentID, nodeID, contractID, state, t0, t0.Add(24*time.Hour))
	}
	lsA := "ls_a_" + suffix // active on down dgx node (60m threshold)
	lsB := "ls_b_" + suffix // active on down l40 node, no replacement capacity (60m)
	lsC := "ls_c_" + suffix // expiring on down dgx node (never offered)
	lsD := "ls_d_" + suffix // active on down dgx node with 90m contract threshold
	seedLease(lsA, "ct_a"+suffix, ndDown, "active", 0)
	seedLease(lsB, "ct_b"+suffix, ndDownL40, "active", 0)
	seedLease(lsC, "ct_c"+suffix, ndDown, "expiring", 0)
	seedLease(lsD, "ct_d"+suffix, ndDown, "active", 90)

	svc, err := lease.NewRenewalService(pool, pricing.DefaultCatalog(), lease.Config{
		AppBaseURL: "https://app.ql.example",
		Now:        func() time.Time { return clock },
	})
	if err != nil {
		t.Fatalf("NewRenewalService: %v", err)
	}

	// 59 minutes down: nodes are marked offline after the 2-minute liveness
	// timeout, but no migration offer yet (contract threshold is 60 minutes).
	results, err := svc.RunOutageMigrationOffers(ctx)
	if err != nil || len(results) != 0 {
		t.Fatalf("59m sweep = %+v err=%v, want no offers", results, err)
	}
	var nodeStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, ndDown).Scan(&nodeStatus); err != nil || nodeStatus != "offline" {
		t.Fatalf("down node status = %q err=%v, want offline", nodeStatus, err)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, ndUp).Scan(&nodeStatus); err != nil || nodeStatus != "available" {
		t.Fatalf("replacement node status = %q err=%v, want available", nodeStatus, err)
	}

	// Exactly 60 minutes: leases with the default 60m threshold are offered a
	// same-region replacement; expiring and 90m-threshold leases are not.
	clock = t0.Add(60 * time.Minute)
	results, err = svc.RunOutageMigrationOffers(ctx)
	if err != nil {
		t.Fatalf("60m sweep: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("60m offers = %+v, want 2 (lsA, lsB)", results)
	}
	byLease := map[string]lease.OutageOfferResult{}
	for _, r := range results {
		byLease[r.LeaseID] = r
		if r.EventType != "lease.migration_offered" || r.LedgerSeq == 0 || r.Version != 1 || r.OutageMinutes != 60 || r.MigrateOfferAfterMin != 60 {
			t.Errorf("offer result = %+v", r)
		}
	}
	ra, ok := byLease[lsA]
	if !ok {
		t.Fatalf("missing offer for lsA: %+v", results)
	}
	if ra.SourceNodeID != ndDown || ra.TargetNodeID != ndUp {
		t.Errorf("lsA offer source=%q target=%q, want source=%s target=%s (same region only)",
			ra.SourceNodeID, ra.TargetNodeID, ndDown, ndUp)
	}
	rb := byLease[lsB]
	if rb.SourceNodeID != ndDownL40 || rb.TargetNodeID != "" {
		t.Errorf("lsB offer source=%q target=%q, want source=%s target empty (no l40 capacity)",
			rb.SourceNodeID, rb.TargetNodeID, ndDownL40)
	}
	if _, offered := byLease[lsC]; offered {
		t.Errorf("expiring lease lsC must not be offered migration")
	}
	if _, offered := byLease[lsD]; offered {
		t.Errorf("90m-threshold lease lsD offered too early at 60m")
	}

	// Event payload is server-built and actionable; ledger + audit + state updated.
	var payload []byte
	if err := pool.QueryRow(ctx, `SELECT payload FROM events WHERE type = 'lease.migration_offered' AND payload->>'lease_id' = $1`, lsA).Scan(&payload); err != nil {
		t.Fatalf("query migration event: %v", err)
	}
	var ev map[string]any
	if err := json.Unmarshal(payload, &ev); err != nil {
		t.Fatal(err)
	}
	if ev["reason"] != "SITE_OUTAGE" || ev["source_node_id"] != ndDown || ev["target_node_id"] != ndUp ||
		ev["same_region_only"] != true || ev["no_extra_cost"] != true || ev["offer_id"] != ra.OfferID ||
		ev["from"] != "active" || ev["to"] != "active" || ev["trigger"] != "migration_offered" {
		t.Errorf("migration event payload = %s", payload)
	}
	var ledgerKind, ledgerBody string
	if err := pool.QueryRow(ctx, `SELECT kind, body::text FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`, ra.LedgerSeq).Scan(&ledgerKind, &ledgerBody); err != nil || ledgerKind != "lease.migration_offered" {
		t.Fatalf("ledger entry kind = %q err=%v, want lease.migration_offered", ledgerKind, err)
	}
	if !strings.Contains(ledgerBody, ra.OfferID) || !strings.Contains(ledgerBody, ndUp) {
		t.Errorf("ledger body = %s, want offer id and target node", ledgerBody)
	}
	var auditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'lease.migration_offered' AND ledger_seq = $1 AND agent_id = $2`, ra.LedgerSeq, agentID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("audit rows = %d err=%v", auditCount, err)
	}
	var state string
	var version int
	if err := pool.QueryRow(ctx, `SELECT state, version FROM leases WHERE id = $1`, lsA).Scan(&state, &version); err != nil || state != "active" || version != 1 {
		t.Fatalf("lease lsA state=%q version=%d err=%v, want active/1", state, version, err)
	}
	if err := pool.QueryRow(ctx, `SELECT state, version FROM leases WHERE id = $1`, lsC).Scan(&state, &version); err != nil || state != "expiring" || version != 0 {
		t.Fatalf("lease lsC state=%q version=%d err=%v, want expiring/0", state, version, err)
	}
	var offerRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM migration_offers WHERE lease_id = $1 AND node_id = $2 AND target_node_id = $3`, lsA, ndDown, ndUp).Scan(&offerRows); err != nil || offerRows != 1 {
		t.Fatalf("migration_offers rows = %d err=%v, want 1", offerRows, err)
	}

	// Repeated sweep in the same outage is idempotent (no second ledger entry,
	// version bump or event).
	results, err = svc.RunOutageMigrationOffers(ctx)
	if err != nil || len(results) != 0 {
		t.Fatalf("repeat sweep = %+v err=%v, want no new offers", results, err)
	}
	var evCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'lease.migration_offered' AND payload->>'lease_id' = $1`, lsA).Scan(&evCount); err != nil || evCount != 1 {
		t.Fatalf("lsA events after repeat = %d err=%v, want 1", evCount, err)
	}

	// 90-minute threshold lease gets its offer at 90m, not before.
	clock = t0.Add(90 * time.Minute)
	results, err = svc.RunOutageMigrationOffers(ctx)
	if err != nil || len(results) != 1 || results[0].LeaseID != lsD || results[0].MigrateOfferAfterMin != 90 {
		t.Fatalf("90m sweep = %+v err=%v, want offer for lsD", results, err)
	}

	// Node recovery via heartbeat restores the assignment status (active), not
	// available; a later outage produces a fresh offer for the same lease.
	nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}
	clock = t0.Add(91 * time.Minute)
	state2, err := nodesSvc.Heartbeat(ctx, ndDown, 0)
	if err != nil {
		t.Fatalf("Heartbeat recovery: %v", err)
	}
	if state2.Status != nodes.NodeStatusActive || state2.Assignment == nil {
		t.Fatalf("recovered node state = %+v, want active with assignment", state2)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, ndDown).Scan(&nodeStatus); err != nil || nodeStatus != "active" {
		t.Fatalf("node status after recovery = %q err=%v, want active", nodeStatus, err)
	}

	clock = t0.Add(91*time.Minute + 60*time.Minute)
	results, err = svc.RunOutageMigrationOffers(ctx)
	if err != nil {
		t.Fatalf("second outage sweep: %v", err)
	}
	var second *lease.OutageOfferResult
	for i := range results {
		if results[i].LeaseID == lsA {
			second = &results[i]
		}
	}
	if second == nil {
		t.Fatalf("second outage results = %+v, want new offer for lsA", results)
	}
	if second.OfferID == ra.OfferID || second.Version != 2 || second.OutageMinutes != 60 {
		t.Errorf("second outage offer = %+v", *second)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'lease.migration_offered' AND payload->>'lease_id' = $1`, lsA).Scan(&evCount); err != nil || evCount != 2 {
		t.Fatalf("lsA events after second outage = %d err=%v, want 2", evCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT state, version FROM leases WHERE id = $1`, lsA).Scan(&state, &version); err != nil || state != "active" || version != 2 {
		t.Fatalf("lease lsA after second offer state=%q version=%d err=%v, want active/2", state, version, err)
	}
}
