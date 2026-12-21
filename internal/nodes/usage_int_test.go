package nodes_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
)

func TestInt_NodeReportUsageBatchAndThrottleFlagPush(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC) // 17:00 Asia/Shanghai
	nowFunc := func() time.Time { return now }
	suffix := fmt.Sprintf("usagepush_%d", time.Now().UnixNano())
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)

	nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: nowFunc})
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "nd_usage_" + suffix
	if _, err := nodesSvc.Register(ctx, nodes.RegisterInput{
		ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform,
		CertFp: "sha256:" + strings.Repeat("ac", 32),
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	state, err := nodesSvc.Heartbeat(ctx, nodeID, 0)
	if err != nil || state.Assignment == nil || state.Assignment.LeaseID != leaseID {
		t.Fatalf("heartbeat assignment=%+v err=%v", state.Assignment, err)
	}

	batch := nodes.UsageBatchInput{
		BatchID: "ub_" + suffix, LeaseID: leaseID,
		TokensIn: 30_000_000, TokensOut: 0, TokensCache: 0,
		WindowStart: now, WindowEnd: now.Add(time.Second),
	}
	res, err := nodesSvc.ReportUsageBatch(ctx, nodeID, batch)
	if err != nil || !res.Accepted || res.Duplicate || res.LeaseID != leaseID || res.BatchID != batch.BatchID {
		t.Fatalf("ReportUsageBatch first = %+v err=%v", res, err)
	}
	// Same (node_id, batch_id) is idempotent and not stored twice.
	dup, err := nodesSvc.ReportUsageBatch(ctx, nodeID, batch)
	if err != nil || dup.Accepted || !dup.Duplicate {
		t.Fatalf("ReportUsageBatch duplicate = %+v err=%v", dup, err)
	}
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM usage_batches WHERE node_id = $1 AND batch_id = $2`, nodeID, batch.BatchID).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("usage_batches rows = %d err=%v", rows, err)
	}
	// Validation and assignment checks.
	bad := batch
	bad.BatchID = "ub_bad_" + suffix
	bad.TokensCache = bad.TokensIn + 1
	if _, err := nodesSvc.ReportUsageBatch(ctx, nodeID, bad); !errors.Is(err, nodes.ErrInvalidNode) {
		t.Fatalf("cache>in error = %v, want ErrInvalidNode", err)
	}
	bad = batch
	bad.BatchID = "ub_neg_" + suffix
	bad.TokensIn = -1
	if _, err := nodesSvc.ReportUsageBatch(ctx, nodeID, bad); !errors.Is(err, nodes.ErrInvalidNode) {
		t.Fatalf("negative tokens error = %v, want ErrInvalidNode", err)
	}
	bad = batch
	bad.BatchID = "ub_wrongnode_" + suffix
	if _, err := nodesSvc.ReportUsageBatch(ctx, "nd_other_"+suffix, bad); !errors.Is(err, nodes.ErrNodeNotFound) {
		t.Fatalf("unknown node error = %v, want ErrNodeNotFound", err)
	}
	// Second registered node that does not own the lease is rejected.
	node2 := "nd_usage2_" + suffix
	if _, err := nodesSvc.Register(ctx, nodes.RegisterInput{
		ID: node2, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform,
		CertFp: "sha256:" + strings.Repeat("ad", 32),
	}); err != nil {
		t.Fatalf("Register node2: %v", err)
	}
	bad = batch
	bad.BatchID = "ub_notassigned_" + suffix
	if _, err := nodesSvc.ReportUsageBatch(ctx, node2, bad); !errors.Is(err, nodes.ErrNodeNotAssigned) {
		t.Fatalf("cross-node batch error = %v, want ErrNodeNotAssigned", err)
	}
	// Future window, >24h span, malformed batch id and pre-period start reject.
	bad = batch
	bad.BatchID = "ub_future_" + suffix
	bad.WindowStart = now.Add(10 * time.Minute)
	bad.WindowEnd = now.Add(11 * time.Minute)
	if _, err := nodesSvc.ReportUsageBatch(ctx, nodeID, bad); !errors.Is(err, nodes.ErrInvalidNode) {
		t.Fatalf("future window error = %v, want ErrInvalidNode", err)
	}
	bad = batch
	bad.BatchID = "ub_span_" + suffix
	bad.WindowEnd = bad.WindowStart.Add(25 * time.Hour)
	if _, err := nodesSvc.ReportUsageBatch(ctx, nodeID, bad); !errors.Is(err, nodes.ErrInvalidNode) {
		t.Fatalf("25h window error = %v, want ErrInvalidNode", err)
	}
	bad = batch
	bad.BatchID = "bad batch id"
	if _, err := nodesSvc.ReportUsageBatch(ctx, nodeID, bad); !errors.Is(err, nodes.ErrInvalidNode) {
		t.Fatalf("malformed batch_id error = %v, want ErrInvalidNode", err)
	}
	bad = batch
	bad.BatchID = "ub_preperiod_" + suffix
	bad.WindowStart = now.Add(-2 * time.Hour)
	bad.WindowEnd = now.Add(-2*time.Hour + time.Second)
	if _, err := nodesSvc.ReportUsageBatch(ctx, nodeID, bad); !errors.Is(err, nodes.ErrInvalidNode) {
		t.Fatalf("pre-period window error = %v, want ErrInvalidNode", err)
	}
	// A window starting exactly at period_start is accepted (boundary pin).
	var leasePeriodStart time.Time
	if err := pool.QueryRow(ctx, `SELECT period_start FROM leases WHERE id = $1`, leaseID).Scan(&leasePeriodStart); err != nil {
		t.Fatal(err)
	}
	boundary := batch
	boundary.BatchID = "ub_boundary_" + suffix
	boundary.TokensIn, boundary.TokensOut, boundary.TokensCache = 0, 0, 0
	boundary.WindowStart = leasePeriodStart
	boundary.WindowEnd = leasePeriodStart.Add(time.Second)
	if res, err := nodesSvc.ReportUsageBatch(ctx, nodeID, boundary); err != nil || !res.Accepted {
		t.Fatalf("period_start boundary batch = %+v err=%v", res, err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM usage_batches WHERE node_id = $1 AND batch_id = $2`, nodeID, boundary.BatchID); err != nil {
		t.Fatal(err)
	}
	// Terminated lease state is rejected.
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'terminated' WHERE id = $1`, leaseID); err != nil {
		t.Fatal(err)
	}
	bad = batch
	bad.BatchID = "ub_terminated_" + suffix
	if _, err := nodesSvc.ReportUsageBatch(ctx, nodeID, bad); !errors.Is(err, nodes.ErrInvalidStateTransition) {
		t.Fatalf("terminated lease error = %v, want ErrInvalidStateTransition", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'provisioning' WHERE id = $1`, leaseID); err != nil {
		t.Fatal(err)
	}
	// Region mismatch between node and lease is rejected.
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('us-east', 'USD', 'America/New_York', 'US', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET region_id = 'us-east' WHERE id = $1`, leaseID); err != nil {
		t.Fatal(err)
	}
	bad = batch
	bad.BatchID = "ub_region_" + suffix
	if _, err := nodesSvc.ReportUsageBatch(ctx, nodeID, bad); !errors.Is(err, region.ErrRegionMismatch) {
		t.Fatalf("region mismatch error = %v, want REGION_MISMATCH", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET region_id = 'cn-gd' WHERE id = $1`, leaseID); err != nil {
		t.Fatal(err)
	}

	// Worker ingest: 30M input * 2 CNY/1M = 60.00 priced, capped at 50.00 daily
	// cap, 10.00 absorbed; lease throttled and flag pushed in desired state.
	billingSvc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: nowFunc})
	if err != nil {
		t.Fatal(err)
	}
	results, err := billingSvc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("RunUsageIngest: %v", err)
	}
	var found *billing.UsageIngestResult
	for i := range results {
		if results[i].LeaseID == leaseID {
			found = &results[i]
		}
	}
	if found == nil {
		t.Fatalf("ingest results missing lease %s: %+v", leaseID, results)
	}
	if found.Charged.ValueString() != "50.00" || found.Absorbed.ValueString() != "10.00" || !found.Throttled {
		t.Fatalf("ingest result = %+v", found)
	}
	desired, err := nodesSvc.DesiredState(ctx, nodeID)
	if err != nil || desired.Assignment == nil {
		t.Fatalf("DesiredState = %+v err=%v", desired, err)
	}
	if !desired.Assignment.UsageThrottled {
		t.Fatal("desired state assignment does not carry usage_throttled=true at 100% cap")
	}

	// Next local day clears the throttle flag and pushes false to the node.
	now = time.Date(2026, 12, 18, 16, 5, 0, 0, time.UTC) // 2026-12-19 00:05 Asia/Shanghai
	if _, err := billingSvc.RunUsageIngest(ctx); err != nil {
		t.Fatalf("next-day RunUsageIngest: %v", err)
	}
	desired, err = nodesSvc.DesiredState(ctx, nodeID)
	if err != nil || desired.Assignment == nil || desired.Assignment.UsageThrottled {
		t.Fatalf("desired state after local day rollover = %+v err=%v", desired, err)
	}
}

// TestInt_PendingBatchFailClosedWithoutPlatformSigner pins the B1-08
// replacement of the B1-06 "pending read stays lease-only" contract
// (DECISIONS B1-06(8), superseded): the pending read now covers contract
// (pool) batches too, and a worker without a platform signing key fails
// closed on them — the lease batch is still ingested, the contract batch
// stays pending with no charge and no extra wallet movement, and the tick
// returns ErrNoPlatformSigner until the signer is configured, at which
// point the contract batch is billed.
func TestInt_PendingBatchFailClosedWithoutPlatformSigner(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	nowFunc := func() time.Time { return now }
	suffix := fmt.Sprintf("leaseonly_%d", time.Now().UnixNano())

	// Lease side: fixture + signed lease attached to one node, one batch.
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)
	// newPoolIntService carries the RecipeResolver: without it
	// CreatePoolDeployment below hard-fails ("recipe catalog is required").
	nodesSvc := newPoolIntService(t, pool, now)
	leaseNode := "nd_lo_lease_" + suffix
	if _, err := nodesSvc.Register(ctx, nodes.RegisterInput{
		ID: leaseNode, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform,
		CertFp: "sha256:" + strings.Repeat("be", 32),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET node_id = $1, state = 'active' WHERE id = $2`, leaseNode, leaseID); err != nil {
		t.Fatal(err)
	}
	leaseBatchID := "ub_lo_lease_" + suffix
	if res, err := nodesSvc.ReportUsageBatch(ctx, leaseNode, nodes.UsageBatchInput{
		BatchID: leaseBatchID, LeaseID: leaseID,
		TokensIn: 100_000, TokensOut: 0, TokensCache: 0,
		WindowStart: now, WindowEnd: now.Add(time.Second),
	}); err != nil || !res.Accepted {
		t.Fatalf("lease batch = %+v err=%v", res, err)
	}

	// Pool side: deployment + signed flow contract + session + contract batch.
	poolNode := "nd_lo_pool_" + suffix
	ca := newTestCA(t)
	poolCert := ca.issue(t, poolNode, true)
	if _, err := nodesSvc.Register(ctx, nodes.RegisterInput{
		ID: poolNode, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform,
		CertFp: nodes.CertFingerprint(poolCert),
	}); err != nil {
		t.Fatal(err)
	}
	dep, err := nodesSvc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
		NodeID: poolNode, RegionID: "cn-gd", NodeClass: "dgx-spark-128g", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	})
	if err != nil {
		t.Fatalf("create pool deployment: %v", err)
	}
	if _, err := nodesSvc.ReportPoolHealthcheck(ctx, poolNode, dep.ID, true); err != nil {
		t.Fatalf("activate pool deployment: %v", err)
	}
	contractID, poolKeyID := seedPoolFlowContract(t, ctx, pool, "lo"+suffix, now)
	seedTokenSession(t, ctx, pool, "ts_lo_"+suffix, contractID, poolKeyID, dep.ID, now, now.Add(time.Hour), false)
	contractBatchID := "ub_lo_contract_" + suffix
	if res, err := nodesSvc.ReportUsageBatch(ctx, poolNode, nodes.UsageBatchInput{
		BatchID: contractBatchID, ContractID: contractID, SessionID: "ts_lo_" + suffix,
		TokensIn: 50_000, TokensOut: 0, TokensCache: 0,
		WindowStart: now, WindowEnd: now.Add(time.Second),
	}); err != nil || !res.Accepted {
		t.Fatalf("contract batch = %+v err=%v", res, err)
	}

	walletID := f.walletID
	var balanceBefore string
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, walletID).Scan(&balanceBefore); err != nil {
		t.Fatal(err)
	}
	// chargeTotal sums one owner's charges (lease filter or contract filter).
	chargeTotal := func(leaseIDFilter, contractIDFilter string) string {
		t.Helper()
		var (
			total string
			err   error
		)
		if leaseIDFilter != "" {
			err = pool.QueryRow(ctx, `SELECT coalesce(sum(amount), 0)::text FROM charges WHERE lease_id = $1`, leaseIDFilter).Scan(&total)
		} else {
			err = pool.QueryRow(ctx, `SELECT coalesce(sum(amount), 0)::text FROM charges WHERE contract_id = $1`, contractIDFilter).Scan(&total)
		}
		if err != nil {
			t.Fatalf("charge total: %v", err)
		}
		return total
	}
	// walletDeltaIs asserts balance + delta == balanceBefore (exact numeric,
	// no float).
	walletDeltaIs := func(delta string) {
		t.Helper()
		var ok bool
		if err := pool.QueryRow(ctx, `SELECT (balance::numeric + $2::numeric) = $3::numeric FROM wallets WHERE id = $1`,
			walletID, delta, balanceBefore).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Fatalf("wallet delta %s does not reconcile with balance before %s", delta, balanceBefore)
		}
	}

	// Tick 1 (no platform signer): the lease batch is ingested; the contract
	// batch fails closed (ErrNoPlatformSigner) and stays pending with no
	// charge and no wallet movement beyond the lease charge.
	billingSvc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: nowFunc})
	if err != nil {
		t.Fatal(err)
	}
	results, err := billingSvc.RunUsageIngest(ctx)
	if !errors.Is(err, billing.ErrNoPlatformSigner) {
		t.Fatalf("tick1 err = %v, want ErrNoPlatformSigner (fail closed)", err)
	}
	if len(results) != 1 || results[0].LeaseID != leaseID || results[0].ContractID != "" {
		t.Fatalf("tick1 results = %+v, want exactly the lease batch", results)
	}
	leaseCharge := chargeTotal(leaseID, "")
	if got := chargeTotal("", contractID); got != "0" {
		t.Fatalf("contract charges after unsigned tick = %s, want none", got)
	}
	walletDeltaIs(leaseCharge)

	// Tick 2 (still no signer): stable fail-closed — same error, no double
	// ingest of the lease, contract batch still pending.
	results, err = billingSvc.RunUsageIngest(ctx)
	if !errors.Is(err, billing.ErrNoPlatformSigner) {
		t.Fatalf("tick2 err = %v, want ErrNoPlatformSigner", err)
	}
	if len(results) != 0 {
		t.Fatalf("tick2 results = %+v, want none (lease already ingested, contract still pending)", results)
	}
	var leaseIngested, contractPending int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM usage_batches WHERE node_id = $1 AND batch_id = $2 AND ingested_at IS NOT NULL`, leaseNode, leaseBatchID).Scan(&leaseIngested); err != nil {
		t.Fatal(err)
	}
	if leaseIngested != 1 {
		t.Fatalf("lease batch ingested rows = %d, want 1", leaseIngested)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM usage_batches WHERE node_id = $1 AND batch_id = $2 AND ingested_at IS NULL`, poolNode, contractBatchID).Scan(&contractPending); err != nil {
		t.Fatal(err)
	}
	if contractPending != 1 {
		t.Fatalf("contract batch still pending rows = %d, want 1", contractPending)
	}
	walletDeltaIs(leaseCharge)

	// Tick 3 (signer configured — the same key seedPoolFlowContract signed
	// with): the contract batch is now billed; no error; the wallet delta is
	// exactly lease + contract charges.
	signer, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	billingSvc, err = billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: nowFunc, PlatformSigner: signer})
	if err != nil {
		t.Fatal(err)
	}
	results, err = billingSvc.RunUsageIngest(ctx)
	if err != nil {
		t.Fatalf("tick3 with signer: %v", err)
	}
	if len(results) != 1 || results[0].ContractID != contractID || results[0].LeaseID != "" {
		t.Fatalf("tick3 results = %+v, want exactly the contract batch", results)
	}
	// 50k input tokens at the cn-gd DeepSeek-V4.1-Flash price (2.00 CNY/1M)
	// = exactly 0.10 CNY.
	if results[0].Charged.ValueString() != "0.10" || results[0].Currency != "CNY" {
		t.Fatalf("tick3 charged = %s %s, want 0.10 CNY", results[0].Charged.ValueString(), results[0].Currency)
	}
	// numeric(20,6)::text renders with six decimals.
	if got := chargeTotal("", contractID); got != "0.100000" {
		t.Fatalf("contract charges after signed tick = %s, want 0.100000", got)
	}
	var contractIngested int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM usage_batches WHERE node_id = $1 AND batch_id = $2 AND ingested_at IS NOT NULL`, poolNode, contractBatchID).Scan(&contractIngested); err != nil {
		t.Fatal(err)
	}
	if contractIngested != 1 {
		t.Fatalf("contract batch ingested rows = %d, want 1", contractIngested)
	}
	// The lease wallet is untouched by tick 3 (only the lease charge from
	// tick 1 moved it); the flow charge landed on the pool contract's
	// wallet.
	walletDeltaIs(leaseCharge)
	poolWalletID := "w_pf_lo" + suffix
	var poolBalance string
	if err := pool.QueryRow(ctx, `SELECT balance::text FROM wallets WHERE id = $1`, poolWalletID).Scan(&poolBalance); err != nil {
		t.Fatal(err)
	}
	// Pool contract wallet seeded at 1000.00; 1000.00 - 0.10 = 999.90.
	if poolBalance != "999.900000" {
		t.Fatalf("pool wallet balance = %s, want 999.900000 (1000.00 - 0.10 flow charge)", poolBalance)
	}
}

// TestInt_UndeclaredSelfUseViolationDedupeAndFailOpen pins the B3-04 §6.15
// undeclared-self-use recording (DECISIONS B3-04(7)): runtime use on an OWNED
// node outside ANY declared window is exactly one deduped reputation
// 'violation' per usage batch (ref_id = batch_id, one event, no drain); a
// batch covered by a declared window records nothing; use AFTER the covering
// window is cancelled records (no tenant-use exemption — a cancelled window
// withdraws the coverage); a replayed batch never double-counts (its response
// is Accepted:false/Duplicate:true); a platform (unowned) node never
// records; and an unknown region zone fails OPEN for the record — an
// uncheckable calendar must never mint a false violation (the admission gate
// stays the fail-closed authority).
func TestInt_UndeclaredSelfUseViolationDedupeAndFailOpen(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("undself_%d", time.Now().UnixNano())
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)

	nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ownerID := f.userID
	nodeID := "nd_undself_" + suffix
	if _, err := nodesSvc.Register(ctx, nodes.RegisterInput{
		ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform,
		CertFp: "sha256:" + strings.Repeat("ae", 32),
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET node_id = $1, state = 'active' WHERE id = $2`, nodeID, leaseID); err != nil {
		t.Fatalf("attach node: %v", err)
	}
	// The node is owned by the fixture user: the undeclared-self-use path
	// only exists for owned nodes.
	if _, err := pool.Exec(ctx, `UPDATE nodes SET owner_id = $2 WHERE id = $1`, nodeID, ownerID); err != nil {
		t.Fatalf("set owner: %v", err)
	}

	violations := func() (int, string) {
		t.Helper()
		var n int
		var ref string
		if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(min(ref_id), '') FROM lessor_reputation_events
			WHERE owner_id = $1 AND kind = 'violation'`, ownerID).Scan(&n, &ref); err != nil {
			t.Fatalf("count violations: %v", err)
		}
		return n, ref
	}
	useEvents := func(node string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = $1 AND payload->>'node_id' = $2`,
			nodes.EventUndeclaredSelfUse, node).Scan(&n); err != nil {
			t.Fatalf("count events: %v", err)
		}
		return n
	}
	report := func(node, batchID string, ws, we time.Time) {
		t.Helper()
		res, err := nodesSvc.ReportUsageBatch(ctx, node, nodes.UsageBatchInput{
			BatchID: batchID, LeaseID: leaseID,
			TokensIn: 1_000_000, TokensOut: 0, TokensCache: 0,
			WindowStart: ws, WindowEnd: we,
		})
		if err != nil || !res.Accepted {
			t.Fatalf("ReportUsageBatch %s = %+v err=%v", batchID, res, err)
		}
	}

	// (1) Uncovered use on an owned node: exactly one deduped violation with
	// ref_id = batch_id and one platform-scoped event. The node is NOT
	// drained on this path (no drain window may appear).
	report(nodeID, "ub_uncov_"+suffix, now, now.Add(time.Second))
	if n, ref := violations(); n != 1 || ref != "ub_uncov_"+suffix {
		t.Fatalf("violations after uncovered batch = %d ref=%q, want 1 / the batch id", n, ref)
	}
	if n := useEvents(nodeID); n != 1 {
		t.Fatalf("node.undeclared_self_use events = %d, want 1", n)
	}
	var drainCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM node_availability WHERE node_id = $1 AND status IN ('draining','drained','active')`, nodeID).
		Scan(&drainCount); err != nil || drainCount != 0 {
		t.Fatalf("drain windows = %d err=%v, want 0 (a violation is never drained)", drainCount, err)
	}

	// (2) Replay of the SAME batch: the idempotent insert is a no-op
	// (ON CONFLICT DO NOTHING) -> Accepted:false, Duplicate:true. The
	// undeclared-self-use record runs only for a NEW row (rows == 1), so a
	// replay never double-counts.
	replay, err := nodesSvc.ReportUsageBatch(ctx, nodeID, nodes.UsageBatchInput{
		BatchID: "ub_uncov_" + suffix, LeaseID: leaseID,
		TokensIn: 1_000_000, TokensOut: 0, TokensCache: 0,
		WindowStart: now, WindowEnd: now.Add(time.Second),
	})
	if err != nil || replay.Accepted || !replay.Duplicate {
		t.Fatalf("replay = %+v err=%v, want Accepted:false Duplicate:true", replay, err)
	}
	if n, _ := violations(); n != 1 {
		t.Fatalf("violations after replay = %d, want 1 (deduped by batch id)", n)
	}
	if n := useEvents(nodeID); n != 1 {
		t.Fatalf("events after replay = %d, want 1", n)
	}

	// (3) Use inside a DECLARED self_use window is covered -> no violation.
	if _, err := pool.Exec(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, starts_at, ends_at, status, min_lead_hours, created_at, updated_at)
		VALUES ($1, $2, $3, 'self_use', $4, $5, 'declared', 0, $6, $6)`,
		"na_undself_"+suffix, nodeID, ownerID, now.Add(2*time.Minute), now.Add(4*time.Minute), now); err != nil {
		t.Fatalf("declare self_use window: %v", err)
	}
	report(nodeID, "ub_cov_"+suffix, now.Add(3*time.Minute), now.Add(3*time.Minute+time.Second))
	if n, _ := violations(); n != 1 {
		t.Fatalf("violations after covered batch = %d, want 1 (covered use is not undeclared)", n)
	}

	// (4) The owner CANCELS the covering window: later use on the still-
	// assigned tenant lease is uncovered -> exactly ONE more violation.
	// There is no "a tenant lease exists" exemption — a cancelled window
	// withdraws the coverage, so use after it is undeclared by definition
	// (DECISIONS B3-04 fix round 2). The admission gate stays the
	// fail-closed authority for NEW assignments; the record is a reputation
	// signal, never a drain.
	if _, err := pool.Exec(ctx, `UPDATE node_availability SET status = 'cancelled' WHERE id = $1`, "na_undself_"+suffix); err != nil {
		t.Fatalf("cancel self_use window: %v", err)
	}
	report(nodeID, "ub_cancel_"+suffix, now.Add(4*time.Minute+30*time.Second), now.Add(4*time.Minute+30*time.Second+time.Second))
	if n, _ := violations(); n != 2 {
		t.Fatalf("violations after covered-window cancel = %d, want 2 (no tenant-use exemption after coverage cancel)", n)
	}
	if n := useEvents(nodeID); n != 2 {
		t.Fatalf("events after cancel batch = %d, want 2", n)
	}

	// (5) Platform node (no owner): never records, even for uncovered use.
	platformNode := "nd_undself_plat_" + suffix
	if _, err := nodesSvc.Register(ctx, nodes.RegisterInput{
		ID: platformNode, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform,
		CertFp: "sha256:" + strings.Repeat("af", 32),
	}); err != nil {
		t.Fatalf("Register platform node: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET node_id = $1 WHERE id = $2`, platformNode, leaseID); err != nil {
		t.Fatalf("attach platform node: %v", err)
	}
	report(platformNode, "ub_plat_"+suffix, now.Add(time.Minute), now.Add(time.Minute+time.Second))
	if n, _ := violations(); n != 2 {
		t.Fatalf("violations after platform batch = %d, want 2 (platform nodes are never recorded — the two are the earlier owned-node batches)", n)
	}

	// (6) Unknown region zone: fail OPEN for the reputation record — the
	// batch is accepted and NO violation is minted (an uncheckable calendar
	// must never produce a false positive).
	badRegion := "zz-bad_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, 'CNY', 'Not/AZone', 'XX', true)`, badRegion); err != nil {
		t.Fatalf("seed bad-zone region: %v", err)
	}
	badNode := "nd_undself_badtz_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ($1, $2, 'dgx-spark-128g', 'same_city', 'platform', $3, 'available', $4)`,
		badNode, badRegion, "certfp_"+badNode, ownerID); err != nil {
		t.Fatalf("seed bad-zone node: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET region_id = $2, node_id = $3 WHERE id = $1`, leaseID, badRegion, badNode); err != nil {
		t.Fatalf("move lease to bad-zone region: %v", err)
	}
	report(badNode, "ub_badtz_"+suffix, now.Add(90*time.Second), now.Add(90*time.Second+time.Second))
	if n, _ := violations(); n != 2 {
		t.Fatalf("violations after unknown-zone batch = %d, want 2 (unknown zone fails open for the record)", n)
	}
}
