package nodes_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/billing"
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
