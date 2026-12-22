package nodes_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/nodes"
)

func TestInt_ReportRequestOutcomesRetryStoresOneRowAndGuards(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("out%d", time.Now().UnixNano())
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	svc := newPoolIntService(t, pool, now)
	nodeA := registerPoolNode(t, ctx, pool, svc, "a"+suffix)
	nodeB := registerPoolNode(t, ctx, pool, svc, "b"+suffix)
	depA, err := svc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
		NodeID: nodeA, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	})
	if err != nil {
		t.Fatalf("CreatePoolDeployment A: %v", err)
	}
	depB, err := svc.CreatePoolDeployment(ctx, nodes.CreatePoolDeploymentInput{
		NodeID: nodeB, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
	})
	if err != nil {
		t.Fatalf("CreatePoolDeployment B: %v", err)
	}
	in := nodes.RequestOutcomeInput{
		BatchID:      "ro_" + suffix,
		DeploymentID: depA.ID,
		WindowStart:  now.Add(-time.Minute),
		WindowEnd:    now,
		OKCount:      5, HTTP5xxCount: 1, TimeoutCount: 2, BrokenCount: 3, TooBusyCount: 4,
	}
	res, err := svc.ReportRequestOutcomes(ctx, nodeA, in)
	if err != nil || !res.Accepted || res.Duplicate || res.BatchID != in.BatchID || res.DeploymentID != depA.ID {
		t.Fatalf("first report = %+v err=%v", res, err)
	}
	// A retry with the same batch_id stores exactly one row.
	dup, err := svc.ReportRequestOutcomes(ctx, nodeA, in)
	if err != nil || dup.Accepted || !dup.Duplicate {
		t.Fatalf("retry report = %+v err=%v", dup, err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*)::int FROM gateway_outcomes WHERE node_id = $1 AND batch_id = $2`, nodeA, in.BatchID); n != 1 {
		t.Fatalf("gateway_outcomes rows = %d, want 1", n)
	}
	var ok, h5, to, broken, busy int
	if err := pool.QueryRow(ctx, `SELECT ok_count, http_5xx_count, timeout_count, broken_count, too_busy_count
		FROM gateway_outcomes WHERE node_id = $1 AND batch_id = $2`, nodeA, in.BatchID).Scan(&ok, &h5, &to, &broken, &busy); err != nil {
		t.Fatalf("read stored outcome: %v", err)
	}
	if ok != 5 || h5 != 1 || to != 2 || broken != 3 || busy != 4 {
		t.Fatalf("stored counts = %d/%d/%d/%d/%d, want 5/1/2/3/4", ok, h5, to, broken, busy)
	}

	// Another node's deployment is refused with no row.
	cross := in
	cross.BatchID = "ro_cross_" + suffix
	cross.DeploymentID = depB.ID
	if _, err := svc.ReportRequestOutcomes(ctx, nodeA, cross); !errors.Is(err, nodes.ErrNodeNotAssigned) {
		t.Fatalf("cross-node deployment err = %v, want ErrNodeNotAssigned", err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*)::int FROM gateway_outcomes WHERE node_id = $1 AND batch_id = $2`, nodeA, cross.BatchID); n != 0 {
		t.Fatalf("cross-node batch rows = %d, want 0", n)
	}

	// Window over 10 minutes is refused.
	over := in
	over.BatchID = "ro_over_" + suffix
	over.WindowStart = now.Add(-10*time.Minute - time.Second)
	if _, err := svc.ReportRequestOutcomes(ctx, nodeA, over); !errors.Is(err, nodes.ErrInvalidNode) {
		t.Fatalf("over-10m window err = %v, want ErrInvalidNode", err)
	}
	// Window more than 5 minutes in the future is refused.
	future := in
	future.BatchID = "ro_future_" + suffix
	future.WindowStart = now.Add(5*time.Minute + time.Second)
	future.WindowEnd = now.Add(6*time.Minute + time.Second)
	if _, err := svc.ReportRequestOutcomes(ctx, nodeA, future); !errors.Is(err, nodes.ErrInvalidNode) {
		t.Fatalf("future window err = %v, want ErrInvalidNode", err)
	}
	// Window more than 10 minutes in the past is refused (B5-03 review LOW):
	// a valid cert node cannot backdate evidence rows.
	stale := in
	stale.BatchID = "ro_stale_" + suffix
	stale.WindowStart = now.Add(-11 * time.Minute)
	stale.WindowEnd = now.Add(-10*time.Minute - time.Second)
	if _, err := svc.ReportRequestOutcomes(ctx, nodeA, stale); !errors.Is(err, nodes.ErrInvalidNode) {
		t.Fatalf("stale window err = %v, want ErrInvalidNode", err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*)::int FROM gateway_outcomes WHERE node_id = $1 AND batch_id = $2`, nodeA, stale.BatchID); n != 0 {
		t.Fatalf("stale outcome rows = %d, want 0", n)
	}
	// A missing deployment is the no-oracle 404 family.
	missing := in
	missing.BatchID = "ro_missing_" + suffix
	missing.DeploymentID = "pd_missing_" + suffix
	if _, err := svc.ReportRequestOutcomes(ctx, nodeA, missing); !errors.Is(err, nodes.ErrPoolNotFound) {
		t.Fatalf("missing deployment err = %v, want ErrPoolNotFound", err)
	}
	if n := countRows(t, ctx, pool, `SELECT count(*)::int FROM gateway_outcomes WHERE node_id = $1 AND batch_id = $2`, nodeA, missing.BatchID); n != 0 {
		t.Fatalf("missing deployment outcome rows = %d, want 0", n)
	}
	// Negative counts are refused.
	neg := in
	neg.BatchID = "ro_neg_" + suffix
	neg.OKCount = -1
	if _, err := svc.ReportRequestOutcomes(ctx, nodeA, neg); !errors.Is(err, nodes.ErrInvalidNode) {
		t.Fatalf("negative count err = %v, want ErrInvalidNode", err)
	}
}

func TestInt_NodeReportUsageBatchStreamingStored(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("stream%d", time.Now().UnixNano())
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)
	svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "nd_stream_" + suffix
	ca := newTestCA(t)
	cert := ca.issue(t, nodeID, true)
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform,
		CertFp: nodes.CertFingerprint(cert),
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if state, err := svc.Heartbeat(ctx, nodeID, 0); err != nil || state.Assignment == nil || state.Assignment.LeaseID != leaseID {
		t.Fatalf("heartbeat assignment=%+v err=%v", state.Assignment, err)
	}
	base := nodes.UsageBatchInput{
		LeaseID: leaseID, TokensIn: 10, TokensOut: 5,
		WindowStart: now, WindowEnd: now.Add(time.Second),
	}
	// Old-style batch without streaming is accepted and stored as NULL.
	oldStyle := base
	oldStyle.BatchID = "ub_old_" + suffix
	if res, err := svc.ReportUsageBatch(ctx, nodeID, oldStyle); err != nil || !res.Accepted {
		t.Fatalf("old-style batch = %+v err=%v", res, err)
	}
	var streamingNull bool
	if err := pool.QueryRow(ctx, `SELECT streaming IS NULL FROM usage_batches WHERE node_id = $1 AND batch_id = $2`,
		nodeID, oldStyle.BatchID).Scan(&streamingNull); err != nil || !streamingNull {
		t.Fatalf("old-style streaming IS NULL = %v err=%v, want true", streamingNull, err)
	}
	// An explicit streaming flag is stored as given.
	yes := true
	streaming := base
	streaming.BatchID = "ub_stream_" + suffix
	streaming.Streaming = &yes
	if res, err := svc.ReportUsageBatch(ctx, nodeID, streaming); err != nil || !res.Accepted {
		t.Fatalf("streaming batch = %+v err=%v", res, err)
	}
	var stored bool
	if err := pool.QueryRow(ctx, `SELECT streaming FROM usage_batches WHERE node_id = $1 AND batch_id = $2`,
		nodeID, streaming.BatchID).Scan(&stored); err != nil || !stored {
		t.Fatalf("streaming stored = %v err=%v, want true", stored, err)
	}
	no := false
	nonStreaming := base
	nonStreaming.BatchID = "ub_nonstream_" + suffix
	nonStreaming.Streaming = &no
	if res, err := svc.ReportUsageBatch(ctx, nodeID, nonStreaming); err != nil || !res.Accepted {
		t.Fatalf("non-streaming batch = %+v err=%v", res, err)
	}
	var storedFalse bool
	if err := pool.QueryRow(ctx, `SELECT streaming IS FALSE FROM usage_batches WHERE node_id = $1 AND batch_id = $2`,
		nodeID, nonStreaming.BatchID).Scan(&storedFalse); err != nil || !storedFalse {
		t.Fatalf("non-streaming stored IS FALSE = %v err=%v, want true", storedFalse, err)
	}
}
