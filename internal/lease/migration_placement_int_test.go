package lease_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
)

func migrationCertFP(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestInt_MigrationOfferPlacementTargetNode(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	t0 := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	outageExec(t, ctx, pool, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`)
	userID, walletID, agentID := "u_mig_"+suffix, "w_mig_"+suffix, "ag_mig_"+suffix
	outageExec(t, ctx, pool, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, t0)
	outageExec(t, ctx, pool, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES ($1, $2, 'cn-gd', 'CNY', 0, 0)`, walletID, userID)
	outageExec(t, ctx, pool, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'mig test', '\x01', $3, 'active', $4)`, agentID, walletID, "ed25519:mig"+suffix, t0)
	sourceID, targetID := "nd_mig_src_"+suffix, "nd_mig_tgt_"+suffix
	fp := migrationCertFP
	outageExec(t, ctx, pool, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'offline', $5),
		       ($3, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $4, 'available', $6)`,
		sourceID, fp("src"+suffix), targetID, fp("tgt"+suffix), t0, t0.Add(59*time.Minute))
	lt := "ls_mig" + suffix
	ct := "ct_mig" + suffix
	body, hash := outageContract(t, walletID, agentID, ct, "dgx-spark-128g", t0, 0)
	outageExec(t, ctx, pool, `INSERT INTO leases
		(id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status, period_start, period_end, version, created_at)
		VALUES ($1, $2, $3, 'cn-gd', $4, $5, 'active', 'ok', $6, $7, 0, $6)`,
		lt, walletID, agentID, sourceID, ct, t0, t0.Add(24*time.Hour))
	outageExec(t, ctx, pool, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1, $2, 'lease', $3, $4, 'cn-gd', $5::jsonb, $6)`,
		ct, lt, walletID, agentID, string(body), hash)
	clock := t0.Add(60 * time.Minute)
	svc, err := lease.NewRenewalService(pool, pricing.DefaultCatalog(), lease.Config{
		AppBaseURL: "https://app.ql.example", Now: func() time.Time { return clock },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RunOutageMigrationOffers(ctx); err != nil {
		t.Fatalf("RunOutageMigrationOffers: %v", err)
	}
	var offerID string
	var target sql.NullString
	if err := pool.QueryRow(ctx, `SELECT id, target_node_id FROM migration_offers WHERE lease_id = $1`, lt).Scan(&offerID, &target); err != nil {
		t.Fatalf("query offer: %v", err)
	}
	if !target.Valid || target.String != targetID {
		t.Fatalf("offer target = %+v, want %s", target, targetID)
	}

	res, err := svc.RequestMigration(ctx, lt, agentID)
	if err != nil {
		t.Fatalf("RequestMigration accept: %v", err)
	}
	if res.LeaseID != lt || res.From != lease.StateActive || res.To != lease.StateActive ||
		res.Version != 2 || res.EventType != "lease.migrated" || res.LedgerSeq <= 0 {
		t.Fatalf("migration placement result = %+v", res)
	}
	var state, nodeID string
	var version int
	if err := pool.QueryRow(ctx, `SELECT state, node_id, version FROM leases WHERE id = $1`, lt).Scan(&state, &nodeID, &version); err != nil {
		t.Fatalf("query lease: %v", err)
	}
	if state != "active" || nodeID != targetID || version != 2 {
		t.Fatalf("lease after placement = state %q node %q version %d, want active/%s/2", state, nodeID, version, targetID)
	}
	var targetStatus, sourceStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, targetID).Scan(&targetStatus); err != nil || targetStatus != nodes.NodeStatusAssigned {
		t.Fatalf("target node status = %q err=%v, want assigned", targetStatus, err)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, sourceID).Scan(&sourceStatus); err != nil || sourceStatus != nodes.NodeStatusOffline {
		t.Fatalf("source node status = %q err=%v, want offline", sourceStatus, err)
	}
	var accepted, placed sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT accepted_at, placed_at FROM migration_offers WHERE id = $1`, offerID).Scan(&accepted, &placed); err != nil {
		t.Fatalf("query placed offer: %v", err)
	}
	if !accepted.Valid || !placed.Valid || !accepted.Time.Equal(clock) || !placed.Time.Equal(clock) {
		t.Fatalf("offer accepted=%v placed=%v, want both %v", accepted, placed, clock)
	}
	var ledgerBody, eventPayload []byte
	if err := pool.QueryRow(ctx, `SELECT body FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.migrated'`, lt).Scan(&ledgerBody); err != nil {
		t.Fatalf("query lease.migrated ledger: %v", err)
	}
	var led struct {
		LeaseID    string `json:"lease_id"`
		OfferID    string `json:"offer_id"`
		FromNodeID string `json:"from_node_id"`
		ToNodeID   string `json:"to_node_id"`
		Version    int    `json:"version"`
		Trigger    string `json:"trigger"`
	}
	if err := json.Unmarshal(ledgerBody, &led); err != nil || led.LeaseID != lt || led.OfferID != offerID ||
		led.FromNodeID != sourceID || led.ToNodeID != targetID || led.Version != 2 || led.Trigger != "migration_placed" {
		t.Fatalf("lease.migrated ledger body = %s err=%v", ledgerBody, err)
	}
	if err := pool.QueryRow(ctx, `SELECT payload FROM events WHERE wallet_id = $1 AND type = 'lease.migrated' AND payload->>'lease_id' = $2`,
		walletID, lt).Scan(&eventPayload); err != nil {
		t.Fatalf("query lease.migrated event: %v", err)
	}
	var audits, migratedLedger int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'lease.migrated' AND result = 'migration_placed' AND ledger_seq = $2`,
		agentID, res.LedgerSeq).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("lease.migrated audits = %d err=%v, want 1", audits, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.migrated'`, lt).Scan(&migratedLedger); err != nil || migratedLedger != 1 {
		t.Fatalf("lease.migrated ledger rows = %d err=%v, want 1", migratedLedger, err)
	}
}

func TestInt_MigrationOfferPlacementBlockedWhenTargetUnavailable(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	t0 := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	outageExec(t, ctx, pool, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`)
	userID, walletID, agentID := "u_migb_"+suffix, "w_migb_"+suffix, "ag_migb_"+suffix
	outageExec(t, ctx, pool, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, t0)
	outageExec(t, ctx, pool, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES ($1, $2, 'cn-gd', 'CNY', 0, 0)`, walletID, userID)
	outageExec(t, ctx, pool, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'mig block test', '\x02', $3, 'active', $4)`, agentID, walletID, "ed25519:migb"+suffix, t0)
	sourceID, targetID := "nd_migb_src_"+suffix, "nd_migb_tgt_"+suffix
	fp := migrationCertFP
	outageExec(t, ctx, pool, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'offline', $5),
		       ($3, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $4, 'available', $6)`,
		sourceID, fp("bsrc"+suffix), targetID, fp("btgt"+suffix), t0, t0.Add(59*time.Minute))
	lt, ct := "ls_migb"+suffix, "ct_migb"+suffix
	body, hash := outageContract(t, walletID, agentID, ct, "dgx-spark-128g", t0, 0)
	outageExec(t, ctx, pool, `INSERT INTO leases
		(id, wallet_id, agent_id, region_id, node_id, contract_id, state, sla_status, period_start, period_end, version, created_at)
		VALUES ($1, $2, $3, 'cn-gd', $4, $5, 'active', 'ok', $6, $7, 0, $6)`,
		lt, walletID, agentID, sourceID, ct, t0, t0.Add(24*time.Hour))
	outageExec(t, ctx, pool, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1, $2, 'lease', $3, $4, 'cn-gd', $5::jsonb, $6)`,
		ct, lt, walletID, agentID, string(body), hash)
	clock := t0.Add(60 * time.Minute)
	svc, err := lease.NewRenewalService(pool, pricing.DefaultCatalog(), lease.Config{
		AppBaseURL: "https://app.ql.example", Now: func() time.Time { return clock },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RunOutageMigrationOffers(ctx); err != nil {
		t.Fatalf("RunOutageMigrationOffers: %v", err)
	}
	// The target becomes busy before the lessee accepts the offer.
	outageExec(t, ctx, pool, `UPDATE nodes SET status = 'assigned' WHERE id = $1`, targetID)
	if _, err := svc.RequestMigration(ctx, lt, agentID); !errors.Is(err, lease.ErrMigrationPlacementBlocked) {
		t.Fatalf("RequestMigration with busy target err = %v, want ErrMigrationPlacementBlocked", err)
	}
	var state, nodeID string
	var version int
	if err := pool.QueryRow(ctx, `SELECT state, node_id, version FROM leases WHERE id = $1`, lt).Scan(&state, &nodeID, &version); err != nil {
		t.Fatalf("query lease: %v", err)
	}
	if state != "active" || nodeID != sourceID || version != 1 {
		t.Fatalf("lease after blocked placement = state %q node %q version %d, want unchanged active/%s/1", state, nodeID, version, sourceID)
	}
	var placed sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT placed_at FROM migration_offers WHERE lease_id = $1`, lt).Scan(&placed); err != nil || placed.Valid {
		t.Fatalf("blocked offer placed_at = %v err=%v, want NULL", placed, err)
	}
	var migrated int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.migrated'`, lt).Scan(&migrated); err != nil || migrated != 0 {
		t.Fatalf("blocked lease.migrated ledger rows = %d err=%v, want 0", migrated, err)
	}
}
