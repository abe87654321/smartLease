package lease

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/nodes"
)

const (
	// NodeOfflineTimeout is how long a node may go without a heartbeat before
	// the outage sweeper marks it offline (so it stops counting as free
	// capacity). Site-outage migration offers use the stricter signed-contract
	// threshold (sla.site_outage.migrate_offer_after_min, default 60 minutes).
	NodeOfflineTimeout = 2 * time.Minute
	// OutageReasonSiteOutage is the server-owned reason code recorded in
	// migration offer payloads.
	OutageReasonSiteOutage = "SITE_OUTAGE"
	// DefaultMigrateOfferAfterMin is used if a stored contract omits the
	// site-outage threshold (contract validation requires a positive value).
	DefaultMigrateOfferAfterMin = 60
)

// OutageOfferResult describes one same-region migration offer emitted for a
// lease whose node has been down past the contract threshold.
type OutageOfferResult struct {
	LeaseID              string
	OfferID              string
	SourceNodeID         string
	TargetNodeID         string
	Version              int
	LedgerSeq            int64
	EventType            string
	OutageStartedAt      time.Time
	OutageMinutes        int
	MigrateOfferAfterMin int
}

// RunOutageMigrationOffers marks stale nodes offline and offers same-region
// migration for active leases whose node has been down at least the contract's
// sla.site_outage.migrate_offer_after_min (DESIGN.md §4.2/§4.4: outage > 60 min
// → active→active lease.migration_offered at no extra cost, data residency
// preserved). Offers are idempotent per (lease, node, outage start).
func (s *Service) RunOutageMigrationOffers(ctx context.Context) ([]OutageOfferResult, error) {
	now := s.now().UTC()
	if err := s.markStaleNodesOffline(ctx, now); err != nil {
		return nil, err
	}
	readTx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	candidates, err := db.New(readTx).ListActiveLeasesOnOutageNodesForOffer(ctx)
	_ = readTx.Rollback(ctx)
	if err != nil {
		return nil, fmt.Errorf("lease: list outage leases: %w", err)
	}
	results := make([]OutageOfferResult, 0, len(candidates))
	var errs []error
	for _, cand := range candidates {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		res, offered, err := s.offerOutageMigration(ctx, cand.ID, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("lease %s: %w", cand.ID, err))
			continue
		}
		if offered {
			results = append(results, res)
		}
	}
	return results, errors.Join(errs...)
}

func (s *Service) markStaleNodesOffline(ctx context.Context, now time.Time) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	stale, err := q.ListStaleNodesForOffline(ctx, ts(now.Add(-NodeOfflineTimeout)))
	if err != nil {
		return fmt.Errorf("lease: list stale nodes: %w", err)
	}
	changed := false
	for _, node := range stale {
		rows, err := q.SetNodeStatus(ctx, db.SetNodeStatusParams{
			ID: node.ID, Status: node.Status, Status_2: nodes.NodeStatusOffline,
		})
		if err != nil {
			return err
		}
		if rows != 1 {
			continue
		}
		changed = true
		if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
			Action: "node.offline", Result: nullableText(node.ID), CreatedAt: ts(now),
		}); err != nil {
			return err
		}
	}
	if !changed {
		return nil
	}
	return tx.Commit(ctx)
}

type outageOfferPayload struct {
	LeaseID              string    `json:"lease_id"`
	From                 State     `json:"from"`
	To                   State     `json:"to"`
	Trigger              Trigger   `json:"trigger"`
	Version              int       `json:"version"`
	Reason               string    `json:"reason"`
	OfferID              string    `json:"offer_id"`
	SourceNodeID         string    `json:"source_node_id"`
	TargetNodeID         string    `json:"target_node_id,omitempty"`
	SameRegionOnly       bool      `json:"same_region_only"`
	NoExtraCost          bool      `json:"no_extra_cost"`
	OutageStartedAt      time.Time `json:"outage_started_at"`
	OutageMinutes        int       `json:"outage_minutes"`
	MigrateOfferAfterMin int       `json:"migrate_offer_after_min"`
}

func (s *Service) offerOutageMigration(ctx context.Context, leaseID string, now time.Time) (OutageOfferResult, bool, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return OutageOfferResult{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	pre, err := q.GetLeaseByID(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return OutageOfferResult{}, false, ErrLeaseNotFound
		}
		return OutageOfferResult{}, false, err
	}
	if pre.State != StateActive || !pre.NodeID.Valid || pre.NodeID.String == "" {
		return OutageOfferResult{}, false, nil
	}
	nodeRow, err := q.GetNodeByIDForUpdate(ctx, pre.NodeID.String)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return OutageOfferResult{}, false, nil
		}
		return OutageOfferResult{}, false, err
	}
	if nodeRow.Status != nodes.NodeStatusOffline {
		return OutageOfferResult{}, false, nil
	}
	lastHeartbeat := timeFrom(nodeRow.LastHeartbeat)
	if lastHeartbeat.IsZero() {
		return OutageOfferResult{}, false, nil
	}
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return OutageOfferResult{}, false, ErrLeaseNotFound
		}
		return OutageOfferResult{}, false, err
	}
	if leaseRow.State != StateActive || !leaseRow.NodeID.Valid || leaseRow.NodeID.String != nodeRow.ID {
		return OutageOfferResult{}, false, nil
	}
	c, _, err := loadVerifiedContractRead(ctx, q, leaseRow)
	if err != nil {
		return OutageOfferResult{}, false, err
	}
	if c.Region != leaseRow.RegionID {
		return OutageOfferResult{}, false, fmt.Errorf("%w: contract region mismatch", ErrContractInvalid)
	}
	if c.Parties.Lessee.Wallet != leaseRow.WalletID || c.Parties.Lessee.Agent != leaseRow.AgentID {
		return OutageOfferResult{}, false, fmt.Errorf("%w: contract parties mismatch", ErrContractInvalid)
	}
	if !c.SLA.SiteOutage.SameRegionOnly {
		return OutageOfferResult{}, false, fmt.Errorf("%w: contract must require same-region migration", ErrContractInvalid)
	}
	offerAfter := c.SLA.SiteOutage.MigrateOfferAfterMin
	if offerAfter <= 0 {
		offerAfter = DefaultMigrateOfferAfterMin
	}
	outage := now.Sub(lastHeartbeat)
	if outage < time.Duration(offerAfter)*time.Minute {
		return OutageOfferResult{}, false, nil
	}
	exists, err := q.HasMigrationOfferForOutage(ctx, db.HasMigrationOfferForOutageParams{
		LeaseID: leaseRow.ID, NodeID: nodeRow.ID, OutageStartedAt: ts(lastHeartbeat),
	})
	if err != nil {
		return OutageOfferResult{}, false, err
	}
	if exists {
		return OutageOfferResult{}, false, nil
	}

	// Offer a same-region replacement with the same node class, trust level and
	// location class (so price, SLA profile and data terms are unchanged) when
	// one is available; whether or not capacity exists the migration offer is
	// still recorded.
	targetID := ""
	target, err := q.FindReplacementNodeForOutage(ctx, db.FindReplacementNodeForOutageParams{
		RegionID:      nodeRow.RegionID,
		NodeClass:     c.Parties.Lessor.NodeClass,
		Trust:         c.Parties.Lessor.NodeTrust,
		LocationClass: c.Node.LocationClass,
		SourceNodeID:  nodeRow.ID,
		Now:           ts(now),
	})
	if err == nil {
		targetID = target.ID
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return OutageOfferResult{}, false, err
	}

	offerID, err := newID("mo", now)
	if err != nil {
		return OutageOfferResult{}, false, err
	}
	inserted, err := q.InsertMigrationOffer(ctx, db.InsertMigrationOfferParams{
		ID: offerID, LeaseID: leaseRow.ID, NodeID: nodeRow.ID,
		OutageStartedAt: ts(lastHeartbeat), TargetNodeID: nullableText(targetID),
		Reason: OutageReasonSiteOutage, OfferedAt: ts(now),
	})
	if err != nil {
		return OutageOfferResult{}, false, err
	}
	if inserted == 0 {
		return OutageOfferResult{}, false, nil
	}

	tr, err := TransitionFor(State(leaseRow.State), TriggerMigrationOffered)
	if err != nil {
		return OutageOfferResult{}, false, err
	}
	rows, err := q.TransitionLeaseState(ctx, db.TransitionLeaseStateParams{
		ID: leaseRow.ID, State: string(tr.To), State_2: leaseRow.State, Version: leaseRow.Version,
	})
	if err != nil {
		return OutageOfferResult{}, false, err
	}
	if rows != 1 {
		return OutageOfferResult{}, false, fmt.Errorf("%w: lease %s changed concurrently", ErrVersionConflict, leaseRow.ID)
	}
	nextVersion := int(leaseRow.Version) + 1
	outageMinutes := int(outage / time.Minute)
	payload, err := json.Marshal(outageOfferPayload{
		LeaseID: leaseRow.ID, From: State(leaseRow.State), To: tr.To,
		Trigger: tr.Trigger, Version: nextVersion, Reason: OutageReasonSiteOutage,
		OfferID: offerID, SourceNodeID: nodeRow.ID, TargetNodeID: targetID,
		SameRegionOnly: true, NoExtraCost: true,
		OutageStartedAt: lastHeartbeat, OutageMinutes: outageMinutes,
		MigrateOfferAfterMin: offerAfter,
	})
	if err != nil {
		return OutageOfferResult{}, false, err
	}
	entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
		RegionID: leaseRow.RegionID, Kind: tr.Event, RefID: leaseRow.ID,
		Body: payload, CreatedAt: now,
	})
	if err != nil {
		return OutageOfferResult{}, false, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID: leaseRow.WalletID, AgentID: nullableText(leaseRow.AgentID),
		Type: tr.Event, Payload: payload, CreatedAt: ts(now),
	}); err != nil {
		return OutageOfferResult{}, false, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID: nullableText(leaseRow.AgentID), UserID: pgtype.Text{},
		Action: tr.Event, ParamsDigest: entry.Hash[:], Result: nullableText("migration_offered"),
		LedgerSeq: pgtype.Int8{Int64: entry.Seq, Valid: true}, CreatedAt: ts(now),
	}); err != nil {
		return OutageOfferResult{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return OutageOfferResult{}, false, err
	}
	return OutageOfferResult{
		LeaseID: leaseRow.ID, OfferID: offerID, SourceNodeID: nodeRow.ID, TargetNodeID: targetID,
		Version: nextVersion, LedgerSeq: entry.Seq, EventType: tr.Event,
		OutageStartedAt: lastHeartbeat, OutageMinutes: outageMinutes,
		MigrateOfferAfterMin: offerAfter,
	}, true, nil
}
