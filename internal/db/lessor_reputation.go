// Lessor reputation persistence (v1.2 Tier 3, B3-06 — DESIGN §9.3,
// IMPLEMENTATION §6.15, DECISIONS B3-01 fix round 1 + B3-06): the fixed
// event records inside the drain transition transactions, the rolling
// 30-day from-scratch recompute, and the admin dispute record.
package db

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/lessor"
)

// windowReputationEvent maps one guarded calendar transition (by its
// platform event type) to the fixed reputation event, given the window's
// PRE-TRANSITION status (B3-06, DECISIONS B3-06):
//
//	node.self_use_started: prev 'drained'          -> lead_time +1, ref <window>-started
//	                       prev 'declared'/'draining' -> no_show −5, ref <window>
//	node.self_use_ended:   prev 'active'           -> lead_time +1, ref <window>-ended
//	                       prev 'declared'/'draining' -> no_show −5, ref <window>
//	                       prev 'drained'          -> nothing (drained, never started)
//
// Every other transition (node.self_use_draining, node.drain_completed —
// accuracy is recorded separately in ReportDrainComplete) records nothing.
// The pre-transition status is the single source of truth: the guarded
// UPDATE already guarantees one winner, so the mapping is deterministic.
func windowReputationEvent(eventType, prevStatus string) (kind, refSuffix string, record bool) {
	switch eventType {
	case "node.self_use_started":
		switch prevStatus {
		case "drained":
			return lessor.ReputationKindLeadTime, "-started", true
		case "declared", "draining":
			return lessor.ReputationKindNoShow, "", true
		}
	case "node.self_use_ended":
		switch prevStatus {
		case "active":
			return lessor.ReputationKindLeadTime, "-ended", true
		case "declared", "draining":
			return lessor.ReputationKindNoShow, "", true
		}
	}
	return "", "", false
}

// recordReputationEvent inserts one deduped reputation event in the
// caller's transaction (Has BEFORE Insert — the B3-04 dedupe pattern): a
// replayed transition or rerun never double-counts. The fixed kind weight
// is written to `delta` at record time (the worker recomputes the rolling
// score from these rows — DECISIONS B3-01 fix round 1).
func recordReputationEvent(ctx context.Context, q *Queries, ownerID, nodeID, kind, refID string, now time.Time) error {
	delta, err := lessor.ReputationDelta(kind)
	if err != nil {
		return err
	}
	nodeRef := pgtype.Text{}
	if nodeID != "" {
		nodeRef = pgtype.Text{String: nodeID, Valid: true}
	}
	ref := pgtype.Text{String: refID, Valid: true}
	exists, err := q.HasReputationEvent(ctx, HasReputationEventParams{
		OwnerID: ownerID, NodeID: nodeRef, Kind: kind, RefID: ref,
	})
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	return q.InsertReputationEvent(ctx, InsertReputationEventParams{
		OwnerID:   ownerID,
		NodeID:    nodeRef,
		Kind:      kind,
		Delta:     delta,
		RefID:     ref,
		CreatedAt: ts(now),
	})
}

// ListLessorProfileOwners implements lessor.Store (the lessor.reputation
// tick scan — every profile row, deterministic order).
func (s *Store) ListLessorProfileOwners(ctx context.Context) ([]string, error) {
	return s.q.ListLessorProfileOwners(ctx)
}

// RecomputeLessorReputation implements lessor.Store (B3-06): one owner's
// reputation recomputed FROM SCRATCH over the trailing 30-day window on the
// tick clock, in ONE transaction: raw = Σ delta of the in-window events
// (exact decimal), reputation_score = clamp(raw, 0..100), uptime_pct per
// the DECISIONS formula (NULL when no declared sellable seconds). The
// guarded write runs only when a value changed, so an idempotent rerun
// commits without touching the row (no updated_at churn).
func (s *Store) RecomputeLessorReputation(ctx context.Context, ownerID string, now time.Time) (lessor.ReputationState, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return lessor.ReputationState{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	now = now.UTC()
	cutoff := now.Add(-lessor.ReputationWindow)

	stored, err := q.GetLessorProfileReputation(ctx, ownerID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// The profile vanished between the tick scan and this recompute:
			// skip it (nothing to write), never an error.
			if err := tx.Commit(ctx); err != nil {
				return lessor.ReputationState{}, err
			}
			return lessor.ReputationState{}, nil
		}
		return lessor.ReputationState{}, err
	}
	raw, err := q.SumOwnerReputationDelta(ctx, SumOwnerReputationDeltaParams{
		OwnerID: ownerID, CreatedAt: ts(cutoff),
	})
	if err != nil {
		return lessor.ReputationState{}, err
	}
	exactScore, score, err := lessor.ClampReputationScore(raw)
	if err != nil {
		return lessor.ReputationState{}, err
	}

	nodeRows, err := q.ListOwnerReputationNodes(ctx, pgtype.Text{String: ownerID, Valid: true})
	if err != nil {
		return lessor.ReputationState{}, err
	}
	windowRows, err := q.ListOwnerReputationWindows(ctx, ownerID)
	if err != nil {
		return lessor.ReputationState{}, err
	}
	noShowRows, err := q.ListOwnerReputationNoShowWindows(ctx, ListOwnerReputationNoShowWindowsParams{
		OwnerID: ownerID, CreatedAt: ts(cutoff),
	})
	if err != nil {
		return lessor.ReputationState{}, err
	}
	sampleRows, err := q.ListOwnerReputationOfflineSamples(ctx, ListOwnerReputationOfflineSamplesParams{
		Column1: ownerID, At: ts(cutoff), At_2: ts(now),
	})
	if err != nil {
		return lessor.ReputationState{}, err
	}

	in := lessor.UptimeInput{
		Cutoff:        cutoff,
		Now:           now,
		Nodes:         make([]lessor.ReputationNode, 0, len(nodeRows)),
		Windows:       make([]lessor.CalendarWindow, 0, len(windowRows)),
		NoShowWindows: make([]lessor.CalendarWindow, 0, len(noShowRows)),
		Offline:       make(map[string][]lessor.Interval, len(nodeRows)),
	}
	for _, r := range nodeRows {
		in.Nodes = append(in.Nodes, lessor.ReputationNode{ID: r.NodeID, TimeZone: r.Timezone})
	}
	for _, r := range windowRows {
		in.Windows = append(in.Windows, reputationWindowFromRow(r))
	}
	for _, r := range noShowRows {
		in.NoShowWindows = append(in.NoShowWindows, lessor.CalendarWindow{
			ID: r.ID, NodeID: r.NodeID, Kind: lessor.CalendarKindSelfUse,
			StartsAt: timeFrom(r.StartsAt), EndsAt: timeFrom(r.EndsAt),
		})
	}
	samplesByNode := make(map[string][]lessor.ProbeSample, len(sampleRows))
	for _, r := range sampleRows {
		ps := lessor.ProbeSample{At: timeFrom(r.At), Up: r.Up}
		switch n := r.NextAt.(type) {
		case nil: // trailing sample: the 5 m tail bound applies
		case time.Time:
			ps.NextAt = n
		default:
			return lessor.ReputationState{}, fmt.Errorf("reputation: unexpected next_at type %T for owner %s", r.NextAt, ownerID)
		}
		samplesByNode[r.NodeID.String] = append(samplesByNode[r.NodeID.String], ps)
	}
	for nodeID, samples := range samplesByNode {
		// The probe model (DECISIONS B3-06): down samples become offline
		// coverage, clipped to the window; up samples only end coverage.
		in.Offline[nodeID] = lessor.OfflineIntervals(samples, cutoff, now)
	}
	up := lessor.ComputeUptime(in)

	state := lessor.ReputationState{RawDelta: raw, Score: score, UptimePct: up.UptimePct}
	if !lessor.ReputationChanged(
		numericToFloat64(stored.ReputationScore), numericToFloat64(stored.UptimePct),
		&state.Score, state.UptimePct,
	) {
		// No-change rerun: commit as a no-op (the guarded write is skipped).
		if err := tx.Commit(ctx); err != nil {
			return state, err
		}
		return state, nil
	}
	rows, err := q.UpdateLessorReputation(ctx, UpdateLessorReputationParams{
		UserID:    ownerID,
		Column2:   exactScore,
		Column3:   lessor.UptimeText(state.UptimePct),
		UpdatedAt: ts(now),
	})
	if err != nil {
		return state, err
	}
	if rows != 1 {
		// The profile row vanished under us (concurrent suspension/deletion):
		// nothing was written.
		state.Updated = false
	} else {
		state.Updated = true
	}
	if err := tx.Commit(ctx); err != nil {
		return state, err
	}
	return state, nil
}

// RecordDispute implements lessor.Store (B3-06; the B3-09 owner console /
// admin route calls it — agent credentials never reach it, hard rule 3):
// one deduped 'violation' (−10) reputation event + the server-built audit
// row in ONE transaction. ok=false when the ref was already recorded
// (idempotent rerun, never a double penalty).
func (s *Store) RecordDispute(ctx context.Context, params lessor.DisputeParams) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	nodeRef := pgtype.Text{}
	if params.NodeID != "" {
		nodeRef = pgtype.Text{String: params.NodeID, Valid: true}
	}
	ref := pgtype.Text{String: params.RefID, Valid: true}
	exists, err := q.HasReputationEvent(ctx, HasReputationEventParams{
		OwnerID: params.OwnerID, NodeID: nodeRef, Kind: lessor.ReputationKindViolation, RefID: ref,
	})
	if err != nil {
		return false, err
	}
	if exists {
		if err := tx.Commit(ctx); err != nil {
			return false, err
		}
		return false, nil
	}
	delta, err := lessor.ReputationDelta(lessor.ReputationKindViolation)
	if err != nil {
		return false, err
	}
	if err := q.InsertReputationEvent(ctx, InsertReputationEventParams{
		OwnerID: params.OwnerID, NodeID: nodeRef, Kind: lessor.ReputationKindViolation,
		Delta: delta, RefID: ref, CreatedAt: ts(params.Now),
	}); err != nil {
		return false, err
	}
	// The server-built audit row (hard rule 7: the admin's note only — no
	// agent text, no instructions; the event row itself carries no note
	// column, the payload digest is the audit trail).
	payload, err := json.Marshal(struct {
		OwnerID string `json:"owner_id"`
		NodeID  string `json:"node_id,omitempty"`
		RefID   string `json:"ref_id"`
		Note    string `json:"note,omitempty"`
		Kind    string `json:"kind"`
		Delta   string `json:"delta"`
	}{
		OwnerID: params.OwnerID, NodeID: params.NodeID, RefID: params.RefID,
		Note: params.Note, Kind: lessor.ReputationKindViolation, Delta: delta,
	})
	if err != nil {
		return false, err
	}
	digest := sha256.Sum256(payload)
	// Admin audit (B3-09 / B3-06 low fix): the principal is the ACTING ADMIN
	// (who acted), never the disputed owner — the owner stays in the payload
	// digest. Distinct action name, separate from usage logs (DECISIONS
	// B3-01 ruling 8).
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      pgtype.Text{},
		UserID:       nullableText(params.AdminID),
		Action:       "lessor.reputation_disputed",
		ParamsDigest: digest[:],
		Result:       nullableText("ok"),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// reputationWindowFromRow converts a ListOwnerReputationWindows row to the
// lessor layer's window view (the uptime coverage math needs kind/status +
// the ad-hoc UTC endpoints or the weekly wall-clock triple; created/updated
// and the lead hours are irrelevant to it).
func reputationWindowFromRow(row ListOwnerReputationWindowsRow) lessor.CalendarWindow {
	return calendarWindowFromWindowFields(
		row.ID, row.NodeID, row.OwnerID, row.Kind, row.Weekday,
		row.StartLocal, row.EndLocal, row.StartsAt, row.EndsAt,
		pgtype.Timestamptz{}, pgtype.Timestamptz{}, row.Status, 0,
	)
}
