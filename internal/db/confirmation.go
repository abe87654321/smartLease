package db

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/canonjson"
)

// GetConfirmation implements approval.Store.
func (s *Store) GetConfirmation(ctx context.Context, confirmationID string) (approval.Confirmation, error) {
	row, err := s.q.GetConfirmationWithAgent(ctx, confirmationID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return approval.Confirmation{}, approval.ErrConfirmationNotFound
		}
		return approval.Confirmation{}, err
	}
	hash, err := recordHash(row.SubjectHash)
	if err != nil {
		return approval.Confirmation{}, approval.ErrConfirmationMismatch
	}
	return approval.Confirmation{
		ID:           row.ID,
		AgentID:      row.AgentID,
		Kind:         row.Kind,
		Subject:      append([]byte(nil), row.Subject...),
		SubjectHash:  hash,
		Status:       row.Status,
		Deadline:     timeFrom(row.Deadline),
		ApprovedAt:   timeFrom(row.ApprovedAt),
		CreatedAt:    timeFrom(row.CreatedAt),
		AgentName:    row.AgentName,
		AgentKeyFP:   row.AgentKeyFp,
		WalletUserID: row.WalletUserID,
	}, nil
}

// ApproveConfirmation implements approval.Store atomically: it locks the
// pending confirmation, verifies user ownership and the server-built subject
// hash, marks it approved and inserts the hashed human_token.
func (s *Store) ApproveConfirmation(ctx context.Context, params approval.ApproveConfirmationParams) (approval.Confirmation, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return approval.Confirmation{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	conf, err := q.GetConfirmationForApprovalForUpdate(ctx, params.ConfirmationID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return approval.Confirmation{}, approval.ErrConfirmationNotFound
		}
		return approval.Confirmation{}, err
	}
	// The confirmations.expire worker marks past-deadline rows status='expired';
	// both a still-pending past-deadline row and an already-expired row are 410
	// Gone, checked before the generic not-pending error.
	if conf.Status == approval.ConfirmationExpired || !params.Now.Before(timeFrom(conf.Deadline)) {
		return approval.Confirmation{}, approval.ErrConfirmationExpired
	}
	if conf.Status != approval.ConfirmationPending {
		return approval.Confirmation{}, approval.ErrConfirmationNotPending
	}
	agent, err := q.GetAgentPolicyContext(ctx, conf.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return approval.Confirmation{}, approval.ErrConfirmationNotFound
		}
		return approval.Confirmation{}, err
	}
	if agent.UserID != params.UserID {
		return approval.Confirmation{}, approval.ErrConfirmationForbidden
	}
	subjectHash, err := canonjson.Hash(conf.Subject)
	if err != nil || len(conf.SubjectHash) != 32 ||
		subtle.ConstantTimeCompare(subjectHash[:], conf.SubjectHash) != 1 {
		return approval.Confirmation{}, approval.ErrConfirmationMismatch
	}
	rows, err := q.MarkConfirmationApproved(ctx, MarkConfirmationApprovedParams{
		ID:         conf.ID,
		ApprovedAt: ts(params.Now),
	})
	if err != nil {
		return approval.Confirmation{}, err
	}
	if rows != 1 {
		return approval.Confirmation{}, approval.ErrConfirmationNotPending
	}
	// A contract_change confirmation is the approval gate for its linked
	// contract proposal (same id): human approval marks the proposal approved
	// in the same transaction so renewal condition 5 unblocks only on approval.
	if conf.Kind == "contract_change" {
		rows, err := q.MarkContractProposalApproved(ctx, conf.ID)
		if err != nil {
			return approval.Confirmation{}, err
		}
		if rows != 1 {
			return approval.Confirmation{}, approval.ErrConfirmationMismatch
		}
	}
	if err := q.InsertHumanToken(ctx, InsertHumanTokenParams{
		TokenHash:      params.TokenHash,
		ConfirmationID: conf.ID,
		UserID:         params.UserID,
		ExpiresAt:      ts(params.ExpiresAt),
	}); err != nil {
		return approval.Confirmation{}, err
	}
	eventPayload, err := json.Marshal(struct {
		ConfirmationID string `json:"confirmation_id"`
		Kind           string `json:"kind"`
	}{ConfirmationID: conf.ID, Kind: conf.Kind})
	if err != nil {
		return approval.Confirmation{}, err
	}
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  agent.WalletID,
		AgentID:   nullableText(conf.AgentID),
		Type:      "confirmation.approved",
		Payload:   eventPayload,
		CreatedAt: ts(params.Now),
	}); err != nil {
		return approval.Confirmation{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(conf.AgentID),
		UserID:       nullableText(params.UserID),
		Action:       "confirmation.approved",
		ParamsDigest: nil,
		Result:       nullableText("approved"),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return approval.Confirmation{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return approval.Confirmation{}, err
	}
	return approval.Confirmation{
		ID:           conf.ID,
		AgentID:      conf.AgentID,
		Kind:         conf.Kind,
		Subject:      append([]byte(nil), conf.Subject...),
		SubjectHash:  subjectHash,
		Status:       approval.ConfirmationApproved,
		Deadline:     timeFrom(conf.Deadline),
		ApprovedAt:   params.Now.UTC(),
		CreatedAt:    timeFrom(conf.CreatedAt),
		WalletUserID: agent.UserID,
	}, nil
}

// ExpiredConfirmation is one pending confirmation transitioned to expired by
// ExpireDueConfirmations.
type ExpiredConfirmation struct {
	ID       string
	AgentID  string
	WalletID string
	Kind     string
}

// ExpireDueConfirmations marks every pending confirmation whose deadline has
// passed (deadline <= now) as expired (IMPLEMENTATION §4.2 confirmations.expire
// worker). Each confirmation is updated in its own transaction together with
// its wallet-scoped confirmation.expired outbox event and audit row, so the
// state change, event and audit commit atomically. A failing row is collected
// and the sweep continues with the remaining due rows; the failed rows stay
// pending and are retried by the next sweep. The guarded UPDATE (status =
// 'pending' AND deadline <= now) is the single winner against a concurrent
// human approval; a row that was approved/consumed between the scan and the
// update is skipped without an event. A rerun is idempotent: expired rows are
// no longer pending.
func (s *Store) ExpireDueConfirmations(ctx context.Context, now time.Time) ([]ExpiredConfirmation, error) {
	due, err := s.q.ListDueConfirmationsForExpiry(ctx, ts(now))
	if err != nil {
		return nil, err
	}
	expired := make([]ExpiredConfirmation, 0, len(due))
	var errs []error
	for _, row := range due {
		item, ok, err := s.expireOneConfirmation(ctx, row, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("confirmation %s: %w", row.ID, err))
			continue
		}
		if ok {
			expired = append(expired, item)
		}
	}
	return expired, errors.Join(errs...)
}

func (s *Store) expireOneConfirmation(ctx context.Context, row ListDueConfirmationsForExpiryRow, now time.Time) (ExpiredConfirmation, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ExpiredConfirmation{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	updated, err := q.ExpireDueConfirmation(ctx, ExpireDueConfirmationParams{ID: row.ID, Now: ts(now)})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Approved/consumed concurrently: no longer pending past deadline.
			return ExpiredConfirmation{}, false, nil
		}
		return ExpiredConfirmation{}, false, err
	}
	if updated.Kind == "contract_change" {
		rows, err := q.MarkContractProposalExpired(ctx, updated.ID)
		if err != nil {
			return ExpiredConfirmation{}, false, err
		}
		if rows != 1 {
			return ExpiredConfirmation{}, false, fmt.Errorf("contract proposal %s missing for expired confirmation", updated.ID)
		}
	}
	agent, err := q.GetAgentPolicyContext(ctx, updated.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ExpiredConfirmation{}, false, fmt.Errorf("agent %s not found", updated.AgentID)
		}
		return ExpiredConfirmation{}, false, err
	}
	payload, err := json.Marshal(struct {
		ConfirmationID string `json:"confirmation_id"`
		Kind           string `json:"kind"`
	}{ConfirmationID: updated.ID, Kind: updated.Kind})
	if err != nil {
		return ExpiredConfirmation{}, false, err
	}
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  agent.WalletID,
		AgentID:   nullableText(updated.AgentID),
		Type:      "confirmation.expired",
		Payload:   payload,
		CreatedAt: ts(now),
	}); err != nil {
		return ExpiredConfirmation{}, false, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(updated.AgentID),
		UserID:       pgtype.Text{},
		Action:       "confirmation.expired",
		ParamsDigest: nil,
		Result:       nullableText("expired"),
		CreatedAt:    ts(now),
	}); err != nil {
		return ExpiredConfirmation{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ExpiredConfirmation{}, false, err
	}
	return ExpiredConfirmation{ID: updated.ID, AgentID: updated.AgentID, WalletID: agent.WalletID, Kind: updated.Kind}, true, nil
}

// ConsumeHumanToken implements approval.Store atomically: it locks the
// confirmation and human_token, verifies the token is bound to this exact
// confirmation/agent owner, unexpired and unused, then consumes both.
func (s *Store) ConsumeHumanToken(ctx context.Context, params approval.ConsumeHumanTokenParams) (approval.Confirmation, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return approval.Confirmation{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	conf, err := q.GetConfirmationForApprovalForUpdate(ctx, params.ConfirmationID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return approval.Confirmation{}, approval.ErrConfirmationNotFound
		}
		return approval.Confirmation{}, err
	}
	if conf.AgentID != params.AgentID {
		// Return the same not-found error as a missing confirmation so agents
		// cannot use 404-vs-403 as an existence oracle (matches policy approve).
		return approval.Confirmation{}, approval.ErrConfirmationNotFound
	}
	if !params.Now.Before(timeFrom(conf.Deadline)) {
		return approval.Confirmation{}, approval.ErrConfirmationExpired
	}
	subjectHash, err := canonjson.Hash(conf.Subject)
	if err != nil || len(conf.SubjectHash) != 32 ||
		subtle.ConstantTimeCompare(subjectHash[:], conf.SubjectHash) != 1 {
		return approval.Confirmation{}, approval.ErrConfirmationMismatch
	}
	tok, err := q.GetHumanTokenForUpdate(ctx, params.TokenHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return approval.Confirmation{}, approval.ErrHumanTokenInvalid
		}
		return approval.Confirmation{}, err
	}
	if tok.ConfirmationID != conf.ID {
		return approval.Confirmation{}, approval.ErrConfirmationMismatch
	}
	if tok.UsedAt.Valid {
		return approval.Confirmation{}, approval.ErrHumanTokenUsed
	}
	if !params.Now.Before(timeFrom(tok.ExpiresAt)) {
		return approval.Confirmation{}, approval.ErrHumanTokenExpired
	}
	agent, err := q.GetAgentPolicyContext(ctx, conf.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return approval.Confirmation{}, approval.ErrConfirmationNotFound
		}
		return approval.Confirmation{}, err
	}
	if tok.UserID != agent.UserID {
		return approval.Confirmation{}, approval.ErrConfirmationForbidden
	}
	if conf.Status != approval.ConfirmationApproved {
		return approval.Confirmation{}, approval.ErrConfirmationNotPending
	}
	rows, err := q.MarkHumanTokenUsed(ctx, MarkHumanTokenUsedParams{
		TokenHash: params.TokenHash,
		UsedAt:    ts(params.Now),
	})
	if err != nil {
		return approval.Confirmation{}, err
	}
	if rows != 1 {
		return approval.Confirmation{}, approval.ErrHumanTokenUsed
	}
	rows, err = q.ConsumeConfirmation(ctx, conf.ID)
	if err != nil {
		return approval.Confirmation{}, err
	}
	if rows != 1 {
		return approval.Confirmation{}, approval.ErrConfirmationNotPending
	}
	if err := tx.Commit(ctx); err != nil {
		return approval.Confirmation{}, err
	}
	return approval.Confirmation{
		ID:           conf.ID,
		AgentID:      conf.AgentID,
		Kind:         conf.Kind,
		Subject:      append([]byte(nil), conf.Subject...),
		SubjectHash:  subjectHash,
		Status:       approval.ConfirmationConsumed,
		Deadline:     timeFrom(conf.Deadline),
		ApprovedAt:   timeFrom(conf.ApprovedAt),
		CreatedAt:    timeFrom(conf.CreatedAt),
		WalletUserID: agent.UserID,
	}, nil
}
