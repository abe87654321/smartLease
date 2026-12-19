package db

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"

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
	if conf.Status != approval.ConfirmationPending {
		return approval.Confirmation{}, approval.ErrConfirmationNotPending
	}
	if !params.Now.Before(timeFrom(conf.Deadline)) {
		return approval.Confirmation{}, approval.ErrConfirmationExpired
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
