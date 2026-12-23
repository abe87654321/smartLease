package db

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/policy"
)

// GetPolicyAgentContext implements policy.Store.
func (s *Store) GetPolicyAgentContext(ctx context.Context, agentID string) (policy.AgentContext, error) {
	row, err := s.q.GetAgentPolicyContext(ctx, agentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.AgentContext{}, policy.ErrNotFound
		}
		return policy.AgentContext{}, err
	}
	return policy.AgentContext{
		AgentID:     row.ID,
		WalletID:    row.WalletID,
		UserID:      row.UserID,
		Currency:    row.Currency,
		AgentStatus: row.AgentStatus,
	}, nil
}

// GetLatestPolicy implements policy.Store.
func (s *Store) GetLatestPolicy(ctx context.Context, agentID string) (policy.PolicyRecord, error) {
	row, err := s.q.GetLatestPolicyForAgent(ctx, agentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.PolicyRecord{}, policy.ErrNotFound
		}
		return policy.PolicyRecord{}, err
	}
	hash, err := recordHash(row.BodyHash)
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	return policy.PolicyRecord{
		ID:         row.ID,
		Version:    int(row.Version),
		AgentID:    row.AgentID,
		Body:       append([]byte(nil), row.Body...),
		BodyHash:   hash,
		ApprovedAt: timeFrom(row.ApprovedAt),
	}, nil
}

// CreateProposal implements policy.Store atomically: it locks the current
// policy row, verifies the proposal is based on it, then inserts the proposal,
// its policy_change confirmation and the policy.proposed event/audit rows.
func (s *Store) CreateProposal(ctx context.Context, params policy.CreateProposalParams) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	latest, err := q.GetLatestPolicyForAgentForUpdate(ctx, params.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.ErrNotFound
		}
		return err
	}
	if int(latest.Version) != params.ExpectedPolicyVersion {
		return policy.ErrProposalStale
	}
	if err := q.InsertPolicyProposal(ctx, InsertPolicyProposalParams{
		ID:        params.ProposalID,
		AgentID:   params.AgentID,
		Body:      string(params.Body),
		Status:    policy.ProposalPending,
		CreatedAt: ts(params.CreatedAt),
		ExpiresAt: ts(params.ExpiresAt),
	}); err != nil {
		return err
	}
	if err := q.InsertPolicyConfirmation(ctx, InsertPolicyConfirmationParams{
		ID:          params.ConfirmationID,
		AgentID:     params.AgentID,
		Subject:     string(params.Subject),
		SubjectHash: params.SubjectHash[:],
		Deadline:    ts(params.ExpiresAt),
		CreatedAt:   ts(params.CreatedAt),
	}); err != nil {
		return err
	}
	confirmationPayload, err := json.Marshal(struct {
		ConfirmationID string `json:"confirmation_id"`
		Kind           string `json:"kind"`
		ProposalID     string `json:"proposal_id"`
	}{
		ConfirmationID: params.ConfirmationID,
		Kind:           "policy_change",
		ProposalID:     params.ProposalID,
	})
	if err != nil {
		return err
	}
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  params.WalletID,
		AgentID:   nullableText(params.AgentID),
		Type:      "confirmation.created",
		Payload:   confirmationPayload,
		CreatedAt: ts(params.CreatedAt),
	}); err != nil {
		return err
	}
	payload, err := json.Marshal(struct {
		ProposalID      string `json:"proposal_id"`
		PolicyID        string `json:"policy_id"`
		CurrentVersion  int    `json:"current_version"`
		ProposedVersion int    `json:"proposed_version"`
		PolicyHash      string `json:"policy_hash"`
	}{
		ProposalID:      params.ProposalID,
		PolicyID:        latest.ID,
		CurrentVersion:  int(latest.Version),
		ProposedVersion: params.ExpectedPolicyVersion + 1,
		PolicyHash:      "sha256:" + hex.EncodeToString(params.BodyHash[:]),
	})
	if err != nil {
		return err
	}
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  params.WalletID,
		AgentID:   nullableText(params.AgentID),
		Type:      "policy.proposed",
		Payload:   payload,
		CreatedAt: ts(params.CreatedAt),
	}); err != nil {
		return err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(params.AgentID),
		UserID:       nullableText(params.UserID),
		Action:       "policy.proposed",
		ParamsDigest: params.BodyHash[:],
		Result:       nullableText("pending"),
		CreatedAt:    ts(params.CreatedAt),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ApproveProposal implements policy.Store atomically: it locks the proposal,
// confirmation, human token and current policy, verifies the human token is
// bound to this exact proposal confirmation and unused, then writes the new
// policy version, consumes the token/confirmation and emits policy.changed.
func (s *Store) ApproveProposal(ctx context.Context, params policy.ApproveProposalParams) (policy.PolicyRecord, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	prop, err := q.GetPolicyProposalForUpdate(ctx, params.ProposalID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.PolicyRecord{}, policy.ErrProposalNotFound
		}
		return policy.PolicyRecord{}, err
	}
	if prop.AgentID != params.AgentID {
		return policy.PolicyRecord{}, policy.ErrProposalNotFound
	}
	if prop.Status != policy.ProposalPending {
		if prop.Status == policy.ProposalExpired {
			return policy.PolicyRecord{}, policy.ErrProposalExpired
		}
		return policy.PolicyRecord{}, policy.ErrProposalNotPending
	}
	if !params.Now.Before(timeFrom(prop.ExpiresAt)) {
		return policy.PolicyRecord{}, policy.ErrProposalExpired
	}
	agent, err := q.GetAgentPolicyContext(ctx, prop.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.PolicyRecord{}, policy.ErrNotFound
		}
		return policy.PolicyRecord{}, err
	}
	if agent.AgentStatus != "active" {
		return policy.PolicyRecord{}, policy.ErrAgentNotActive
	}

	conf, err := q.GetConfirmationForApprovalForUpdate(ctx, prop.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.PolicyRecord{}, policy.ErrConfirmationMismatch
		}
		return policy.PolicyRecord{}, err
	}
	if conf.ID != prop.ID || conf.AgentID != prop.AgentID || conf.Kind != "policy_change" {
		return policy.PolicyRecord{}, policy.ErrConfirmationMismatch
	}
	// Re-verify the server-built subject and its hash at approval time so a
	// tampered confirmation row cannot silently approve a different diff.
	subjectHash, err := canonjson.Hash(conf.Subject)
	if err != nil || len(conf.SubjectHash) != 32 ||
		subtle.ConstantTimeCompare(subjectHash[:], conf.SubjectHash) != 1 {
		return policy.PolicyRecord{}, policy.ErrConfirmationMismatch
	}
	var subject struct {
		ProposalID     string `json:"proposal_id"`
		ConfirmationID string `json:"confirmation_id"`
		PolicyBodyHash string `json:"policy_body_hash"`
	}
	if err := json.Unmarshal(conf.Subject, &subject); err != nil ||
		subject.ProposalID != prop.ID || subject.ConfirmationID != prop.ID {
		return policy.PolicyRecord{}, policy.ErrConfirmationMismatch
	}
	switch conf.Status {
	case "expired":
		return policy.PolicyRecord{}, policy.ErrConfirmationExpired
	case "denied":
		return policy.PolicyRecord{}, policy.ErrProposalNotPending
	case "approved":
	case "pending":
		return policy.PolicyRecord{}, policy.ErrHumanApprovalRequired
	default:
		return policy.PolicyRecord{}, policy.ErrProposalNotPending
	}
	if !params.Now.Before(timeFrom(conf.Deadline)) {
		return policy.PolicyRecord{}, policy.ErrConfirmationExpired
	}

	tok, err := q.GetHumanTokenForUpdate(ctx, params.TokenHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.PolicyRecord{}, policy.ErrHumanTokenInvalid
		}
		return policy.PolicyRecord{}, err
	}
	if tok.ConfirmationID != prop.ID || tok.UserID != agent.UserID {
		return policy.PolicyRecord{}, policy.ErrConfirmationMismatch
	}
	if tok.UsedAt.Valid {
		return policy.PolicyRecord{}, policy.ErrHumanTokenUsed
	}
	if !params.Now.Before(timeFrom(tok.ExpiresAt)) {
		return policy.PolicyRecord{}, policy.ErrHumanTokenExpired
	}

	latest, err := q.GetLatestPolicyForAgentForUpdate(ctx, prop.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.PolicyRecord{}, policy.ErrNotFound
		}
		return policy.PolicyRecord{}, err
	}
	currentPolicy, err := policy.Parse(latest.Body)
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	nextPolicy, err := policy.Parse(prop.Body)
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	if nextPolicy.Agent != prop.AgentID || nextPolicy.Version != int(latest.Version)+1 ||
		nextPolicy.Currency != currentPolicy.Currency || nextPolicy.Currency != agent.Currency {
		return policy.PolicyRecord{}, policy.ErrProposalStale
	}
	body, bodyHash, err := policy.CanonicalBody(nextPolicy)
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	if subject.PolicyBodyHash != "sha256:"+hex.EncodeToString(bodyHash[:]) {
		return policy.PolicyRecord{}, policy.ErrConfirmationMismatch
	}
	if err := q.InsertPolicy(ctx, InsertPolicyParams{
		ID:         latest.ID,
		Version:    int32(nextPolicy.Version),
		AgentID:    prop.AgentID,
		Body:       body,
		BodyHash:   bodyHash[:],
		ApprovedAt: ts(params.Now),
	}); err != nil {
		return policy.PolicyRecord{}, err
	}
	rows, err := q.ApprovePolicyProposal(ctx, prop.ID)
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	if rows != 1 {
		return policy.PolicyRecord{}, policy.ErrProposalNotPending
	}
	rows, err = q.MarkHumanTokenUsed(ctx, MarkHumanTokenUsedParams{
		TokenHash: params.TokenHash,
		UsedAt:    ts(params.Now),
	})
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	if rows != 1 {
		return policy.PolicyRecord{}, policy.ErrHumanTokenUsed
	}
	rows, err = q.ConsumeConfirmation(ctx, prop.ID)
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	if rows != 1 {
		return policy.PolicyRecord{}, policy.ErrConfirmationMismatch
	}
	payload, err := json.Marshal(struct {
		ProposalID string `json:"proposal_id"`
		PolicyID   string `json:"policy_id"`
		Version    int    `json:"version"`
		PolicyHash string `json:"policy_hash"`
	}{
		ProposalID: prop.ID,
		PolicyID:   latest.ID,
		Version:    nextPolicy.Version,
		PolicyHash: "sha256:" + hex.EncodeToString(bodyHash[:]),
	})
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  agent.WalletID,
		AgentID:   nullableText(prop.AgentID),
		Type:      "policy.changed",
		Payload:   payload,
		CreatedAt: ts(params.Now),
	}); err != nil {
		return policy.PolicyRecord{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(prop.AgentID),
		UserID:       nullableText(agent.UserID),
		Action:       "policy.changed",
		ParamsDigest: bodyHash[:],
		Result:       nullableText("approved"),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return policy.PolicyRecord{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return policy.PolicyRecord{}, err
	}
	return policy.PolicyRecord{
		ID:         latest.ID,
		Version:    nextPolicy.Version,
		AgentID:    prop.AgentID,
		Body:       append([]byte(nil), body...),
		BodyHash:   bodyHash,
		ApprovedAt: params.Now.UTC(),
	}, nil
}

// SetPolicyAsOwner implements policy.Store for the customer account console
// (C4-02): in one transaction lock the agent through the user's wallet, require
// an active agent, lock the latest policy and compare the expected version,
// copy the stored policy changing only the five owner fields, build the next
// version with policy.ApplyProposal, write the row with the same policy id,
// emit policy.changed and an audit row with the user id.
func (s *Store) SetPolicyAsOwner(ctx context.Context, params policy.SetPolicyAsOwnerParams) (policy.PolicyRecord, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	agent, err := q.GetOwnerPolicyAgentForUpdate(ctx, GetOwnerPolicyAgentForUpdateParams{
		ID: params.AgentID, UserID: params.UserID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.PolicyRecord{}, policy.ErrNotFound
		}
		return policy.PolicyRecord{}, err
	}
	if agent.AgentStatus != "active" {
		return policy.PolicyRecord{}, policy.ErrAgentNotActive
	}
	latest, err := q.GetLatestPolicyForAgentForUpdate(ctx, params.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return policy.PolicyRecord{}, policy.ErrNotFound
		}
		return policy.PolicyRecord{}, err
	}
	if int(latest.Version) != params.ExpectedVersion {
		return policy.PolicyRecord{}, policy.ErrVersionConflict
	}
	current, err := policy.Parse(latest.Body)
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	if current.Currency != agent.Currency || current.Agent != agent.ID {
		return policy.PolicyRecord{}, policy.ErrInvalidPolicy
	}
	limits, err := policy.NormalizeOwnerLimits(agent.Currency, policy.OwnerLimitsInput{
		SpendPerMonthMax:       params.SpendPerMonthMax,
		SpendPerLeaseMax:       params.SpendPerLeaseMax,
		UsagePerLeasePerDayMax: params.UsagePerLeasePerDayMax,
		MaxConcurrentLeases:    params.MaxConcurrentLeases,
		RenewalMode:            params.RenewalMode,
	})
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	proposed := current
	proposed.Caps.SpendPerMonthMax = limits.SpendPerMonthMax
	proposed.Caps.SpendPerLeaseMax = limits.SpendPerLeaseMax
	proposed.Caps.UsagePerLeasePerDayMax = limits.UsagePerLeasePerDayMax
	proposed.Caps.MaxConcurrentLeases = limits.MaxConcurrentLeases
	proposed.Renewal.Mode = limits.RenewalMode
	next, err := policy.ApplyProposal(current, proposed)
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	body, bodyHash, err := policy.CanonicalBody(next)
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	now := params.Now.UTC()
	if err := q.InsertPolicy(ctx, InsertPolicyParams{
		ID:         latest.ID,
		Version:    int32(next.Version),
		AgentID:    agent.ID,
		Body:       body,
		BodyHash:   bodyHash[:],
		ApprovedAt: ts(now),
	}); err != nil {
		return policy.PolicyRecord{}, err
	}
	payload, err := json.Marshal(struct {
		PolicyID   string `json:"policy_id"`
		Version    int    `json:"version"`
		PolicyHash string `json:"policy_hash"`
		ChangedBy  string `json:"changed_by"`
	}{
		PolicyID:   latest.ID,
		Version:    next.Version,
		PolicyHash: "sha256:" + hex.EncodeToString(bodyHash[:]),
		ChangedBy:  "owner",
	})
	if err != nil {
		return policy.PolicyRecord{}, err
	}
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  agent.WalletID,
		AgentID:   nullableText(agent.ID),
		Type:      "policy.changed",
		Payload:   payload,
		CreatedAt: ts(now),
	}); err != nil {
		return policy.PolicyRecord{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(agent.ID),
		UserID:       nullableText(agent.UserID),
		Action:       "policy.changed",
		ParamsDigest: bodyHash[:],
		Result:       nullableText("owner_updated"),
		CreatedAt:    ts(now),
	}); err != nil {
		return policy.PolicyRecord{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return policy.PolicyRecord{}, err
	}
	return policy.PolicyRecord{
		ID:         latest.ID,
		Version:    next.Version,
		AgentID:    agent.ID,
		Body:       append([]byte(nil), body...),
		BodyHash:   bodyHash,
		ApprovedAt: now,
	}, nil
}

func recordHash(b []byte) ([32]byte, error) {
	var out [32]byte
	if len(b) != 32 {
		return out, fmt.Errorf("policy body hash must be 32 bytes, got %d", len(b))
	}
	copy(out[:], b)
	return out, nil
}
