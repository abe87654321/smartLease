package db

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/lessor"
)

// GetLessorActorContext implements lessor.Store.
func (s *Store) GetLessorActorContext(ctx context.Context, agentID string) (lessor.ActorContext, error) {
	row, err := s.q.GetLessorActorContext(ctx, agentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.ActorContext{}, lessor.ErrAgentNotFound
		}
		return lessor.ActorContext{}, err
	}
	return lessor.ActorContext{
		AgentID:     row.AgentID,
		WalletID:    row.WalletID,
		UserID:      row.UserID,
		RegionID:    row.RegionID,
		Currency:    row.Currency,
		AgentStatus: row.AgentStatus,
	}, nil
}

// GetProfile implements lessor.Store. A missing profile row is the
// no-oracle ErrProfileNotFound (404): non-lessor existence is never revealed.
func (s *Store) GetProfile(ctx context.Context, userID string) (lessor.Profile, error) {
	row, err := s.q.GetLessorProfileByUser(ctx, userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.Profile{}, lessor.ErrProfileNotFound
		}
		return lessor.Profile{}, err
	}
	return lessorProfileFromRow(row), nil
}

// HasLessorRole implements lessor.Store.
func (s *Store) HasLessorRole(ctx context.Context, userID string) (bool, error) {
	return s.q.HasLessorRole(ctx, userID)
}

// ApplyOnboarding implements lessor.Store atomically: a pending lessor
// profile + the lessor_onboarding confirmation + the lessor.proposed
// event/audit rows in one transaction. The lessor role is NOT granted here —
// hard rule 3 requires the human_token-bound approval transaction for that.
func (s *Store) ApplyOnboarding(ctx context.Context, params lessor.ApplyParams) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	// Fail closed when a profile row already exists. The FOR UPDATE read
	// locks the row when present; the PK makes the concurrent-Apply race
	// fall onto the 23505 mapping below either way.
	if _, err := q.GetLessorProfileByUserForUpdate(ctx, params.UserID); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	} else {
		return lessor.ErrAlreadyLessor
	}
	if err := q.InsertLessorProfilePending(ctx, InsertLessorProfilePendingParams{
		UserID:          params.UserID,
		DisplayName:     params.DisplayName,
		RegionID:        params.RegionID,
		CreatedAt:       ts(params.CreatedAt),
		HardwareSummary: nullableText(params.HardwareSummary),
	}); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return lessor.ErrAlreadyLessor
		}
		return err
	}
	if err := q.InsertLessorOnboardingConfirmation(ctx, InsertLessorOnboardingConfirmationParams{
		ID:          params.ConfirmationID,
		AgentID:     params.AgentID,
		Subject:     string(params.Subject),
		SubjectHash: params.SubjectHash[:],
		Deadline:    ts(params.Deadline),
		CreatedAt:   ts(params.CreatedAt),
	}); err != nil {
		return err
	}
	payload, err := json.Marshal(struct {
		ApplicationID  string `json:"application_id"`
		ConfirmationID string `json:"confirmation_id"`
		Kind           string `json:"kind"`
		UserID         string `json:"user_id"`
		RegionID       string `json:"region_id"`
	}{
		ApplicationID:  params.ApplicationID,
		ConfirmationID: params.ConfirmationID,
		Kind:           lessor.OnboardingConfirmationKind,
		UserID:         params.UserID,
		RegionID:       params.RegionID,
	})
	if err != nil {
		return err
	}
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  params.WalletID,
		AgentID:   nullableText(params.AgentID),
		Type:      "lessor.proposed",
		Payload:   payload,
		CreatedAt: ts(params.CreatedAt),
	}); err != nil {
		return err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(params.AgentID),
		UserID:       nullableText(params.UserID),
		Action:       "lessor.proposed",
		ParamsDigest: params.SubjectHash[:],
		Result:       nullableText("pending"),
		CreatedAt:    ts(params.CreatedAt),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ApproveOnboarding implements lessor.Store atomically: it locks the
// confirmation, re-verifies the server-built subject hash, requires an
// approved status (set by the /confirm page passkey ceremony) plus a
// single-use human_token bound to this exact confirmation and its wallet
// owner, then grants the lessor role, activates the pending profile,
// consumes the token/confirmation and emits lessor.onboarded — all in one
// transaction. The result carries the activated profile plus the owner's
// active, non-retiring node classes in the profile region, read inside the
// same transaction (fix F5): the API layer derives the public view from the
// committed result and performs no post-commit read. Agent credentials
// alone can never reach the writes (hard rule 3, SI-35).
func (s *Store) ApproveOnboarding(ctx context.Context, params lessor.ApproveParams) (lessor.ApproveResult, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return lessor.ApproveResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	conf, err := q.GetConfirmationForApprovalForUpdate(ctx, params.ConfirmationID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.ApproveResult{}, lessor.ErrOnboardingNotFound
		}
		return lessor.ApproveResult{}, err
	}
	// No oracle: a wrong kind or a wrong acting agent looks exactly like an
	// unknown application (identical 404 at the API layer).
	if conf.Kind != lessor.OnboardingConfirmationKind || conf.AgentID != params.AgentID {
		return lessor.ApproveResult{}, lessor.ErrOnboardingNotFound
	}
	// Re-verify the server-built subject and its hash so a tampered
	// confirmation row cannot approve a different onboarding (the subject
	// carries no agent-supplied text — hard rule 8).
	subjectHash, err := canonjson.Hash(conf.Subject)
	if err != nil || len(conf.SubjectHash) != 32 ||
		subtle.ConstantTimeCompare(subjectHash[:], conf.SubjectHash) != 1 {
		return lessor.ApproveResult{}, lessor.ErrOnboardingNotFound
	}
	var subject struct {
		Action        string `json:"action"`
		ApplicationID string `json:"application_id"`
		AgentID       string `json:"agent_id"`
		UserID        string `json:"user_id"`
		Region        string `json:"region"`
	}
	if err := json.Unmarshal(conf.Subject, &subject); err != nil ||
		subject.Action != "lessor_onboarding" ||
		subject.ApplicationID != conf.ID ||
		subject.AgentID != conf.AgentID ||
		subject.UserID == "" ||
		subject.Region == "" {
		return lessor.ApproveResult{}, lessor.ErrOnboardingNotFound
	}
	switch conf.Status {
	case "approved":
	case "expired":
		return lessor.ApproveResult{}, lessor.ErrOnboardingExpired
	case "pending":
		// The /confirm page ceremony (passkey + human_token mint) has not
		// happened: agent credentials cannot proceed.
		return lessor.ApproveResult{}, lessor.ErrHumanApprovalRequired
	default: // consumed, denied
		return lessor.ApproveResult{}, lessor.ErrOnboardingNotPending
	}
	if !params.Now.Before(timeFrom(conf.Deadline)) {
		return lessor.ApproveResult{}, lessor.ErrOnboardingExpired
	}

	tok, err := q.GetHumanTokenForUpdate(ctx, params.TokenHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.ApproveResult{}, lessor.ErrHumanTokenInvalid
		}
		return lessor.ApproveResult{}, err
	}
	if tok.ConfirmationID != conf.ID || tok.UserID != subject.UserID {
		return lessor.ApproveResult{}, lessor.ErrHumanTokenInvalid
	}
	if tok.UsedAt.Valid {
		return lessor.ApproveResult{}, lessor.ErrHumanTokenUsed
	}
	if !params.Now.Before(timeFrom(tok.ExpiresAt)) {
		return lessor.ApproveResult{}, lessor.ErrHumanTokenExpired
	}

	agent, err := q.GetAgentPolicyContext(ctx, conf.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.ApproveResult{}, lessor.ErrOnboardingNotFound
		}
		return lessor.ApproveResult{}, err
	}
	if agent.AgentStatus != "active" {
		return lessor.ApproveResult{}, lessor.ErrAgentNotActive
	}

	profile, err := q.GetLessorProfileByUserForUpdate(ctx, subject.UserID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.ApproveResult{}, lessor.ErrOnboardingNotFound
		}
		return lessor.ApproveResult{}, err
	}
	if profile.Status != lessor.ProfilePending {
		return lessor.ApproveResult{}, lessor.ErrOnboardingNotPending
	}
	// Region consistency (hard rule 10): the stored profile region and the
	// server-built subject region must agree.
	if profile.RegionID != subject.Region {
		return lessor.ApproveResult{}, lessor.ErrOnboardingNotFound
	}

	if err := q.GrantLessorRole(ctx, GrantLessorRoleParams{
		UserID:    subject.UserID,
		GrantedAt: ts(params.Now),
		GrantedBy: nullableText(subject.UserID), // the approving wallet owner
	}); err != nil {
		return lessor.ApproveResult{}, err
	}
	rows, err := q.ActivateLessorProfile(ctx, ActivateLessorProfileParams{
		UserID:    subject.UserID,
		UpdatedAt: ts(params.Now),
	})
	if err != nil {
		return lessor.ApproveResult{}, err
	}
	if rows != 1 {
		return lessor.ApproveResult{}, lessor.ErrOnboardingNotPending
	}
	rows, err = q.MarkHumanTokenUsed(ctx, MarkHumanTokenUsedParams{
		TokenHash: params.TokenHash,
		UsedAt:    ts(params.Now),
	})
	if err != nil {
		return lessor.ApproveResult{}, err
	}
	if rows != 1 {
		return lessor.ApproveResult{}, lessor.ErrHumanTokenUsed
	}
	rows, err = q.ConsumeConfirmation(ctx, conf.ID)
	if err != nil {
		return lessor.ApproveResult{}, err
	}
	if rows != 1 {
		return lessor.ApproveResult{}, lessor.ErrOnboardingNotFound
	}

	payload, err := json.Marshal(struct {
		UserID        string `json:"user_id"`
		ApplicationID string `json:"application_id"`
		AgentID       string `json:"agent_id"`
		RegionID      string `json:"region_id"`
	}{
		UserID:        subject.UserID,
		ApplicationID: subject.ApplicationID,
		AgentID:       subject.AgentID,
		RegionID:      subject.Region,
	})
	if err != nil {
		return lessor.ApproveResult{}, err
	}
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  agent.WalletID,
		AgentID:   nullableText(subject.AgentID),
		Type:      "lessor.onboarded",
		Payload:   payload,
		CreatedAt: ts(params.Now),
	}); err != nil {
		return lessor.ApproveResult{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(subject.AgentID),
		UserID:       nullableText(subject.UserID),
		Action:       "lessor.onboarded",
		ParamsDigest: conf.SubjectHash,
		Result:       nullableText("approved"),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return lessor.ApproveResult{}, err
	}
	// Fix F5: read the derived-profile inputs (the owner's active,
	// non-retiring node classes in the profile region) INSIDE this same
	// transaction, before it commits. The approval result carries them so
	// the API layer never performs a post-commit read — a transient read
	// failure can never turn an already-committed approval into an error.
	classes, err := q.ListOwnerActiveNodeClasses(ctx, ListOwnerActiveNodeClassesParams{
		OwnerID:  subject.UserID,
		RegionID: profile.RegionID,
		Now:      ts(params.Now),
	})
	if err != nil {
		return lessor.ApproveResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return lessor.ApproveResult{}, err
	}
	profile.Status = lessor.ProfileActive
	profile.UpdatedAt = ts(params.Now)
	return lessor.ApproveResult{
		Profile:           lessorProfileFromRow(profile),
		ActiveNodeClasses: classes,
	}, nil
}

// UpdateProfile implements lessor.Store atomically: it locks the profile row,
// updates the public fields (the status column is server-owned), emits the
// lessor.profile.updated event/audit and returns the updated row.
func (s *Store) UpdateProfile(ctx context.Context, params lessor.UpdateProfileParams) (lessor.Profile, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return lessor.Profile{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	row, err := q.GetLessorProfileByUserForUpdate(ctx, params.UserID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.Profile{}, lessor.ErrProfileNotFound
		}
		return lessor.Profile{}, err
	}
	rows, err := q.UpdateLessorProfileFields(ctx, UpdateLessorProfileFieldsParams{
		UserID:          params.UserID,
		DisplayName:     params.DisplayName,
		HardwareSummary: nullableText(params.HardwareSummary),
		UpdatedAt:       ts(params.UpdatedAt),
	})
	if err != nil {
		return lessor.Profile{}, err
	}
	if rows != 1 {
		return lessor.Profile{}, lessor.ErrProfileNotUpdatable
	}
	row.DisplayName = params.DisplayName
	row.HardwareSummary = nullableText(params.HardwareSummary)
	row.UpdatedAt = ts(params.UpdatedAt)

	payload, err := json.Marshal(struct {
		UserID          string `json:"user_id"`
		DisplayName     string `json:"display_name"`
		HardwareSummary string `json:"hardware_summary"`
	}{
		UserID:          params.UserID,
		DisplayName:     params.DisplayName,
		HardwareSummary: params.HardwareSummary,
	})
	if err != nil {
		return lessor.Profile{}, err
	}
	digest := sha256.Sum256(payload)
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  params.WalletID,
		AgentID:   nullableText(params.AgentID),
		Type:      "lessor.profile.updated",
		Payload:   payload,
		CreatedAt: ts(params.UpdatedAt),
	}); err != nil {
		return lessor.Profile{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(params.AgentID),
		UserID:       nullableText(params.UserID),
		Action:       "lessor.profile.updated",
		ParamsDigest: digest[:],
		Result:       nullableText("ok"),
		CreatedAt:    ts(params.UpdatedAt),
	}); err != nil {
		return lessor.Profile{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return lessor.Profile{}, err
	}
	return lessorProfileFromRow(row), nil
}

// GetNode implements lessor.Store: the node row plus the B3-07 retirement
// predicate (no secrets: cert fingerprints never leave the registry).
func (s *Store) GetNode(ctx context.Context, nodeID string, now time.Time) (lessor.OwnerNode, error) {
	node, err := s.q.GetNodeByID(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.OwnerNode{}, lessor.ErrNodeNotFound
		}
		return lessor.OwnerNode{}, err
	}
	retiring, err := nodeRetiring(ctx, s.q, nodeID, now)
	if err != nil {
		return lessor.OwnerNode{}, err
	}
	return ownerNodeFromNode(node, node.OwnerID, retiring), nil
}

// AssignNode implements lessor.Store atomically: it locks the node row,
// re-checks every claim predicate (unowned, status 'available', no active
// lease, no active pool deployment, region match, not retiring), runs the
// guarded claim UPDATE (one winner), emits lessor.node_assigned and returns
// the claimed node view.
func (s *Store) AssignNode(ctx context.Context, params lessor.AssignNodeParams) (lessor.OwnerNode, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return lessor.OwnerNode{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	node, err := q.GetNodeByIDForUpdate(ctx, params.NodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.OwnerNode{}, lessor.ErrNodeNotFound
		}
		return lessor.OwnerNode{}, err
	}
	// Every failed predicate is the same no-oracle ErrNodeNotFound: a
	// cross-owner, non-available or retiring node is indistinguishable from
	// an unknown one. Only 'available' nodes can be claimed: a node under an
	// active lease or pool deployment is 'assigned'/'active' (or 'offline')
	// in the node state machine, so a claim can never flip trust under an
	// active contract (fix F4).
	if node.OwnerID.Valid || node.Status != "available" || node.RegionID != params.ExpectedRegion {
		return lessor.OwnerNode{}, lessor.ErrNodeNotFound
	}
	retiring, err := nodeRetiring(ctx, q, params.NodeID, params.Now)
	if err != nil {
		return lessor.OwnerNode{}, err
	}
	if retiring {
		return lessor.OwnerNode{}, lessor.ErrNodeNotFound
	}
	// Defense in depth (fix F4): even though the state machine keeps a
	// contract node out of 'available', verify no active lease or pool
	// deployment row exists before the UPDATE, under the node row lock. An
	// inconsistent status must not be able to claim a contracted node.
	hasLease, err := q.NodeHasActiveLease(ctx, nullableText(params.NodeID))
	if err != nil {
		return lessor.OwnerNode{}, err
	}
	hasPool, err := q.NodeHasActivePoolDeployment(ctx, params.NodeID)
	if err != nil {
		return lessor.OwnerNode{}, err
	}
	if hasLease || hasPool {
		return lessor.OwnerNode{}, lessor.ErrNodeNotFound
	}
	rows, err := q.ClaimNodeForOwner(ctx, ClaimNodeForOwnerParams{
		ID:      params.NodeID,
		OwnerID: nullableText(params.OwnerID),
	})
	if err != nil {
		return lessor.OwnerNode{}, err
	}
	if rows != 1 {
		return lessor.OwnerNode{}, lessor.ErrNodeNotFound
	}
	payload, err := json.Marshal(struct {
		NodeID    string `json:"node_id"`
		OwnerID   string `json:"owner_id"`
		RegionID  string `json:"region_id"`
		NodeClass string `json:"node_class"`
		Trust     string `json:"trust"`
	}{
		NodeID:    params.NodeID,
		OwnerID:   params.OwnerID,
		RegionID:  node.RegionID,
		NodeClass: node.NodeClass,
		Trust:     "community",
	})
	if err != nil {
		return lessor.OwnerNode{}, err
	}
	digest := sha256.Sum256(payload)
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  params.WalletID,
		AgentID:   nullableText(params.AgentID),
		Type:      "lessor.node_assigned",
		Payload:   payload,
		CreatedAt: ts(params.Now),
	}); err != nil {
		return lessor.OwnerNode{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(params.AgentID),
		UserID:       nullableText(params.OwnerID),
		Action:       "lessor.node_assigned",
		ParamsDigest: digest[:],
		Result:       nullableText("ok"),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return lessor.OwnerNode{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return lessor.OwnerNode{}, err
	}
	node.OwnerID = nullableText(params.OwnerID)
	node.Trust = "community"
	return ownerNodeFromNode(node, nullableText(params.OwnerID), false), nil
}

// ListOwnerNodes implements lessor.Store (owner-scoped; see the SQL for the
// retirement flag).
func (s *Store) ListOwnerNodes(ctx context.Context, ownerID string, now time.Time) ([]lessor.OwnerNode, error) {
	rows, err := s.q.ListOwnerNodes(ctx, ListOwnerNodesParams{
		OwnerID: nullableText(ownerID),
		Now:     ts(now),
	})
	if err != nil {
		return nil, err
	}
	out := make([]lessor.OwnerNode, 0, len(rows))
	for _, row := range rows {
		out = append(out, lessor.OwnerNode{
			ID:            row.ID,
			OwnerID:       ownerID,
			RegionID:      row.RegionID,
			NodeClass:     row.NodeClass,
			LocationClass: row.LocationClass,
			Trust:         row.Trust,
			Status:        row.Status,
			Retiring:      row.Retiring,
		})
	}
	return out, nil
}

// ListOwnerAccounts implements lessor.Store (owner-scoped balance reads only,
// hard rule 10; exact decimal strings via the ::text cast).
func (s *Store) ListOwnerAccounts(ctx context.Context, ownerID string) ([]lessor.OwnerAccount, error) {
	rows, err := s.q.ListOwnerLessorAccounts(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	out := make([]lessor.OwnerAccount, 0, len(rows))
	for _, row := range rows {
		out = append(out, lessor.OwnerAccount{
			OwnerID:   row.OwnerID,
			RegionID:  row.RegionID,
			Currency:  row.Currency,
			Balance:   row.Balance,
			UpdatedAt: timeFrom(row.UpdatedAt),
		})
	}
	return out, nil
}

// ListOwnerRevenueByMonth implements lessor.Store (ledger-sourced,
// owner-scoped, region-local months; exact decimal strings).
func (s *Store) ListOwnerRevenueByMonth(ctx context.Context, ownerID string) ([]lessor.OwnerRevenueMonth, error) {
	rows, err := s.q.ListOwnerRevenueByMonth(ctx, nullableText(ownerID))
	if err != nil {
		return nil, err
	}
	out := make([]lessor.OwnerRevenueMonth, 0, len(rows))
	for _, row := range rows {
		out = append(out, lessor.OwnerRevenueMonth{
			RegionID: row.RegionID,
			Currency: row.Currency,
			Month:    row.Month,
			Accrued:  row.Accrued,
			Reversed: row.Reversed,
		})
	}
	return out, nil
}

// ListOwnerActiveNodeClasses implements lessor.Store.
func (s *Store) ListOwnerActiveNodeClasses(ctx context.Context, ownerID, regionID string, now time.Time) ([]string, error) {
	return s.q.ListOwnerActiveNodeClasses(ctx, ListOwnerActiveNodeClassesParams{
		OwnerID:  ownerID,
		RegionID: regionID,
		Now:      ts(now),
	})
}

// nodeRetiring applies the B3-07 retirement predicate: a node is retiring
// when a node_retirements row in notice/retiring has effective_at > now.
// q is *Queries (usable inside a transaction via WithTx).
func nodeRetiring(ctx context.Context, q *Queries, nodeID string, now time.Time) (bool, error) {
	return q.NodeIsRetiring(ctx, NodeIsRetiringParams{
		NodeID:      nodeID,
		EffectiveAt: ts(now),
	})
}

func ownerNodeFromNode(node Node, ownerID pgtype.Text, retiring bool) lessor.OwnerNode {
	n := lessor.OwnerNode{
		ID:            node.ID,
		RegionID:      node.RegionID,
		NodeClass:     node.NodeClass,
		LocationClass: node.LocationClass,
		Trust:         node.Trust,
		Status:        node.Status,
		Retiring:      retiring,
	}
	if ownerID.Valid {
		n.OwnerID = ownerID.String
	}
	return n
}

func lessorProfileFromRow(row LessorProfile) lessor.Profile {
	p := lessor.Profile{
		UserID:          row.UserID,
		DisplayName:     row.DisplayName,
		RegionID:        row.RegionID,
		Status:          row.Status,
		ReputationScore: numericToFloat64(row.ReputationScore),
		UptimePct:       numericToFloat64(row.UptimePct),
		CreatedAt:       timeFrom(row.CreatedAt),
		UpdatedAt:       timeFrom(row.UpdatedAt),
	}
	if row.HardwareSummary.Valid {
		p.HardwareSummary = row.HardwareSummary.String
	}
	return p
}

// numericToFloat64 converts a display-only percentage (reputation score,
// uptime) to *float64. These are NOT money (SI-1 covers amounts/prices) and
// the wire exposes them as numbers; NULL stays nil.
func numericToFloat64(n pgtype.Numeric) *float64 {
	if !n.Valid {
		return nil
	}
	f8, err := n.Float64Value()
	if err != nil || !f8.Valid {
		return nil
	}
	f := f8.Float64
	return &f
}
