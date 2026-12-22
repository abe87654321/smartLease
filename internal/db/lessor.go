package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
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

// GetLessorProfileExact returns the raw profile row for the strategy router
// (B4-02): reputation_score / uptime_pct come back as exact pgtype.Numeric
// (hard rule 1: money and ranking decimals are never floats). A missing
// profile is (nil, nil) — for the router that is a MISSING TERM (redistributed
// weight), never an error and never an oracle (the router is not told who
// has no profile; it only sees the terms it can score).
func (s *Store) GetLessorProfileExact(ctx context.Context, userID string) (*LessorProfile, error) {
	row, err := s.q.GetLessorProfileByUser(ctx, userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &row, nil
}

// NumericDecimalString renders a pgtype.Numeric as an EXACT decimal string
// (the stored value is Int × 10^Exp; hard rule 1: ranking and money decimals
// never pass through a float). An invalid or NaN value yields ("", false) —
// the caller treats it as missing data (a degraded term), never as zero.
func NumericDecimalString(n pgtype.Numeric) (string, bool) {
	if !n.Valid || n.NaN || n.Int == nil {
		return "", false
	}
	if n.Int.Sign() == 0 {
		return "0", true
	}
	digits := new(big.Int).Abs(n.Int).String()
	sign := ""
	if n.Int.Sign() < 0 {
		sign = "-"
	}
	if n.Exp >= 0 {
		return sign + digits + strings.Repeat("0", int(n.Exp)), true
	}
	shift := int(-n.Exp)
	if shift >= len(digits) {
		return sign + "0." + strings.Repeat("0", shift-len(digits)) + digits, true
	}
	return sign + digits[:len(digits)-shift] + "." + digits[len(digits)-shift:], true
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

	// Fail closed when a profile row already exists — EXCEPT a REJECTED
	// profile (the B3-09 admin deny closed the application): the owner may
	// re-apply, and this transaction re-opens it (guarded rejected ->
	// pending, one winner) and supersedes the denied confirmation with a new
	// one. The FOR UPDATE read locks the row when present; the PK makes the
	// concurrent-Apply race fall onto the 23505 / 0-row mapping either way.
	existing, err := q.GetLessorProfileByUserForUpdate(ctx, params.UserID)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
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
	} else if existing.Status != lessor.ProfileRejected {
		// pending / active / suspended: an application is already in flight
		// (or the user is already onboarded) — refuse.
		return lessor.ErrAlreadyLessor
	} else if rows, err := q.ReopenLessorProfilePending(ctx, ReopenLessorProfilePendingParams{
		UserID: params.UserID, UpdatedAt: ts(params.CreatedAt),
	}); err != nil {
		return err
	} else if rows != 1 {
		// A racing re-apply (or a profile that moved) won the reopen; this
		// one loses. Same no-oracle refusal as the in-flight case.
		return lessor.ErrAlreadyLessor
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
// lease, no active pool deployment, region match, not retiring, unexpired
// claim code matches), consumes the claim code, runs the guarded claim UPDATE
// (one winner), emits lessor.node_assigned and returns the claimed node view.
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
	// Proof of control: the node's current claim code, issued to the node over
	// mTLS. No code, a wrong one and an expired one are the same 404. A
	// rejected claim rolls back and leaves the code usable: with 256 random
	// bits it cannot be guessed, and burning it would let anyone who knows the
	// node id block its real owner.
	stored, err := q.GetNodeClaimCode(ctx, params.NodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.OwnerNode{}, lessor.ErrNodeNotFound
		}
		return lessor.OwnerNode{}, err
	}
	if subtle.ConstantTimeCompare(stored.CodeHash, params.ClaimCodeHash) != 1 ||
		!params.Now.Before(stored.ExpiresAt.Time) {
		return lessor.OwnerNode{}, lessor.ErrNodeNotFound
	}
	if !params.ClassOffered {
		return lessor.OwnerNode{}, lessor.ErrNodeNotCommunityEligible
	}
	if used, err := q.DeleteNodeClaimCode(ctx, params.NodeID); err != nil {
		return lessor.OwnerNode{}, err
	} else if used != 1 {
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

// ---------------------------------------------------------------------------
// Sale calendar, admission and self-use drain (B3-04, §6.15).
// Window validity CHECKs live in migration 0024; every state transition is a
// guarded UPDATE (one winner, reruns are no-ops). The node row lock is the
// declare/cancel/admission gate (hard rule 10: region re-checked under it).

// DeclareCalendarWindow implements lessor.Store atomically: it locks the
// node row, re-checks the owner/region predicates (every failure is the
// same no-oracle ErrNodeNotFound — a cross-owner or region-mismatched node
// is indistinguishable from an unknown one), re-runs the authoritative
// ad-hoc overlap and minimum-lead checks, inserts the window (status
// 'declared') and writes the lessor.calendar.declared event + audit row in
// one transaction.
func (s *Store) DeclareCalendarWindow(ctx context.Context, params lessor.CalendarWriteParams) (lessor.CalendarWindow, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return lessor.CalendarWindow{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	w := params.Window
	node, err := q.GetNodeForCalendarUpdate(ctx, GetNodeForCalendarUpdateParams{
		NodeID: w.NodeID, Now: ts(params.Now),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.CalendarWindow{}, lessor.ErrNodeNotFound
		}
		return lessor.CalendarWindow{}, err
	}
	if !node.OwnerID.Valid || node.OwnerID.String != params.OwnerID || node.RegionID != params.ProfileRegion {
		return lessor.CalendarWindow{}, lessor.ErrNodeNotFound
	}
	// A retiring node is the same no-oracle 404 as an unknown one (B3-07:
	// no new supply on a withdrawing node) — the GetNodeForCalendarUpdate
	// retirement predicate, re-checked under the node row lock.
	if node.Retiring {
		return lessor.CalendarWindow{}, lessor.ErrNodeNotFound
	}
	// The region IANA zone is the authoritative input for weekly
	// wall-clock expansion (fetched under the node lock, never supplied by
	// the client). An unloadable zone is a server misconfiguration: fail
	// closed with an internal error, never a client-visible calendar error.
	loc, err := time.LoadLocation(node.Timezone)
	if err != nil {
		return lessor.CalendarWindow{}, fmt.Errorf("lessor: region timezone %q: %w", node.Timezone, err)
	}
	rows, err := q.ListNodeCalendarWindows(ctx, node.ID)
	if err != nil {
		return lessor.CalendarWindow{}, err
	}
	existing := CalendarWindowsFromNodeRows(rows)
	// Authoritative ad-hoc overlap (under the node row lock): a new
	// self_use/sold window may not overlap another non-cancelled ad-hoc
	// window of the node. Weekly windows may underlap — the ad-hoc window
	// wins at admission (§6.15, decision B).
	if w.IsAdHoc() {
		for i := range existing {
			ex := &existing[i]
			if ex.IsAdHoc() && !ex.StartsAt.IsZero() &&
				ex.StartsAt.Before(w.EndsAt) && w.StartsAt.Before(ex.EndsAt) {
				return lessor.CalendarWindow{}, lessor.ErrCalendarOverlap
			}
		}
	}
	// Authoritative minimum-lead: the window's next start must be at least
	// min_lead_hours after now (default 24 h, per-row override).
	lead := w.LeadDuration()
	if lead > 0 {
		ns := w.NextStart(params.Now, loc)
		if ns.IsZero() || ns.Before(params.Now.Add(lead)) {
			return lessor.CalendarWindow{}, lessor.ErrCalendarLead
		}
	}
	row, err := q.InsertCalendarWindow(ctx, InsertCalendarWindowParams{
		ID:           w.ID,
		NodeID:       w.NodeID,
		OwnerID:      w.OwnerID,
		Kind:         w.Kind,
		Weekday:      nullableText(w.WeekdayText()),
		StartLocal:   nullableText(w.StartLocalText()),
		EndLocal:     nullableText(w.EndLocalText()),
		StartsAt:     tsOrNull(w.StartsAt),
		EndsAt:       tsOrNull(w.EndsAt),
		MinLeadHours: int32(w.MinLeadHours),
		CreatedAt:    ts(params.Now),
	})
	if err != nil {
		return lessor.CalendarWindow{}, err
	}
	payload, err := json.Marshal(struct {
		WindowID string `json:"window_id"`
		NodeID   string `json:"node_id"`
		OwnerID  string `json:"owner_id"`
		Kind     string `json:"kind"`
		RegionID string `json:"region_id"`
	}{
		WindowID: w.ID, NodeID: w.NodeID, OwnerID: w.OwnerID,
		Kind: w.Kind, RegionID: node.RegionID,
	})
	if err != nil {
		return lessor.CalendarWindow{}, err
	}
	digest := sha256.Sum256(payload)
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  params.WalletID,
		AgentID:   nullableText(params.AgentID),
		Type:      "lessor.calendar.declared",
		Payload:   payload,
		CreatedAt: ts(params.Now),
	}); err != nil {
		return lessor.CalendarWindow{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(params.AgentID),
		UserID:       nullableText(params.OwnerID),
		Action:       "lessor.calendar.declared",
		ParamsDigest: digest[:],
		Result:       nullableText("ok"),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return lessor.CalendarWindow{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return lessor.CalendarWindow{}, err
	}
	return CalendarWindowFromInsertRow(row), nil
}

// CancelCalendarWindow implements lessor.Store atomically: it locks the
// window row, re-checks the owner predicate (no-oracle ErrCalendarWindowNotFound)
// and the lead-boundary lock (ErrCalendarLocked — no silent change under a
// renter's feet), runs the guarded declared -> cancelled UPDATE (one
// winner), writes the lessor.calendar.cancelled event + audit row and
// returns the cancelled window.
func (s *Store) CancelCalendarWindow(ctx context.Context, params lessor.CalendarCancelParams) (lessor.CalendarWindow, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return lessor.CalendarWindow{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	row, err := q.GetCalendarWindowForUpdate(ctx, params.WindowID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.CalendarWindow{}, lessor.ErrCalendarWindowNotFound
		}
		return lessor.CalendarWindow{}, err
	}
	// No oracle: a cross-owner window is indistinguishable from an unknown
	// one (identical 404 at the API layer).
	if row.OwnerID != params.OwnerID {
		return lessor.CalendarWindow{}, lessor.ErrCalendarWindowNotFound
	}
	w := CalendarWindowFromWindowRow(row)
	loc, err := time.LoadLocation(row.Timezone)
	if err != nil {
		return lessor.CalendarWindow{}, fmt.Errorf("lessor: region timezone %q: %w", row.Timezone, err)
	}
	if w.Locked(params.Now, loc) {
		return lessor.CalendarWindow{}, lessor.ErrCalendarLocked
	}
	rows, err := q.CancelCalendarWindow(ctx, CancelCalendarWindowParams{
		ID: w.ID, UpdatedAt: ts(params.Now),
	})
	if err != nil {
		return lessor.CalendarWindow{}, err
	}
	if rows != 1 {
		return lessor.CalendarWindow{}, lessor.ErrCalendarLocked
	}
	payload, err := json.Marshal(struct {
		WindowID string `json:"window_id"`
		NodeID   string `json:"node_id"`
		OwnerID  string `json:"owner_id"`
		Kind     string `json:"kind"`
		RegionID string `json:"region_id"`
	}{
		WindowID: w.ID, NodeID: w.NodeID, OwnerID: w.OwnerID,
		Kind: w.Kind, RegionID: row.RegionID,
	})
	if err != nil {
		return lessor.CalendarWindow{}, err
	}
	digest := sha256.Sum256(payload)
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  params.WalletID,
		AgentID:   nullableText(params.AgentID),
		Type:      "lessor.calendar.cancelled",
		Payload:   payload,
		CreatedAt: ts(params.Now),
	}); err != nil {
		return lessor.CalendarWindow{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(params.AgentID),
		UserID:       nullableText(params.OwnerID),
		Action:       "lessor.calendar.cancelled",
		ParamsDigest: digest[:],
		Result:       nullableText("ok"),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return lessor.CalendarWindow{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return lessor.CalendarWindow{}, err
	}
	w.Status = lessor.CalendarStatusCancelled
	w.UpdatedAt = params.Now
	return w, nil
}

// ListCalendarWindows implements lessor.Store (owner-scoped read; cross-owner
// rows are simply absent — no oracle).
func (s *Store) ListCalendarWindows(ctx context.Context, ownerID string) ([]lessor.CalendarWindow, error) {
	rows, err := s.q.ListOwnerCalendarWindows(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	out := make([]lessor.CalendarWindow, 0, len(rows))
	for i := range rows {
		out = append(out, CalendarWindowFromOwnerRow(rows[i]))
	}
	return out, nil
}

// AdmissionContext implements lessor.Store: the lock-free §6.15 admission
// state for one node. A missing node is NOT an error — it yields
// AdmissionInput{NodeExists: false} (admission: no_capacity).
func (s *Store) AdmissionContext(ctx context.Context, nodeID string, now time.Time) (lessor.AdmissionInput, error) {
	row, err := s.q.GetNodeAdmissionContext(ctx, GetNodeAdmissionContextParams{
		NodeID: nodeID, Now: ts(now),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.AdmissionInput{}, nil
		}
		return lessor.AdmissionInput{}, err
	}
	windows, err := s.q.ListNodeCalendarWindows(ctx, row.NodeID)
	if err != nil {
		return lessor.AdmissionInput{}, err
	}
	in := lessor.AdmissionInputFromNodeRow(true, row.Status, textOf(row.OwnerID), row.Timezone, row.Retiring, CalendarWindowsFromNodeRows(windows))
	return in, nil
}

// ListDueDrainWindows implements lessor.Store (calendar.drain tick 1 scan).
func (s *Store) ListDueDrainWindows(ctx context.Context, now time.Time, drainLead time.Duration) ([]lessor.CalendarWindow, error) {
	rows, err := s.q.ListDueDrainWindows(ctx, ListDueDrainWindowsParams{
		DrainLead: formatPGInterval(drainLead), Now: ts(now),
	})
	if err != nil {
		return nil, err
	}
	out := make([]lessor.CalendarWindow, 0, len(rows))
	for _, row := range rows {
		out = append(out, calendarWindowFromTickRow(row.ID, row.NodeID, row.Kind, row.Status, row.StartsAt, row.EndsAt))
	}
	return out, nil
}

// MarkWindowDraining implements lessor.Store (calendar.drain tick 1): the
// guarded declared -> draining transition plus its platform-scoped
// node.self_use_draining event/audit in one transaction. ok=false when a
// concurrent tick or cancel already moved the window (idempotent no-op).
func (s *Store) MarkWindowDraining(ctx context.Context, windowID string, now time.Time) (bool, error) {
	return s.markWindowTransition(ctx, windowID, "node.self_use_draining", func(ctx context.Context, q *Queries, id string, at pgtype.Timestamptz) (int64, error) {
		return q.MarkWindowDraining(ctx, MarkWindowDrainingParams{ID: id, UpdatedAt: at})
	}, now)
}

// ListSelfUseStarting implements lessor.Store (calendar.drain tick 2 scan).
func (s *Store) ListSelfUseStarting(ctx context.Context, now time.Time) ([]lessor.CalendarWindow, error) {
	rows, err := s.q.ListSelfUseStarting(ctx, ts(now))
	if err != nil {
		return nil, err
	}
	out := make([]lessor.CalendarWindow, 0, len(rows))
	for _, row := range rows {
		out = append(out, calendarWindowFromTickRow(row.ID, row.NodeID, row.Kind, row.Status, row.StartsAt, row.EndsAt))
	}
	return out, nil
}

// MarkSelfUseActive implements lessor.Store (calendar.drain tick 2): the
// guarded -> active transition at starts_at plus the node.self_use_started
// event/audit. A window that never drained still starts (the scan covers
// every pre-active state).
func (s *Store) MarkSelfUseActive(ctx context.Context, windowID string, now time.Time) (bool, error) {
	return s.markWindowTransition(ctx, windowID, "node.self_use_started", func(ctx context.Context, q *Queries, id string, at pgtype.Timestamptz) (int64, error) {
		return q.MarkSelfUseActive(ctx, MarkSelfUseActiveParams{ID: id, UpdatedAt: at})
	}, now)
}

// ListSelfUseEnding implements lessor.Store (calendar.drain tick 3 scan).
func (s *Store) ListSelfUseEnding(ctx context.Context, now time.Time) ([]lessor.CalendarWindow, error) {
	rows, err := s.q.ListSelfUseEnding(ctx, ts(now))
	if err != nil {
		return nil, err
	}
	out := make([]lessor.CalendarWindow, 0, len(rows))
	for _, row := range rows {
		out = append(out, calendarWindowFromTickRow(row.ID, row.NodeID, row.Kind, row.Status, row.StartsAt, row.EndsAt))
	}
	return out, nil
}

// MarkSelfUseCancelled implements lessor.Store (calendar.drain tick 3): the
// guarded -> cancelled transition at ends_at plus the node.self_use_ended
// event/audit (the node returns to sale).
func (s *Store) MarkSelfUseCancelled(ctx context.Context, windowID string, now time.Time) (bool, error) {
	return s.markWindowTransition(ctx, windowID, "node.self_use_ended", func(ctx context.Context, q *Queries, id string, at pgtype.Timestamptz) (int64, error) {
		return q.MarkSelfUseCancelled(ctx, MarkSelfUseCancelledParams{ID: id, UpdatedAt: at})
	}, now)
}

// ReportDrainComplete implements lessor.Store: the node's control channel
// reports it stopped serving for its drain window. The guarded
// declared/draining -> drained transition plus the node.drain_completed
// event/audit commit in one transaction. ok=false when the node has no
// active drain window or the window already moved past 'drained' (a late or
// duplicate report is answered as an idempotent no-op, never an error).
func (s *Store) ReportDrainComplete(ctx context.Context, nodeID string, now time.Time) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	drain, err := q.GetNodeActiveDrainWindow(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if err := tx.Commit(ctx); err != nil {
				return false, err
			}
			return false, nil
		}
		return false, err
	}
	rows, err := q.ReportDrainCompleteWindow(ctx, ReportDrainCompleteWindowParams{
		ID: drain.ID, UpdatedAt: ts(now),
	})
	if err != nil {
		return false, err
	}
	if rows != 1 {
		// Already drained (duplicate report) or already active/cancelled
		// (late report): idempotent no-op ack.
		if err := tx.Commit(ctx); err != nil {
			return false, err
		}
		return false, nil
	}
	w, err := q.GetCalendarWindowForUpdate(ctx, drain.ID)
	if err != nil {
		return false, err
	}
	payload, err := json.Marshal(struct {
		WindowID string `json:"window_id"`
		NodeID   string `json:"node_id"`
		OwnerID  string `json:"owner_id"`
		Kind     string `json:"kind"`
		RegionID string `json:"region_id"`
		Status   string `json:"status"`
	}{
		WindowID: w.ID, NodeID: w.NodeID, OwnerID: w.OwnerID,
		Kind: w.Kind, RegionID: w.RegionID, Status: w.Status,
	})
	if err != nil {
		return false, err
	}
	if err := writeCalendarDrainEvent(ctx, q, "node.drain_completed", w.OwnerID, payload, now); err != nil {
		return false, err
	}
	// The fixed 'accuracy' reputation event (B3-06): the declared drain
	// completed — one deduped row per window (the guarded UPDATE above
	// guarantees the winner records it exactly once).
	if err := recordReputationEvent(ctx, q, w.OwnerID, w.NodeID, lessor.ReputationKindAccuracy, w.ID, now); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// markWindowTransition runs one guarded calendar window transition in its
// own transaction: the guarded UPDATE (one winner; 0 rows means a concurrent
// tick or cancel already moved the window — reported as ok=false, committed
// as a no-op), then the platform-scoped event + audit row for the new
// status. Idempotent throughout (SI-36).
func (s *Store) markWindowTransition(
	ctx context.Context,
	windowID string,
	eventType string,
	transition func(ctx context.Context, q *Queries, id string, at pgtype.Timestamptz) (int64, error),
	now time.Time,
) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	// Pre-read (FOR UPDATE) the window's PRE-TRANSITION status: it decides
	// the fixed reputation event (B3-06) — a self_use window that reaches
	// 'active' without a completed drain is a no_show, one that starts from
	// 'drained' earned its lead_time (and the mirror at the end). The row
	// lock also serializes this read with the guarded UPDATE below.
	prev, err := q.GetCalendarWindowForUpdate(ctx, windowID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// No such window: the guarded UPDATE would be a no-op anyway.
			if err := tx.Commit(ctx); err != nil {
				return false, err
			}
			return false, nil
		}
		return false, err
	}
	rows, err := transition(ctx, q, windowID, ts(now))
	if err != nil {
		return false, err
	}
	if rows != 1 {
		if err := tx.Commit(ctx); err != nil {
			return false, err
		}
		return false, nil
	}
	w, err := q.GetCalendarWindowForUpdate(ctx, windowID)
	if err != nil {
		return false, err
	}
	payload, err := json.Marshal(struct {
		WindowID string `json:"window_id"`
		NodeID   string `json:"node_id"`
		OwnerID  string `json:"owner_id"`
		Kind     string `json:"kind"`
		RegionID string `json:"region_id"`
		Status   string `json:"status"`
	}{
		WindowID: w.ID, NodeID: w.NodeID, OwnerID: w.OwnerID,
		Kind: w.Kind, RegionID: w.RegionID, Status: w.Status,
	})
	if err != nil {
		return false, err
	}
	if err := writeCalendarDrainEvent(ctx, q, eventType, w.OwnerID, payload, now); err != nil {
		return false, err
	}
	// The fixed reputation event for this transition (B3-06), deduped and
	// committed in the SAME transaction as the transition — a lost insert
	// would leave an objective supply event without its input row.
	if kind, refSuffix, record := windowReputationEvent(eventType, prev.Status); record {
		if err := recordReputationEvent(ctx, q, w.OwnerID, w.NodeID, kind, w.ID+refSuffix, now); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// writeCalendarDrainEvent records a platform-scoped self-use lifecycle event
// plus an audit row. The self-use drain is a platform operation driven by
// the owner's calendar (no acting agent, no wallet stream), so the event
// carries the empty wallet id — invisible to every wallet-scoped stream —
// and the audit row's principal is the window owner (the
// writePoolDeploymentEvent precedent).
func writeCalendarDrainEvent(ctx context.Context, q *Queries, eventType, ownerID string, payload []byte, now time.Time) error {
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  "",
		AgentID:   pgtype.Text{},
		Type:      eventType,
		Payload:   payload,
		CreatedAt: ts(now),
	}); err != nil {
		return err
	}
	digest := sha256.Sum256(payload)
	return q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      pgtype.Text{},
		UserID:       nullableText(ownerID),
		Action:       eventType,
		ParamsDigest: digest[:],
		Result:       nullableText("ok"),
		CreatedAt:    ts(now),
	})
}

// CalendarWindowsFromNodeRows converts the generated node-scoped calendar
// window rows (shared by the admission paths in internal/nodes,
// internal/lease and internal/tokenflow).
func CalendarWindowsFromNodeRows(rows []ListNodeCalendarWindowsRow) []lessor.CalendarWindow {
	out := make([]lessor.CalendarWindow, 0, len(rows))
	for _, row := range rows {
		out = append(out, calendarWindowFromNodeRow(row))
	}
	return out
}

// CalendarWindowFromInsertRow converts the InsertCalendarWindow RETURNING row.
func CalendarWindowFromInsertRow(row InsertCalendarWindowRow) lessor.CalendarWindow {
	return calendarWindowFromWindowFields(
		row.ID, row.NodeID, row.OwnerID, row.Kind, row.Weekday,
		row.StartLocal, row.EndLocal, row.StartsAt, row.EndsAt,
		row.CreatedAt, row.UpdatedAt, row.Status, row.MinLeadHours,
	)
}

// CalendarWindowFromOwnerRow converts a ListOwnerCalendarWindows row.
func CalendarWindowFromOwnerRow(row ListOwnerCalendarWindowsRow) lessor.CalendarWindow {
	return calendarWindowFromWindowFields(
		row.ID, row.NodeID, row.OwnerID, row.Kind, row.Weekday,
		row.StartLocal, row.EndLocal, row.StartsAt, row.EndsAt,
		row.CreatedAt, row.UpdatedAt, row.Status, row.MinLeadHours,
	)
}

// CalendarWindowFromWindowRow converts a GetCalendarWindowForUpdate row.
func CalendarWindowFromWindowRow(row GetCalendarWindowForUpdateRow) lessor.CalendarWindow {
	return calendarWindowFromWindowFields(
		row.ID, row.NodeID, row.OwnerID, row.Kind, row.Weekday,
		row.StartLocal, row.EndLocal, row.StartsAt, row.EndsAt,
		row.CreatedAt, row.UpdatedAt, row.Status, row.MinLeadHours,
	)
}

func calendarWindowFromNodeRow(row ListNodeCalendarWindowsRow) lessor.CalendarWindow {
	return calendarWindowFromWindowFields(
		row.ID, row.NodeID, row.OwnerID, row.Kind, row.Weekday,
		row.StartLocal, row.EndLocal, row.StartsAt, row.EndsAt,
		row.CreatedAt, row.UpdatedAt, row.Status, row.MinLeadHours,
	)
}

func calendarWindowFromTickRow(id, nodeID, kind, status string, startsAt, endsAt pgtype.Timestamptz) lessor.CalendarWindow {
	return lessor.CalendarWindow{
		ID: id, NodeID: nodeID, Kind: kind, Status: status,
		StartsAt: timeFrom(startsAt), EndsAt: timeFrom(endsAt),
	}
}

func calendarWindowFromWindowFields(
	id, nodeID, ownerID, kind, weekday, startLocal, endLocal string,
	startsAt, endsAt, createdAt, updatedAt pgtype.Timestamptz,
	status string, minLeadHours int32,
) lessor.CalendarWindow {
	w := lessor.CalendarWindow{
		ID:           id,
		NodeID:       nodeID,
		OwnerID:      ownerID,
		Kind:         kind,
		Status:       status,
		MinLeadHours: int(minLeadHours),
		StartsAt:     timeFrom(startsAt),
		EndsAt:       timeFrom(endsAt),
		CreatedAt:    timeFrom(createdAt),
		UpdatedAt:    timeFrom(updatedAt),
	}
	if weekday != "" {
		if v, err := strconv.Atoi(weekday); err == nil {
			w.Weekday = &v
		}
	}
	if startLocal != "" {
		s := normalizeWallClock(startLocal)
		w.StartLocal = &s
	}
	if endLocal != "" {
		s := normalizeWallClock(endLocal)
		w.EndLocal = &s
	}
	return w
}

// normalizeWallClock maps the driver's 'HH24:MI:SS' wall-clock text to the
// 'HH:MM' wire form (windows are 1 h aligned, so seconds are always 00).
func normalizeWallClock(s string) string {
	if i := strings.IndexByte(s, ':'); i > 0 {
		if j := strings.IndexByte(s[i+1:], ':'); j >= 0 {
			return s[:i+j+1]
		}
	}
	return s
}

// tsOrNull renders a time.Time for a nullable timestamptz parameter
// (zero -> NULL; ad-hoc windows leave the wall-clock columns NULL and vice
// versa per the migration 0024 CHECK).
func tsOrNull(t time.Time) pgtype.Timestamptz {
	if t.IsZero() {
		return pgtype.Timestamptz{}
	}
	return ts(t)
}

// formatPGInterval renders a duration as an exact Postgres interval literal
// (whole milliseconds; the drain lead is configured in minutes).
func formatPGInterval(d time.Duration) string {
	return fmt.Sprintf("%d milliseconds", d.Milliseconds())
}

func textOf(t pgtype.Text) string {
	if t.Valid {
		return t.String
	}
	return ""
}

// ---------------------------------------------------------------------------
// Node retirement (B3-07, IMPLEMENTATION section 6.17).

// RequestRetirement implements lessor.Store atomically: it locks the node
// row, re-checks every predicate (every failed predicate is the same
// no-oracle lessor.ErrRetirementNotFound — unknown node, cross-owner,
// platform node, region mismatch and already-retired are indistinguishable
// from an unknown one), refuses an existing notice/retiring row (409),
// inserts the 'notice' row with the server-computed effective_at, writes
// the node.retiring event + audit row and returns the stored row with the
// node attributes.
func (s *Store) RequestRetirement(ctx context.Context, params lessor.RetireParams) (lessor.Retirement, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return lessor.Retirement{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	node, err := q.GetNodeByIDForUpdate(ctx, params.NodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.Retirement{}, lessor.ErrRetirementNotFound
		}
		return lessor.Retirement{}, err
	}
	if !node.OwnerID.Valid || node.OwnerID.String != params.OwnerID || node.RegionID != params.ExpectedRegion {
		return lessor.Retirement{}, lessor.ErrRetirementNotFound
	}
	// An existing row: notice/retiring is the typed 409; 'retired' is
	// terminal and re-retire is refused with the SAME no-oracle 404 (no
	// state oracle, and the owner cannot un-retire silently — there is no
	// route back).
	if ret, err := q.GetNodeRetirementByNode(ctx, params.NodeID); err == nil {
		switch ret.Status {
		case lessor.RetirementStatusNotice, lessor.RetirementStatusRetiring:
			return lessor.Retirement{}, lessor.ErrAlreadyRetiring
		default:
			return lessor.Retirement{}, lessor.ErrRetirementNotFound
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return lessor.Retirement{}, err
	}
	if err := q.InsertNodeRetirement(ctx, InsertNodeRetirementParams{
		NodeID: params.NodeID, AnnouncedAt: ts(params.Now), EffectiveAt: ts(params.EffectiveAt),
	}); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			// Defensive: the node row lock above serializes concurrent
			// requests, so a racing insert is invisible; if one ever wins
			// the PK, answer the typed 409, never a 500.
			return lessor.Retirement{}, lessor.ErrAlreadyRetiring
		}
		return lessor.Retirement{}, err
	}
	// Server-built payload (no secrets: no cert fingerprint, no tunnel
	// credentials — the registry keeps both private).
	payload, err := json.Marshal(struct {
		NodeID      string    `json:"node_id"`
		OwnerID     string    `json:"owner_id"`
		RegionID    string    `json:"region_id"`
		NodeClass   string    `json:"node_class"`
		Trust       string    `json:"trust"`
		AnnouncedAt time.Time `json:"announced_at"`
		EffectiveAt time.Time `json:"effective_at"`
	}{
		NodeID: params.NodeID, OwnerID: params.OwnerID,
		RegionID: node.RegionID, NodeClass: node.NodeClass, Trust: node.Trust,
		AnnouncedAt: params.Now, EffectiveAt: params.EffectiveAt,
	})
	if err != nil {
		return lessor.Retirement{}, err
	}
	digest := sha256.Sum256(payload)
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  params.WalletID,
		AgentID:   nullableText(params.AgentID),
		Type:      "node.retiring",
		Payload:   payload,
		CreatedAt: ts(params.Now),
	}); err != nil {
		return lessor.Retirement{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(params.AgentID),
		UserID:       nullableText(params.OwnerID),
		Action:       "node.retiring",
		ParamsDigest: digest[:],
		Result:       nullableText("ok"),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return lessor.Retirement{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return lessor.Retirement{}, err
	}
	return lessor.Retirement{
		NodeID: params.NodeID, OwnerID: params.OwnerID,
		RegionID:    node.RegionID,
		NodeClass:   node.NodeClass,
		Trust:       node.Trust,
		NodeStatus:  node.Status,
		AnnouncedAt: params.Now,
		EffectiveAt: params.EffectiveAt,
		Status:      lessor.RetirementStatusNotice,
		CreatedAt:   params.Now,
		UpdatedAt:   params.Now,
	}, nil
}

// ListDueRetirements implements lessor.Store (deterministic tick scan).
func (s *Store) ListDueRetirements(ctx context.Context, now time.Time) ([]lessor.Retirement, error) {
	rows, err := s.q.ListDueRetirements(ctx, ts(now))
	if err != nil {
		return nil, err
	}
	out := make([]lessor.Retirement, 0, len(rows))
	for _, r := range rows {
		out = append(out, lessor.Retirement{
			NodeID:      r.NodeID,
			AnnouncedAt: timeFrom(r.AnnouncedAt),
			EffectiveAt: timeFrom(r.EffectiveAt),
			Status:      r.Status,
			CreatedAt:   timeFrom(r.CreatedAt),
			UpdatedAt:   timeFrom(r.UpdatedAt),
		})
	}
	return out, nil
}

// RetireNode implements lessor.Store: the effective-time fan-out for ONE
// due node in ONE idempotent transaction (IMPLEMENTATION section 6.17):
// claim the row notice -> retiring (one winner; an already-'retiring' row
// is a crashed attempt and re-enters), same-region migration offers for the
// node's active leases, node disabled, pool deployment disabled, endpoint
// keys + live token sessions cascade-revoked, row closed retiring ->
// retired, node.retired event + audit rows.
//
// Lock order: node_retirements -> nodes -> leases (id order) ->
// pool_deployments -> endpoint_keys -> token_sessions. The renewal path
// takes leases -> nodes (the inverse pair); a Postgres deadlock aborts one
// side, which retries (this tick is idempotent) — the same exposure the
// outage sweeper already has.
func (s *Store) RetireNode(ctx context.Context, nodeID string, now time.Time) (lessor.RetiredNodeResult, bool, error) {
	res := lessor.RetiredNodeResult{NodeID: nodeID}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return res, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	// Claim: lock the retirement row. A missing row (defensive) or the
	// terminal 'retired' state is the idempotent no-op.
	row, err := q.GetNodeRetirementByNodeForUpdate(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if err := tx.Commit(ctx); err != nil {
				return res, false, err
			}
			return res, false, nil
		}
		return res, false, err
	}
	if row.Status == lessor.RetirementStatusRetired {
		if err := tx.Commit(ctx); err != nil {
			return res, false, err
		}
		return res, false, nil
	}
	if row.Status == lessor.RetirementStatusNotice {
		claimed, err := q.MarkRetirementRetiring(ctx, MarkRetirementRetiringParams{
			NodeID: nodeID, UpdatedAt: ts(now),
		})
		if err != nil {
			return res, false, err
		}
		if claimed != 1 {
			// A racing tick already claimed (or moved) the row: stand down.
			if err := tx.Commit(ctx); err != nil {
				return res, false, err
			}
			return res, false, nil
		}
	}
	effectiveAt := timeFrom(row.EffectiveAt)

	node, err := q.GetNodeByIDForUpdate(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			if err := tx.Commit(ctx); err != nil {
				return res, false, err
			}
			return res, false, nil
		}
		return res, false, err
	}

	// 1. Same-region migration offers for the node's active leases (DESIGN
	// section 10.1: active leases keep running through the notice and
	// receive a same-region migration offer at effective — the A2-05
	// lease.migration_offered mechanism, deduped per (lease, node,
	// effective_at) in migration_offers). The offer is a platform guarantee
	// at the owner's withdrawal, so it does NOT load/verify the lease
	// contract: the replacement is matched on the node's own
	// region/class/trust/location (hard rule 10: same region by
	// construction).
	leaseRows, err := q.ListActiveLeasesOnNode(ctx, nullableText(nodeID))
	if err != nil {
		return res, false, err
	}
	for _, leaseRow := range leaseRows {
		offered, err := s.retirementOfferForLease(ctx, tx, q, node, leaseRow, effectiveAt, now)
		if err != nil {
			return res, false, err
		}
		if offered {
			res.MigrationOffers++
		}
	}

	// 2. Disable the node: the control channel (registry Authenticate +
	// heartbeat) rejects disabled nodes — the platform-side revocation of
	// the node's control-plane credentials. The per-node frpc credential is
	// revoked below in the same transaction (audit M4).
	if node.Status != "disabled" {
		rows, err := q.SetNodeStatus(ctx, SetNodeStatusParams{
			ID: node.ID, Status: node.Status, Status_2: "disabled",
		})
		if err != nil {
			return res, false, err
		}
		if rows != 1 {
			return res, false, fmt.Errorf("db: disable retiring node %s: guarded update affected %d rows", nodeID, rows)
		}
	}
	// 2b. Revoke the node's per-node frpc credential (audit M4) in the same
	// transaction: the frps auth plugin rejects the revoked token immediately.
	if _, err := q.RevokeNodeTunnelCredential(ctx, RevokeNodeTunnelCredentialParams{
		NodeID: nodeID, RevokedAt: ts(now),
	}); err != nil {
		return res, false, err
	}

	// 3. Disable the node's live pool deployment (the B1-06 healthcheck-fail
	// disable pattern; the platform trust gate keeps owned nodes out of the
	// pool, so this is normally a no-op — defense in depth).
	if dep, err := q.GetPoolDeploymentByNode(ctx, nodeID); err == nil {
		if dep.Status != "disabled" {
			rows, err := q.SetPoolDeploymentStatus(ctx, SetPoolDeploymentStatusParams{
				ID: dep.ID, Status: dep.Status, Status_2: "disabled", UpdatedAt: ts(now),
			})
			if err != nil {
				return res, false, err
			}
			if rows != 1 {
				return res, false, fmt.Errorf("db: disable pool deployment %s: guarded update affected %d rows", dep.ID, rows)
			}
			depPayload, err := json.Marshal(struct {
				DeploymentID string `json:"deployment_id"`
				NodeID       string `json:"node_id"`
				RegionID     string `json:"region_id"`
				RecipeID     string `json:"recipe_id"`
				Model        string `json:"model"`
				Reason       string `json:"reason"`
			}{
				DeploymentID: dep.ID, NodeID: nodeID, RegionID: dep.RegionID,
				RecipeID: dep.RecipeID, Model: dep.Model,
				Reason: lessor.RetirementReasonNodeRetirement,
			})
			if err != nil {
				return res, false, err
			}
			// Platform-scoped event + audit (the writePoolDeploymentEvent
			// pattern): empty wallet id, NULL agent.
			if err := q.InsertEvent(ctx, InsertEventParams{
				WalletID: "", AgentID: pgtype.Text{},
				Type: "pool_deployment.failed", Payload: depPayload, CreatedAt: ts(now),
			}); err != nil {
				return res, false, err
			}
			if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
				AgentID: pgtype.Text{}, UserID: pgtype.Text{},
				Action: "pool_deployment.failed", ParamsDigest: depPayload,
				Result: nullableText("pool_deployment.failed"), CreatedAt: ts(now),
			}); err != nil {
				return res, false, err
			}
			res.PoolDeploymentDisabled++
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return res, false, err
	}

	// 4. Cascade-revoke the node's leases' endpoint keys (the B2-06
	// plan-expiry pattern: non-revoked only; one endpoint.key_revoked event
	// + audit row per key, reason node_retired).
	keyRows, err := q.RevokeEndpointKeysForNode(ctx, RevokeEndpointKeysForNodeParams{
		Now: ts(now), NodeID: nodeID,
	})
	if err != nil {
		return res, false, err
	}
	for _, k := range keyRows {
		keyPayload, err := json.Marshal(struct {
			LeaseID   string    `json:"lease_id"`
			KeyID     string    `json:"key_id"`
			Last4     string    `json:"last4"`
			Reason    string    `json:"reason"`
			RevokedAt time.Time `json:"revoked_at"`
		}{
			LeaseID: textOf(k.LeaseID), KeyID: k.ID, Last4: k.Last4,
			Reason: lessor.RetirementRevokeReason, RevokedAt: now,
		})
		if err != nil {
			return res, false, err
		}
		if err := q.InsertEvent(ctx, InsertEventParams{
			WalletID: k.WalletID, AgentID: nullableText(k.AgentID),
			Type: "endpoint.key_revoked", Payload: keyPayload, CreatedAt: ts(now),
		}); err != nil {
			return res, false, err
		}
		if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
			AgentID: nullableText(k.AgentID), UserID: pgtype.Text{},
			Action: "endpoint.key_revoked", Result: nullableText(k.ID), CreatedAt: ts(now),
		}); err != nil {
			return res, false, err
		}
		res.RevokedEndpointKeys++
	}

	// 5. Cascade-revoke the node's live pool-deployment token sessions
	// (non-revoked, unexpired — the B1-01 cascade rule; one
	// token_session.revoked event + audit row per session, wallet-scoped to
	// the session's contract).
	sessRows, err := q.RevokeTokenSessionsForNode(ctx, RevokeTokenSessionsForNodeParams{
		Now: ts(now), NodeID: nodeID,
	})
	if err != nil {
		return res, false, err
	}
	for _, sess := range sessRows {
		sessPayload, err := json.Marshal(struct {
			ContractID string `json:"contract_id"`
			SessionID  string `json:"session_id"`
			PoolKeyID  string `json:"pool_key_id"`
			Reason     string `json:"reason"`
		}{
			ContractID: sess.ContractID, SessionID: sess.ID,
			PoolKeyID: sess.PoolKeyID, Reason: lessor.RetirementRevokeReason,
		})
		if err != nil {
			return res, false, err
		}
		if err := q.InsertEvent(ctx, InsertEventParams{
			WalletID: sess.WalletID, AgentID: nullableText(sess.AgentID),
			Type: "token_session.revoked", Payload: sessPayload, CreatedAt: ts(now),
		}); err != nil {
			return res, false, err
		}
		if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
			AgentID: nullableText(sess.AgentID), UserID: pgtype.Text{},
			Action: "token_session.revoked", Result: nullableText(sess.ID), CreatedAt: ts(now),
		}); err != nil {
			return res, false, err
		}
		res.RevokedSessions++
	}

	// 6. Close the row: guarded retiring -> retired (one winner). Under the
	// row lock this is deterministic; anything else is a bug the retry will
	// surface (the transaction rolls back — nothing partial survives).
	done, err := q.MarkRetirementRetired(ctx, MarkRetirementRetiredParams{
		NodeID: nodeID, UpdatedAt: ts(now),
	})
	if err != nil {
		return res, false, err
	}
	if done != 1 {
		return res, false, fmt.Errorf("db: close retirement of node %s: guarded update affected %d rows", nodeID, done)
	}

	// 7. The completion event (platform-scoped, like the calendar drain:
	// empty wallet id — invisible to every wallet stream — audit principal
	// the node owner).
	retPayload, err := json.Marshal(struct {
		NodeID                 string    `json:"node_id"`
		OwnerID                string    `json:"owner_id"`
		RegionID               string    `json:"region_id"`
		EffectiveAt            time.Time `json:"effective_at"`
		MigrationOffers        int       `json:"migration_offers"`
		RevokedEndpointKeys    int       `json:"revoked_endpoint_keys"`
		RevokedSessions        int       `json:"revoked_sessions"`
		PoolDeploymentDisabled int       `json:"pool_deployment_disabled"`
	}{
		NodeID: nodeID, OwnerID: textOf(node.OwnerID), RegionID: node.RegionID,
		EffectiveAt:            effectiveAt,
		MigrationOffers:        res.MigrationOffers,
		RevokedEndpointKeys:    res.RevokedEndpointKeys,
		RevokedSessions:        res.RevokedSessions,
		PoolDeploymentDisabled: res.PoolDeploymentDisabled,
	})
	if err != nil {
		return res, false, err
	}
	digest := sha256.Sum256(retPayload)
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID: "", AgentID: pgtype.Text{},
		Type: "node.retired", Payload: retPayload, CreatedAt: ts(now),
	}); err != nil {
		return res, false, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID: pgtype.Text{}, UserID: nullableText(textOf(node.OwnerID)),
		Action: "node.retired", ParamsDigest: digest[:],
		Result: nullableText("ok"), CreatedAt: ts(now),
	}); err != nil {
		return res, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return res, false, err
	}
	return res, true, nil
}

// retirementOfferForLease runs ONE lease's retirement migration offer
// inside the RetireNode transaction: lease row lock + state re-check, the
// (lease, node, effective_at) dedupe check, the same-region replacement
// lookup, the migration_offers row (ON CONFLICT DO NOTHING), the
// active -> active lease.migration_offered transition (version-guarded),
// the ledger anchor, the wallet-scoped event and the audit row. It returns
// false (no error) when the lease moved, the offer already exists or the
// insert lost a race — the idempotent rerun path.
func (s *Store) retirementOfferForLease(
	ctx context.Context,
	tx pgx.Tx,
	q *Queries,
	node Node,
	leaseRow ListActiveLeasesOnNodeRow,
	effectiveAt, now time.Time,
) (bool, error) {
	locked, err := q.GetLeaseByIDForUpdate(ctx, leaseRow.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if locked.State != "active" || !locked.NodeID.Valid || locked.NodeID.String != node.ID {
		// The lease moved since the scan (terminated, migrated, reassigned):
		// skip, never fail the retirement.
		return false, nil
	}
	exists, err := q.HasMigrationOfferForOutage(ctx, HasMigrationOfferForOutageParams{
		LeaseID: locked.ID, NodeID: node.ID, OutageStartedAt: ts(effectiveAt),
	})
	if err != nil {
		return false, err
	}
	if exists {
		return false, nil
	}
	// A same-region replacement with the same class/trust/location (price,
	// SLA profile and data terms unchanged) when one is available; the offer
	// is recorded whether or not capacity exists (the A2-05 mechanism).
	targetID := ""
	if target, err := q.FindReplacementNodeForOutage(ctx, FindReplacementNodeForOutageParams{
		RegionID: node.RegionID, NodeClass: node.NodeClass, Trust: node.Trust,
		LocationClass: node.LocationClass, SourceNodeID: node.ID, Now: ts(now),
	}); err == nil {
		targetID = target.ID
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	offerID, err := newMigrationOfferID(now)
	if err != nil {
		return false, err
	}
	inserted, err := q.InsertMigrationOffer(ctx, InsertMigrationOfferParams{
		ID: offerID, LeaseID: locked.ID, NodeID: node.ID,
		OutageStartedAt: ts(effectiveAt), TargetNodeID: nullableText(targetID),
		Reason: lessor.RetirementReasonNodeRetirement, OfferedAt: ts(now),
	})
	if err != nil {
		return false, err
	}
	if inserted == 0 {
		return false, nil
	}
	// active -> active (trigger migration_offered, event
	// lease.migration_offered — the A2-05 state-machine row): the lease
	// keeps RUNNING through the retirement (DESIGN section 10.1). The row
	// is locked above, so the version guard is deterministic.
	rows, err := q.TransitionLeaseState(ctx, TransitionLeaseStateParams{
		ID: locked.ID, State: "active", State_2: locked.State, Version: locked.Version,
	})
	if err != nil {
		return false, err
	}
	if rows != 1 {
		return false, fmt.Errorf("db: lease %s moved under the retirement offer lock", locked.ID)
	}
	payload, err := json.Marshal(struct {
		LeaseID             string    `json:"lease_id"`
		From                string    `json:"from"`
		To                  string    `json:"to"`
		Trigger             string    `json:"trigger"`
		Version             int       `json:"version"`
		Reason              string    `json:"reason"`
		OfferID             string    `json:"offer_id"`
		SourceNodeID        string    `json:"source_node_id"`
		TargetNodeID        string    `json:"target_node_id,omitempty"`
		SameRegionOnly      bool      `json:"same_region_only"`
		NoExtraCost         bool      `json:"no_extra_cost"`
		RetirementEffective time.Time `json:"retirement_effective_at"`
	}{
		LeaseID: locked.ID, From: "active", To: "active",
		Trigger: "migration_offered", Version: int(locked.Version) + 1,
		Reason:  lessor.RetirementReasonNodeRetirement,
		OfferID: offerID, SourceNodeID: node.ID, TargetNodeID: targetID,
		SameRegionOnly: true, NoExtraCost: true, RetirementEffective: effectiveAt,
	})
	if err != nil {
		return false, err
	}
	entry, err := AppendLedgerEntry(ctx, tx, LedgerAppendInput{
		RegionID: locked.RegionID, Kind: "lease.migration_offered", RefID: locked.ID,
		Body: payload, CreatedAt: now,
	})
	if err != nil {
		return false, err
	}
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID: locked.WalletID, AgentID: nullableText(locked.AgentID),
		Type: "lease.migration_offered", Payload: payload, CreatedAt: ts(now),
	}); err != nil {
		return false, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID: nullableText(locked.AgentID), UserID: pgtype.Text{},
		Action: "lease.migration_offered", ParamsDigest: entry.Hash[:],
		Result:    nullableText("migration_offered"),
		LedgerSeq: pgtype.Int8{Int64: entry.Seq, Valid: true},
		CreatedAt: ts(now),
	}); err != nil {
		return false, err
	}
	return true, nil
}

// newMigrationOfferID generates an 'mo_…' migration offer id (the same
// time + random scheme as the lease package's newID — 6 timestamp bytes +
// 10 random bytes, standard base32, no padding).
func newMigrationOfferID(now time.Time) (string, error) {
	var raw [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(now.UnixMilli()))
	copy(raw[:6], ms[2:])
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("db: generate migration offer id: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	return "mo_" + enc, nil
}

// ---------------------------------------------------------------------------
// Owner console + audited admin actions (B3-09, §6.16/§6.17).
//
// Every ADMIN write carries the ACTING ADMIN in its params: the audit row's
// principal is the actor, never the affected owner (DECISIONS B3-01 ruling 8
// — admin audit is separate from usage logs). Each action has a DISTINCT
// audit action name and runs in its own transaction. Console (human session)
// writes scope their event to the owner's region wallet (events are
// wallet-scoped) and set the owner as the audit principal.

// HasAdminRole implements lessor.Store.
func (s *Store) HasAdminRole(ctx context.Context, userID string) (bool, error) {
	return s.q.HasAdminRole(ctx, userID)
}

// GetOwnerWalletByRegion implements lessor.Store. A missing wallet is the
// no-oracle ErrOwnerWalletNotFound (a console/admin write cannot scope its
// event without the owner's region wallet).
func (s *Store) GetOwnerWalletByRegion(ctx context.Context, ownerID, regionID string) (string, error) {
	id, err := s.q.GetOwnerWalletByRegion(ctx, GetOwnerWalletByRegionParams{
		UserID: ownerID, RegionID: regionID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", lessor.ErrOwnerWalletNotFound
		}
		return "", err
	}
	return id, nil
}

// GetRegionCurrency implements lessor.Store (the payout currency binding,
// B3-09 fix round 1). An unresolvable region fails closed as a mismatch —
// the no-oracle, no-row answer (the payout is simply refused).
func (s *Store) GetRegionCurrency(ctx context.Context, regionID string) (string, error) {
	cur, err := s.q.GetRegionCurrency(ctx, regionID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", lessor.ErrPayoutRegionMismatch
		}
		return "", err
	}
	return cur, nil
}

// ListPendingOnboardings implements lessor.Store (admin console read).
func (s *Store) ListPendingOnboardings(ctx context.Context) ([]lessor.PendingOnboarding, error) {
	rows, err := s.q.ListPendingOnboardings(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]lessor.PendingOnboarding, 0, len(rows))
	for _, r := range rows {
		out = append(out, lessor.PendingOnboarding{
			ConfirmationID:   r.ConfirmationID,
			AgentID:          r.AgentID,
			AgentDisplayName: r.AgentDisplayName,
			AgentKeyFP:       r.AgentKeyFp,
			UserID:           r.UserID,
			RegionID:         r.RegionID,
			CreatedAt:        timeFrom(r.CreatedAt),
			Deadline:         timeFrom(r.Deadline),
		})
	}
	return out, nil
}

// ListAdminLessorProfiles implements lessor.Store (admin console read).
func (s *Store) ListAdminLessorProfiles(ctx context.Context) ([]lessor.AdminLessor, error) {
	rows, err := s.q.ListAdminLessorProfiles(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]lessor.AdminLessor, 0, len(rows))
	for _, r := range rows {
		out = append(out, lessor.AdminLessor{
			UserID:          r.UserID,
			DisplayName:     r.DisplayName,
			RegionID:        r.RegionID,
			Status:          r.Status,
			ReputationScore: numericToFloat64(r.ReputationScore),
			UptimePct:       numericToFloat64(r.UptimePct),
			CreatedAt:       timeFrom(r.CreatedAt),
			UpdatedAt:       timeFrom(r.UpdatedAt),
		})
	}
	return out, nil
}

// ListAdminRetirements implements lessor.Store (admin console read).
func (s *Store) ListAdminRetirements(ctx context.Context) ([]lessor.AdminRetirement, error) {
	rows, err := s.q.ListAdminRetirements(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]lessor.AdminRetirement, 0, len(rows))
	for _, r := range rows {
		item := lessor.AdminRetirement{
			NodeID:      r.NodeID,
			RegionID:    r.RegionID,
			NodeClass:   r.NodeClass,
			NodeStatus:  r.NodeStatus,
			Status:      r.Status,
			AnnouncedAt: timeFrom(r.AnnouncedAt),
			EffectiveAt: timeFrom(r.EffectiveAt),
		}
		if r.OwnerID.Valid {
			item.OwnerID = r.OwnerID.String
		}
		out = append(out, item)
	}
	return out, nil
}

// DenyOnboarding implements lessor.Store: the admin deny action in ONE
// transaction. It locks the lessor_onboarding confirmation, re-verifies the
// server-built subject (a wrong kind or a tampered subject is the no-oracle
// ErrOnboardingNotFound), requires a pending confirmation, marks it 'denied'
// (guarded, one winner), moves the pending profile to 'rejected' (guarded,
// one winner — closes the application so the owner may re-apply), and writes
// the lessor.onboarding_denied event (scoped to the applicant's agent
// wallet, parity with the approve path) + the admin audit row (principal =
// the ACTING ADMIN). Agent credentials can never reach this (hard rule 3).
func (s *Store) DenyOnboarding(ctx context.Context, params lessor.DenyParams) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	conf, err := q.GetConfirmationForApprovalForUpdate(ctx, params.ConfirmationID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.ErrOnboardingNotFound
		}
		return err
	}
	// No oracle: a wrong kind or a tampered subject looks exactly like an
	// unknown application (identical error, no state leak).
	if conf.Kind != lessor.OnboardingConfirmationKind {
		return lessor.ErrOnboardingNotFound
	}
	subjectHash, err := canonjson.Hash(conf.Subject)
	if err != nil || len(conf.SubjectHash) != 32 ||
		subtle.ConstantTimeCompare(subjectHash[:], conf.SubjectHash) != 1 {
		return lessor.ErrOnboardingNotFound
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
		return lessor.ErrOnboardingNotFound
	}
	// Only a PENDING confirmation can be denied: an approved/consumed one is
	// already onboarded, an expired/denied one is closed.
	if conf.Status != "pending" {
		return lessor.ErrOnboardingNotPending
	}

	// The applicant's agent wallet scopes the event (parity with the
	// approve path's lessor.onboarded).
	agent, err := q.GetLessorActorContext(ctx, conf.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.ErrOnboardingNotFound
		}
		return err
	}

	if rows, err := q.DenyOnboardingConfirmation(ctx, conf.ID); err != nil {
		return err
	} else if rows != 1 {
		return lessor.ErrOnboardingNotPending
	}
	if rows, err := q.RejectLessorProfile(ctx, RejectLessorProfileParams{
		UserID: subject.UserID, UpdatedAt: ts(params.Now),
	}); err != nil {
		return err
	} else if rows != 1 {
		return lessor.ErrOnboardingNotPending
	}

	payload, err := json.Marshal(struct {
		ConfirmationID string `json:"confirmation_id"`
		AgentID        string `json:"agent_id"`
		UserID         string `json:"user_id"`
		RegionID       string `json:"region_id"`
	}{
		ConfirmationID: conf.ID, AgentID: conf.AgentID,
		UserID: subject.UserID, RegionID: subject.Region,
	})
	if err != nil {
		return err
	}
	digest := sha256.Sum256(payload)
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  agent.WalletID,
		AgentID:   nullableText(conf.AgentID),
		Type:      "lessor.onboarding_denied",
		Payload:   payload,
		CreatedAt: ts(params.Now),
	}); err != nil {
		return err
	}
	// Admin audit: the principal is the ACTING ADMIN, never the applicant.
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(conf.AgentID),
		UserID:       nullableText(params.AdminID),
		Action:       "lessor.onboarding_denied",
		ParamsDigest: digest[:],
		Result:       nullableText("denied"),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// SuspendLessor implements lessor.Store: the admin suspend action in ONE
// transaction. It locks the profile, requires status 'active' (a non-active
// profile or a re-suspend is ErrLessorNotSuspendable; a missing profile is
// the no-oracle ErrProfileNotFound), runs the guarded active -> suspended
// UPDATE (one winner), writes the lessor.suspended event (scoped to the
// lessor's region wallet) + the admin audit row (principal = the ACTING
// ADMIN). There is no resume route in B3-09.
func (s *Store) SuspendLessor(ctx context.Context, params lessor.SuspendLessorParams) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	profile, err := q.GetLessorProfileByUserForUpdate(ctx, params.LessorUserID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.ErrProfileNotFound
		}
		return err
	}
	if profile.Status != lessor.ProfileActive {
		return lessor.ErrLessorNotSuspendable
	}
	if rows, err := q.SuspendLessorProfile(ctx, SuspendLessorProfileParams{
		UserID: params.LessorUserID, UpdatedAt: ts(params.Now),
	}); err != nil {
		return err
	} else if rows != 1 {
		return lessor.ErrLessorNotSuspendable
	}
	walletID, err := q.GetOwnerWalletByRegion(ctx, GetOwnerWalletByRegionParams{
		UserID: params.LessorUserID, RegionID: profile.RegionID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.ErrOwnerWalletNotFound
		}
		return err
	}
	payload, err := json.Marshal(struct {
		UserID   string `json:"user_id"`
		RegionID string `json:"region_id"`
	}{UserID: params.LessorUserID, RegionID: profile.RegionID})
	if err != nil {
		return err
	}
	digest := sha256.Sum256(payload)
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  walletID,
		AgentID:   pgtype.Text{},
		Type:      "lessor.suspended",
		Payload:   payload,
		CreatedAt: ts(params.Now),
	}); err != nil {
		return err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      pgtype.Text{},
		UserID:       nullableText(params.AdminID),
		Action:       "lessor.suspended",
		ParamsDigest: digest[:],
		Result:       nullableText("suspended"),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ShortenRetirement implements lessor.Store: the admin emergency-shorten
// action (§6.17) in ONE transaction. It locks the node_retirements row first
// (matching the RetireNode lock order: node_retirements -> nodes), requires a
// notice/retiring row with effective_at > now, runs the guarded UPDATE (new
// strictly earlier than old and in the future — one winner), writes the
// node.retirement_shortened event (scoped to the node owner's region wallet)
// + the admin audit row (principal = the ACTING ADMIN). No shortenable row or
// an invalid new time is ErrRetirementNotShortenable.
func (s *Store) ShortenRetirement(ctx context.Context, params lessor.ShortenRetirementParams) (lessor.Retirement, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return lessor.Retirement{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	ret, err := q.GetNodeRetirementByNodeForUpdate(ctx, params.NodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.Retirement{}, lessor.ErrRetirementNotFound
		}
		return lessor.Retirement{}, err
	}
	if (ret.Status != lessor.RetirementStatusNotice && ret.Status != lessor.RetirementStatusRetiring) ||
		!timeFrom(ret.EffectiveAt).After(params.Now) {
		return lessor.Retirement{}, lessor.ErrRetirementNotShortenable
	}
	node, err := q.GetNodeByID(ctx, params.NodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.Retirement{}, lessor.ErrRetirementNotFound
		}
		return lessor.Retirement{}, err
	}
	if !node.OwnerID.Valid {
		return lessor.Retirement{}, lessor.ErrRetirementNotShortenable
	}
	oldEffective := timeFrom(ret.EffectiveAt)
	if rows, err := q.ShortenNodeRetirement(ctx, ShortenNodeRetirementParams{
		NodeID: params.NodeID, EffectiveAt: ts(params.NewEffectiveAt), UpdatedAt: ts(params.Now),
	}); err != nil {
		return lessor.Retirement{}, err
	} else if rows != 1 {
		return lessor.Retirement{}, lessor.ErrRetirementNotShortenable
	}
	walletID, err := q.GetOwnerWalletByRegion(ctx, GetOwnerWalletByRegionParams{
		UserID: node.OwnerID.String, RegionID: node.RegionID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return lessor.Retirement{}, lessor.ErrOwnerWalletNotFound
		}
		return lessor.Retirement{}, err
	}
	payload, err := json.Marshal(struct {
		NodeID       string    `json:"node_id"`
		OwnerID      string    `json:"owner_id"`
		RegionID     string    `json:"region_id"`
		NodeClass    string    `json:"node_class"`
		OldEffective time.Time `json:"old_effective_at"`
		NewEffective time.Time `json:"new_effective_at"`
	}{
		NodeID: params.NodeID, OwnerID: node.OwnerID.String,
		RegionID: node.RegionID, NodeClass: node.NodeClass,
		OldEffective: oldEffective, NewEffective: params.NewEffectiveAt,
	})
	if err != nil {
		return lessor.Retirement{}, err
	}
	digest := sha256.Sum256(payload)
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  walletID,
		AgentID:   pgtype.Text{},
		Type:      "node.retirement_shortened",
		Payload:   payload,
		CreatedAt: ts(params.Now),
	}); err != nil {
		return lessor.Retirement{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      pgtype.Text{},
		UserID:       nullableText(params.AdminID),
		Action:       "node.retirement_shortened",
		ParamsDigest: digest[:],
		Result:       nullableText(params.NodeID),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return lessor.Retirement{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return lessor.Retirement{}, err
	}
	return lessor.Retirement{
		NodeID: params.NodeID, OwnerID: node.OwnerID.String,
		RegionID:    node.RegionID,
		NodeClass:   node.NodeClass,
		Trust:       node.Trust,
		NodeStatus:  node.Status,
		AnnouncedAt: timeFrom(ret.AnnouncedAt),
		EffectiveAt: params.NewEffectiveAt,
		Status:      ret.Status,
		CreatedAt:   timeFrom(ret.CreatedAt),
		UpdatedAt:   params.Now,
	}, nil
}
