// Node claim codes (DESIGN.md §9.3): the proof that whoever claims a node
// also controls it. The node asks for a code over its mTLS control channel,
// its operator hands the code to the owner's agent, and the agent sends it
// with POST /v1/lessors/nodes/{node_id}/claim.
package nodes

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/lessor"
)

// ErrNodeOwned is returned when a node that already has an owner asks for a
// claim code.
var ErrNodeOwned = errors.New("nodes: node already has an owner")

// ClaimCodeResult is the response of POST /node/v1/claim-code. ClaimCode is
// the plaintext and exists only in this one response.
type ClaimCodeResult struct {
	SpecVersion string    `json:"spec_version"`
	NodeID      string    `json:"node_id"`
	ClaimCode   string    `json:"claim_code"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// IssueClaimCode implements ControlBackend: it creates a one-time claim code
// for the calling node and replaces any earlier one. The identity is the
// verified mTLS client certificate (node.ID), so a code can only ever be
// issued to the node it is for. Only the hash is stored; the audit row
// records that a code was issued, never the code or its hash.
func (s *Service) IssueClaimCode(ctx context.Context, nodeID string) (ClaimCodeResult, error) {
	if nodeID == "" {
		return ClaimCodeResult{}, ErrNodeNotFound
	}
	code, hash, err := lessor.NewClaimCode()
	if err != nil {
		return ClaimCodeResult{}, err
	}
	now := s.now().UTC()
	expiresAt := now.Add(lessor.ClaimCodeTTL)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return ClaimCodeResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	// The node row lock serializes issuing with a concurrent claim (the claim
	// takes the same lock first).
	node, err := q.GetNodeByIDForUpdate(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ClaimCodeResult{}, ErrNodeNotFound
		}
		return ClaimCodeResult{}, err
	}
	if node.Status == NodeStatusDisabled {
		return ClaimCodeResult{}, ErrNodeDisabled
	}
	if node.OwnerID.Valid {
		return ClaimCodeResult{}, ErrNodeOwned
	}
	if err := q.UpsertNodeClaimCode(ctx, db.UpsertNodeClaimCodeParams{
		NodeID: nodeID, CodeHash: hash, CreatedAt: ts(now), ExpiresAt: ts(expiresAt),
	}); err != nil {
		return ClaimCodeResult{}, err
	}
	params, err := json.Marshal(struct {
		NodeID    string    `json:"node_id"`
		ExpiresAt time.Time `json:"expires_at"`
	}{NodeID: nodeID, ExpiresAt: expiresAt})
	if err != nil {
		return ClaimCodeResult{}, err
	}
	digest := sha256.Sum256(params)
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		Action:       "node.claim_code_issued",
		ParamsDigest: digest[:],
		Result:       nullableText("ok"),
		CreatedAt:    ts(now),
	}); err != nil {
		return ClaimCodeResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ClaimCodeResult{}, err
	}
	return ClaimCodeResult{
		SpecVersion: SpecVersion, NodeID: nodeID, ClaimCode: code, ExpiresAt: expiresAt,
	}, nil
}
