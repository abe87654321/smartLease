// Per-node frpc credentials (audit M4): the platform issues a distinct token
// to each node over the verified mTLS control channel, stores only its
// SHA-256 hash, and revokes it when the node is retired. The frps HTTP auth
// plugin verifies the token hash and the node's assigned domains.
package nodes

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ql/compute-lease/internal/db"
)

// TunnelCredentialPrefix identifies per-node frpc credentials.
const TunnelCredentialPrefix = "qft_"

// TunnelCredentialResult is the response of POST /node/v1/tunnel-credential.
// Token is the plaintext credential and exists only in this one response;
// the database stores SHA-256(token).
type TunnelCredentialResult struct {
	SpecVersion string    `json:"spec_version"`
	NodeID      string    `json:"node_id"`
	Token       string    `json:"token"`
	Version     int32     `json:"credential_version"`
	IssuedAt    time.Time `json:"issued_at"`
}

// IssueTunnelCredential implements ControlBackend: it issues (or rotates) the
// calling node's frpc credential. The node identity is the verified mTLS
// client certificate, never a body field. Only the token hash is stored; the
// plaintext is returned once with Cache-Control: no-store.
func (s *Service) IssueTunnelCredential(ctx context.Context, nodeID string) (TunnelCredentialResult, error) {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return TunnelCredentialResult{}, ErrNodeNotFound
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return TunnelCredentialResult{}, err
	}
	token := TunnelCredentialPrefix + base64.RawURLEncoding.EncodeToString(raw)
	hash := sha256.Sum256([]byte(token))
	now := s.now().UTC().Truncate(time.Microsecond)

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return TunnelCredentialResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	// Lock the node row: serializes issuing with a concurrent retirement
	// (which revokes the credential in its own transaction).
	node, err := q.GetNodeByIDForUpdate(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return TunnelCredentialResult{}, ErrNodeNotFound
		}
		return TunnelCredentialResult{}, err
	}
	if node.Status == NodeStatusDisabled {
		return TunnelCredentialResult{}, ErrNodeDisabled
	}
	version, err := q.UpsertNodeTunnelCredential(ctx, db.UpsertNodeTunnelCredentialParams{
		NodeID: nodeID, TokenHash: hash[:], IssuedAt: ts(now),
	})
	if err != nil {
		return TunnelCredentialResult{}, err
	}
	auditBody, err := json.Marshal(struct {
		NodeID   string    `json:"node_id"`
		Version  int32     `json:"credential_version"`
		IssuedAt time.Time `json:"issued_at"`
	}{NodeID: nodeID, Version: version, IssuedAt: now})
	if err != nil {
		return TunnelCredentialResult{}, err
	}
	digest := sha256.Sum256(auditBody)
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		Action: "node.tunnel_credential_issued", ParamsDigest: digest[:],
		Result: nullableText("ok"), CreatedAt: ts(now),
	}); err != nil {
		return TunnelCredentialResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TunnelCredentialResult{}, err
	}
	return TunnelCredentialResult{
		SpecVersion: SpecVersion, NodeID: nodeID, Token: token, Version: version, IssuedAt: now,
	}, nil
}

// RevokeTunnelCredential dissolves the active frpc credential of a node.
// Revocation is idempotent; a retired node is also disabled so Authenticate
// fails closed independently. An explicit revocation writes an audit row;
// the node.retired fan-out records its own audit in the same transaction.
func (s *Service) RevokeTunnelCredential(ctx context.Context, nodeID string) error {
	nodeID = strings.TrimSpace(nodeID)
	if nodeID == "" {
		return ErrNodeNotFound
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	rows, err := q.RevokeNodeTunnelCredential(ctx, db.RevokeNodeTunnelCredentialParams{
		NodeID: nodeID, RevokedAt: ts(now),
	})
	if err != nil {
		return err
	}
	if rows > 0 {
		if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
			Action: "node.tunnel_credential_revoked", ParamsDigest: nil,
			Result: nullableText("ok"), CreatedAt: ts(now),
		}); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
