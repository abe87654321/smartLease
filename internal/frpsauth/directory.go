package frpsauth

import (
	"context"
	"crypto/subtle"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/db"
)

// DBDirectory reads node tunnel credentials and assigned scopes from the
// control-plane database. Production deployments should point the plugin at a
// read-only role (IMPLEMENTATION §12 / docs/AUDIT-M4-M5-INFRA.md).
type DBDirectory struct {
	pool *pgxpool.Pool
}

// NewDBDirectory builds the Postgres-backed plugin directory.
func NewDBDirectory(pool *pgxpool.Pool) (*DBDirectory, error) {
	if pool == nil {
		return nil, errors.New("frpsauth: database pool is required")
	}
	return &DBDirectory{pool: pool}, nil
}

func (d *DBDirectory) VerifyTunnelCredential(ctx context.Context, nodeID string, tokenHash []byte) (bool, error) {
	row, err := db.New(d.pool).GetNodeTunnelCredentialForAuth(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if row.RevokedAt.Valid || row.NodeStatus == "disabled" {
		return false, nil
	}
	if len(row.TokenHash) != len(tokenHash) || len(tokenHash) == 0 {
		return false, nil
	}
	return subtle.ConstantTimeCompare(row.TokenHash, tokenHash) == 1, nil
}

func (d *DBDirectory) ListTunnelScopes(ctx context.Context, nodeID string) ([]Scope, error) {
	rows, err := db.New(d.pool).ListTunnelScopesForNode(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	out := make([]Scope, 0, len(rows))
	for _, row := range rows {
		out = append(out, Scope{ID: row.ScopeID, RegionID: row.RegionID})
	}
	return out, nil
}
