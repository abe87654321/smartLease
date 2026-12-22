package perfstore

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/perf"
)

// Store is the PostgreSQL implementation of the perf jobs' store seams.
type Store struct {
	pool *pgxpool.Pool
}

// New builds a perf store over the worker's database pool.
func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// ListHealthDeployments returns every active pool deployment with its present
// health row and latest chat failure signals.
func (s *Store) ListHealthDeployments(ctx context.Context) ([]HealthDeployment, error) {
	rows, err := db.New(s.pool).ListDeploymentsForPerfHealth(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]HealthDeployment, 0, len(rows))
	for _, row := range rows {
		dep := HealthDeployment{
			DeploymentID:      row.DeploymentID,
			NodeID:            row.NodeID,
			RegionID:          row.RegionID,
			RecipeID:          row.RecipeID,
			Model:             row.Model,
			LastChatFailed:    row.LastChatFailed,
			LastTwoChatFailed: row.LastTwoChatFailed,
		}
		if row.HealthKnown {
			dep.Health = perf.Health{
				Up:        row.Up.Bool,
				Misses:    int(row.Misses.Int32),
				Hits:      int(row.Hits.Int32),
				ChangedAt: timeFromPG(row.ChangedAt),
				CheckedAt: timeFromPG(row.CheckedAt),
			}
		} else {
			// No deployment_health row yet: not yet known, treated as up
			// (§5.5); the scoring layer refuses to rank it until observed.
			dep.Health = perf.Health{Up: true}
		}
		out = append(out, dep)
	}
	return out, nil
}

// SaveDeploymentHealth overwrites one deployment's health row.
func (s *Store) SaveDeploymentHealth(ctx context.Context, deploymentID string, h perf.Health) error {
	if deploymentID == "" {
		return fmt.Errorf("perfstore: deployment_id is required")
	}
	if h.ChangedAt.IsZero() || h.CheckedAt.IsZero() {
		return fmt.Errorf("perfstore: health timestamps are required")
	}
	_, err := db.New(s.pool).UpsertDeploymentHealth(ctx, db.UpsertDeploymentHealthParams{
		DeploymentID: deploymentID,
		Up:           h.Up,
		Misses:       int32(h.Misses),
		Hits:         int32(h.Hits),
		ChangedAt:    tsPG(h.ChangedAt),
		CheckedAt:    tsPG(h.CheckedAt),
	})
	return err
}

func tsPG(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()}
}

func timeFromPG(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}
