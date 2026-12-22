package perfstore

import (
	"context"
	"time"

	"github.com/ql/compute-lease/internal/db"
)

// RetentionResult reports rows deleted by the daily perf.retention job.
type RetentionResult struct {
	PerfSamplesDeleted    int64
	BoardSnapshotsDeleted int64
}

const (
	perfSampleRetention    = 90 * 24 * time.Hour
	boardSnapshotRetention = 7 * 24 * time.Hour
)

// RunRetentionTick deletes perf_samples older than 90 days and board
// snapshots older than 7 days that no board_changes row names (B5-11 adds
// route_changes/token_sessions references when those tables exist).
func (s *Store) RunRetentionTick(ctx context.Context, now time.Time) (RetentionResult, error) {
	q := db.New(s.pool)
	samples, err := q.DeleteOldPerfSamples(ctx, tsPG(now.UTC().Add(-perfSampleRetention)))
	if err != nil {
		return RetentionResult{}, err
	}
	snapshots, err := q.DeleteOldBoardSnapshots(ctx, tsPG(now.UTC().Add(-boardSnapshotRetention)))
	if err != nil {
		return RetentionResult{PerfSamplesDeleted: samples}, err
	}
	return RetentionResult{PerfSamplesDeleted: samples, BoardSnapshotsDeleted: snapshots}, nil
}
