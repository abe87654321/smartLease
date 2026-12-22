package perfstore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ql/compute-lease/internal/perf"
)

// BoardKey identifies one ranking board.
type BoardKey struct {
	RegionID    string
	RecipeID    string
	Model       string
	RequestType string
}

// BoardSnapshotRef is a stored snapshot id + decoded body.
type BoardSnapshotRef struct {
	ID    int64
	Board perf.Board
}

// BoardTx is the per-board transaction seam.
type BoardTx interface {
	LockBoardState(ctx context.Context, key BoardKey, now time.Time) (perf.LeaderState, error)
	InsertBoardSnapshot(ctx context.Context, board perf.Board) (int64, error)
	InsertBoardChange(ctx context.Context, key BoardKey, change perf.BoardChange, before, after int64, at time.Time) (int64, error)
	SaveBoardState(ctx context.Context, key BoardKey, state perf.LeaderState, now time.Time) error
}

// BoardRepo is the database seam of the perf.score job.
type BoardRepo interface {
	ListBoardKeys(ctx context.Context, now time.Time) ([]BoardKey, error)
	LatestBoard(ctx context.Context, key BoardKey) (*BoardSnapshotRef, error)
	LoadBoardInput(ctx context.Context, key BoardKey, now time.Time) (perf.BoardInput, error)
	WithBoardTx(ctx context.Context, key BoardKey, fn func(ctx context.Context, tx BoardTx) error) error
}

// ScoreTickResult reports one perf.score tick.
type ScoreTickResult struct {
	Boards    int
	Snapshots int
	Changes   int
}

// RunScoreTick scores every board. One failing board does not stop the
// others; each board's snapshot, changes and state update commit in one
// transaction (a failed trail insert rolls the snapshot back too).
func RunScoreTick(ctx context.Context, repo BoardRepo, now time.Time, logger *slog.Logger) (ScoreTickResult, error) {
	if repo == nil {
		return ScoreTickResult{}, errors.New("perfstore: board repo is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	keys, err := repo.ListBoardKeys(ctx, now)
	if err != nil {
		return ScoreTickResult{}, fmt.Errorf("list perf boards: %w", err)
	}
	res := ScoreTickResult{Boards: len(keys)}
	var errs []error
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		var prev *BoardSnapshotRef
		prev, err = repo.LatestBoard(ctx, key)
		if err != nil {
			errs = append(errs, fmt.Errorf("board %s/%s/%s latest: %w", key.RegionID, key.RecipeID, key.RequestType, err))
			continue
		}
		input, err := repo.LoadBoardInput(ctx, key, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("board %s/%s/%s input: %w", key.RegionID, key.RecipeID, key.RequestType, err))
			continue
		}
		var snapshotID int64
		var changes []perf.BoardChange
		err = repo.WithBoardTx(ctx, key, func(ctx context.Context, tx BoardTx) error {
			state, err := tx.LockBoardState(ctx, key, now)
			if err != nil {
				return fmt.Errorf("lock board_state: %w", err)
			}
			input.PrevLeader = state
			board := perf.BuildBoard(input)
			snapshotID, err = tx.InsertBoardSnapshot(ctx, board)
			if err != nil {
				return fmt.Errorf("insert board_snapshot: %w", err)
			}
			changes = perf.DiffBoards(prevBoard(prev), board)
			beforeID := int64(0)
			if prev != nil {
				beforeID = prev.ID
			}
			for _, ch := range changes {
				if _, err := tx.InsertBoardChange(ctx, key, ch, beforeID, snapshotID, board.ComputedAt); err != nil {
					return fmt.Errorf("insert board_change %s/%s: %w", ch.Kind, ch.Code, err)
				}
			}
			if err := tx.SaveBoardState(ctx, key, board.NextLeader, now); err != nil {
				return fmt.Errorf("save board_state: %w", err)
			}
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("board %s/%s/%s: %w", key.RegionID, key.RecipeID, key.RequestType, err))
			continue
		}
		res.Snapshots++
		res.Changes += len(changes)
		logger.Debug("perf.score board scored",
			"region_id", key.RegionID, "recipe_id", key.RecipeID,
			"request_type", key.RequestType, "snapshot_id", snapshotID, "changes", len(changes))
	}
	return res, errors.Join(errs...)
}

func prevBoard(prev *BoardSnapshotRef) *perf.Board {
	if prev == nil {
		return nil
	}
	return &prev.Board
}
