package perfstore_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/perfstore"
)

type fakeBoardRepo struct {
	keys      []perfstore.BoardKey
	inputs    map[perfstore.BoardKey]perf.BoardInput
	prev      map[perfstore.BoardKey]*perfstore.BoardSnapshotRef
	committed map[perfstore.BoardKey][]perf.Board
	failTrail bool
	failInput perfstore.BoardKey
}

func (r *fakeBoardRepo) ListBoardKeys(context.Context, time.Time) ([]perfstore.BoardKey, error) {
	return r.keys, nil
}
func (r *fakeBoardRepo) LatestBoard(_ context.Context, key perfstore.BoardKey) (*perfstore.BoardSnapshotRef, error) {
	return r.prev[key], nil
}
func (r *fakeBoardRepo) LoadBoardInput(_ context.Context, key perfstore.BoardKey, _ time.Time) (perf.BoardInput, error) {
	if key == r.failInput {
		return perf.BoardInput{}, errors.New("boom")
	}
	return r.inputs[key], nil
}
func (r *fakeBoardRepo) WithBoardTx(_ context.Context, key perfstore.BoardKey, fn func(context.Context, perfstore.BoardTx) error) error {
	tx := &fakeBoardTx{repo: r, key: key}
	if err := fn(context.Background(), tx); err != nil {
		return err
	}
	if r.committed == nil {
		r.committed = map[perfstore.BoardKey][]perf.Board{}
	}
	r.committed[key] = append(r.committed[key], tx.snapshot)
	return nil
}

type fakeBoardTx struct {
	repo     *fakeBoardRepo
	key      perfstore.BoardKey
	snapshot perf.Board
}

func (t *fakeBoardTx) LockBoardState(context.Context, perfstore.BoardKey, time.Time) (perf.LeaderState, error) {
	return perf.LeaderState{}, nil
}
func (t *fakeBoardTx) InsertBoardSnapshot(_ context.Context, b perf.Board) (int64, error) {
	t.snapshot = b
	return 1, nil
}
func (t *fakeBoardTx) InsertBoardChange(context.Context, perfstore.BoardKey, perf.BoardChange, int64, int64, time.Time) (int64, error) {
	if t.repo.failTrail {
		return 0, errors.New("trail insert failed")
	}
	return 1, nil
}
func (t *fakeBoardTx) SaveBoardState(context.Context, perfstore.BoardKey, perf.LeaderState, time.Time) error {
	return nil
}

func sampleBoardInput() perf.BoardInput {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	tokens := int64(100)
	total := int64(1000)
	first := int64(100)
	samples := make([]perf.InputSample, 0, 80)
	base := now.Add(-80 * 5 * time.Minute)
	for i := 0; i < 80; i++ {
		samples = append(samples, perf.InputSample{
			RoundAt: base.Add(time.Duration(i) * 5 * time.Minute), RequestType: "chat",
			DeploymentID: "pd_a", Outcome: "ok", TotalMS: &total, FirstTokenMS: &first, TokensOut: &tokens,
		})
	}
	return perf.BoardInput{
		Region: "cn-gd", RecipeID: "rc-12", Model: "m", RequestType: "chat", Now: now,
		Settings: perf.DefaultSettings, PriceAmount: "1.00", PriceCurrency: "CNY",
		Offers: []perf.BoardInputOffer{{
			OfferID: "of_a", RegionID: "cn-gd", RecipeID: "rc-12", Model: "m", ProviderName: "Lessor A", PriceAmount: "1.00",
			Deployments: []perf.BoardInputDeployment{{
				DeploymentID: "pd_a", NodeClass: "l40s-48g", HealthKnown: true, Up: true, Sellable: true, Samples: samples,
			}},
		}},
	}
}

func TestRunScoreTickFailedTrailLeavesNoSnapshotAndOtherBoardsContinue(t *testing.T) {
	key1 := perfstore.BoardKey{RegionID: "cn-gd", RecipeID: "rc-12", Model: "m", RequestType: "chat"}
	key2 := perfstore.BoardKey{RegionID: "cn-gd", RecipeID: "rc-13", Model: "m", RequestType: "chat"}
	input := sampleBoardInput()
	repo := &fakeBoardRepo{
		keys:      []perfstore.BoardKey{key1, key2},
		inputs:    map[perfstore.BoardKey]perf.BoardInput{key1: input, key2: input},
		failTrail: true,
	}
	if _, err := perfstore.RunScoreTick(context.Background(), repo, input.Now, nil); err == nil {
		t.Fatal("RunScoreTick succeeded despite trail failure")
	}
	if len(repo.committed) != 0 {
		t.Fatalf("snapshots committed despite failed trail insert: %+v", repo.committed)
	}

	// One board failing input does not stop the other board.
	repo2 := &fakeBoardRepo{
		keys:      []perfstore.BoardKey{key1, key2},
		inputs:    map[perfstore.BoardKey]perf.BoardInput{key1: input, key2: input},
		failInput: key1,
	}
	res, err := perfstore.RunScoreTick(context.Background(), repo2, input.Now, nil)
	if err == nil || res.Snapshots != 1 || len(repo2.committed[key2]) != 1 {
		t.Fatalf("mixed result = %+v err=%v committed=%+v", res, err, repo2.committed)
	}
}

func TestDeleteOldBoardSnapshotsKeepsTrailReferenced(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "perf.sql"))
	if err != nil {
		t.Fatal(err)
	}
	sql := string(raw)
	idx := strings.Index(sql, "-- name: DeleteOldBoardSnapshots")
	if idx < 0 {
		t.Fatal("DeleteOldBoardSnapshots query missing")
	}
	q := sql[idx:]
	for _, frag := range []string{
		"snapshot_before = b.id", "snapshot_after = b.id", "computed_at < sqlc.arg(before)",
		"route_changes r WHERE r.board_snapshot_id = b.id",
		"token_sessions s WHERE s.board_snapshot_id = b.id",
	} {
		if !strings.Contains(q[:strings.Index(q, ";")], frag) {
			t.Fatalf("DeleteOldBoardSnapshots missing %q", frag)
		}
	}
}
