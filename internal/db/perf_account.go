package db

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// GetAccountLatestBoard returns the newest chat board snapshot for a
// region/recipe pair (C3-02 Models checks table).
func (s *Store) GetAccountLatestBoard(ctx context.Context, regionID, recipeID string) (BoardSnapshot, error) {
	return s.q.GetLatestBoardSnapshot(ctx, GetLatestBoardSnapshotParams{
		RegionID: regionID, RecipeID: recipeID, RequestType: "chat",
	})
}

// ListAccountProviderHours returns the 24-hour hourly check/failure counts per
// offer inside [since, since+24h) for one chat board (C3-02).
func (s *Store) ListAccountProviderHours(ctx context.Context, regionID, recipeID string, since time.Time) ([]ListAccountProviderHoursRow, error) {
	return s.q.ListAccountProviderHours(ctx, ListAccountProviderHoursParams{
		Since:    pgtype.Timestamptz{Time: since.UTC(), Valid: true},
		RegionID: regionID,
		RecipeID: recipeID,
	})
}
