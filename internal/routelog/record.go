package routelog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
)

// BoardEntry is one board_changes row to write.
type BoardEntry struct {
	RegionID, RecipeID, Model, RequestType string
	Kind                                   string
	OfferID, FromValue, ToValue            string
	Code                                   string
	Params                                 map[string]string
	SnapshotBefore, SnapshotAfter          int64
	At                                     time.Time
}

// RecordBoardChange renders the reason and inserts one board_changes row in
// the caller's transaction. It never begins or commits.
func RecordBoardChange(ctx context.Context, q *db.Queries, e BoardEntry) (int64, error) {
	if q == nil {
		return 0, errors.New("routelog: queries are required")
	}
	if len(e.Params) == 0 {
		return 0, errors.New("routelog: reason_params must not be empty")
	}
	text, err := RenderReason(e.Kind, e.Code, e.Params)
	if err != nil {
		return 0, err
	}
	paramsJSON, err := json.Marshal(e.Params)
	if err != nil {
		return 0, fmt.Errorf("routelog: marshal reason_params: %w", err)
	}
	before := pgtype.Int8{}
	if e.SnapshotBefore > 0 {
		before = pgtype.Int8{Int64: e.SnapshotBefore, Valid: true}
	}
	id, err := q.InsertBoardChange(ctx, db.InsertBoardChangeParams{
		RegionID:       e.RegionID,
		RecipeID:       e.RecipeID,
		Model:          e.Model,
		RequestType:    e.RequestType,
		Kind:           e.Kind,
		OfferID:        nullableText(e.OfferID),
		FromValue:      nullableText(e.FromValue),
		ToValue:        nullableText(e.ToValue),
		ReasonCode:     e.Code,
		ReasonText:     text,
		ReasonParams:   paramsJSON,
		SnapshotBefore: before,
		SnapshotAfter:  e.SnapshotAfter,
		CreatedAt:      ts(e.At),
	})
	if err != nil {
		return 0, err
	}
	return id, nil
}

func nullableText(s string) pgtype.Text {
	if s == "" {
		return pgtype.Text{}
	}
	return pgtype.Text{String: s, Valid: true}
}

func ts(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()}
}
