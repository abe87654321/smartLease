package db

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/idempotency"
)

// IdempotencyStore adapts Store to the idempotency.Store interface.
type IdempotencyStore struct {
	store *Store
}

// NewIdempotencyStore wraps a Store as an idempotency.Store.
func NewIdempotencyStore(store *Store) *IdempotencyStore {
	return &IdempotencyStore{store: store}
}

func (s *IdempotencyStore) Get(ctx context.Context, agentID, key string) (idempotency.Record, error) {
	return s.store.GetIdempotency(ctx, agentID, key)
}

func (s *IdempotencyStore) Insert(ctx context.Context, rec idempotency.Record) (bool, error) {
	return s.store.InsertIdempotency(ctx, rec)
}

func (s *IdempotencyStore) Complete(ctx context.Context, agentID, key string, status int, body []byte) (bool, error) {
	return s.store.CompleteIdempotency(ctx, agentID, key, status, body)
}

func (s *IdempotencyStore) Delete(ctx context.Context, agentID, key string, createdAt time.Time) (bool, error) {
	return s.store.DeleteIdempotency(ctx, agentID, key, createdAt)
}

// GetIdempotency loads one idempotency record.
func (s *Store) GetIdempotency(ctx context.Context, agentID, key string) (idempotency.Record, error) {
	row, err := s.q.GetIdempotency(ctx, GetIdempotencyParams{AgentID: agentID, Key: key})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return idempotency.Record{}, idempotency.ErrNotFound
		}
		return idempotency.Record{}, err
	}
	status := 0
	if row.ResponseStatus.Valid {
		status = int(row.ResponseStatus.Int32)
	}
	return idempotency.Record{
		AgentID:        row.AgentID,
		Key:            row.Key,
		RequestHash:    row.RequestHash,
		ResponseStatus: status,
		ResponseBody:   row.ResponseBody,
		CreatedAt:      timeFrom(row.CreatedAt),
	}, nil
}

// InsertIdempotency inserts a pending placeholder, returning false if the key exists.
func (s *Store) InsertIdempotency(ctx context.Context, rec idempotency.Record) (bool, error) {
	rows, err := s.q.InsertIdempotency(ctx, InsertIdempotencyParams{
		AgentID:     rec.AgentID,
		Key:         rec.Key,
		RequestHash: rec.RequestHash,
		CreatedAt:   ts(rec.CreatedAt),
	})
	if err != nil {
		return false, err
	}
	return rows > 0, nil
}

// CompleteIdempotency stores status/body only for a still-pending record. The
// body is bound as text and cast to jsonb so the driver sends raw JSON text
// regardless of pgx query exec mode.
func (s *Store) CompleteIdempotency(ctx context.Context, agentID, key string, status int, body []byte) (bool, error) {
	bodyParam := pgtype.Text{}
	if len(body) > 0 {
		bodyParam = pgtype.Text{String: string(body), Valid: true}
	}
	rows, err := s.q.CompleteIdempotency(ctx, CompleteIdempotencyParams{
		AgentID:        agentID,
		Key:            key,
		ResponseStatus: pgtype.Int4{Int32: int32(status), Valid: true},
		ResponseBody:   bodyParam,
	})
	if err != nil {
		return false, err
	}
	return rows > 0, nil
}

// DeleteIdempotency removes a record if created_at still matches.
func (s *Store) DeleteIdempotency(ctx context.Context, agentID, key string, createdAt time.Time) (bool, error) {
	rows, err := s.q.DeleteIdempotency(ctx, DeleteIdempotencyParams{
		AgentID:   agentID,
		Key:       key,
		CreatedAt: ts(createdAt),
	})
	if err != nil {
		return false, err
	}
	return rows > 0, nil
}

// DeleteExpiredIdempotency removes records created before cutoff (for the
// future worker GC job).
func (s *Store) DeleteExpiredIdempotency(ctx context.Context, cutoff time.Time) (int64, error) {
	return s.q.DeleteExpiredIdempotency(ctx, ts(cutoff))
}
