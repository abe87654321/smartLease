package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/idempotency"
)

// TestInt_IdempotencyStore verifies the Postgres idempotency store: insert
// conflict uniqueness, pending/completed round trip (jsonb body), delete, and
// concurrent placeholder inserts yielding exactly one owner.
func TestInt_IdempotencyStore(t *testing.T) {
	ctx := context.Background()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		pg, err := postgres.Run(ctx, "postgres:16",
			postgres.WithDatabase("compute_lease"),
			postgres.WithUsername("lease"),
			postgres.WithPassword("lease"),
			postgres.BasicWaitStrategies(),
		)
		if err != nil {
			t.Fatalf("start postgres container: %v", err)
		}
		testcontainers.CleanupContainer(t, pg)
		dsn, err = pg.ConnectionString(ctx, "sslmode=disable")
		if err != nil {
			t.Fatalf("postgres connection string: %v", err)
		}
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer sqlDB.Close()
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.UpContext(ctx, sqlDB, filepath.Join("..", "..", "db", "migrations")); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	defer pool.Close()

	store := NewStore(pool)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	agent := "ag_int_idem_" + suffix
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	hash := []byte("request-hash-1")

	rec := idempotency.Record{AgentID: agent, Key: "key-1", RequestHash: hash, CreatedAt: now}
	inserted, err := store.InsertIdempotency(ctx, rec)
	if err != nil || !inserted {
		t.Fatalf("InsertIdempotency first = %v, %v; want true, nil", inserted, err)
	}
	inserted, err = store.InsertIdempotency(ctx, rec)
	if err != nil || inserted {
		t.Fatalf("InsertIdempotency duplicate = %v, %v; want false, nil", inserted, err)
	}

	pending, err := store.GetIdempotency(ctx, agent, "key-1")
	if err != nil {
		t.Fatalf("GetIdempotency pending: %v", err)
	}
	if string(pending.RequestHash) != string(hash) || pending.ResponseStatus != 0 || len(pending.ResponseBody) != 0 || !pending.CreatedAt.Equal(now) {
		t.Errorf("pending record = %+v", pending)
	}
	if _, err := store.GetIdempotency(ctx, agent, "missing"); !errors.Is(err, idempotency.ErrNotFound) {
		t.Errorf("GetIdempotency missing error = %v, want ErrNotFound", err)
	}

	responseBody := []byte(`{"spec_version":"1.1","ok":true}`)
	completedOK, err := store.CompleteIdempotency(ctx, agent, "key-1", 200, responseBody)
	if err != nil || !completedOK {
		t.Fatalf("CompleteIdempotency = %v, %v; want true, nil", completedOK, err)
	}
	// A second Complete on an already-completed row must not overwrite it.
	completedOK, err = store.CompleteIdempotency(ctx, agent, "key-1", 500, []byte(`{"overwrite":true}`))
	if err != nil || completedOK {
		t.Fatalf("second CompleteIdempotency = %v, %v; want false, nil", completedOK, err)
	}
	completed, err := store.GetIdempotency(ctx, agent, "key-1")
	if err != nil {
		t.Fatalf("GetIdempotency completed: %v", err)
	}
	if completed.ResponseStatus != 200 || !json.Valid(completed.ResponseBody) {
		t.Errorf("completed record = %+v", completed)
	}
	var decoded struct {
		SpecVersion string `json:"spec_version"`
		OK          bool   `json:"ok"`
	}
	if err := json.Unmarshal(completed.ResponseBody, &decoded); err != nil || decoded.SpecVersion != "1.1" || !decoded.OK {
		t.Errorf("completed body = %s err=%v", completed.ResponseBody, err)
	}

	// Concurrent placeholder inserts for one key: exactly one wins.
	const workers = 5
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := store.InsertIdempotency(ctx, idempotency.Record{
				AgentID: agent, Key: "concurrent-key", RequestHash: hash, CreatedAt: now,
			})
			if err != nil {
				t.Errorf("concurrent InsertIdempotency: %v", err)
				return
			}
			if ok {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Errorf("concurrent inserts winning = %d, want 1", wins)
	}

	// CAS delete: wrong created_at does not delete; the observed one does.
	deleted, err := store.DeleteIdempotency(ctx, agent, "key-1", now.Add(time.Second))
	if err != nil || deleted {
		t.Fatalf("DeleteIdempotency(wrong created_at) = %v, %v; want false, nil", deleted, err)
	}
	deleted, err = store.DeleteIdempotency(ctx, agent, "key-1", now)
	if err != nil || !deleted {
		t.Fatalf("DeleteIdempotency = %v, %v; want true, nil", deleted, err)
	}
	if _, err := store.GetIdempotency(ctx, agent, "key-1"); !errors.Is(err, idempotency.ErrNotFound) {
		t.Errorf("GetIdempotency after delete error = %v, want ErrNotFound", err)
	}

	// TTL-boundary race at the DB level: two concurrent CAS deletes of an
	// expired row let exactly one request remove it and own the fresh
	// placeholder; the loser cannot insert over the winner.
	expiredAt := now.Add(-25 * time.Hour)
	if inserted, err := store.InsertIdempotency(ctx, idempotency.Record{
		AgentID: agent, Key: "ttl-race-key", RequestHash: hash, CreatedAt: expiredAt,
	}); err != nil || !inserted {
		t.Fatalf("InsertIdempotency expired race = %v, %v", inserted, err)
	}
	start := make(chan struct{})
	var raceWG sync.WaitGroup
	var raceMu sync.Mutex
	deleteWins := 0
	for i := 0; i < 2; i++ {
		raceWG.Add(1)
		go func() {
			defer raceWG.Done()
			<-start
			deleted, err := store.DeleteIdempotency(ctx, agent, "ttl-race-key", expiredAt)
			if err != nil {
				t.Errorf("race DeleteIdempotency: %v", err)
				return
			}
			if deleted {
				raceMu.Lock()
				deleteWins++
				raceMu.Unlock()
				ok, err := store.InsertIdempotency(ctx, idempotency.Record{
					AgentID: agent, Key: "ttl-race-key", RequestHash: hash, CreatedAt: now,
				})
				if err != nil || !ok {
					t.Errorf("race InsertIdempotency after delete = %v, %v; want true, nil", ok, err)
				}
			}
		}()
	}
	close(start)
	raceWG.Wait()
	if deleteWins != 1 {
		t.Errorf("CAS delete winners = %d, want exactly 1", deleteWins)
	}
	if _, err := store.GetIdempotency(ctx, agent, "ttl-race-key"); err != nil {
		t.Errorf("winner placeholder missing after TTL race: %v", err)
	}

	// Expired-row cleanup helper for the future worker GC.
	oldRec := idempotency.Record{AgentID: agent, Key: "expired-key", RequestHash: hash, CreatedAt: now.Add(-25 * time.Hour)}
	if inserted, err := store.InsertIdempotency(ctx, oldRec); err != nil || !inserted {
		t.Fatalf("InsertIdempotency expired = %v, %v", inserted, err)
	}
	removed, err := store.DeleteExpiredIdempotency(ctx, now.Add(-24*time.Hour))
	if err != nil || removed < 1 {
		t.Errorf("DeleteExpiredIdempotency removed=%d err=%v, want >=1", removed, err)
	}

	// Audit L1 worker GC: nonces older than 10 minutes are pruned while fresh
	// nonces remain for replay detection.
	if inserted, err := store.InsertNonce(ctx, agent, "gc-old-nonce", now.Add(-11*time.Minute)); err != nil || !inserted {
		t.Fatalf("InsertNonce old = %v, %v", inserted, err)
	}
	if inserted, err := store.InsertNonce(ctx, agent, "gc-fresh-nonce", now.Add(-5*time.Minute)); err != nil || !inserted {
		t.Fatalf("InsertNonce fresh = %v, %v", inserted, err)
	}
	removedNonces, err := store.DeleteExpiredNonces(ctx, now.Add(-10*time.Minute))
	if err != nil || removedNonces < 1 {
		t.Errorf("DeleteExpiredNonces removed=%d err=%v, want >=1", removedNonces, err)
	}
	if replay, err := store.InsertNonce(ctx, agent, "gc-fresh-nonce", now); err != nil || replay {
		t.Errorf("fresh nonce deleted by GC: insert replay=%v err=%v", replay, err)
	}
}
