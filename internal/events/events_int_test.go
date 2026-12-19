package events_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/events"
)

func openEventsTestPool(t *testing.T) (*pgxpool.Pool, *sql.DB) {
	t.Helper()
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
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if err := goose.UpContext(ctx, sqlDB, filepath.Join(root, "db", "migrations")); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool, sqlDB
}

func insertEvent(t *testing.T, ctx context.Context, sqlDB *sql.DB, walletID, agentID, typ, payload string, createdAt time.Time) int64 {
	t.Helper()
	var id int64
	var agent any
	if agentID != "" {
		agent = agentID
	}
	if err := sqlDB.QueryRowContext(ctx, `INSERT INTO events (wallet_id, agent_id, type, payload, created_at)
		VALUES ($1, $2, $3, $4::jsonb, $5) RETURNING id`, walletID, agent, typ, payload, createdAt).Scan(&id); err != nil {
		t.Fatalf("insert event: %v", err)
	}
	return id
}

func TestInt_EventsOutboxNotifyListPrune(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pool, sqlDB := openEventsTestPool(t)

	// LISTEN must be active before the insert commits (outbox trigger fires on commit).
	sub := events.NewPGSubscriber(pool)
	defer sub.Close()
	notifyCtx, notifyCancel := context.WithCancel(ctx)
	defer notifyCancel()
	ch, err := sub.Subscribe(notifyCtx)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	oldID := insertEvent(t, ctx, sqlDB, "w_events", "ag_events", "lease.signed",
		`{"lease_id":"ls_old","amount":"69.00"}`, now.Add(-8*24*time.Hour))
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("no NOTIFY on committed event insert")
	}
	newID := insertEvent(t, ctx, sqlDB, "w_events", "ag_events", "lease.ready",
		`{"lease_id":"ls_new"}`, now)
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("no NOTIFY on second committed event insert")
	}

	// A rolled-back transaction must not emit a notification or row.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO events (wallet_id, agent_id, type, payload, created_at)
		VALUES ('w_events', 'ag_events', 'lease.terminated', '{}'::jsonb, now())`); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ch:
		t.Fatal("NOTIFY emitted for rolled-back event insert")
	case <-time.After(300 * time.Millisecond):
	}

	// Another wallet's events are never returned.
	insertEvent(t, ctx, sqlDB, "w_other", "ag_other", "lease.signed", `{"lease_id":"ls_other"}`, now)

	svc, err := events.NewService(db.NewStore(pool), sub, events.Config{PollInterval: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	page, err := svc.List(ctx, "w_events", 0, 1)
	if err != nil {
		t.Fatalf("List page1: %v", err)
	}
	if len(page.Events) != 1 || page.Events[0].ID != oldID || !page.HasMore || page.NextCursor != oldID {
		t.Fatalf("page1 = %+v (oldID=%d)", page, oldID)
	}
	if page.Events[0].AgentID != "ag_events" || page.Events[0].Type != "lease.signed" ||
		string(page.Events[0].Payload) == "" || page.Events[0].CreatedAt.IsZero() {
		t.Fatalf("event = %+v", page.Events[0])
	}
	page2, err := svc.List(ctx, "w_events", page.NextCursor, 10)
	if err != nil {
		t.Fatalf("List page2: %v", err)
	}
	if len(page2.Events) != 1 || page2.Events[0].ID != newID || page2.HasMore || page2.NextCursor != newID {
		t.Fatalf("page2 = %+v (newID=%d)", page2, newID)
	}

	// Retention pruning removes only events older than the cutoff.
	deleted, err := svc.Prune(ctx, now.Add(-events.Retention))
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("Prune deleted %d, want 1 (the 8-day-old event)", deleted)
	}
	page3, err := svc.List(ctx, "w_events", 0, 10)
	if err != nil {
		t.Fatalf("List after prune: %v", err)
	}
	if len(page3.Events) != 1 || page3.Events[0].ID != newID {
		t.Fatalf("events after prune = %+v, want only newID %d", page3.Events, newID)
	}

	notifyCancel()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("subscription channel did not close after cancel")
		}
	}
}

// TestInt_EventsSharedListenerDoesNotStarvePool proves SSE subscriptions use a
// dedicated LISTEN connection rather than borrowing from the pgx pool: with a
// MaxConns=1 pool, multiple active subscribers must not block normal queries,
// and all subscribers receive the same committed event.
func TestInt_EventsSharedListenerDoesNotStarvePool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	basePool, sqlDB := openEventsTestPool(t)

	// A second tiny pool with a single connection models the worst-case API pool.
	cfg := basePool.Config()
	cfg.MaxConns = 1
	tinyPool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("tiny pool: %v", err)
	}
	defer tinyPool.Close()

	sub := events.NewPGSubscriber(tinyPool)
	defer sub.Close()
	ctx1, cancel1 := context.WithCancel(ctx)
	defer cancel1()
	ctx2, cancel2 := context.WithCancel(ctx)
	defer cancel2()
	ch1, err := sub.Subscribe(ctx1)
	if err != nil {
		t.Fatalf("first Subscribe: %v", err)
	}
	ch2, err := sub.Subscribe(ctx2)
	if err != nil {
		t.Fatalf("second Subscribe: %v", err)
	}
	if acquired := tinyPool.Stat().AcquiredConns(); acquired != 0 {
		t.Fatalf("shared LISTEN consumed pooled connections: acquired=%d", acquired)
	}
	// Normal pooled work must still succeed while both streams are open.
	queryCtx, queryCancel := context.WithTimeout(ctx, time.Second)
	defer queryCancel()
	var one int
	if err := tinyPool.QueryRow(queryCtx, `SELECT 1`).Scan(&one); err != nil || one != 1 {
		t.Fatalf("pool query while streams open: one=%d err=%v", one, err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	insertEvent(t, ctx, sqlDB, "w_shared", "ag_shared", "lease.signed", `{"lease_id":"ls_shared"}`, now)
	for i, ch := range []<-chan struct{}{ch1, ch2} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("subscriber %d did not receive NOTIFY", i+1)
		}
	}
}
