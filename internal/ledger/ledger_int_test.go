package ledger

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

func TestInt_LedgerAppendAndVerify(t *testing.T) {
	ctx := context.Background()
	pool := openLedgerTestPool(t)
	region := fmt.Sprintf("cn-ledger-%d", time.Now().UnixNano())
	seedLedgerRegion(t, ctx, pool, region)
	base := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

	var prev [32]byte
	var entries []Entry
	for i := 1; i <= 3; i++ {
		in := AppendInput{
			RegionID:  region,
			Kind:      "lease.signed",
			RefID:     fmt.Sprintf("ls_%d", i),
			Body:      json.RawMessage(fmt.Sprintf(`{"n":%d,"z":1,"a":2}`, i)),
			CreatedAt: base.Add(time.Duration(i) * time.Minute),
		}
		entry := appendInTx(t, ctx, pool, in)
		if entry.Seq != int64(i) {
			t.Fatalf("seq = %d, want %d", entry.Seq, i)
		}
		if entry.PrevHash != prev {
			t.Fatalf("entry %d prev_hash = %x, want %x", i, entry.PrevHash, prev)
		}
		wantHash, err := ComputeHash(prev, int64(i), in.Kind, in.RefID, in.Body, in.CreatedAt)
		if err != nil {
			t.Fatal(err)
		}
		if entry.Hash != wantHash {
			t.Fatalf("entry %d hash = %x, want %x", i, entry.Hash, wantHash)
		}
		entries = append(entries, entry)
		prev = entry.Hash
	}

	if err := VerifyRegion(ctx, pool, region, 1, 3); err != nil {
		t.Fatalf("VerifyRegion full chain: %v", err)
	}
	if err := VerifyRegion(ctx, pool, region, 2, 3); err != nil {
		t.Fatalf("VerifyRegion subchain: %v", err)
	}
	if err := VerifyRegion(ctx, pool, region, 1, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("VerifyRegion invalid range err = %v, want ErrInvalidInput", err)
	}
	if err := VerifyRegion(ctx, pool, region, 2, 1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("VerifyRegion reversed range err = %v, want ErrInvalidInput", err)
	}
	if err := VerifyRegion(ctx, pool, region, 4, 4); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("VerifyRegion missing range err = %v, want ErrChainBroken", err)
	}
	if err := VerifyRegion(ctx, pool, region, 1, 5); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("VerifyRegion range beyond tail err = %v, want ErrChainBroken", err)
	}
	if err := VerifyRegion(ctx, pool, region, 2, 5); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("VerifyRegion anchored range beyond tail err = %v, want ErrChainBroken", err)
	}
	emptyRegion := fmt.Sprintf("cn-empty-%d", time.Now().UnixNano())
	seedLedgerRegion(t, ctx, pool, emptyRegion)
	if err := VerifyRegion(ctx, pool, emptyRegion, 1, 1); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("VerifyRegion empty region err = %v, want ErrChainBroken", err)
	}

	// A direct forged row must fail verification even though the trigger only
	// blocks UPDATE/DELETE.
	forgedRegion := fmt.Sprintf("cn-forged-%d", time.Now().UnixNano())
	if _, err := pool.Exec(ctx, `INSERT INTO ledger_entries (region_id, seq, kind, ref_id, body, prev_hash, hash, created_at)
		VALUES ($1, 1, 'lease.signed', 'ls_forged', '{}'::jsonb, $2, $3, now())`,
		forgedRegion, make([]byte, 32), make([]byte, 32)); err != nil {
		t.Fatalf("insert forged ledger row: %v", err)
	}
	if err := VerifyRegion(ctx, pool, forgedRegion, 1, 1); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("VerifyRegion forged row err = %v, want ErrChainBroken", err)
	}

	// A rolled-back transaction must not consume a seq number.
	rollbackRegion := fmt.Sprintf("cn-rollback-%d", time.Now().UnixNano())
	seedLedgerRegion(t, ctx, pool, rollbackRegion)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	if _, err := Append(ctx, tx, AppendInput{
		RegionID:  rollbackRegion,
		Kind:      "lease.signed",
		RefID:     "ls_rollback",
		Body:      json.RawMessage(`{}`),
		CreatedAt: base,
	}); err != nil {
		t.Fatalf("append in rollback tx: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	afterRollback := appendInTx(t, ctx, pool, AppendInput{
		RegionID:  rollbackRegion,
		Kind:      "lease.signed",
		RefID:     "ls_after_rollback",
		Body:      json.RawMessage(`{}`),
		CreatedAt: base,
	})
	if afterRollback.Seq != 1 {
		t.Fatalf("seq after rollback = %d, want 1", afterRollback.Seq)
	}
	if err := VerifyRegion(ctx, pool, rollbackRegion, 1, 1); err != nil {
		t.Fatalf("VerifyRegion after rollback: %v", err)
	}

	// Verify the original entries remained unchanged by the forged-row probe.
	for i, entry := range entries {
		var seq int64
		var refID string
		if err := pool.QueryRow(ctx, `SELECT seq, ref_id FROM ledger_entries WHERE region_id = $1 AND seq = $2`,
			region, entry.Seq).Scan(&seq, &refID); err != nil {
			t.Fatalf("read entry %d: %v", i+1, err)
		}
		if refID != entry.RefID {
			t.Fatalf("entry %d ref_id = %q, want %q", i+1, refID, entry.RefID)
		}
	}
}

func TestInt_LedgerConcurrentAppendsGapless(t *testing.T) {
	ctx := context.Background()
	pool := openLedgerTestPool(t)
	region := fmt.Sprintf("cn-conc-%d", time.Now().UnixNano())
	seedLedgerRegion(t, ctx, pool, region)
	const n = 50
	base := time.Date(2026, 12, 17, 11, 0, 0, 0, time.UTC)

	seqs := make([]int64, n)
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			tx, err := pool.Begin(ctx)
			if err != nil {
				errs <- fmt.Errorf("begin %d: %w", i, err)
				return
			}
			defer func() { _ = tx.Rollback(ctx) }()
			entry, err := Append(ctx, tx, AppendInput{
				RegionID:  region,
				Kind:      "test.event",
				RefID:     fmt.Sprintf("ref_%d", i),
				Body:      json.RawMessage(fmt.Sprintf(`{"i":%d}`, i)),
				CreatedAt: base.Add(time.Duration(i) * time.Microsecond),
			})
			if err != nil {
				errs <- fmt.Errorf("append %d: %w", i, err)
				return
			}
			if err := tx.Commit(ctx); err != nil {
				errs <- fmt.Errorf("commit %d: %w", i, err)
				return
			}
			seqs[i] = entry.Seq
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	sorted := append([]int64(nil), seqs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	for i, seq := range sorted {
		if seq != int64(i+1) {
			t.Fatalf("sorted seq[%d] = %d, want %d (seqs=%v)", i, seq, i+1, sorted)
		}
	}
	if err := VerifyRegion(ctx, pool, region, 1, n); err != nil {
		t.Fatalf("VerifyRegion concurrent chain: %v", err)
	}
}

func TestInt_LedgerBodyRoundTrip(t *testing.T) {
	ctx := context.Background()
	pool := openLedgerTestPool(t)
	region := fmt.Sprintf("cn-body-%d", time.Now().UnixNano())
	seedLedgerRegion(t, ctx, pool, region)
	base := time.Date(2026, 12, 17, 12, 0, 0, 123456000, time.UTC)

	bodies := []json.RawMessage{
		json.RawMessage(`{"fraction":0.7,"precise":0.1234567890123456,"near":0.30000000000000004}`),
		json.RawMessage(`{"big":9007199254740993,"int64max":9223372036854775807}`),
		json.RawMessage(`{"small_exp":1e-7,"huge_exp":1e21,"max":1.7976931348623157e308}`),
		json.RawMessage(`{"text":"<tag>&\"quote\"\\slash \u0001 \u00e9 \ud83d\ude00","nested":{"b":2,"a":1}}`),
	}
	for i, body := range bodies {
		entry := appendInTx(t, ctx, pool, AppendInput{
			RegionID:  region,
			Kind:      "test.body",
			RefID:     fmt.Sprintf("ref_%d", i+1),
			Body:      body,
			CreatedAt: base.Add(time.Duration(i)*time.Second + 123*time.Nanosecond),
		})
		wantTime := base.Add(time.Duration(i) * time.Second)
		if !entry.CreatedAt.Equal(wantTime) {
			t.Fatalf("entry %d created_at = %v, want truncated %v", i+1, entry.CreatedAt, wantTime)
		}
	}
	if err := VerifyRegion(ctx, pool, region, 1, int64(len(bodies))); err != nil {
		t.Fatalf("VerifyRegion after JSON number/string/sub-microsecond round-trip: %v", err)
	}
}

func TestInt_LedgerVerifyDetectsMidRangeGap(t *testing.T) {
	ctx := context.Background()
	pool := openLedgerTestPool(t)
	region := fmt.Sprintf("cn-gap-%d", time.Now().UnixNano())
	seedLedgerRegion(t, ctx, pool, region)
	hash := make([]byte, 32)
	prev := make([]byte, 32)
	for _, seq := range []int64{1, 3} {
		if _, err := pool.Exec(ctx, `INSERT INTO ledger_entries (region_id, seq, kind, ref_id, body, prev_hash, hash, created_at)
			VALUES ($1, $2, 'lease.signed', $3, '{}'::jsonb, $4, $5, now())`,
			region, seq, fmt.Sprintf("ls_%d", seq), prev, hash); err != nil {
			t.Fatalf("insert forged entry seq %d: %v", seq, err)
		}
	}
	err := VerifyRegion(ctx, pool, region, 1, 3)
	if !errors.Is(err, ErrChainBroken) {
		t.Fatalf("VerifyRegion mid-range gap err = %v, want ErrChainBroken", err)
	}
	var chainErr *ChainError
	if !errors.As(err, &chainErr) || chainErr.Seq != 2 {
		t.Fatalf("mid-range gap error = %#v, want ChainError at missing seq 2", err)
	}
}

func TestInt_LedgerAppendRejectsUnknownRegion(t *testing.T) {
	ctx := context.Background()
	pool := openLedgerTestPool(t)
	unknown := fmt.Sprintf("cn-unknown-%d", time.Now().UnixNano())
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = Append(ctx, tx, AppendInput{
		RegionID:  unknown,
		Kind:      "lease.signed",
		RefID:     "ls_unknown",
		Body:      json.RawMessage(`{}`),
		CreatedAt: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC),
	})
	if !errors.Is(err, ErrUnknownRegion) {
		t.Fatalf("Append unknown region err = %v, want ErrUnknownRegion", err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE region_id = $1`, unknown).Scan(&count); err != nil {
		t.Fatalf("count unknown region entries: %v", err)
	}
	if count != 0 {
		t.Fatalf("unknown region ledger entries = %d, want 0", count)
	}
}

func seedLedgerRegion(t *testing.T, ctx context.Context, pool *pgxpool.Pool, regionID string) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`, regionID); err != nil {
		t.Fatalf("seed region %s: %v", regionID, err)
	}
}

func appendInTx(t *testing.T, ctx context.Context, pool *pgxpool.Pool, in AppendInput) Entry {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	entry, err := Append(ctx, tx, in)
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit tx: %v", err)
	}
	return entry
}

func openLedgerTestPool(t *testing.T) *pgxpool.Pool {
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
	defer sqlDB.Close()
	if err := sqlDB.PingContext(ctx); err != nil {
		t.Fatalf("ping postgres: %v", err)
	}
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose.SetDialect: %v", err)
	}
	if err := goose.UpContext(ctx, sqlDB, filepath.Join("..", "..", "db", "migrations")); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestInt_LedgerVerifyRegionTail(t *testing.T) {
	ctx := context.Background()
	pool := openLedgerTestPool(t)
	region := fmt.Sprintf("cn-tail-%d", time.Now().UnixNano())
	seedLedgerRegion(t, ctx, pool, region)

	tail, err := VerifyRegionTail(ctx, pool, region)
	if err != nil || tail != 0 {
		t.Fatalf("empty tail = %d err=%v, want 0 nil", tail, err)
	}
	base := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	for i := 1; i <= 2; i++ {
		appendInTx(t, ctx, pool, AppendInput{
			RegionID: region, Kind: "lease.signed", RefID: fmt.Sprintf("ls_%d", i),
			Body: json.RawMessage(fmt.Sprintf(`{"n":%d}`, i)), CreatedAt: base.Add(time.Duration(i) * time.Minute),
		})
	}
	tail, err = VerifyRegionTail(ctx, pool, region)
	if err != nil || tail != 2 {
		t.Fatalf("healthy tail = %d err=%v, want 2 nil", tail, err)
	}

	forgedRegion := fmt.Sprintf("cn-tail-forged-%d", time.Now().UnixNano())
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, 'CNY', 'Asia/Shanghai', 'CN', true)`, forgedRegion); err != nil {
		t.Fatalf("seed forged region: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO ledger_entries (region_id, seq, kind, ref_id, body, prev_hash, hash, created_at)
		VALUES ($1, 1, 'lease.signed', 'ls_forged', '{}'::jsonb, $2, $3, now())`,
		forgedRegion, make([]byte, 32), make([]byte, 32)); err != nil {
		t.Fatalf("insert forged ledger row: %v", err)
	}
	tail, err = VerifyRegionTail(ctx, pool, forgedRegion)
	if !errors.Is(err, ErrChainBroken) || tail != 1 {
		t.Fatalf("forged tail = %d err=%v, want tail 1 and ErrChainBroken", tail, err)
	}
	if _, err := VerifyRegionTail(ctx, pool, ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty region err = %v, want ErrInvalidInput", err)
	}
}
