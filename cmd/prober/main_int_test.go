package main

import (
	"context"
	"database/sql"
	"fmt"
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
	"github.com/ql/compute-lease/internal/prober"
)

func openProberTestPool(t *testing.T) *pgxpool.Pool {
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
	t.Cleanup(pool.Close)
	return pool
}

func TestInt_ProberInsertPerfSampleStoresNullableFieldsAndDeduplicates(t *testing.T) {
	ctx := context.Background()
	pool := openProberTestPool(t)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	nodeID, depID := "nd_probe_"+suffix, "pd_probe_"+suffix
	if _, err := pool.Exec(ctx, `INSERT INTO nodes
		(id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'active', $3)`,
		nodeID, fmt.Sprintf("sha256:%064x", uint64(now.UnixNano())), now); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO pool_deployments
		(id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', $3, $3)`,
		depID, nodeID, now); err != nil {
		t.Fatalf("seed pool deployment: %v", err)
	}
	writer := dbWriter{pool: pool}
	firstMS, totalMS, in, out, chars, status := int64(120), int64(800), 1000, 300, 900, 200
	sample := prober.Sample{
		RoundAt: now, RequestType: "chat", DeploymentID: depID, NodeID: nodeID,
		OfferID: "of_test", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
		Outcome: "ok", StartedAt: now.Add(time.Second), FirstTokenMS: &firstMS, TotalMS: &totalMS,
		TokensIn: &in, TokensOut: &out, OutputChars: &chars, HTTPStatus: &status, Prober: "probe-a",
	}
	if err := writer.InsertPerfSample(ctx, sample); err != nil {
		t.Fatalf("InsertPerfSample: %v", err)
	}
	// A duplicate (round_at, request_type, deployment_id) is a no-op.
	dup := sample
	other := int64(999)
	dup.TotalMS = &other
	if err := writer.InsertPerfSample(ctx, dup); err != nil {
		t.Fatalf("InsertPerfSample duplicate: %v", err)
	}
	var rows int
	var gotTotal int32
	var gotFirst, gotTokensIn, gotTokensOut, gotChars, gotStatus int32
	var gotProber, gotOutcome string
	if err := pool.QueryRow(ctx, `SELECT count(*)::int, max(total_ms), max(first_token_ms),
		max(tokens_in), max(tokens_out), max(output_chars), max(http_status), max(prober), max(outcome)
		FROM perf_samples WHERE deployment_id = $1`, depID).
		Scan(&rows, &gotTotal, &gotFirst, &gotTokensIn, &gotTokensOut, &gotChars, &gotStatus, &gotProber, &gotOutcome); err != nil {
		t.Fatalf("read stored sample: %v", err)
	}
	if rows != 1 || gotTotal != 800 || gotFirst != 120 || gotTokensIn != 1000 || gotTokensOut != 300 ||
		gotChars != 900 || gotStatus != 200 || gotProber != "probe-a" || gotOutcome != "ok" {
		t.Fatalf("stored sample rows=%d total=%d first=%d tokens=%d/%d chars=%d status=%d prober=%q outcome=%q",
			rows, gotTotal, gotFirst, gotTokensIn, gotTokensOut, gotChars, gotStatus, gotProber, gotOutcome)
	}
	// A failure sample stores NULL for absent measurements and defaults HTTP status.
	fail := prober.Sample{
		RoundAt: now.Add(5 * time.Minute), RequestType: "coding", DeploymentID: depID, NodeID: nodeID,
		OfferID: "of_test", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash",
		Outcome: "connect_error", StartedAt: now.Add(5*time.Minute + time.Second), Prober: "probe-b",
	}
	if err := writer.InsertPerfSample(ctx, fail); err != nil {
		t.Fatalf("InsertPerfSample failure: %v", err)
	}
	var nulls int
	if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM perf_samples
		WHERE deployment_id = $1 AND request_type = 'coding'
		  AND first_token_ms IS NULL AND total_ms IS NULL AND tokens_in IS NULL
		  AND http_status IS NULL`, depID).Scan(&nulls); err != nil || nulls != 1 {
		t.Fatalf("failure sample NULL columns = %d err=%v, want 1", nulls, err)
	}
}

// B5-15: model_checks rows are append-only; inconclusive rows change nothing
// (the previous decisive pass/fail stays effective), and a later decisive row
// replaces it.
func TestInt_ModelChecksEffectiveAndAppendOnly(t *testing.T) {
	ctx := context.Background()
	pool := openProberTestPool(t)
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	nodeID, depID := "nd_mc_"+suffix, "pd_mc_"+suffix
	if _, err := pool.Exec(ctx, `INSERT INTO nodes
		(id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'active', $3)`,
		nodeID, fmt.Sprintf("sha256:%064x", uint64(now.UnixNano())), now); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO pool_deployments
		(id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', $3, $3)`,
		depID, nodeID, now); err != nil {
		t.Fatalf("seed pool deployment: %v", err)
	}
	writer := dbWriter{pool: pool}
	mkScores := func(correct int) prober.ModelCheckScores {
		return prober.ModelCheckScores{QuestionsTotal: 24, CorrectAnswers: correct, ReferenceCorrectAnswers: 24}
	}
	// First decisive row: pass.
	if err := writer.InsertModelCheck(ctx, prober.ModelCheckRecord{
		DeploymentID: depID, OfferID: "of_mc", RecipeID: "rc-12", TestVersion: "v1",
		Result: prober.ModelCheckPass, Scores: mkScores(24), CheckedAt: now,
	}); err != nil {
		t.Fatalf("insert pass: %v", err)
	}
	// Inconclusive keeps the previous pass (same result and timestamp).
	if err := writer.InsertModelCheck(ctx, prober.ModelCheckRecord{
		DeploymentID: depID, OfferID: "of_mc", RecipeID: "rc-12", TestVersion: "v1",
		Result: prober.ModelCheckInconclusive, Scores: mkScores(0), CheckedAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("insert inconclusive: %v", err)
	}
	got, err := db.New(pool).GetLatestEffectiveModelCheck(ctx, depID)
	if err != nil || got.Result != prober.ModelCheckPass || !got.CheckedAt.Time.Equal(now) {
		t.Fatalf("effective after inconclusive = %+v err=%v, want pass at first time", got, err)
	}
	// A later decisive fail becomes effective.
	if err := writer.InsertModelCheck(ctx, prober.ModelCheckRecord{
		DeploymentID: depID, OfferID: "of_mc", RecipeID: "rc-12", TestVersion: "v1",
		Result: prober.ModelCheckFail, Scores: mkScores(2), CheckedAt: now.Add(2 * time.Hour),
	}); err != nil {
		t.Fatalf("insert fail: %v", err)
	}
	got, err = db.New(pool).GetLatestEffectiveModelCheck(ctx, depID)
	if err != nil || got.Result != prober.ModelCheckFail || !got.CheckedAt.Time.Equal(now.Add(2*time.Hour)) {
		t.Fatalf("effective after fail = %+v err=%v", got, err)
	}
	// Invalid result and append-only UPDATE/DELETE are refused.
	if _, err := pool.Exec(ctx, `INSERT INTO model_checks
		(deployment_id, offer_id, recipe_id, test_version, result, scores, checked_at)
		VALUES ($1, 'of_mc', 'rc-12', 'v1', 'bogus', '{}', now())`, depID); err == nil {
		t.Fatal("bogus model check result accepted")
	}
	if _, err := pool.Exec(ctx, `UPDATE model_checks SET result = 'pass' WHERE deployment_id = $1`, depID); err == nil {
		t.Fatal("model_checks UPDATE succeeded, want append-only refusal")
	}
	if _, err := pool.Exec(ctx, `DELETE FROM model_checks WHERE deployment_id = $1`, depID); err == nil {
		t.Fatal("model_checks DELETE succeeded, want append-only refusal")
	}
}
