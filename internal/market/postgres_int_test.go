package market

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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

	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/pricing"
)

func openMarketTestPool(t *testing.T) *pgxpool.Pool {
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

func TestInt_MarketReadQueriesRegionScoped(t *testing.T) {
	ctx := context.Background()
	pool := openMarketTestPool(t)
	cat, err := pricing.NewDefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	recipe, err := cat.Recipe("rc-12")
	if err != nil {
		t.Fatal(err)
	}
	model := recipe.Model
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	sfx := fmt.Sprintf("%d", time.Now().UnixNano())
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}
	exec(`INSERT INTO regions (id, currency, timezone, jurisdiction, enabled) VALUES
		('cn-gd','CNY','Asia/Shanghai','CN',true), ('cn-bj','CNY','Asia/Shanghai','CN',true)
		ON CONFLICT (id) DO NOTHING`)

	renterUser := "u_renter_" + sfx
	renterWallet := "w_renter_" + sfx
	agentID := "ag_renter_" + sfx
	lessorGD := "u_gd_" + sfx
	lessorBJ := "u_bj_" + sfx
	exec(`INSERT INTO users (id, created_at) VALUES ($1,$4),($2,$4),($3,$4)`, renterUser, lessorGD, lessorBJ, now)
	exec(`INSERT INTO wallets (id, user_id, region_id, currency, balance, held) VALUES ($1,$2,'cn-gd','CNY',1000,0)`, renterWallet, renterUser)
	exec(`INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at) VALUES ($1,$2,'renter','\x01','fp-mkt',$3,$4)`, agentID, renterWallet, "active", now)
	exec(`INSERT INTO lessor_profiles (user_id, display_name, region_id, status, created_at, updated_at) VALUES
		($1,'Lessor Gd','cn-gd','active',$3,$3), ($2,'Lessor Bj','cn-bj','active',$3,$3)`, lessorGD, lessorBJ, now)

	// cn-gd: one lessor deployment + two platform deployments (same platform
	// offer; ListOfferProvidersForModel must return one platform row).
	// cn-bj: a second region's deployment for the same recipe/model.
	seedNode := func(nodeID, regionID, trust, owner any, fp string) {
		exec(`INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
			VALUES ($1,$2,'dgx-spark-128g','same_city',$3,$4,'available',$5)`, nodeID, regionID, trust, fp, owner)
	}
	seedDeployment := func(pdID, nodeID, regionID string) {
		exec(`INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
			VALUES ($1,$2,$3,'dgx-spark-128g',$4,$5,'active',$6,$6)`, pdID, nodeID, regionID, recipe.RecipeID, model, now)
	}
	nodeGD := "nd_gd_" + sfx
	pdGD := "pd_gd_" + sfx
	nodeGDP1 := "nd_gdp1_" + sfx
	pdGDP1 := "pd_gdp1_" + sfx
	nodeGDP2 := "nd_gdp2_" + sfx
	pdGDP2 := "pd_gdp2_" + sfx
	nodeBJ := "nd_bj_" + sfx
	pdBJ := "pd_bj_" + sfx
	seedNode(nodeGD, "cn-gd", "community", lessorGD, "fp-gd-"+sfx)
	seedNode(nodeGDP1, "cn-gd", "platform", nil, "fp-gdp1-"+sfx)
	seedNode(nodeGDP2, "cn-gd", "platform", nil, "fp-gdp2-"+sfx)
	seedNode(nodeBJ, "cn-bj", "community", lessorBJ, "fp-bj-"+sfx)
	seedDeployment(pdGD, nodeGD, "cn-gd")
	seedDeployment(pdGDP1, nodeGDP1, "cn-gd")
	seedDeployment(pdGDP2, nodeGDP2, "cn-gd")
	seedDeployment(pdBJ, nodeBJ, "cn-bj")

	offerGD := perf.OfferID("cn-gd", recipe.RecipeID, lessorGD)
	offerPlatform := perf.OfferID("cn-gd", recipe.RecipeID, "")
	offerBJ := perf.OfferID("cn-bj", recipe.RecipeID, lessorBJ)
	offerRow := func(offerID string, platform bool, owner, name, class string, deps []string, rank int, typical int64) perf.BoardOffer {
		return perf.BoardOffer{
			OfferID: offerID, NodeClasses: class, Platform: platform, OwnerID: owner, ProviderName: name,
			Deployments: deps, NodeCount: len(deps), NodesUp: len(deps), State: "ranked", Status: "up",
			StatusSince: now.Add(-time.Hour), Ranks: map[string]int{"answer_time": rank},
			Rounds: 288, Checks: 288, Failures: 0, TypicalMS: &typical, SlowCaseMS: &typical,
			FirstWordMS: &typical, SpeedTokS: "40.0", SuccessPct: "100.0", LastCheckAt: now.Add(-time.Minute),
		}
	}
	mkBoard := func(offers []perf.BoardOffer) []byte {
		b := perf.Board{
			Region: "cn-gd", RecipeID: recipe.RecipeID, Model: model, RequestType: perf.RequestChat,
			ComputedAt: now.Add(-time.Minute), WindowStart: now.Add(-24*time.Hour - time.Minute),
			SettingsVersion: perf.DefaultSettings.Version, Settings: perf.DefaultSettings,
			Leader: offerGD, Best: []string{offerGD}, Price: perf.PriceView{Amount: "0.004400", Currency: "CNY"},
			Offers: offers, Pairs: []perf.PairView{},
		}
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	insertSnapshot := func(regionID, recipeID, modelID string, computedAt time.Time, body []byte, leader string) int64 {
		t.Helper()
		var id int64
		if err := pool.QueryRow(ctx, `INSERT INTO board_snapshots
			(region_id, recipe_id, model, request_type, computed_at, window_start, settings_version, seed, leader_offer_id, body)
			VALUES ($1,$2,$3,'chat',$4,$5,'2026-12-1',1,$6,$7::jsonb) RETURNING id`,
			regionID, recipeID, modelID, computedAt, computedAt.Add(-24*time.Hour), leader, string(body)).Scan(&id); err != nil {
			t.Fatalf("insert snapshot: %v", err)
		}
		return id
	}
	// Old snapshot first, then the latest cn-gd snapshot; rc-13 is a second
	// cn-gd variant; the cn-bj snapshot must never appear in cn-gd reads.
	insertSnapshot("cn-gd", recipe.RecipeID, model, now.Add(-2*time.Hour), mkBoard([]perf.BoardOffer{
		offerRow(offerGD, false, lessorGD, "Old Lessor Gd", "dgx-spark-128g", []string{pdGD}, 1, 9999),
	}), offerGD)
	latestGD := insertSnapshot("cn-gd", recipe.RecipeID, model, now.Add(-time.Minute), mkBoard([]perf.BoardOffer{
		offerRow(offerGD, false, lessorGD, "Lessor Gd", "dgx-spark-128g", []string{pdGD}, 1, 7900),
		offerRow(offerPlatform, true, "", "", "dgx-spark-128g", []string{pdGDP1, pdGDP2}, 2, 9000),
	}), offerGD)
	otherRecipeID := "rc-13"
	if _, err := cat.Recipe(otherRecipeID); err != nil {
		t.Fatal(err)
	}
	snapshotOtherRecipe := insertSnapshot("cn-gd", otherRecipeID, model, now.Add(-time.Minute), []byte(`{"offers":[]}`), "")
	_ = snapshotOtherRecipe
	bjSnapshot := insertSnapshot("cn-bj", recipe.RecipeID, model, now.Add(-time.Minute), mkBoard([]perf.BoardOffer{
		offerRow(offerBJ, false, lessorBJ, "Lessor Bj", "dgx-spark-128g", []string{pdBJ}, 1, 7000),
	}), offerBJ)

	// Probe samples: two cn-gd checks for offerGD, one cn-bj row carrying the
	// SAME offer id (must be excluded by the region filter), one cn-bj row
	// for the cn-bj offer, and a cn-gd row with a mismatched offer id for the
	// fallback owner round-trip check.
	insertSample := func(roundAt time.Time, deploymentID, nodeID, offerID, regionID, outcome string, first, total *int) int64 {
		t.Helper()
		var id int64
		if err := pool.QueryRow(ctx, `INSERT INTO perf_samples
			(round_at, request_type, deployment_id, node_id, offer_id, region_id, recipe_id, model, outcome, started_at,
			 first_token_ms, total_ms, tokens_in, tokens_out, output_chars, http_status, prober)
			VALUES ($1,'chat',$2,$3,$4,$5,$6,$7,$8,$1,$9,$10,1000,300,1200,200,'probe-secret')
			RETURNING id`,
			roundAt, deploymentID, nodeID, offerID, regionID, recipe.RecipeID, model, outcome, first, total).Scan(&id); err != nil {
			t.Fatalf("insert sample: %v", err)
		}
		return id
	}
	firstMS, totalMS := 400, 7900
	sample1 := insertSample(now.Add(-3*time.Minute), pdGD, nodeGD, offerGD, "cn-gd", "ok", &firstMS, &totalMS)
	sample2 := insertSample(now.Add(-2*time.Minute), pdGD, nodeGD, offerGD, "cn-gd", "timeout", nil, nil)
	insertSample(now.Add(-4*time.Minute), pdBJ, nodeBJ, offerGD, "cn-bj", "ok", &firstMS, &totalMS)
	insertSample(now.Add(-3*time.Minute), pdBJ, nodeBJ, offerBJ, "cn-bj", "ok", &firstMS, &totalMS)
	mismatchOffer := "of_mismatch_" + sfx
	exec(`INSERT INTO perf_samples
		(round_at, request_type, deployment_id, node_id, offer_id, region_id, recipe_id, model, outcome, started_at, prober)
		VALUES ($1,'chat',$2,$3,$4,'cn-gd',$5,$6,'timeout',$1,'probe-secret')`,
		now.Add(-time.Minute), pdGD, nodeGD, mismatchOffer, recipe.RecipeID, model)

	// Board trail: three cn-gd rows + one cn-bj row; newest first.
	insertChange := func(regionID, bodyText string, snapshotAfter int64, code string, params string, createdAt time.Time) int64 {
		t.Helper()
		var id int64
		if err := pool.QueryRow(ctx, `INSERT INTO board_changes
			(region_id, recipe_id, model, request_type, kind, offer_id, to_value, reason_code, reason_text, reason_params, snapshot_after, created_at)
			VALUES ($1,$2,$3,'chat','leader_changed',$4,$4,$5,$6,$7::jsonb,$8,$9) RETURNING id`,
			regionID, recipe.RecipeID, model, offerGD, code, bodyText, params, snapshotAfter, createdAt).Scan(&id); err != nil {
			t.Fatalf("insert board change: %v", err)
		}
		return id
	}
	change1 := insertChange("cn-gd", "Lessor Gd is the first recommended provider on this board.", latestGD, "first_leader", `{"to":"Lessor Gd"}`, now.Add(-3*time.Minute))
	change2 := insertChange("cn-gd", "Lessor Gd is the first recommended provider on this board.", latestGD, "first_leader", `{"to":"Lessor Gd"}`, now.Add(-2*time.Minute))
	change3 := insertChange("cn-gd", "Lessor Gd is the first recommended provider on this board.", latestGD, "first_leader", `{"to":"Lessor Gd"}`, now.Add(-time.Minute))
	insertChange("cn-bj", "Lessor Bj is the first recommended provider on this board.", bjSnapshot, "first_leader", `{"to":"Lessor Bj"}`, now.Add(-time.Minute))

	// Signed contract + saved pinned choice for the cn-gd caller, plus a draft
	// contract that the wallet-contract read must exclude.
	bodyBytes, _ := json.Marshal(map[string]any{"workload": map[string]string{"model": model, "recipe_id": recipe.RecipeID}})
	bodyJSON := string(bodyBytes)
	contractID := "ct_gd_" + sfx
	draftID := "ct_draft_" + sfx
	exec(`INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash, lessee_sig, lessor_sig, ledger_seq)
		VALUES ($1,NULL,'flow',$2,$3,'cn-gd',$4::jsonb,'\x01','\x01','\x02',1)`, contractID, renterWallet, agentID, bodyJSON)
	exec(`INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1,NULL,'flow',$2,$3,'cn-gd',$4::jsonb,'\x01')`, draftID, renterWallet, agentID, bodyJSON)
	exec(`INSERT INTO route_preferences (contract_id, mode, offer_id, fallback, request_type, set_by_kind, set_by_id, updated_at)
		VALUES ($1,'pinned',$2,'stop','chat','agent',$3,$4)`, contractID, offerGD, agentID, now.Add(-time.Minute))

	store := NewPostgresStore(pool)
	// Latest snapshot per variant: rc-12 returns the LATEST id (old one is
	// filtered out), rc-13 is present, cn-bj is excluded, and the recipe
	// filter narrows to rc-12 only.
	snaps, err := store.LatestSnapshots(ctx, SnapshotQuery{RegionID: "cn-gd", Model: model, RequestType: "chat"})
	if err != nil {
		t.Fatalf("LatestSnapshots: %v", err)
	}
	if len(snaps) != 2 {
		t.Fatalf("cn-gd latest snapshots = %+v, want rc-12 + rc-13", snaps)
	}
	byRecipe := map[string]Snapshot{}
	for _, s := range snaps {
		byRecipe[s.RecipeID] = s
	}
	if byRecipe[recipe.RecipeID].ID != latestGD || byRecipe[recipe.RecipeID].Board.Leader != offerGD {
		t.Fatalf("rc-12 snapshot = %+v, want latest id %d", byRecipe[recipe.RecipeID], latestGD)
	}
	if _, ok := byRecipe[otherRecipeID]; !ok {
		t.Fatalf("rc-13 snapshot missing: %+v", snaps)
	}
	one, err := store.LatestSnapshots(ctx, SnapshotQuery{RegionID: "cn-gd", Model: model, RequestType: "chat", RecipeID: recipe.RecipeID})
	if err != nil || len(one) != 1 || one[0].ID != latestGD || one[0].Board.Offers[0].ProviderName != "Lessor Gd" {
		t.Fatalf("filtered latest snapshot = %+v err=%v", one, err)
	}

	// Provider-name read: DISTINCT collapses the two platform deployments to
	// one row and cn-bj's lessor never appears in cn-gd.
	providers, err := store.OfferProviders(ctx, OfferProvidersQuery{RegionID: "cn-gd", Model: model})
	if err != nil {
		t.Fatalf("OfferProviders: %v", err)
	}
	providerCounts := map[string]int{}
	for _, p := range providers {
		providerCounts[p.OfferID]++
		if p.OfferID == offerBJ || p.DisplayName == "Lessor Bj" {
			t.Fatalf("cn-bj provider leaked into cn-gd read: %+v", p)
		}
	}
	if providerCounts[offerPlatform] != 1 || providerCounts[offerGD] != 1 || len(providers) != 2 {
		t.Fatalf("cn-gd providers = %+v, want one platform + one Lessor Gd row", providers)
	}

	// Wallet contracts: only signed rows of the caller's region/model.
	contracts, err := store.WalletContracts(ctx, WalletContractsQuery{WalletID: renterWallet, RegionID: "cn-gd", Model: model})
	if err != nil || len(contracts) != 1 || contracts[0].RecipeID != recipe.RecipeID || contracts[0].PreferenceOfferID != offerGD {
		t.Fatalf("wallet contracts = %+v err=%v", contracts, err)
	}

	// Evidence samples: region-scoped, ascending id cursor, LIMIT respected.
	samples, err := store.OfferSamples(ctx, OfferSamplesQuery{
		OfferID: offerGD, RegionID: "cn-gd", RecipeID: recipe.RecipeID, RequestType: "chat",
		Since: now.Add(-24 * time.Hour), Until: now, FetchLimit: 1,
	})
	if err != nil || len(samples) != 1 || samples[0].ID != sample1 {
		t.Fatalf("samples page 1 = %+v err=%v, want sample %d", samples, err, sample1)
	}
	samples, err = store.OfferSamples(ctx, OfferSamplesQuery{
		OfferID: offerGD, RegionID: "cn-gd", RecipeID: recipe.RecipeID, RequestType: "chat",
		Since: now.Add(-24 * time.Hour), Until: now, AfterID: sample1, FetchLimit: 10,
	})
	if err != nil || len(samples) != 1 || samples[0].ID != sample2 {
		t.Fatalf("samples after %d = %+v err=%v, want only sample %d", sample1, samples, err, sample2)
	}

	// Offer fallback: correct offer id resolves; a region-scoped offer id
	// pointing at a different owner fails closed (no row -> nil).
	meta, err := store.ResolveOfferFromSamples(ctx, "cn-gd", offerGD)
	if err != nil || meta == nil || meta.RecipeID != recipe.RecipeID || meta.ProviderName != "Lessor Gd" || meta.Platform {
		t.Fatalf("ResolveOfferFromSamples(offerGD) = %+v err=%v", meta, err)
	}
	if meta, err := store.ResolveOfferFromSamples(ctx, "cn-gd", mismatchOffer); err != nil || meta != nil {
		t.Fatalf("ResolveOfferFromSamples(owner mismatch) = %+v err=%v, want nil", meta, err)
	}
	if meta, err := store.ResolveOfferFromSamples(ctx, "cn-gd", offerBJ); err != nil || meta != nil {
		t.Fatalf("ResolveOfferFromSamples(cn-bj offer) = %+v err=%v, want nil", meta, err)
	}

	// Board trail paging newest-first, region-isolated.
	changes, err := store.BoardChanges(ctx, BoardChangesQuery{RegionID: "cn-gd", Model: model, RequestType: "chat", FetchLimit: 2})
	if err != nil || len(changes) != 2 || changes[0].ID != change3 || changes[1].ID != change2 {
		t.Fatalf("changes page 1 = %+v err=%v, want ids %d,%d", changes, err, change3, change2)
	}
	changes, err = store.BoardChanges(ctx, BoardChangesQuery{RegionID: "cn-gd", Model: model, RequestType: "chat", BeforeID: change2, FetchLimit: 10})
	if err != nil || len(changes) != 1 || changes[0].ID != change1 {
		t.Fatalf("changes page 2 = %+v err=%v, want id %d", changes, err, change1)
	}
	if changes, err := store.BoardChanges(ctx, BoardChangesQuery{RegionID: "cn-bj", Model: model, RequestType: "chat", FetchLimit: 10}); err != nil || len(changes) != 1 || changes[0].ReasonParams["to"] != "Lessor Bj" {
		t.Fatalf("cn-bj changes = %+v err=%v", changes, err)
	}

	// Service end-to-end over the real store: cn-gd caller sees only cn-gd.
	svc, err := NewService(store, cat, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	board, err := svc.Board(ctx, BoardQuery{WalletID: renterWallet, Model: model})
	if err != nil {
		t.Fatalf("Board: %v", err)
	}
	var rc12 *BoardVariant
	for i := range board.Variants {
		if board.Variants[i].RecipeID == recipe.RecipeID {
			rc12 = &board.Variants[i]
		}
	}
	if rc12 == nil || rc12.SnapshotID != latestGD || rc12.Stale || len(rc12.Rows) != 2 {
		t.Fatalf("rc-12 board variant = %+v", rc12)
	}
	for _, row := range rc12.Rows {
		if row.OfferID == offerBJ || row.Provider.Text == "Lessor Bj" {
			t.Fatalf("cn-bj offer leaked into board: %+v", row)
		}
	}
	graph, err := svc.Graph(ctx, GraphQuery{WalletID: renterWallet, Model: model})
	if err != nil {
		t.Fatalf("Graph: %v", err)
	}
	for _, v := range graph.Variants {
		for _, o := range v.Offers {
			if o.OfferID == offerBJ || o.Provider.Text == "Lessor Bj" {
				t.Fatalf("cn-bj offer leaked into graph: %+v", o)
			}
		}
	}
	ev, err := svc.Evidence(ctx, EvidenceQuery{WalletID: renterWallet, OfferID: offerGD, Limit: 1})
	if err != nil {
		t.Fatalf("Evidence: %v", err)
	}
	if len(ev.Checks) != 1 || ev.Checks[0].Outcome != "ok" || ev.Checks[0].Node != "node 1" || !ev.HasMore || ev.NextAfter != sample1 {
		t.Fatalf("evidence page 1 = %+v", ev)
	}
	ev2, err := svc.Evidence(ctx, EvidenceQuery{WalletID: renterWallet, OfferID: offerGD, After: ev.NextAfter, Limit: 1})
	if err != nil || len(ev2.Checks) != 1 || ev2.Checks[0].Outcome != "timeout" || ev2.HasMore || ev2.NextAfter != sample2 {
		t.Fatalf("evidence page 2 = %+v err=%v", ev2, err)
	}
	if _, err := svc.Evidence(ctx, EvidenceQuery{WalletID: renterWallet, OfferID: offerBJ}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cn-bj offer evidence err = %v, want ErrNotFound", err)
	}
	ch, err := svc.Changes(ctx, ChangesQuery{WalletID: renterWallet, Model: model, Limit: 2})
	if err != nil || len(ch.Changes) != 2 || !ch.HasMore || ch.NextBefore != change2 || ch.Changes[0].ID != change3 {
		t.Fatalf("service changes page 1 = %+v err=%v", ch, err)
	}
	ch2, err := svc.Changes(ctx, ChangesQuery{WalletID: renterWallet, Model: model, Before: ch.NextBefore})
	if err != nil || len(ch2.Changes) != 1 || ch2.HasMore || ch2.Changes[0].ID != change1 {
		t.Fatalf("service changes page 2 = %+v err=%v", ch2, err)
	}
}
