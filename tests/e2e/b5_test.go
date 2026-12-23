package e2e

// B5-16 end-to-end check: two fake providers, a board built from stored
// samples, "always use the best", the best provider taken down, a new session
// moving away, and the trail showing the move with the right reason, actor
// and stored board snapshot (docs/PERFORMANCE-BILLBOARD-BUILD.md §9 B5-16).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/shopspring/decimal"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/market"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/perfstore"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/router"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

func openB5TestPool(t *testing.T) *pgxpool.Pool {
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

type b5Fixture struct {
	agentID    string
	walletID   string
	userID     string
	lesseePub  ed25519.PublicKey
	lesseePriv ed25519.PrivateKey
}

func b5Policy() policy.Policy {
	return policy.Policy{
		Version:  1,
		Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax:       "200.00",
			SpendPerMonthMax:       "3000.00",
			UsagePerLeasePerDayMax: "50.00",
			MaxConcurrentLeases:    2,
		},
		Renewal: policy.Renewal{
			Mode:                           "auto",
			RenewPeriodDays:                1,
			MaxCostPerRenewal:              "80.00",
			IfLastPeriodActualCostPerDayLe: "69.00",
			IfSLARolling7dGe:               "0.99",
			StopAfter:                      "2027-01-31",
		},
	}
}

func b5SeedFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix string, now time.Time) b5Fixture {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	userID := "u_b5_" + suffix
	walletID := "w_b5_" + suffix
	agentID := "ag_b5_" + suffix
	policyID := "pol_b5_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, 'cn-gd', 'CNY', 1000.00, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'b5 e2e agent', $3, $4, 'active', $5)`,
		agentID, walletID, []byte(pub), auth.KeyFingerprint(pub), now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	pol := b5Policy()
	pol.Agent = agentID
	body, hash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, 1, $2, $3::jsonb, $4, $5)`, policyID, agentID, string(body), hash[:], now); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	return b5Fixture{agentID: agentID, walletID: walletID, userID: userID, lesseePub: pub, lesseePriv: priv}
}

type b5NodeLister struct{ svc *nodes.Service }

func (n b5NodeLister) ListActivePoolDeployments(ctx context.Context, regionID, recipeID, model string) ([]tokenflow.PoolDeploymentRef, error) {
	deps, err := n.svc.ListActivePoolDeployments(ctx, regionID, recipeID, model)
	if err != nil {
		return nil, err
	}
	out := make([]tokenflow.PoolDeploymentRef, 0, len(deps))
	for _, d := range deps {
		out = append(out, tokenflow.PoolDeploymentRef{
			ID: d.ID, NodeID: d.NodeID, RegionID: d.RegionID, RecipeID: d.RecipeID,
			Model: d.Model, NodeClass: d.NodeClass,
		})
	}
	return out, nil
}

type b5RouterStore struct {
	cat   *pricing.Catalog
	store *db.Store
}

func (s *b5RouterStore) UsagePrice(_ context.Context, refID string) (router.UsagePrice, error) {
	up, err := s.cat.UsagePriceByID(refID)
	if err != nil {
		return router.UsagePrice{}, err
	}
	return router.UsagePrice{Per1MOut: up.Per1MOut}, nil
}
func (s *b5RouterStore) TOUSchedule(_ context.Context, regionID string, at time.Time) (*router.TOUSchedule, error) {
	tou, err := s.cat.TOUSchedule(regionID, at)
	if err != nil {
		if errors.Is(err, pricing.ErrInvalidQuote) {
			return nil, nil
		}
		return nil, err
	}
	return &router.TOUSchedule{Hours: tou.Hours}, nil
}
func (s *b5RouterStore) Benchmarks(_ context.Context, nodeClass, recipeID string) ([]router.Benchmark, error) {
	out := []router.Benchmark{}
	for _, b := range s.cat.Benchmarks() {
		if b.NodeClass == nodeClass && b.RecipeID == recipeID {
			out = append(out, router.Benchmark{
				ID: b.ID, CtxIn: b.CtxIn, DecodeTokS: b.DecodeTokS,
				TtftMs: b.TtftMs, MeasuredAt: b.MeasuredAt,
			})
		}
	}
	return out, nil
}
func (s *b5RouterStore) LessorProfile(ctx context.Context, ownerID string) (*router.LessorProfile, error) {
	if ownerID == "" {
		return nil, nil
	}
	row, err := s.store.GetLessorProfileExact(ctx, ownerID)
	if err != nil || row == nil {
		return nil, err
	}
	p := &router.LessorProfile{DisplayName: row.DisplayName, Status: row.Status}
	if str, ok := db.NumericDecimalString(row.ReputationScore); ok {
		if r, err := decimal.NewFromString(str); err == nil {
			p.Reputation = &r
		}
	}
	if str, ok := db.NumericDecimalString(row.UptimePct); ok {
		if u, err := decimal.NewFromString(str); err == nil {
			p.Uptime = &u
		}
	}
	return p, nil
}

func b5SeedDeployment(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix, ownerID, displayName string, now time.Time) (string, string, string) {
	t.Helper()
	owner := ""
	if ownerID != "" {
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, ownerID, now); err != nil {
			t.Fatalf("seed lessor user: %v", err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO lessor_profiles (user_id, display_name, region_id, status, created_at, updated_at)
			VALUES ($1, $2, 'cn-gd', 'active', $3, $3)`, ownerID, displayName, now); err != nil {
			t.Fatalf("seed lessor profile: %v", err)
		}
		owner = ownerID
	}
	nodeID := "nd_b5_" + suffix
	depID := "pd_b5_" + suffix
	trust := "platform"
	if owner != "" {
		trust = "community"
	}
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', $2, $3, 'available', $4)`,
		nodeID, trust, "sha256:b5_"+suffix, nullableB5(owner)); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', $3, $3)`,
		depID, nodeID, now); err != nil {
		t.Fatalf("seed deployment: %v", err)
	}
	if owner != "" {
		// The owner node is sellable on Sunday 08:00-20:00 Asia/Shanghai; now
		// is Sunday 13:00 local (05:00 UTC).
		if _, err := pool.Exec(ctx, `INSERT INTO node_availability
			(id, node_id, owner_id, kind, weekday, start_local, end_local, status, min_lead_hours, created_at, updated_at)
			VALUES ($1, $2, $3, 'weekly', 0, '08:00', '20:00', 'declared', 0, $4, $4)`,
			"na_b5_"+suffix, nodeID, owner, now); err != nil {
			t.Fatalf("seed availability: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO deployment_health (deployment_id, up, misses, hits, changed_at, checked_at)
		VALUES ($1, true, 0, 2, $2, $2)`, depID, now.Add(-time.Minute)); err != nil {
		t.Fatalf("seed health: %v", err)
	}
	return nodeID, depID, perf.OfferID("cn-gd", "rc-12", owner)
}

func nullableB5(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func b5SeedSamples(t *testing.T, ctx context.Context, pool *pgxpool.Pool, now time.Time, depID, nodeID, offerID string, totalMS int64) {
	t.Helper()
	start := now.Add(-80 * 5 * time.Minute)
	for i := 0; i < 80; i++ {
		roundAt := start.Add(time.Duration(i) * 5 * time.Minute)
		first := int64(400)
		if _, err := pool.Exec(ctx, `INSERT INTO perf_samples
			(round_at, request_type, deployment_id, node_id, offer_id, region_id, recipe_id, model,
			 outcome, started_at, first_token_ms, total_ms, tokens_in, tokens_out, output_chars, http_status, prober)
			VALUES ($1, 'chat', $2, $3, $4, 'cn-gd', 'rc-12', 'DeepSeek-V4.1-Flash',
			 'ok', $1, $5, $6, 1000, 300, 900, 200, 'probe-b5')`,
			roundAt, depID, nodeID, offerID, first, totalMS); err != nil {
			t.Fatalf("seed perf sample %d: %v", i, err)
		}
	}
}

func TestInt_B5SwitchAndAudit(t *testing.T) {
	ctx := context.Background()
	pool := openB5TestPool(t)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC) // Sunday 13:00 Asia/Shanghai
	clockNow := now
	f := b5SeedFixture(t, ctx, pool, suffix, now)
	cat := pricing.DefaultCatalog()
	signer, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := endpointkeys.NewService(pool, endpointkeys.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	nodeSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	rtr, err := router.New(&b5RouterStore{cat: cat, store: db.NewStore(pool)}, router.Config{
		Weights: router.DefaultBestValueWeights, BenchmarkFreshness: router.DefaultBenchmarkFreshness,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := tokenflow.NewService(pool, cat, signer, tokenflow.Config{
		Now: func() time.Time { return clockNow }, PoolKeys: keys,
		Deployments: b5NodeLister{svc: nodeSvc}, Router: rtr,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Signed flow contract + pool key.
	res, err := svc.CreateFlow(ctx, tokenflow.CreateInput{AgentID: f.agentID, WalletID: f.walletID, Region: "cn-gd", RecipeID: "rc-12"})
	if err != nil {
		t.Fatalf("CreateFlow: %v", err)
	}
	signed := res.Contract
	if err := tokencontract.SignAsLessee(&signed, f.lesseePriv, now); err != nil {
		t.Fatalf("SignAsLessee: %v", err)
	}
	if _, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
		LesseeSig: signed.Signatures.LesseeAgent.Sig,
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pk, err := keys.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey: %v", err)
	}

	// Two fake providers, one platform and one lessor, with stored samples.
	platformNode, platformPD, platformOffer := b5SeedDeployment(t, ctx, pool, suffix+"_plat", "", "", now)
	lessorOwner := "u_b5_lessor_" + suffix
	lessorNode, lessorPD, lessorOffer := b5SeedDeployment(t, ctx, pool, suffix+"_lessor", lessorOwner, "Lessor B", now)
	b5SeedSamples(t, ctx, pool, now, platformPD, platformNode, platformOffer, 2500)
	b5SeedSamples(t, ctx, pool, now, lessorPD, lessorNode, lessorOffer, 1500)

	// Build the board from the stored samples.
	if _, err := perfstore.RunScoreTick(ctx, perfstore.New(pool).BoardRepo(), now, nil); err != nil {
		t.Fatalf("perf.score tick 1: %v", err)
	}
	snapshot1, board1 := b5LatestChatBoard(t, ctx, pool)
	if board1.Leader != lessorOffer || len(board1.Best) == 0 || board1.Best[0] != lessorOffer {
		t.Fatalf("first board leader/best = %q/%v, want Lessor B", board1.Leader, board1.Best)
	}

	// Use the best: save "always use the best" for this contract.
	if _, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "auto", Fallback: "next_best", RequestType: "chat", ExpectedVersion: 0,
	}); err != nil {
		t.Fatalf("SetRoutePreference auto: %v", err)
	}
	sess1, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	})
	if err != nil {
		t.Fatalf("CreateSession first: %v", err)
	}
	if sess1.OfferID != lessorOffer || sess1.DeploymentID != lessorPD || sess1.BoardSnapshotID != snapshot1 {
		t.Fatalf("first session = offer %q dep %q snap %d, want Lessor B/snapshot %d", sess1.OfferID, sess1.DeploymentID, sess1.BoardSnapshotID, snapshot1)
	}
	if sess1.Change == nil || sess1.Change.Kind != "provider_selected" || sess1.Change.Reason.Code != "first_session" ||
		sess1.Change.Actor.Kind != "system" || sess1.Change.SnapshotID != snapshot1 {
		t.Fatalf("first session change = %+v", sess1.Change)
	}

	// Take the best provider down and let the scorer build the next board.
	clockNow = now.Add(time.Minute)
	if _, err := pool.Exec(ctx, `UPDATE deployment_health SET up = false, misses = 2, hits = 0, changed_at = $2, checked_at = $2
		WHERE deployment_id = $1`, lessorPD, clockNow); err != nil {
		t.Fatalf("mark Lessor B down: %v", err)
	}
	if _, err := perfstore.RunScoreTick(ctx, perfstore.New(pool).BoardRepo(), clockNow, nil); err != nil {
		t.Fatalf("perf.score tick 2: %v", err)
	}
	snapshot2, board2 := b5LatestChatBoard(t, ctx, pool)
	if snapshot2 == snapshot1 {
		t.Fatalf("second score tick reused snapshot %d", snapshot1)
	}
	if board2.Leader != platformOffer {
		t.Fatalf("second board leader = %q, want Platform %q", board2.Leader, platformOffer)
	}
	// The market read agrees with the board: Platform is recommended now.
	mkt, err := market.NewService(market.NewPostgresStore(pool), cat, func() time.Time { return clockNow })
	if err != nil {
		t.Fatal(err)
	}
	view, err := mkt.Board(ctx, market.BoardQuery{
		WalletID: f.walletID, Model: "DeepSeek-V4.1-Flash", RequestType: "chat", Sort: "answer_time",
	})
	if err != nil {
		t.Fatalf("market.Board: %v", err)
	}
	foundRecommended := false
	for _, v := range view.Variants {
		if v.RecipeID != "rc-12" {
			continue
		}
		if v.SnapshotID != snapshot2 || v.Stale {
			t.Fatalf("market variant snapshot=%d stale=%v, want %d fresh", v.SnapshotID, v.Stale, snapshot2)
		}
		for _, row := range v.Rows {
			if row.Recommended && row.OfferID == platformOffer {
				foundRecommended = true
			}
		}
	}
	if !foundRecommended {
		t.Fatalf("market board did not recommend Platform after Lessor B went down: %+v", view)
	}

	// Open the next session: auto moves away from the down provider.
	sess2, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	})
	if err != nil {
		t.Fatalf("CreateSession second: %v", err)
	}
	if sess2.OfferID != platformOffer || sess2.DeploymentID != platformPD || sess2.BoardSnapshotID != snapshot2 {
		t.Fatalf("second session = offer %q dep %q snap %d, want Platform/snapshot %d", sess2.OfferID, sess2.DeploymentID, sess2.BoardSnapshotID, snapshot2)
	}
	if sess2.Change == nil || sess2.Change.Kind != "provider_changed" || sess2.Change.Reason.Code != "previous_down" ||
		sess2.Change.Actor.Kind != "system" || sess2.Change.SnapshotID != snapshot2 ||
		!strings.Contains(sess2.Change.Reason.Text, "because Lessor B was down since") {
		t.Fatalf("second session change = %+v", sess2.Change)
	}

	// The trail row (and its audit row) shows the move: reason previous_down,
	// actor system, from Lessor B to Platform, and the stored snapshot.
	var id int64
	var kind, reasonCode, reasonText, actorKind, fromOffer, toOffer, sessionID string
	var actorID *string
	var snapshotID *int64
	if err := pool.QueryRow(ctx, `SELECT id, kind, reason_code, reason_text, actor_kind, actor_id,
		from_offer_id, to_offer_id, board_snapshot_id, session_id
		FROM route_changes WHERE contract_id = $1 ORDER BY id DESC LIMIT 1`, res.ContractID).
		Scan(&id, &kind, &reasonCode, &reasonText, &actorKind, &actorID, &fromOffer, &toOffer, &snapshotID, &sessionID); err != nil {
		t.Fatalf("query trail row: %v", err)
	}
	if kind != "provider_changed" || reasonCode != "previous_down" || actorKind != "system" || actorID != nil ||
		fromOffer != lessorOffer || toOffer != platformOffer || snapshotID == nil || *snapshotID != snapshot2 ||
		sessionID != sess2.SessionID || !strings.Contains(reasonText, "Lessor B") {
		t.Fatalf("trail row = id %d kind %s code %s actor %s/%v from %s to %s snap %v session %s text %q",
			id, kind, reasonCode, actorKind, actorID, fromOffer, toOffer, snapshotID, sessionID, reasonText)
	}
	var auditAction, auditResult string
	if err := pool.QueryRow(ctx, `SELECT action, result FROM audit_log WHERE action = 'route.provider_changed'
		ORDER BY id DESC LIMIT 1`).Scan(&auditAction, &auditResult); err != nil {
		t.Fatalf("query audit trail row: %v", err)
	}
	if auditResult != fmt.Sprintf("rc_%d", id) {
		t.Fatalf("audit result = %q, want rc_%d", auditResult, id)
	}
	var storedSnapshot int64
	if err := pool.QueryRow(ctx, `SELECT id FROM board_snapshots WHERE id = $1`, snapshot2).Scan(&storedSnapshot); err != nil || storedSnapshot != snapshot2 {
		t.Fatalf("stored snapshot %d lookup: %d err=%v", snapshot2, storedSnapshot, err)
	}
}

func b5LatestChatBoard(t *testing.T, ctx context.Context, pool *pgxpool.Pool) (int64, perf.Board) {
	t.Helper()
	row, err := db.New(pool).GetLatestBoardSnapshot(ctx, db.GetLatestBoardSnapshotParams{
		RegionID: "cn-gd", RecipeID: "rc-12", RequestType: "chat",
	})
	if err != nil {
		t.Fatalf("GetLatestBoardSnapshot: %v", err)
	}
	var board perf.Board
	if err := json.Unmarshal(row.Body, &board); err != nil {
		t.Fatalf("decode board: %v", err)
	}
	return row.ID, board
}
