package tokenflow_test

// Session resolution integration tests (B1-07): the pool key -> session
// lifecycle against Postgres — the session row stores the hash + last4 only,
// the node_url is the deployment's endpoint domain, the node desired state
// binds the session by hash only, and expired/revoked pool keys are rejected
// with the generic error (the revocation cascade filters the sessions from
// desired state in the same transaction).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/router"
	"github.com/ql/compute-lease/internal/tokenflow"
)

// sessNodeDeploymentLister adapts *nodes.Service to tokenflow.DeploymentLister
// (mirrors the cmd/api adapter).
type sessNodeDeploymentLister struct {
	svc *nodes.Service
}

func (n sessNodeDeploymentLister) ListActivePoolDeployments(ctx context.Context, regionID, recipeID, model string) ([]tokenflow.PoolDeploymentRef, error) {
	deps, err := n.svc.ListActivePoolDeployments(ctx, regionID, recipeID, model)
	if err != nil {
		return nil, err
	}
	out := make([]tokenflow.PoolDeploymentRef, 0, len(deps))
	for _, d := range deps {
		out = append(out, tokenflow.PoolDeploymentRef{
			ID: d.ID, NodeID: d.NodeID, RegionID: d.RegionID, RecipeID: d.RecipeID, Model: d.Model,
			NodeClass: d.NodeClass,
		})
	}
	return out, nil
}

// intRouterStore adapts the pricing catalog (the pinned usage prices, the
// region TOU schedules and the measured benchmarks) and the database (the
// lessor profiles) to router.Store — the integration-test equivalent of the
// composition root's router store (cmd/api). Ranking reads never fail a
// session: a missing record is a degraded term.
type intRouterStore struct {
	cat   *pricing.Catalog
	store *db.Store
}

func (s *intRouterStore) UsagePrice(_ context.Context, refID string) (router.UsagePrice, error) {
	up, err := s.cat.UsagePriceByID(refID)
	if err != nil {
		return router.UsagePrice{}, err
	}
	return router.UsagePrice{Per1MOut: up.Per1MOut}, nil
}

func (s *intRouterStore) TOUSchedule(_ context.Context, regionID string, at time.Time) (*router.TOUSchedule, error) {
	tou, err := s.cat.TOUSchedule(regionID, at)
	if err != nil {
		if errors.Is(err, pricing.ErrInvalidQuote) {
			return nil, nil // no schedule for the region: TOU disabled, multiplier 1
		}
		return nil, err
	}
	return &router.TOUSchedule{Hours: tou.Hours}, nil
}

func (s *intRouterStore) Benchmarks(_ context.Context, nodeClass, recipeID string) ([]router.Benchmark, error) {
	out := []router.Benchmark{}
	for _, b := range s.cat.Benchmarks() {
		if b.NodeClass == nodeClass && b.RecipeID == recipeID {
			out = append(out, router.Benchmark{
				ID: b.ID, CtxIn: b.CtxIn,
				DecodeTokS: b.DecodeTokS, TtftMs: b.TtftMs, MeasuredAt: b.MeasuredAt,
			})
		}
	}
	return out, nil
}

func (s *intRouterStore) LessorProfile(ctx context.Context, ownerID string) (*router.LessorProfile, error) {
	if ownerID == "" {
		return nil, nil // platform node: no profile, never a store call
	}
	row, err := s.store.GetLessorProfileExact(ctx, ownerID)
	if err != nil || row == nil {
		return nil, err // a missing profile is a degraded term, not an error
	}
	// Status mirrors the production adapter (cmd/api/router_store.go): it
	// gates ADMISSION (B4-03 lessor-active) — a fixture that dropped it
	// would silently exclude every owned node in these tests.
	p := &router.LessorProfile{DisplayName: row.DisplayName, Status: row.Status}
	// Exact decimal strings (never a float — hard rule 1); a missing or
	// unrenderable value is a degraded term, not zero.
	if s, ok := db.NumericDecimalString(row.ReputationScore); ok {
		if r, err := decimal.NewFromString(s); err == nil {
			p.Reputation = &r
		}
	}
	if s, ok := db.NumericDecimalString(row.UptimePct); ok {
		if u, err := decimal.NewFromString(s); err == nil {
			p.Uptime = &u
		}
	}
	return p, nil
}

func newFlowSessionService(t *testing.T, pool *pgxpool.Pool, now func() time.Time) (*tokenflow.Service, *endpointkeys.Service, *nodes.Service) {
	t.Helper()
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := endpointkeys.NewService(pool, endpointkeys.Config{Now: now})
	if err != nil {
		t.Fatalf("endpointkeys.NewService: %v", err)
	}
	nodeSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: now})
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}
	// B4-02: the session's deployment is selected by the strategy router
	// (catalog + database behind the Store seam; the composition root wires
	// the same shapes).
	catalog := pricing.DefaultCatalog()
	rtr, err := router.New(&intRouterStore{cat: catalog, store: db.NewStore(pool)}, router.Config{
		Weights:            router.DefaultBestValueWeights,
		BenchmarkFreshness: router.DefaultBenchmarkFreshness,
	})
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}
	svc, err := tokenflow.NewService(pool, catalog, platform, tokenflow.Config{
		Now: now, PoolKeys: keys, Deployments: sessNodeDeploymentLister{svc: nodeSvc},
		Router: rtr,
	})
	if err != nil {
		t.Fatalf("tokenflow.NewService: %v", err)
	}
	return svc, keys, nodeSvc
}

// seedPoolDeployment seeds a node and an active pool deployment on it for the
// contract workload.
func seedPoolDeployment(t *testing.T, ctx context.Context, pool *pgxpool.Pool, depID, nodeID, suffix string, now time.Time) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'available')`,
		nodeID, "fp_sess_"+suffix); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', $3, $3)`,
		depID, nodeID, now); err != nil {
		t.Fatalf("seed pool deployment: %v", err)
	}
}

func TestInt_TokenSessionResolutionLifecycle(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("sess_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	clockNow := now
	svc, keys, nodeSvc := newFlowSessionService(t, pool, func() time.Time { return clockNow })

	// A signed flow contract, then a pool key through the real services.
	res, err := svc.CreateFlow(ctx, flowCreateInput(f))
	if err != nil {
		t.Fatalf("CreateFlow: %v", err)
	}
	sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, clockNow)
	if _, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pk, err := keys.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey: %v", err)
	}
	if !strings.HasPrefix(pk.APIKey, "qlk_cn-gd_") {
		t.Fatalf("pool key = %q, want qlk_cn-gd_ prefix", pk.APIKey)
	}

	// No deployment yet -> 503 NO_CAPACITY at the API; no session row.
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	}); !errors.Is(err, tokenflow.ErrNoCapacity) {
		t.Fatalf("no-capacity CreateSession err = %v, want ErrNoCapacity", err)
	}
	var noCapCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE pool_key_id = $1`, pk.KeyID).
		Scan(&noCapCount); err != nil || noCapCount != 0 {
		t.Fatalf("sessions after no-capacity attempt = %d err=%v, want 0", noCapCount, err)
	}

	depID := "pd_sess_" + suffix
	nodeID := "nd_sess_" + suffix
	seedPoolDeployment(t, ctx, pool, depID, nodeID, suffix, clockNow)

	// Resolution with the default TTL (1 hour).
	sess, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if sess.SessionID == "" || !strings.HasPrefix(sess.SessionID, "ts_") {
		t.Fatalf("session id = %q, want ts_...", sess.SessionID)
	}
	if sess.ContractID != res.ContractID || sess.PoolKeyID != pk.KeyID || sess.DeploymentID != depID {
		t.Fatalf("session ids = %+v", sess)
	}
	if sess.Model != "DeepSeek-V4.1-Flash" || sess.Region != "cn-gd" {
		t.Fatalf("model/region = %q/%q", sess.Model, sess.Region)
	}
	if sess.SessionKey == "" || !strings.HasPrefix(sess.SessionKey, "qls_cn-gd_") ||
		sess.Last4 != sess.SessionKey[len(sess.SessionKey)-4:] {
		t.Fatalf("session key = %q last4 = %q", sess.SessionKey, sess.Last4)
	}
	if !sess.ExpiresAt.Equal(clockNow.Add(time.Hour)) || sess.TTLSeconds != 3600 {
		t.Fatalf("expires = %v ttl = %d, want now+1h/3600", sess.ExpiresAt, sess.TTLSeconds)
	}
	wantURL, err := endpointkeys.EndpointURL(depID, "cn-gd", "ep.ql.example")
	if err != nil {
		t.Fatal(err)
	}
	if sess.NodeURL != wantURL {
		t.Fatalf("node url = %q, want %q", sess.NodeURL, wantURL)
	}

	// DB: hash + last4 only; the plaintext never enters the database.
	var storedHash []byte
	var storedLast4 string
	if err := pool.QueryRow(ctx, `SELECT session_key_hash, last4 FROM token_sessions WHERE id = $1`,
		sess.SessionID).Scan(&storedHash, &storedLast4); err != nil {
		t.Fatalf("query session row: %v", err)
	}
	keySum := sha256.Sum256([]byte(sess.SessionKey))
	if !bytes.Equal(storedHash, keySum[:]) || storedLast4 != sess.Last4 {
		t.Fatalf("stored hash/last4 = %x/%q, want %x/%q", storedHash, storedLast4, keySum[:], sess.Last4)
	}
	var eventPayload string
	if err := pool.QueryRow(ctx, `SELECT payload::text FROM events WHERE type = 'token_session.created'
		AND payload->>'session_id' = $1`, sess.SessionID).Scan(&eventPayload); err != nil {
		t.Fatalf("query token_session.created event: %v", err)
	}
	for _, want := range []string{res.ContractID, sess.PoolKeyID, depID, "cn-gd"} {
		if !strings.Contains(eventPayload, want) {
			t.Fatalf("token_session.created payload missing %q: %s", want, eventPayload)
		}
	}
	if strings.Contains(eventPayload, sess.SessionKey) || strings.Contains(eventPayload, "qls_") {
		t.Fatalf("token_session.created event leaked key material: %s", eventPayload)
	}
	var auditDigest []byte
	var auditResult string
	if err := pool.QueryRow(ctx, `SELECT params_digest, result FROM audit_log
		WHERE action = 'token_session.created' ORDER BY id DESC LIMIT 1`).Scan(&auditDigest, &auditResult); err != nil {
		t.Fatalf("query token_session.created audit: %v", err)
	}
	if !bytes.Equal(auditDigest, keySum[:]) || auditResult != sess.SessionID {
		t.Fatalf("audit digest/result = %x/%q, want %x/%q", auditDigest, auditResult, keySum[:], sess.SessionID)
	}
	// The plaintext key exists nowhere in the database: no event payload and
	// no audit text column may hold it (the session row only has the hash
	// bytea column plus the ids/last4 verified above).
	var leak int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events
		WHERE payload::text LIKE '%' || $1 || '%'`, sess.SessionKey).Scan(&leak); err != nil || leak != 0 {
		t.Fatalf("events leaked the session key: %d err=%v", leak, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log
		WHERE agent_id = $1 OR user_id = $1 OR action = $1 OR result = $1`, sess.SessionKey).Scan(&leak); err != nil || leak != 0 {
		t.Fatalf("audit_log leaked the session key: %d err=%v", leak, err)
	}

	// The node desired state binds the session by hash only.
	ds, err := nodeSvc.DesiredState(ctx, nodeID)
	if err != nil || ds.Pool == nil || ds.Pool.DeploymentID != depID {
		t.Fatalf("DesiredState pool = %+v err=%v", ds.Pool, err)
	}
	if len(ds.Pool.SessionKeys) != 1 {
		t.Fatalf("desired state session keys = %d, want 1", len(ds.Pool.SessionKeys))
	}
	b := ds.Pool.SessionKeys[0]
	if b.SessionID != sess.SessionID || b.ContractID != res.ContractID {
		t.Fatalf("session binding = %+v", b)
	}
	if b.KeyHashHex != hex.EncodeToString(keySum[:]) {
		t.Fatalf("binding hash = %q, want %x", b.KeyHashHex, keySum[:])
	}

	// An explicit TTL is honored.
	ttl := 90 * time.Minute
	sess2, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey, TTL: &ttl,
	})
	if err != nil {
		t.Fatalf("CreateSession explicit TTL: %v", err)
	}
	if !sess2.ExpiresAt.Equal(clockNow.Add(ttl)) || sess2.TTLSeconds != 5400 {
		t.Fatalf("explicit TTL expires = %v ttl = %d, want now+90m/5400", sess2.ExpiresAt, sess2.TTLSeconds)
	}

	// A cross-agent presentation is indistinguishable from an unknown key.
	other := seedFlowFixture(t, ctx, pool, suffix+"_other", "cn-gd", "CNY", "1000.00", now)
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: other.agentID, WalletID: other.walletID, PoolKey: pk.APIKey,
	}); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
		t.Fatalf("cross-agent CreateSession err = %v, want ErrPoolKeyNotFound", err)
	}
	var sessionCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE pool_key_id = $1`, pk.KeyID).Scan(&sessionCount); err != nil ||
		sessionCount != 2 {
		t.Fatalf("sessions after cross-agent attempt = %d err=%v, want 2", sessionCount, err)
	}

	// An expired pool key is rejected with the generic error (no oracle);
	// no session row is created.
	if _, err := pool.Exec(ctx, `UPDATE endpoint_keys SET expires_at = $1 WHERE id = $2`,
		clockNow.Add(-time.Minute), pk.KeyID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	}); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
		t.Fatalf("expired key CreateSession err = %v, want ErrPoolKeyNotFound", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE pool_key_id = $1`, pk.KeyID).Scan(&sessionCount); err != nil ||
		sessionCount != 2 {
		t.Fatalf("sessions after expired key = %d err=%v, want 2", sessionCount, err)
	}

	// A revoked pool key is rejected, and its revocation cascade revokes the
	// key's unexpired sessions in the same transaction (B1-01).
	pk2, err := keys.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey 2: %v", err)
	}
	sess3, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk2.APIKey,
	})
	if err != nil {
		t.Fatalf("CreateSession 3: %v", err)
	}
	rev, err := keys.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: res.ContractID, KeyID: pk2.KeyID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("RevokePoolKey: %v", err)
	}
	if len(rev.RevokedSessionIDs) != 1 || rev.RevokedSessionIDs[0] != sess3.SessionID {
		t.Fatalf("cascade sessions = %v, want [%s]", rev.RevokedSessionIDs, sess3.SessionID)
	}
	var revokedAt sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM token_sessions WHERE id = $1`, sess3.SessionID).
		Scan(&revokedAt); err != nil || !revokedAt.Valid {
		t.Fatalf("session %s revoked_at = %v err=%v, want set", sess3.SessionID, revokedAt, err)
	}
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk2.APIKey,
	}); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
		t.Fatalf("revoked key CreateSession err = %v, want ErrPoolKeyNotFound", err)
	}
	// The desired state drops the revoked session and keeps the live one.
	ds, err = nodeSvc.DesiredState(ctx, nodeID)
	if err != nil || ds.Pool == nil {
		t.Fatalf("DesiredState after revoke: %+v err=%v", ds.Pool, err)
	}
	seen := map[string]bool{}
	for _, k := range ds.Pool.SessionKeys {
		seen[k.SessionID] = true
	}
	if !seen[sess.SessionID] || seen[sess3.SessionID] {
		t.Fatalf("desired state sessions = %v, want only the live session", seen)
	}
}

// TestInt_TokenSessionRevocationRace pins the TOCTOU fix against Postgres:
// a pool key revocation racing session creation must either cascade-revoke
// a session that committed before it, or reject the session creation under
// the locked re-verification — never leave a live session for the revoked
// key (DESIGN §3.5: no new sessions resolve once the key is revoked/expired;
// revocation makes live sessions fail closed immediately).
func TestInt_TokenSessionRevocationRace(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("race_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return now })

	res, err := svc.CreateFlow(ctx, flowCreateInput(f))
	if err != nil {
		t.Fatalf("CreateFlow: %v", err)
	}
	sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, now)
	if _, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pk, err := keys.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey: %v", err)
	}
	seedPoolDeployment(t, ctx, pool, "pd_race_"+suffix, "nd_race_"+suffix, suffix, now)

	// Barrier-start 8 concurrent session creations against one revocation.
	// Whichever commits first wins: a session that commits before the
	// revocation is cascade-revoked by it; a session that starts after is
	// rejected under the lock with the generic error.
	const nCreates = 8
	type outcome struct {
		res tokenflow.SessionResult
		err error
	}
	outcomes := make([]outcome, nCreates)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < nCreates; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			r, e := svc.CreateSession(ctx, tokenflow.SessionInput{
				AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
			})
			outcomes[i] = outcome{res: r, err: e}
		}(i)
	}
	var revokeErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		_, revokeErr = keys.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
			ContractID: res.ContractID, KeyID: pk.KeyID, AgentID: f.agentID, WalletID: f.walletID,
		})
	}()
	close(start)
	wg.Wait()
	if revokeErr != nil {
		t.Fatalf("RevokePoolKey: %v", revokeErr)
	}

	created := 0
	for i, o := range outcomes {
		switch {
		case o.err == nil:
			created++
		case errors.Is(o.err, endpointkeys.ErrPoolKeyNotFound):
			// Lost the race: rejected under the lock, generic error.
		default:
			t.Fatalf("goroutine %d err = %v, want nil or ErrPoolKeyNotFound", i, o.err)
		}
	}

	// Every session row of the key exists and — the key being revoked now —
	// every row is revoked. A live session for a revoked key would be the
	// TOCTOU regression.
	rows, err := pool.Query(ctx,
		`SELECT id, revoked_at IS NOT NULL FROM token_sessions WHERE pool_key_id = $1`, pk.KeyID)
	if err != nil {
		t.Fatalf("query session rows: %v", err)
	}
	var sessionRows []struct {
		id      string
		revoked bool
	}
	for rows.Next() {
		var r struct {
			id      string
			revoked bool
		}
		if err := rows.Scan(&r.id, &r.revoked); err != nil {
			t.Fatalf("scan session row: %v", err)
		}
		sessionRows = append(sessionRows, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate session rows: %v", err)
	}
	if len(sessionRows) != created {
		t.Fatalf("session rows = %d, successful creations = %d", len(sessionRows), created)
	}
	ids := make([]string, 0, len(sessionRows))
	for _, r := range sessionRows {
		if !r.revoked {
			t.Fatalf("live session %s for a revoked pool key (TOCTOU regression)", r.id)
		}
		ids = append(ids, r.id)
	}

	// Event discipline: exactly one created and one revoked event per row.
	for _, etype := range []string{"token_session.created", "token_session.revoked"} {
		var n int
		if err := pool.QueryRow(ctx,
			`SELECT count(*) FROM events WHERE type = $1 AND payload->>'session_id' = ANY($2::text[])`,
			etype, ids).Scan(&n); err != nil || n != len(sessionRows) {
			t.Fatalf("%s events = %d err=%v, want %d (one per session row)", etype, n, err, len(sessionRows))
		}
	}

	// The key stays closed for new sessions after the race.
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	}); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
		t.Fatalf("post-race CreateSession err = %v, want ErrPoolKeyNotFound", err)
	}
}

// TestInt_TokenSessionConcurrentUniqueHashes pins that concurrent session
// creation on a live key yields one row per creation, all with unique ids
// and hashes, each with its own created event (no lost writes, no hash
// collisions).
func TestInt_TokenSessionConcurrentUniqueHashes(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("uniq_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 7, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return now })

	res, err := svc.CreateFlow(ctx, flowCreateInput(f))
	if err != nil {
		t.Fatalf("CreateFlow: %v", err)
	}
	sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, now)
	if _, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pk, err := keys.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey: %v", err)
	}
	seedPoolDeployment(t, ctx, pool, "pd_uniq_"+suffix, "nd_uniq_"+suffix, suffix, now)

	const n = 6
	results := make([]tokenflow.SessionResult, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i], errs[i] = svc.CreateSession(ctx, tokenflow.SessionInput{
				AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
			})
		}(i)
	}
	close(start)
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("goroutine %d: %v", i, e)
		}
	}

	// The returned keys are all distinct (ids and hashes).
	seenID := map[string]bool{}
	seenHash := map[string]bool{}
	for _, r := range results {
		if r.SessionID == "" || seenID[r.SessionID] {
			t.Fatalf("duplicate session id %q", r.SessionID)
		}
		sum := sha256.Sum256([]byte(r.SessionKey))
		h := hex.EncodeToString(sum[:])
		if seenHash[h] {
			t.Fatalf("duplicate session key hash %s", h)
		}
		seenID[r.SessionID] = true
		seenHash[h] = true
	}

	var total, distinctHash, distinctID int
	if err := pool.QueryRow(ctx,
		`SELECT count(*), count(DISTINCT session_key_hash), count(DISTINCT id)
		 FROM token_sessions WHERE pool_key_id = $1`, pk.KeyID).
		Scan(&total, &distinctHash, &distinctID); err != nil {
		t.Fatalf("query rows: %v", err)
	}
	if total != n || distinctHash != n || distinctID != n {
		t.Fatalf("rows=%d distinct hash=%d distinct id=%d, want %d/%d/%d", total, distinctHash, distinctID, n, n, n)
	}
	ids := make([]string, n)
	for i, r := range results {
		ids[i] = r.SessionID
	}
	var createdEvents int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM events WHERE type = 'token_session.created'
		 AND payload->>'session_id' = ANY($1::text[])`, ids).Scan(&createdEvents); err != nil || createdEvents != n {
		t.Fatalf("created events = %d err=%v, want %d", createdEvents, err, n)
	}
}

// TestInt_TokenSessionOwnedNodeLessorAdmission pins the B4-03 lessor-active
// admission gate over the REAL store (B4-05 fix round 1): an owned node's
// pool deployment is a routing candidate only while its owner's lessor
// profile is ACTIVE — a suspended profile (and a MISSING profile) exclude
// the owner's nodes with the generic none-admitted no-capacity (409 at the
// API, never an oracle about the profile's state), and the intRouterStore
// fixture now carries the profile Status like the production adapter
// (cmd/api/router_store.go) — before the fix, the fixture silently excluded
// every owned node in these tests.
func TestInt_TokenSessionOwnedNodeLessorAdmission(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("own_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })

	// A signed flow contract + pool key (the same shape as the lifecycle
	// test). The contract workload is rc-12 / DeepSeek-V4.1-Flash in cn-gd.
	res, err := svc.CreateFlow(ctx, flowCreateInput(f))
	if err != nil {
		t.Fatalf("CreateFlow: %v", err)
	}
	sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, clockNow)
	if _, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pk, err := keys.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey: %v", err)
	}

	// The owner: a separate user with an ACTIVE lessor profile, an owned
	// node and the region's only active pool deployment for the workload.
	owner := "u_own_" + suffix
	nodeID, depID := "nd_own_"+suffix, "pd_own_"+suffix
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, owner, now); err != nil {
		t.Fatalf("seed owner: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO lessor_profiles (user_id, display_name, region_id, status, reputation_score, uptime_pct, created_at, updated_at)
		VALUES ($1, 'Own GPUs', 'cn-gd', 'active', 90.00, 99.00, $2, $2)`, owner, now); err != nil {
		t.Fatalf("seed lessor profile: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', 'fp_own_' || $2::text, 'active', $3)`,
		nodeID, suffix, owner); err != nil {
		t.Fatalf("seed owned node: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', $3, $3)`,
		depID, nodeID, now); err != nil {
		t.Fatalf("seed pool deployment: %v", err)
	}
	// An owned node only admits work inside a declared sellable window; now is
	// Sunday 13:00 in the node's region.
	if _, err := pool.Exec(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, weekday, start_local, end_local, status, min_lead_hours, created_at, updated_at)
		VALUES ('na_own_' || $1::text, $2, $3, 'weekly', 0, '08:00', '20:00', 'declared', 0, $4, $4)`,
		suffix, nodeID, owner, now); err != nil {
		t.Fatalf("seed availability window: %v", err)
	}

	sessionCount := func() int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE pool_key_id = $1`, pk.KeyID).
			Scan(&n); err != nil {
			t.Fatalf("query sessions: %v", err)
		}
		return n
	}

	// 1. ACTIVE profile: the owned node is admitted and selected.
	sess, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	})
	if err != nil {
		t.Fatalf("CreateSession (active lessor): %v", err)
	}
	if sess.DeploymentID != depID {
		t.Fatalf("session deployment = %q, want the owned node's deployment %q", sess.DeploymentID, depID)
	}
	if sessionCount() != 1 {
		t.Fatalf("sessions = %d, want 1", sessionCount())
	}

	// 2. SUSPENDED profile: the owner's nodes are excluded — the generic
	// none-admitted no-capacity (409 at the API), no session row, no oracle
	// about the profile state.
	if _, err := pool.Exec(ctx, `UPDATE lessor_profiles SET status = 'suspended', updated_at = $2 WHERE user_id = $1`,
		owner, now); err != nil {
		t.Fatalf("suspend profile: %v", err)
	}
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	}); !errors.Is(err, tokenflow.ErrCalendarNoCapacity) {
		t.Fatalf("suspended-lessor CreateSession err = %v, want ErrCalendarNoCapacity", err)
	}
	if n := sessionCount(); n != 1 {
		t.Fatalf("sessions after suspended attempt = %d, want 1 (no row written)", n)
	}

	// 3. MISSING profile: the same generic exclusion (fail closed).
	if _, err := pool.Exec(ctx, `DELETE FROM lessor_profiles WHERE user_id = $1`, owner); err != nil {
		t.Fatalf("delete profile: %v", err)
	}
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: pk.APIKey,
	}); !errors.Is(err, tokenflow.ErrCalendarNoCapacity) {
		t.Fatalf("missing-profile CreateSession err = %v, want ErrCalendarNoCapacity", err)
	}
	if n := sessionCount(); n != 1 {
		t.Fatalf("sessions after missing-profile attempt = %d, want 1 (no row written)", n)
	}
}
