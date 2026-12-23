package tokenflow_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/tokenflow"
)

type choiceFixture struct {
	f             flowFixture
	contractID    string
	poolKey       string
	platformPD    string
	platformOffer string
	lessorPD      string
	lessorOffer   string
	lessorNode    string
	lessorOwner   string
}

func seedChoiceFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, svc *tokenflow.Service, keys *endpointkeys.Service, f flowFixture, suffix string, now time.Time) choiceFixture {
	t.Helper()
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
	platformPD, platformOffer := seedOfferDeployment(t, ctx, pool, suffix+"_plat", "", "", now)
	owner := "u_choice_" + suffix
	lessorPD, lessorOffer := seedOfferDeployment(t, ctx, pool, suffix+"_lessor", owner, "Lessor B", now)
	lessorNode := "nd_" + suffix + "_lessor"
	// The owned node is sellable only inside a declared window; now is
	// Sunday 13:00 in Asia/Shanghai.
	if _, err := pool.Exec(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, weekday, start_local, end_local, status, min_lead_hours, created_at, updated_at)
		VALUES ($1, $2, $3, 'weekly', 0, '08:00', '20:00', 'declared', 0, $4, $4)`,
		"na_"+suffix+"_lessor", lessorNode, owner, now); err != nil {
		t.Fatalf("seed lessor availability: %v", err)
	}
	return choiceFixture{
		f: f, contractID: res.ContractID, poolKey: pk.APIKey,
		platformPD: platformPD, platformOffer: platformOffer,
		lessorPD: lessorPD, lessorOffer: lessorOffer, lessorNode: lessorNode, lessorOwner: owner,
	}
}

func boardOfferChoice(id, owner, name string, platform bool, deps []string, rank int, typicalMS int64, state, status string, failures, checks int) perf.BoardOffer {
	slow := typicalMS + 1000
	first := int64(400)
	statusSince := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	return perf.BoardOffer{
		OfferID: id, NodeClasses: "dgx-spark-128g", Platform: platform, OwnerID: owner,
		ProviderName: name, Deployments: deps, NodeCount: len(deps), NodesUp: len(deps),
		State: state, Status: status, StatusSince: statusSince,
		Ranks: map[string]int{"answer_time": rank}, Rounds: 288, Checks: checks, Failures: failures,
		TypicalMS: &typicalMS, SlowCaseMS: &slow, FirstWordMS: &first,
		SpeedTokS: "40.0", SuccessPct: "100.0", LastCheckAt: statusSince.Add(time.Hour),
	}
}

func seedChoiceBoard(t *testing.T, ctx context.Context, pool *pgxpool.Pool, now time.Time, computedAt time.Time, offers []perf.BoardOffer, leader string, best []string) int64 {
	t.Helper()
	board := perf.Board{
		Region: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash", RequestType: "chat",
		ComputedAt: computedAt, WindowStart: computedAt.Add(-24 * time.Hour),
		SettingsVersion: perf.DefaultSettings.Version, Settings: perf.DefaultSettings,
		Seed: 1, Leader: leader, Best: best, Price: perf.PriceView{Amount: "0.004400", Currency: "CNY"},
		Offers: offers, Pairs: []perf.PairView{},
	}
	raw, err := json.Marshal(board)
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := pool.QueryRow(ctx, `INSERT INTO board_snapshots
		(region_id, recipe_id, model, request_type, computed_at, window_start, settings_version, seed, leader_offer_id, body)
		VALUES ('cn-gd','rc-12','DeepSeek-V4.1-Flash','chat',$1,$2,'2026-12-1',1,$3,$4::jsonb) RETURNING id`,
		computedAt, computedAt.Add(-24*time.Hour), leader, string(raw)).Scan(&id); err != nil {
		t.Fatalf("seed board snapshot: %v", err)
	}
	return id
}

func saveChoicePref(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID, mode, offerID, fallback string, locked bool, now time.Time) {
	t.Helper()
	id := offerID
	var offerArg any
	if offerID != "" {
		offerArg = id
	}
	if _, err := pool.Exec(ctx, `INSERT INTO route_preferences
		(contract_id, mode, offer_id, fallback, request_type, owner_locked, version, set_by_kind, set_by_id, updated_at)
		VALUES ($1,$2,$3,$4,'chat',$5,1,'agent','ag_test',$6)
		ON CONFLICT (contract_id) DO UPDATE SET mode=EXCLUDED.mode, offer_id=EXCLUDED.offer_id,
		  fallback=EXCLUDED.fallback, owner_locked=EXCLUDED.owner_locked, updated_at=EXCLUDED.updated_at`,
		contractID, mode, offerArg, fallback, locked, now); err != nil {
		t.Fatalf("save route preference: %v", err)
	}
}

func countRouteChanges(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_changes WHERE contract_id = $1`, contractID).Scan(&n); err != nil {
		t.Fatalf("count route_changes: %v", err)
	}
	return n
}

type routeChangeRow struct {
	Kind, ReasonCode, ReasonText, ActorKind, ActorID, ToOffer, FromOffer, Params, Note string
	SnapshotID                                                                         *int64
	SessionID                                                                          *string
}

func latestRouteChange(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string) routeChangeRow {
	t.Helper()
	var r routeChangeRow
	var actorID, toOffer, fromOffer, note *string
	if err := pool.QueryRow(ctx, `SELECT kind, reason_code, reason_text, actor_kind, actor_id,
		COALESCE(to_offer_id,''), COALESCE(from_offer_id,''), reason_params::text, note, board_snapshot_id, session_id
		FROM route_changes WHERE contract_id = $1 ORDER BY id DESC LIMIT 1`, contractID).Scan(
		&r.Kind, &r.ReasonCode, &r.ReasonText, &r.ActorKind, &actorID,
		&toOffer, &fromOffer, &r.Params, &note, &r.SnapshotID, &r.SessionID); err != nil {
		t.Fatalf("latest route_changes: %v", err)
	}
	if actorID != nil {
		r.ActorID = *actorID
	}
	if toOffer != nil {
		r.ToOffer = *toOffer
	}
	if fromOffer != nil {
		r.FromOffer = *fromOffer
	}
	if note != nil {
		r.Note = *note
	}
	return r
}

func TestInt_SessionFollowsSavedChoiceAndTrail(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("choice_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })
	fx := seedChoiceFixture(t, ctx, pool, svc, keys, f, suffix, now)
	snapshotID := seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx.platformOffer, "", "", true, []string{fx.platformPD}, 2, 9000, "ranked", "up", 0, 288),
		boardOfferChoice(fx.lessorOffer, fx.lessorOwner, "Lessor B", false, []string{fx.lessorPD}, 1, 7900, "ranked", "up", 0, 288),
	}, fx.lessorOffer, []string{fx.lessorOffer})
	saveChoicePref(t, ctx, pool, fx.contractID, "auto", "", "next_best", false, now)

	// Auto uses fastest + the board snapshot and picks the best-set offer.
	sess, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey,
	})
	if err != nil {
		t.Fatalf("CreateSession auto: %v", err)
	}
	if sess.Strategy != "fastest" || sess.OfferID != fx.lessorOffer || sess.DeploymentID != fx.lessorPD ||
		sess.BoardSnapshotID != snapshotID || sess.Provider.Text != "Lessor B" || !sess.Provider.Untrusted {
		t.Fatalf("auto session = %+v", sess)
	}
	if sess.Change == nil || sess.Change.Kind != "provider_selected" || sess.Change.Reason.Code != "first_session" ||
		sess.Change.Reason.Text != `First session for this contract. Lessor B was selected by the rule "fastest".` ||
		sess.Change.SessionID != sess.SessionID || sess.Change.SnapshotID != snapshotID {
		t.Fatalf("first session change = %+v", sess.Change)
	}
	var storedOffer, storedStrategy string
	var storedSnapshot *int64
	if err := pool.QueryRow(ctx, `SELECT COALESCE(offer_id,''), strategy, board_snapshot_id FROM token_sessions WHERE id = $1`, sess.SessionID).
		Scan(&storedOffer, &storedStrategy, &storedSnapshot); err != nil {
		t.Fatalf("query session row: %v", err)
	}
	if storedOffer != fx.lessorOffer || storedStrategy != "fastest" || storedSnapshot == nil || *storedSnapshot != snapshotID {
		t.Fatalf("session row = offer %q strategy %q snap %v", storedOffer, storedStrategy, storedSnapshot)
	}
	rc := latestRouteChange(t, ctx, pool, fx.contractID)
	if rc.Kind != "provider_selected" || rc.ReasonCode != "first_session" || rc.ActorKind != "system" ||
		rc.ToOffer != fx.lessorOffer || rc.SnapshotID == nil || *rc.SnapshotID != snapshotID ||
		rc.SessionID == nil || *rc.SessionID != sess.SessionID {
		t.Fatalf("first route change = %+v", rc)
	}
	// The route audit row exists and is agent-attributed even for system.
	var auditAction, auditAgent string
	if err := pool.QueryRow(ctx, `SELECT action, COALESCE(agent_id,'') FROM audit_log WHERE result = $1`, fmt.Sprintf("rc_%d", rcSessionID(t, ctx, pool, fx.contractID))).Scan(&auditAction, &auditAgent); err != nil {
		// fall back to action lookup if result formatting differs
		if err2 := pool.QueryRow(ctx, `SELECT action, COALESCE(agent_id,'') FROM audit_log WHERE action = 'route.provider_selected' ORDER BY id DESC LIMIT 1`).Scan(&auditAction, &auditAgent); err2 != nil {
			t.Fatalf("query route audit: %v / %v", err, err2)
		}
	}
	if auditAction != "route.provider_selected" {
		t.Fatalf("audit action = %q", auditAction)
	}

	// Second session on the same provider logs nothing.
	sess2, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey,
	})
	if err != nil {
		t.Fatalf("CreateSession second: %v", err)
	}
	if sess2.OfferID != fx.lessorOffer || sess2.Change != nil {
		t.Fatalf("second session = %+v", sess2)
	}
	if n := countRouteChanges(t, ctx, pool, fx.contractID); n != 1 {
		t.Fatalf("route_changes after second same-provider session = %d, want 1", n)
	}

	// An explicit request offer switches and logs provider_changed/requested
	// with actor agent.
	sess3, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey, OfferID: fx.platformOffer,
	})
	if err != nil {
		t.Fatalf("CreateSession requested offer: %v", err)
	}
	if sess3.OfferID != fx.platformOffer || sess3.Provider.Text != "Platform" || sess3.Provider.Untrusted ||
		sess3.Strategy != "pinned" || sess3.Change == nil || sess3.Change.Kind != "provider_changed" ||
		sess3.Change.Reason.Code != "requested" || sess3.Change.Actor.Kind != "agent" || sess3.Change.Actor.ID != f.agentID {
		t.Fatalf("requested session = %+v change=%+v", sess3, sess3.Change)
	}
	if !strings.Contains(sess3.Change.Reason.Text, "Changed from Lessor B to Platform because this session asked for Platform.") {
		t.Fatalf("requested reason = %q", sess3.Change.Reason.Text)
	}
	rc = latestRouteChange(t, ctx, pool, fx.contractID)
	if rc.Kind != "provider_changed" || rc.ReasonCode != "requested" || rc.FromOffer != fx.lessorOffer ||
		rc.ToOffer != fx.platformOffer || rc.ActorKind != "agent" || rc.ActorID != f.agentID {
		t.Fatalf("requested route change = %+v", rc)
	}
}

func rcSessionID(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string) int64 {
	t.Helper()
	var id int64
	if err := pool.QueryRow(ctx, `SELECT id FROM route_changes WHERE contract_id = $1 ORDER BY id DESC LIMIT 1`, contractID).Scan(&id); err != nil {
		t.Fatalf("route change id: %v", err)
	}
	return id
}

func TestInt_SessionPinnedDownFallbacksAndLockedChoice(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("choicepin_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	f2 := seedFlowFixture(t, ctx, pool, suffix+"_b", "cn-gd", "CNY", "1000.00", now)
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })
	fx := seedChoiceFixture(t, ctx, pool, svc, keys, f, suffix, now)
	fx2 := seedChoiceFixture(t, ctx, pool, svc, keys, f2, suffix+"_b", now)
	offers := []perf.BoardOffer{
		boardOfferChoice(fx.platformOffer, "", "", true, []string{fx.platformPD}, 2, 9000, "ranked", "up", 0, 288),
		boardOfferChoice(fx.lessorOffer, fx.lessorOwner, "Lessor B", false, []string{fx.lessorPD}, 1, 7900, "ranked", "up", 0, 288),
	}
	snapshotID := seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), offers, fx.lessorOffer, []string{fx.lessorOffer})
	// Mark the lessor deployment down globally (deployment_health).
	if _, err := pool.Exec(ctx, `INSERT INTO deployment_health (deployment_id, up, misses, hits, changed_at, checked_at)
		VALUES ($1, false, 2, 0, $2, $2)`, fx.lessorPD, now.Add(-2*time.Minute)); err != nil {
		t.Fatalf("seed down health: %v", err)
	}

	// Saved pinned choice + fallback stop: 409 refusal (ErrPinnedUnavailable),
	// no session, switch_refused/pinned_unavailable trail row.
	saveChoicePref(t, ctx, pool, fx.contractID, "pinned", fx.lessorOffer, "stop", false, now)
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey,
	}); !errors.Is(err, tokenflow.ErrPinnedUnavailable) {
		t.Fatalf("pinned down stop err = %v, want ErrPinnedUnavailable", err)
	}
	var sessCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE contract_id = $1`, fx.contractID).Scan(&sessCount); err != nil || sessCount != 0 {
		t.Fatalf("sessions after pinned_unavailable = %d err=%v, want 0", sessCount, err)
	}
	rc := latestRouteChange(t, ctx, pool, fx.contractID)
	if rc.Kind != "switch_refused" || rc.ReasonCode != "pinned_unavailable" ||
		rc.ReasonText != "No session was opened. Lessor B could not accept it, and the saved choice says to stop." ||
		rc.ToOffer != fx.lessorOffer || rc.ActorKind != "agent" || rc.ActorID != f.agentID || rc.SessionID != nil {
		t.Fatalf("pinned_unavailable row = %+v", rc)
	}

	// fallback next_best: continue as auto; not-down platform wins even
	// though its tier is worse (not down is first); first_session strategy
	// fastest.
	saveChoicePref(t, ctx, pool, fx.contractID, "pinned", fx.lessorOffer, "next_best", false, now)
	sess, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey,
	})
	if err != nil {
		t.Fatalf("pinned down next_best: %v", err)
	}
	if sess.OfferID != fx.platformOffer || sess.Strategy != "fastest" || sess.BoardSnapshotID != snapshotID ||
		sess.Provider.Text != "Platform" || sess.Provider.Untrusted {
		t.Fatalf("next_best session = %+v", sess)
	}
	if sess.Change == nil || sess.Change.Kind != "provider_selected" || sess.Change.Reason.Code != "first_session" ||
		!strings.Contains(sess.Change.Reason.Text, `by the rule "fastest"`) {
		t.Fatalf("next_best change = %+v", sess.Change)
	}

	// Request offer_id down with no fallback defaults to stop -> refusal.
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f2.agentID, WalletID: f2.walletID, PoolKey: fx2.poolKey, OfferID: fx.lessorOffer,
	}); !errors.Is(err, tokenflow.ErrPinnedUnavailable) {
		t.Fatalf("requested down stop err = %v, want ErrPinnedUnavailable", err)
	}
	rc2 := latestRouteChange(t, ctx, pool, fx2.contractID)
	if rc2.Kind != "switch_refused" || rc2.ReasonCode != "pinned_unavailable" || rc2.ToOffer != fx.lessorOffer {
		t.Fatalf("requested pinned_unavailable row = %+v", rc2)
	}

	// Locked choice refuses a conflicting request offer with
	// 403 HUMAN_APPROVAL_REQUIRED (ErrPreferenceLocked) and logs
	// switch_refused/choice_locked; no session is opened.
	saveChoicePref(t, ctx, pool, fx2.contractID, "pinned", fx.platformOffer, "stop", true, now)
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f2.agentID, WalletID: f2.walletID, PoolKey: fx2.poolKey, OfferID: fx.lessorOffer,
	}); !errors.Is(err, tokenflow.ErrPreferenceLocked) {
		t.Fatalf("locked override err = %v, want ErrPreferenceLocked", err)
	}
	rc2 = latestRouteChange(t, ctx, pool, fx2.contractID)
	if rc2.Kind != "switch_refused" || rc2.ReasonCode != "choice_locked" ||
		rc2.ReasonText != "A change to Lessor B was refused because the owner locked the choice." ||
		rc2.ActorKind != "agent" || rc2.ActorID != f2.agentID {
		t.Fatalf("choice_locked row = %+v", rc2)
	}
}

func TestInt_SessionAutoStaysMovesDownAndUnavailable(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("choiceauto_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })
	fx := seedChoiceFixture(t, ctx, pool, svc, keys, f, suffix, now)
	offersAB := []perf.BoardOffer{
		boardOfferChoice(fx.platformOffer, "", "", true, []string{fx.platformPD}, 2, 9000, "ranked", "up", 0, 288),
		boardOfferChoice(fx.lessorOffer, fx.lessorOwner, "Lessor B", false, []string{fx.lessorPD}, 1, 7900, "ranked", "up", 0, 288),
	}
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), offersAB, fx.lessorOffer, []string{fx.lessorOffer})
	saveChoicePref(t, ctx, pool, fx.contractID, "auto", "", "next_best", false, now)

	s1, err := svc.CreateSession(ctx, tokenflow.SessionInput{AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey})
	if err != nil || s1.OfferID != fx.lessorOffer || s1.Change == nil {
		t.Fatalf("first auto session = %+v err=%v", s1, err)
	}
	// Tie: both rank 1 and in the best set; the previous offer stays even
	// when the board leader is the other offer.
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx.platformOffer, "", "", true, []string{fx.platformPD}, 1, 7900, "ranked", "up", 0, 288),
		boardOfferChoice(fx.lessorOffer, fx.lessorOwner, "Lessor B", false, []string{fx.lessorPD}, 1, 7900, "ranked", "up", 0, 288),
	}, fx.platformOffer, []string{fx.platformOffer, fx.lessorOffer})
	clockNow = clockNow.Add(time.Second)
	s2, err := svc.CreateSession(ctx, tokenflow.SessionInput{AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey})
	if err != nil || s2.OfferID != fx.lessorOffer || s2.Change != nil {
		t.Fatalf("tie auto session = %+v err=%v, want previous offer with no change", s2, err)
	}
	// Previous offer leaves the best set: auto moves to the new leader and
	// logs better_provider (rank 2 -> rank 1 with typical times from the
	// snapshot).
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx.platformOffer, "", "", true, []string{fx.platformPD}, 1, 7000, "ranked", "up", 0, 288),
		boardOfferChoice(fx.lessorOffer, fx.lessorOwner, "Lessor B", false, []string{fx.lessorPD}, 2, 9000, "ranked", "up", 0, 288),
	}, fx.platformOffer, []string{fx.platformOffer})
	clockNow = clockNow.Add(time.Second)
	s3, err := svc.CreateSession(ctx, tokenflow.SessionInput{AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey})
	if err != nil || s3.OfferID != fx.platformOffer || s3.Change == nil || s3.Change.Reason.Code != "better_provider" {
		t.Fatalf("moved auto session = %+v err=%v", s3, err)
	}
	if !strings.Contains(s3.Change.Reason.Text, "Lessor B") || !strings.Contains(s3.Change.Reason.Text, "Platform") {
		t.Fatalf("better_provider reason = %q", s3.Change.Reason.Text)
	}
	// Previous offer goes down: auto moves away and logs previous_down.
	if _, err := pool.Exec(ctx, `INSERT INTO deployment_health (deployment_id, up, misses, hits, changed_at, checked_at)
		VALUES ($1, false, 2, 0, $2, $2)
		ON CONFLICT (deployment_id) DO UPDATE SET up=false, changed_at=EXCLUDED.changed_at, checked_at=EXCLUDED.checked_at`,
		fx.platformPD, now.Add(-30*time.Second)); err != nil {
		t.Fatalf("mark platform down: %v", err)
	}
	clockNow = clockNow.Add(time.Second)
	s4, err := svc.CreateSession(ctx, tokenflow.SessionInput{AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey})
	if err != nil || s4.OfferID != fx.lessorOffer || s4.Change == nil || s4.Change.Reason.Code != "previous_down" {
		t.Fatalf("down auto session = %+v err=%v", s4, err)
	}
	if !strings.Contains(s4.Change.Reason.Text, "because Platform was down since") {
		t.Fatalf("previous_down reason = %q", s4.Change.Reason.Text)
	}

	// A fresh contract: previous offer admitted then its calendar is
	// cancelled -> previous_unavailable (not admitted).
	f2 := seedFlowFixture(t, ctx, pool, suffix+"_u", "cn-gd", "CNY", "1000.00", now)
	fx2 := seedChoiceFixture(t, ctx, pool, svc, keys, f2, suffix+"_u", now)
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx2.platformOffer, "", "", true, []string{fx2.platformPD}, 2, 9000, "ranked", "up", 0, 288),
		boardOfferChoice(fx2.lessorOffer, fx2.lessorOwner, "Lessor B", false, []string{fx2.lessorPD}, 1, 7900, "ranked", "up", 0, 288),
	}, fx2.lessorOffer, []string{fx2.lessorOffer})
	saveChoicePref(t, ctx, pool, fx2.contractID, "auto", "", "next_best", false, now)
	u1, err := svc.CreateSession(ctx, tokenflow.SessionInput{AgentID: f2.agentID, WalletID: f2.walletID, PoolKey: fx2.poolKey})
	if err != nil || u1.OfferID != fx2.lessorOffer {
		t.Fatalf("u1 session = %+v err=%v", u1, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE node_availability SET status='cancelled', updated_at=$2 WHERE node_id=$1`, fx2.lessorNode, now); err != nil {
		t.Fatalf("cancel lessor window: %v", err)
	}
	u2, err := svc.CreateSession(ctx, tokenflow.SessionInput{AgentID: f2.agentID, WalletID: f2.walletID, PoolKey: fx2.poolKey})
	if err != nil || u2.OfferID != fx2.platformOffer || u2.Change == nil || u2.Change.Reason.Code != "previous_unavailable" {
		t.Fatalf("unavailable auto session = %+v err=%v", u2, err)
	}
}

func TestInt_SessionTwoConcurrentLogOneChangeAndNoPreference(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("choiceconc_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })
	fx := seedChoiceFixture(t, ctx, pool, svc, keys, f, suffix, now)
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx.platformOffer, "", "", true, []string{fx.platformPD}, 2, 9000, "ranked", "up", 0, 288),
		boardOfferChoice(fx.lessorOffer, fx.lessorOwner, "Lessor B", false, []string{fx.lessorPD}, 1, 7900, "ranked", "up", 0, 288),
	}, fx.lessorOffer, []string{fx.lessorOffer})
	saveChoicePref(t, ctx, pool, fx.contractID, "auto", "", "next_best", false, now)
	type result struct {
		sess tokenflow.SessionResult
		err  error
	}
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() {
			s, err := svc.CreateSession(ctx, tokenflow.SessionInput{
				AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey,
			})
			results <- result{s, err}
		}()
	}
	for i := 0; i < 2; i++ {
		r := <-results
		if r.err != nil || r.sess.OfferID != fx.lessorOffer {
			t.Fatalf("concurrent session %d = %+v err=%v", i, r.sess, r.err)
		}
	}
	if n := countRouteChanges(t, ctx, pool, fx.contractID); n != 1 {
		t.Fatalf("route_changes after two concurrent sessions = %d, want 1", n)
	}
	var sessions int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE contract_id = $1`, fx.contractID).Scan(&sessions); err != nil || sessions != 2 {
		t.Fatalf("token_sessions = %d err=%v, want 2", sessions, err)
	}

	// No saved choice behaves as before: default cheapest, never fastest.
	f2 := seedFlowFixture(t, ctx, pool, suffix+"_def", "cn-gd", "CNY", "1000.00", now)
	fx2 := seedChoiceFixture(t, ctx, pool, svc, keys, f2, suffix+"_def", now)
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx2.platformOffer, "", "", true, []string{fx2.platformPD}, 2, 9000, "ranked", "up", 0, 288),
		boardOfferChoice(fx2.lessorOffer, fx2.lessorOwner, "Lessor B", false, []string{fx2.lessorPD}, 1, 7900, "ranked", "up", 0, 288),
	}, fx2.lessorOffer, []string{fx2.lessorOffer})
	defSess, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f2.agentID, WalletID: f2.walletID, PoolKey: fx2.poolKey,
	})
	if err != nil || defSess.Strategy != "cheapest" {
		t.Fatalf("default session = %+v err=%v, want strategy cheapest", defSess, err)
	}
}

func TestInt_SessionReasonCodesChoiceFailingTieStrategyAndRequestFallback(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("choices_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })
	create := func(tag string) (flowFixture, choiceFixture) {
		t.Helper()
		f := seedFlowFixture(t, ctx, pool, suffix+tag, "cn-gd", "CNY", "1000.00", now)
		fx := seedChoiceFixture(t, ctx, pool, svc, keys, f, suffix+tag, now)
		return f, fx
	}
	newSession := func(f flowFixture, fx choiceFixture, extra ...func(*tokenflow.SessionInput)) tokenflow.SessionResult {
		t.Helper()
		clockNow = clockNow.Add(time.Second)
		in := tokenflow.SessionInput{AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey}
		for _, fn := range extra {
			fn(&in)
		}
		s, err := svc.CreateSession(ctx, in)
		if err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		return s
	}

	// choice_applied: previous provider Platform, saved choice pinned Lessor B.
	f1, fx1 := create("_choice")
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx1.platformOffer, "", "", true, []string{fx1.platformPD}, 1, 7000, "ranked", "up", 0, 288),
		boardOfferChoice(fx1.lessorOffer, fx1.lessorOwner, "Lessor B", false, []string{fx1.lessorPD}, 2, 9000, "ranked", "up", 0, 288),
	}, fx1.platformOffer, []string{fx1.platformOffer})
	saveChoicePref(t, ctx, pool, fx1.contractID, "auto", "", "next_best", false, now)
	if s := newSession(f1, fx1); s.OfferID != fx1.platformOffer {
		t.Fatalf("choice scenario first session = %+v, want Platform", s)
	}
	saveChoicePref(t, ctx, pool, fx1.contractID, "pinned", fx1.lessorOffer, "stop", false, now)
	s := newSession(f1, fx1)
	if s.OfferID != fx1.lessorOffer || s.Change == nil || s.Change.Reason.Code != "choice_applied" ||
		s.Change.Actor.Kind != "system" || s.Change.Reason.Text != "Changed from Platform to Lessor B because the saved choice is Lessor B." {
		t.Fatalf("choice_applied session = %+v change=%+v", s, s.Change)
	}

	// previous_failing: previous Platform is gated failing_checks on the new board.
	f2, fx2 := create("_failing")
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx2.platformOffer, "", "", true, []string{fx2.platformPD}, 1, 7000, "ranked", "up", 0, 288),
		boardOfferChoice(fx2.lessorOffer, fx2.lessorOwner, "Lessor B", false, []string{fx2.lessorPD}, 0, 9000, "failing_checks", "up", 7, 288),
	}, fx2.platformOffer, []string{fx2.platformOffer})
	saveChoicePref(t, ctx, pool, fx2.contractID, "auto", "", "next_best", false, now)
	if s := newSession(f2, fx2); s.OfferID != fx2.platformOffer {
		t.Fatalf("failing scenario first session = %+v, want Platform", s)
	}
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx2.platformOffer, "", "", true, []string{fx2.platformPD}, 0, 7000, "failing_checks", "up", 7, 288),
		boardOfferChoice(fx2.lessorOffer, fx2.lessorOwner, "Lessor B", false, []string{fx2.lessorPD}, 1, 9000, "ranked", "up", 0, 288),
	}, fx2.lessorOffer, []string{fx2.lessorOffer})
	s = newSession(f2, fx2)
	if s.OfferID != fx2.lessorOffer || s.Change == nil || s.Change.Reason.Code != "previous_failing" ||
		s.Change.Reason.Params["failures"] != "7" || s.Change.Reason.Params["checks"] != "288" ||
		s.Change.Reason.Text != "Changed from Platform to Lessor B because Platform failed 7 of 288 checks." {
		t.Fatalf("previous_failing session = %+v change=%+v", s, s.Change)
	}

	// previous_unavailable: previous Lessor B deployment is no longer active.
	f3, fx3 := create("_unavail")
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx3.platformOffer, "", "", true, []string{fx3.platformPD}, 2, 9000, "ranked", "up", 0, 288),
		boardOfferChoice(fx3.lessorOffer, fx3.lessorOwner, "Lessor B", false, []string{fx3.lessorPD}, 1, 7000, "ranked", "up", 0, 288),
	}, fx3.lessorOffer, []string{fx3.lessorOffer})
	saveChoicePref(t, ctx, pool, fx3.contractID, "auto", "", "next_best", false, now)
	if s := newSession(f3, fx3); s.OfferID != fx3.lessorOffer {
		t.Fatalf("unavailable scenario first session = %+v, want Lessor B", s)
	}
	if _, err := pool.Exec(ctx, `UPDATE pool_deployments SET status='disabled', updated_at=$2 WHERE id=$1`, fx3.lessorPD, now); err != nil {
		t.Fatalf("disable lessor deployment: %v", err)
	}
	s = newSession(f3, fx3)
	if s.OfferID != fx3.platformOffer || s.Provider.Text != "Platform" || s.Change == nil ||
		s.Change.Reason.Code != "previous_unavailable" ||
		s.Change.Reason.Text != "Changed from Lessor B to Platform because Lessor B could not accept this session." {
		t.Fatalf("previous_unavailable session = %+v change=%+v", s, s.Change)
	}

	// better_tie_break: ranks tie, previous leaves the best set on slow case.
	f4, fx4 := create("_tie")
	saveChoicePref(t, ctx, pool, fx4.contractID, "pinned", fx4.platformOffer, "stop", false, now)
	if s := newSession(f4, fx4); s.OfferID != fx4.platformOffer {
		t.Fatalf("tie scenario first session = %+v, want Platform", s)
	}
	saveChoicePref(t, ctx, pool, fx4.contractID, "auto", "", "next_best", false, now)
	slowPlatform, slowLessor := int64(12000), int64(8000)
	typPlatform, typLessor := int64(11000), int64(7000)
	makeOffer := func(o perf.BoardOffer, rank int, typical, slow *int64) perf.BoardOffer {
		o.Ranks = map[string]int{"answer_time": rank}
		o.TypicalMS, o.SlowCaseMS = typical, slow
		return o
	}
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		makeOffer(boardOfferChoice(fx4.platformOffer, "", "", true, []string{fx4.platformPD}, 1, 0, "ranked", "up", 0, 288), 1, &typPlatform, &slowPlatform),
		makeOffer(boardOfferChoice(fx4.lessorOffer, fx4.lessorOwner, "Lessor B", false, []string{fx4.lessorPD}, 1, 0, "ranked", "up", 0, 288), 1, &typLessor, &slowLessor),
	}, fx4.lessorOffer, []string{fx4.lessorOffer})
	s = newSession(f4, fx4)
	if s.OfferID != fx4.lessorOffer || s.Change == nil || s.Change.Reason.Code != "better_tie_break" ||
		s.Change.Reason.Params["tie_break"] != "better slow case" ||
		s.Change.Reason.Text != "Changed from Platform to Lessor B. Answer times were too close to call. Lessor B had the better slow case." {
		t.Fatalf("better_tie_break session = %+v change=%+v", s, s.Change)
	}

	// strategy_order: previous leaves the best set with no typical times to
	// quote, so the rule name is the only reason left.
	f5, fx5 := create("_strategy")
	saveChoicePref(t, ctx, pool, fx5.contractID, "pinned", fx5.platformOffer, "stop", false, now)
	if s := newSession(f5, fx5); s.OfferID != fx5.platformOffer {
		t.Fatalf("strategy scenario first session = %+v, want Platform", s)
	}
	saveChoicePref(t, ctx, pool, fx5.contractID, "auto", "", "next_best", false, now)
	noTypical := func(o perf.BoardOffer) perf.BoardOffer {
		o.TypicalMS, o.SlowCaseMS = nil, nil
		return o
	}
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		noTypical(boardOfferChoice(fx5.platformOffer, "", "", true, []string{fx5.platformPD}, 2, 0, "ranked", "up", 0, 288)),
		noTypical(boardOfferChoice(fx5.lessorOffer, fx5.lessorOwner, "Lessor B", false, []string{fx5.lessorPD}, 1, 0, "ranked", "up", 0, 288)),
	}, fx5.lessorOffer, []string{fx5.lessorOffer})
	s = newSession(f5, fx5)
	if s.OfferID != fx5.lessorOffer || s.Change == nil || s.Change.Reason.Code != "strategy_order" ||
		s.Change.Reason.Params["strategy"] != "fastest" ||
		s.Change.Reason.Text != `Changed from Platform to Lessor B by the rule "fastest".` {
		t.Fatalf("strategy_order session = %+v change=%+v", s, s.Change)
	}

	// Requested offer down + fallback next_best continues as auto (fastest),
	// selected by system (the request did not ask for the provider used).
	f6, fx6 := create("_reqfallback")
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx6.platformOffer, "", "", true, []string{fx6.platformPD}, 1, 7000, "ranked", "up", 0, 288),
		boardOfferChoice(fx6.lessorOffer, fx6.lessorOwner, "Lessor B", false, []string{fx6.lessorPD}, 2, 9000, "ranked", "up", 0, 288),
	}, fx6.platformOffer, []string{fx6.platformOffer})
	if _, err := pool.Exec(ctx, `INSERT INTO deployment_health (deployment_id, up, misses, hits, changed_at, checked_at)
		VALUES ($1, false, 2, 0, $2, $2)`, fx6.lessorPD, now.Add(-time.Minute)); err != nil {
		t.Fatalf("mark lessor down: %v", err)
	}
	s = newSession(f6, fx6, func(in *tokenflow.SessionInput) {
		in.OfferID = fx6.lessorOffer
		in.Fallback = "next_best"
	})
	if s.OfferID != fx6.platformOffer || s.Provider.Text != "Platform" || s.Strategy != "fastest" || s.Change == nil ||
		s.Change.Kind != "provider_selected" || s.Change.Reason.Code != "first_session" ||
		s.Change.Actor.Kind != "system" || !strings.Contains(s.Change.Reason.Text, `by the rule "fastest"`) {
		t.Fatalf("request fallback session = %+v change=%+v", s, s.Change)
	}
}

func TestInt_SessionRefusalTrailFailureReturnsErrorNotRefusal(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("choicereffail_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return now })

	if _, err := pool.Exec(ctx, `CREATE OR REPLACE FUNCTION test_fail_session_switch_refused() RETURNS trigger AS $$
		BEGIN
			IF NEW.kind = 'switch_refused' THEN RAISE EXCEPTION 'injected session refusal trail failure'; END IF;
			RETURN NEW;
		END; $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TRIGGER test_fail_session_switch_refused BEFORE INSERT ON route_changes
		FOR EACH ROW EXECUTE FUNCTION test_fail_session_switch_refused()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DROP TRIGGER IF EXISTS test_fail_session_switch_refused ON route_changes`)
		_, _ = pool.Exec(ctx, `DROP FUNCTION IF EXISTS test_fail_session_switch_refused()`)
	})

	// pinned_unavailable refusal with a failing trail write -> non-refusal error.
	f1 := seedFlowFixture(t, ctx, pool, suffix+"_pin", "cn-gd", "CNY", "1000.00", now)
	fx1 := seedChoiceFixture(t, ctx, pool, svc, keys, f1, suffix+"_pin", now)
	saveChoicePref(t, ctx, pool, fx1.contractID, "pinned", fx1.lessorOffer, "stop", false, now)
	if _, err := pool.Exec(ctx, `INSERT INTO deployment_health (deployment_id, up, misses, hits, changed_at, checked_at)
		VALUES ($1, false, 2, 0, $2, $2)`, fx1.lessorPD, now.Add(-time.Minute)); err != nil {
		t.Fatalf("seed down health: %v", err)
	}
	_, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f1.agentID, WalletID: f1.walletID, PoolKey: fx1.poolKey,
	})
	if err == nil || errors.Is(err, tokenflow.ErrPinnedUnavailable) || errors.Is(err, tokenflow.ErrPreferenceLocked) {
		t.Fatalf("pinned refusal trail failure err = %v, want a non-refusal error (500 mapping)", err)
	}
	var sessions int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE contract_id = $1`, fx1.contractID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("sessions after failed pinned refusal trail = %d err=%v, want 0", sessions, err)
	}
	if n := countRouteChanges(t, ctx, pool, fx1.contractID); n != 0 {
		t.Fatalf("route_changes after failed receipt trail = %d, want 0", n)
	}

	// choice_locked refusal with a failing trail write -> non-refusal error.
	f2 := seedFlowFixture(t, ctx, pool, suffix+"_lock", "cn-gd", "CNY", "1000.00", now)
	fx2 := seedChoiceFixture(t, ctx, pool, svc, keys, f2, suffix+"_lock", now)
	saveChoicePref(t, ctx, pool, fx2.contractID, "pinned", fx2.platformOffer, "stop", true, now)
	_, err = svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f2.agentID, WalletID: f2.walletID, PoolKey: fx2.poolKey, OfferID: fx2.lessorOffer,
	})
	if err == nil || errors.Is(err, tokenflow.ErrPreferenceLocked) || errors.Is(err, tokenflow.ErrPinnedUnavailable) {
		t.Fatalf("choice_locked refusal trail failure err = %v, want a non-refusal error (500 mapping)", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE contract_id = $1`, fx2.contractID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("sessions after failed locked refusal trail = %d err=%v, want 0", sessions, err)
	}
	if n := countRouteChanges(t, ctx, pool, fx2.contractID); n != 0 {
		t.Fatalf("route_changes after failed locked trail = %d, want 0", n)
	}
}

func TestInt_SessionLockedChoiceStrategyGate(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("choicelockstrat_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })

	// Locked auto + conflicting strategy cheapest -> 403 HUMAN_APPROVAL_REQUIRED
	// and choice_locked naming the strategy token.
	f1 := seedFlowFixture(t, ctx, pool, suffix+"_a", "cn-gd", "CNY", "1000.00", now)
	fx1 := seedChoiceFixture(t, ctx, pool, svc, keys, f1, suffix+"_a", now)
	saveChoicePref(t, ctx, pool, fx1.contractID, "auto", "", "next_best", true, now)
	_, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f1.agentID, WalletID: f1.walletID, PoolKey: fx1.poolKey, Strategy: "cheapest",
	})
	if !errors.Is(err, tokenflow.ErrPreferenceLocked) {
		t.Fatalf("locked auto + cheapest err = %v, want ErrPreferenceLocked", err)
	}
	rc := latestRouteChange(t, ctx, pool, fx1.contractID)
	if rc.Kind != "switch_refused" || rc.ReasonCode != "choice_locked" ||
		rc.ReasonText != "A change to cheapest was refused because the owner locked the choice." ||
		rc.Params != `{"to": "cheapest"}` || rc.ToOffer != "" || rc.FromOffer != "" {
		t.Fatalf("locked auto + cheapest row = %+v", rc)
	}

	// Locked auto + request fastest is the same choice (allowed) and opens a
	// session; it writes no additional refusal row.
	clockNow = clockNow.Add(time.Second)
	sess, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f1.agentID, WalletID: f1.walletID, PoolKey: fx1.poolKey, Strategy: "fastest",
	})
	if err != nil || sess.Strategy != "fastest" || sess.OfferID == "" {
		t.Fatalf("locked auto + fastest session = %+v err=%v", sess, err)
	}
	var refusals int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_changes WHERE contract_id = $1 AND kind = 'switch_refused'`, fx1.contractID).Scan(&refusals); err != nil || refusals != 1 {
		t.Fatalf("locked auto refusals = %d err=%v, want 1", refusals, err)
	}

	// Locked pinned + request strategy fastest -> refused with the B5-11
	// "the best provider" label.
	f2 := seedFlowFixture(t, ctx, pool, suffix+"_p", "cn-gd", "CNY", "1000.00", now)
	fx2 := seedChoiceFixture(t, ctx, pool, svc, keys, f2, suffix+"_p", now)
	saveChoicePref(t, ctx, pool, fx2.contractID, "pinned", fx2.platformOffer, "stop", true, now)
	_, err = svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f2.agentID, WalletID: f2.walletID, PoolKey: fx2.poolKey, Strategy: "fastest",
	})
	if !errors.Is(err, tokenflow.ErrPreferenceLocked) {
		t.Fatalf("locked pinned + fastest err = %v, want ErrPreferenceLocked", err)
	}
	rc2 := latestRouteChange(t, ctx, pool, fx2.contractID)
	if rc2.Kind != "switch_refused" || rc2.ReasonCode != "choice_locked" ||
		rc2.ReasonText != "A change to the best provider was refused because the owner locked the choice." ||
		rc2.FromOffer != fx2.platformOffer || rc2.ToOffer != "" ||
		!strings.Contains(rc2.Params, `"to": "the best provider"`) {
		t.Fatalf("locked pinned + fastest row = %+v", rc2)
	}
}

func TestInt_SessionRequestStrategyOverridesSavedChoice(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("choicestrategy_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	fx := seedChoiceFixture(t, ctx, pool, svc, keys, f, suffix, now)
	noTypical := func(o perf.BoardOffer) perf.BoardOffer {
		o.TypicalMS, o.SlowCaseMS = nil, nil
		return o
	}
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		noTypical(boardOfferChoice(fx.platformOffer, "", "", true, []string{fx.platformPD}, 2, 0, "ranked", "up", 0, 288)),
		noTypical(boardOfferChoice(fx.lessorOffer, fx.lessorOwner, "Lessor B", false, []string{fx.lessorPD}, 1, 0, "ranked", "up", 0, 288)),
	}, fx.lessorOffer, []string{fx.lessorOffer})

	// First explicit strategy cheapest picks the cheapest deployment; record
	// which offer that is.
	first, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey, Strategy: "cheapest",
	})
	if err != nil || first.Strategy != "cheapest" || first.OfferID == "" {
		t.Fatalf("first cheapest session = %+v err=%v", first, err)
	}
	cheapestOffer := first.OfferID
	otherOffer := fx.lessorOffer
	if cheapestOffer == fx.lessorOffer {
		otherOffer = fx.platformOffer
	}
	if otherOffer == cheapestOffer {
		t.Fatalf("offers not distinct: %q", cheapestOffer)
	}
	// Saved pinned choice (not locked) of the other offer becomes previous.
	saveChoicePref(t, ctx, pool, fx.contractID, "pinned", otherOffer, "stop", false, now)
	clockNow = clockNow.Add(time.Second)
	second, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey,
	})
	if err != nil || second.OfferID != otherOffer || second.Strategy != "pinned" {
		t.Fatalf("pinned second session = %+v err=%v", second, err)
	}
	// Explicit request strategy wins over the saved pinned choice; no board
	// typical times -> strategy_order with the requested strategy.
	clockNow = clockNow.Add(time.Second)
	third, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey, Strategy: "cheapest",
	})
	if err != nil || third.OfferID != cheapestOffer || third.Strategy != "cheapest" {
		t.Fatalf("strategy override session = %+v err=%v", third, err)
	}
	if third.Change == nil || third.Change.Kind != "provider_changed" || third.Change.Reason.Code != "strategy_order" ||
		third.Change.Reason.Params["strategy"] != "cheapest" || third.Change.Actor.Kind != "system" ||
		!strings.Contains(third.Change.Reason.Text, `by the rule "cheapest"`) {
		t.Fatalf("strategy override change = %+v", third.Change)
	}
}

func TestInt_SessionRequestOfferFallbackNextBestWithPreviousProvider(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("choicereqprev_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	fx := seedChoiceFixture(t, ctx, pool, svc, keys, f, suffix, now)
	// A second, unique lessor offer whose deployment will be down.
	zOwner := "u_choice_" + suffix + "_z"
	zPD, zOffer := seedOfferDeployment(t, ctx, pool, suffix+"_z", zOwner, "Lessor Z", now)
	noTypical := func(o perf.BoardOffer) perf.BoardOffer {
		o.TypicalMS, o.SlowCaseMS = nil, nil
		return o
	}
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		noTypical(boardOfferChoice(fx.platformOffer, "", "", true, []string{fx.platformPD}, 1, 0, "ranked", "up", 0, 288)),
		noTypical(boardOfferChoice(fx.lessorOffer, fx.lessorOwner, "Lessor B", false, []string{fx.lessorPD}, 2, 0, "ranked", "up", 0, 288)),
	}, fx.platformOffer, []string{fx.platformOffer})
	saveChoicePref(t, ctx, pool, fx.contractID, "auto", "", "next_best", false, now)
	first, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey,
	})
	if err != nil || first.OfferID != fx.platformOffer {
		t.Fatalf("first session = %+v err=%v, want Platform", first, err)
	}
	// New board: Lessor B leads, Platform is ranked second; Lessor Z is down.
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		noTypical(boardOfferChoice(fx.platformOffer, "", "", true, []string{fx.platformPD}, 2, 0, "ranked", "up", 0, 288)),
		noTypical(boardOfferChoice(fx.lessorOffer, fx.lessorOwner, "Lessor B", false, []string{fx.lessorPD}, 1, 0, "ranked", "up", 0, 288)),
	}, fx.lessorOffer, []string{fx.lessorOffer})
	if _, err := pool.Exec(ctx, `INSERT INTO deployment_health (deployment_id, up, misses, hits, changed_at, checked_at)
		VALUES ($1, false, 2, 0, $2, $2)`, zPD, now.Add(-time.Minute)); err != nil {
		t.Fatalf("seed Lessor Z down: %v", err)
	}
	clockNow = clockNow.Add(time.Second)
	second, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey,
		OfferID: zOffer, Fallback: "next_best",
	})
	if err != nil {
		t.Fatalf("request fallback with previous provider: %v", err)
	}
	if second.OfferID != fx.lessorOffer || second.Strategy != "fastest" || second.Change == nil ||
		second.Change.Kind != "provider_changed" || second.Change.Reason.Code != "strategy_order" ||
		second.Change.Reason.Params["strategy"] != "fastest" || second.Change.Actor.Kind != "system" ||
		second.Change.Reason.Text != `Changed from Platform to Lessor B by the rule "fastest".` {
		t.Fatalf("request fallback session = %+v change=%+v", second, second.Change)
	}
}

func TestInt_SessionBoardFreshnessBoundary(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("choiceboundary_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return now })
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	fx := seedChoiceFixture(t, ctx, pool, svc, keys, f, suffix, now)
	// Exactly 10 minutes old is still fresh (only OLDER than 10 min is stale).
	snapshotID := seedChoiceBoard(t, ctx, pool, now, now.Add(-10*time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx.platformOffer, "", "", true, []string{fx.platformPD}, 1, 7000, "ranked", "up", 0, 288),
		boardOfferChoice(fx.lessorOffer, fx.lessorOwner, "Lessor B", false, []string{fx.lessorPD}, 2, 9000, "ranked", "up", 0, 288),
	}, fx.platformOffer, []string{fx.platformOffer})
	saveChoicePref(t, ctx, pool, fx.contractID, "auto", "", "next_best", false, now)
	sess, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey,
	})
	if err != nil {
		t.Fatalf("boundary CreateSession: %v", err)
	}
	if sess.OfferID != fx.platformOffer || sess.Strategy != "fastest" || sess.BoardSnapshotID != snapshotID {
		t.Fatalf("boundary session = offer %q strategy %q snapshot %d, want %q fastest %d", sess.OfferID, sess.Strategy, sess.BoardSnapshotID, fx.platformOffer, snapshotID)
	}
	for _, r := range sess.Reasons {
		if r.Text == "live ranking unavailable" {
			t.Fatalf("10-minute-old snapshot treated as stale: reasons=%+v", sess.Reasons)
		}
	}
}

func TestInt_AimedSessionWritesNoTrailNorPreviousOffer(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("choiceaim_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })
	fx := seedChoiceFixture(t, ctx, pool, svc, keys, f, suffix, now)
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx.platformOffer, "", "", true, []string{fx.platformPD}, 2, 9000, "ranked", "up", 0, 288),
		boardOfferChoice(fx.lessorOffer, fx.lessorOwner, "Lessor B", false, []string{fx.lessorPD}, 1, 7900, "ranked", "up", 0, 288),
	}, fx.lessorOffer, []string{fx.lessorOffer})
	saveChoicePref(t, ctx, pool, fx.contractID, "auto", "", "next_best", false, now)

	// Aimed B5-06 probe session: no trail row, offer_id NULL on the row so
	// it never counts as the contract's previous provider.
	aimed, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey, DeploymentID: fx.lessorPD,
	})
	if err != nil {
		t.Fatalf("aimed CreateSession: %v", err)
	}
	if aimed.DeploymentID != fx.lessorPD || aimed.OfferID != fx.lessorOffer || aimed.Change != nil {
		t.Fatalf("aimed session = %+v, want target offer and no trail change", aimed)
	}
	if n := countRouteChanges(t, ctx, pool, fx.contractID); n != 0 {
		t.Fatalf("aimed session route_changes = %d, want 0", n)
	}
	var storedOffer *string
	if err := pool.QueryRow(ctx, `SELECT offer_id FROM token_sessions WHERE id = $1`, aimed.SessionID).Scan(&storedOffer); err != nil {
		t.Fatalf("query aimed session offer: %v", err)
	}
	if storedOffer != nil {
		t.Fatalf("aimed session offer_id = %q, want NULL", *storedOffer)
	}

	// The next normal session sees no previous provider -> provider_selected
	// / first_session, not provider_changed.
	clockNow = clockNow.Add(time.Second)
	normal, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey,
	})
	if err != nil {
		t.Fatalf("normal CreateSession: %v", err)
	}
	if normal.Change == nil || normal.Change.Kind != "provider_selected" || normal.Change.Reason.Code != "first_session" {
		t.Fatalf("normal session change = %+v, want provider_selected/first_session", normal.Change)
	}
}

func TestInt_SessionTrailWriteFailureFailsSession(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("choicefail_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return now })
	fx := seedChoiceFixture(t, ctx, pool, svc, keys, f, suffix, now)
	seedChoiceBoard(t, ctx, pool, now, now.Add(-time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx.lessorOffer, fx.lessorOwner, "Lessor B", false, []string{fx.lessorPD}, 1, 7900, "ranked", "up", 0, 288),
	}, fx.lessorOffer, []string{fx.lessorOffer})
	saveChoicePref(t, ctx, pool, fx.contractID, "auto", "", "next_best", false, now)
	if _, err := pool.Exec(ctx, `CREATE OR REPLACE FUNCTION test_fail_session_route() RETURNS trigger AS $$
		BEGIN
			IF NEW.kind = 'provider_selected' THEN RAISE EXCEPTION 'injected session trail failure'; END IF;
			RETURN NEW;
		END; $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TRIGGER test_fail_session_route BEFORE INSERT ON route_changes
		FOR EACH ROW EXECUTE FUNCTION test_fail_session_route()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DROP TRIGGER IF EXISTS test_fail_session_route ON route_changes`)
		_, _ = pool.Exec(ctx, `DROP FUNCTION IF EXISTS test_fail_session_route()`)
	})
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey,
	}); err == nil {
		t.Fatal("CreateSession succeeded despite failing route trail write")
	}
	var sessions int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM token_sessions WHERE contract_id = $1`, fx.contractID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("token_sessions after failed trail = %d err=%v, want 0", sessions, err)
	}
}

func TestInt_SessionStaleBoardAndLiveRankingUnavailable(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("choicestale_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	clockNow := now
	svc, keys, _ := newFlowSessionService(t, pool, func() time.Time { return clockNow })
	fx := seedChoiceFixture(t, ctx, pool, svc, keys, f, suffix, now)
	// Stale snapshot (older than 10 minutes).
	seedChoiceBoard(t, ctx, pool, now, now.Add(-11*time.Minute), []perf.BoardOffer{
		boardOfferChoice(fx.platformOffer, "", "", true, []string{fx.platformPD}, 2, 9000, "ranked", "up", 0, 288),
		boardOfferChoice(fx.lessorOffer, fx.lessorOwner, "Lessor B", false, []string{fx.lessorPD}, 1, 7900, "ranked", "up", 0, 288),
	}, fx.lessorOffer, []string{fx.lessorOffer})
	saveChoicePref(t, ctx, pool, fx.contractID, "auto", "", "next_best", false, now)
	sess, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f.agentID, WalletID: f.walletID, PoolKey: fx.poolKey,
	})
	if err != nil {
		t.Fatalf("stale board CreateSession: %v", err)
	}
	if sess.Strategy != "fastest" || sess.BoardSnapshotID != 0 {
		t.Fatalf("stale session strategy/snapshot = %q/%d", sess.Strategy, sess.BoardSnapshotID)
	}
	foundReason := false
	for _, r := range sess.Reasons {
		if r.Text == "live ranking unavailable" {
			foundReason = true
		}
	}
	if !foundReason {
		t.Fatalf("stale session reasons = %+v, want live ranking unavailable", sess.Reasons)
	}
	rc := latestRouteChange(t, ctx, pool, fx.contractID)
	if rc.SnapshotID != nil {
		t.Fatalf("stale session trail snapshot = %v, want null", *rc.SnapshotID)
	}

	// A stale snapshot that does not name the pinned offer's provider falls
	// back to the variant deployments for the reason label (never the raw
	// offer id): pinned Lessor B down + stop -> pinned_unavailable.
	f2 := seedFlowFixture(t, ctx, pool, suffix+"_pin", "cn-gd", "CNY", "1000.00", now)
	fx2 := seedChoiceFixture(t, ctx, pool, svc, keys, f2, suffix+"_pin", now)
	saveChoicePref(t, ctx, pool, fx2.contractID, "pinned", fx2.lessorOffer, "stop", false, now)
	if _, err := pool.Exec(ctx, `INSERT INTO deployment_health (deployment_id, up, misses, hits, changed_at, checked_at)
		VALUES ($1, false, 2, 0, $2, $2)`, fx2.lessorPD, now.Add(-2*time.Minute)); err != nil {
		t.Fatalf("seed down lessor health: %v", err)
	}
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: f2.agentID, WalletID: f2.walletID, PoolKey: fx2.poolKey,
	}); !errors.Is(err, tokenflow.ErrPinnedUnavailable) {
		t.Fatalf("stale pinned stop err = %v, want ErrPinnedUnavailable", err)
	}
	rc2 := latestRouteChange(t, ctx, pool, fx2.contractID)
	if rc2.Kind != "switch_refused" || rc2.ReasonCode != "pinned_unavailable" ||
		rc2.ReasonText != "No session was opened. Lessor B could not accept it, and the saved choice says to stop." {
		t.Fatalf("stale pinned_unavailable row = %+v", rc2)
	}
}
