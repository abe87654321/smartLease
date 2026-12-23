package tokenflow_test

// B5-14/C4-01 owner-side route choice/lock integration tests (run against
// TEST_DATABASE_URL or testcontainers Postgres).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/tokenflow"
)

func seedSignedOwnerFlowContract(t *testing.T, ctx context.Context, svc *tokenflow.Service, f flowFixture, now time.Time) string {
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
	return res.ContractID
}

func TestInt_OwnerRouteChoiceLockAndHistory(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("ownerpref_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	other := seedFlowFixture(t, ctx, pool, suffix+"_other", "cn-gd", "CNY", "1000.00", now)
	svc, _ := newFlowService(t, pool, func() time.Time { return now })
	contractID := seedSignedOwnerFlowContract(t, ctx, svc, f, now)

	_, offerPlatform := seedOfferDeployment(t, ctx, pool, suffix+"_plat", "", "", now)
	_, offerLessor := seedOfferDeployment(t, ctx, pool, suffix+"_lessor", "u_lessor_"+suffix, "Lessor B", now)
	board := fmt.Sprintf(`{"offers":[
		{"offer_id":%q,"state":"ranked","ranks":{"answer_time":2}},
		{"offer_id":%q,"state":"ranked","ranks":{"answer_time":1}}]}`, offerPlatform, offerLessor)
	seedBoardSnapshotForPref(t, ctx, pool, now, board)

	// Contract listing / ownership scoping.
	contracts, err := svc.ListOwnerContracts(ctx, f.userID)
	if err != nil {
		t.Fatalf("ListOwnerContracts: %v", err)
	}
	found := false
	for _, c := range contracts {
		if c.ID == contractID {
			found = true
			if c.Model != "DeepSeek-V4.1-Flash" || c.RecipeID != "rc-12" || c.WalletID != f.walletID || c.RegionID != "cn-gd" {
				t.Fatalf("owner contract meta = %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("owner contract %s missing from listing: %+v", contractID, contracts)
	}
	otherContracts, err := svc.ListOwnerContracts(ctx, other.userID)
	if err != nil {
		t.Fatalf("ListOwnerContracts other: %v", err)
	}
	for _, c := range otherContracts {
		if c.ID == contractID {
			t.Fatalf("another user's contract listing leaked %s", contractID)
		}
	}
	if _, err := svc.GetOwnerContract(ctx, other.userID, contractID); !errors.Is(err, tokenflow.ErrContractNotFound) {
		t.Fatalf("cross-user GetOwnerContract err = %v, want ErrContractNotFound", err)
	}
	if _, err := svc.GetRoutePreferenceAsOwner(ctx, other.userID, contractID); !errors.Is(err, tokenflow.ErrContractNotFound) {
		t.Fatalf("cross-user GetRoutePreferenceAsOwner err = %v, want ErrContractNotFound", err)
	}

	defaultPref, err := svc.GetRoutePreferenceAsOwner(ctx, f.userID, contractID)
	if err != nil || defaultPref.Mode != "default" || defaultPref.Version != 0 {
		t.Fatalf("default owner pref = %+v err=%v", defaultPref, err)
	}
	// Lock before choosing -> conflict (409).
	if _, err := svc.SetRouteLock(ctx, tokenflow.OwnerLockInput{
		UserID: f.userID, ContractID: contractID, Locked: true, ExpectedVersion: 0,
	}); !errors.Is(err, tokenflow.ErrPreferenceNotFound) {
		t.Fatalf("lock without choice err = %v, want ErrPreferenceNotFound", err)
	}

	// Pin Lessor B as the owner: version 1, set_by user, trail actor user.
	pinned, err := svc.SetRoutePreferenceAsOwner(ctx, tokenflow.OwnerPreferenceInput{
		UserID: f.userID, ContractID: contractID, Mode: "pinned",
		OfferID: offerLessor, Fallback: "stop", RequestType: "chat", ExpectedVersion: 0,
	})
	if err != nil {
		t.Fatalf("SetRoutePreferenceAsOwner pinned: %v", err)
	}
	if pinned.Mode != "pinned" || pinned.OfferID != offerLessor || pinned.Version != 1 ||
		pinned.SetByKind != "user" || pinned.SetByID != f.userID || pinned.OwnerLocked ||
		pinned.OfferProviderText != "Lessor B" || !pinned.OfferProviderUntrusted {
		t.Fatalf("pinned owner pref = %+v", pinned)
	}
	assertOwnerTrail(t, ctx, pool, contractID, 1, "preference_changed", "pinned_by_request", f.userID)

	// Cross recipe / unknown offer refused.
	if _, err := svc.SetRoutePreferenceAsOwner(ctx, tokenflow.OwnerPreferenceInput{
		UserID: f.userID, ContractID: contractID, Mode: "pinned",
		OfferID: "of_not_a_variant_offer", RequestType: "chat", ExpectedVersion: 1,
	}); !errors.Is(err, tokenflow.ErrOfferNotForContract) {
		t.Fatalf("unknown offer err = %v, want ErrOfferNotForContract", err)
	}

	// Lock while pinned: version 2, owner_locked true, user trail row.
	locked, err := svc.SetRouteLock(ctx, tokenflow.OwnerLockInput{
		UserID: f.userID, ContractID: contractID, Locked: true, ExpectedVersion: 1,
	})
	if err != nil {
		t.Fatalf("SetRouteLock lock: %v", err)
	}
	if !locked.OwnerLocked || locked.Version != 2 || locked.SetByKind != "user" || locked.SetByID != f.userID {
		t.Fatalf("locked pref = %+v", locked)
	}
	assertOwnerTrail(t, ctx, pool, contractID, 2, "lock_changed", "locked_by_owner", f.userID)

	// The agent path is still locked out (403 at the API) and logs switch_refused.
	if _, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "pinned", OfferID: offerPlatform, RequestType: "chat", ExpectedVersion: 2,
	}); !errors.Is(err, tokenflow.ErrPreferenceLocked) {
		t.Fatalf("agent locked change err = %v, want ErrPreferenceLocked", err)
	}
	var agentRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_changes
		WHERE contract_id = $1 AND kind = 'switch_refused' AND actor_kind = 'agent'`, contractID).Scan(&agentRows); err != nil || agentRows != 1 {
		t.Fatalf("switch_refused rows = %d err=%v, want 1", agentRows, err)
	}

	// The owner can change a locked choice and the lock stays in place.
	changed, err := svc.SetRoutePreferenceAsOwner(ctx, tokenflow.OwnerPreferenceInput{
		UserID: f.userID, ContractID: contractID, Mode: "pinned",
		OfferID: offerPlatform, Fallback: "next_best", RequestType: "chat", ExpectedVersion: 2,
	})
	if err != nil {
		t.Fatalf("owner change while locked: %v", err)
	}
	if !changed.OwnerLocked || changed.OfferID != offerPlatform || changed.Version != 3 {
		t.Fatalf("changed locked pref = %+v", changed)
	}
	assertOwnerTrail(t, ctx, pool, contractID, 4, "preference_changed", "pinned_by_request", f.userID)

	// Unlock: version 4, user trail row; an unchanged unlock is a no-op.
	unlocked, err := svc.SetRouteLock(ctx, tokenflow.OwnerLockInput{
		UserID: f.userID, ContractID: contractID, Locked: false, ExpectedVersion: 3,
	})
	if err != nil {
		t.Fatalf("SetRouteLock unlock: %v", err)
	}
	if unlocked.OwnerLocked || unlocked.Version != 4 {
		t.Fatalf("unlocked pref = %+v", unlocked)
	}
	var trailCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_changes WHERE contract_id = $1`, contractID).Scan(&trailCount); err != nil || trailCount != 5 {
		t.Fatalf("trail row count after unlock = %d err=%v, want 5", trailCount, err)
	}
	if _, err := svc.SetRouteLock(ctx, tokenflow.OwnerLockInput{
		UserID: f.userID, ContractID: contractID, Locked: false, ExpectedVersion: 4,
	}); err != nil {
		t.Fatalf("no-op unlock: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_changes WHERE contract_id = $1`, contractID).Scan(&trailCount); err != nil || trailCount != 5 {
		t.Fatalf("no-op unlock wrote a trail row: count=%d err=%v", trailCount, err)
	}
	// Stale version -> conflict.
	if _, err := svc.SetRouteLock(ctx, tokenflow.OwnerLockInput{
		UserID: f.userID, ContractID: contractID, Locked: true, ExpectedVersion: 3,
	}); !errors.Is(err, tokenflow.ErrPreferenceVersionConflict) {
		t.Fatalf("stale lock version err = %v, want ErrPreferenceVersionConflict", err)
	}

	// Always use the best as owner: version 5, user trail row.
	best, err := svc.SetRoutePreferenceAsOwner(ctx, tokenflow.OwnerPreferenceInput{
		UserID: f.userID, ContractID: contractID, Mode: "auto",
		Fallback: "next_best", RequestType: "chat", ExpectedVersion: 4,
	})
	if err != nil {
		t.Fatalf("owner auto: %v", err)
	}
	if best.Mode != "auto" || best.OfferID != "" || best.Version != 5 || best.OwnerLocked {
		t.Fatalf("auto pref = %+v", best)
	}
	assertOwnerTrail(t, ctx, pool, contractID, 6, "preference_changed", "auto_by_request", f.userID)

	// Owner history newest first, scoped and with the actor kind.
	hist, err := svc.GetOwnerRouteChanges(ctx, tokenflow.OwnerRouteChangesInput{
		UserID: f.userID, ContractID: contractID,
	})
	if err != nil {
		t.Fatalf("GetOwnerRouteChanges: %v", err)
	}
	if len(hist.Changes) == 0 || hist.Changes[0].Kind != "preference_changed" || hist.Changes[0].Actor.Kind != "user" {
		t.Fatalf("owner history head = %+v", hist.Changes)
	}
	if _, err := svc.GetOwnerRouteChanges(ctx, tokenflow.OwnerRouteChangesInput{
		UserID: other.userID, ContractID: contractID,
	}); !errors.Is(err, tokenflow.ErrContractNotFound) {
		t.Fatalf("cross-user history err = %v, want ErrContractNotFound", err)
	}
}

func TestInt_OwnerRouteChoiceScopingOffersAndStaleVersion(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("ownerpref2_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	other := seedFlowFixture(t, ctx, pool, suffix+"_other", "cn-gd", "CNY", "1000.00", now)
	svc, _ := newFlowService(t, pool, func() time.Time { return now })
	contractID := seedSignedOwnerFlowContract(t, ctx, svc, f, now)

	_, offerPlatform := seedOfferDeployment(t, ctx, pool, suffix+"_plat", "", "", now)
	_, offerLessor := seedOfferDeployment(t, ctx, pool, suffix+"_lessor", "u_lessor_"+suffix, "Lessor B", now)
	// A real deployment for a different recipe: its offer must be refused for
	// this contract's rc-12 workload.
	otherNodeID := "nd_other_recipe_" + suffix
	sum := sha256.Sum256([]byte("other-node-" + suffix))
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', $2, 'available', $3)`,
		otherNodeID, "sha256:"+hex.EncodeToString(sum[:]), "u_lessor_"+suffix); err != nil {
		t.Fatalf("seed other-recipe node: %v", err)
	}
	otherPD := "pd_other_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'rc-other', 'Another-Model', 'active', $3, $3)`,
		otherPD, otherNodeID, now); err != nil {
		t.Fatalf("seed other-recipe deployment: %v", err)
	}
	otherRecipeOffer := perf.OfferID("cn-gd", "rc-other", "u_lessor_"+suffix)

	// Another user's contract is ErrContractNotFound on every owner method.
	if _, err := svc.SetRoutePreferenceAsOwner(ctx, tokenflow.OwnerPreferenceInput{
		UserID: other.userID, ContractID: contractID, Mode: "auto", ExpectedVersion: 0,
	}); !errors.Is(err, tokenflow.ErrContractNotFound) {
		t.Fatalf("cross-user SetRoutePreferenceAsOwner err = %v, want ErrContractNotFound", err)
	}
	if _, err := svc.SetRouteLock(ctx, tokenflow.OwnerLockInput{
		UserID: other.userID, ContractID: contractID, Locked: true, ExpectedVersion: 1,
	}); !errors.Is(err, tokenflow.ErrContractNotFound) {
		t.Fatalf("cross-user SetRouteLock err = %v, want ErrContractNotFound", err)
	}
	if _, err := svc.ListOwnerRouteOffers(ctx, other.userID, contractID); !errors.Is(err, tokenflow.ErrContractNotFound) {
		t.Fatalf("cross-user ListOwnerRouteOffers err = %v, want ErrContractNotFound", err)
	}

	offers, err := svc.ListOwnerRouteOffers(ctx, f.userID, contractID)
	if err != nil {
		t.Fatalf("ListOwnerRouteOffers: %v", err)
	}
	if len(offers) < 2 || offers[0].OfferID != offerPlatform || offers[0].Name != "Harbor Compute" || offers[0].Untrusted {
		t.Fatalf("offers = %+v, want platform first as Harbor Compute", offers)
	}
	foundLessor := false
	for _, o := range offers {
		if o.OfferID == offerLessor {
			foundLessor = true
			if o.Name != "Lessor B" || !o.Untrusted {
				t.Fatalf("lessor offer = %+v, want untrusted Lessor B", o)
			}
		}
	}
	if !foundLessor {
		t.Fatalf("lessor offer missing: %+v", offers)
	}

	// Offer of another recipe refused.
	if _, err := svc.SetRoutePreferenceAsOwner(ctx, tokenflow.OwnerPreferenceInput{
		UserID: f.userID, ContractID: contractID, Mode: "pinned",
		OfferID: otherRecipeOffer, Fallback: "next_best", RequestType: "chat", ExpectedVersion: 0,
	}); !errors.Is(err, tokenflow.ErrOfferNotForContract) {
		t.Fatalf("other-recipe offer err = %v, want ErrOfferNotForContract", err)
	}

	// Find the exact platform offer id from the list above.
	if _, err := svc.SetRoutePreferenceAsOwner(ctx, tokenflow.OwnerPreferenceInput{
		UserID: f.userID, ContractID: contractID, Mode: "pinned",
		OfferID: offerPlatform, Fallback: "next_best", RequestType: "chat", ExpectedVersion: 0,
	}); err != nil {
		t.Fatalf("owner pinned platform: %v", err)
	}
	assertOwnerTrail(t, ctx, pool, contractID, 1, "preference_changed", "pinned_by_request", f.userID)

	// Stale version is still a conflict for owner choices (409).
	if _, err := svc.SetRoutePreferenceAsOwner(ctx, tokenflow.OwnerPreferenceInput{
		UserID: f.userID, ContractID: contractID, Mode: "auto",
		Fallback: "next_best", RequestType: "chat", ExpectedVersion: 0,
	}); !errors.Is(err, tokenflow.ErrPreferenceVersionConflict) {
		t.Fatalf("stale owner version err = %v, want ErrPreferenceVersionConflict", err)
	}

	// Agent cannot unlock: the lock query is not part of the agent write path,
	// and a locked choice still refuses the agent with ErrPreferenceLocked.
	if _, err := svc.SetRouteLock(ctx, tokenflow.OwnerLockInput{
		UserID: f.userID, ContractID: contractID, Locked: true, ExpectedVersion: 1,
	}); err != nil {
		t.Fatalf("owner lock: %v", err)
	}
	if _, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "auto", ExpectedVersion: 2,
	}); !errors.Is(err, tokenflow.ErrPreferenceLocked) {
		t.Fatalf("agent locked change err = %v, want ErrPreferenceLocked", err)
	}
}

func TestInt_OwnerRouteChoiceAuditFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("owneraudit_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	svc, _ := newFlowService(t, pool, func() time.Time { return now })
	contractID := seedSignedOwnerFlowContract(t, ctx, svc, f, now)
	_, offerPlatform := seedOfferDeployment(t, ctx, pool, suffix+"_plat", "", "", now)

	if _, err := pool.Exec(ctx, `CREATE OR REPLACE FUNCTION test_fail_owner_route_audit() RETURNS trigger AS $$
		BEGIN
			IF NEW.action = 'route.preference_changed' THEN
				RAISE EXCEPTION 'injected audit failure';
			END IF;
			RETURN NEW;
		END; $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TRIGGER test_fail_owner_route_audit BEFORE INSERT ON audit_log
		FOR EACH ROW EXECUTE FUNCTION test_fail_owner_route_audit()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS test_fail_owner_route_audit ON audit_log`)
		_, _ = pool.Exec(context.Background(), `DROP FUNCTION IF EXISTS test_fail_owner_route_audit()`)
	})
	if _, err := svc.SetRoutePreferenceAsOwner(ctx, tokenflow.OwnerPreferenceInput{
		UserID: f.userID, ContractID: contractID, Mode: "pinned",
		OfferID: offerPlatform, Fallback: "next_best", RequestType: "chat", ExpectedVersion: 0,
	}); err == nil {
		t.Fatal("owner choice succeeded despite injected audit failure")
	}
	var prefRows, trailRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_preferences WHERE contract_id = $1`, contractID).Scan(&prefRows); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_changes WHERE contract_id = $1`, contractID).Scan(&trailRows); err != nil {
		t.Fatal(err)
	}
	if prefRows != 0 || trailRows != 0 {
		t.Fatalf("failed owner choice left preference=%d trail=%d, want 0/0 (atomic rollback)", prefRows, trailRows)
	}
}

func TestInt_OwnerAndAgentConcurrentWriteOneWinner(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("ownerrace_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	svc, _ := newFlowService(t, pool, func() time.Time { return now })
	contractID := seedSignedOwnerFlowContract(t, ctx, svc, f, now)
	_, offerPlatform := seedOfferDeployment(t, ctx, pool, suffix+"_plat", "", "", now)
	_, offerLessor := seedOfferDeployment(t, ctx, pool, suffix+"_lessor", "u_lessor_"+suffix, "Lessor B", now)

	start := make(chan struct{})
	agentCh := make(chan error, 1)
	ownerCh := make(chan error, 1)
	go func() {
		<-start
		_, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
			ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
			Mode: "pinned", OfferID: offerPlatform, Fallback: "next_best",
			RequestType: "chat", ExpectedVersion: 0,
		})
		agentCh <- err
	}()
	go func() {
		<-start
		_, err := svc.SetRoutePreferenceAsOwner(ctx, tokenflow.OwnerPreferenceInput{
			UserID: f.userID, ContractID: contractID, Mode: "pinned",
			OfferID: offerLessor, Fallback: "next_best", RequestType: "chat", ExpectedVersion: 0,
		})
		ownerCh <- err
	}()
	close(start)
	agentErr, ownerErr := <-agentCh, <-ownerCh
	okCount, conflictCount := 0, 0
	for _, err := range []error{agentErr, ownerErr} {
		switch {
		case err == nil:
			okCount++
		case errors.Is(err, tokenflow.ErrPreferenceVersionConflict):
			conflictCount++
		default:
			t.Errorf("concurrent write unexpected error: %v", err)
		}
	}
	if okCount != 1 || conflictCount != 1 {
		t.Fatalf("cross-actor race ok=%d conflict=%d (agent=%v owner=%v), want 1/1", okCount, conflictCount, agentErr, ownerErr)
	}
	var version, trailRows int
	if err := pool.QueryRow(ctx, `SELECT version FROM route_preferences WHERE contract_id = $1`, contractID).Scan(&version); err != nil {
		t.Fatalf("preference version: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_changes WHERE contract_id = $1`, contractID).Scan(&trailRows); err != nil {
		t.Fatalf("trail count: %v", err)
	}
	if version != 1 || trailRows != 1 {
		t.Fatalf("after race version=%d trail=%d, want 1/1", version, trailRows)
	}
}

func assertOwnerTrail(t *testing.T, ctx context.Context, pool *pgxpool.Pool, contractID string, want int, kind, code, userID string) {
	t.Helper()
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_changes WHERE contract_id = $1`, contractID).Scan(&rows); err != nil {
		t.Fatalf("count route_changes: %v", err)
	}
	if rows != want {
		t.Fatalf("route_changes rows = %d, want %d", rows, want)
	}
	var id int64
	var gotKind, actorKind, actorID, gotCode, reasonText, auditAction, auditResult, auditUser string
	if err := pool.QueryRow(ctx, `SELECT id, kind, actor_kind, actor_id, reason_code, reason_text
		FROM route_changes WHERE contract_id = $1 ORDER BY id DESC LIMIT 1`, contractID).
		Scan(&id, &gotKind, &actorKind, &actorID, &gotCode, &reasonText); err != nil {
		t.Fatalf("query latest route_changes: %v", err)
	}
	if gotKind != kind || gotCode != code || actorKind != "user" || actorID != userID {
		t.Fatalf("latest route_changes = kind=%s code=%s actor=%s/%s, want %s/%s user/%s", gotKind, gotCode, actorKind, actorID, kind, code, userID)
	}
	if reasonText == "" {
		t.Fatal("reason_text is empty")
	}
	if err := pool.QueryRow(ctx, `SELECT action, result, COALESCE(user_id, '') FROM audit_log
		WHERE action = $1 ORDER BY id DESC LIMIT 1`, "route."+kind).Scan(&auditAction, &auditResult, &auditUser); err != nil {
		t.Fatalf("query audit_log: %v", err)
	}
	if auditAction != "route."+kind || auditResult != fmt.Sprintf("rc_%d", id) || auditUser != userID {
		t.Fatalf("audit row = %s/%s/%s, want route.%s rc_%d %s", auditAction, auditResult, auditUser, kind, id, userID)
	}
}
