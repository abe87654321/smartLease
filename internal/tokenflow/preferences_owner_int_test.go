package tokenflow_test

// B5-14/C4-01 owner-side route choice/lock integration tests (run against
// TEST_DATABASE_URL or testcontainers Postgres).

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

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
