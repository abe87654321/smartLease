package tokenflow_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/tokenflow"
)

func seedOfferDeployment(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix, ownerID, displayName string, now time.Time) (string, string) {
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
	nodeID := "nd_" + suffix
	pdID := "pd_" + suffix
	sum := sha256.Sum256([]byte("pref-node-" + suffix))
	cert := "sha256:" + hex.EncodeToString(sum[:])
	trust := "platform"
	if owner != "" {
		trust = "community"
	}
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', $2, $3, 'available', $4)`,
		nodeID, trust, cert, nullableArg(owner)); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', $3, $3)`,
		pdID, nodeID, now); err != nil {
		t.Fatalf("seed deployment: %v", err)
	}
	return pdID, perf.OfferID("cn-gd", "rc-12", owner)
}

func nullableArg(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func seedBoardSnapshotForPref(t *testing.T, ctx context.Context, pool *pgxpool.Pool, now time.Time, body string) int64 {
	t.Helper()
	var id int64
	if err := pool.QueryRow(ctx, `INSERT INTO board_snapshots
		(region_id, recipe_id, model, request_type, computed_at, window_start, settings_version, seed, body)
		VALUES ('cn-gd', 'rc-12', 'DeepSeek-V4.1-Flash', 'chat', $1::timestamptz, $1::timestamptz - interval '1 day', '2026-12-1', 1, $2::jsonb)
		RETURNING id`, now, body).Scan(&id); err != nil {
		t.Fatalf("seed board snapshot: %v", err)
	}
	return id
}

func TestInt_RoutePreferenceLifecycleAndTrail(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("pref_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	other := seedFlowFixture(t, ctx, pool, suffix+"_other", "cn-gd", "CNY", "1000.00", now)
	svc, _ := newFlowService(t, pool, func() time.Time { return now })
	created, err := svc.CreateFlow(ctx, flowCreateInput(f))
	if err != nil {
		t.Fatalf("CreateFlow: %v", err)
	}
	contractID := created.ContractID

	_, offerPlatform := seedOfferDeployment(t, ctx, pool, suffix+"_plat", "", "", now)
	_, offerLessor := seedOfferDeployment(t, ctx, pool, suffix+"_lessor", "u_lessor_"+suffix, "Lessor B", now)
	board := fmt.Sprintf(`{"offers":[
		{"offer_id":%q,"state":"ranked","ranks":{"answer_time":2}},
		{"offer_id":%q,"state":"ranked","ranks":{"answer_time":1}}]}`, offerPlatform, offerLessor)
	snapshotID := seedBoardSnapshotForPref(t, ctx, pool, now, board)

	// Default view when no row exists.
	got, err := svc.GetRoutePreference(ctx, tokenflow.GetInput{ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil || got.Mode != "default" || got.Version != 0 || got.OfferID != "" || got.OwnerLocked {
		t.Fatalf("default preference = %+v err=%v", got, err)
	}

	// Save a pinned choice (note + snapshot rank text).
	got, err = svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "pinned", OfferID: offerLessor, Fallback: "stop", RequestType: "chat",
		Note: "prefer B", ExpectedVersion: 0,
	})
	if err != nil {
		t.Fatalf("SetRoutePreference pinned: %v", err)
	}
	if got.Mode != "pinned" || got.OfferID != offerLessor || got.Fallback != "stop" ||
		got.RequestType != "chat" || got.OwnerLocked || got.Version != 1 ||
		got.SetByKind != "agent" || got.SetByID != f.agentID || !got.UpdatedAt.Equal(now) {
		t.Fatalf("saved preference = %+v", got)
	}
	var mode, offerID, fallback, reqType, setByKind, setByID string
	var locked bool
	var version int
	if err := pool.QueryRow(ctx, `SELECT mode, offer_id, fallback, request_type, owner_locked, version, set_by_kind, set_by_id
		FROM route_preferences WHERE contract_id = $1`, contractID).Scan(
		&mode, &offerID, &fallback, &reqType, &locked, &version, &setByKind, &setByID); err != nil {
		t.Fatalf("query preference: %v", err)
	}
	if mode != "pinned" || offerID != offerLessor || fallback != "stop" || reqType != "chat" ||
		locked || version != 1 || setByKind != "agent" || setByID != f.agentID {
		t.Fatalf("stored preference = %s/%s/%s/%s locked=%v v%d %s/%s", mode, offerID, fallback, reqType, locked, version, setByKind, setByID)
	}
	var changeID int64
	var kind, actorKind, actorID, toOffer, reasonCode, reasonText, paramsJSON, note, afterJSON string
	var fromOffer, beforeJSON *string
	var snapshotCol *int64
	if err := pool.QueryRow(ctx, `SELECT id, kind, actor_kind, actor_id, from_offer_id, to_offer_id, before, after,
		reason_code, reason_text, reason_params::text, note, board_snapshot_id
		FROM route_changes WHERE contract_id = $1 ORDER BY id DESC LIMIT 1`, contractID).Scan(
		&changeID, &kind, &actorKind, &actorID, &fromOffer, &toOffer, &beforeJSON, &afterJSON,
		&reasonCode, &reasonText, &paramsJSON, &note, &snapshotCol); err != nil {
		t.Fatalf("query route_changes: %v", err)
	}
	if kind != "preference_changed" || actorKind != "agent" || actorID != f.agentID ||
		fromOffer != nil || toOffer != offerLessor || beforeJSON != nil || note != "prefer B" ||
		reasonCode != "pinned_by_request" || reasonText != "Choice changed to always use Lessor B. At that time it was ranked 1 of 2." ||
		snapshotCol == nil || *snapshotCol != snapshotID {
		t.Fatalf("route_changes row = kind=%s actor=%s/%s from=%v to=%s before=%v note=%q code=%s text=%q snap=%v",
			kind, actorKind, actorID, fromOffer, toOffer, beforeJSON, note, reasonCode, reasonText, snapshotCol)
	}
	if !strings.Contains(afterJSON, `"mode": "pinned"`) || !strings.Contains(paramsJSON, `"to_rank_text": "ranked 1 of 2"`) {
		t.Fatalf("after=%s params=%s", afterJSON, paramsJSON)
	}
	var auditAction, auditResult, auditAgent string
	if err := pool.QueryRow(ctx, `SELECT action, result, agent_id FROM audit_log
		WHERE action = 'route.preference_changed' ORDER BY id DESC LIMIT 1`).Scan(&auditAction, &auditResult, &auditAgent); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if auditResult != fmt.Sprintf("rc_%d", changeID) || auditAgent != f.agentID {
		t.Fatalf("audit row = %s/%s/%s", auditAction, auditResult, auditAgent)
	}

	// Saving the same choice again changes nothing and logs nothing.
	if same, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "pinned", OfferID: offerLessor, Fallback: "stop", RequestType: "chat",
		ExpectedVersion: 1,
	}); err != nil || same.Version != 1 {
		t.Fatalf("same-choice save = %+v err=%v, want version 1 no-op", same, err)
	}
	var changeCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_changes WHERE contract_id = $1`, contractID).Scan(&changeCount); err != nil || changeCount != 1 {
		t.Fatalf("route_changes after same-choice save = %d err=%v, want 1", changeCount, err)
	}

	// Switch to auto (before/after snapshots; version 2).
	got, err = svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "auto", RequestType: "chat", ExpectedVersion: 1,
	})
	if err != nil || got.Mode != "auto" || got.Version != 2 || got.OfferID != "" {
		t.Fatalf("SetRoutePreference auto = %+v err=%v", got, err)
	}
	var before2, after2, from2, to2, code2, text2 string
	if err := pool.QueryRow(ctx, `SELECT before::text, after::text, COALESCE(from_offer_id,''), COALESCE(to_offer_id,''), reason_code, reason_text
		FROM route_changes WHERE contract_id = $1 ORDER BY id DESC LIMIT 1`, contractID).Scan(&before2, &after2, &from2, &to2, &code2, &text2); err != nil {
		t.Fatalf("query auto change: %v", err)
	}
	if !strings.Contains(before2, `"mode": "pinned"`) || !strings.Contains(after2, `"mode": "auto"`) ||
		from2 != offerLessor || to2 != "" || code2 != "auto_by_request" || text2 != "Choice changed to always use the best provider for chat." {
		t.Fatalf("auto change = before=%s after=%s from=%s to=%s code=%s text=%q", before2, after2, from2, to2, code2, text2)
	}

	// Stale expected_version -> 409-family sentinel, no new row.
	if _, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "auto", RequestType: "chat", ExpectedVersion: 1,
	}); !errors.Is(err, tokenflow.ErrPreferenceVersionConflict) {
		t.Fatalf("stale version err = %v, want ErrPreferenceVersionConflict", err)
	}
	// Unknown/other-variant offer -> ErrOfferNotForContract; 301-char note -> ErrInvalidInput.
	if _, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "pinned", OfferID: "of_not_this_variant", ExpectedVersion: 2,
	}); !errors.Is(err, tokenflow.ErrOfferNotForContract) {
		t.Fatalf("bad offer err = %v, want ErrOfferNotForContract", err)
	}
	if _, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "auto", Note: strings.Repeat("x", 301), ExpectedVersion: 2,
	}); !errors.Is(err, tokenflow.ErrInvalidInput) {
		t.Fatalf("301-char note err = %v, want ErrInvalidInput", err)
	}
	// Cross-wallet/other-agent reads and writes are no-oracle not found.
	if _, err := svc.GetRoutePreference(ctx, tokenflow.GetInput{ContractID: contractID, AgentID: other.agentID, WalletID: other.walletID}); !errors.Is(err, tokenflow.ErrContractNotFound) {
		t.Fatalf("cross-agent Get err = %v, want ErrContractNotFound", err)
	}
	if _, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: other.agentID, WalletID: other.walletID,
		Mode: "auto", ExpectedVersion: 0,
	}); !errors.Is(err, tokenflow.ErrContractNotFound) {
		t.Fatalf("cross-agent Set err = %v, want ErrContractNotFound", err)
	}
	if _, err := svc.ListRouteChanges(ctx, tokenflow.RouteChangesInput{ContractID: contractID, AgentID: other.agentID, WalletID: other.walletID}); !errors.Is(err, tokenflow.ErrContractNotFound) {
		t.Fatalf("cross-agent List err = %v, want ErrContractNotFound", err)
	}

	// Trail is newest first, resolves provider names (lessor untrusted,
	// platform server text), marks notes untrusted, and paginates.
	trail, err := svc.ListRouteChanges(ctx, tokenflow.RouteChangesInput{ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("ListRouteChanges: %v", err)
	}
	if len(trail.Changes) != 2 || trail.HasMore || trail.NextBefore != 0 {
		t.Fatalf("trail = %+v", trail)
	}
	newest := trail.Changes[0]
	if newest.Kind != "preference_changed" || newest.Reason.Code != "auto_by_request" ||
		newest.Note != "" || newest.From == nil || newest.From.OfferID != offerLessor ||
		newest.From.Provider == nil || !newest.From.Provider.Untrusted || newest.From.Provider.Text != "Lessor B" ||
		newest.Before == nil || newest.Before.Mode != "pinned" || newest.After == nil || newest.After.Mode != "auto" {
		t.Fatalf("newest trail entry = %+v", newest)
	}
	oldest := trail.Changes[1]
	if oldest.Kind != "preference_changed" || oldest.Reason.Code != "pinned_by_request" || !oldest.Reason.Untrusted ||
		oldest.Note != "prefer B" || oldest.To == nil || oldest.To.Provider == nil ||
		oldest.To.Provider.Text != "Lessor B" || !oldest.To.Provider.Untrusted ||
		oldest.SnapshotID != snapshotID {
		t.Fatalf("oldest trail entry = %+v", oldest)
	}
	page, err := svc.ListRouteChanges(ctx, tokenflow.RouteChangesInput{ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID, Limit: 1})
	if err != nil || len(page.Changes) != 1 || !page.HasMore || page.NextBefore != page.Changes[0].ID {
		t.Fatalf("page1 = %+v err=%v", page, err)
	}
	page2, err := svc.ListRouteChanges(ctx, tokenflow.RouteChangesInput{ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID, Before: page.NextBefore, Limit: 1})
	if err != nil || len(page2.Changes) != 1 || page2.HasMore || page2.Changes[0].ID == page.Changes[0].ID {
		t.Fatalf("page2 = %+v err=%v", page2, err)
	}
}

func TestInt_RoutePreferenceLockedAndFailingTrailRollsBack(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("preflock_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	svc, _ := newFlowService(t, pool, func() time.Time { return now })
	created, err := svc.CreateFlow(ctx, flowCreateInput(f))
	if err != nil {
		t.Fatal(err)
	}
	contractID := created.ContractID
	_, offerA := seedOfferDeployment(t, ctx, pool, suffix+"_a", "", "", now)
	_, offerB := seedOfferDeployment(t, ctx, pool, suffix+"_b", "u_lock_"+suffix, "Lessor B", now)
	if _, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "pinned", OfferID: offerA, ExpectedVersion: 0,
	}); err != nil {
		t.Fatalf("seed preference: %v", err)
	}
	// Simulate the owner web page locking the saved choice.
	if _, err := pool.Exec(ctx, `UPDATE route_preferences SET owner_locked = true WHERE contract_id = $1`, contractID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "pinned", OfferID: offerB, Note: "switch please", ExpectedVersion: 1,
	}); !errors.Is(err, tokenflow.ErrPreferenceLocked) {
		t.Fatalf("locked switch err = %v, want ErrPreferenceLocked", err)
	}
	var storedOffer string
	var version int
	var locked bool
	if err := pool.QueryRow(ctx, `SELECT offer_id, version, owner_locked FROM route_preferences WHERE contract_id = $1`, contractID).Scan(&storedOffer, &version, &locked); err != nil {
		t.Fatal(err)
	}
	if storedOffer != offerA || version != 1 || !locked {
		t.Fatalf("preference after refusal = %s v%d locked=%v, want unchanged", storedOffer, version, locked)
	}
	var kind, code, text, note string
	var beforeJSON *string
	var afterJSON *string
	var toOffer string
	if err := pool.QueryRow(ctx, `SELECT kind, reason_code, reason_text, note, before::text, after, COALESCE(to_offer_id,'')
		FROM route_changes WHERE contract_id = $1 AND kind = 'switch_refused' ORDER BY id DESC LIMIT 1`, contractID).Scan(
		&kind, &code, &text, &note, &beforeJSON, &afterJSON, &toOffer); err != nil {
		t.Fatalf("query switch_refused: %v", err)
	}
	if kind != "switch_refused" || code != "choice_locked" || text != "A change to Lessor B was refused because the owner locked the choice." ||
		note != "switch please" || beforeJSON == nil || !strings.Contains(*beforeJSON, offerA) || afterJSON != nil || toOffer != offerB {
		t.Fatalf("switch_refused row = kind=%s code=%s text=%q note=%q before=%v after=%v to=%s",
			kind, code, text, note, beforeJSON, afterJSON, toOffer)
	}
	var auditResult string
	if err := pool.QueryRow(ctx, `SELECT result FROM audit_log WHERE action = 'route.switch_refused' ORDER BY id DESC LIMIT 1`).Scan(&auditResult); err != nil || !strings.HasPrefix(auditResult, "rc_") {
		t.Fatalf("switch_refused audit = %q err=%v", auditResult, err)
	}
	// Locked + identical choice: with the current version it is a 200 no-op
	// (nothing changes, no trail row); with a stale version it is a 409
	// conflict with no switch_refused row (nothing was being changed).
	var trailBefore int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_changes WHERE contract_id = $1`, contractID).Scan(&trailBefore); err != nil {
		t.Fatal(err)
	}
	if same, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "pinned", OfferID: offerA, ExpectedVersion: 1,
	}); err != nil || same.Version != 1 || !same.OwnerLocked {
		t.Fatalf("locked identical choice = %+v err=%v, want 200 no-op (owner_locked still true)", same, err)
	}
	if _, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "pinned", OfferID: offerA, ExpectedVersion: 0,
	}); !errors.Is(err, tokenflow.ErrPreferenceVersionConflict) {
		t.Fatalf("locked identical choice stale version err = %v, want ErrPreferenceVersionConflict", err)
	}
	var trailAfter int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_changes WHERE contract_id = $1`, contractID).Scan(&trailAfter); err != nil {
		t.Fatal(err)
	}
	if trailAfter != trailBefore {
		t.Fatalf("locked identical/stale calls wrote trail rows: %d -> %d, want none", trailBefore, trailAfter)
	}
	// Locked auto request: refusal with the server phrase "the best provider",
	// no to_offer_id, and the choice unchanged.
	if _, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: contractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "auto", ExpectedVersion: 1,
	}); !errors.Is(err, tokenflow.ErrPreferenceLocked) {
		t.Fatalf("locked auto err = %v, want ErrPreferenceLocked", err)
	}
	var autoText string
	var autoTo *string
	if err := pool.QueryRow(ctx, `SELECT reason_text, to_offer_id FROM route_changes
		WHERE contract_id = $1 AND kind = 'switch_refused' ORDER BY id DESC LIMIT 1`, contractID).Scan(&autoText, &autoTo); err != nil {
		t.Fatalf("query auto switch_refused: %v", err)
	}
	if autoText != "A change to the best provider was refused because the owner locked the choice." || autoTo != nil {
		t.Fatalf("auto switch_refused = text=%q to=%v", autoText, autoTo)
	}

	// If writing the switch_refused row itself fails, the caller gets the
	// error (500), never the refusal sentinel (403).
	suffixLockFail := fmt.Sprintf("prefreffail_%d", time.Now().UnixNano())
	fLockFail := seedFlowFixture(t, ctx, pool, suffixLockFail, "cn-gd", "CNY", "1000.00", now)
	svcLockFail, _ := newFlowService(t, pool, func() time.Time { return now })
	createdLockFail, err := svcLockFail.CreateFlow(ctx, flowCreateInput(fLockFail))
	if err != nil {
		t.Fatal(err)
	}
	_, offerLockFail := seedOfferDeployment(t, ctx, pool, suffixLockFail+"_a", "", "", now)
	if _, err := svcLockFail.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: createdLockFail.ContractID, AgentID: fLockFail.agentID, WalletID: fLockFail.walletID,
		Mode: "pinned", OfferID: offerLockFail, ExpectedVersion: 0,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE route_preferences SET owner_locked = true WHERE contract_id = $1`, createdLockFail.ContractID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE OR REPLACE FUNCTION test_fail_switch_refused() RETURNS trigger AS $$
		BEGIN
			IF NEW.kind = 'switch_refused' THEN RAISE EXCEPTION 'injected refusal trail failure'; END IF;
			RETURN NEW;
		END; $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TRIGGER test_fail_switch_refused BEFORE INSERT ON route_changes
		FOR EACH ROW EXECUTE FUNCTION test_fail_switch_refused()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DROP TRIGGER IF EXISTS test_fail_switch_refused ON route_changes`)
		_, _ = pool.Exec(ctx, `DROP FUNCTION IF EXISTS test_fail_switch_refused()`)
	})
	if _, err := svcLockFail.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: createdLockFail.ContractID, AgentID: fLockFail.agentID, WalletID: fLockFail.walletID,
		Mode: "auto", ExpectedVersion: 1,
	}); err == nil || errors.Is(err, tokenflow.ErrPreferenceLocked) {
		t.Fatalf("failed switch_refused write err = %v, want a non-refusal error (maps to 500)", err)
	}

	// A failing trail insert rolls back the preference write (trigger raises).
	suffix2 := fmt.Sprintf("preffail_%d", time.Now().UnixNano())
	f2 := seedFlowFixture(t, ctx, pool, suffix2, "cn-gd", "CNY", "1000.00", now)
	svc2, _ := newFlowService(t, pool, func() time.Time { return now })
	created2, err := svc2.CreateFlow(ctx, flowCreateInput(f2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE OR REPLACE FUNCTION test_fail_route_changes() RETURNS trigger AS $$
		BEGIN RAISE EXCEPTION 'injected trail failure'; END; $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TRIGGER test_fail_route_changes BEFORE INSERT ON route_changes
		FOR EACH ROW EXECUTE FUNCTION test_fail_route_changes()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DROP TRIGGER IF EXISTS test_fail_route_changes ON route_changes`)
		_, _ = pool.Exec(ctx, `DROP FUNCTION IF EXISTS test_fail_route_changes()`)
	})
	if _, err := svc2.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: created2.ContractID, AgentID: f2.agentID, WalletID: f2.walletID,
		Mode: "auto", ExpectedVersion: 0,
	}); err == nil {
		t.Fatal("SetRoutePreference succeeded despite failing trail insert")
	}
	var prefRows, trailRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_preferences WHERE contract_id = $1`, created2.ContractID).Scan(&prefRows); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_changes WHERE contract_id = $1`, created2.ContractID).Scan(&trailRows); err != nil {
		t.Fatal(err)
	}
	if prefRows != 0 || trailRows != 0 {
		t.Fatalf("after failing trail insert: preferences=%d trail=%d, want 0/0 (rolled back)", prefRows, trailRows)
	}
}

func TestInt_RoutePreferencePinnedOfferStaysValidWhenLessorSuspended(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("prefsusp_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	svc, _ := newFlowService(t, pool, func() time.Time { return now })
	created, err := svc.CreateFlow(ctx, flowCreateInput(f))
	if err != nil {
		t.Fatal(err)
	}
	_, offer := seedOfferDeployment(t, ctx, pool, suffix+"_b", "u_susp_"+suffix, "Lessor B", now)
	if _, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: created.ContractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "pinned", OfferID: offer, Fallback: "next_best", ExpectedVersion: 0,
	}); err != nil {
		t.Fatalf("initial pin: %v", err)
	}
	// The lessor is suspended by reputation/administration: the offer still
	// exists for this contract's variant, so a saved-choice update (fallback)
	// must remain possible even though the offer is not currently routable.
	if _, err := pool.Exec(ctx, `UPDATE lessor_profiles SET status = 'suspended' WHERE user_id = $1`, "u_susp_"+suffix); err != nil {
		t.Fatal(err)
	}
	got, err := svc.SetRoutePreference(ctx, tokenflow.SetPreferenceInput{
		ContractID: created.ContractID, AgentID: f.agentID, WalletID: f.walletID,
		Mode: "pinned", OfferID: offer, Fallback: "stop", ExpectedVersion: 1,
	})
	if err != nil {
		t.Fatalf("re-save pinned offer after lessor suspension: %v", err)
	}
	if got.Mode != "pinned" || got.OfferID != offer || got.Fallback != "stop" || got.Version != 2 {
		t.Fatalf("re-saved preference = %+v", got)
	}
}

func TestInt_RoutePreferenceConcurrentWritersOneWinner(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("prefrace_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	svc, _ := newFlowService(t, pool, func() time.Time { return now })
	created, err := svc.CreateFlow(ctx, flowCreateInput(f))
	if err != nil {
		t.Fatal(err)
	}
	_, offer := seedOfferDeployment(t, ctx, pool, suffix+"_a", "", "", now)

	inputs := []tokenflow.SetPreferenceInput{
		{ContractID: created.ContractID, AgentID: f.agentID, WalletID: f.walletID, Mode: "auto", ExpectedVersion: 0},
		{ContractID: created.ContractID, AgentID: f.agentID, WalletID: f.walletID, Mode: "pinned", OfferID: offer, ExpectedVersion: 0},
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, in := range inputs {
		in := in
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := svc.SetRoutePreference(ctx, in)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	okCount, conflictCount := 0, 0
	for err := range results {
		switch {
		case err == nil:
			okCount++
		case errors.Is(err, tokenflow.ErrPreferenceVersionConflict):
			conflictCount++
		default:
			t.Fatalf("concurrent writer err = %v", err)
		}
	}
	if okCount != 1 || conflictCount != 1 {
		t.Fatalf("concurrent writers ok=%d conflict=%d, want 1/1", okCount, conflictCount)
	}
	var version, trail int
	if err := pool.QueryRow(ctx, `SELECT version FROM route_preferences WHERE contract_id = $1`, created.ContractID).Scan(&version); err != nil || version != 1 {
		t.Fatalf("preference version = %d err=%v, want 1", version, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM route_changes WHERE contract_id = $1`, created.ContractID).Scan(&trail); err != nil || trail != 1 {
		t.Fatalf("route_changes rows = %d err=%v, want 1", trail, err)
	}
	// Sanity: the stored preference JSON matches the saved schema shape.
	var storedMode string
	if err := pool.QueryRow(ctx, `SELECT mode FROM route_preferences WHERE contract_id = $1`, created.ContractID).Scan(&storedMode); err != nil {
		t.Fatal(err)
	}
	if storedMode != "auto" && storedMode != "pinned" {
		t.Fatalf("stored mode = %q", storedMode)
	}
	var afterRaw []byte
	if err := pool.QueryRow(ctx, `SELECT after FROM route_changes WHERE contract_id = $1`, created.ContractID).Scan(&afterRaw); err != nil {
		t.Fatal(err)
	}
	var snap map[string]any
	if err := json.Unmarshal(afterRaw, &snap); err != nil || snap["mode"] == "" || snap["owner_locked"] != false {
		t.Fatalf("after JSON = %s err=%v", afterRaw, err)
	}
}
