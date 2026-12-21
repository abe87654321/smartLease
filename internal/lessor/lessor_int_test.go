package lessor_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
)

// lessorTestCatalog adapts *pricing.Catalog to lessor.Catalog (mirrors the
// cmd/api composition-root adapter — internal/lessor must not import
// internal/pricing, so the int test carries its own copy).
type lessorTestCatalog struct {
	cat *pricing.Catalog
}

func (c lessorTestCatalog) RunnableRecipes(regionID string, nodeClasses []string) ([]lessor.RecipeRef, error) {
	recipes, err := c.cat.Recipes(regionID)
	if err != nil {
		return nil, err
	}
	classSet := make(map[string]struct{}, len(nodeClasses))
	for _, nc := range nodeClasses {
		classSet[nc] = struct{}{}
	}
	benchByPair := make(map[string]struct{})
	for _, b := range c.cat.Benchmarks() {
		benchByPair[b.NodeClass+"\x00"+b.RecipeID] = struct{}{}
	}
	out := make([]lessor.RecipeRef, 0, len(recipes))
	for _, r := range recipes {
		runnable := false
		for _, nc := range nodeClasses {
			if _, ok := benchByPair[nc+"\x00"+r.RecipeID]; ok {
				runnable = true
				break
			}
		}
		if !runnable {
			continue
		}
		mem, _ := r.MemRequiredGB.Float64()
		out = append(out, lessor.RecipeRef{
			RecipeID:      r.RecipeID,
			Model:         r.Model,
			Quant:         r.Quant,
			Engine:        r.Engine,
			EngineImage:   r.EngineImage,
			EngineVersion: r.EngineVersion,
			CtxIn:         r.CtxIn,
			CtxOut:        r.CtxOut,
			MemRequiredGB: mem,
		})
	}
	return out, nil
}

func (c lessorTestCatalog) ListRate(regionID, nodeClass string) (money.Amount, time.Time, error) {
	lr, err := c.cat.ListRate(regionID, nodeClass)
	if err != nil {
		return money.Amount{}, time.Time{}, err
	}
	return lr.RatePerDay, lr.ValidFrom, nil
}

func (c lessorTestCatalog) TOUScheduleRef(regionID string, at time.Time) (string, bool) {
	s, err := c.cat.TOUSchedule(regionID, at)
	if err != nil {
		return "", false
	}
	return s.ID, true
}

func (c lessorTestCatalog) OffersClass(regionID, nodeClass string) bool {
	machines, err := c.cat.Machines(regionID)
	if err != nil {
		return false
	}
	for _, m := range machines {
		if m.NodeClass == nodeClass {
			return true
		}
	}
	return false
}

func openLessorTestPool(t *testing.T) *pgxpool.Pool {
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
	dbh, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer dbh.Close()
	if err := dbh.PingContext(ctx); err != nil {
		t.Fatalf("ping postgres: %v", err)
	}
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose.SetDialect: %v", err)
	}
	if err := goose.UpContext(ctx, dbh, filepath.Join("..", "..", "db", "migrations")); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

type lessorFixture struct {
	userID     string
	walletID   string
	agentID    string
	otherUser  string
	otherAgent string
}

func seedLessorFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix string, now time.Time) lessorFixture {
	t.Helper()
	for _, r := range []struct{ id, currency, tz, jur string }{
		{"cn-gd", "CNY", "Asia/Shanghai", "CN"},
		{"us-east", "USD", "America/New_York", "US"},
	} {
		if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
			VALUES ($1, $2, $3, $4, true) ON CONFLICT DO NOTHING`, r.id, r.currency, r.tz, r.jur); err != nil {
			t.Fatalf("seed region %s: %v", r.id, err)
		}
	}
	f := lessorFixture{
		userID:     "u_" + suffix,
		walletID:   "w_" + suffix,
		agentID:    "ag_" + suffix,
		otherUser:  "u_other_" + suffix,
		otherAgent: "ag_other_" + suffix,
	}
	seedActor := func(userID, walletID, agentID string) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
			t.Fatalf("seed user %s: %v", userID, err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
			VALUES ($1, $2, 'cn-gd', 'CNY', 1000, 0)`, walletID, userID); err != nil {
			t.Fatalf("seed wallet %s: %v", walletID, err)
		}
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
			VALUES ($1, $2, $3, $4, $5, 'active', $6)`,
			agentID, walletID, "lessor test agent", []byte(pub), auth.KeyFingerprint(pub), now); err != nil {
			t.Fatalf("seed agent %s: %v", agentID, err)
		}
	}
	seedActor(f.userID, f.walletID, f.agentID)
	seedActor(f.otherUser, "w_other_"+suffix, f.otherAgent)

	seedNode := func(id, regionID, nodeClass, status string, ownerID *string) {
		t.Helper()
		var owner any
		if ownerID != nil {
			owner = *ownerID
		}
		if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
			VALUES ($1, $2, $3, 'same_city', 'platform', 'cert-fp-'+$1, $4, $5)`,
			id, regionID, nodeClass, status, owner); err != nil {
			t.Fatalf("seed node %s: %v", id, err)
		}
	}
	seedNode("nd_claim_"+suffix, "cn-gd", "dgx-spark-128g", "available", nil)
	seedNode("nd_owned_"+suffix, "cn-gd", "dgx-spark-128g", "available", &f.otherUser)
	seedNode("nd_disabled_"+suffix, "cn-gd", "dgx-spark-128g", "disabled", nil)
	seedNode("nd_retiring_"+suffix, "cn-gd", "dgx-spark-128g", "available", nil)
	if _, err := pool.Exec(ctx, `INSERT INTO node_retirements (node_id, announced_at, effective_at, status, created_at, updated_at)
		VALUES ($1, $2, $3, 'notice', $2, $2)`, "nd_retiring_"+suffix, now, now.Add(30*24*time.Hour)); err != nil {
		t.Fatalf("seed retirement: %v", err)
	}
	seedNode("nd_other_region_"+suffix, "us-east", "dgx-spark-128g", "available", nil)
	seedNode("nd_unoffered_"+suffix, "cn-gd", "l40s-48g", "available", nil)
	// F4: contract nodes must never be claimable (trust must not flip under
	// an active contract). nd_leased holds an active lease and nd_pooled a
	// live pool deployment; both are 'active' in the node state machine.
	seedNode("nd_leased_"+suffix, "cn-gd", "dgx-spark-128g", "active", nil)
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, node_id, state, period_start, period_end)
		VALUES ($1, $2, $3, 'cn-gd', $4, 'active', $5, $6)`,
		"ls_leased_"+suffix, f.walletID, f.agentID, "nd_leased_"+suffix, now, now.Add(30*24*time.Hour)); err != nil {
		t.Fatalf("seed lease: %v", err)
	}
	seedNode("nd_pooled_"+suffix, "cn-gd", "dgx-spark-128g", "active", nil)
	if _, err := pool.Exec(ctx, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'r_pooled', 'm_pooled', 'active', $3, $3)`,
		"pd_pooled_"+suffix, "nd_pooled_"+suffix, now); err != nil {
		t.Fatalf("seed pool deployment: %v", err)
	}
	return f
}

// onboard runs the full onboarding ceremony for the fixture's agent and
// returns the application id (== confirmation id).
func onboard(t *testing.T, ctx context.Context, pool *pgxpool.Pool, svc *lessor.Service, f lessorFixture, now time.Time, displayName, summary string) string {
	t.Helper()
	res, err := svc.Apply(ctx, f.agentID, displayName, summary)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`,
		res.ApplicationID, now); err != nil {
		t.Fatalf("simulate passkey approval: %v", err)
	}
	token := "qht_lessor_int_" + f.agentID
	tokenHash := sha256.Sum256([]byte(token))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, tokenHash[:], res.ApplicationID, f.userID, now.Add(15*time.Minute)); err != nil {
		t.Fatalf("seed human token: %v", err)
	}
	if _, err := svc.ApproveOnboarding(ctx, res.ApplicationID, f.agentID, token); err != nil {
		t.Fatalf("ApproveOnboarding: %v", err)
	}
	return res.ApplicationID
}

// TestInt_LessorOnboardingApplyApproveFlow pins the human-approved onboarding
// transaction end to end: Apply creates a pending profile + confirmation
// (no role), the human_token-bound approval grants the role and activates the
// profile in one tx, and the confirmation is consumed exactly once.
func TestInt_LessorOnboardingApplyApproveFlow(t *testing.T) {
	ctx := context.Background()
	pool := openLessorTestPool(t)
	suffix := fmt.Sprintf("onb_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 2, 0, 0, 0, time.UTC)
	f := seedLessorFixture(t, ctx, pool, suffix, now)
	clockNow := now
	svc, err := lessor.NewService(db.NewStore(pool), lessor.Config{
		Now:        func() time.Time { return clockNow },
		AppBaseURL: "https://app.ql.example",
		Catalog:    lessorTestCatalog{cat: pricing.DefaultCatalog()},
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := svc.Apply(ctx, f.agentID, "  GPU farm  ", "  4x RTX  ")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !strings.HasPrefix(res.ApplicationID, "lo_") || res.ConfirmationID != res.ApplicationID ||
		res.VerificationURI != "https://app.ql.example/confirm/"+res.ApplicationID ||
		!res.ExpiresAt.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("apply result = %+v", res)
	}

	// The confirmation row: server-built subject, pinned hash, pending.
	var confKind, confStatus, subjectText string
	var confAgent string
	var subjectHash []byte
	if err := pool.QueryRow(ctx, `SELECT agent_id, kind, status, subject::text, subject_hash FROM confirmations WHERE id = $1`,
		res.ApplicationID).Scan(&confAgent, &confKind, &confStatus, &subjectText, &subjectHash); err != nil {
		t.Fatalf("query confirmation: %v", err)
	}
	if confAgent != f.agentID || confKind != "lessor_onboarding" || confStatus != "pending" {
		t.Fatalf("confirmation = agent %s kind %s status %s", confAgent, confKind, confStatus)
	}
	var subject struct {
		Action           string `json:"action"`
		ApplicationID    string `json:"application_id"`
		AgentID          string `json:"agent_id"`
		UserID           string `json:"user_id"`
		Region           string `json:"region"`
		VerificationPath string `json:"verification_path"`
	}
	if err := json.Unmarshal([]byte(subjectText), &subject); err != nil {
		t.Fatalf("decode subject: %v (%s)", err, subjectText)
	}
	if subject.Action != "lessor_onboarding" || subject.ApplicationID != res.ApplicationID ||
		subject.AgentID != f.agentID || subject.UserID != f.userID || subject.Region != "cn-gd" ||
		subject.VerificationPath != "/confirm/"+res.ApplicationID {
		t.Fatalf("subject = %+v", subject)
	}
	// Re-canonicalise the jsonb text output: JCS is idempotent, so the hash
	// of the canonical form must equal the stored subject_hash.
	canonicalSubject, err := canonjson.Canonicalize([]byte(subjectText))
	if err != nil {
		t.Fatalf("canonicalize subject: %v", err)
	}
	wantHash := sha256.Sum256(canonicalSubject)
	if string(subjectHash) != string(wantHash[:]) {
		t.Fatal("confirmation subject_hash mismatch")
	}

	// Pending profile row, trimmed fields; NO role grant yet (hard rule 3).
	var profStatus, profName, profSummary string
	if err := pool.QueryRow(ctx, `SELECT status, display_name, coalesce(hardware_summary, '') FROM lessor_profiles WHERE user_id = $1`,
		f.userID).Scan(&profStatus, &profName, &profSummary); err != nil {
		t.Fatalf("query profile: %v", err)
	}
	if profStatus != "pending" || profName != "GPU farm" || profSummary != "4x RTX" {
		t.Fatalf("profile = %s %q %q", profStatus, profName, profSummary)
	}
	var roleCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM user_roles WHERE user_id = $1 AND role = 'lessor'`, f.userID).Scan(&roleCount); err != nil || roleCount != 0 {
		t.Fatalf("lessor role after Apply = %d err=%v, want 0", roleCount, err)
	}
	var proposedEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND agent_id = $2 AND type = 'lessor.proposed'`,
		f.walletID, f.agentID).Scan(&proposedEvents); err != nil || proposedEvents != 1 {
		t.Fatalf("lessor.proposed events = %d err=%v, want 1", proposedEvents, err)
	}

	// A second Apply by the same user is rejected.
	if _, err := svc.Apply(ctx, f.agentID, "again", ""); !errors.Is(err, lessor.ErrAlreadyLessor) {
		t.Fatalf("second Apply err = %v, want ErrAlreadyLessor", err)
	}

	// Agent credentials alone cannot approve: the passkey ceremony has not
	// happened, so even a valid human token cannot exist yet.
	if _, err := svc.ApproveOnboarding(ctx, res.ApplicationID, f.agentID, "qht_anything"); !errors.Is(err, lessor.ErrHumanApprovalRequired) {
		t.Fatalf("approve before ceremony err = %v, want ErrHumanApprovalRequired", err)
	}

	// Simulate the /confirm passkey ceremony (approval + human token mint).
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`,
		res.ApplicationID, now); err != nil {
		t.Fatal(err)
	}
	// A token for the WRONG user cannot approve (bound to the wallet owner).
	wrongUserHash := sha256.Sum256([]byte("qht_wrong_user"))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, wrongUserHash[:], res.ApplicationID, f.otherUser, now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveOnboarding(ctx, res.ApplicationID, f.agentID, "qht_wrong_user"); !errors.Is(err, lessor.ErrHumanTokenInvalid) {
		t.Fatalf("wrong-user token err = %v, want ErrHumanTokenInvalid", err)
	}
	// An unknown token cannot approve either.
	if _, err := svc.ApproveOnboarding(ctx, res.ApplicationID, f.agentID, "qht_unknown"); !errors.Is(err, lessor.ErrHumanTokenInvalid) {
		t.Fatalf("unknown token err = %v, want ErrHumanTokenInvalid", err)
	}

	// The wallet owner's token approves: role grant + activation in one tx.
	token := "qht_onb_" + suffix
	tokenHash := sha256.Sum256([]byte(token))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, tokenHash[:], res.ApplicationID, f.userID, now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	profile, err := svc.ApproveOnboarding(ctx, res.ApplicationID, f.agentID, token)
	if err != nil {
		t.Fatalf("ApproveOnboarding: %v", err)
	}
	if profile.UserID != f.userID || profile.Status != lessor.ProfileActive || profile.DisplayName != "GPU farm" {
		t.Fatalf("approved profile = %+v", profile)
	}

	var grantedBy sql.NullString
	if err := pool.QueryRow(ctx, `SELECT granted_by FROM user_roles WHERE user_id = $1 AND role = 'lessor'`, f.userID).Scan(&grantedBy); err != nil {
		t.Fatalf("query role: %v", err)
	}
	if !grantedBy.Valid || grantedBy.String != f.userID {
		t.Fatalf("role granted_by = %v, want the wallet owner %s", grantedBy, f.userID)
	}
	var confStatus2 string
	if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, res.ApplicationID).Scan(&confStatus2); err != nil || confStatus2 != "consumed" {
		t.Fatalf("confirmation after approve = %q err=%v, want consumed", confStatus2, err)
	}
	var tokenUsed sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT used_at FROM human_tokens WHERE token_hash = $1`, tokenHash[:]).Scan(&tokenUsed); err != nil || !tokenUsed.Valid {
		t.Fatalf("human token used_at = %v err=%v, want set", tokenUsed, err)
	}
	var onboardedEvents, onboardedAudit int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND type = 'lessor.onboarded'`, f.walletID).Scan(&onboardedEvents); err != nil || onboardedEvents != 1 {
		t.Fatalf("lessor.onboarded events = %d err=%v, want 1", onboardedEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE user_id = $1 AND action = 'lessor.onboarded'`, f.userID).Scan(&onboardedAudit); err != nil || onboardedAudit != 1 {
		t.Fatalf("lessor.onboarded audit = %d err=%v, want 1", onboardedAudit, err)
	}

	// One-shot: the consumed confirmation cannot approve again (same token).
	if _, err := svc.ApproveOnboarding(ctx, res.ApplicationID, f.agentID, token); !errors.Is(err, lessor.ErrOnboardingNotPending) {
		t.Fatalf("re-approve err = %v, want ErrOnboardingNotPending", err)
	}

	// The wallet is untouched by onboarding (no holds, no money movement).
	var balance, held string
	if err := pool.QueryRow(ctx, `SELECT balance::text, held::text FROM wallets WHERE id = $1`, f.walletID).Scan(&balance, &held); err != nil {
		t.Fatal(err)
	}
	if balance != "1000.000000" || held != "0.000000" {
		t.Fatalf("wallet after onboarding = %s / %s, want untouched", balance, held)
	}

	// The owner sees the derived public view: no nodes yet, so recipes are
	// empty, price nil and cn-gd has no TOU schedule in the catalog.
	pub, err := svc.GetMyProfile(ctx, f.agentID)
	if err != nil {
		t.Fatalf("GetMyProfile: %v", err)
	}
	if pub.Status != lessor.ProfileActive || pub.LessorID != f.userID ||
		pub.Recipes == nil || len(pub.Recipes) != 0 || pub.Price != nil || pub.TOUScheduleRef != "" {
		t.Fatalf("derived profile = %+v", pub)
	}
}

// TestInt_LessorOnboardingNegativeBranches pins every no-oracle and
// failure branch of the approval transaction.
func TestInt_LessorOnboardingNegativeBranches(t *testing.T) {
	ctx := context.Background()
	pool := openLessorTestPool(t)
	suffix := fmt.Sprintf("neg_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 2, 0, 0, 0, time.UTC)
	f := seedLessorFixture(t, ctx, pool, suffix, now)
	svc, err := lessor.NewService(db.NewStore(pool), lessor.Config{
		Now:        func() time.Time { return now },
		AppBaseURL: "https://app.ql.example",
		Catalog:    lessorTestCatalog{cat: pricing.DefaultCatalog()},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Each sub-test below applies onboarding for the fixture's user; the
	// pending profile left behind blocks the next Apply, so it is removed
	// between sub-tests (lessor_profiles is server data, not append-only).
	resetProfile := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, `DELETE FROM lessor_profiles WHERE user_id = $1`, f.userID); err != nil {
			t.Fatalf("reset profile: %v", err)
		}
	}

	// Unknown application id: no-oracle 404 family.
	if _, err := svc.ApproveOnboarding(ctx, "lo_does_not_exist", f.agentID, "qht_1"); !errors.Is(err, lessor.ErrOnboardingNotFound) {
		t.Fatalf("unknown application err = %v, want ErrOnboardingNotFound", err)
	}

	// A wrong-kind confirmation (topup) for the same agent is indistinguishable
	// from an unknown application.
	topupID := "cf_topup_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO confirmations (id, agent_id, kind, subject, subject_hash, status, deadline, created_at)
		VALUES ($1, $2, 'topup', '{}', '\x00', 'approved', $3, $4)`, topupID, f.agentID, now.Add(time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveOnboarding(ctx, topupID, f.agentID, "qht_2"); !errors.Is(err, lessor.ErrOnboardingNotFound) {
		t.Fatalf("wrong-kind confirmation err = %v, want ErrOnboardingNotFound", err)
	}

	// A tampered subject hash cannot approve.
	res, err := svc.Apply(ctx, f.agentID, "Tamper farm", "")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', subject = subject || '{"extra": 1}'::jsonb WHERE id = $1`,
		res.ApplicationID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveOnboarding(ctx, res.ApplicationID, f.agentID, "qht_3"); !errors.Is(err, lessor.ErrOnboardingNotFound) {
		t.Fatalf("tampered subject err = %v, want ErrOnboardingNotFound", err)
	}

	// A different agent cannot approve another agent's application.
	if _, err := svc.ApproveOnboarding(ctx, res.ApplicationID, f.otherAgent, "qht_4"); !errors.Is(err, lessor.ErrOnboardingNotFound) {
		t.Fatalf("other-agent approve err = %v, want ErrOnboardingNotFound", err)
	}
	resetProfile()

	// Expired confirmation deadline.
	clockNow := now
	svcClock, err := lessor.NewService(db.NewStore(pool), lessor.Config{
		Now:        func() time.Time { return clockNow },
		AppBaseURL: "https://app.ql.example",
		Catalog:    lessorTestCatalog{cat: pricing.DefaultCatalog()},
	})
	if err != nil {
		t.Fatal(err)
	}
	res2, err := svc.Apply(ctx, f.agentID, "Expired farm", "")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved' WHERE id = $1`, res2.ApplicationID); err != nil {
		t.Fatal(err)
	}
	h2 := sha256.Sum256([]byte("qht_expired_conf"))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, h2[:], res2.ApplicationID, f.userID, now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	clockNow = now.Add(25 * time.Hour) // past the 24 h onboarding deadline
	if _, err := svcClock.ApproveOnboarding(ctx, res2.ApplicationID, f.agentID, "qht_expired_conf"); !errors.Is(err, lessor.ErrOnboardingExpired) {
		t.Fatalf("expired confirmation err = %v, want ErrOnboardingExpired", err)
	}
	resetProfile()

	// Expired human token (confirmation still inside its deadline).
	res3, err := svc.Apply(ctx, f.agentID, "Expired token farm", "")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved' WHERE id = $1`, res3.ApplicationID); err != nil {
		t.Fatal(err)
	}
	h3 := sha256.Sum256([]byte("qht_expired_token"))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, h3[:], res3.ApplicationID, f.userID, now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveOnboarding(ctx, res3.ApplicationID, f.agentID, "qht_expired_token"); !errors.Is(err, lessor.ErrHumanTokenExpired) {
		t.Fatalf("expired token err = %v, want ErrHumanTokenExpired", err)
	}
	resetProfile()

	// A frozen agent cannot complete onboarding even with a valid token.
	res4, err := svc.Apply(ctx, f.agentID, "Frozen farm", "")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved' WHERE id = $1`, res4.ApplicationID); err != nil {
		t.Fatal(err)
	}
	h4 := sha256.Sum256([]byte("qht_frozen"))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, h4[:], res4.ApplicationID, f.userID, now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE agents SET status = 'frozen' WHERE id = $1`, f.agentID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveOnboarding(ctx, res4.ApplicationID, f.agentID, "qht_frozen"); !errors.Is(err, lessor.ErrAgentNotActive) {
		t.Fatalf("frozen agent err = %v, want ErrAgentNotActive", err)
	}
	resetProfile()

	// None of the failed approvals granted the role.
	var roleCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM user_roles WHERE user_id = $1`, f.userID).Scan(&roleCount); err != nil || roleCount != 0 {
		t.Fatalf("role after failed approvals = %d err=%v, want 0", roleCount, err)
	}
}

// TestInt_LessorProfileUpdateAndPublicRead pins the profile update
// transaction (server-owned status, untrusted fields, event/audit) and the
// no-oracle public read.
func TestInt_LessorProfileUpdateAndPublicRead(t *testing.T) {
	ctx := context.Background()
	pool := openLessorTestPool(t)
	suffix := fmt.Sprintf("prof_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	f := seedLessorFixture(t, ctx, pool, suffix, now)
	svc, err := lessor.NewService(db.NewStore(pool), lessor.Config{
		Now:        func() time.Time { return now },
		AppBaseURL: "https://app.ql.example",
		Catalog:    lessorTestCatalog{cat: pricing.DefaultCatalog()},
	})
	if err != nil {
		t.Fatal(err)
	}
	onboard(t, ctx, pool, svc, f, now, "Original name", "hw")

	// A non-lessor id is a no-oracle 404 (same as an unknown id).
	if _, err := svc.GetPublicProfile(ctx, f.otherUser); !errors.Is(err, lessor.ErrProfileNotFound) {
		t.Fatalf("public profile of non-lessor err = %v, want ErrProfileNotFound", err)
	}
	if _, err := svc.GetPublicProfile(ctx, "u_never_onboarded"); !errors.Is(err, lessor.ErrProfileNotFound) {
		t.Fatalf("public profile of unknown id err = %v, want ErrProfileNotFound", err)
	}
	// A non-lessor's own reads are 404 too.
	if _, err := svc.GetMyProfile(ctx, f.otherAgent); !errors.Is(err, lessor.ErrProfileNotFound) {
		t.Fatalf("GetMyProfile non-lessor err = %v, want ErrProfileNotFound", err)
	}
	if _, err := svc.ListNodesForOwner(ctx, f.otherAgent); !errors.Is(err, lessor.ErrProfileNotFound) {
		t.Fatalf("ListNodesForOwner non-lessor err = %v, want ErrProfileNotFound", err)
	}
	if _, err := svc.GetOwnerRevenue(ctx, f.otherAgent); !errors.Is(err, lessor.ErrProfileNotFound) {
		t.Fatalf("GetOwnerRevenue non-lessor err = %v, want ErrProfileNotFound", err)
	}
	// UpdateProfile by a non-lessor is 404.
	if _, err := svc.UpdateProfile(ctx, f.otherAgent, "x", ""); !errors.Is(err, lessor.ErrProfileNotFound) {
		t.Fatalf("UpdateProfile non-lessor err = %v, want ErrProfileNotFound", err)
	}

	// The owner updates the public fields (full PUT; empty summary clears).
	updated, err := svc.UpdateProfile(ctx, f.agentID, "  Renamed farm  ", "  new hw  ")
	if err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}
	if updated.DisplayName != "Renamed farm" || updated.HardwareSummary != "new hw" || updated.Status != lessor.ProfileActive {
		t.Fatalf("updated profile = %+v", updated)
	}
	var name, summary, status string
	if err := pool.QueryRow(ctx, `SELECT display_name, coalesce(hardware_summary, ''), status FROM lessor_profiles WHERE user_id = $1`,
		f.userID).Scan(&name, &summary, &status); err != nil {
		t.Fatal(err)
	}
	if name != "Renamed farm" || summary != "new hw" || status != "active" {
		t.Fatalf("profile row = %q %q %q", name, summary, status)
	}
	var updateEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND type = 'lessor.profile.updated'`, f.walletID).Scan(&updateEvents); err != nil || updateEvents != 1 {
		t.Fatalf("lessor.profile.updated events = %d err=%v, want 1", updateEvents, err)
	}
	// Clearing the summary works (full-PUT semantics).
	updated, err = svc.UpdateProfile(ctx, f.agentID, "Renamed farm", "")
	if err != nil {
		t.Fatalf("UpdateProfile clear: %v", err)
	}
	if updated.HardwareSummary != "" {
		t.Fatalf("hardware summary not cleared: %+v", updated)
	}
}

// TestInt_LessorNodeClaimAndList pins the §9.3 community-node claim: guarded
// one-winner UPDATE, every failed predicate is the same no-oracle 404, the
// eligibility gap is a typed 409, and the claimed node feeds the derived
// public profile.
func TestInt_LessorNodeClaimAndList(t *testing.T) {
	ctx := context.Background()
	pool := openLessorTestPool(t)
	suffix := fmt.Sprintf("claim_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	f := seedLessorFixture(t, ctx, pool, suffix, now)
	svc, err := lessor.NewService(db.NewStore(pool), lessor.Config{
		Now:        func() time.Time { return now },
		AppBaseURL: "https://app.ql.example",
		Catalog:    lessorTestCatalog{cat: pricing.DefaultCatalog()},
	})
	if err != nil {
		t.Fatal(err)
	}

	// A non-active lessor (no profile at all) cannot claim: no-oracle 404.
	if _, err := svc.AssignNode(ctx, f.otherAgent, "nd_claim_"+suffix); !errors.Is(err, lessor.ErrNodeNotFound) {
		t.Fatalf("claim by non-lessor err = %v, want ErrNodeNotFound", err)
	}
	onboard(t, ctx, pool, svc, f, now, "Claim farm", "hw")

	claim := func(nodeID string) error {
		_, err := svc.AssignNode(ctx, f.agentID, nodeID)
		return err
	}
	// Every ineligible node is the same no-oracle 404 (no steal, no oracle).
	for _, nodeID := range []string{
		"nd_owned_" + suffix,        // owned by someone else
		"nd_disabled_" + suffix,     // disabled
		"nd_retiring_" + suffix,     // retirement notice with future effective_at (B3-07 predicate)
		"nd_other_region_" + suffix, // hard rule 10: region mismatch
		"nd_missing_" + suffix,      // unknown node
		"nd_leased_" + suffix,       // F4: active lease — trust must not flip under a contract
		"nd_pooled_" + suffix,       // F4: live pool deployment — trust must not flip under a contract
	} {
		if err := claim(nodeID); !errors.Is(err, lessor.ErrNodeNotFound) {
			t.Fatalf("claim %s err = %v, want ErrNodeNotFound", nodeID, err)
		}
	}
	// F4: the rejected claims left the contract nodes untouched.
	for _, nodeID := range []string{"nd_leased_" + suffix, "nd_pooled_" + suffix} {
		var ownerID, trust, status string
		if err := pool.QueryRow(ctx, `SELECT coalesce(owner_id, ''), trust, status FROM nodes WHERE id = $1`, nodeID).Scan(&ownerID, &trust, &status); err != nil {
			t.Fatal(err)
		}
		if ownerID != "" || trust != "platform" || status != "active" {
			t.Fatalf("%s after rejected claim = owner %q trust %q status %q, want unowned platform active",
				nodeID, ownerID, trust, status)
		}
	}
	// The eligibility gap is typed (409 NO_CAPACITY at the API layer): the
	// class l40s-48g is not offered for cn-gd in the catalog.
	if err := claim("nd_unoffered_" + suffix); !errors.Is(err, lessor.ErrNodeNotCommunityEligible) {
		t.Fatalf("claim unoffered class err = %v, want ErrNodeNotCommunityEligible", err)
	}

	// The eligible claim succeeds: one guarded winner.
	node, err := svc.AssignNode(ctx, f.agentID, "nd_claim_"+suffix)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if node.OwnerID != f.userID || node.Trust != lessor.TrustCommunity || node.Status != "available" {
		t.Fatalf("claimed node = %+v", node)
	}
	var ownerID, trust string
	if err := pool.QueryRow(ctx, `SELECT coalesce(owner_id, ''), trust FROM nodes WHERE id = $1`, "nd_claim_"+suffix).Scan(&ownerID, &trust); err != nil {
		t.Fatal(err)
	}
	if ownerID != f.userID || trust != "community" {
		t.Fatalf("node row = owner %s trust %s, want %s / community", ownerID, trust, f.userID)
	}
	var assignEvents, assignAudit int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND type = 'lessor.node_assigned'`, f.walletID).Scan(&assignEvents); err != nil || assignEvents != 1 {
		t.Fatalf("lessor.node_assigned events = %d err=%v, want 1", assignEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE user_id = $1 AND action = 'lessor.node_assigned'`, f.userID).Scan(&assignAudit); err != nil || assignAudit != 1 {
		t.Fatalf("lessor.node_assigned audit = %d err=%v, want 1", assignAudit, err)
	}

	// Re-claiming the now-owned node is the same 404 (no steal).
	if err := claim("nd_claim_" + suffix); !errors.Is(err, lessor.ErrNodeNotFound) {
		t.Fatalf("re-claim owned node err = %v, want ErrNodeNotFound", err)
	}

	// The owner's node list is owner-scoped.
	nodes, err := svc.ListNodesForOwner(ctx, f.agentID)
	if err != nil {
		t.Fatalf("ListNodesForOwner: %v", err)
	}
	if len(nodes) != 1 || nodes[0].ID != "nd_claim_"+suffix || nodes[0].OwnerID != f.userID {
		t.Fatalf("owner nodes = %+v", nodes)
	}
	// The other actor is not a lessor: the same no-oracle 404 family.
	if _, err := svc.ListNodesForOwner(ctx, f.otherAgent); !errors.Is(err, lessor.ErrProfileNotFound) {
		t.Fatalf("ListNodesForOwner for a non-lessor err = %v, want ErrProfileNotFound", err)
	}

	// The claimed node feeds the derived public profile: the dgx-spark-128g
	// recipes of cn-gd and the platform list price (decision C).
	pub, err := svc.GetPublicProfile(ctx, f.userID)
	if err != nil {
		t.Fatalf("GetPublicProfile after claim: %v", err)
	}
	if len(pub.Recipes) == 0 {
		t.Fatalf("derived recipes empty after claiming a node: %+v", pub)
	}
	if len(pub.Price) != 1 || pub.Price[0].NodeClass != "dgx-spark-128g" || pub.Price[0].RatePerDay.ValueString() != "69.00" || pub.Price[0].RatePerDay.Currency() != "CNY" {
		t.Fatalf("derived price = %+v, want one dgx-spark-128g 69.00 CNY entry", pub.Price)
	}
	if pub.TOUScheduleRef != "" {
		t.Fatalf("cn-gd has no TOU schedule in the catalog; ref = %q", pub.TOUScheduleRef)
	}
}

// TestInt_LessorOwnerRevenueRead pins the §6.16 owner revenue read: exact
// decimal strings (never floats), owner-scoped rows only, and region-local
// billing months (the UTC month boundary differs from the region month).
func TestInt_LessorOwnerRevenueRead(t *testing.T) {
	ctx := context.Background()
	pool := openLessorTestPool(t)
	suffix := fmt.Sprintf("rev_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	f := seedLessorFixture(t, ctx, pool, suffix, now)
	svc, err := lessor.NewService(db.NewStore(pool), lessor.Config{
		Now:        func() time.Time { return now },
		AppBaseURL: "https://app.ql.example",
		Catalog:    lessorTestCatalog{cat: pricing.DefaultCatalog()},
	})
	if err != nil {
		t.Fatal(err)
	}
	onboard(t, ctx, pool, svc, f, now, "Revenue farm", "hw")

	// The owner account may be negative (tracked owner liability, never a
	// wallet) and comes back as an exact decimal string.
	if _, err := pool.Exec(ctx, `INSERT INTO lessor_accounts (owner_id, region_id, currency, balance, updated_at)
		VALUES ($1, 'cn-gd', 'CNY', -5.123456, $2)`, f.userID, now); err != nil {
		t.Fatalf("seed lessor account: %v", err)
	}
	// Ledger-sourced revenue: one November accrual, one November reversal,
	// and a December accrual whose UTC timestamp is still November
	// (2026-11-30 16:30 UTC = 2026-12-01 00:30 Asia/Shanghai) — pinning the
	// region-local billing month.
	seedEntry := func(seq int64, kind string, amount string, at time.Time) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO ledger_entries (region_id, seq, kind, ref_id, body, prev_hash, hash, created_at, owner_id)
			VALUES ('cn-gd', $1, $2, 'rev_'+$3::text, $4::jsonb, '\x00', '\x00', $5, $6)`,
			seq, kind, suffix, fmt.Sprintf(`{"owner_amount": %q}`, amount), at, f.userID); err != nil {
			t.Fatalf("seed ledger entry %s: %v", kind, err)
		}
	}
	seedEntry(9001, "owner.revenue_accrual", "10.50", time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC))
	seedEntry(9002, "owner.revenue_reversal", "0.50", time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))
	seedEntry(9003, "owner.revenue_accrual", "1.50", time.Date(2026, 11, 30, 16, 30, 0, 0, time.UTC))

	rev, err := svc.GetOwnerRevenue(ctx, f.agentID)
	if err != nil {
		t.Fatalf("GetOwnerRevenue: %v", err)
	}
	if rev.LessorID != f.userID {
		t.Fatalf("lessor id = %q", rev.LessorID)
	}
	if len(rev.Accounts) != 1 || rev.Accounts[0].Balance != "-5.123456" ||
		rev.Accounts[0].RegionID != "cn-gd" || rev.Accounts[0].Currency != "CNY" {
		t.Fatalf("accounts = %+v, want one -5.123456 CNY account (exact decimal string)", rev.Accounts)
	}
	if len(rev.Months) != 2 {
		t.Fatalf("months = %+v, want 2 buckets", rev.Months)
	}
	byMonth := map[string]lessor.OwnerRevenueMonth{}
	for _, m := range rev.Months {
		byMonth[m.Month] = m
	}
	nov := byMonth["2026-11"]
	dec := byMonth["2026-12"]
	if nov.Accrued != "10.50" || nov.Reversed != "0.50" || nov.RegionID != "cn-gd" || nov.Currency != "CNY" {
		t.Fatalf("november bucket = %+v, want accrued 10.50 reversed 0.50", nov)
	}
	// The 2026-11-30T16:30Z accrual (1.50) must land in the REGION-LOCAL
	// December bucket, not the UTC November bucket.
	if dec.Accrued != "1.50" || dec.Reversed != "0" {
		t.Fatalf("december bucket = %+v, want accrued 1.50 (region-local month) reversed 0", dec)
	}
}
