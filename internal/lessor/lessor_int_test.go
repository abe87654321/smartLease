package lessor_test

import (
	"bytes"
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
	"github.com/ql/compute-lease/internal/nodes"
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
	adminID    string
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
		adminID:    "u_admin_" + suffix,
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
	// The acting admin (B3-09: admin actions bind the admin in the audit
	// row; the fixture dispute pins the principal).
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, f.adminID, now); err != nil {
		t.Fatalf("seed admin user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO user_roles (user_id, role, granted_at) VALUES ($1, 'admin', $2)`, f.adminID, now); err != nil {
		t.Fatalf("seed admin role: %v", err)
	}

	seedNode := func(id, regionID, nodeClass, status string, ownerID *string) {
		t.Helper()
		var owner any
		if ownerID != nil {
			owner = *ownerID
		}
		if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
			VALUES ($1, $2, $3, 'same_city', 'platform', 'cert-fp-'||$1, $4, $5)`,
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
	seedNode("nd_unoffered_"+suffix, "cn-gd", "class-not-in-catalog", "available", nil)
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

// issueClaimCode has the node itself obtain a claim code, as its agent does
// over the control channel.
func issueClaimCode(t *testing.T, ctx context.Context, pool *pgxpool.Pool, nodeID string, now time.Time) string {
	t.Helper()
	svc, err := nodes.NewService(pool, nil, nodes.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.IssueClaimCode(ctx, nodeID)
	if err != nil {
		t.Fatalf("issue claim code for %s: %v", nodeID, err)
	}
	return res.ClaimCode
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

// TestInt_LessorProfileVisibilityDeniedAndReapply pins the B3-10 fix round
// 1 public visibility rule on a real DB: pending and rejected profiles are
// the SAME no-oracle 404 on the public read (the catalog exposes ACTIVE
// lessors only), the owner's /me read returns the real status (rejected
// included), and a re-Apply after an admin deny reopens the rejected profile
// to pending (the guarded 0027 transition) before a normal approval makes it
// publicly visible again.
func TestInt_LessorProfileVisibilityDeniedAndReapply(t *testing.T) {
	ctx := context.Background()
	pool := openLessorTestPool(t)
	suffix := fmt.Sprintf("vis_%d", time.Now().UnixNano())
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

	res, err := svc.Apply(ctx, f.agentID, "Visibility farm", "")
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// Pending: invisible publicly, visible (as pending) to the owner.
	if _, err := svc.GetPublicProfile(ctx, f.userID); !errors.Is(err, lessor.ErrProfileNotFound) {
		t.Fatalf("pending public read err = %v, want ErrProfileNotFound (no oracle)", err)
	}
	own, err := svc.GetMyProfile(ctx, f.agentID)
	if err != nil {
		t.Fatalf("GetMyProfile(pending): %v", err)
	}
	if own.Status != lessor.ProfilePending {
		t.Fatalf("pending own status = %q, want pending", own.Status)
	}

	// Admin deny -> rejected.
	if err := svc.AdminDenyOnboarding(ctx, f.adminID, res.ConfirmationID); err != nil {
		t.Fatalf("AdminDenyOnboarding: %v", err)
	}
	if _, err := svc.GetPublicProfile(ctx, f.userID); !errors.Is(err, lessor.ErrProfileNotFound) {
		t.Fatalf("rejected public read err = %v, want ErrProfileNotFound (no oracle)", err)
	}
	own, err = svc.GetMyProfile(ctx, f.agentID)
	if err != nil {
		t.Fatalf("GetMyProfile(rejected): %v", err)
	}
	if own.Status != lessor.ProfileRejected {
		t.Fatalf("rejected own status = %q, want rejected", own.Status)
	}

	// Re-Apply after a deny reopens the profile to pending (guarded).
	res2, err := svc.Apply(ctx, f.agentID, "Visibility farm (again)", "")
	if err != nil {
		t.Fatalf("re-Apply: %v", err)
	}
	if _, err := svc.GetPublicProfile(ctx, f.userID); !errors.Is(err, lessor.ErrProfileNotFound) {
		t.Fatalf("re-applied (pending) public read err = %v, want ErrProfileNotFound", err)
	}

	// Approve the reopened application: active and publicly visible again.
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved' WHERE id = $1`, res2.ApplicationID); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte("qht_vis_" + suffix))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, h[:], res2.ApplicationID, f.userID, now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	pub, err := svc.ApproveOnboarding(ctx, res2.ApplicationID, f.agentID, "qht_vis_"+suffix)
	if err != nil {
		t.Fatalf("ApproveOnboarding: %v", err)
	}
	if pub.Status != lessor.ProfileActive {
		t.Fatalf("approved status = %q, want active", pub.Status)
	}
	if _, err := svc.GetPublicProfile(ctx, f.userID); err != nil {
		t.Fatalf("active public read: %v", err)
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

// TestInt_LessorNodeClaimNeedsNodeCode pins the proof of control on a claim:
// knowing a node id is not enough. Only the current, unexpired, unused code
// that this very node obtained works, and every other code is the no-oracle
// 404 that leaves the node untouched.
func TestInt_LessorNodeClaimNeedsNodeCode(t *testing.T) {
	ctx := context.Background()
	pool := openLessorTestPool(t)
	suffix := fmt.Sprintf("code_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 21, 4, 0, 0, 0, time.UTC)
	f := seedLessorFixture(t, ctx, pool, suffix, now)
	clock := now
	svc, err := lessor.NewService(db.NewStore(pool), lessor.Config{
		Now:        func() time.Time { return clock },
		AppBaseURL: "https://app.ql.example",
		Catalog:    lessorTestCatalog{cat: pricing.DefaultCatalog()},
	})
	if err != nil {
		t.Fatal(err)
	}
	onboard(t, ctx, pool, svc, f, now, "Code farm", "hw")
	nodeID, unoffered := "nd_claim_"+suffix, "nd_unoffered_"+suffix
	refused := func(what, id, code string) {
		t.Helper()
		if _, err := svc.AssignNode(ctx, f.agentID, id, code); !errors.Is(err, lessor.ErrNodeNotFound) {
			t.Fatalf("claim with %s err = %v, want ErrNodeNotFound", what, err)
		}
		var owned bool
		if err := pool.QueryRow(ctx, `SELECT owner_id IS NOT NULL OR trust <> 'platform' FROM nodes WHERE id = $1`, id).Scan(&owned); err != nil || owned {
			t.Fatalf("node after claim with %s: changed=%v err=%v", what, owned, err)
		}
	}

	refused("no issued code", nodeID, "qnc_guess")
	refused("no issued code on an unoffered class", unoffered, "qnc_guess")
	otherCode := issueClaimCode(t, ctx, pool, unoffered, now)
	refused("another node's code", nodeID, otherCode)
	replaced := issueClaimCode(t, ctx, pool, nodeID, now)
	code := issueClaimCode(t, ctx, pool, nodeID, now)
	refused("a replaced code", nodeID, replaced)
	refused("a wrong code", nodeID, code+"x")
	clock = now.Add(lessor.ClaimCodeTTL)
	refused("an expired code", nodeID, code)

	// Only the hash is stored.
	var stored []byte
	if err := pool.QueryRow(ctx, `SELECT code_hash FROM node_claim_codes WHERE node_id = $1`, nodeID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, lessor.HashClaimCode(code)) {
		t.Fatal("stored value is not the hash of the issued code")
	}

	// Refused attempts did not burn the code; racing claims have one winner.
	clock = now.Add(lessor.ClaimCodeTTL - time.Second)
	errs := make(chan error, 4)
	for range cap(errs) {
		go func() {
			_, err := svc.AssignNode(ctx, f.agentID, nodeID, code)
			errs <- err
		}()
	}
	won := 0
	for range cap(errs) {
		if err := <-errs; err == nil {
			won++
		} else if !errors.Is(err, lessor.ErrNodeNotFound) {
			t.Fatalf("racing claim err = %v, want ErrNodeNotFound", err)
		}
	}
	if won != 1 {
		t.Fatalf("racing claims won = %d, want 1", won)
	}

	// The code is consumed, and an owned node gets no new one.
	var left int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM node_claim_codes WHERE node_id = $1`, nodeID).Scan(&left); err != nil || left != 0 {
		t.Fatalf("claim codes left = %d err=%v, want 0", left, err)
	}
	nodesSvc, err := nodes.NewService(pool, nil, nodes.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]error{
		nodeID:                  nodes.ErrNodeOwned,
		"nd_disabled_" + suffix: nodes.ErrNodeDisabled,
		"nd_missing_" + suffix:  nodes.ErrNodeNotFound,
	} {
		if _, err := nodesSvc.IssueClaimCode(ctx, id); !errors.Is(err, want) {
			t.Fatalf("IssueClaimCode(%s) err = %v, want %v", id, err, want)
		}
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
	if _, err := svc.AssignNode(ctx, f.otherAgent, "nd_claim_"+suffix, issueClaimCode(t, ctx, pool, "nd_claim_"+suffix, now)); !errors.Is(err, lessor.ErrNodeNotFound) {
		t.Fatalf("claim by non-lessor err = %v, want ErrNodeNotFound", err)
	}
	onboard(t, ctx, pool, svc, f, now, "Claim farm", "hw")

	claim := func(nodeID, code string) error {
		_, err := svc.AssignNode(ctx, f.agentID, nodeID, code)
		return err
	}
	// Every ineligible node is the same no-oracle 404 (no steal, no oracle),
	// also with a code the node really issued.
	for _, nodeID := range []string{
		"nd_owned_" + suffix,        // owned by someone else
		"nd_disabled_" + suffix,     // disabled
		"nd_retiring_" + suffix,     // retirement notice with future effective_at (B3-07 predicate)
		"nd_other_region_" + suffix, // hard rule 10: region mismatch
		"nd_missing_" + suffix,      // unknown node
		"nd_leased_" + suffix,       // F4: active lease — trust must not flip under a contract
		"nd_pooled_" + suffix,       // F4: live pool deployment — trust must not flip under a contract
	} {
		code := "qnc_unknown"
		switch nodeID {
		case "nd_owned_" + suffix, "nd_disabled_" + suffix, "nd_missing_" + suffix: // these get no code
		default:
			code = issueClaimCode(t, ctx, pool, nodeID, now)
		}
		if err := claim(nodeID, code); !errors.Is(err, lessor.ErrNodeNotFound) {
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
	// node's class is not in the catalog.
	if err := claim("nd_unoffered_"+suffix, issueClaimCode(t, ctx, pool, "nd_unoffered_"+suffix, now)); !errors.Is(err, lessor.ErrNodeNotCommunityEligible) {
		t.Fatalf("claim unoffered class err = %v, want ErrNodeNotCommunityEligible", err)
	}

	// The eligible claim succeeds: one guarded winner.
	node, err := svc.AssignNode(ctx, f.agentID, "nd_claim_"+suffix, issueClaimCode(t, ctx, pool, "nd_claim_"+suffix, now))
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
	if err := claim("nd_claim_"+suffix, "qnc_unknown"); !errors.Is(err, lessor.ErrNodeNotFound) {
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
	if pub.TOUScheduleRef != "tou-cn-gd-2026" {
		t.Fatalf("tou schedule ref = %q, want the catalog's tou-cn-gd-2026", pub.TOUScheduleRef)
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
			VALUES ('cn-gd', $1, $2, 'rev_' || $3::text, $4::jsonb, '\x00', '\x00', $5, $6)`,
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

// TestInt_CalendarLifecycle pins the B3-04 sale calendar end to end: the
// owner-only write predicates (no-oracle 404s, region isolation under the
// node lock), the authoritative overlap and minimum-lead re-checks, the
// lead-boundary cancellation lock, the full drain lifecycle
// (declared -> draining -> drained -> active -> cancelled with its
// platform-scoped events + audit, idempotent throughout) and the shared
// §6.15 admission predicate against the stored windows.
func TestInt_CalendarLifecycle(t *testing.T) {
	ctx := context.Background()
	pool := openLessorTestPool(t)
	suffix := fmt.Sprintf("cal_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	f := seedLessorFixture(t, ctx, pool, suffix, now)
	store := db.NewStore(pool)
	svc, err := lessor.NewService(store, lessor.Config{
		Now:        func() time.Time { return now },
		AppBaseURL: "https://app.ql.example",
		Catalog:    lessorTestCatalog{cat: pricing.DefaultCatalog()},
	})
	if err != nil {
		t.Fatal(err)
	}
	onboard(t, ctx, pool, svc, f, now, "Calendar farm", "hw")
	// The other actor owns nd_owned_ already (seeded): onboard them too so
	// the cross-owner cancel exercises the owner predicate, not onboarding.
	otherRes, err := svc.Apply(ctx, f.otherAgent, "Other farm", "hw")
	if err != nil {
		t.Fatalf("other Apply: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`,
		otherRes.ApplicationID, now); err != nil {
		t.Fatal(err)
	}
	otherToken := "qht_lessor_int_other_" + f.otherAgent
	otherHash := sha256.Sum256([]byte(otherToken))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, otherHash[:], otherRes.ApplicationID, f.otherUser, now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveOnboarding(ctx, otherRes.ApplicationID, f.otherAgent, otherToken); err != nil {
		t.Fatalf("other ApproveOnboarding: %v", err)
	}

	newSvcAt := func(at time.Time) *lessor.Service {
		t.Helper()
		s, err := lessor.NewService(store, lessor.Config{
			Now:        func() time.Time { return at },
			AppBaseURL: "https://app.ql.example",
			Catalog:    lessorTestCatalog{cat: pricing.DefaultCatalog()},
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	countEvents := func(walletID, eventType string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND type = $2`, walletID, eventType).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	countAudit := func(ownerID, action string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE user_id = $1 AND action = $2`, ownerID, action).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	windowStatus := func(id string) string {
		t.Helper()
		var st string
		if err := pool.QueryRow(ctx, `SELECT status FROM node_availability WHERE id = $1`, id).Scan(&st); err != nil {
			t.Fatal(err)
		}
		return st
	}

	wd := 3 // Wednesday
	declare := func(agentID string, p lessor.DeclareParams) (lessor.CalendarWindow, error) {
		return svc.DeclareCalendarWindow(ctx, agentID, p)
	}

	// --- write predicates: no-oracle 404s --------------------------------
	// Hard rule 10: the window node's region must equal the profile region.
	if _, err := declare(f.agentID, lessor.DeclareParams{
		NodeID: "nd_other_region_" + suffix, Kind: "weekly", Weekday: &wd,
		StartLocal: "09:00", EndLocal: "17:00",
	}); !errors.Is(err, lessor.ErrNodeNotFound) {
		t.Fatalf("cross-region declare err = %v, want ErrNodeNotFound (no oracle)", err)
	}
	// A platform (unowned) node is invisible to the calendar API.
	if _, err := declare(f.agentID, lessor.DeclareParams{
		NodeID: "nd_leased_" + suffix, Kind: "weekly", Weekday: &wd,
		StartLocal: "09:00", EndLocal: "17:00",
	}); !errors.Is(err, lessor.ErrNodeNotFound) {
		t.Fatalf("unowned node declare err = %v, want ErrNodeNotFound (no oracle)", err)
	}

	// --- declare + admission against the stored windows ------------------
	node, err := svc.AssignNode(ctx, f.agentID, "nd_claim_"+suffix, issueClaimCode(t, ctx, pool, "nd_claim_"+suffix, now))
	if err != nil {
		t.Fatalf("claim node: %v", err)
	}
	// cn-gd is Asia/Shanghai (UTC+8, no DST): the weekly 09:00-17:00 local
	// window is 01:00-09:00 UTC on Wednesdays.
	wk, err := declare(f.agentID, lessor.DeclareParams{
		NodeID: node.ID, Kind: "weekly", Weekday: &wd,
		StartLocal: "09:00", EndLocal: "17:00",
	})
	if err != nil {
		t.Fatalf("declare weekly: %v", err)
	}
	if wk.Status != lessor.CalendarStatusDeclared || wk.OwnerID != f.userID || wk.MinLeadHours != lessor.DefaultMinLeadHours {
		t.Fatalf("weekly window = %+v", wk)
	}
	if countEvents(f.walletID, "lessor.calendar.declared") != 1 || countAudit(f.userID, "lessor.calendar.declared") != 1 {
		t.Fatal("weekly declare must write exactly one wallet event + audit row")
	}

	// Admission: an owned node with a calendar covering the request is
	// allowed; the same request inside the (later) self_use window is
	// self_use; an owned node with NO calendar is no_capacity.
	wedStart := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC) // 09:00 Asia/Shanghai
	wedEnd := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)   // 17:00 Asia/Shanghai
	out, err := svc.AdmissionCheck(ctx, node.ID, wedStart, wedEnd)
	if err != nil {
		t.Fatalf("AdmissionCheck: %v", err)
	}
	if out != lessor.AdmissionAllowed {
		t.Fatalf("weekly-covered admission = %s, want allowed", out)
	}
	// Gaps in the weekly window are not coverage.
	if out, _ := svc.AdmissionCheck(ctx, node.ID, wedEnd.Add(time.Hour), wedEnd.Add(2*time.Hour)); out != lessor.AdmissionNoCapacity {
		t.Fatalf("gap admission = %s, want no_capacity", out)
	}
	// An owned node with no calendar at all is unsellable.
	if out, err := svc.AdmissionCheck(ctx, "nd_owned_"+suffix, wedStart, wedEnd); err != nil || out != lessor.AdmissionNoCapacity {
		t.Fatalf("no-calendar admission = %s err=%v, want no_capacity", out, err)
	}
	// Platform nodes keep today's admission (always allowed when healthy).
	if out, err := svc.AdmissionCheck(ctx, "nd_leased_"+suffix, wedStart, wedEnd); err != nil || out != lessor.AdmissionAllowed {
		t.Fatalf("platform admission = %s err=%v, want allowed", out, err)
	}

	// --- authoritative overlap + lead ------------------------------------
	selfStart := now.Add(48 * time.Hour) // Saturday 2026-12-22 04:00 UTC
	selfEnd := now.Add(60 * time.Hour)
	selfWin, err := declare(f.agentID, lessor.DeclareParams{
		NodeID: node.ID, Kind: "self_use", StartsAt: selfStart, EndsAt: selfEnd,
	})
	if err != nil {
		t.Fatalf("declare self_use: %v", err)
	}
	// A sold window overlapping the self_use window is rejected.
	if _, err := declare(f.agentID, lessor.DeclareParams{
		NodeID: node.ID, Kind: "sold",
		StartsAt: selfStart.Add(time.Hour), EndsAt: selfEnd.Add(time.Hour),
	}); !errors.Is(err, lessor.ErrCalendarOverlap) {
		t.Fatalf("overlap declare err = %v, want ErrCalendarOverlap", err)
	}
	// ...and is it the SAME rejection for a second self_use window.
	if _, err := declare(f.agentID, lessor.DeclareParams{
		NodeID: node.ID, Kind: "self_use",
		StartsAt: selfStart.Add(2 * time.Hour), EndsAt: selfStart.Add(3 * time.Hour),
	}); !errors.Is(err, lessor.ErrCalendarOverlap) {
		t.Fatalf("self_use overlap declare err = %v, want ErrCalendarOverlap", err)
	}
	// A non-overlapping sold window is fine (ad-hoc windows may underlap
	// weekly windows).
	sold, err := declare(f.agentID, lessor.DeclareParams{
		NodeID: node.ID, Kind: "sold",
		StartsAt: selfEnd.Add(time.Hour), EndsAt: selfEnd.Add(5 * time.Hour),
	})
	if err != nil {
		t.Fatalf("declare sold: %v", err)
	}
	// The minimum lead: a self_use window starting 12 h out is shorter than
	// the default 24 h lead.
	if _, err := declare(f.agentID, lessor.DeclareParams{
		NodeID: node.ID, Kind: "self_use",
		StartsAt: now.Add(12 * time.Hour), EndsAt: now.Add(16 * time.Hour),
	}); !errors.Is(err, lessor.ErrCalendarLead) {
		t.Fatalf("short-lead declare err = %v, want ErrCalendarLead", err)
	}
	// ...and a per-row zero lead lifts it.
	zeroLead := 0
	short, err := declare(f.agentID, lessor.DeclareParams{
		NodeID: node.ID, Kind: "self_use",
		StartsAt: now.Add(12 * time.Hour), EndsAt: now.Add(16 * time.Hour),
		MinLeadHours: &zeroLead,
	})
	if err != nil {
		t.Fatalf("zero-lead declare: %v", err)
	}
	if short.MinLeadHours != 0 {
		t.Fatalf("zero-lead window = %+v", short)
	}

	// --- lead-boundary cancellation lock ----------------------------------
	// Inside the self_use window's 24 h lead boundary it may not be
	// cancelled: no silent change under a renter's feet.
	atLead := selfStart.Add(-23 * time.Hour)
	if _, err := newSvcAt(atLead).CancelCalendarWindow(ctx, f.agentID, selfWin.ID); !errors.Is(err, lessor.ErrCalendarLocked) {
		t.Fatalf("inside-lead cancel err = %v, want ErrCalendarLocked", err)
	}
	// A zero-lead window is never locked.
	if _, err := svc.CancelCalendarWindow(ctx, f.agentID, short.ID); err != nil {
		t.Fatalf("zero-lead cancel: %v", err)
	}
	// Cross-owner cancellation is the same no-oracle 404 as an unknown id.
	if _, err := svc.CancelCalendarWindow(ctx, f.otherAgent, wk.ID); !errors.Is(err, lessor.ErrCalendarWindowNotFound) {
		t.Fatalf("cross-owner cancel err = %v, want ErrCalendarWindowNotFound (no oracle)", err)
	}
	if _, err := svc.CancelCalendarWindow(ctx, f.agentID, "na_missing_"+suffix); !errors.Is(err, lessor.ErrCalendarWindowNotFound) {
		t.Fatalf("unknown cancel err = %v, want ErrCalendarWindowNotFound", err)
	}
	// The weekly window (next occurrence 3.75 days out, 24 h lead) is still
	// cancellable and records its wallet-scoped event + audit.
	eventsBefore := countEvents(f.walletID, "lessor.calendar.cancelled")
	auditBefore := countAudit(f.userID, "lessor.calendar.cancelled")
	if _, err := svc.CancelCalendarWindow(ctx, f.agentID, wk.ID); err != nil {
		t.Fatalf("weekly cancel: %v", err)
	}
	if windowStatus(wk.ID) != lessor.CalendarStatusCancelled {
		t.Fatal("weekly window must be cancelled")
	}
	if countEvents(f.walletID, "lessor.calendar.cancelled") != eventsBefore+1 || countAudit(f.userID, "lessor.calendar.cancelled") != auditBefore+1 {
		t.Fatal("weekly cancel must write exactly one wallet event + audit row")
	}

	// --- the drain lifecycle ----------------------------------------------
	// At starts_at - drain_lead (15 m) the calendar.drain tick flips the
	// window to 'draining' (one winner; platform-scoped event + audit).
	atDrain := selfStart.Add(-15 * time.Minute)
	res, err := newSvcAt(atDrain).RunCalendarDrain(ctx)
	if err != nil {
		t.Fatalf("drain tick 1: %v", err)
	}
	if res.Draining != 1 || res.Started != 0 || res.Ended != 0 {
		t.Fatalf("drain tick 1 = %+v, want draining=1", res)
	}
	if st := windowStatus(selfWin.ID); st != lessor.CalendarStatusDraining {
		t.Fatalf("window status = %q, want draining", st)
	}
	if countEvents("", "node.self_use_draining") != 1 || countAudit(f.userID, "node.self_use_draining") != 1 {
		t.Fatal("draining transition must write exactly one platform event + owner audit")
	}
	// A rerun is an idempotent no-op.
	if res, err := newSvcAt(atDrain.Add(time.Minute)).RunCalendarDrain(ctx); err != nil || res.Draining != 0 {
		t.Fatalf("drain tick rerun = %+v err=%v, want no-op", res, err)
	}
	// A draining window is a 'drain' admission outcome for its span.
	if out, err := svc.AdmissionCheck(ctx, node.ID, selfStart.Add(30*time.Minute), selfStart.Add(45*time.Minute)); err != nil || out != lessor.AdmissionDrain {
		t.Fatalf("draining admission = %s err=%v, want drain", out, err)
	}

	// The node agent reports drain-complete over the control channel
	// (nodes.Service, the ControlBackend path): declared/draining ->
	// drained with its event. The duplicate report is an idempotent ack.
	nodesSvc, err := nodes.NewService(pool, nil, nodes.Config{Now: func() time.Time { return atDrain.Add(time.Minute) }})
	if err != nil {
		t.Fatal(err)
	}
	dcr, err := nodesSvc.ReportDrainComplete(ctx, node.ID)
	if err != nil {
		t.Fatalf("ReportDrainComplete: %v", err)
	}
	if dcr.Status != nodes.DrainCompleteStatusDrained || dcr.WindowID != selfWin.ID {
		t.Fatalf("drain-complete = %+v, want drained for %s", dcr, selfWin.ID)
	}
	if st := windowStatus(selfWin.ID); st != lessor.CalendarStatusDrained {
		t.Fatalf("window status = %q, want drained", st)
	}
	if countEvents("", "node.drain_completed") != 1 {
		t.Fatal("drain-complete must write exactly one platform event")
	}
	if dcr, err := nodesSvc.ReportDrainComplete(ctx, node.ID); err != nil || dcr.Status != nodes.DrainCompleteStatusNoActiveDrain {
		t.Fatalf("duplicate drain-complete = %+v err=%v, want the idempotent no-op ack", dcr, err)
	}

	// At starts_at the window goes active (node.self_use_started) and
	// admission answers self_use for owner use in progress.
	res, err = newSvcAt(selfStart.Add(time.Minute)).RunCalendarDrain(ctx)
	if err != nil {
		t.Fatalf("drain tick 2: %v", err)
	}
	if res.Started != 1 || res.Draining != 0 || res.Ended != 0 {
		t.Fatalf("drain tick 2 = %+v, want started=1", res)
	}
	if st := windowStatus(selfWin.ID); st != lessor.CalendarStatusActive {
		t.Fatalf("window status = %q, want active", st)
	}
	if countEvents("", "node.self_use_started") != 1 {
		t.Fatal("active transition must write exactly one platform event")
	}
	if out, err := svc.AdmissionCheck(ctx, node.ID, selfStart.Add(time.Minute), selfStart.Add(2*time.Minute)); err != nil || out != lessor.AdmissionSelfUse {
		t.Fatalf("active self_use admission = %s err=%v, want self_use", out, err)
	}

	// At ends_at the window is cancelled (node.self_use_ended) and the node
	// is back to sale: the sold window covers the request again.
	res, err = newSvcAt(selfEnd.Add(time.Minute)).RunCalendarDrain(ctx)
	if err != nil {
		t.Fatalf("drain tick 3: %v", err)
	}
	if res.Ended != 1 || res.Draining != 0 || res.Started != 0 {
		t.Fatalf("drain tick 3 = %+v, want ended=1", res)
	}
	if st := windowStatus(selfWin.ID); st != lessor.CalendarStatusCancelled {
		t.Fatalf("window status = %q, want cancelled", st)
	}
	if countEvents("", "node.self_use_ended") != 1 {
		t.Fatal("end transition must write exactly one platform event")
	}
	// Rerun: everything already moved — a fully idempotent tick.
	if res, err := newSvcAt(selfEnd.Add(2 * time.Minute)).RunCalendarDrain(ctx); err != nil || res.Draining+res.Started+res.Ended != 0 {
		t.Fatalf("drain tick rerun = %+v err=%v, want no-op", res, err)
	}
	// Back to sale: the sold window (declared, covering) admits again.
	if out, err := svc.AdmissionCheck(ctx, node.ID, sold.StartsAt, sold.StartsAt.Add(time.Hour)); err != nil || out != lessor.AdmissionAllowed {
		t.Fatalf("post-drain admission = %s err=%v, want allowed (sold window)", out, err)
	}
	// A late drain-complete report (window already active->cancelled) is an
	// idempotent no-op, never an error.
	nodesSvcLate, err := nodes.NewService(pool, nil, nodes.Config{Now: func() time.Time { return selfEnd.Add(time.Minute) }})
	if err != nil {
		t.Fatal(err)
	}
	if dcr, err := nodesSvcLate.ReportDrainComplete(ctx, node.ID); err != nil || dcr.Status != nodes.DrainCompleteStatusNoActiveDrain {
		t.Fatalf("late drain-complete = %+v err=%v, want the idempotent no-op ack", dcr, err)
	}
}

// TestInt_ReputationEventsRecomputeAndIdempotentRerun pins the B3-06
// reputation pipeline end to end (CI gate): the drain transitions record
// the FIXED deduped events (lead_time/accuracy/no_show — DECISIONS B3-06
// mapping), the admin dispute records ONE deduped violation + audit row,
// and the lessor.reputation tick recomputes every profile FROM SCRATCH over
// the trailing 30-day window — raw = Σ delta (exact decimal, clamped to
// 0..100), uptime_pct = 100 × available ÷ declared (declared sellable
// seconds minus offline seconds minus no_show windows; NULL without
// history) — with a guarded no-change rerun (no updated_at churn), a
// rolling-window expiry (events older than 30 days never count), and
// ownerless (platform) nodes' probe samples never attributed to any owner.
func TestInt_ReputationEventsRecomputeAndIdempotentRerun(t *testing.T) {
	ctx := context.Background()
	pool := openLessorTestPool(t)
	suffix := fmt.Sprintf("rep_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	f := seedLessorFixture(t, ctx, pool, suffix, now)
	store := db.NewStore(pool)
	clockNow := now
	svc, err := lessor.NewService(store, lessor.Config{
		Now:        func() time.Time { return clockNow },
		AppBaseURL: "https://app.ql.example",
		Catalog:    lessorTestCatalog{cat: pricing.DefaultCatalog()},
	})
	if err != nil {
		t.Fatal(err)
	}
	onboard(t, ctx, pool, svc, f, now, "Reputation farm", "hw")

	// The fixture's other actor owns a profile too: it carries the rolling-
	// window expiry case (one in-window +1, one 40-day-old +1) and the
	// no-history uptime NULL.
	otherRes, err := svc.Apply(ctx, f.otherAgent, "Other reputation farm", "hw")
	if err != nil {
		t.Fatalf("other Apply: %v", err)
	}
	otherToken := "qht_rep_other_" + f.otherAgent
	otherHash := sha256.Sum256([]byte(otherToken))
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`,
		otherRes.ApplicationID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, otherHash[:], otherRes.ApplicationID, f.otherUser, now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveOnboarding(ctx, otherRes.ApplicationID, f.otherAgent, otherToken); err != nil {
		t.Fatalf("other ApproveOnboarding: %v", err)
	}

	// One owned node for the primary actor (the fixture's seedNode closure is
	// not exposed, so seed it directly with the same shape).
	nodeID := "nd_rep_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'community', 'cert-fp-'||$1, 'available', $2)`,
		nodeID, f.userID); err != nil {
		t.Fatalf("seed owned node: %v", err)
	}

	// Direct window/event inserts give the recompute controlled history
	// (the RECORDING paths of the live transitions are exercised on W1..W3).
	declareWin := func(id, kind, status string, start, end time.Time) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, starts_at, ends_at, status, min_lead_hours, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8, $8)`,
			id, nodeID, f.userID, kind, start, end, status, now); err != nil {
			t.Fatalf("declare window %s: %v", id, err)
		}
	}
	insertEvent := func(owner string, nodeID *string, kind, ref string, delta int, at time.Time) {
		t.Helper()
		var node any // NULL = owner-wide (the node_id FK is nodes.id)
		if nodeID != nil {
			node = *nodeID
		}
		if _, err := pool.Exec(ctx, `INSERT INTO lessor_reputation_events (owner_id, node_id, kind, delta, ref_id, created_at)
			VALUES ($1, $2, $3, $4, $5, $6)`, owner, node, kind, delta, ref, at); err != nil {
			t.Fatalf("insert event %s/%s: %v", kind, ref, err)
		}
	}
	strRef := func(s string) *string { return &s }

	w1 := "w_rep1_" + suffix // happy lifecycle: declared -> draining -> drained -> active -> cancelled
	w2 := "w_rep2_" + suffix // no_show at start (skipped the drain), on-time end
	w3 := "w_rep3_" + suffix // cancelled without ever being active (no_show)
	w5 := "w_rep5_" + suffix // past no_show window (declared interval blocks uptime)
	declareWin(w1, "self_use", "declared", now.Add(time.Hour), now.Add(3*time.Hour))
	declareWin(w2, "self_use", "declared", now.Add(3*time.Hour), now.Add(5*time.Hour))
	declareWin(w3, "self_use", "declared", now.Add(5*time.Hour), now.Add(6*time.Hour))
	declareWin(w5, "self_use", "cancelled", now.Add(-2*time.Hour), now.Add(-time.Hour))
	// The declared sellable history: a sold window covering [now-2h, now).
	declareWin("w_sold_"+suffix, "sold", "declared", now.Add(-2*time.Hour), now)
	// The past no_show window's event (what its transition would have
	// recorded; created in-window so it counts for the recompute).
	insertEvent(f.userID, strRef(nodeID), "no_show", w5, -5, now)

	// W1: the full happy drain lifecycle through the LIVE transitions.
	if ok, err := store.MarkWindowDraining(ctx, w1, now); err != nil || !ok {
		t.Fatalf("W1 MarkWindowDraining = %v, %v", ok, err)
	}
	if ok, err := store.ReportDrainComplete(ctx, nodeID, now); err != nil || !ok {
		t.Fatalf("W1 ReportDrainComplete = %v, %v", ok, err)
	}
	if ok, err := store.MarkSelfUseActive(ctx, w1, now); err != nil || !ok {
		t.Fatalf("W1 MarkSelfUseActive = %v, %v", ok, err)
	}
	if ok, err := store.MarkSelfUseCancelled(ctx, w1, now); err != nil || !ok {
		t.Fatalf("W1 MarkSelfUseCancelled = %v, %v", ok, err)
	}
	// W2: skipped the drain (declared -> active = no_show), on-time end.
	if ok, err := store.MarkSelfUseActive(ctx, w2, now); err != nil || !ok {
		t.Fatalf("W2 MarkSelfUseActive = %v, %v", ok, err)
	}
	if ok, err := store.MarkSelfUseCancelled(ctx, w2, now); err != nil || !ok {
		t.Fatalf("W2 MarkSelfUseCancelled = %v, %v", ok, err)
	}
	// W3: cancelled while never active/drained (no_show).
	if ok, err := store.MarkSelfUseCancelled(ctx, w3, now); err != nil || !ok {
		t.Fatalf("W3 MarkSelfUseCancelled = %v, %v", ok, err)
	}

	// Reruns of the guarded transitions are no-ops (one winner) and must not
	// re-record the events.
	if ok, err := store.MarkSelfUseActive(ctx, w1, now); err != nil || ok {
		t.Fatalf("W1 re-activate = %v, %v, want the no-op", ok, err)
	}
	if ok, err := store.ReportDrainComplete(ctx, nodeID, now); err != nil || ok {
		t.Fatalf("W1 duplicate drain-complete = %v, %v, want the no-op ack", ok, err)
	}

	// The admin dispute: one deduped violation + the audit row; the rerun is
	// an idempotent no-op (no second penalty). The audit principal is the
	// ACTING ADMIN (B3-09 / B3-06 low fix) — the disputed owner is never the
	// user_id.
	if ok, err := svc.RecordDispute(ctx, lessor.DisputeParams{
		AdminID: f.adminID, OwnerID: f.userID, NodeID: nodeID, RefID: "d_rep_" + suffix, Note: "admin dispute note",
	}); err != nil || !ok {
		t.Fatalf("RecordDispute = %v, %v", ok, err)
	}
	if ok, err := svc.RecordDispute(ctx, lessor.DisputeParams{
		AdminID: f.adminID, OwnerID: f.userID, NodeID: nodeID, RefID: "d_rep_" + suffix, Note: "admin dispute note",
	}); err != nil || ok {
		t.Fatalf("dispute rerun = %v, %v, want ok=false (deduped)", ok, err)
	}
	var disputeAudit, disputeOwnerAudit int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE user_id = $1 AND action = 'lessor.reputation_disputed'`,
		f.adminID).Scan(&disputeAudit); err != nil || disputeAudit != 1 {
		t.Fatalf("dispute audit rows for the acting admin = %d err=%v, want 1", disputeAudit, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE user_id = $1 AND action = 'lessor.reputation_disputed'`,
		f.userID).Scan(&disputeOwnerAudit); err != nil || disputeOwnerAudit != 0 {
		t.Fatalf("dispute audit rows for the disputed owner = %d err=%v, want 0 (the principal is the admin)", disputeOwnerAudit, err)
	}

	// The recorded event set (the fixed mapping + deltas, DECISIONS B3-06):
	// W1 accuracy + lead_time(started) + lead_time(ended), W2 no_show +
	// lead_time(ended), W3 no_show, W5 no_show (direct), dispute violation.
	var eventRows []string
	rows, err := pool.Query(ctx, `SELECT kind || '=' || delta::text || '@' || ref_id
		FROM lessor_reputation_events
		WHERE owner_id = $1 AND created_at >= $2
		ORDER BY ref_id, kind`, f.userID, now.Add(-30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			t.Fatal(err)
		}
		eventRows = append(eventRows, e)
	}
	rows.Close()
	wantEvents := []string{ // ordered like the query: ref_id, kind
		"violation=-10@d_rep_" + suffix,
		"accuracy=1@" + w1,
		"lead_time=1@" + w1 + "-ended",
		"lead_time=1@" + w1 + "-started",
		"no_show=-5@" + w2,
		"lead_time=1@" + w2 + "-ended",
		"no_show=-5@" + w3,
		"no_show=-5@" + w5,
	}
	if fmt.Sprint(eventRows) != fmt.Sprint(wantEvents) {
		t.Fatalf("events = %v, want %v", eventRows, wantEvents)
	}

	// Offline history: an active lease on the owned node with platform probe
	// samples down [now-45m, now) and up at now. The PLATFORM node's (owner
	// NULL) lease with the same down span must NOT be attributed to anyone.
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, node_id, state, period_start, period_end)
		VALUES ($1, $2, $3, 'cn-gd', $4, 'active', $5, $6)`,
		"ls_rep_"+suffix, f.walletID, f.agentID, nodeID, now, now.Add(30*24*time.Hour)); err != nil {
		t.Fatalf("seed lease: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sla_samples (lease_id, at, source, up)
		SELECT $1, ts, 'platform', ts >= $3
		FROM generate_series($2, $3, '1 minute'::interval) ts`,
		"ls_rep_"+suffix, now.Add(-45*time.Minute), now); err != nil {
		t.Fatalf("seed probe samples: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, node_id, state, period_start, period_end)
		VALUES ($1, $2, $3, 'cn-gd', $4, 'active', $5, $6)`,
		"ls_plat_"+suffix, f.walletID, f.agentID, "nd_claim_"+suffix, now, now.Add(30*24*time.Hour)); err != nil {
		t.Fatalf("seed platform lease: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sla_samples (lease_id, at, source, up)
		SELECT $1, ts, 'platform', FALSE
		FROM generate_series($2, $3, '1 minute'::interval) ts`,
		"ls_plat_"+suffix, now.Add(-45*time.Minute), now); err != nil {
		t.Fatalf("seed platform samples: %v", err)
	}

	// The rolling-window expiry case for the other actor: one in-window +1,
	// one 40-day-old +1 (must NOT count), no nodes -> uptime NULL.
	insertEvent(f.otherUser, nil, "accuracy", "old_"+suffix, 1, now.Add(-40*24*time.Hour))
	insertEvent(f.otherUser, nil, "accuracy", "new_"+suffix, 1, now)

	// TICK 1: every profile recomputed from scratch; both test owners written.
	res, err := svc.RunLessorReputation(ctx)
	if err != nil {
		t.Fatalf("RunLessorReputation: %v", err)
	}
	if res.Owners < 2 || res.Updated < 2 {
		t.Fatalf("tick 1 = %+v, want at least both test owners scanned + written", res)
	}

	// Primary profile: raw = 3 (W1) − 4 (W2) − 5 (W3) − 5 (W5) − 10 (dispute)
	// = −21 -> clamped to 0. Uptime: declared 2h (sold) − 1h (W5 no_show) −
	// 45m (offline) = 15m available -> 12.5000 (the platform node's down
	// span is not attributed to the owner).
	var score, uptime string
	var updatedAt time.Time
	if err := pool.QueryRow(ctx, `SELECT reputation_score::text, uptime_pct::text, updated_at
		FROM lessor_profiles WHERE user_id = $1`, f.userID).Scan(&score, &uptime, &updatedAt); err != nil {
		t.Fatalf("query profile: %v", err)
	}
	if score != "0" || uptime != "12.5000" {
		t.Fatalf("profile = score %s uptime %s, want 0 / 12.5000", score, uptime)
	}

	// Other actor's profile: exactly the IN-WINDOW +1 counts (the 40-day-old
	// event never does); no declared sellable seconds -> uptime NULL.
	var otherScore, otherUptimeText string
	if err := pool.QueryRow(ctx, `SELECT reputation_score::text, coalesce(uptime_pct::text, 'NULL')
		FROM lessor_profiles WHERE user_id = $1`, f.otherUser).Scan(&otherScore, &otherUptimeText); err != nil {
		t.Fatalf("query other profile: %v", err)
	}
	if otherScore != "1" || otherUptimeText != "NULL" {
		t.Fatalf("other profile = score %s uptime %s, want 1 / NULL", otherScore, otherUptimeText)
	}

	// TICK 2 (same clock): idempotent rerun — nothing changes, no write.
	res2, err := svc.RunLessorReputation(ctx)
	if err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if res2.Updated != 0 {
		t.Fatalf("tick 2 = %+v, want no profile writes (idempotent)", res2)
	}
	var updatedAt2 time.Time
	if err := pool.QueryRow(ctx, `SELECT updated_at FROM lessor_profiles WHERE user_id = $1`, f.userID).
		Scan(&updatedAt2); err != nil {
		t.Fatal(err)
	}
	if !updatedAt.Equal(updatedAt2) {
		t.Fatalf("rerun touched updated_at: %s -> %s", updatedAt, updatedAt2)
	}
}
