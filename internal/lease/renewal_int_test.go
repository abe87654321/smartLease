package lease_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
)

type activeRenewalFixture struct {
	leaseFixture
	leaseID     string
	contractID  string
	holdID      string
	periodStart time.Time
	periodEnd   time.Time
}

type renewalDueFixture struct {
	leaseFixture
	leaseID            string
	contractID         string
	previousHoldID     string
	currentHoldID      string
	periodStart        time.Time
	currentPeriodStart time.Time
	periodEnd          time.Time
}

func seedActiveRenewalLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix, balance string, pol policy.Policy, start time.Time, periodDays int) activeRenewalFixture {
	t.Helper()
	f := seedLeaseFixture(t, ctx, pool, suffix, balance, pol, start)
	clockNow := start
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
	in := leaseCreateInput(f)
	in.PeriodDays = periodDays
	draft, err := svc.Create(ctx, in)
	if err != nil || draft.Pending {
		t.Fatalf("Create renewal fixture: %+v err=%v", draft, err)
	}
	sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
	signed, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig})
	if err != nil {
		t.Fatalf("Sign renewal fixture: %v", err)
	}
	if _, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: draft.LeaseID, ExpectedVersion: 1, Trigger: lease.TriggerSchedulingOK,
	}); err != nil {
		t.Fatalf("Transition scheduling_ok: %v", err)
	}
	if _, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: draft.LeaseID, ExpectedVersion: 2, Trigger: lease.TriggerHealthcheckPass,
	}); err != nil {
		t.Fatalf("Transition healthcheck_pass: %v", err)
	}
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	return activeRenewalFixture{
		leaseFixture: f,
		leaseID:      draft.LeaseID,
		contractID:   draft.Contract.ContractID,
		holdID:       signed.HoldID,
		periodStart:  start.UTC(),
		periodEnd:    start.In(loc).AddDate(0, 0, periodDays).UTC(),
	}
}

// seedRenewalDueLease builds a lease whose first period completed with
// prevCharges of rental charges and whose current (second) period is open and
// due for renewal evaluation (period_end - 24h == currentPeriodStart).
func seedRenewalDueLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix, initialBalance string, pol policy.Policy, start time.Time, prevCharges string) renewalDueFixture {
	t.Helper()
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	base := seedActiveRenewalLease(t, ctx, pool, suffix, initialBalance, pol, start, 1)
	currentStart := start.In(loc).AddDate(0, 0, 1).UTC()
	currentEnd := start.In(loc).AddDate(0, 0, 2).UTC()
	if _, err := pool.Exec(ctx, `INSERT INTO charges (
		id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq
	) VALUES ($1, $2, 'rental_hour', $3::numeric, 'CNY', $4, $5, 1)`,
		"chprev_"+suffix, base.leaseID, prevCharges, base.periodStart, currentStart); err != nil {
		t.Fatalf("insert previous period charge: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE holds SET captured = $2::numeric, status = 'released' WHERE id = $1`,
		base.holdID, prevCharges); err != nil {
		t.Fatalf("close previous hold: %v", err)
	}
	// Wallet after previous period charges/release and reserving the current hold.
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = $2::numeric - $3::numeric - 69, held = 69 WHERE id = $1`,
		base.walletID, initialBalance, prevCharges); err != nil {
		t.Fatalf("set due wallet balances: %v", err)
	}
	hold2ID := "hd2_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO holds (
		id, lease_id, wallet_id, amount, currency, period_start, period_end, status, captured, period_days
	) VALUES ($1, $2, $3, 69, 'CNY', $4, $5, 'open', 0, 1)`,
		hold2ID, base.leaseID, base.walletID, currentStart, currentEnd); err != nil {
		t.Fatalf("insert current hold: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET period_end = $2, period_days = 1, version = 4 WHERE id = $1`,
		base.leaseID, currentEnd); err != nil {
		t.Fatalf("set due lease period: %v", err)
	}
	return renewalDueFixture{
		leaseFixture:       base.leaseFixture,
		leaseID:            base.leaseID,
		contractID:         base.contractID,
		previousHoldID:     base.holdID,
		currentHoldID:      hold2ID,
		periodStart:        base.periodStart,
		currentPeriodStart: currentStart,
		periodEnd:          currentEnd,
	}
}

func seedSLASample(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID string, at time.Time, up bool) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO sla_samples (lease_id, at, source, up, rtt_ms)
		VALUES ($1, $2, 'platform', $3, 10)`, leaseID, at, up); err != nil {
		t.Fatalf("insert SLA sample: %v", err)
	}
}

func assertRenewalLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID, wantState string, wantVersion int, wantPeriodEnd time.Time, wantPeriodDays int) {
	t.Helper()
	var state string
	var version, periodDays int
	var periodEnd time.Time
	if err := pool.QueryRow(ctx, `SELECT state, version, period_end, period_days FROM leases WHERE id = $1`, leaseID).
		Scan(&state, &version, &periodEnd, &periodDays); err != nil {
		t.Fatalf("query lease: %v", err)
	}
	if state != wantState || version != wantVersion || !periodEnd.Equal(wantPeriodEnd) || periodDays != wantPeriodDays {
		t.Fatalf("lease state=%s version=%d period_end=%v period_days=%d, want %s/%d/%v/%d",
			state, version, periodEnd, periodDays, wantState, wantVersion, wantPeriodEnd, wantPeriodDays)
	}
}

func assertRenewalHold(t *testing.T, ctx context.Context, pool *pgxpool.Pool, holdID, wantStatus, wantAmount, wantCaptured string) {
	t.Helper()
	var status, amount, captured string
	if err := pool.QueryRow(ctx, `SELECT status, amount::text, captured::text FROM holds WHERE id = $1`, holdID).
		Scan(&status, &amount, &captured); err != nil {
		t.Fatalf("query hold: %v", err)
	}
	if status != wantStatus || amount != wantAmount || captured != wantCaptured {
		t.Fatalf("hold %s status=%s amount=%s captured=%s, want %s/%s/%s", holdID, status, amount, captured, wantStatus, wantAmount, wantCaptured)
	}
}

func approveRenewalConfirmation(t *testing.T, ctx context.Context, pool *pgxpool.Pool, confID, userID, token string, now time.Time) {
	t.Helper()
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, confID, now); err != nil {
		t.Fatalf("approve confirmation: %v", err)
	}
	hash := sha256.Sum256([]byte(token))
	if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
		VALUES ($1, $2, $3, $4)`, hash[:], confID, userID, now.Add(15*time.Minute)); err != nil {
		t.Fatalf("insert human token: %v", err)
	}
}

func newRenewalService(t *testing.T, pool *pgxpool.Pool, now func() time.Time) *lease.Service {
	t.Helper()
	svc, err := lease.NewRenewalService(pool, pricing.DefaultCatalog(), lease.Config{
		AppBaseURL: "https://app.ql.example/",
		Now:        now,
	})
	if err != nil {
		t.Fatalf("NewRenewalService: %v", err)
	}
	return svc
}

func TestInt_RenewalAutoRenewsWithinCapsAndExtendsPeriod(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	suffix := fmt.Sprintf("renewauto%d", time.Now().UnixNano())
	due := seedRenewalDueLease(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), start, "66.40")
	seedSLASample(t, ctx, pool, due.leaseID, start.Add(12*time.Hour), true)
	assertWallet(t, ctx, pool, due.walletID, "864.600000", "69.000000")

	clockNow := due.periodEnd.Add(-24 * time.Hour)
	svc := newRenewalService(t, pool, func() time.Time { return clockNow })
	results, err := svc.RunRenewalEvaluation(ctx)
	if err != nil {
		t.Fatalf("RunRenewalEvaluation: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	res := results[0]
	newPeriodEnd := due.periodEnd.In(loc).AddDate(0, 0, 1).UTC()
	if res.LeaseID != due.leaseID || res.Action != "renewed" || res.Mode != "auto" ||
		res.ReasonCode != lease.ReasonRenewalAllowed || res.RenewPeriodDays != 1 ||
		res.Hold.ValueString() != "69.00" || !strings.HasPrefix(res.HoldID, "hd_") ||
		!res.PeriodStart.Equal(due.periodEnd) || !res.PeriodEnd.Equal(newPeriodEnd) || res.LedgerSeq < 1 {
		t.Fatalf("auto renewal result = %+v", res)
	}
	assertRenewalLease(t, ctx, pool, due.leaseID, lease.StateActive, 5, newPeriodEnd, 1)
	assertRenewalHold(t, ctx, pool, due.previousHoldID, "released", "69.000000", "66.400000")
	assertRenewalHold(t, ctx, pool, due.currentHoldID, "open", "69.000000", "0.000000")
	assertRenewalHold(t, ctx, pool, res.HoldID, "open", "69.000000", "0.000000")
	assertWallet(t, ctx, pool, due.walletID, "795.600000", "138.000000")

	var ledgerKind, ledgerBody string
	if err := pool.QueryRow(ctx, `SELECT kind, body::text FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`, res.LedgerSeq).
		Scan(&ledgerKind, &ledgerBody); err != nil {
		t.Fatalf("query lease.renewed ledger: %v", err)
	}
	if ledgerKind != "lease.renewed" || !strings.Contains(ledgerBody, due.leaseID) || !strings.Contains(ledgerBody, "69.00") {
		t.Fatalf("lease.renewed ledger = %q %s", ledgerKind, ledgerBody)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", res.LedgerSeq, res.LedgerSeq); err != nil {
		t.Fatalf("VerifyRegion renewal: %v", err)
	}
	var eventPayload string
	if err := pool.QueryRow(ctx, `SELECT payload::text FROM events
		WHERE wallet_id = $1 AND type = 'lease.renewed' ORDER BY id DESC LIMIT 1`, due.walletID).Scan(&eventPayload); err != nil {
		t.Fatalf("query lease.renewed event: %v", err)
	}
	if !strings.Contains(eventPayload, due.leaseID) || !strings.Contains(eventPayload, "69.00") {
		t.Fatalf("lease.renewed event payload = %s", eventPayload)
	}
	var auditResult string
	var auditSeq int64
	if err := pool.QueryRow(ctx, `SELECT result, ledger_seq FROM audit_log
		WHERE agent_id = $1 AND action = 'lease.renewed' ORDER BY id DESC LIMIT 1`, due.agentID).
		Scan(&auditResult, &auditSeq); err != nil {
		t.Fatalf("query lease.renewed audit: %v", err)
	}
	if auditResult != "auto" || auditSeq != res.LedgerSeq {
		t.Fatalf("audit result=%q seq=%d, want auto/%d", auditResult, auditSeq, res.LedgerSeq)
	}

	// Rerun is a no-op: the extended period is no longer in the notice window.
	results, err = svc.RunRenewalEvaluation(ctx)
	if err != nil {
		t.Fatalf("RunRenewalEvaluation rerun: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("rerun results = %+v, want none", results)
	}
	var holdCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, due.leaseID).Scan(&holdCount); err != nil || holdCount != 3 {
		t.Fatalf("holds after rerun = %d err=%v, want 3", holdCount, err)
	}
	assertWallet(t, ctx, pool, due.walletID, "795.600000", "138.000000")
}

func TestInt_RenewalAutoFallbackConfirmationAndApprovedRenewWithMTDDrift(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	suffix := fmt.Sprintf("renewfallback%d", time.Now().UnixNano())
	pol := leaseTestPolicy()
	pol.Renewal.IfLastPeriodActualCostPerDayLe = "60.00"
	due := seedRenewalDueLease(t, ctx, pool, suffix, "1000.00", pol, start, "66.40")
	seedSLASample(t, ctx, pool, due.leaseID, start.Add(12*time.Hour), true)
	assertWallet(t, ctx, pool, due.walletID, "864.600000", "69.000000")

	clockNow := due.periodEnd.Add(-24 * time.Hour)
	svc := newRenewalService(t, pool, func() time.Time { return clockNow })
	results, err := svc.RunRenewalEvaluation(ctx)
	if err != nil {
		t.Fatalf("RunRenewalEvaluation: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %+v, want 1", results)
	}
	res := results[0]
	newPeriodEnd := due.periodEnd.In(loc).AddDate(0, 0, 1).UTC()
	if res.Action != "pending_confirmation" || res.Mode != "auto" ||
		res.ReasonCode != lease.ReasonCostConditionUnmet || res.RenewPeriodDays != 1 ||
		res.Hold.ValueString() != "69.00" || !strings.HasPrefix(res.ConfirmationID, "cf_") ||
		!res.Deadline.Equal(due.periodEnd) || res.VerificationURI != "https://app.ql.example/confirm/"+res.ConfirmationID ||
		!strings.HasPrefix(res.QR, "data:image/png;base64,") ||
		!res.PeriodStart.Equal(due.periodEnd) || !res.PeriodEnd.Equal(newPeriodEnd) || res.LedgerSeq < 1 {
		t.Fatalf("fallback result = %+v", res)
	}
	assertRenewalLease(t, ctx, pool, due.leaseID, lease.StateExpiring, 5, due.periodEnd, 1)
	assertRenewalHold(t, ctx, pool, due.previousHoldID, "released", "69.000000", "66.400000")
	assertRenewalHold(t, ctx, pool, due.currentHoldID, "open", "69.000000", "0.000000")
	assertWallet(t, ctx, pool, due.walletID, "864.600000", "69.000000")

	var confStatus, confKind, subjectText string
	var subjectHash []byte
	if err := pool.QueryRow(ctx, `SELECT status, kind, subject::text, subject_hash FROM confirmations WHERE id = $1`, res.ConfirmationID).
		Scan(&confStatus, &confKind, &subjectText, &subjectHash); err != nil {
		t.Fatalf("query renewal confirmation: %v", err)
	}
	if confStatus != "pending" || confKind != "renew" || len(subjectHash) != 32 ||
		!strings.Contains(subjectText, due.leaseID) || !strings.Contains(subjectText, "69.00") ||
		!strings.Contains(subjectText, due.periodEnd.UTC().Format(time.RFC3339)) ||
		!strings.Contains(subjectText, newPeriodEnd.UTC().Format(time.RFC3339)) {
		t.Fatalf("renewal confirmation status=%s kind=%s subject=%s", confStatus, confKind, subjectText)
	}
	var expiringKind string
	if err := pool.QueryRow(ctx, `SELECT kind FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`, res.LedgerSeq).
		Scan(&expiringKind); err != nil || expiringKind != "lease.expiring" {
		t.Fatalf("expiring ledger kind=%q err=%v", expiringKind, err)
	}
	var holdCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, due.leaseID).Scan(&holdCount); err != nil || holdCount != 2 {
		t.Fatalf("holds after pending = %d err=%v, want 2", holdCount, err)
	}
	// Rerun skips because the lease is expiring and a confirmation exists.
	results, err = svc.RunRenewalEvaluation(ctx)
	if err != nil || len(results) != 0 {
		t.Fatalf("rerun results=%+v err=%v, want none", results, err)
	}

	// Unrelated usage activity changes month-to-date between approval and retry;
	// informational MonthToDateAfter drift must not invalidate the approval.
	if _, err := pool.Exec(ctx, `INSERT INTO charges (
		id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq
	) VALUES ($1, $2, 'usage', 10.00, 'CNY', $3, $4, 1)`,
		"chusage_"+suffix, due.leaseID, clockNow, clockNow.Add(time.Hour)); err != nil {
		t.Fatalf("insert usage charge for MTD drift: %v", err)
	}
	const token = "qht_renewal_test_token"
	approveRenewalConfirmation(t, ctx, pool, res.ConfirmationID, due.userID, token, clockNow)
	renewed, err := svc.Renew(ctx, lease.RenewInput{
		LeaseID:        due.leaseID,
		AgentID:        due.agentID,
		ConfirmationID: res.ConfirmationID,
		HumanToken:     token,
	})
	if err != nil {
		t.Fatalf("Renew with MTD drift: %v", err)
	}
	if renewed.Action != "renewed" || renewed.Mode != "auto" || renewed.ReasonCode != lease.ReasonRenewalApproved ||
		renewed.RenewPeriodDays != 1 || renewed.Hold.ValueString() != "69.00" ||
		!strings.HasPrefix(renewed.HoldID, "hd_") || renewed.ConfirmationID != res.ConfirmationID ||
		!renewed.PeriodStart.Equal(due.periodEnd) || !renewed.PeriodEnd.Equal(newPeriodEnd) || renewed.LedgerSeq < 1 {
		t.Fatalf("approved renewal result = %+v", renewed)
	}
	assertRenewalLease(t, ctx, pool, due.leaseID, lease.StateActive, 6, newPeriodEnd, 1)
	assertRenewalHold(t, ctx, pool, due.currentHoldID, "open", "69.000000", "0.000000")
	assertRenewalHold(t, ctx, pool, renewed.HoldID, "open", "69.000000", "0.000000")
	assertWallet(t, ctx, pool, due.walletID, "795.600000", "138.000000")
	if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, res.ConfirmationID).Scan(&confStatus); err != nil || confStatus != "consumed" {
		t.Fatalf("confirmation status after Renew = %q err=%v, want consumed", confStatus, err)
	}
	var tokenUsed bool
	if err := pool.QueryRow(ctx, `SELECT used_at IS NOT NULL FROM human_tokens WHERE confirmation_id = $1`, res.ConfirmationID).Scan(&tokenUsed); err != nil || !tokenUsed {
		t.Fatalf("human token used=%v err=%v, want true", tokenUsed, err)
	}
	var auditResult string
	var auditSeq int64
	if err := pool.QueryRow(ctx, `SELECT result, ledger_seq FROM audit_log
		WHERE agent_id = $1 AND action = 'lease.renewed' ORDER BY id DESC LIMIT 1`, due.agentID).
		Scan(&auditResult, &auditSeq); err != nil {
		t.Fatalf("query approved renewal audit: %v", err)
	}
	if auditResult != "ask" || auditSeq != renewed.LedgerSeq {
		t.Fatalf("approved renewal audit result=%q seq=%d, want ask/%d", auditResult, auditSeq, renewed.LedgerSeq)
	}
}

func TestInt_RenewalAskModeAndCapsFallbacks(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)

	t.Run("ask mode always needs confirmation", func(t *testing.T) {
		suffix := fmt.Sprintf("renewask%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Renewal.Mode = "ask"
		due := seedRenewalDueLease(t, ctx, pool, suffix, "1000.00", pol, start, "60.00")
		clockNow := due.currentPeriodStart
		svc := newRenewalService(t, pool, func() time.Time { return clockNow })
		results, err := svc.RunRenewalEvaluation(ctx)
		if err != nil || len(results) != 1 {
			t.Fatalf("RunRenewalEvaluation results=%+v err=%v", results, err)
		}
		res := results[0]
		if res.Action != "pending_confirmation" || res.Mode != "ask" ||
			res.ReasonCode != lease.ReasonRenewalAsk || !strings.HasPrefix(res.ConfirmationID, "cf_") {
			t.Fatalf("ask result = %+v", res)
		}
		assertRenewalLease(t, ctx, pool, due.leaseID, lease.StateExpiring, 5, due.periodEnd, 1)
		assertRenewalHold(t, ctx, pool, due.currentHoldID, "open", "69.000000", "0.000000")
		assertWallet(t, ctx, pool, due.walletID, "871.000000", "69.000000")
	})

	t.Run("max_cost_per_renewal exceeded needs confirmation", func(t *testing.T) {
		suffix := fmt.Sprintf("renewmaxcost%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Renewal.MaxCostPerRenewal = "50.00"
		due := seedRenewalDueLease(t, ctx, pool, suffix, "1000.00", pol, start, "60.00")
		seedSLASample(t, ctx, pool, due.leaseID, start.Add(12*time.Hour), true)
		clockNow := due.currentPeriodStart
		svc := newRenewalService(t, pool, func() time.Time { return clockNow })
		results, err := svc.RunRenewalEvaluation(ctx)
		if err != nil || len(results) != 1 {
			t.Fatalf("RunRenewalEvaluation results=%+v err=%v", results, err)
		}
		if results[0].Action != "pending_confirmation" || results[0].ReasonCode != lease.ReasonMaxCostExceeded {
			t.Fatalf("max cost result = %+v", results[0])
		}
		var holdCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, due.leaseID).Scan(&holdCount); err != nil || holdCount != 2 {
			t.Fatalf("holds after max cost fallback = %d err=%v, want 2", holdCount, err)
		}
	})

	t.Run("monthly cap exceeded needs confirmation", func(t *testing.T) {
		suffix := fmt.Sprintf("renewmonthly%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Caps.SpendPerMonthMax = "100.00"
		due := seedRenewalDueLease(t, ctx, pool, suffix, "1000.00", pol, start, "60.00")
		seedSLASample(t, ctx, pool, due.leaseID, start.Add(12*time.Hour), true)
		clockNow := due.currentPeriodStart
		svc := newRenewalService(t, pool, func() time.Time { return clockNow })
		results, err := svc.RunRenewalEvaluation(ctx)
		if err != nil || len(results) != 1 {
			t.Fatalf("RunRenewalEvaluation results=%+v err=%v", results, err)
		}
		if results[0].Action != "pending_confirmation" || results[0].ReasonCode != lease.ReasonOverMonthlyCap {
			t.Fatalf("monthly cap result = %+v", results[0])
		}
	})

	t.Run("pending contract proposal needs confirmation", func(t *testing.T) {
		suffix := fmt.Sprintf("renewproposal%d", time.Now().UnixNano())
		due := seedRenewalDueLease(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), start, "60.00")
		seedSLASample(t, ctx, pool, due.leaseID, start.Add(12*time.Hour), true)
		if _, err := pool.Exec(ctx, `INSERT INTO contract_proposals (
			id, lease_id, body, status, deadline, created_at
		) VALUES ($1, $2, '{}'::jsonb, 'pending', $3, $4)`,
			"cp_"+suffix, due.leaseID, start.Add(72*time.Hour), start); err != nil {
			t.Fatalf("insert contract proposal: %v", err)
		}
		clockNow := due.currentPeriodStart
		svc := newRenewalService(t, pool, func() time.Time { return clockNow })
		results, err := svc.RunRenewalEvaluation(ctx)
		if err != nil || len(results) != 1 {
			t.Fatalf("RunRenewalEvaluation results=%+v err=%v", results, err)
		}
		if results[0].Action != "pending_confirmation" || results[0].ReasonCode != lease.ReasonContractProposed {
			t.Fatalf("contract proposal result = %+v", results[0])
		}
	})

	t.Run("missing SLA samples fails closed to confirmation", func(t *testing.T) {
		suffix := fmt.Sprintf("renewslamissing%d", time.Now().UnixNano())
		due := seedRenewalDueLease(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), start, "60.00")
		clockNow := due.currentPeriodStart
		svc := newRenewalService(t, pool, func() time.Time { return clockNow })
		results, err := svc.RunRenewalEvaluation(ctx)
		if err != nil || len(results) != 1 {
			t.Fatalf("RunRenewalEvaluation results=%+v err=%v", results, err)
		}
		if results[0].Action != "pending_confirmation" || results[0].ReasonCode != lease.ReasonSLAConditionUnmet {
			t.Fatalf("missing SLA result = %+v", results[0])
		}
	})

	t.Run("existing renewal confirmation dedup guard skips lease", func(t *testing.T) {
		suffix := fmt.Sprintf("renewdedup%d", time.Now().UnixNano())
		due := seedRenewalDueLease(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), start, "60.00")
		seedSLASample(t, ctx, pool, due.leaseID, start.Add(12*time.Hour), true)
		clockNow := due.currentPeriodStart
		if _, err := pool.Exec(ctx, `INSERT INTO confirmations (
			id, agent_id, kind, subject, subject_hash, status, deadline, created_at
		) VALUES ($1, $2, 'renew',
			jsonb_build_object('lease_id', $3::text, 'current_period_end', $4::text),
			$5, 'pending', $6, $7)`,
			"cf_dedup_"+suffix, due.agentID, due.leaseID,
			due.periodEnd.UTC().Format(time.RFC3339), make([]byte, 32), due.periodEnd, clockNow); err != nil {
			t.Fatalf("insert dedup confirmation: %v", err)
		}
		svc := newRenewalService(t, pool, func() time.Time { return clockNow })
		results, err := svc.RunRenewalEvaluation(ctx)
		if err != nil || len(results) != 0 {
			t.Fatalf("dedup results=%+v err=%v, want none", results, err)
		}
		assertRenewalLease(t, ctx, pool, due.leaseID, lease.StateActive, 4, due.periodEnd, 1)
		var confCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM confirmations WHERE agent_id = $1`, due.agentID).Scan(&confCount); err != nil || confCount != 1 {
			t.Fatalf("confirmations after dedup = %d err=%v, want 1", confCount, err)
		}
	})
}

func TestInt_RenewalOffAndStopAfterExpireThenGraceSettlesAndTerminates(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)

	cases := []struct {
		name       string
		mutate     func(*policy.Policy)
		wantReason string
	}{
		{
			name: "mode off",
			mutate: func(p *policy.Policy) {
				p.Renewal.Mode = "off"
			},
			wantReason: lease.ReasonRenewalOff,
		},
		{
			name: "stop_after reached",
			mutate: func(p *policy.Policy) {
				p.Renewal.StopAfter = "2026-12-18"
			},
			wantReason: lease.ReasonStopAfterReached,
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			suffix := fmt.Sprintf("renewoff%d%d", time.Now().UnixNano(), i)
			pol := leaseTestPolicy()
			tc.mutate(&pol)
			f := seedActiveRenewalLease(t, ctx, pool, suffix, "1000.00", pol, start, 1)
			clockNow := start
			svc := newRenewalService(t, pool, func() time.Time { return clockNow })
			results, err := svc.RunRenewalEvaluation(ctx)
			if err != nil || len(results) != 1 {
				t.Fatalf("RunRenewalEvaluation results=%+v err=%v", results, err)
			}
			res := results[0]
			if res.Action != "expiring" || res.ReasonCode != tc.wantReason || res.LedgerSeq < 1 {
				t.Fatalf("expire result = %+v", res)
			}
			assertRenewalLease(t, ctx, pool, f.leaseID, lease.StateExpiring, 4, f.periodEnd, 1)
			var confCount int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM confirmations WHERE agent_id = $1`, f.agentID).Scan(&confCount); err != nil || confCount != 0 {
				t.Fatalf("confirmations after expire = %d err=%v, want 0", confCount, err)
			}
			assertRenewalHold(t, ctx, pool, f.holdID, "open", "69.000000", "0.000000")

			// Not yet past grace: timer leaves lease expiring.
			clockNow = f.periodEnd.Add(lease.GracePeriod - time.Minute)
			timerResults, err := svc.RunLeaseTimers(ctx)
			if err != nil || len(timerResults) != 0 {
				t.Fatalf("early timers results=%+v err=%v, want none", timerResults, err)
			}
			// Past grace with billing delayed (hold still open): timer settles
			// the hold (24h TOU charges + remainder release) and terminates.
			clockNow = f.periodEnd.Add(lease.GracePeriod)
			timerResults, err = svc.RunLeaseTimers(ctx)
			if err != nil || len(timerResults) != 1 {
				t.Fatalf("timers results=%+v err=%v, want 1", timerResults, err)
			}
			tr := timerResults[0]
			if tr.From != lease.StateExpiring || tr.To != lease.StateTerminated ||
				tr.EventType != "lease.terminated" || tr.Version != 5 || tr.LedgerSeq < 1 {
				t.Fatalf("grace termination = %+v", tr)
			}
			assertRenewalLease(t, ctx, pool, f.leaseID, lease.StateTerminated, 5, f.periodEnd, 1)
			assertRenewalHold(t, ctx, pool, f.holdID, "released", "69.000000", "58.720000")
			assertWallet(t, ctx, pool, f.walletID, "941.280000", "0.000000")
			var chargeCount int
			var chargeSum string
			if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(amount), 0)::text
				FROM charges WHERE lease_id = $1 AND kind = 'rental_hour'`, f.leaseID).Scan(&chargeCount, &chargeSum); err != nil {
				t.Fatal(err)
			}
			if chargeCount != 24 || chargeSum != "58.720000" {
				t.Fatalf("grace charges count=%d sum=%s, want 24 / 58.720000", chargeCount, chargeSum)
			}
			if err := ledger.VerifyRegion(ctx, pool, "cn-gd", tr.LedgerSeq, tr.LedgerSeq); err != nil {
				t.Fatalf("VerifyRegion terminated: %v", err)
			}
			var eventCount, ledgerCount int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM events
				WHERE wallet_id = $1 AND type = 'lease.terminated' AND payload->>'lease_id' = $2`,
				f.walletID, f.leaseID).Scan(&eventCount); err != nil || eventCount != 1 {
				t.Fatalf("lease.terminated events = %d err=%v, want 1", eventCount, err)
			}
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, f.leaseID).Scan(&ledgerCount); err != nil || ledgerCount != 30 {
				t.Fatalf("ledger entries for lease = %d err=%v, want 30", ledgerCount, err)
			}
		})
	}
}

func TestInt_RenewalEvaluatorResilienceCorruptLeaseDoesNotBlockHealthy(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	nanos := time.Now().UnixNano()

	// Lexicographically first lease has no open hold (stuck active past end).
	corruptSuffix := fmt.Sprintf("0corrupt%d", nanos)
	corrupt := seedActiveRenewalLease(t, ctx, pool, corruptSuffix, "1000.00", leaseTestPolicy(), start, 1)
	if _, err := pool.Exec(ctx, `DELETE FROM holds WHERE lease_id = $1`, corrupt.leaseID); err != nil {
		t.Fatalf("delete corrupt hold: %v", err)
	}
	// Healthy due lease in the same pass.
	healthySuffix := fmt.Sprintf("1healthy%d", nanos)
	healthy := seedRenewalDueLease(t, ctx, pool, healthySuffix, "1000.00", leaseTestPolicy(), start, "60.00")
	seedSLASample(t, ctx, pool, healthy.leaseID, start.Add(12*time.Hour), true)

	clockNow := start.Add(24 * time.Hour)
	svc := newRenewalService(t, pool, func() time.Time { return clockNow })
	results, err := svc.RunRenewalEvaluation(ctx)
	if !errors.Is(err, billing.ErrNoOpenHold) {
		t.Fatalf("RunRenewalEvaluation err = %v, want joined ErrNoOpenHold", err)
	}
	if len(results) != 1 || results[0].LeaseID != healthy.leaseID || results[0].Action != "renewed" {
		t.Fatalf("healthy results = %+v, want healthy auto renewal", results)
	}
	newHealthyEnd := healthy.periodEnd.In(loc).AddDate(0, 0, 1).UTC()
	assertRenewalLease(t, ctx, pool, healthy.leaseID, lease.StateActive, 5, newHealthyEnd, 1)
	assertRenewalLease(t, ctx, pool, corrupt.leaseID, lease.StateActive, 3, corrupt.periodEnd, 1)
}

// A lease the evaluator reaches only after billing has settled its ended period
// (for example after a worker outage) must end instead of staying active and
// unbilled, whatever its renewal mode.
func TestInt_RenewalEndsLeaseSettledBeforeEvaluation(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	for _, mode := range []string{"off", "ask", "auto"} {
		t.Run(mode, func(t *testing.T) {
			pol := leaseTestPolicy()
			pol.Renewal.Mode = mode
			f := seedActiveRenewalLease(t, ctx, pool, fmt.Sprintf("late%s%d", mode, time.Now().UnixNano()), "1000.00", pol, start, 1)
			clockNow := f.periodEnd.Add(5 * time.Minute)
			now := func() time.Time { return clockNow }
			billingSvc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: now})
			if err != nil {
				t.Fatalf("billing.NewService: %v", err)
			}
			svc := newRenewalService(t, pool, now)
			moneyState := func() string {
				t.Helper()
				var s string
				if err := pool.QueryRow(ctx, `SELECT w.balance::text || '/' || w.held::text || '/' ||
					(SELECT count(*) FROM charges WHERE lease_id = $2) || '/' ||
					(SELECT count(*) FROM holds WHERE lease_id = $2 AND status = 'open')
					FROM wallets w WHERE w.id = $1`, f.walletID, f.leaseID).Scan(&s); err != nil {
					t.Fatalf("query money state: %v", err)
				}
				return s
			}

			settled, err := billingSvc.RunHourly(ctx)
			if err != nil || len(settled) != 1 || !settled[0].PeriodClosed {
				t.Fatalf("RunHourly = %+v err=%v, want the period closed", settled, err)
			}
			before := moneyState()

			results, err := svc.RunRenewalEvaluation(ctx)
			if err != nil || len(results) != 1 || results[0].LeaseID != f.leaseID ||
				results[0].Action != "expiring" || results[0].ReasonCode != lease.ReasonPeriodEnded {
				t.Fatalf("RunRenewalEvaluation = %+v err=%v, want expiring/%s", results, err, lease.ReasonPeriodEnded)
			}
			if results, err := svc.RunRenewalEvaluation(ctx); err != nil || len(results) != 0 {
				t.Fatalf("second RunRenewalEvaluation = %+v err=%v, want none", results, err)
			}
			if trs, err := svc.RunLeaseTimers(ctx); err != nil || len(trs) != 0 {
				t.Fatalf("RunLeaseTimers in grace = %+v err=%v, want none", trs, err)
			}
			clockNow = f.periodEnd.Add(lease.GracePeriod)
			trs, err := svc.RunLeaseTimers(ctx)
			if err != nil || len(trs) != 1 || trs[0].LeaseID != f.leaseID || trs[0].To != lease.StateTerminated {
				t.Fatalf("RunLeaseTimers after grace = %+v err=%v, want terminated", trs, err)
			}
			// Ending the lease moves no money and creates no confirmation.
			if after := moneyState(); after != before {
				t.Fatalf("balance/held/charges/open holds = %s, want unchanged %s", after, before)
			}
			var confirmations int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM confirmations WHERE subject->>'lease_id' = $1`, f.leaseID).Scan(&confirmations); err != nil || confirmations != 0 {
				t.Fatalf("confirmations = %d err=%v, want 0", confirmations, err)
			}
		})
	}
}

func TestInt_RenewalRenewRejectsPolicyChange(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	suffix := fmt.Sprintf("renewpolicy%d", time.Now().UnixNano())
	pol := leaseTestPolicy()
	pol.Renewal.IfLastPeriodActualCostPerDayLe = "55.00"
	due := seedRenewalDueLease(t, ctx, pool, suffix, "1000.00", pol, start, "60.00")
	seedSLASample(t, ctx, pool, due.leaseID, start.Add(12*time.Hour), true)
	clockNow := due.currentPeriodStart
	svc := newRenewalService(t, pool, func() time.Time { return clockNow })
	results, err := svc.RunRenewalEvaluation(ctx)
	if err != nil || len(results) != 1 || results[0].Action != "pending_confirmation" {
		t.Fatalf("RunRenewalEvaluation results=%+v err=%v", results, err)
	}
	res := results[0]
	const token = "qht_policy_change_token"
	approveRenewalConfirmation(t, ctx, pool, res.ConfirmationID, due.userID, token, clockNow)

	// Policy advances to version 2 after the confirmation was created.
	pol2 := leaseTestPolicy()
	pol2.Agent = due.agentID
	pol2.Version = 2
	pol2.Renewal.IfLastPeriodActualCostPerDayLe = "55.00"
	body, hash, err := policy.CanonicalBody(pol2)
	if err != nil {
		t.Fatalf("CanonicalBody policy v2: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, 2, $2, $3::jsonb, $4, $5)`, due.policyID, due.agentID, string(body), hash[:], clockNow); err != nil {
		t.Fatalf("insert policy v2: %v", err)
	}

	if _, err := svc.Renew(ctx, lease.RenewInput{
		LeaseID:        due.leaseID,
		AgentID:        due.agentID,
		ConfirmationID: res.ConfirmationID,
		HumanToken:     token,
	}); !errors.Is(err, lease.ErrConfirmationMismatch) {
		t.Fatalf("Renew after policy change err = %v, want ErrConfirmationMismatch", err)
	}
	assertRenewalLease(t, ctx, pool, due.leaseID, lease.StateExpiring, 5, due.periodEnd, 1)
	var holdCount, confCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, due.leaseID).Scan(&holdCount); err != nil || holdCount != 2 {
		t.Fatalf("holds after rejected Renew = %d err=%v, want 2", holdCount, err)
	}
	var confStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, res.ConfirmationID).Scan(&confStatus); err != nil || confStatus != "approved" {
		t.Fatalf("confirmation status after rejected Renew = %q err=%v, want approved", confStatus, err)
	}
	var tokenUsed bool
	if err := pool.QueryRow(ctx, `SELECT used_at IS NOT NULL FROM human_tokens WHERE confirmation_id = $1`, res.ConfirmationID).Scan(&tokenUsed); err != nil || tokenUsed {
		t.Fatalf("human token used=%v err=%v, want false", tokenUsed, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM confirmations WHERE agent_id = $1`, due.agentID).Scan(&confCount); err != nil || confCount != 1 {
		t.Fatalf("confirmation count = %d err=%v, want 1", confCount, err)
	}
	assertWallet(t, ctx, pool, due.walletID, "871.000000", "69.000000")
}

func TestInt_RenewalEvaluateVsHourlyBillingRace(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	suffix := fmt.Sprintf("renewrace%d", time.Now().UnixNano())
	due := seedRenewalDueLease(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), start, "60.00")
	seedSLASample(t, ctx, pool, due.leaseID, start.Add(12*time.Hour), true)
	clockNow := due.currentPeriodStart.Add(23 * time.Hour)
	billingSvc, err := billing.NewService(pool, pricing.DefaultCatalog(), billing.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	leaseSvc := newRenewalService(t, pool, func() time.Time { return clockNow })

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := billingSvc.RunHourly(ctx)
		errs <- err
	}()
	go func() {
		defer wg.Done()
		_, err := leaseSvc.RunRenewalEvaluation(ctx)
		errs <- err
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("race error: %v", err)
		}
	}

	newPeriodEnd := due.periodEnd.In(loc).AddDate(0, 0, 1).UTC()
	assertRenewalLease(t, ctx, pool, due.leaseID, lease.StateActive, 5, newPeriodEnd, 1)
	assertRenewalHold(t, ctx, pool, due.previousHoldID, "released", "69.000000", "60.000000")
	assertRenewalHold(t, ctx, pool, due.currentHoldID, "open", "69.000000", "55.840000")
	var holdCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, due.leaseID).Scan(&holdCount); err != nil || holdCount != 3 {
		t.Fatalf("race holds = %d err=%v, want 3", holdCount, err)
	}
	var newHoldID string
	if err := pool.QueryRow(ctx, `SELECT id FROM holds WHERE lease_id = $1 AND period_start = $2`,
		due.leaseID, due.periodEnd).Scan(&newHoldID); err != nil {
		t.Fatalf("query new renewal hold: %v", err)
	}
	assertRenewalHold(t, ctx, pool, newHoldID, "open", "69.000000", "0.000000")
	assertWallet(t, ctx, pool, due.walletID, "802.000000", "82.160000")
	var chargeCount int
	var chargeSum string
	if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(amount), 0)::text
		FROM charges WHERE lease_id = $1 AND kind = 'rental_hour'`, due.leaseID).Scan(&chargeCount, &chargeSum); err != nil {
		t.Fatal(err)
	}
	if chargeCount != 24 || chargeSum != "115.840000" {
		t.Fatalf("race charges count=%d sum=%s, want 24 / 115.840000", chargeCount, chargeSum)
	}
	var minSeq, maxSeq int64
	if err := pool.QueryRow(ctx, `SELECT MIN(seq), MAX(seq) FROM ledger_entries WHERE ref_id = $1`, due.leaseID).
		Scan(&minSeq, &maxSeq); err != nil {
		t.Fatal(err)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", minSeq, maxSeq); err != nil {
		t.Fatalf("VerifyRegion race: %v", err)
	}
}

func TestInt_RenewalCostWindowUsesPreviousHoldPeriodDays(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	suffix := fmt.Sprintf("renewprevdays%d", time.Now().UnixNano())
	polV1 := leaseTestPolicy()
	polV1.Caps.SpendPerLeaseMax = "500.00" // 7 x 69.00 = 483.00 prepay
	polV1.Renewal.RenewPeriodDays = 7
	polV1.Renewal.IfLastPeriodActualCostPerDayLe = "60.00"
	base := seedActiveRenewalLease(t, ctx, pool, suffix, "1000.00", polV1, start, 7)

	// Previous 7-day period: total 455.00 (65/day > 60), cheap final day 1.73.
	if _, err := pool.Exec(ctx, `INSERT INTO charges (
		id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq
	) VALUES ($1, $2, 'rental_hour', 453.27, 'CNY', $3, $4, 1),
	         ($5, $2, 'rental_hour', 1.73, 'CNY', $6, $7, 1)`,
		"chprevA_"+suffix, base.leaseID, base.periodStart, base.periodStart.Add(time.Hour),
		"chprevB_"+suffix, base.periodStart.Add(6*24*time.Hour), base.periodStart.Add(6*24*time.Hour+time.Hour)); err != nil {
		t.Fatalf("insert previous period charges: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE holds SET captured = 455.00, status = 'released' WHERE id = $1`, base.holdID); err != nil {
		t.Fatalf("close previous hold: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE wallets SET balance = 1000.00 - 455.00 - 69, held = 69 WHERE id = $1`, base.walletID); err != nil {
		t.Fatalf("set due wallet: %v", err)
	}
	currentStart := start.In(loc).AddDate(0, 0, 7).UTC()
	currentEnd := start.In(loc).AddDate(0, 0, 8).UTC()
	hold2ID := "hd2_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO holds (
		id, lease_id, wallet_id, amount, currency, period_start, period_end, status, captured, period_days
	) VALUES ($1, $2, $3, 69, 'CNY', $4, $5, 'open', 0, 1)`,
		hold2ID, base.leaseID, base.walletID, currentStart, currentEnd); err != nil {
		t.Fatalf("insert current hold: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET period_end = $2, period_days = 1, version = 4 WHERE id = $1`,
		base.leaseID, currentEnd); err != nil {
		t.Fatalf("set due lease: %v", err)
	}
	// Policy v2 shortens renew_period_days from 7 to 1; contract snapshot still 7.
	polV2 := leaseTestPolicy()
	polV2.Agent = base.agentID
	polV2.Version = 2
	polV2.Renewal.RenewPeriodDays = 1
	polV2.Renewal.IfLastPeriodActualCostPerDayLe = "60.00"
	body, hash, err := policy.CanonicalBody(polV2)
	if err != nil {
		t.Fatalf("CanonicalBody policy v2: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, 2, $2, $3::jsonb, $4, $5)`, base.policyID, base.agentID, string(body), hash[:], start); err != nil {
		t.Fatalf("insert policy v2: %v", err)
	}
	seedSLASample(t, ctx, pool, base.leaseID, start.Add(12*time.Hour), true)

	clockNow := currentStart
	svc := newRenewalService(t, pool, func() time.Time { return clockNow })
	results, err := svc.RunRenewalEvaluation(ctx)
	if err != nil || len(results) != 1 {
		t.Fatalf("RunRenewalEvaluation results=%+v err=%v", results, err)
	}
	if results[0].Action != "pending_confirmation" || results[0].ReasonCode != lease.ReasonCostConditionUnmet ||
		results[0].RenewPeriodDays != 1 || results[0].Hold.ValueString() != "69.00" {
		t.Fatalf("previous-period cost window result = %+v, want confirmation due to 455/7 > 60", results[0])
	}
	assertRenewalLease(t, ctx, pool, base.leaseID, lease.StateExpiring, 5, currentEnd, 1)
	assertRenewalHold(t, ctx, pool, base.holdID, "released", "483.000000", "455.000000")
	assertRenewalHold(t, ctx, pool, hold2ID, "open", "69.000000", "0.000000")
}

func TestInt_RenewalRenewRejectsExpiredAndReplay(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)

	t.Run("expired confirmation deadline rejected", func(t *testing.T) {
		suffix := fmt.Sprintf("renewexpired%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Renewal.Mode = "ask"
		due := seedRenewalDueLease(t, ctx, pool, suffix, "1000.00", pol, start, "60.00")
		clockNow := due.currentPeriodStart
		svc := newRenewalService(t, pool, func() time.Time { return clockNow })
		results, err := svc.RunRenewalEvaluation(ctx)
		if err != nil || len(results) != 1 || results[0].Action != "pending_confirmation" {
			t.Fatalf("RunRenewalEvaluation results=%+v err=%v", results, err)
		}
		res := results[0]
		const token = "qht_expired_test_token"
		approveRenewalConfirmation(t, ctx, pool, res.ConfirmationID, due.userID, token, clockNow)
		clockNow = res.Deadline
		if _, err := svc.Renew(ctx, lease.RenewInput{
			LeaseID: due.leaseID, AgentID: due.agentID, ConfirmationID: res.ConfirmationID, HumanToken: token,
		}); !errors.Is(err, lease.ErrConfirmationExpired) {
			t.Fatalf("Renew at deadline err = %v, want ErrConfirmationExpired", err)
		}
		assertRenewalLease(t, ctx, pool, due.leaseID, lease.StateExpiring, 5, due.periodEnd, 1)
		var holdCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, due.leaseID).Scan(&holdCount); err != nil || holdCount != 2 {
			t.Fatalf("holds after expired Renew = %d err=%v, want 2", holdCount, err)
		}
		var confStatus string
		if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, res.ConfirmationID).Scan(&confStatus); err != nil || confStatus != "approved" {
			t.Fatalf("confirmation status = %q err=%v, want approved", confStatus, err)
		}
		assertWallet(t, ctx, pool, due.walletID, "871.000000", "69.000000")
	})

	t.Run("second Renew with consumed confirmation rejected", func(t *testing.T) {
		suffix := fmt.Sprintf("renewreplay%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Renewal.Mode = "ask"
		due := seedRenewalDueLease(t, ctx, pool, suffix, "1000.00", pol, start, "60.00")
		clockNow := due.currentPeriodStart
		svc := newRenewalService(t, pool, func() time.Time { return clockNow })
		results, err := svc.RunRenewalEvaluation(ctx)
		if err != nil || len(results) != 1 || results[0].Action != "pending_confirmation" {
			t.Fatalf("RunRenewalEvaluation results=%+v err=%v", results, err)
		}
		res := results[0]
		const token = "qht_replay_test_token"
		approveRenewalConfirmation(t, ctx, pool, res.ConfirmationID, due.userID, token, clockNow)
		input := lease.RenewInput{LeaseID: due.leaseID, AgentID: due.agentID, ConfirmationID: res.ConfirmationID, HumanToken: token}
		if _, err := svc.Renew(ctx, input); err != nil {
			t.Fatalf("first Renew: %v", err)
		}
		newPeriodEnd := due.periodEnd.In(loc).AddDate(0, 0, 1).UTC()
		assertRenewalLease(t, ctx, pool, due.leaseID, lease.StateActive, 6, newPeriodEnd, 1)
		var ledgerBefore int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, due.leaseID).Scan(&ledgerBefore); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Renew(ctx, input); !errors.Is(err, lease.ErrInvalidStateTransition) && !errors.Is(err, lease.ErrConfirmationNotApproved) {
			t.Fatalf("second Renew err = %v, want ErrInvalidStateTransition or ErrConfirmationNotApproved", err)
		}
		assertRenewalLease(t, ctx, pool, due.leaseID, lease.StateActive, 6, newPeriodEnd, 1)
		var holdCount, ledgerAfter int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, due.leaseID).Scan(&holdCount); err != nil || holdCount != 3 {
			t.Fatalf("holds after replay = %d err=%v, want 3", holdCount, err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, due.leaseID).Scan(&ledgerAfter); err != nil || ledgerAfter != ledgerBefore {
			t.Fatalf("ledger after replay = %d err=%v, want %d", ledgerAfter, err, ledgerBefore)
		}
		assertWallet(t, ctx, pool, due.walletID, "802.000000", "138.000000")
	})
}

// TestInt_SuspendedLeaseNeverAutoRenewsAndRequestRenewalRejected (v1.2 C-1):
// a suspended lease is never auto-renewed — not even while it sits inside the
// renewal notice window — and explicit renewal requests are rejected. The
// renewal worker only ever terminates suspended leases (B0-07).
func TestInt_SuspendedLeaseNeverAutoRenewsAndRequestRenewalRejected(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	suffix := fmt.Sprintf("renewsusp%d", time.Now().UnixNano())
	f := seedActiveRenewalLease(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), start, 1)

	// Suspend one hour in; a 1-day period is inside its renewal notice window
	// from period start, so an active lease would evaluate right now.
	clockNow := start.Add(time.Hour)
	svc := newRenewalService(t, pool, func() time.Time { return clockNow })
	susp, err := svc.Suspend(ctx, f.leaseID, f.agentID)
	if err != nil || susp.From != lease.StateActive || susp.To != lease.StateSuspended {
		t.Fatalf("Suspend = %+v err=%v", susp, err)
	}

	// Renewal evaluation skips suspended leases: no action, no confirmation.
	results, err := svc.RunRenewalEvaluation(ctx)
	if err != nil || len(results) != 0 {
		t.Fatalf("RunRenewalEvaluation results=%+v err=%v, want none (suspended never auto-renews)", results, err)
	}
	var confCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM confirmations WHERE agent_id = $1`, f.agentID).Scan(&confCount); err != nil || confCount != 0 {
		t.Fatalf("confirmations = %d err=%v, want 0", confCount, err)
	}
	assertRenewalLease(t, ctx, pool, f.leaseID, lease.StateSuspended, susp.Version, f.periodEnd, 1)
	assertRenewalHold(t, ctx, pool, f.holdID, "open", "69.000000", "0.000000")

	// An explicit renewal request on a suspended lease is rejected.
	if _, err := svc.RequestRenewal(ctx, f.leaseID, f.agentID); !errors.Is(err, lease.ErrInvalidStateTransition) {
		t.Fatalf("RequestRenewal err = %v, want ErrInvalidStateTransition", err)
	}
	assertRenewalLease(t, ctx, pool, f.leaseID, lease.StateSuspended, susp.Version, f.periodEnd, 1)
}

// TestInt_LeaseTimersAutoReleaseSuspendedLease (v1.2 C-1, DESIGN.md §4.3):
// past suspend_release_at the lease timer settles the open hold at the signed
// retention rate (no TOU), transitions suspended -> terminated with a single
// lease.terminated ledger entry/event/audit row, revokes endpoint keys via the
// lease-end trigger, and is idempotent on rerun.
func TestInt_LeaseTimersAutoReleaseSuspendedLease(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	suffix := fmt.Sprintf("autores%d", time.Now().UnixNano())
	f := seedActiveRenewalLease(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), start, 1)

	// An endpoint key exists so the release must revoke it via the trigger.
	keyHash := sha256.Sum256([]byte("auto-release-key-" + suffix))
	if _, err := pool.Exec(ctx, `INSERT INTO endpoint_keys (id, lease_id, key_hash, last4, created_at)
		VALUES ($1, $2, $3, 'abcd', $4)`, "ek_auto_"+suffix, f.leaseID, keyHash[:], start); err != nil {
		t.Fatalf("seed endpoint key: %v", err)
	}

	// Suspend two hours in: from here on the retention rate applies and
	// the 48h release window opens.
	clockNow := start.Add(2 * time.Hour)
	svc := newRenewalService(t, pool, func() time.Time { return clockNow })
	susp, err := svc.Suspend(ctx, f.leaseID, f.agentID)
	if err != nil || susp.From != lease.StateActive || susp.To != lease.StateSuspended || susp.SuspendReleaseAt == nil {
		t.Fatalf("Suspend = %+v err=%v", susp, err)
	}
	releaseAt := *susp.SuspendReleaseAt

	// Before the deadline the timer must not touch the lease.
	clockNow = releaseAt.Add(-time.Minute)
	early, err := svc.RunLeaseTimers(ctx)
	if err != nil || len(early) != 0 {
		t.Fatalf("early RunLeaseTimers = %+v err=%v, want none", early, err)
	}
	assertRenewalLease(t, ctx, pool, f.leaseID, lease.StateSuspended, susp.Version, f.periodEnd, 1)
	assertRenewalHold(t, ctx, pool, f.holdID, "open", "69.000000", "0.000000")

	// Past the deadline: settle at the retention rate and terminate.
	clockNow = releaseAt.Add(time.Minute)
	results, err := svc.RunLeaseTimers(ctx)
	if err != nil || len(results) != 1 {
		t.Fatalf("RunLeaseTimers = %+v err=%v, want 1 release", results, err)
	}
	tr := results[0]
	if tr.LeaseID != f.leaseID || tr.From != lease.StateSuspended || tr.To != lease.StateTerminated ||
		tr.EventType != "lease.terminated" || tr.Version != susp.Version+1 || tr.LedgerSeq < 1 {
		t.Fatalf("release transition = %+v", tr)
	}
	assertRenewalLease(t, ctx, pool, f.leaseID, lease.StateTerminated, tr.Version, f.periodEnd, 1)
	var windowSuspendedAt, windowReleaseAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT suspended_at, suspend_release_at FROM leases WHERE id = $1`, f.leaseID).Scan(&windowSuspendedAt, &windowReleaseAt); err != nil {
		t.Fatalf("query suspension window: %v", err)
	}
	if windowSuspendedAt != nil || windowReleaseAt != nil {
		t.Fatalf("released lease suspension window = %v/%v, want cleared (nil/nil)", windowSuspendedAt, windowReleaseAt)
	}
	// All 24 completed period hours bill the retention rate 13.80 CNY/day ->
	// 0.575 -> 0.58/hour (rounded half away from zero), no TOU: 24 x 0.58.
	var chargeCount int
	var chargeSum string
	if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(amount), 0)::text
		FROM charges WHERE lease_id = $1 AND kind = 'rental_hour'`, f.leaseID).Scan(&chargeCount, &chargeSum); err != nil {
		t.Fatal(err)
	}
	if chargeCount != 24 || chargeSum != "13.920000" {
		t.Fatalf("release charges count=%d sum=%s, want 24 / 13.920000", chargeCount, chargeSum)
	}
	assertRenewalHold(t, ctx, pool, f.holdID, "released", "69.000000", "13.920000")
	// 1000.00 - 69.00 (hold) + (69.00 - 13.92) (hold close releases the
	// unused remainder) = 986.08; nothing is held once the hold is closed.
	assertWallet(t, ctx, pool, f.walletID, "986.080000", "0.000000")
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", tr.LedgerSeq, tr.LedgerSeq); err != nil {
		t.Fatalf("VerifyRegion released: %v", err)
	}
	var terminatedLedger, terminatedEvents, terminatedAudit int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE kind = 'lease.terminated' AND ref_id = $1`, f.leaseID).Scan(&terminatedLedger); err != nil || terminatedLedger != 1 {
		t.Fatalf("lease.terminated ledger entries = %d err=%v, want 1", terminatedLedger, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events
		WHERE wallet_id = $1 AND type = 'lease.terminated' AND payload->>'lease_id' = $2`, f.walletID, f.leaseID).Scan(&terminatedEvents); err != nil || terminatedEvents != 1 {
		t.Fatalf("lease.terminated events = %d err=%v, want 1", terminatedEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log
		WHERE action = 'lease.terminated'
		  AND ledger_seq IN (SELECT seq FROM ledger_entries WHERE kind = 'lease.terminated' AND ref_id = $1)`, f.leaseID).Scan(&terminatedAudit); err != nil || terminatedAudit != 1 {
		t.Fatalf("lease.terminated audit rows = %d err=%v, want 1", terminatedAudit, err)
	}
	// The lease-end trigger revoked the endpoint key and recorded it.
	var revokedKeys, keyRevokedEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM endpoint_keys WHERE lease_id = $1 AND revoked_at IS NOT NULL`, f.leaseID).Scan(&revokedKeys); err != nil || revokedKeys != 1 {
		t.Fatalf("revoked endpoint keys = %d err=%v, want 1", revokedKeys, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events
		WHERE type = 'endpoint.key_revoked' AND payload->>'lease_id' = $1`, f.leaseID).Scan(&keyRevokedEvents); err != nil || keyRevokedEvents != 1 {
		t.Fatalf("endpoint.key_revoked events = %d err=%v, want 1", keyRevokedEvents, err)
	}

	// Rerun is a no-op: the lease is already terminated, nothing to release.
	again, err := svc.RunLeaseTimers(ctx)
	if err != nil || len(again) != 0 {
		t.Fatalf("rerun RunLeaseTimers = %+v err=%v, want none", again, err)
	}
	assertRenewalHold(t, ctx, pool, f.holdID, "released", "69.000000", "13.920000")
	assertWallet(t, ctx, pool, f.walletID, "986.080000", "0.000000")
}

// TestInt_LeaseTimersAutoReleaseSuspendedLeaseBeforePeriodEnd (v1.2 C-1,
// DESIGN.md §4.3, B0-07 fix): releasing a suspended lease BEFORE its period
// ends must settle the elapsed hours at the signed retention rate AND close
// the open hold in the same transaction, releasing the unused remainder back
// to the wallet balance. (Round-1 bug: release used period-end settlement,
// which only closes the hold once now >= period_end; a before-period-end
// release left the hold open forever, freezing wallet.held and counting
// against the agent's open-hold cap.)
func TestInt_LeaseTimersAutoReleaseSuspendedLeaseBeforePeriodEnd(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	suffix := fmt.Sprintf("autorelbe%d", time.Now().UnixNano())
	// The 30-day hold (2070.00) exceeds leaseTestPolicy's per-lease cap, so
	// the fixture policy is widened for this test only.
	pol := leaseTestPolicy()
	pol.Caps.SpendPerLeaseMax = "2500.00"
	pol.Caps.SpendPerMonthMax = "30000.00"
	f := seedActiveRenewalLease(t, ctx, pool, suffix, "3000.00", pol, start, 30)
	assertWallet(t, ctx, pool, f.walletID, "930.000000", "2070.000000")

	// Suspend five hours in: the signed retention window (48h) opens and the
	// release deadline (start+53h) is 667h before the period end (start+720h).
	clockNow := start.Add(5 * time.Hour)
	svc := newRenewalService(t, pool, func() time.Time { return clockNow })
	susp, err := svc.Suspend(ctx, f.leaseID, f.agentID)
	if err != nil || susp.From != lease.StateActive || susp.To != lease.StateSuspended || susp.SuspendReleaseAt == nil {
		t.Fatalf("Suspend = %+v err=%v", susp, err)
	}
	releaseAt := *susp.SuspendReleaseAt
	if !releaseAt.Equal(start.Add(53 * time.Hour)) {
		t.Fatalf("release deadline = %v, want start+53h", releaseAt)
	}

	// Before the deadline the timer must not touch the lease.
	clockNow = releaseAt.Add(-time.Minute)
	early, err := svc.RunLeaseTimers(ctx)
	if err != nil || len(early) != 0 {
		t.Fatalf("early RunLeaseTimers = %+v err=%v, want none", early, err)
	}
	assertRenewalHold(t, ctx, pool, f.holdID, "open", "2070.000000", "0.000000")

	// Past the deadline, still far before period end: settle the elapsed hours
	// at the retention rate AND close the hold, releasing the remainder. All
	// 53 elapsed hours bill the retention rate 13.80 CNY/day -> 0.58/hour
	// (no TOU): 53 x 0.58 = 30.74. The pre-suspension lag corner applies:
	// settlement is state-based and period-start-anchored, so the first 5
	// (pre-suspension) hours bill at the retention rate too — documented in
	// DECISIONS.md.
	clockNow = releaseAt.Add(time.Minute)
	results, err := svc.RunLeaseTimers(ctx)
	if err != nil || len(results) != 1 {
		t.Fatalf("RunLeaseTimers = %+v err=%v, want 1 release", results, err)
	}
	tr := results[0]
	if tr.LeaseID != f.leaseID || tr.From != lease.StateSuspended || tr.To != lease.StateTerminated ||
		tr.EventType != "lease.terminated" || tr.Version != susp.Version+1 || tr.LedgerSeq < 1 {
		t.Fatalf("release transition = %+v", tr)
	}
	assertRenewalLease(t, ctx, pool, f.leaseID, lease.StateTerminated, tr.Version, f.periodEnd, 30)
	var windowSuspendedAt, windowReleaseAt *time.Time
	if err := pool.QueryRow(ctx, `SELECT suspended_at, suspend_release_at FROM leases WHERE id = $1`, f.leaseID).Scan(&windowSuspendedAt, &windowReleaseAt); err != nil {
		t.Fatalf("query suspension window: %v", err)
	}
	if windowSuspendedAt != nil || windowReleaseAt != nil {
		t.Fatalf("released lease suspension window = %v/%v, want cleared (nil/nil)", windowSuspendedAt, windowReleaseAt)
	}
	var chargeCount int
	var chargeSum string
	if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(amount), 0)::text
		FROM charges WHERE lease_id = $1 AND kind = 'rental_hour'`, f.leaseID).Scan(&chargeCount, &chargeSum); err != nil {
		t.Fatal(err)
	}
	if chargeCount != 53 || chargeSum != "30.740000" {
		t.Fatalf("release charges count=%d sum=%s, want 53 / 30.740000", chargeCount, chargeSum)
	}
	assertRenewalHold(t, ctx, pool, f.holdID, "released", "2070.000000", "30.740000")
	// 930.00 + (2070.00 - 30.74) (hold close releases the unused remainder) =
	// 2969.26; nothing is held once the hold is closed.
	assertWallet(t, ctx, pool, f.walletID, "2969.260000", "0.000000")
	// The closed hold no longer counts against the agent's open-hold cap.
	var openHolds string
	if err := pool.QueryRow(ctx, `SELECT COALESCE(SUM(h.amount - h.captured), 0)::numeric(20,6)::text
		FROM holds h JOIN leases l ON l.id = h.lease_id
		WHERE l.agent_id = $1 AND h.currency = 'CNY' AND h.status = 'open'`, f.agentID).Scan(&openHolds); err != nil {
		t.Fatal(err)
	}
	if openHolds != "0.000000" {
		t.Fatalf("caps open holds = %s, want 0.000000", openHolds)
	}
	// The hold close is recorded as a release settlement, not a period close,
	// and the lease-termination entry is written once.
	var releasedLedger, terminatedLedger int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE kind = 'billing.released' AND ref_id = $1`, f.leaseID).Scan(&releasedLedger); err != nil || releasedLedger != 1 {
		t.Fatalf("billing.released ledger entries = %d err=%v, want 1", releasedLedger, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE kind = 'lease.terminated' AND ref_id = $1`, f.leaseID).Scan(&terminatedLedger); err != nil || terminatedLedger != 1 {
		t.Fatalf("lease.terminated ledger entries = %d err=%v, want 1", terminatedLedger, err)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", tr.LedgerSeq, tr.LedgerSeq); err != nil {
		t.Fatalf("VerifyRegion released: %v", err)
	}

	// Rerun is a no-op: the lease is already terminated and the hold closed.
	again, err := svc.RunLeaseTimers(ctx)
	if err != nil || len(again) != 0 {
		t.Fatalf("rerun RunLeaseTimers = %+v err=%v, want none", again, err)
	}
	assertRenewalHold(t, ctx, pool, f.holdID, "released", "2070.000000", "30.740000")
	assertWallet(t, ctx, pool, f.walletID, "2969.260000", "0.000000")
}

// seedOwnedCalendarNode seeds an owned node (owner = ownerID) in cn-gd with
// one declared self_use window covering [winStart, winEnd) — the §6.15
// calendar-block fixture for renewal and admission tests.
func seedOwnedCalendarNode(t *testing.T, ctx context.Context, pool *pgxpool.Pool, nodeID, ownerID string, winStart, winEnd, now time.Time) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'available', $3)`,
		nodeID, "certfp_"+nodeID, ownerID); err != nil {
		t.Fatalf("seed node %s: %v", nodeID, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, starts_at, ends_at, status, min_lead_hours, created_at, updated_at)
		VALUES ($1, $2, $3, 'self_use', $4, $5, 'declared', 0, $6, $6)`,
		"na_"+nodeID, nodeID, ownerID, winStart, winEnd, now); err != nil {
		t.Fatalf("seed self_use window on %s: %v", nodeID, err)
	}
}

func attachLeaseNode(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID, nodeID string) {
	t.Helper()
	if _, err := pool.Exec(ctx, `UPDATE leases SET node_id = $2 WHERE id = $1`, leaseID, nodeID); err != nil {
		t.Fatalf("attach node to lease: %v", err)
	}
}

func countRenewalConfirmations(t *testing.T, ctx context.Context, pool *pgxpool.Pool, agentID string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM confirmations WHERE agent_id = $1 AND kind = 'renew'`, agentID).
		Scan(&n); err != nil {
		t.Fatalf("count confirmations: %v", err)
	}
	return n
}

// TestInt_CalendarBlockedRenewalExpiringAndGraceTerminates pins B3-04 fix
// round 1. The renewal evaluator runs the §6.15 calendar gate per DECISION,
// not unconditionally before it:
//   - an expire decision (renewal off) is never gated — a self-use window on
//     the node must not reject the expiry of a lease that is not being
//     extended (the pre-fix code ran the gate first, the job skipped the
//     lease, and it stayed active past period_end forever);
//   - a renewal decision (renew_auto / needs_confirmation) whose NEW period
//     the calendar does not admit is a DENIAL: the lease moves to expiring
//     with NO confirmation (never pending_confirmation) and the grace timer
//     terminates it at period_end + GracePeriod, settling the hold.
func TestInt_CalendarBlockedRenewalExpiringAndGraceTerminates(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)

	// blockNode attaches an owned node with a self_use window over the
	// lease's hypothetical NEW period [periodEnd, periodEnd+1d).
	blockNode := func(leaseID, userID, suffix string, periodEnd, now time.Time) {
		t.Helper()
		nodeID := "nd_cal_" + suffix
		seedOwnedCalendarNode(t, ctx, pool, nodeID, userID, periodEnd, periodEnd.AddDate(0, 0, 1).UTC(), now)
		attachLeaseNode(t, ctx, pool, leaseID, nodeID)
	}
	terminateAfterGrace := func(t *testing.T, leaseID, walletID string, periodEnd time.Time, versionAfterEval int) {
		t.Helper()
		timerSvc := newRenewalService(t, pool, func() time.Time { return periodEnd.Add(lease.GracePeriod) })
		trs, err := timerSvc.RunLeaseTimers(ctx)
		if err != nil || len(trs) != 1 {
			t.Fatalf("grace RunLeaseTimers = %+v err=%v, want 1 termination", trs, err)
		}
		if trs[0].From != lease.StateExpiring || trs[0].To != lease.StateTerminated {
			t.Fatalf("grace termination = %+v, want expiring->terminated", trs[0])
		}
		assertRenewalLease(t, ctx, pool, leaseID, lease.StateTerminated, versionAfterEval+1, periodEnd, 1)
		var held string
		if err := pool.QueryRow(ctx, `SELECT held::text FROM wallets WHERE id = $1`, walletID).Scan(&held); err != nil {
			t.Fatalf("query wallet held: %v", err)
		}
		if held != "0.000000" {
			t.Fatalf("wallet held after grace termination = %s, want 0.000000 (the open hold must be settled)", held)
		}
	}

	// --- (1) expire decision: the calendar gate must not run at all -------
	t.Run("expire decision is never calendar gated", func(t *testing.T) {
		suffix := fmt.Sprintf("calexp%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Renewal.Mode = "off"
		f := seedActiveRenewalLease(t, ctx, pool, suffix, "1000.00", pol, start, 1)
		blockNode(f.leaseID, f.userID, suffix, f.periodEnd, start)

		svc := newRenewalService(t, pool, func() time.Time { return f.periodStart })
		results, err := svc.RunRenewalEvaluation(ctx)
		if err != nil || len(results) != 1 {
			t.Fatalf("RunRenewalEvaluation = %+v err=%v, want 1 result (the calendar must not block the expiry)", results, err)
		}
		res := results[0]
		if res.Action != "expiring" || res.ReasonCode != lease.ReasonRenewalOff {
			t.Fatalf("expire result = %+v, want expiring/RENEWAL_OFF", res)
		}
		assertRenewalLease(t, ctx, pool, f.leaseID, lease.StateExpiring, 4, f.periodEnd, 1)
		if n := countRenewalConfirmations(t, ctx, pool, f.agentID); n != 0 {
			t.Fatalf("confirmations after expire = %d, want 0", n)
		}
		assertRenewalHold(t, ctx, pool, f.holdID, "open", "69.000000", "0.000000")
		terminateAfterGrace(t, f.leaseID, f.walletID, f.periodEnd, 4)
	})

	// --- (2) renew_auto: blocked -> expiring, no confirmation, no hold -----
	t.Run("blocked renew_auto expires with no confirmation", func(t *testing.T) {
		suffix := fmt.Sprintf("calauto%d", time.Now().UnixNano())
		due := seedRenewalDueLease(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), start, "66.40")
		seedSLASample(t, ctx, pool, due.leaseID, start.Add(12*time.Hour), true)
		// The calendar blocks the NEW (third) period only.
		seedOwnedCalendarNode(t, ctx, pool, "nd_cal_"+suffix, due.userID, due.periodEnd, due.periodEnd.AddDate(0, 0, 1).UTC(), due.periodStart)
		attachLeaseNode(t, ctx, pool, due.leaseID, "nd_cal_"+suffix)

		svc := newRenewalService(t, pool, func() time.Time { return due.currentPeriodStart })
		results, err := svc.RunRenewalEvaluation(ctx)
		if err != nil || len(results) != 1 {
			t.Fatalf("RunRenewalEvaluation = %+v err=%v, want 1 result", results, err)
		}
		res := results[0]
		if res.Action != "expiring" || res.ReasonCode != lease.ReasonRenewalCalendarBlocked || res.Mode != "auto" {
			t.Fatalf("blocked auto result = %+v, want expiring/RENEWAL_CALENDAR_BLOCKED/auto", res)
		}
		assertRenewalLease(t, ctx, pool, due.leaseID, lease.StateExpiring, 5, due.periodEnd, 1)
		if n := countRenewalConfirmations(t, ctx, pool, due.agentID); n != 0 {
			t.Fatalf("confirmations after blocked auto = %d, want 0 (never pending_confirmation)", n)
		}
		assertRenewalHold(t, ctx, pool, due.currentHoldID, "open", "69.000000", "0.000000")
		terminateAfterGrace(t, due.leaseID, due.walletID, due.periodEnd, 5)
	})

	// --- (3) needs_confirmation: blocked -> expiring, NO confirmation ------
	t.Run("blocked needs_confirmation expires with no confirmation", func(t *testing.T) {
		suffix := fmt.Sprintf("calask%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Renewal.Mode = "ask"
		f := seedActiveRenewalLease(t, ctx, pool, suffix, "1000.00", pol, start, 1)
		blockNode(f.leaseID, f.userID, suffix, f.periodEnd, start)

		svc := newRenewalService(t, pool, func() time.Time { return f.periodStart })
		results, err := svc.RunRenewalEvaluation(ctx)
		if err != nil || len(results) != 1 {
			t.Fatalf("RunRenewalEvaluation = %+v err=%v, want 1 result", results, err)
		}
		res := results[0]
		if res.Action != "expiring" || res.ReasonCode != lease.ReasonRenewalCalendarBlocked || res.Mode != "ask" ||
			res.ConfirmationID != "" {
			t.Fatalf("blocked ask result = %+v, want expiring/RENEWAL_CALENDAR_BLOCKED/ask with no confirmation", res)
		}
		assertRenewalLease(t, ctx, pool, f.leaseID, lease.StateExpiring, 4, f.periodEnd, 1)
		if n := countRenewalConfirmations(t, ctx, pool, f.agentID); n != 0 {
			t.Fatalf("confirmations after blocked ask = %d, want 0 (never pending_confirmation)", n)
		}
		assertRenewalHold(t, ctx, pool, f.holdID, "open", "69.000000", "0.000000")
		terminateAfterGrace(t, f.leaseID, f.walletID, f.periodEnd, 4)
	})

	// --- (4) explicit Renew: self_use declared AFTER the confirmation -----
	// Q2 hard 409: the renewal is refused (the later self_use window outranks
	// the sold coverage — admission step 2 beats step 5), the confirmation
	// is NOT consumed (the transaction rolls back) and survives for a later
	// attempt once the window is cancelled — the sold coverage then admits
	// the retry.
	t.Run("explicit renew stays a hard 409 and the confirmation survives", func(t *testing.T) {
		suffix := fmt.Sprintf("calrenew%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Renewal.Mode = "ask"
		f := seedActiveRenewalLease(t, ctx, pool, suffix, "1000.00", pol, start, 1)
		// The node is sellable: one sold window covers the NEW period. An
		// owned node with NO window is not sellable at all (admission step 5
		// -> no_capacity) and the gate would deny the renewal up front — the
		// fixture needs coverage to reach the confirmation path.
		seedOwnedCalendarNodeNoWindow(t, ctx, pool, "nd_cal_"+suffix, f.userID, start)
		if _, err := pool.Exec(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, starts_at, ends_at, status, min_lead_hours, created_at, updated_at)
			VALUES ($1, $2, $3, 'sold', $4, $5, 'declared', 0, $6, $6)`,
			"na_calrenew_sold_"+suffix, "nd_cal_"+suffix, f.userID, f.periodEnd, f.periodEnd.AddDate(0, 0, 1).UTC(), start); err != nil {
			t.Fatalf("declare sold window: %v", err)
		}
		attachLeaseNode(t, ctx, pool, f.leaseID, "nd_cal_"+suffix)

		evalSvc := newRenewalService(t, pool, func() time.Time { return f.periodStart })
		results, err := evalSvc.RunRenewalEvaluation(ctx)
		if err != nil || len(results) != 1 || results[0].Action != "pending_confirmation" {
			t.Fatalf("RunRenewalEvaluation = %+v err=%v, want pending_confirmation (only sold coverage, no self_use yet)", results, err)
		}
		confID := results[0].ConfirmationID

		// The lessor declares a self_use window over the new period: step 2
		// (self_use) outranks the sold coverage (step 5), so the calendar now
		// blocks the period.
		if _, err := pool.Exec(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, starts_at, ends_at, status, min_lead_hours, created_at, updated_at)
			VALUES ($1, $2, $3, 'self_use', $4, $5, 'declared', 0, $6, $6)`,
			"na_calrenew_"+suffix, "nd_cal_"+suffix, f.userID, f.periodEnd, f.periodEnd.AddDate(0, 0, 1).UTC(), f.periodStart); err != nil {
			t.Fatalf("declare blocking self_use window: %v", err)
		}

		// The human approves at the renewal instant so the 15-min human token
		// is still valid when Renew runs.
		renewNow := f.periodStart.Add(2 * time.Hour)
		token := "qht_calrenew_" + suffix
		approveRenewalConfirmation(t, ctx, pool, confID, f.userID, token, renewNow)
		renewSvc := newRenewalService(t, pool, func() time.Time { return renewNow })
		_, err = renewSvc.Renew(ctx, lease.RenewInput{
			LeaseID: f.leaseID, AgentID: f.agentID, ConfirmationID: confID, HumanToken: token,
		})
		if !errors.Is(err, lease.ErrRenewalCalendarBlocked) {
			t.Fatalf("Renew err = %v, want ErrRenewalCalendarBlocked (HARD 409, never a silent pending)", err)
		}
		var confStatus string
		if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, confID).Scan(&confStatus); err != nil {
			t.Fatalf("query confirmation: %v", err)
		}
		if confStatus != "approved" {
			t.Fatalf("confirmation status after blocked Renew = %q, want approved (un-consumed, survives for a later attempt)", confStatus)
		}
		assertRenewalLease(t, ctx, pool, f.leaseID, lease.StateExpiring, 4, f.periodEnd, 1)
		assertRenewalHold(t, ctx, pool, f.holdID, "open", "69.000000", "0.000000")

		// The lessor cancels the window: the surviving confirmation completes
		// the renewal on retry (same token, still unused — the failed attempt
		// never reached token consumption).
		if _, err := pool.Exec(ctx, `UPDATE node_availability SET status = 'cancelled' WHERE id = $1`, "na_calrenew_"+suffix); err != nil {
			t.Fatalf("cancel self_use window: %v", err)
		}
		res, err := renewSvc.Renew(ctx, lease.RenewInput{
			LeaseID: f.leaseID, AgentID: f.agentID, ConfirmationID: confID, HumanToken: token,
		})
		if err != nil || res.Action != "renewed" {
			t.Fatalf("retry Renew = %+v err=%v, want renewed after the window is cancelled", res, err)
		}
		newPeriodEnd := f.periodEnd.AddDate(0, 0, 1)
		assertRenewalLease(t, ctx, pool, f.leaseID, lease.StateActive, 5, newPeriodEnd, 1)
		// B3-05 fix round 1: the current period's hold is NOT settled at
		// renewal — holds settle at PERIOD END (DESIGN §4.3), and the old
		// period still has 22 h left at the renewal instant. It stays open
		// alongside the new period's hold (the auto-renewal test pins the
		// same shape).
		assertRenewalHold(t, ctx, pool, f.holdID, "open", "69.000000", "0.000000")
	})
}

// seedOwnedCalendarNodeNoWindow seeds the owned node WITHOUT any calendar
// window. An owned node with no window is NOT sellable (admission step 5 ->
// no_capacity), so the explicit-Renew fixture declares its own sellable
// coverage (a sold window) after this.
func seedOwnedCalendarNodeNoWindow(t *testing.T, ctx context.Context, pool *pgxpool.Pool, nodeID, ownerID string, now time.Time) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'available', $3)`,
		nodeID, "certfp_"+nodeID, ownerID); err != nil {
		t.Fatalf("seed node %s: %v", nodeID, err)
	}
}
