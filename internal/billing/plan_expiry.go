package billing

// Plan expiry settlement (B2-06, IMPLEMENTATION.md §6.14, DESIGN.md §4.1):
// the plan.expire worker refunds the unused prepaid quota of every plan at
// its valid_until — the exact pro-rata share of the signed plan price — and
// settles the plan in one transaction: wallet credit + refund charge +
// billing.plan_refund ledger anchor (only when the refund is positive),
// plan_quotas marked settled (throttled reset), and the plan's pool keys +
// live sessions revoked. A fully used plan settles with a zero refund: no
// money rows at all, but the plan is still marked settled and BOTH events
// are still emitted (DESIGN.md §6.3). Settlement is idempotent and
// concurrent-safe: the guarded refunded_at IS NULL write is one-shot under
// the plan_quotas row lock, so a rerun or a racing worker never refunds
// twice.
//
// Lock order (DECISIONS B2-05): contracts row -> plan_quotas row -> wallet
// row -> agent row, then endpoint_keys -> token_sessions last. This is the
// contract-first prefix shared by every plan path (ingest, session
// admission, pool key issuance, this settlement) — all plan paths serialize
// on the contracts row, the session path never locks the wallet, so no
// cross-path lock cycle can form (Postgres deadlock detection stays the
// backstop).
//
// Refunds (like credits) never count against the agent's monthly spend cap
// (AUDIT-M2): the refund charge's kind stays out of the cap union (caps.sql).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/region"
)

const (
	// EventPlanExpired is emitted once per plan when the plan.expire
	// worker settles it at its valid_until (DESIGN.md §6.3).
	EventPlanExpired = "plan.expired"
	// EventPlanRefunded is emitted for EVERY plan settlement — including a
	// zero-amount one (DESIGN.md §6.3: a fully used plan still emits it,
	// with a zero refund in the payload).
	EventPlanRefunded = "plan.refunded"
	// LedgerPlanRefund is the ledger kind of the refund anchor entry,
	// ref'd to the plan contract.
	LedgerPlanRefund = "billing.plan_refund"
	// chargeKindPlanRefund is the charges.kind of the refund charge row
	// (contract-owned, lease_id NULL — 0022 exactly-one-owner).
	chargeKindPlanRefund = "refund"
	// planExpiredRevokeReason is the revocation reason recorded on the
	// plan's endpoint.key_revoked / token_session.revoked events.
	planExpiredRevokeReason = "plan_expired"
)

var (
	// ErrPlanAlreadySettled reports that the plan's settlement was already
	// committed (a rerun or a concurrent worker). It is an idempotent skip,
	// not a failure: RunPlanExpiry does not report it.
	ErrPlanAlreadySettled = errors.New("billing: plan already settled")
	// ErrPlanNotExpired reports that the plan's valid_until is still in the
	// future under the settle lock (a stale scan candidate). It is an
	// idempotent skip, not a failure.
	ErrPlanNotExpired = errors.New("billing: plan not expired")
)

// PlanExpiryResult reports the settlement of one plan by RunPlanExpiry.
type PlanExpiryResult struct {
	ContractID string
	// Refund is the amount credited to the wallet (zero for a fully used
	// plan — a zero-amount settlement).
	Refund money.Amount
	// Currency is the settlement currency (the wallet's).
	Currency string
	// ChargeID and LedgerSeq are the refund charge and its ledger anchor;
	// both are empty/zero when Refund is zero (no money rows were written).
	ChargeID  string
	LedgerSeq int64
	// RevokedKeys and RevokedSessions count the revocations performed in
	// the settle transaction.
	RevokedKeys     int
	RevokedSessions int
	// Events lists the outbox event types emitted for the settlement.
	Events []string
}

// RunPlanExpiry settles every plan past its valid_until that has not been
// settled yet (the plan.expire worker tick, IMPLEMENTATION.md §6.14). The
// candidate scan is a plain lock-free SELECT on the pool — the scan never
// holds a lock into a settlement transaction (B2-04 lock-order note); each
// settlement re-checks the predicate under its own row locks. A per-plan
// failure does not poison the tick: a tampered or drifted plan is left
// unsettled (reported via the joined returned error, for operator
// attention on the next tick) while healthy plans still settle — the same
// skipped-error pattern as RunHourly.
func (s *Service) RunPlanExpiry(ctx context.Context) ([]PlanExpiryResult, error) {
	now := s.now().UTC()
	q := db.New(s.db)
	candidates, err := q.ListExpiredUnsettledPlans(ctx, ts(now))
	if err != nil {
		return nil, fmt.Errorf("billing: list expired plans: %w", err)
	}
	results := make([]PlanExpiryResult, 0, len(candidates))
	var skipped []error
	for _, contractID := range candidates {
		res, err := s.settlePlanExpiry(ctx, contractID, now)
		if err != nil {
			if errors.Is(err, ErrPlanAlreadySettled) || errors.Is(err, ErrPlanNotExpired) {
				// A concurrent worker (or the scan window) already handled
				// this plan; the rerun settles nothing for it.
				continue
			}
			skipped = append(skipped, fmt.Errorf("plan %s: %w", contractID, err))
			continue
		}
		results = append(results, res)
	}
	return results, errors.Join(skipped...)
}

// settlePlanExpiry settles one plan inside a single transaction (see the
// package doc for the lock order). Every failure rolls the whole
// transaction back — no partial settlement, no money without the settle
// marker, no revocation without the events.
func (s *Service) settlePlanExpiry(ctx context.Context, contractID string, now time.Time) (PlanExpiryResult, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return PlanExpiryResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	// Contract-first lock prefix (DECISIONS B2-05): contracts row, then
	// plan_quotas, then wallet, then agent — the same order every plan path
	// uses, so plan paths never lock the same rows in opposite order.
	contractRow, err := q.GetTokenContractForUpdate(ctx, contractID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PlanExpiryResult{}, ErrContractNotFound
		}
		return PlanExpiryResult{}, err
	}
	// Re-check the scan predicate under the plan_quotas row lock: an
	// already-settled plan is an idempotent skip, and a not-yet-expired one
	// (a stale scan candidate) is skipped too.
	quota, err := q.GetPlanQuotasForUpdate(ctx, contractRow.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PlanExpiryResult{}, fmt.Errorf("%w: signed plan has no plan_quotas row", ErrContractInvalid)
		}
		return PlanExpiryResult{}, err
	}
	if quota.RefundedAt.Valid {
		return PlanExpiryResult{}, ErrPlanAlreadySettled
	}
	validUntil := billingTimeFrom(quota.ValidUntil)
	if validUntil.After(now) {
		return PlanExpiryResult{}, ErrPlanNotExpired
	}
	walletRow, err := q.GetWalletByIDForUpdate(ctx, contractRow.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PlanExpiryResult{}, ErrWalletNotFound
		}
		return PlanExpiryResult{}, err
	}
	agentRow, err := q.GetLeaseAgentContextForUpdate(ctx, contractRow.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PlanExpiryResult{}, ErrAgentNotFound
		}
		return PlanExpiryResult{}, err
	}
	// Re-verify the stored contract exactly as the ingest path (JCS body
	// hash constant-time, both signatures, platform signer fail-closed). A
	// tampered or corrupt plan is left unsettled — never refunded.
	c, err := s.verifyStoredPlanContract(ctx, q, contractRow, walletRow, agentRow)
	if err != nil {
		return PlanExpiryResult{}, err
	}
	// The stored price must agree with the signed price; the signed value
	// is authoritative for the math (drift is data corruption — fail
	// closed before any money movement).
	storedPrice, err := money.Parse(quota.Price, walletRow.Currency)
	if err != nil {
		return PlanExpiryResult{}, fmt.Errorf("%w: stored plan price %q: %v", ErrContractInvalid, quota.Price, err)
	}
	if cmp, err := storedPrice.Cmp(c.Plan.Price); err != nil {
		return PlanExpiryResult{}, err
	} else if cmp != 0 {
		return PlanExpiryResult{}, fmt.Errorf("%w: stored plan price %s drifted from signed price %s",
			ErrContractInvalid, storedPrice.ValueString(), c.Plan.Price.ValueString())
	}
	// Currency and quota drift fail closed BEFORE any money movement. The
	// plan_quotas currency must be the wallet (region) currency: the stored
	// price was parsed in the wallet currency above, and a drifted currency
	// column would put the refund math on the wrong minor-unit scale. The
	// quota TOTALS must equal the signed plan quota (the signed body is
	// authoritative for the pro-rata weights). remaining can never exceed
	// total: the 0023 CHECK already enforces that at the DB level (drawdown
	// only decreases), so this check is defense-in-depth — an inflated
	// remaining would over-refund if the constraint were ever relaxed or a
	// new write path bypassed it.
	if quota.Currency != walletRow.Currency {
		return PlanExpiryResult{}, fmt.Errorf("%w: plan currency %q drifted from wallet currency %q",
			ErrContractInvalid, quota.Currency, walletRow.Currency)
	}
	if quota.TokensInTotal != c.Plan.Quota.In || quota.TokensOutTotal != c.Plan.Quota.Out ||
		quota.TokensCacheTotal != c.Plan.Quota.Cache {
		return PlanExpiryResult{}, fmt.Errorf("%w: stored quota totals %d/%d/%d drifted from signed quota %d/%d/%d",
			ErrContractInvalid, quota.TokensInTotal, quota.TokensOutTotal, quota.TokensCacheTotal,
			c.Plan.Quota.In, c.Plan.Quota.Out, c.Plan.Quota.Cache)
	}
	if quota.TokensInRemaining > quota.TokensInTotal || quota.TokensOutRemaining > quota.TokensOutTotal ||
		quota.TokensCacheRemaining > quota.TokensCacheTotal {
		return PlanExpiryResult{}, fmt.Errorf("%w: remaining quota %d/%d/%d exceeds total quota %d/%d/%d",
			ErrContractInvalid, quota.TokensInRemaining, quota.TokensOutRemaining, quota.TokensCacheRemaining,
			quota.TokensInTotal, quota.TokensOutTotal, quota.TokensCacheTotal)
	}
	// The weights come from the usage price pinned into the contract, with
	// the region/model/currency cross-checks (hard rules 1 and 10). The
	// not-yet-valid check is intentionally skipped at settlement: now is
	// past valid_until, which is always at/after the purchase, which was
	// validated at sign (DECISIONS B2-06).
	ref := strings.TrimSpace(c.Pricing.Usage.PriceRef)
	priceRef, err := s.catalog.UsagePriceByID(ref)
	if err != nil {
		return PlanExpiryResult{}, fmt.Errorf("%w: usage price %q: %v", ErrContractInvalid, ref, err)
	}
	if priceRef.Region != c.Region {
		return PlanExpiryResult{}, &region.RegionMismatchError{Expected: c.Region, Got: priceRef.Region}
	}
	if priceRef.Model != c.Workload.Model {
		return PlanExpiryResult{}, fmt.Errorf("%w: usage price model %q does not match contract model %q", ErrContractInvalid, priceRef.Model, c.Workload.Model)
	}
	if err := priceRef.Per1MIn.CheckCurrency(money.Currency(walletRow.Currency)); err != nil {
		return PlanExpiryResult{}, err
	}
	// The overflow policy must agree between the signed body (re-verified
	// above) and the plan_quotas row — same drift check as ingest.
	if c.Plan.OverflowPolicy != quota.OverflowPolicy {
		return PlanExpiryResult{}, fmt.Errorf("%w: overflow policy drift (body %q vs plan_quotas %q)",
			ErrContractInvalid, c.Plan.OverflowPolicy, quota.OverflowPolicy)
	}

	purchasedAt := billingTimeFrom(quota.PurchasedAt)

	// The pro-rata refund of the unused weighted quota: exact decimal,
	// half-away-from-zero to minor units, zero when nothing remains, capped
	// at the signed price, fail-closed on a zero total.
	refund, err := PlanRefund(c.Plan.Price, priceRef.Per1MIn, priceRef.Per1MOut, priceRef.Per1MCache,
		quota.TokensInRemaining, quota.TokensOutRemaining, quota.TokensCacheRemaining,
		quota.TokensInTotal, quota.TokensOutTotal, quota.TokensCacheTotal)
	if err != nil {
		return PlanExpiryResult{}, fmt.Errorf("%w: plan refund math: %v", ErrContractInvalid, err)
	}

	// Claim the settlement: the guarded one-shot write (refunded_at IS NULL)
	// is the idempotency and concurrency detector — a miss means a
	// concurrent worker already settled the plan; roll back and move no
	// money (ErrPlanAlreadySettled is the caller's idempotent skip).
	setRows, err := q.SettlePlanQuotas(ctx, db.SettlePlanQuotasParams{
		ContractID:   contractRow.ID,
		SettledAt:    ts(now),
		RefundAmount: refund.ValueString(),
	})
	if err != nil {
		return PlanExpiryResult{}, err
	}
	if setRows != 1 {
		return PlanExpiryResult{}, ErrPlanAlreadySettled
	}

	var (
		chargeID  string
		ledgerSeq int64
	)
	if refund.IsPositive() {
		// Wallet credit: the refund is a credit, never a cap-consuming
		// charge (AUDIT-M2 — the cap union stays rental_hour/usage/
		// plan_purchase).
		if _, err := q.CreditWalletBalance(ctx, db.CreditWalletBalanceParams{
			ID: walletRow.ID, Amount: refund.ValueString(),
		}); err != nil {
			return PlanExpiryResult{}, err
		}
		chargeID, err = newBillingID("ch", now)
		if err != nil {
			return PlanExpiryResult{}, err
		}
		// The refund charge window is the plan's lifetime (purchase ->
		// valid_until), like the SLA credit's period window: the money is
		// for the plan, over its lifetime, not for a point in time.
		payload, err := json.Marshal(struct {
			ContractID     string       `json:"contract_id"`
			ChargeID       string       `json:"charge_id"`
			Kind           string       `json:"kind"`
			Refund         money.Amount `json:"refund"`
			Currency       string       `json:"currency"`
			RemainingIn    int64        `json:"remaining_in"`
			RemainingOut   int64        `json:"remaining_out"`
			RemainingCache int64        `json:"remaining_cache"`
			Price          money.Amount `json:"price"`
			WindowStart    time.Time    `json:"window_start"`
			WindowEnd      time.Time    `json:"window_end"`
		}{
			ContractID: contractRow.ID, ChargeID: chargeID, Kind: chargeKindPlanRefund,
			Refund: refund, Currency: walletRow.Currency,
			RemainingIn: quota.TokensInRemaining, RemainingOut: quota.TokensOutRemaining, RemainingCache: quota.TokensCacheRemaining,
			Price:       c.Plan.Price,
			WindowStart: purchasedAt.UTC(), WindowEnd: validUntil.UTC(),
		})
		if err != nil {
			return PlanExpiryResult{}, err
		}
		entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
			RegionID: contractRow.RegionID, Kind: LedgerPlanRefund, RefID: contractRow.ID,
			Body: payload, CreatedAt: now,
		})
		if err != nil {
			return PlanExpiryResult{}, err
		}
		ledgerSeq = entry.Seq
		if err := q.InsertCharge(ctx, db.InsertChargeParams{
			ID: chargeID, LeaseID: pgtype.Text{}, ContractID: billingNullableText(contractRow.ID), Kind: chargeKindPlanRefund,
			Currency: walletRow.Currency, WindowStart: ts(purchasedAt), WindowEnd: ts(validUntil),
			LedgerSeq: entry.Seq, Amount: refund.ValueString(),
		}); err != nil {
			return PlanExpiryResult{}, err
		}
		if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
			AgentID:      billingNullableText(contractRow.AgentID),
			UserID:       billingNullableText(walletRow.UserID),
			Action:       LedgerPlanRefund,
			ParamsDigest: entry.Hash[:],
			Result:       billingNullableText(chargeID),
			LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
			CreatedAt:    ts(now),
		}); err != nil {
			return PlanExpiryResult{}, err
		}
	}

	// Revoke the plan's pool keys in the same transaction (after the
	// wallet lock — endpoint_keys -> token_sessions are the settle path's
	// last locks). Only non-revoked keys are touched; each emits
	// endpoint.key_revoked with the pinned reason.
	keyRows, err := q.RevokePlanPoolKeys(ctx, db.RevokePlanPoolKeysParams{
		ContractID: billingNullableText(contractRow.ID), Column2: ts(now),
	})
	if err != nil {
		return PlanExpiryResult{}, err
	}
	for _, k := range keyRows {
		payload, err := json.Marshal(struct {
			ContractID string    `json:"contract_id"`
			ScopeKind  string    `json:"scope_kind"`
			KeyID      string    `json:"key_id"`
			Last4      string    `json:"last4"`
			Reason     string    `json:"reason"`
			RevokedAt  time.Time `json:"revoked_at"`
		}{
			ContractID: contractRow.ID, ScopeKind: contractRow.Kind,
			KeyID: k.ID, Last4: k.Last4, Reason: planExpiredRevokeReason, RevokedAt: now,
		})
		if err != nil {
			return PlanExpiryResult{}, err
		}
		if err := q.InsertEvent(ctx, db.InsertEventParams{
			WalletID: walletRow.ID, AgentID: billingNullableText(contractRow.AgentID),
			Type: "endpoint.key_revoked", Payload: payload, CreatedAt: ts(now),
		}); err != nil {
			return PlanExpiryResult{}, err
		}
		if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
			AgentID:   billingNullableText(contractRow.AgentID),
			UserID:    billingNullableText(walletRow.UserID),
			Action:    "endpoint.key_revoked",
			Result:    billingNullableText(k.ID),
			CreatedAt: ts(now),
		}); err != nil {
			return PlanExpiryResult{}, err
		}
	}

	// Revoke the plan's live sessions (non-revoked, unexpired) in the same
	// transaction; each emits token_session.revoked. Already-expired
	// sessions are left untouched and emit no event (the B1-01 cascade
	// rule).
	sessionRows, err := q.RevokeTokenSessionsForContract(ctx, db.RevokeTokenSessionsForContractParams{
		ContractID: contractRow.ID, Column2: ts(now),
	})
	if err != nil {
		return PlanExpiryResult{}, err
	}
	for _, sess := range sessionRows {
		payload, err := json.Marshal(struct {
			ContractID string `json:"contract_id"`
			SessionID  string `json:"session_id"`
			PoolKeyID  string `json:"pool_key_id"`
			Reason     string `json:"reason"`
		}{
			ContractID: contractRow.ID, SessionID: sess.ID,
			PoolKeyID: sess.PoolKeyID, Reason: planExpiredRevokeReason,
		})
		if err != nil {
			return PlanExpiryResult{}, err
		}
		if err := q.InsertEvent(ctx, db.InsertEventParams{
			WalletID: walletRow.ID, AgentID: billingNullableText(contractRow.AgentID),
			Type: "token_session.revoked", Payload: payload, CreatedAt: ts(now),
		}); err != nil {
			return PlanExpiryResult{}, err
		}
		if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
			AgentID:   billingNullableText(contractRow.AgentID),
			UserID:    billingNullableText(walletRow.UserID),
			Action:    "token_session.revoked",
			Result:    billingNullableText(sess.ID),
			CreatedAt: ts(now),
		}); err != nil {
			return PlanExpiryResult{}, err
		}
	}

	// plan.expired + plan.refunded — emitted for EVERY settlement,
	// including a zero refund (DESIGN.md §6.3). The once-only guarantee is
	// the one-shot guarded claim above (SettlePlanQuotas under
	// refunded_at IS NULL): it admitted THIS transaction as the sole
	// settler, so no other transaction can emit these events for the plan.
	// That guarded claim — not any events-table dedup — is what makes the
	// writes once-only: no unique index covers the plan.* event types (only
	// cap.warning/cap.reached carry events_cap_scope_idx), so
	// InsertEventIfAbsent here always inserts exactly one row; the
	// inserted != 1 checks below are a defensive backstop (inert today,
	// they would only fire if a future migration added a covering unique
	// index and a duplicate were attempted).
	scopeKey := planEventScopeKey(contractRow.ID)
	evPayload, err := planExpiryEventPayload(contractRow, walletRow, scopeKey, validUntil, refund, chargeID, len(keyRows), len(sessionRows))
	if err != nil {
		return PlanExpiryResult{}, err
	}
	events := make([]string, 0, 2)
	inserted, err := q.InsertEventIfAbsent(ctx, db.InsertEventIfAbsentParams{
		WalletID: walletRow.ID, AgentID: billingNullableText(contractRow.AgentID),
		Type: EventPlanExpired, Payload: evPayload, CreatedAt: ts(now),
	})
	if err != nil {
		return PlanExpiryResult{}, err
	}
	if inserted != 1 {
		return PlanExpiryResult{}, fmt.Errorf("%w: plan.expired event already exists", ErrContractInvalid)
	}
	events = append(events, EventPlanExpired)
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      billingNullableText(contractRow.AgentID),
		UserID:       billingNullableText(walletRow.UserID),
		Action:       EventPlanExpired,
		ParamsDigest: nil,
		Result:       billingNullableText(scopeKey),
		CreatedAt:    ts(now),
	}); err != nil {
		return PlanExpiryResult{}, err
	}
	inserted, err = q.InsertEventIfAbsent(ctx, db.InsertEventIfAbsentParams{
		WalletID: walletRow.ID, AgentID: billingNullableText(contractRow.AgentID),
		Type: EventPlanRefunded, Payload: evPayload, CreatedAt: ts(now),
	})
	if err != nil {
		return PlanExpiryResult{}, err
	}
	if inserted != 1 {
		return PlanExpiryResult{}, fmt.Errorf("%w: plan.refunded event already exists", ErrContractInvalid)
	}
	events = append(events, EventPlanRefunded)
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      billingNullableText(contractRow.AgentID),
		UserID:       billingNullableText(walletRow.UserID),
		Action:       EventPlanRefunded,
		ParamsDigest: nil,
		Result:       billingNullableText(scopeKey),
		CreatedAt:    ts(now),
	}); err != nil {
		return PlanExpiryResult{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return PlanExpiryResult{}, err
	}
	return PlanExpiryResult{
		ContractID: contractRow.ID, Refund: refund, Currency: walletRow.Currency,
		ChargeID: chargeID, LedgerSeq: ledgerSeq,
		RevokedKeys: len(keyRows), RevokedSessions: len(sessionRows),
		Events: events,
	}, nil
}

// planExpiryEventPayload builds the server-side payload shared by the
// plan.expired and plan.refunded events (hard rule 7: no agent-supplied
// text).
func planExpiryEventPayload(
	contractRow db.GetTokenContractForUpdateRow,
	walletRow db.GetWalletByIDForUpdateRow,
	scopeKey string,
	validUntil time.Time,
	refund money.Amount,
	chargeID string,
	revokedKeys, revokedSessions int,
) ([]byte, error) {
	return json.Marshal(struct {
		ContractID      string       `json:"contract_id"`
		WalletID        string       `json:"wallet_id"`
		AgentID         string       `json:"agent_id"`
		ScopeKey        string       `json:"scope_key"`
		ValidUntil      time.Time    `json:"valid_until"`
		Refund          money.Amount `json:"refund"`
		Currency        string       `json:"currency"`
		ChargeID        string       `json:"charge_id,omitempty"`
		RevokedKeys     int          `json:"revoked_keys"`
		RevokedSessions int          `json:"revoked_sessions"`
	}{
		ContractID: contractRow.ID, WalletID: walletRow.ID, AgentID: contractRow.AgentID,
		ScopeKey: scopeKey, ValidUntil: validUntil.UTC(),
		Refund: refund, Currency: walletRow.Currency, ChargeID: chargeID,
		RevokedKeys: revokedKeys, RevokedSessions: revokedSessions,
	})
}
