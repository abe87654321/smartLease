package billing

// Plan (kind-plan) usage billing: quota drawdown, overflow and hard-stop
// throttling (IMPLEMENTATION.md §6.14, DESIGN.md §4.1/§5.5). The flow path
// in usage_service.go stays wallet-first (SI-31); every plan path takes the
// contract-first prefix, so the two prefixes never lock the same rows in
// opposite order (no cross-kind lock cycle — DECISIONS B2-05).

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/tokencontract"
)

const (
	// EventPlanQuotaExhausted is emitted exactly once, by the ingest
	// transaction that first exhausts a HARD_STOP plan's total remaining
	// quota (DESIGN.md §6.3: "emitted once per exhaustion"; only hard_stop
	// plans throttle, so a flow plan's exhaustion — its overflow keeps
	// being charged — emits nothing).
	EventPlanQuotaExhausted = "plan.quota_exhausted"
	// EventPlanThrottled is emitted when a hard_stop plan is marked
	// throttled; deduped like cap events (DESIGN.md §6.3). The gateway
	// serves 429 CAP_REACHED to the plan's sessions from the pushed
	// desired state (PoolKeyBinding.Throttled).
	EventPlanThrottled = "plan.throttled"
)

// planQuotaDrawdown is the per-bucket split of one usage batch against the
// plan's current quota remaining: consumed is drawn down from the quota
// (prepaid — never charged), overflow is the excess the signed overflow
// policy handles (flow: charged; hard_stop: absorbed).
type planQuotaDrawdown struct {
	ConsumeIn     int64
	ConsumeOut    int64
	ConsumeCache  int64
	OverflowIn    int64
	OverflowOut   int64
	OverflowCache int64
}

// computePlanDrawdown splits the batch tokens per bucket:
// consumed = min(batch, remaining), overflow = batch − consumed. Every input
// must be non-negative or the drawdown fails closed (a negative remaining is
// schema-impossible — the 0023 CHECK — so any negative is drift).
func computePlanDrawdown(tokensIn, tokensOut, tokensCache int64, remIn, remOut, remCache int64) (planQuotaDrawdown, error) {
	if tokensIn < 0 || tokensOut < 0 || tokensCache < 0 {
		return planQuotaDrawdown{}, fmt.Errorf("%w: token counts must not be negative", ErrInvalidInput)
	}
	if remIn < 0 || remOut < 0 || remCache < 0 {
		return planQuotaDrawdown{}, fmt.Errorf("%w: quota remaining must not be negative", ErrInvalidInput)
	}
	d := planQuotaDrawdown{
		ConsumeIn:    min(tokensIn, remIn),
		ConsumeOut:   min(tokensOut, remOut),
		ConsumeCache: min(tokensCache, remCache),
	}
	d.OverflowIn = tokensIn - d.ConsumeIn
	d.OverflowOut = tokensOut - d.ConsumeOut
	d.OverflowCache = tokensCache - d.ConsumeCache
	return d, nil
}

// HasOverflow reports whether any bucket overflowed the quota — the batch
// then touches money (flow) or the throttle check (hard_stop).
func (d planQuotaDrawdown) HasOverflow() bool {
	return d.OverflowIn > 0 || d.OverflowOut > 0 || d.OverflowCache > 0
}

// NewRemaining returns the post-drawdown counters the ingest transaction
// writes back to plan_quotas (always non-negative: consumed <= remaining).
func (d planQuotaDrawdown) NewRemaining(remIn, remOut, remCache int64) (newIn, newOut, newCache int64) {
	return remIn - d.ConsumeIn, remOut - d.ConsumeOut, remCache - d.ConsumeCache
}

// planQuotaExhausted is the hard-stop throttle condition (DESIGN.md §5.5):
// the TOTAL remaining quota — all three buckets — reached zero. A partial
// overflow while any bucket remains is absorbed without throttling.
func planQuotaExhausted(remIn, remOut, remCache int64) bool {
	return remIn == 0 && remOut == 0 && remCache == 0
}

// planEventScopeKey is the per-plan event dedupe scope: the same
// HasCapEvent/InsertEventIfAbsent pattern as the agent monthly cap scope,
// keyed per plan contract instead of per agent-month.
func planEventScopeKey(contractID string) string {
	return "plan:" + contractID
}

// ingestPlanUsageBatch bills one plan (kind-plan) usage batch in a single
// transaction (IMPLEMENTATION.md §6.14). The quota buckets draw down in the
// same transaction as any charge/ledger write (atomic — a crash never loses
// quota or double-charges), tokens within the quota are never charged
// (prepaid; no double charge), and the overflow follows the signed policy:
//   - flow:      priced at the contract's pinned usage.price_ref (exact
//     decimals) and charged min(priced, monthly headroom, wallet available)
//     — the same split and shared agent:<id>:month:<ym> cap scope as the
//     flow path (B1-08);
//   - hard_stop: absorbed, never priced or charged (no charge row, no
//     ledger, absorbed 0); when the drawdown leaves the total remaining
//     quota at zero the plan is throttled (first exhaustion only) so the
//     gateway answers 429 CAP_REACHED to its sessions.
//
// No overflow in any bucket → no wallet charge, no charges row, no ledger
// entry, absorbed 0; the batch is still marked ingested (the usage stays
// visible in reports through the usage_batches rows).
//
// Lock order: usage_batch (caller tick, FOR UPDATE SKIP LOCKED) → contract
// FOR UPDATE (kind plan pinned) → plan_quotas FOR UPDATE → wallet FOR UPDATE
// → agent. Every plan path starts at the contract row (session admission,
// CreatePoolKey, expiry settlement); the flow/lease wallet-first paths never
// lock plan contracts, so there is no cross-kind lock cycle (DECISIONS
// B2-05; Postgres deadlock detection remains the backstop).
func (s *Service) ingestPlanUsageBatch(ctx context.Context, tx pgx.Tx, q *db.Queries, batch db.GetPendingUsageBatchForUpdateRow, now time.Time) (*UsageIngestResult, error) {
	contractID := strings.TrimSpace(batch.ContractID.String)
	sessionID := strings.TrimSpace(batch.SessionID.String)
	tokensIn, tokensOut, tokensCache := batch.TokensIn.Int64, batch.TokensOut.Int64, batch.TokensCache.Int64
	if tokensIn < 0 || tokensOut < 0 || tokensCache < 0 ||
		tokensIn > 1_000_000_000 || tokensOut > 1_000_000_000 || tokensCache > 1_000_000_000 {
		return nil, fmt.Errorf("%w: invalid token counts", ErrInvalidInput)
	}
	if tokensCache > tokensIn {
		return nil, fmt.Errorf("%w: tokens_cache must not exceed tokens_in", ErrInvalidInput)
	}
	windowStart := billingTimeFrom(batch.WindowStart)
	windowEnd := billingTimeFrom(batch.WindowEnd)
	if windowStart.IsZero() || windowEnd.IsZero() || windowEnd.Before(windowStart) {
		return nil, fmt.Errorf("%w: invalid usage batch window", ErrInvalidInput)
	}

	// Contract-first lock prefix (IMPLEMENTATION.md §6.14). The dispatch
	// pre-read already branched on kind; a kind change under the lock (or a
	// corrupt row) fails closed before any money movement.
	contractRow, err := q.GetTokenContractForUpdate(ctx, contractID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrContractNotFound
		}
		return nil, err
	}
	if contractRow.Kind != tokencontract.KindPlan {
		return nil, fmt.Errorf("%w: batch contract kind %q", ErrContractInvalid, contractRow.Kind)
	}
	// A signed plan always has its plan_quotas row (created atomically with
	// the purchase at sign, B2-04); a missing row is data corruption.
	quota, err := q.GetPlanQuotasForUpdate(ctx, contractRow.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("%w: signed plan has no plan_quotas row", ErrContractInvalid)
		}
		return nil, err
	}
	walletRow, err := q.GetWalletByIDForUpdate(ctx, contractRow.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrWalletNotFound
		}
		return nil, err
	}
	agentRow, err := q.GetLeaseAgentContextForUpdate(ctx, contractRow.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrAgentNotFound
		}
		return nil, err
	}
	c, err := s.verifyStoredPlanContract(ctx, q, contractRow, walletRow, agentRow)
	if err != nil {
		return nil, err
	}
	if sessionID != "" {
		// A non-empty session must resolve to this contract's session row.
		// Expired/revoked sessions are accepted: the usage was metered while
		// the key was valid (DECISIONS B1-06(5)).
		if _, err := q.GetTokenSessionByContractAndID(ctx, db.GetTokenSessionByContractAndIDParams{
			ContractID: contractRow.ID, ID: sessionID,
		}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, fmt.Errorf("%w: batch session does not belong to contract %s", ErrInvalidInput, contractRow.ID)
			}
			return nil, err
		}
	}

	// A batch metered before the plan's valid_until but ingested AFTER the
	// plan.expire settlement is prepaid tail usage (the <=60 s metering
	// window outlives the settle tick). quota.RefundedAt was read under this
	// same plan_quotas row lock, so a NULL here means unsettled and a set
	// value means the settlement committed before this transaction reached
	// the lock — the two paths serialize on this row and cannot interleave
	// (settle-then-ingest vs ingest-then-settle are the only outcomes, both
	// correct: DECISIONS B2-06 fix). If settled: the remaining quota was
	// already refunded (or fully consumed) at settlement, so this batch
	// draws down nothing and is charged nothing for BOTH overflow policies
	// — flow would otherwise charge overflow the refund already accounted
	// for, hard_stop would otherwise hand the agent free in-quota tokens
	// after the refund. The plan is untouched (no quota decrement, no
	// wallet movement, no charge/ledger row); the batch is still marked
	// ingested (NULL charge_id, absorbed 0) so the usage stays visible in
	// reports. The UpdatePlanQuotasDrawdown guard (refunded_at IS NULL) is
	// the DB-level backstop for the same invariant.
	if quota.RefundedAt.Valid {
		zero, err := money.Zero(money.Currency(walletRow.Currency))
		if err != nil {
			return nil, err
		}
		updatedBatch, err := q.MarkUsageBatchIngested(ctx, db.MarkUsageBatchIngestedParams{
			NodeID: batch.NodeID, BatchID: batch.BatchID,
			IngestedAt:     ts(now),
			ChargeID:       pgtype.Text{}, // no charge row: absorbed tail, no money
			AbsorbedAmount: zero.ValueString(),
		})
		if err != nil {
			return nil, err
		}
		if updatedBatch != 1 {
			return nil, ErrUsageBatchAlreadyIngested
		}
		// Commit the mark: this branch returns BEFORE the main path's
		// commit, and the caller (ingestUsageBatch) only defers a rollback —
		// without this commit the mark would be discarded and the batch
		// left pending forever (retried and re-rolled-back on every tick).
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &UsageIngestResult{
			NodeID: batch.NodeID, BatchID: batch.BatchID, ContractID: contractRow.ID,
			TokensIn: tokensIn, TokensOut: tokensOut, TokensCache: tokensCache,
			Currency: walletRow.Currency, Priced: zero, Charged: zero, Absorbed: zero,
			PlanSettled: true,
		}, nil
	}

	// The pinned usage price ref must resolve for BOTH overflow policies:
	// flow prices the overflow at it, hard_stop must keep it valid so a plan
	// can never outlive its price pin (IMPLEMENTATION.md §6.14: "verify the
	// stored contract exactly as the flow path").
	ref := strings.TrimSpace(c.Pricing.Usage.PriceRef)
	price, err := s.catalog.UsagePriceByID(ref)
	if err != nil {
		return nil, fmt.Errorf("%w: usage price %q: %v", ErrContractInvalid, ref, err)
	}
	if price.Region != c.Region {
		return nil, &region.RegionMismatchError{Expected: c.Region, Got: price.Region}
	}
	if price.Model != c.Workload.Model {
		return nil, fmt.Errorf("%w: usage price model %q does not match contract model %q", ErrContractInvalid, price.Model, c.Workload.Model)
	}
	if err := price.Per1MIn.CheckCurrency(money.Currency(walletRow.Currency)); err != nil {
		return nil, err
	}
	if price.ValidFrom.After(now) {
		return nil, fmt.Errorf("%w: usage price %q is not yet valid", ErrContractInvalid, ref)
	}

	// The overflow policy must agree between the signed body (re-verified
	// above) and the plan_quotas row (created from the body at sign, B2-04).
	// The signed value is authoritative for billing; drift between the two
	// is data corruption — fail closed before any money movement (a flipped
	// row would either charge overflow that is contractually absorbed, or
	// silently absorb overflow that is contractually charged).
	if c.Plan.OverflowPolicy != quota.OverflowPolicy {
		return nil, fmt.Errorf("%w: overflow policy drift (body %q vs plan_quotas %q)",
			ErrContractInvalid, c.Plan.OverflowPolicy, quota.OverflowPolicy)
	}
	overflowPolicy := c.Plan.OverflowPolicy

	// Draw the quota buckets down under the plan_quotas row lock, in the
	// same transaction as the charge/ledger below.
	draw, err := computePlanDrawdown(tokensIn, tokensOut, tokensCache,
		quota.TokensInRemaining, quota.TokensOutRemaining, quota.TokensCacheRemaining)
	if err != nil {
		return nil, err
	}
	updated, err := q.UpdatePlanQuotasDrawdown(ctx, db.UpdatePlanQuotasDrawdownParams{
		TokensIn:    draw.ConsumeIn,
		TokensOut:   draw.ConsumeOut,
		TokensCache: draw.ConsumeCache,
		ContractID:  contractRow.ID,
	})
	if err != nil {
		return nil, err
	}
	if updated != 1 {
		// Under the FOR UPDATE row lock the guarded update can only miss on
		// data drift — fail closed (the 0023 CHECK is the backstop).
		return nil, fmt.Errorf("%w: plan quota drawdown wrote no rows", ErrContractInvalid)
	}
	newIn, newOut, newCache := draw.NewRemaining(quota.TokensInRemaining, quota.TokensOutRemaining, quota.TokensCacheRemaining)

	zero, err := money.Zero(money.Currency(walletRow.Currency))
	if err != nil {
		return nil, err
	}
	priced, charged, absorbed := zero, zero, zero
	var (
		chargeID  string
		ledgerSeq int64
		events    []string
	)
	throttled := false

	switch overflowPolicy {
	case tokencontract.OverflowFlow:
		// Overflow priced at the pinned ref (the quota portion is prepaid
		// and never re-priced): ComputeUsageCharge's internal clamp caps
		// the overflow cache at the overflow input.
		if draw.HasOverflow() {
			priced, err = ComputeUsageCharge(price, draw.OverflowIn, draw.OverflowOut, draw.OverflowCache)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrContractInvalid, err)
			}
			capTime := windowStart
			if capTime.IsZero() {
				capTime = now
			}
			capState, err := loadFlowCapState(ctx, q, contractRow.AgentID, contractRow.RegionID, walletRow.Currency, walletRow.UserID, capTime)
			if err != nil {
				return nil, err
			}
			monthlyRemaining, err := remainingCap(capState.monthlyCap, capState.monthlyUsed)
			if err != nil {
				return nil, err
			}
			walletAvailable, err := money.Parse(walletRow.Balance, walletRow.Currency)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid wallet balance", ErrHoldState)
			}
			charged, absorbed, err = flowChargeSplit(priced, monthlyRemaining, walletAvailable)
			if err != nil {
				return nil, err
			}
			if charged.IsPositive() {
				if _, err := q.ChargeWalletBalance(ctx, db.ChargeWalletBalanceParams{
					ID: walletRow.ID, Amount: charged.ValueString(),
				}); err != nil {
					if errors.Is(err, pgx.ErrNoRows) {
						return nil, ErrInsufficientBalance
					}
					return nil, err
				}
				chargeID, err = newBillingID("ch", now)
				if err != nil {
					return nil, err
				}
				payload, err := json.Marshal(struct {
					ContractID     string       `json:"contract_id"`
					ChargeID       string       `json:"charge_id"`
					Kind           string       `json:"kind"`
					Amount         money.Amount `json:"amount"`
					Currency       string       `json:"currency"`
					PricedAmount   money.Amount `json:"priced_amount"`
					Absorbed       money.Amount `json:"absorbed_amount"`
					UsagePriceRef  string       `json:"usage_price_ref"`
					OverflowPolicy string       `json:"overflow_policy"`
					ConsumeIn      int64        `json:"quota_consumed_in"`
					ConsumeOut     int64        `json:"quota_consumed_out"`
					ConsumeCache   int64        `json:"quota_consumed_cache"`
					TokensIn       int64        `json:"tokens_in"`
					TokensOut      int64        `json:"tokens_out"`
					TokensCache    int64        `json:"tokens_cache"`
					WindowStart    time.Time    `json:"window_start"`
					WindowEnd      time.Time    `json:"window_end"`
					NodeID         string       `json:"node_id"`
					BatchID        string       `json:"batch_id"`
					SessionID      string       `json:"session_id,omitempty"`
				}{
					ContractID: contractRow.ID, ChargeID: chargeID, Kind: "usage",
					Amount: charged, Currency: walletRow.Currency,
					PricedAmount: priced, Absorbed: absorbed,
					UsagePriceRef:  ref,
					OverflowPolicy: overflowPolicy,
					ConsumeIn:      draw.ConsumeIn, ConsumeOut: draw.ConsumeOut, ConsumeCache: draw.ConsumeCache,
					TokensIn: tokensIn, TokensOut: tokensOut, TokensCache: tokensCache,
					WindowStart: windowStart.UTC(), WindowEnd: windowEnd.UTC(),
					NodeID: batch.NodeID, BatchID: batch.BatchID, SessionID: sessionID,
				})
				if err != nil {
					return nil, err
				}
				entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
					RegionID: contractRow.RegionID, Kind: "billing.usage", RefID: contractRow.ID,
					Body: payload, CreatedAt: now,
				})
				if err != nil {
					return nil, err
				}
				ledgerSeq = entry.Seq
				if err := q.InsertCharge(ctx, db.InsertChargeParams{
					ID: chargeID, LeaseID: pgtype.Text{}, ContractID: billingNullableText(contractRow.ID), Kind: "usage",
					Currency: walletRow.Currency, WindowStart: ts(windowStart), WindowEnd: ts(windowEnd),
					LedgerSeq: entry.Seq, Amount: charged.ValueString(),
				}); err != nil {
					return nil, err
				}
				// B3-08 (§6.16): the batch's node owns the plan OVERFLOW
				// revenue share, in the SAME transaction (only the charged
				// overflow accrues; the quota portion is prepaid and never
				// attributed — DECISIONS B3-08). Runs after the renter-side
				// ledger append (advisory lock already held).
				if _, _, err := AppendOwnerRevenue(ctx, tx, OwnerRevenueWrite{
					NodeID:     batch.NodeID,
					RegionID:   contractRow.RegionID,
					Currency:   walletRow.Currency,
					Amount:     charged,
					Kind:       LedgerOwnerRevenueAccrual,
					RefID:      chargeID,
					SourceKind: "usage",
					ShareBPS:   s.ownerShareBPS,
					CreatedAt:  now,
				}); err != nil {
					return nil, err
				}
				if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
					AgentID:      billingNullableText(contractRow.AgentID),
					UserID:       billingNullableText(walletRow.UserID),
					Action:       "billing.usage",
					ParamsDigest: entry.Hash[:],
					Result:       billingNullableText(chargeID),
					LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
					CreatedAt:    ts(now),
				}); err != nil {
					return nil, err
				}
			}
			// Monthly cap events for the overflow charge — the shared
			// agent:<id>:month:<ym> scope, so each agent-month warns/reaches
			// at most once across lease, flow and plan charges (DESIGN §5.5).
			monthlyAfter, err := capState.monthlyUsed.Add(charged)
			if err != nil {
				return nil, err
			}
			capEvents, err := s.recordFlowCapEvents(ctx, q, contractRow, walletRow, capState, monthlyAfter, capTime, now)
			if err != nil {
				return nil, err
			}
			events = append(events, capEvents...)
		}
	case tokencontract.OverflowHardStop:
		// The overflow is absorbed, never priced or charged: no charge row,
		// no ledger entry, the batch's absorbed amount stays 0 (there is no
		// ledger-anchored money figure for unpriced tokens).
	default:
		return nil, fmt.Errorf("%w: unknown overflow policy %q", ErrContractInvalid, overflowPolicy)
	}

	// Hard-stop throttle (DESIGN.md §5.5): only at zero TOTAL remaining,
	// first exhaustion only — the guarded flag flip is the detector (no
	// top-up in B2, so at most one exhaustion per plan lifetime). The flag
	// does not clear in B2 (the expiry settlement resets it, B2-06); the
	// gateway 429s the plan's sessions from the pushed desired state.
	if overflowPolicy == tokencontract.OverflowHardStop &&
		planQuotaExhausted(newIn, newOut, newCache) && !quota.Throttled {
		setRows, err := q.SetPlanQuotasThrottled(ctx, contractRow.ID)
		if err != nil {
			return nil, err
		}
		if setRows != 1 {
			// The read and the flip share the row lock, so a non-1 result is
			// data drift — fail closed.
			return nil, fmt.Errorf("%w: plan throttle flag could not be set", ErrContractInvalid)
		}
		throttled = true
		ev, err := s.recordPlanThrottleEvents(ctx, q, contractRow, walletRow, quota, now)
		if err != nil {
			return nil, err
		}
		events = append(events, ev...)
	}

	result := UsageIngestResult{
		NodeID: batch.NodeID, BatchID: batch.BatchID, ContractID: contractRow.ID,
		TokensIn: tokensIn, TokensOut: tokensOut, TokensCache: tokensCache,
		Currency: walletRow.Currency, Priced: priced, Charged: charged, Absorbed: absorbed,
		Throttled: throttled,
	}
	updatedBatch, err := q.MarkUsageBatchIngested(ctx, db.MarkUsageBatchIngestedParams{
		NodeID: batch.NodeID, BatchID: batch.BatchID,
		IngestedAt:     ts(now),
		ChargeID:       pgtype.Text{String: chargeID, Valid: chargeID != ""},
		AbsorbedAmount: absorbed.ValueString(),
	})
	if err != nil {
		return nil, err
	}
	if updatedBatch != 1 {
		return nil, ErrUsageBatchAlreadyIngested
	}
	result.ChargeID = chargeID
	result.LedgerSeq = ledgerSeq
	result.Events = events

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &result, nil
}

// verifyStoredPlanContract re-validates a stored plan token contract against
// its row, the locked wallet and the agent row, and verifies both
// signatures (IMPLEMENTATION.md §6.14: "verify the stored contract exactly
// as the flow path"). Every failure fails closed: the caller returns an
// error, the transaction rolls back, and the batch stays pending with no
// quota or money movement. It mirrors verifyStoredFlowContract (the flow
// pins stay byte-stable for SI-31) and adds the plan-term requirement: a
// kind-plan body without a plan term is invalid, whatever the signatures.
func (s *Service) verifyStoredPlanContract(
	ctx context.Context,
	q *db.Queries,
	contractRow db.GetTokenContractForUpdateRow,
	walletRow db.GetWalletByIDForUpdateRow,
	agentRow db.GetLeaseAgentContextForUpdateRow,
) (tokencontract.TokenContract, error) {
	if contractRow.Kind != tokencontract.KindPlan {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: contract kind %q is not a plan", ErrContractInvalid, contractRow.Kind)
	}
	// "Signed" means both signatures and the ledger anchor are present.
	if len(contractRow.LesseeSig) == 0 || len(contractRow.LessorSig) == 0 || !contractRow.LedgerSeq.Valid {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: contract is not signed", ErrContractInvalid)
	}
	var c tokencontract.TokenContract
	if err := json.Unmarshal(contractRow.Body, &c); err != nil {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: decode body: %v", ErrContractInvalid, err)
	}
	c.Signatures = nil
	if err := c.Validate(); err != nil {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if c.Plan == nil {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: plan contract body carries no plan term", ErrContractInvalid)
	}
	if c.ContractID != contractRow.ID {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: contract_id mismatch", ErrContractInvalid)
	}
	recomputedHash, err := tokencontract.Hash(c)
	if err != nil {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if len(contractRow.BodyHash) != 32 || !constantTimeEqual(recomputedHash[:], contractRow.BodyHash) {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: body_hash mismatch", ErrContractInvalid)
	}
	// Row/body ownership and region isolation (hard rule 10).
	if contractRow.WalletID != walletRow.ID || c.Parties.Wallet != walletRow.ID {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: contract wallet mismatch", ErrContractInvalid)
	}
	if contractRow.AgentID != agentRow.ID || c.Parties.Agent != agentRow.ID {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: contract agent mismatch", ErrContractInvalid)
	}
	if contractRow.RegionID != walletRow.RegionID || c.Region != walletRow.RegionID {
		return tokencontract.TokenContract{}, &region.RegionMismatchError{Expected: walletRow.RegionID, Got: c.Region}
	}
	if c.Currency != walletRow.Currency {
		return tokencontract.TokenContract{}, &money.CurrencyMismatchError{
			Expected: money.Currency(walletRow.Currency), Got: money.Currency(c.Currency),
		}
	}
	// The key fingerprint signed into the body must match the agent's stored
	// public key.
	if c.Parties.AgentKeyFP != auth.KeyFingerprint(agentRow.Pubkey) {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: agent key fingerprint mismatch", ErrContractInvalid)
	}
	// Reconstruct the stored Signatures block from the row columns and the
	// ledger anchor entry (the same pattern tokenflow.Get uses), then verify
	// both signatures against the body hash.
	entry, err := q.GetLedgerEntryBySeq(ctx, db.GetLedgerEntryBySeqParams{
		RegionID: contractRow.RegionID, Seq: contractRow.LedgerSeq.Int64,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return tokencontract.TokenContract{}, fmt.Errorf("%w: contract ledger anchor missing", ErrContractInvalid)
		}
		return tokencontract.TokenContract{}, err
	}
	tsStr := entry.CreatedAt.Time.UTC().Format(time.RFC3339)
	c.Signatures = &tokencontract.Signatures{
		LesseeAgent: contract.Signature{
			Alg: "ed25519",
			Sig: base64.RawURLEncoding.EncodeToString(contractRow.LesseeSig),
			Ts:  tsStr,
		},
		Lessor: contract.Signature{
			Alg: "ed25519",
			Sig: base64.RawURLEncoding.EncodeToString(contractRow.LessorSig),
			Ts:  tsStr,
		},
		Ledger: &contract.LedgerSignature{
			Hash: "sha256:" + hex.EncodeToString(entry.Hash[:]),
			Seq:  entry.Seq,
		},
	}
	if err := c.Validate(); err != nil {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: signatures: %v", ErrContractInvalid, err)
	}
	if err := tokencontract.VerifyLessee(c, ed25519.PublicKey(agentRow.Pubkey)); err != nil {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: lessee signature: %v", ErrContractInvalid, err)
	}
	// The lessor signature verifies against the platform key. Without a
	// configured platform signer the branch fails closed (DECISIONS B1-08(2)).
	if s.signer == nil {
		return tokencontract.TokenContract{}, ErrNoPlatformSigner
	}
	platformPub, err := s.signer.PublicKey(ctx)
	if err != nil {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: platform public key: %v", ErrNoPlatformSigner, err)
	}
	if err := tokencontract.VerifyLessor(c, platformPub); err != nil {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: lessor signature: %v", ErrContractInvalid, err)
	}
	return c, nil
}

// recordPlanThrottleEvents emits the hard-stop exhaustion events
// (DESIGN.md §6.3): plan.quota_exhausted — exactly once, written by the
// ingest transaction that first flipped plan_quotas.throttled (the guarded
// UPDATE is the detector; B2 has no top-up, so once per plan) — and
// plan.throttled, deduped like cap events (HasCapEvent +
// InsertEventIfAbsent on the plan:<contract_id> scope). Payloads are
// server-built: no agent-supplied text (hard rule 7).
func (s *Service) recordPlanThrottleEvents(
	ctx context.Context,
	q *db.Queries,
	contractRow db.GetTokenContractForUpdateRow,
	walletRow db.GetWalletByIDForUpdateRow,
	quota db.GetPlanQuotasForUpdateRow,
	now time.Time,
) (events []string, err error) {
	scopeKey := planEventScopeKey(contractRow.ID)
	payload, err := planThrottleEventPayload(contractRow, walletRow, quota, scopeKey)
	if err != nil {
		return nil, err
	}
	events = make([]string, 0, 2)
	// plan.quota_exhausted — the guarded flip already ran exactly once in
	// this transaction, so the insert is the once-only write.
	inserted, err := q.InsertEventIfAbsent(ctx, db.InsertEventIfAbsentParams{
		WalletID: walletRow.ID, AgentID: billingNullableText(contractRow.AgentID),
		Type: EventPlanQuotaExhausted, Payload: payload, CreatedAt: ts(now),
	})
	if err != nil {
		return nil, err
	}
	if inserted != 1 {
		// Defensive backstop, inert today: no unique index covers this
		// event type (only cap.warning/cap.reached carry
		// events_cap_scope_idx), so InsertEventIfAbsent always inserts one
		// row and this branch cannot fire. The once-only guarantee is the
		// guarded throttle flip above (SetPlanQuotasThrottled under NOT
		// throttled), which ran exactly once in this transaction; a
		// duplicate would only be possible if a future migration added a
		// covering unique index.
		return nil, fmt.Errorf("%w: plan quota exhausted event already exists", ErrContractInvalid)
	}
	events = append(events, EventPlanQuotaExhausted)
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      billingNullableText(contractRow.AgentID),
		UserID:       billingNullableText(walletRow.UserID),
		Action:       EventPlanQuotaExhausted,
		ParamsDigest: nil,
		Result:       billingNullableText(scopeKey),
		CreatedAt:    ts(now),
	}); err != nil {
		return nil, err
	}
	// plan.throttled — deduped like cap events.
	exists, err := q.HasCapEvent(ctx, db.HasCapEventParams{EventType: EventPlanThrottled, ScopeKey: scopeKey})
	if err != nil {
		return nil, err
	}
	if exists {
		return events, nil
	}
	inserted, err = q.InsertEventIfAbsent(ctx, db.InsertEventIfAbsentParams{
		WalletID: walletRow.ID, AgentID: billingNullableText(contractRow.AgentID),
		Type: EventPlanThrottled, Payload: payload, CreatedAt: ts(now),
	})
	if err != nil {
		return nil, err
	}
	if inserted == 1 {
		events = append(events, EventPlanThrottled)
		if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
			AgentID:      billingNullableText(contractRow.AgentID),
			UserID:       billingNullableText(walletRow.UserID),
			Action:       EventPlanThrottled,
			ParamsDigest: nil,
			Result:       billingNullableText(scopeKey),
			CreatedAt:    ts(now),
		}); err != nil {
			return nil, err
		}
	}
	return events, nil
}

// planThrottleEventPayload builds the server-side payload for the hard-stop
// exhaustion events (hard rule 7: no agent-supplied text).
func planThrottleEventPayload(
	contractRow db.GetTokenContractForUpdateRow,
	walletRow db.GetWalletByIDForUpdateRow,
	quota db.GetPlanQuotasForUpdateRow,
	scopeKey string,
) ([]byte, error) {
	return json.Marshal(struct {
		ContractID     string `json:"contract_id"`
		WalletID       string `json:"wallet_id"`
		AgentID        string `json:"agent_id"`
		ScopeKey       string `json:"scope_key"`
		OverflowPolicy string `json:"overflow_policy"`
	}{
		ContractID: contractRow.ID, WalletID: walletRow.ID, AgentID: contractRow.AgentID,
		ScopeKey: scopeKey, OverflowPolicy: quota.OverflowPolicy,
	})
}
