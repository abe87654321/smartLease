package billing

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
	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/tokencontract"
)

// RunUsageIngest prices and charges all pending usage_batches (idempotent by
// (node_id, batch_id)), enforces the daily usage cap and monthly spend cap,
// absorbs any overage above a cap or wallet balance (DESIGN.md §5.5), and
// re-evaluates usage caps for active leases so throttle flags reset at local
// day/month boundaries or after a policy change.
func (s *Service) RunUsageIngest(ctx context.Context) ([]UsageIngestResult, error) {
	now := s.now().UTC()
	q := db.New(s.db)
	pending, err := q.ListPendingUsageBatches(ctx, int32(maxUsageBatchesPerRun))
	if err != nil {
		return nil, fmt.Errorf("billing: list pending usage batches: %w", err)
	}
	results := make([]UsageIngestResult, 0, len(pending))
	var errs []error
	for _, batch := range pending {
		res, err := s.ingestUsageBatch(ctx, batch.NodeID, batch.BatchID, now)
		if err != nil {
			if errors.Is(err, ErrUsageBatchAlreadyIngested) {
				continue
			}
			// Permanently poison batches (bad batch data, missing/tampered
			// contract or lease, wrong region/currency) are counted and
			// dead-lettered after a bounded number of attempts so they stop
			// retrying and block the tick forever. Transient DB/context errors
			// are never dead-lettered.
			if reason, permanent := usageDeadLetterReason(err); permanent {
				failure, recErr := db.New(s.db).RecordUsageBatchFailure(ctx, db.RecordUsageBatchFailureParams{
					NodeID: batch.NodeID, BatchID: batch.BatchID,
					MaxAttempts: int32(s.usageDeadLetterMax),
					Now:         ts(now),
					Reason:      reason,
				})
				if recErr != nil {
					errs = append(errs, fmt.Errorf("usage batch %s/%s: record failure: %w", batch.NodeID, batch.BatchID, recErr))
					continue
				}
				if failure.DeadLettered {
					errs = append(errs, fmt.Errorf("usage batch %s/%s dead-lettered after %d attempts (%s): %w",
						batch.NodeID, batch.BatchID, failure.IngestAttempts, reason, err))
					continue
				}
			}
			errs = append(errs, fmt.Errorf("usage batch %s/%s: %w", batch.NodeID, batch.BatchID, err))
			continue
		}
		if res != nil {
			results = append(results, *res)
		}
	}
	if err := s.evaluateAllUsageCaps(ctx, now); err != nil {
		errs = append(errs, err)
	}
	return results, errors.Join(errs...)
}

// ErrUsageBatchAlreadyIngested is an internal sentinel for a batch claimed or
// processed concurrently; it is not returned to callers.
var ErrUsageBatchAlreadyIngested = errors.New("billing: usage batch already ingested")

// usageDeadLetterReason classifies a usage ingest error as a permanent poison
// batch (returns a server-owned reason code) or transient (false: retried
// without incrementing the dead-letter attempt counter).
func usageDeadLetterReason(err error) (string, bool) {
	switch {
	case errors.Is(err, ErrInvalidInput):
		return "INVALID_BATCH", true
	case errors.Is(err, ErrContractNotFound):
		return "CONTRACT_NOT_FOUND", true
	case errors.Is(err, ErrContractInvalid):
		return "CONTRACT_INVALID", true
	case errors.Is(err, ErrLeaseNotFound):
		return "LEASE_NOT_FOUND", true
	case errors.Is(err, ErrWalletNotFound):
		return "WALLET_NOT_FOUND", true
	case errors.Is(err, ErrAgentNotFound):
		return "AGENT_NOT_FOUND", true
	case errors.Is(err, ErrHoldState):
		return "HOLD_STATE", true
	case errors.Is(err, ErrInsufficientBalance):
		return "INSUFFICIENT_BALANCE", true
	case errors.Is(err, region.ErrRegionMismatch):
		return "REGION_MISMATCH", true
	case errors.Is(err, money.ErrCurrencyMismatch), errors.Is(err, money.ErrInvalidCurrency):
		return "CURRENCY_MISMATCH", true
	default:
		return "", false
	}
}

func (s *Service) ingestUsageBatch(ctx context.Context, nodeID, batchID string, now time.Time) (*UsageIngestResult, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	batch, err := q.GetPendingUsageBatchForUpdate(ctx, db.GetPendingUsageBatchForUpdateParams{
		NodeID: nodeID, BatchID: batchID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	// B1-08 (IMPLEMENTATION.md §6.12): pool (contract) batches carry
	// contract_id with a NULL lease_id (0022 XOR CHECK). B2-05
	// (IMPLEMENTATION.md §6.14): the branch is selected by the contract's
	// kind — plan batches take the quota-drawdown branch (contract-first
	// lock prefix), flow batches keep the wallet-first flow branch. The
	// kind pre-read is unlocked: each branch takes its own locks in the
	// pinned order and re-verifies under lock.
	if batch.ContractID.Valid && strings.TrimSpace(batch.ContractID.String) != "" {
		if batch.LeaseID.Valid && strings.TrimSpace(batch.LeaseID.String) != "" {
			return nil, fmt.Errorf("%w: batch has both lease_id and contract_id", ErrInvalidInput)
		}
		preRow, err := q.GetTokenContract(ctx, strings.TrimSpace(batch.ContractID.String))
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, ErrContractNotFound
			}
			return nil, err
		}
		if preRow.Kind == tokencontract.KindPlan {
			return s.ingestPlanUsageBatch(ctx, tx, q, batch, now)
		}
		return s.ingestFlowUsageBatch(ctx, tx, q, batch, now)
	}
	if !batch.LeaseID.Valid || strings.TrimSpace(batch.LeaseID.String) == "" {
		return nil, fmt.Errorf("%w: batch lease_id is missing", ErrInvalidInput)
	}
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

	leasePre, err := q.GetLeaseByID(ctx, batch.LeaseID.String)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrLeaseNotFound
		}
		return nil, err
	}
	// Lock order: usage_batch -> wallet -> lease -> contract -> policy/charges.
	// No other path takes usage_batches before wallet, so this cannot invert
	// the wallet -> lease billing order.
	walletRow, err := q.GetWalletByIDForUpdate(ctx, leasePre.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrWalletNotFound
		}
		return nil, err
	}
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, batch.LeaseID.String)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrLeaseNotFound
		}
		return nil, err
	}
	if leaseRow.WalletID != walletRow.ID {
		return nil, ErrHoldState
	}
	if leaseRow.RegionID != walletRow.RegionID {
		return nil, &region.RegionMismatchError{Expected: walletRow.RegionID, Got: leaseRow.RegionID}
	}
	if !leaseRow.ContractID.Valid || strings.TrimSpace(leaseRow.ContractID.String) == "" {
		return nil, ErrContractNotFound
	}
	contractRow, err := q.GetContractByLeaseIDForUpdate(ctx, billingNullableText(leaseRow.ID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrContractNotFound
		}
		return nil, err
	}
	c, err := verifyStoredContractForBilling(contractRow, leaseRow.ID, leaseRow.ContractID.String, walletRow.ID, leaseRow.RegionID, walletRow.Currency)
	if err != nil {
		return nil, err
	}

	currency := money.Currency(walletRow.Currency)
	zero, err := money.Zero(currency)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	priced := zero
	if c.Pricing.Usage.Enabled {
		ref := strings.TrimSpace(c.Pricing.Usage.PriceRef)
		if ref == "" {
			return nil, fmt.Errorf("%w: usage price_ref is required", ErrContractInvalid)
		}
		price, err := s.catalog.UsagePriceByID(ref)
		if err != nil {
			return nil, fmt.Errorf("%w: usage price %q: %v", ErrContractInvalid, ref, err)
		}
		if price.Region != leaseRow.RegionID {
			return nil, &region.RegionMismatchError{Expected: leaseRow.RegionID, Got: price.Region}
		}
		if price.Model != c.Workload.Model {
			return nil, fmt.Errorf("%w: usage price model %q does not match contract model %q", ErrContractInvalid, price.Model, c.Workload.Model)
		}
		if err := price.Per1MIn.CheckCurrency(currency); err != nil {
			return nil, err
		}
		if price.ValidFrom.After(now) {
			return nil, fmt.Errorf("%w: usage price %q is not yet valid", ErrContractInvalid, ref)
		}
		priced, err = ComputeUsageCharge(price, tokensIn, tokensOut, tokensCache)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrContractInvalid, err)
		}
	}

	capTime := windowStart
	if capTime.IsZero() {
		capTime = now
	}
	capState, err := loadUsageCapState(ctx, q, leaseRow, walletRow.Currency, walletRow.UserID, capTime, true)
	if err != nil {
		return nil, err
	}
	dailyRemaining, err := remainingCap(capState.dailyCap, capState.dailyUsed)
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
	charged, err := minAmount(priced, dailyRemaining)
	if err != nil {
		return nil, err
	}
	if charged, err = minAmount(charged, monthlyRemaining); err != nil {
		return nil, err
	}
	if charged, err = minAmount(charged, walletAvailable); err != nil {
		return nil, err
	}
	absorbed, err := priced.Sub(charged)
	if err != nil {
		return nil, err
	}

	result := UsageIngestResult{
		NodeID: nodeID, BatchID: batchID, LeaseID: leaseRow.ID,
		TokensIn: tokensIn, TokensOut: tokensOut, TokensCache: tokensCache,
		Currency: walletRow.Currency, Priced: priced, Charged: charged, Absorbed: absorbed,
	}
	var (
		chargeID  string
		ledgerSeq int64
	)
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
			LeaseID       string       `json:"lease_id"`
			ChargeID      string       `json:"charge_id"`
			Kind          string       `json:"kind"`
			Amount        money.Amount `json:"amount"`
			Currency      string       `json:"currency"`
			PricedAmount  money.Amount `json:"priced_amount"`
			Absorbed      money.Amount `json:"absorbed_amount"`
			UsagePriceRef string       `json:"usage_price_ref"`
			TokensIn      int64        `json:"tokens_in"`
			TokensOut     int64        `json:"tokens_out"`
			TokensCache   int64        `json:"tokens_cache"`
			WindowStart   time.Time    `json:"window_start"`
			WindowEnd     time.Time    `json:"window_end"`
			NodeID        string       `json:"node_id"`
			BatchID       string       `json:"batch_id"`
		}{
			LeaseID: leaseRow.ID, ChargeID: chargeID, Kind: "usage",
			Amount: charged, Currency: walletRow.Currency,
			PricedAmount: priced, Absorbed: absorbed,
			UsagePriceRef: c.Pricing.Usage.PriceRef,
			TokensIn:      tokensIn, TokensOut: tokensOut, TokensCache: tokensCache,
			WindowStart: windowStart.UTC(), WindowEnd: windowEnd.UTC(),
			NodeID: nodeID, BatchID: batchID,
		})
		if err != nil {
			return nil, err
		}
		entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
			RegionID: leaseRow.RegionID, Kind: "billing.usage", RefID: leaseRow.ID,
			Body: payload, CreatedAt: now,
		})
		if err != nil {
			return nil, err
		}
		ledgerSeq = entry.Seq
		if err := q.InsertCharge(ctx, db.InsertChargeParams{
			ID: chargeID, LeaseID: billingNullableText(leaseRow.ID), Kind: "usage",
			Currency: walletRow.Currency, WindowStart: ts(windowStart), WindowEnd: ts(windowEnd),
			LedgerSeq: entry.Seq, Amount: charged.ValueString(),
		}); err != nil {
			return nil, err
		}
		// B3-08 (§6.16): the batch's node owns the usage revenue share, in
		// the SAME transaction. Only the CHARGED part accrues — the
		// absorbed part was never money. Runs after the renter-side ledger
		// append (advisory lock already held; lessor_accounts last).
		if _, _, err := AppendOwnerRevenue(ctx, tx, OwnerRevenueWrite{
			NodeID:     nodeID,
			RegionID:   leaseRow.RegionID,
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
			AgentID:      billingNullableText(leaseRow.AgentID),
			UserID:       billingNullableText(walletRow.UserID),
			Action:       "billing.usage",
			ParamsDigest: entry.Hash[:],
			Result:       billingNullableText(chargeID),
			LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
			CreatedAt:    ts(now),
		}); err != nil {
			return nil, err
		}
		result.ChargeID = chargeID
		result.LedgerSeq = ledgerSeq
	}

	updated, err := q.MarkUsageBatchIngested(ctx, db.MarkUsageBatchIngestedParams{
		NodeID: nodeID, BatchID: batchID,
		IngestedAt:     ts(now),
		ChargeID:       pgtype.Text{String: chargeID, Valid: chargeID != ""},
		AbsorbedAmount: absorbed.ValueString(),
	})
	if err != nil {
		return nil, err
	}
	if updated != 1 {
		return nil, ErrUsageBatchAlreadyIngested
	}

	// Evaluate usage caps for the lease after the charge; events are deduped
	// per scope/period so retries/other ticks never duplicate them.
	capRelevant := leaseStateCapsApply(leaseRow.State)
	if capRelevant {
		dailyAfter, err := capState.dailyUsed.Add(charged)
		if err != nil {
			return nil, err
		}
		monthlyAfter, err := capState.monthlyUsed.Add(charged)
		if err != nil {
			return nil, err
		}
		events, dailyReached, monthlyReached, err := s.recordCapEvaluation(ctx, q, leaseRow, walletRow, capState, dailyAfter, monthlyAfter, capTime, now)
		if err != nil {
			return nil, err
		}
		result.Events = append(result.Events, events...)
		throttled := dailyReached || monthlyReached
		if err := q.SetLeaseUsageThrottled(ctx, db.SetLeaseUsageThrottledParams{
			ID: leaseRow.ID, UsageThrottled: throttled,
		}); err != nil {
			return nil, err
		}
		result.Throttled = throttled
	} else {
		result.Throttled = leaseRow.UsageThrottled
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &result, nil
}

// ingestFlowUsageBatch prices and charges one pending pool (contract) usage
// batch against a signed flow token contract (B1-08, IMPLEMENTATION.md
// §6.12). No hold is opened: exposure is bounded by the agent's monthly
// spend cap (shared with lease charges, credits/refunds excluded) and the
// wallet's available balance; overage above either bound is absorbed, so the
// wallet is never charged more than it has and never goes negative. Lock
// order: usage_batch (held by the caller) -> wallet -> contract -> agent ->
// policy — the same wallet-first prefix as the lease paths; the overlap with
// tokenflow.Sign (contract -> wallet -> agent) can only deadlock on a batch
// for a contract being signed concurrently, which the gateway cannot produce
// (sessions require a signed contract) — DECISIONS B1-08(1).
func (s *Service) ingestFlowUsageBatch(ctx context.Context, tx pgx.Tx, q *db.Queries, batch db.GetPendingUsageBatchForUpdateRow, now time.Time) (*UsageIngestResult, error) {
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

	// The contract row is read unlocked once for its owner columns only, so
	// the wallet can be locked first; it is then re-read under FOR UPDATE as
	// the authoritative state (signatures included).
	preRow, err := q.GetTokenContract(ctx, contractID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrContractNotFound
		}
		return nil, err
	}
	if preRow.Kind != tokencontract.KindFlow {
		// The dispatch pre-read already routed plan batches to
		// ingestPlanUsageBatch; a kind change under the lock (or a corrupt
		// row) fails closed before locks or money movement (defense in
		// depth, B2-05).
		return nil, fmt.Errorf("%w: batch contract kind %q", ErrContractInvalid, preRow.Kind)
	}
	walletRow, err := q.GetWalletByIDForUpdate(ctx, preRow.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrWalletNotFound
		}
		return nil, err
	}
	contractRow, err := q.GetTokenContractForUpdate(ctx, contractID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrContractNotFound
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
	c, err := s.verifyStoredFlowContract(ctx, q, contractRow, walletRow, agentRow)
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

	// Price from the contract's pinned versioned usage price (IMPLEMENTATION
	// §6.12): model and region must match the signed body, currency must
	// match the wallet (hard rule 10), and the price must already be valid.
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
	priced, err := ComputeUsageCharge(price, tokensIn, tokensOut, tokensCache)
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
	charged, absorbed, err := flowChargeSplit(priced, monthlyRemaining, walletAvailable)
	if err != nil {
		return nil, err
	}

	result := UsageIngestResult{
		NodeID: batch.NodeID, BatchID: batch.BatchID, ContractID: contractRow.ID,
		TokensIn: tokensIn, TokensOut: tokensOut, TokensCache: tokensCache,
		Currency: walletRow.Currency, Priced: priced, Charged: charged, Absorbed: absorbed,
	}
	var (
		chargeID  string
		ledgerSeq int64
	)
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
			ContractID    string       `json:"contract_id"`
			ChargeID      string       `json:"charge_id"`
			Kind          string       `json:"kind"`
			Amount        money.Amount `json:"amount"`
			Currency      string       `json:"currency"`
			PricedAmount  money.Amount `json:"priced_amount"`
			Absorbed      money.Amount `json:"absorbed_amount"`
			UsagePriceRef string       `json:"usage_price_ref"`
			TokensIn      int64        `json:"tokens_in"`
			TokensOut     int64        `json:"tokens_out"`
			TokensCache   int64        `json:"tokens_cache"`
			WindowStart   time.Time    `json:"window_start"`
			WindowEnd     time.Time    `json:"window_end"`
			NodeID        string       `json:"node_id"`
			BatchID       string       `json:"batch_id"`
			SessionID     string       `json:"session_id,omitempty"`
		}{
			ContractID: contractRow.ID, ChargeID: chargeID, Kind: "usage",
			Amount: charged, Currency: walletRow.Currency,
			PricedAmount: priced, Absorbed: absorbed,
			UsagePriceRef: ref,
			TokensIn:      tokensIn, TokensOut: tokensOut, TokensCache: tokensCache,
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
		// B3-08 (§6.16): the batch's node owns the flow usage revenue share,
		// in the SAME transaction (only the charged part accrues; absorbed
		// was never money). Runs after the renter-side ledger append
		// (advisory lock already held; lessor_accounts last).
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
		result.ChargeID = chargeID
		result.LedgerSeq = ledgerSeq
	}

	updated, err := q.MarkUsageBatchIngested(ctx, db.MarkUsageBatchIngestedParams{
		NodeID: batch.NodeID, BatchID: batch.BatchID,
		IngestedAt:     ts(now),
		ChargeID:       pgtype.Text{String: chargeID, Valid: chargeID != ""},
		AbsorbedAmount: absorbed.ValueString(),
	})
	if err != nil {
		return nil, err
	}
	if updated != 1 {
		return nil, ErrUsageBatchAlreadyIngested
	}

	// Monthly cap events for the flow charge (no per-lease daily cap applies:
	// a flow contract has no lease, and B1 has no per-contract daily throttle).
	monthlyAfter, err := capState.monthlyUsed.Add(charged)
	if err != nil {
		return nil, err
	}
	events, err := s.recordFlowCapEvents(ctx, q, contractRow, walletRow, capState, monthlyAfter, capTime, now)
	if err != nil {
		return nil, err
	}
	result.Events = append(result.Events, events...)

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &result, nil
}

// verifyStoredFlowContract re-validates a stored flow token contract against
// its row, the locked wallet and the agent row, and verifies both
// signatures (IMPLEMENTATION.md §6.12). Every failure fails closed: the
// caller returns an error, the transaction rolls back, and the batch stays
// pending with no money movement.
func (s *Service) verifyStoredFlowContract(
	ctx context.Context,
	q *db.Queries,
	contractRow db.GetTokenContractForUpdateRow,
	walletRow db.GetWalletByIDForUpdateRow,
	agentRow db.GetLeaseAgentContextForUpdateRow,
) (tokencontract.TokenContract, error) {
	if contractRow.Kind != tokencontract.KindFlow {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: contract kind %q is not billable in B1", ErrContractInvalid, contractRow.Kind)
	}
	// "Signed" means both signatures and the ledger anchor are present.
	if len(contractRow.LesseeSig) == 0 || len(contractRow.LessorSig) == 0 || !contractRow.LedgerSeq.Valid {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: contract is not signed", ErrContractInvalid)
	}
	// The contracts.body column stores the body without its signatures
	// object; the lessee/lessor signature columns plus the ledger anchor row
	// are the stored signature state (written by tokenflow.Sign).
	var c tokencontract.TokenContract
	if err := json.Unmarshal(contractRow.Body, &c); err != nil {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: decode body: %v", ErrContractInvalid, err)
	}
	c.Signatures = nil
	if err := c.Validate(); err != nil {
		return tokencontract.TokenContract{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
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

// flowCapState is the agent's monthly spend cap state for a flow usage batch
// (IMPLEMENTATION.md §6.12). Flow contracts have no per-lease daily cap; the
// monthly cap is the agent's policy spend_per_month_max, shared with lease
// charges through GetCapsMonthlyCharges.
type flowCapState struct {
	monthlyCap   money.Amount
	monthlyUsed  money.Amount
	monthStart   time.Time
	monthEnd     time.Time
	location     *time.Location
	walletUserID string
}

// loadFlowCapState loads the agent's monthly spend cap state: the current
// approved policy (locked FOR UPDATE, the same lock the lease ingest path
// takes so a concurrent policy change cannot move the cap mid-charge) and the
// month-to-date consumption in the region's local billing month. Consumption
// is lease charges + flow charges (GetCapsMonthlyCharges, B1-08) plus open
// holds; credits/refunds are excluded by the query.
func loadFlowCapState(ctx context.Context, q *db.Queries, agentID, regionID, currency, walletUserID string, at time.Time) (flowCapState, error) {
	tz, err := q.GetRegionTimezone(ctx, regionID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return flowCapState{}, fmt.Errorf("%w: region %q not found", ErrContractInvalid, regionID)
		}
		return flowCapState{}, err
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return flowCapState{}, fmt.Errorf("%w: region timezone %q: %v", ErrContractInvalid, tz, err)
	}
	policyRow, err := q.GetLatestPolicyForAgentForUpdate(ctx, agentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return flowCapState{}, fmt.Errorf("%w: policy not found for agent", ErrContractInvalid)
		}
		return flowCapState{}, err
	}
	pol, err := policy.Parse(policyRow.Body)
	if err != nil {
		return flowCapState{}, fmt.Errorf("%w: invalid policy: %v", ErrContractInvalid, err)
	}
	_, policyHash, err := policy.CanonicalBody(pol)
	if err != nil {
		return flowCapState{}, fmt.Errorf("%w: invalid policy: %v", ErrContractInvalid, err)
	}
	if len(policyRow.BodyHash) != 32 || !constantTimeEqual(policyHash[:], policyRow.BodyHash) {
		return flowCapState{}, fmt.Errorf("%w: policy body_hash mismatch", ErrContractInvalid)
	}
	if pol.Agent != agentID {
		return flowCapState{}, fmt.Errorf("%w: policy agent mismatch", ErrContractInvalid)
	}
	if pol.Currency != currency {
		return flowCapState{}, &money.CurrencyMismatchError{
			Expected: money.Currency(currency), Got: money.Currency(pol.Currency),
		}
	}
	monthlyCap, err := money.Parse(pol.Caps.SpendPerMonthMax, currency)
	if err != nil || monthlyCap.IsNegative() {
		return flowCapState{}, fmt.Errorf("%w: invalid monthly spend cap", ErrContractInvalid)
	}
	monthStart, monthEnd := caps.MonthWindow(at, loc)
	chargesRaw, err := q.GetCapsMonthlyCharges(ctx, db.GetCapsMonthlyChargesParams{
		AgentID: agentID, RegionID: regionID, Currency: currency,
		WindowStart: ts(monthStart), WindowStart_2: ts(monthEnd),
	})
	if err != nil {
		return flowCapState{}, err
	}
	chargeTotal, err := money.Parse(chargesRaw, currency)
	if err != nil {
		return flowCapState{}, fmt.Errorf("%w: invalid monthly charges total", ErrContractInvalid)
	}
	holdsRaw, err := q.GetCapsOpenHolds(ctx, db.GetCapsOpenHoldsParams{
		AgentID: agentID, RegionID: regionID, Currency: currency,
	})
	if err != nil {
		return flowCapState{}, err
	}
	holdsTotal, err := money.Parse(holdsRaw, currency)
	if err != nil {
		return flowCapState{}, fmt.Errorf("%w: invalid open holds total", ErrContractInvalid)
	}
	monthlyUsed, err := chargeTotal.Add(holdsTotal)
	if err != nil {
		return flowCapState{}, err
	}
	if monthlyUsed.IsNegative() {
		return flowCapState{}, fmt.Errorf("%w: negative usage total", ErrContractInvalid)
	}
	return flowCapState{
		monthlyCap: monthlyCap, monthlyUsed: monthlyUsed,
		monthStart: monthStart, monthEnd: monthEnd,
		location: loc, walletUserID: walletUserID,
	}, nil
}

// recordFlowCapEvents emits the monthly cap warning/reached events for a flow
// charge. It reuses the lease path's scope key (agent:<id>:month:<ym>) and
// dedupe (HasCapEvent + the InsertEventIfAbsent unique index), so each
// agent-month warns/reaches at most once across lease and flow charges.
func (s *Service) recordFlowCapEvents(
	ctx context.Context, q *db.Queries,
	contractRow db.GetTokenContractForUpdateRow, walletRow db.GetWalletByIDForUpdateRow,
	state flowCapState, monthlyUsed money.Amount, eventTime, now time.Time,
) (events []string, err error) {
	record := func(eventType, scopeKey string, used, limit money.Amount, threshold int, periodStart, periodEnd time.Time) (bool, error) {
		exists, err := q.HasCapEvent(ctx, db.HasCapEventParams{EventType: eventType, ScopeKey: scopeKey})
		if err != nil {
			return false, err
		}
		if exists {
			return false, nil
		}
		payload, err := json.Marshal(struct {
			AgentID          string       `json:"agent_id"`
			ContractID       string       `json:"contract_id"`
			WalletID         string       `json:"wallet_id"`
			Cap              string       `json:"cap"`
			ScopeKey         string       `json:"scope_key"`
			Used             money.Amount `json:"used"`
			Limit            money.Amount `json:"limit"`
			ThresholdPercent int          `json:"threshold_percent"`
			PeriodStart      time.Time    `json:"period_start"`
			PeriodEnd        time.Time    `json:"period_end"`
		}{
			AgentID: contractRow.AgentID, ContractID: contractRow.ID, WalletID: walletRow.ID,
			Cap: UsageCapMonthly, ScopeKey: scopeKey, Used: used, Limit: limit,
			ThresholdPercent: threshold, PeriodStart: periodStart.UTC(), PeriodEnd: periodEnd.UTC(),
		})
		if err != nil {
			return false, err
		}
		inserted, err := q.InsertEventIfAbsent(ctx, db.InsertEventIfAbsentParams{
			WalletID: walletRow.ID, AgentID: billingNullableText(contractRow.AgentID),
			Type: eventType, Payload: payload, CreatedAt: ts(now),
		})
		if err != nil {
			return false, err
		}
		if inserted != 1 {
			// Another writer inserted the same (type, scope_key) concurrently;
			// the unique index is the DB-level dedupe backstop.
			return false, nil
		}
		if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
			AgentID: billingNullableText(contractRow.AgentID),
			UserID:  billingNullableText(walletRow.UserID),
			Action:  eventType, ParamsDigest: nil,
			Result:    billingNullableText(scopeKey),
			CreatedAt: ts(now),
		}); err != nil {
			return false, err
		}
		return true, nil
	}
	warned, reached, err := EvaluateUsageCap(state.monthlyCap, monthlyUsed)
	if err != nil {
		return nil, err
	}
	monthKey := eventTime.In(state.location).Format("2006-01")
	scopeKey := fmt.Sprintf("agent:%s:month:%s", contractRow.AgentID, monthKey)
	if warned {
		ok, err := record("cap.warning", scopeKey, monthlyUsed, state.monthlyCap, CapWarningPercent, state.monthStart, state.monthEnd)
		if err != nil {
			return nil, err
		}
		if ok {
			events = append(events, "cap.warning")
		}
	}
	if reached {
		ok, err := record("cap.reached", scopeKey, monthlyUsed, state.monthlyCap, CapReachedPercent, state.monthStart, state.monthEnd)
		if err != nil {
			return nil, err
		}
		if ok {
			events = append(events, "cap.reached")
		}
	}
	return events, nil
}

func verifyStoredContractForBilling(contractRow db.GetContractByLeaseIDForUpdateRow, leaseID, leaseContractID, walletID, leaseRegion, walletCurrency string) (contract.Contract, error) {
	if contractRow.ID != leaseContractID {
		return contract.Contract{}, ErrContractNotFound
	}
	var c contract.Contract
	if err := json.Unmarshal(contractRow.Body, &c); err != nil {
		return contract.Contract{}, fmt.Errorf("%w: decode body: %v", ErrContractInvalid, err)
	}
	c.Signatures = nil
	if err := c.Validate(); err != nil {
		return contract.Contract{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if c.ContractID != contractRow.ID {
		return contract.Contract{}, fmt.Errorf("%w: contract_id mismatch", ErrContractInvalid)
	}
	recomputedHash, err := contract.Hash(c)
	if err != nil {
		return contract.Contract{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if len(contractRow.BodyHash) != 32 || !constantTimeEqual(recomputedHash[:], contractRow.BodyHash) {
		return contract.Contract{}, fmt.Errorf("%w: body_hash mismatch", ErrContractInvalid)
	}
	if c.Region != leaseRegion {
		return contract.Contract{}, &region.RegionMismatchError{Expected: leaseRegion, Got: c.Region}
	}
	if c.Parties.Lessee.Wallet != walletID {
		return contract.Contract{}, fmt.Errorf("%w: contract wallet mismatch", ErrContractInvalid)
	}
	if c.Currency != walletCurrency {
		return contract.Contract{}, &money.CurrencyMismatchError{
			Expected: money.Currency(walletCurrency), Got: money.Currency(c.Currency),
		}
	}
	return c, nil
}

func constantTimeEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func leaseStateCapsApply(state string) bool {
	switch state {
	// v1.2 C-1: suspended leases still count against the usage caps.
	case "provisioning", "active", "expiring", "terminating", "suspended":
		return true
	default:
		return false
	}
}

type usageCapState struct {
	dailyCap     money.Amount
	monthlyCap   money.Amount
	dailyUsed    money.Amount
	monthlyUsed  money.Amount
	dayStart     time.Time
	dayEnd       time.Time
	monthStart   time.Time
	monthEnd     time.Time
	location     *time.Location
	walletUserID string
}

func loadUsageCapState(ctx context.Context, q *db.Queries, lease db.Lease, walletCurrency, walletUserID string, at time.Time, lockPolicy bool) (usageCapState, error) {
	tz, err := q.GetRegionTimezone(ctx, lease.RegionID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return usageCapState{}, fmt.Errorf("%w: region %q not found", ErrContractInvalid, lease.RegionID)
		}
		return usageCapState{}, err
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return usageCapState{}, fmt.Errorf("%w: region timezone %q: %v", ErrContractInvalid, tz, err)
	}
	var policyBody, policyBodyHash []byte
	if lockPolicy {
		// Lock order in the ingest transaction is wallet -> lease -> contract ->
		// policy, matching caps.Check so a concurrent policy change cannot move
		// the cap mid-charge.
		policyRow, err := q.GetLatestPolicyForAgentForUpdate(ctx, lease.AgentID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return usageCapState{}, fmt.Errorf("%w: policy not found for agent", ErrContractInvalid)
			}
			return usageCapState{}, err
		}
		policyBody, policyBodyHash = policyRow.Body, policyRow.BodyHash
	} else {
		policyRow, err := q.GetLatestPolicyForAgent(ctx, lease.AgentID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return usageCapState{}, fmt.Errorf("%w: policy not found for agent", ErrContractInvalid)
			}
			return usageCapState{}, err
		}
		policyBody, policyBodyHash = policyRow.Body, policyRow.BodyHash
	}
	pol, err := policy.Parse(policyBody)
	if err != nil {
		return usageCapState{}, fmt.Errorf("%w: invalid policy: %v", ErrContractInvalid, err)
	}
	_, policyHash, err := policy.CanonicalBody(pol)
	if err != nil {
		return usageCapState{}, fmt.Errorf("%w: invalid policy: %v", ErrContractInvalid, err)
	}
	if len(policyBodyHash) != 32 || !constantTimeEqual(policyHash[:], policyBodyHash) {
		return usageCapState{}, fmt.Errorf("%w: policy body_hash mismatch", ErrContractInvalid)
	}
	if pol.Agent != lease.AgentID {
		return usageCapState{}, fmt.Errorf("%w: policy agent mismatch", ErrContractInvalid)
	}
	if pol.Currency != walletCurrency {
		return usageCapState{}, &money.CurrencyMismatchError{
			Expected: money.Currency(walletCurrency), Got: money.Currency(pol.Currency),
		}
	}
	dailyCap, err := money.Parse(pol.Caps.UsagePerLeasePerDayMax, walletCurrency)
	if err != nil || dailyCap.IsNegative() {
		return usageCapState{}, fmt.Errorf("%w: invalid daily usage cap", ErrContractInvalid)
	}
	monthlyCap, err := money.Parse(pol.Caps.SpendPerMonthMax, walletCurrency)
	if err != nil || monthlyCap.IsNegative() {
		return usageCapState{}, fmt.Errorf("%w: invalid monthly spend cap", ErrContractInvalid)
	}
	dayStart, dayEnd := DayWindow(at, loc)
	monthStart, monthEnd := caps.MonthWindow(at, loc)
	dailyRaw, err := q.GetLeaseUsageChargesInWindow(ctx, db.GetLeaseUsageChargesInWindowParams{
		LeaseID: lease.ID, Currency: walletCurrency,
		PeriodStart: ts(dayStart), PeriodEnd: ts(dayEnd),
	})
	if err != nil {
		return usageCapState{}, err
	}
	dailyUsed, err := money.Parse(dailyRaw, walletCurrency)
	if err != nil {
		return usageCapState{}, fmt.Errorf("%w: invalid daily usage total", ErrContractInvalid)
	}
	chargesRaw, err := q.GetCapsMonthlyCharges(ctx, db.GetCapsMonthlyChargesParams{
		AgentID: lease.AgentID, RegionID: lease.RegionID, Currency: walletCurrency,
		WindowStart: ts(monthStart), WindowStart_2: ts(monthEnd),
	})
	if err != nil {
		return usageCapState{}, err
	}
	chargesTotal, err := money.Parse(chargesRaw, walletCurrency)
	if err != nil {
		return usageCapState{}, fmt.Errorf("%w: invalid monthly charges total", ErrContractInvalid)
	}
	holdsRaw, err := q.GetCapsOpenHolds(ctx, db.GetCapsOpenHoldsParams{
		AgentID: lease.AgentID, RegionID: lease.RegionID, Currency: walletCurrency,
	})
	if err != nil {
		return usageCapState{}, err
	}
	holdsTotal, err := money.Parse(holdsRaw, walletCurrency)
	if err != nil {
		return usageCapState{}, fmt.Errorf("%w: invalid open holds total", ErrContractInvalid)
	}
	monthlyUsed, err := chargesTotal.Add(holdsTotal)
	if err != nil {
		return usageCapState{}, err
	}
	if dailyUsed.IsNegative() || monthlyUsed.IsNegative() {
		return usageCapState{}, fmt.Errorf("%w: negative usage total", ErrContractInvalid)
	}
	return usageCapState{
		dailyCap: dailyCap, monthlyCap: monthlyCap,
		dailyUsed: dailyUsed, monthlyUsed: monthlyUsed,
		dayStart: dayStart, dayEnd: dayEnd, monthStart: monthStart, monthEnd: monthEnd,
		location: loc, walletUserID: walletUserID,
	}, nil
}

func (s *Service) recordCapEvaluation(
	ctx context.Context, q *db.Queries,
	lease db.Lease, walletRow db.GetWalletByIDForUpdateRow,
	state usageCapState, dailyUsed, monthlyUsed money.Amount, eventTime, now time.Time,
) (events []string, dailyReached, monthlyReached bool, err error) {
	record := func(eventType, capName, scopeKey string, used, limit money.Amount, threshold int, periodStart, periodEnd time.Time) (bool, error) {
		exists, err := q.HasCapEvent(ctx, db.HasCapEventParams{EventType: eventType, ScopeKey: scopeKey})
		if err != nil {
			return false, err
		}
		if exists {
			return false, nil
		}
		payload, err := json.Marshal(struct {
			AgentID          string       `json:"agent_id"`
			LeaseID          string       `json:"lease_id"`
			WalletID         string       `json:"wallet_id"`
			Cap              string       `json:"cap"`
			ScopeKey         string       `json:"scope_key"`
			Used             money.Amount `json:"used"`
			Limit            money.Amount `json:"limit"`
			ThresholdPercent int          `json:"threshold_percent"`
			PeriodStart      time.Time    `json:"period_start"`
			PeriodEnd        time.Time    `json:"period_end"`
		}{
			AgentID: lease.AgentID, LeaseID: lease.ID, WalletID: walletRow.ID,
			Cap: capName, ScopeKey: scopeKey, Used: used, Limit: limit,
			ThresholdPercent: threshold, PeriodStart: periodStart.UTC(), PeriodEnd: periodEnd.UTC(),
		})
		if err != nil {
			return false, err
		}
		inserted, err := q.InsertEventIfAbsent(ctx, db.InsertEventIfAbsentParams{
			WalletID: walletRow.ID, AgentID: billingNullableText(lease.AgentID),
			Type: eventType, Payload: payload, CreatedAt: ts(now),
		})
		if err != nil {
			return false, err
		}
		if inserted != 1 {
			// Another writer inserted the same (type, scope_key) concurrently;
			// the unique index is the DB-level dedupe backstop.
			return false, nil
		}
		if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
			AgentID: billingNullableText(lease.AgentID),
			UserID:  billingNullableText(walletRow.UserID),
			Action:  eventType, ParamsDigest: nil,
			Result:    billingNullableText(scopeKey),
			CreatedAt: ts(now),
		}); err != nil {
			return false, err
		}
		return true, nil
	}
	evaluate := func(capName, scopeKey string, limit, used money.Amount, periodStart, periodEnd time.Time) (bool, error) {
		warned, reached, err := EvaluateUsageCap(limit, used)
		if err != nil {
			return false, err
		}
		if warned {
			ok, err := record("cap.warning", capName, scopeKey, used, limit, CapWarningPercent, periodStart, periodEnd)
			if err != nil {
				return false, err
			}
			if ok {
				events = append(events, "cap.warning")
			}
		}
		if reached {
			ok, err := record("cap.reached", capName, scopeKey, used, limit, CapReachedPercent, periodStart, periodEnd)
			if err != nil {
				return false, err
			}
			if ok {
				events = append(events, "cap.reached")
			}
		}
		return reached, nil
	}
	localTime := eventTime.In(state.location)
	dayKey := localTime.Format("2006-01-02")
	monthKey := localTime.Format("2006-01")
	dailyReached, err = evaluate(
		UsageCapDaily, fmt.Sprintf("lease:%s:day:%s", lease.ID, dayKey),
		state.dailyCap, dailyUsed, state.dayStart, state.dayEnd,
	)
	if err != nil {
		return nil, false, false, err
	}
	monthlyReached, err = evaluate(
		UsageCapMonthly, fmt.Sprintf("agent:%s:month:%s", lease.AgentID, monthKey),
		state.monthlyCap, monthlyUsed, state.monthStart, state.monthEnd,
	)
	if err != nil {
		return nil, false, false, err
	}
	return events, dailyReached, monthlyReached, nil
}

func (s *Service) evaluateAllUsageCaps(ctx context.Context, now time.Time) error {
	q := db.New(s.db)
	leases, err := q.ListLeasesForUsageCaps(ctx)
	if err != nil {
		return fmt.Errorf("billing: list leases for usage caps: %w", err)
	}
	var errs []error
	for _, lease := range leases {
		if err := s.evaluateLeaseUsageCaps(ctx, lease.ID, now); err != nil {
			errs = append(errs, fmt.Errorf("usage caps lease %s: %w", lease.ID, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Service) evaluateLeaseUsageCaps(ctx context.Context, leaseID string, now time.Time) error {
	// Wallet and policy are read unlocked by design: this path only updates
	// leases.usage_throttled and cap events (no money moves). A concurrent cap
	// change is picked up on the next tick; taking policy FOR UPDATE here would
	// add a lease->policy edge that the ingest path avoids via wallet->lease->
	// contract->policy ordering.
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	if !leaseStateCapsApply(leaseRow.State) {
		return nil
	}
	walletRow, err := q.GetWalletByID(ctx, leaseRow.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrWalletNotFound
		}
		return err
	}
	state, err := loadUsageCapState(ctx, q, leaseRow, walletRow.Currency, walletRow.UserID, now, false)
	if err != nil {
		return err
	}
	walletAdapter := db.GetWalletByIDForUpdateRow(walletRow)
	if _, dailyReached, monthlyReached, err := s.recordCapEvaluation(
		ctx, q, leaseRow, walletAdapter, state, state.dailyUsed, state.monthlyUsed, now, now,
	); err != nil {
		return err
	} else {
		throttled := dailyReached || monthlyReached
		if err := q.SetLeaseUsageThrottled(ctx, db.SetLeaseUsageThrottledParams{
			ID: leaseRow.ID, UsageThrottled: throttled,
		}); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
