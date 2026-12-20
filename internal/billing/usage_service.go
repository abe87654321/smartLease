package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/region"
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
