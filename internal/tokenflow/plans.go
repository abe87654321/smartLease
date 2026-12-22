// Plan token contracts (B2-04, IMPLEMENTATION.md §6.13, DESIGN.md §4.1):
// draft creation (no money moves at create), purchase-at-sign (the sign
// transaction debits the wallet, writes the plan_purchase charge and the
// billing.plan_purchase ledger anchor, and inserts the plan_quotas row
// atomically with both signatures), and plan state reads. Signed plans serve
// sessions like flow contracts; the plan-specific admission (max_concurrency,
// expired/refunded rejection) lives in sessions.go.
package tokenflow

import (
	"context"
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

const (
	// EventPlanSigned is the outbox event emitted when a plan contract is
	// signed, in addition to EventSigned (DESIGN.md §4.1: "events
	// plan.signed + token_contract.signed").
	EventPlanSigned = "plan.signed"
	// LedgerPlanPurchase is the ledger kind of the purchase entry appended in
	// the plan sign transaction. It is the plan contract's ledger anchor
	// (kind-aware in Get); the purchase is a point-in-time charge, so
	// window_start = window_end = sign time on the charge row.
	LedgerPlanPurchase = "billing.plan_purchase"
	// chargeKindPlanPurchase is the charges.kind of the plan purchase charge.
	// It counts against the agent's monthly cap (caps.sql) but never
	// becomes a hold.
	chargeKindPlanPurchase = "plan_purchase"
)

var (
	// ErrPlanConcurrentLimitExceeded is returned at session creation when the
	// plan's active unexpired session count is at/over the signed
	// max_concurrency (DESIGN.md §4.1). The sessions endpoint maps it to 409
	// NO_CAPACITY (B2-01 ruling 6: a plan concurrency conflict is a
	// client-retryable 409, unlike the 503 deployment NO_CAPACITY).
	ErrPlanConcurrentLimitExceeded = errors.New("tokenflow: plan max_concurrency reached")
	// ErrPlanNotServiceable is returned at session creation for an expired
	// (valid_until <= now), refunded OR THROTTLED plan (DESIGN.md §4.1:
	// expired or refunded plans reject new sessions; the throttle rejection
	// is the deliberate B4-02 change over B2 — a hard_stop-exhausted plan
	// rejects new sessions at creation with 409 INVALID_STATE_TRANSITION,
	// while B2's admit-and-429 stays for the plan's EXISTING sessions at
	// the gateway). Mapped to 409 INVALID_STATE_TRANSITION.
	ErrPlanNotServiceable = errors.New("tokenflow: plan is expired, refunded or throttled")
)

// PlanCreateInput is the input to Service.CreatePlan. The price is NOT an
// input: the server computes it from the catalog for the signed quotas and
// signs it into the plan term, so the client can never set it
// (DESIGN.md §4.1; tampering fails the JCS hash and both signatures).
type PlanCreateInput struct {
	AgentID  string
	WalletID string
	Region   string
	RecipeID string
	Model    string

	// Signed plan term (DESIGN.md §4.1).
	QuotaIn        int64
	QuotaOut       int64
	QuotaCache     int64
	ValidDays      int
	MaxConcurrency int
	MaxContext     int
	OverflowPolicy string
	// BenchmarkID, when non-empty, must equal the workload's pinned
	// benchmark; the guarantee floors are copied from it. Empty uses the
	// workload's pinned benchmark.
	BenchmarkID string
}

// PlanState is the signed plan's purchased state, read from plan_quotas
// (B2-04): quota counters, lifetime and guarantee fields. It is present only
// for a SIGNED kind-plan contract (Detail.PlanState); nil for draft plans
// and for flow contracts. Money fields are exact decimal strings or typed
// amounts — never floats (SI-1).
type PlanState struct {
	QuotaInTotal        int64          `json:"quota_in_total"`
	QuotaInRemaining    int64          `json:"quota_in_remaining"`
	QuotaOutTotal       int64          `json:"quota_out_total"`
	QuotaOutRemaining   int64          `json:"quota_out_remaining"`
	QuotaCacheTotal     int64          `json:"quota_cache_total"`
	QuotaCacheRemaining int64          `json:"quota_cache_remaining"`
	ValidUntil          time.Time      `json:"valid_until"`
	PurchasedAt         time.Time      `json:"purchased_at"`
	Throttled           bool           `json:"throttled"`
	RefundedAt          *time.Time     `json:"refunded_at,omitempty"`
	RefundAmount        *money.Amount  `json:"refund_amount,omitempty"`
	OverflowPolicy      string         `json:"overflow_policy"`
	MaxConcurrency      int            `json:"max_concurrency"`
	MaxContext          int            `json:"max_context"`
	Guarantee           *PlanGuarantee `json:"guarantee,omitempty"`
}

// PlanCreditTier is one signed throughput-guarantee breach tier as exposed
// in plan state (DESIGN.md §4.1 credit_tiers). The threshold is an exact
// decimal string (SI-1), consistent with the plan-state floor strings.
type PlanCreditTier struct {
	Metric    string `json:"metric"`
	Threshold string `json:"threshold"`
	CreditPct int    `json:"credit_pct"`
}

// PlanGuarantee is the signed throughput-guarantee state of a purchased
// plan, mirroring the signed plan.throughput_guarantee body term (DESIGN.md
// §4.1: benchmark_id, min_decode_tok_s, max_ttft_ms, window_minutes,
// credit_tiers). The floors are exact decimal strings (SI-1) copied from the
// pinned benchmark at sign time.
type PlanGuarantee struct {
	BenchmarkID   string           `json:"benchmark_id"`
	MinDecodeTokS string           `json:"min_decode_tok_s,omitempty"`
	MaxTTFTMs     string           `json:"max_ttft_ms,omitempty"`
	WindowMinutes int              `json:"window_minutes"`
	CreditTiers   []PlanCreditTier `json:"credit_tiers"`
}

// planCreditTiers mirrors the signed standard credit tiers into plan-state
// form (exact decimal threshold strings, SI-1).
func planCreditTiers(tiers []tokencontract.CreditTier) []PlanCreditTier {
	if tiers == nil {
		return nil
	}
	out := make([]PlanCreditTier, 0, len(tiers))
	for _, t := range tiers {
		out = append(out, PlanCreditTier{
			Metric:    t.Metric,
			Threshold: t.Threshold.String(),
			CreditPct: t.CreditPct,
		})
	}
	return out
}

// planStateFromRow builds the PlanState from the plan_quotas row (quota
// counters, lifetime, throttling, refund) plus the VERIFIED signed body's
// guarantee term (benchmark_id, credit tiers — DESIGN.md §10.1 "guarantee"):
// the row carries only the numeric floors, the body is the source of
// the full guarantee, and the caller has already re-verified the body hash
// and (when signed) both signatures.
func planStateFromRow(row db.GetPlanQuotasRow, g *tokencontract.ThroughputGuarantee) (*PlanState, error) {
	ps := &PlanState{
		QuotaInTotal:        row.TokensInTotal,
		QuotaInRemaining:    row.TokensInRemaining,
		QuotaOutTotal:       row.TokensOutTotal,
		QuotaOutRemaining:   row.TokensOutRemaining,
		QuotaCacheTotal:     row.TokensCacheTotal,
		QuotaCacheRemaining: row.TokensCacheRemaining,
		ValidUntil:          timeFrom(row.ValidUntil),
		PurchasedAt:         timeFrom(row.PurchasedAt),
		Throttled:           row.Throttled,
		OverflowPolicy:      row.OverflowPolicy,
		MaxConcurrency:      int(row.MaxConcurrency),
		MaxContext:          int(row.MaxContext),
	}
	if row.RefundedAt.Valid {
		t := timeFrom(row.RefundedAt)
		ps.RefundedAt = &t
	}
	if row.RefundAmount != "" {
		a, err := money.Parse(row.RefundAmount, row.Currency)
		if err != nil {
			return nil, fmt.Errorf("refund_amount: %w", err)
		}
		ps.RefundAmount = &a
	}
	ps.Guarantee = &PlanGuarantee{WindowMinutes: int(row.GuaranteeWindowMinutes)}
	if row.GuaranteeMinDecodeTokS != "" {
		ps.Guarantee.MinDecodeTokS = row.GuaranteeMinDecodeTokS
	}
	if row.GuaranteeMaxTtftMs != "" {
		ps.Guarantee.MaxTTFTMs = row.GuaranteeMaxTtftMs
	}
	if g != nil {
		ps.Guarantee.BenchmarkID = g.BenchmarkID
		ps.Guarantee.CreditTiers = planCreditTiers(g.CreditTiers)
	}
	return ps, nil
}

// planStateAtPurchase builds the PlanState the sign transaction just wrote,
// without a read-back, for the Sign response.
func planStateAtPurchase(c tokencontract.TokenContract, now time.Time) *PlanState {
	tg := c.Plan.ThroughputGuarantee
	return &PlanState{
		QuotaInTotal:        c.Plan.Quota.In,
		QuotaInRemaining:    c.Plan.Quota.In,
		QuotaOutTotal:       c.Plan.Quota.Out,
		QuotaOutRemaining:   c.Plan.Quota.Out,
		QuotaCacheTotal:     c.Plan.Quota.Cache,
		QuotaCacheRemaining: c.Plan.Quota.Cache,
		ValidUntil:          now.AddDate(0, 0, c.Plan.ValidDays),
		PurchasedAt:         now,
		Throttled:           false,
		OverflowPolicy:      c.Plan.OverflowPolicy,
		MaxConcurrency:      c.Plan.MaxConcurrency,
		MaxContext:          c.Plan.MaxContext,
		Guarantee: &PlanGuarantee{
			BenchmarkID:   tg.BenchmarkID,
			MinDecodeTokS: tg.MinDecodeTokS.String(),
			MaxTTFTMs:     tg.MaxTTFTMs.String(),
			WindowMinutes: tg.WindowMinutes,
			CreditTiers:   planCreditTiers(tg.CreditTiers),
		},
	}
}

// validatePlanTermFields checks the plan term bounds the signed body will
// enforce anyway (tokencontract.validatePlan), before any database access,
// so a bad request fails fast with ErrInvalidInput (400).
func validatePlanTermFields(in PlanCreateInput) error {
	if in.QuotaIn <= 0 {
		return fmt.Errorf("%w: quota_in must be positive", ErrInvalidInput)
	}
	if in.QuotaOut <= 0 {
		return fmt.Errorf("%w: quota_out must be positive", ErrInvalidInput)
	}
	if in.QuotaCache < 0 {
		return fmt.Errorf("%w: quota_cache must be non-negative", ErrInvalidInput)
	}
	for name, v := range map[string]int64{
		"quota_in": in.QuotaIn, "quota_out": in.QuotaOut, "quota_cache": in.QuotaCache,
	} {
		if v > 1_000_000_000_000 {
			return fmt.Errorf("%w: %s must be <= 10^12", ErrInvalidInput, name)
		}
	}
	if in.ValidDays < 1 || in.ValidDays > 365 {
		return fmt.Errorf("%w: valid_days must be 1..365", ErrInvalidInput)
	}
	if in.MaxConcurrency < 1 || in.MaxConcurrency > 1024 {
		return fmt.Errorf("%w: max_concurrency must be 1..1024", ErrInvalidInput)
	}
	if in.MaxContext < 1 {
		return fmt.Errorf("%w: max_context must be positive", ErrInvalidInput)
	}
	switch in.OverflowPolicy {
	case tokencontract.OverflowFlow, tokencontract.OverflowHardStop:
	default:
		return fmt.Errorf("%w: overflow_policy must be %q or %q", ErrInvalidInput, tokencontract.OverflowFlow, tokencontract.OverflowHardStop)
	}
	return nil
}

// CreatePlan builds a draft kind-plan token contract: it validates the
// agent, wallet, policy, recipe and benchmark exactly like CreateFlow,
// adds the plan term (server-computed exact price, guarantee floors copied
// from the pinned benchmark, standard credit tiers, default 60-minute
// window) and inserts the contract row with the token_contract.created
// event and audit entry in one transaction. No wallet debit and no hold
// happen at create — the purchase happens at Sign (DESIGN.md §4.1).
func (s *Service) CreatePlan(ctx context.Context, in PlanCreateInput) (CreateResult, error) {
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	in.Region = strings.TrimSpace(in.Region)
	in.RecipeID = strings.TrimSpace(in.RecipeID)
	in.Model = strings.TrimSpace(in.Model)
	in.OverflowPolicy = strings.TrimSpace(in.OverflowPolicy)
	in.BenchmarkID = strings.TrimSpace(in.BenchmarkID)
	if in.AgentID == "" || in.WalletID == "" || in.Region == "" || in.RecipeID == "" {
		return CreateResult{}, fmt.Errorf("%w: agent_id, wallet_id, region and recipe_id are required", ErrInvalidInput)
	}
	if err := validatePlanTermFields(in); err != nil {
		return CreateResult{}, err
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return CreateResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	// Lock order (must match CreateFlow/internal/lease): the wallet row is
	// locked before the agent row, so concurrent operations on the same
	// agent/wallet cannot form a lock-wait cycle.
	walletRow, err := q.GetWalletByIDForUpdate(ctx, in.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CreateResult{}, fmt.Errorf("%w: wallet not found", ErrInvalidInput)
		}
		return CreateResult{}, err
	}
	agentRow, err := q.GetLeaseAgentContextForUpdate(ctx, in.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CreateResult{}, fmt.Errorf("%w: agent not found", ErrInvalidInput)
		}
		return CreateResult{}, err
	}
	agent := agentContextFromRow(agentRow)
	if agent.WalletID != in.WalletID {
		return CreateResult{}, fmt.Errorf("%w: agent does not belong to wallet", ErrInvalidInput)
	}
	if agent.Status != "active" {
		return CreateResult{}, ErrAgentNotActive
	}
	// Region isolation (hard rule 10).
	if walletRow.RegionID != in.Region {
		return CreateResult{}, &region.RegionMismatchError{Expected: walletRow.RegionID, Got: in.Region}
	}

	policyRow, err := q.GetLatestPolicyForAgentForUpdate(ctx, in.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CreateResult{}, fmt.Errorf("%w: no approved policy for agent", ErrInvalidInput)
		}
		return CreateResult{}, err
	}
	if len(policyRow.BodyHash) != 32 {
		return CreateResult{}, fmt.Errorf("%w: policy body hash must be 32 bytes", ErrInvalidInput)
	}
	pol, err := policy.Parse(policyRow.Body)
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: stored policy invalid: %v", ErrInvalidInput, err)
	}
	if pol.Currency != walletRow.Currency {
		return CreateResult{}, &money.CurrencyMismatchError{Expected: money.Currency(walletRow.Currency), Got: money.Currency(pol.Currency)}
	}

	workload, err := s.catalog.ValidateFlowWorkload(in.Region, in.RecipeID, in.Model, 0, 0)
	if err != nil {
		return CreateResult{}, err
	}
	usageRef, err := s.catalog.FlowUsagePriceRef(in.Region, workload.Model, now)
	if err != nil {
		return CreateResult{}, err
	}
	// The signed price is the server-computed exact quota x per-1M sum for
	// the catalog's usage price of the region + model (DESIGN.md §4.1).
	price, err := s.catalog.PlanPrice(in.Region, workload.Model, in.RecipeID, in.QuotaIn, in.QuotaOut, in.QuotaCache)
	if err != nil {
		return CreateResult{}, err
	}
	// max_context is a signed per-request context bound capped by the
	// workload's ctx_in (DESIGN.md §4.1).
	if in.MaxContext > workload.CtxIn {
		return CreateResult{}, fmt.Errorf("%w: max_context %d exceeds workload ctx_in %d", ErrInvalidInput, in.MaxContext, workload.CtxIn)
	}
	// The guarantee floors come from the workload's pinned benchmark — the
	// same one the contract cites — so the floor never exceeds quoted
	// performance (DESIGN.md §4.5). An explicit benchmark_id must match.
	benchmarkID := in.BenchmarkID
	if benchmarkID == "" {
		benchmarkID = workload.BenchmarkID
	}
	if in.BenchmarkID != "" && in.BenchmarkID != workload.BenchmarkID {
		return CreateResult{}, fmt.Errorf("%w: benchmark_id %q does not match the workload's pinned benchmark %q", ErrInvalidInput, in.BenchmarkID, workload.BenchmarkID)
	}
	benchmark, err := s.catalog.PlanBenchmark(in.Region, in.RecipeID, benchmarkID)
	if err != nil {
		return CreateResult{}, err
	}
	minDecode, err := contract.DecimalFromStringPlain(benchmark.DecodeTokS.String())
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: benchmark decode floor: %v", ErrInvalidInput, err)
	}
	maxTTFT, err := contract.DecimalFromStringPlain(benchmark.TtftMs.String())
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: benchmark ttft floor: %v", ErrInvalidInput, err)
	}

	reg, err := s.regionFor(in.Region)
	if err != nil {
		return CreateResult{}, err
	}
	loc, err := reg.Location()
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	keyFP := auth.KeyFingerprint(agent.Pubkey)
	if agent.KeyFP != "" && agent.KeyFP != keyFP {
		return CreateResult{}, fmt.Errorf("%w: agent key fingerprint mismatch", ErrInvalidInput)
	}
	approvedAt := timeFrom(policyRow.ApprovedAt)
	if approvedAt.IsZero() {
		return CreateResult{}, fmt.Errorf("%w: policy approved_at is required", ErrInvalidInput)
	}
	approvedBy := "human_token (passkey) " + approvedAt.In(loc).Format(time.RFC3339)

	contractID, err := newID("ct", now)
	if err != nil {
		return CreateResult{}, err
	}
	c, err := tokencontract.BuildPlan(tokencontract.PlanBuildInput{
		BuildInput: tokencontract.BuildInput{
			ContractID: contractID,
			Region:     in.Region,
			Parties: tokencontract.Parties{
				Wallet:     agent.WalletID,
				Agent:      agent.ID,
				AgentKeyFP: keyFP,
				Platform:   contract.Platform,
			},
			Authorization: tokencontract.Authorization{
				PolicyRef:     policyRow.ID,
				PolicyVersion: int(policyRow.Version),
				PolicyHash:    "sha256:" + hex.EncodeToString(policyRow.BodyHash),
				ApprovedBy:    approvedBy,
			},
			Workload: tokencontract.Workload{
				Model:         workload.Model,
				Quant:         workload.Quant,
				Engine:        workload.Engine,
				RecipeID:      workload.RecipeID,
				EngineImage:   workload.EngineImage,
				EngineVersion: workload.EngineVersion,
				CtxIn:         workload.CtxIn,
				CtxOut:        workload.CtxOut,
				BenchmarkID:   workload.BenchmarkID,
			},
			UsagePriceRef: usageRef,
		},
		Plan: tokencontract.Plan{
			Quota:          tokencontract.Quota{In: in.QuotaIn, Out: in.QuotaOut, Cache: in.QuotaCache},
			ValidDays:      in.ValidDays,
			MaxConcurrency: in.MaxConcurrency,
			MaxContext:     in.MaxContext,
			Price:          price,
			OverflowPolicy: in.OverflowPolicy,
			ThroughputGuarantee: tokencontract.ThroughputGuarantee{
				BenchmarkID:   benchmark.ID,
				MinDecodeTokS: minDecode,
				MaxTTFTMs:     maxTTFT,
				// WindowMinutes 0: BuildPlan signs in the default (60).
				CreditTiers: tokencontract.StandardCreditTiers,
			},
		},
	})
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	contractHash, err := tokencontract.Hash(c)
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	contractHashStr := "sha256:" + hex.EncodeToString(contractHash[:])
	bodyBytes, err := tokencontract.CanonicalBody(c)
	if err != nil {
		return CreateResult{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if err := q.InsertPlanContract(ctx, db.InsertPlanContractParams{
		ID:       contractID,
		WalletID: agent.WalletID,
		AgentID:  agent.ID,
		RegionID: in.Region,
		Body:     string(bodyBytes),
		BodyHash: contractHash[:],
	}); err != nil {
		return CreateResult{}, err
	}
	eventPayload, err := json.Marshal(struct {
		ContractID   string `json:"contract_id"`
		ContractHash string `json:"contract_hash"`
		Kind         string `json:"kind"`
		State        string `json:"state"`
	}{ContractID: contractID, ContractHash: contractHashStr, Kind: tokencontract.KindPlan, State: StateDraft})
	if err != nil {
		return CreateResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  agent.WalletID,
		AgentID:   nullableText(agent.ID),
		Type:      EventCreated,
		Payload:   eventPayload,
		CreatedAt: ts(now),
	}); err != nil {
		return CreateResult{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(agent.ID),
		UserID:       nullableText(agent.UserID),
		Action:       EventCreated,
		ParamsDigest: contractHash[:],
		Result:       nullableText(StateDraft),
		CreatedAt:    ts(now),
	}); err != nil {
		return CreateResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return CreateResult{}, err
	}
	return CreateResult{
		ContractID:   contractID,
		State:        StateDraft,
		Contract:     c,
		ContractHash: contractHashStr,
	}, nil
}

// checkPlanPurchaseCaps re-checks the human-approved caps against the plan
// purchase price inside the sign transaction (IMPLEMENTATION.md §6.13), in
// the B2-01 ruling-2 order: per-lease cap, monthly cap, balance. The wallet
// row lock held by the caller makes the checks and the subsequent
// ChargeWalletBalance atomic (hard rule 2: caps are enforced in the
// transaction that writes the money). The monthly sum counts rental_hour +
// usage + plan_purchase charges plus open holds (caps.sql); credits and
// refunds never consume headroom.
func (s *Service) checkPlanPurchaseCaps(ctx context.Context, q *db.Queries, row tokenContractRow, walletRow db.GetWalletByIDForUpdateRow, pol policy.Policy, price money.Amount, now time.Time) error {
	limits, err := caps.LimitsFromPolicy(pol)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if cmp, err := price.Cmp(limits.SpendPerLeaseMax); err != nil {
		return err
	} else if cmp > 0 {
		return fmt.Errorf("%w: plan price %s exceeds per-lease cap %s", caps.ErrOverPerLeaseCap, price, limits.SpendPerLeaseMax)
	}
	// Month-to-date in the region's billing month: consumption charges
	// (including earlier plan purchases) + open holds.
	reg, err := s.regionFor(row.RegionID)
	if err != nil {
		return err
	}
	loc, err := reg.Location()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	monthStart, monthEnd := caps.MonthWindow(now, loc)
	chargesText, err := q.GetCapsMonthlyCharges(ctx, db.GetCapsMonthlyChargesParams{
		AgentID:       row.AgentID,
		RegionID:      row.RegionID,
		Currency:      walletRow.Currency,
		WindowStart:   ts(monthStart),
		WindowStart_2: ts(monthEnd),
	})
	if err != nil {
		return err
	}
	holdsText, err := q.GetCapsOpenHolds(ctx, db.GetCapsOpenHoldsParams{
		AgentID:  row.AgentID,
		RegionID: row.RegionID,
		Currency: walletRow.Currency,
	})
	if err != nil {
		return err
	}
	mtd, err := money.Parse(chargesText, walletRow.Currency)
	if err != nil {
		return fmt.Errorf("%w: parse monthly charges: %v", ErrContractInvalid, err)
	}
	openHolds, err := money.Parse(holdsText, walletRow.Currency)
	if err != nil {
		return fmt.Errorf("%w: parse open holds: %v", ErrContractInvalid, err)
	}
	mtd, err = mtd.Add(openHolds)
	if err != nil {
		return err
	}
	after, err := mtd.Add(price)
	if err != nil {
		return err
	}
	if cmp, err := after.Cmp(limits.SpendPerMonthMax); err != nil {
		return err
	} else if cmp > 0 {
		return fmt.Errorf("%w: month-to-date %s plus plan price %s exceeds monthly cap %s", caps.ErrOverMonthlyCap, mtd, price, limits.SpendPerMonthMax)
	}
	available, err := money.Parse(walletRow.Balance, walletRow.Currency)
	if err != nil {
		return fmt.Errorf("%w: parse wallet balance: %v", ErrContractInvalid, err)
	}
	if cmp, err := available.Cmp(price); err != nil {
		return err
	} else if cmp < 0 {
		return fmt.Errorf("%w: plan price %s, wallet available %s", caps.ErrInsufficientBalance, price, available)
	}
	return nil
}

// signPlanPurchase executes the plan purchase in the sign transaction
// (DESIGN.md §4.1 "Purchase at Sign, no hold"): the contract row, wallet row
// and agent row are already locked by the Sign prologue in the B1 order
// (contract -> wallet -> agent); the policy row lock is taken here, before
// any write. Nothing is written before every check passes; the single
// guarded UpdateTokenContractSigned (all-NULL guard) plus the contract row
// lock make concurrent sign attempts fail closed — one winner, no double
// purchase.
func (s *Service) signPlanPurchase(ctx context.Context, tx pgx.Tx, q *db.Queries, row tokenContractRow, c tokencontract.TokenContract, recomputedHash [32]byte, contractHashStr string, walletRow db.GetWalletByIDForUpdateRow, agent agentContext, now time.Time) (SignResult, error) {
	if c.Plan == nil {
		return SignResult{}, fmt.Errorf("%w: plan contract body carries no plan term", ErrContractInvalid)
	}
	policyRow, err := q.GetLatestPolicyForAgentForUpdate(ctx, row.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SignResult{}, fmt.Errorf("%w: no approved policy for agent", ErrContractInvalid)
		}
		return SignResult{}, err
	}
	if len(policyRow.BodyHash) != 32 {
		return SignResult{}, fmt.Errorf("%w: policy body hash must be 32 bytes", ErrContractInvalid)
	}
	pol, err := policy.Parse(policyRow.Body)
	if err != nil {
		return SignResult{}, fmt.Errorf("%w: stored policy invalid: %v", ErrContractInvalid, err)
	}
	if pol.Currency != walletRow.Currency {
		return SignResult{}, &money.CurrencyMismatchError{Expected: money.Currency(walletRow.Currency), Got: money.Currency(pol.Currency)}
	}
	// Recompute the price from the catalog: the signed price must equal the
	// catalog's exact sum for the signed quotas in the contract's
	// region/model/recipe. The client can never set the price, so a
	// mismatch is server-side catalog drift or a corrupt stored body —
	// fail closed (500), never charge a different amount.
	price, err := s.catalog.PlanPrice(row.RegionID, c.Workload.Model, c.Workload.RecipeID, c.Plan.Quota.In, c.Plan.Quota.Out, c.Plan.Quota.Cache)
	if err != nil {
		return SignResult{}, fmt.Errorf("%w: catalog price: %v", ErrContractInvalid, err)
	}
	if cmp, err := price.Cmp(c.Plan.Price); err != nil || cmp != 0 {
		return SignResult{}, fmt.Errorf("%w: signed plan price %s does not match catalog price %s", ErrContractInvalid, c.Plan.Price, price)
	}
	if err := s.checkPlanPurchaseCaps(ctx, q, row, walletRow, pol, price, now); err != nil {
		return SignResult{}, err
	}
	// Debit in the same transaction as the cap checks (hard rule 2). The
	// UPDATE is guarded (balance >= price); ErrNoRows means a concurrent
	// drain raced past the pre-check — fail closed as insufficient balance.
	if _, err := q.ChargeWalletBalance(ctx, db.ChargeWalletBalanceParams{
		ID: walletRow.ID, Amount: price.ValueString(),
	}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SignResult{}, fmt.Errorf("%w: wallet drained concurrently", caps.ErrInsufficientBalance)
		}
		return SignResult{}, err
	}
	chargeID, err := newID("ch", now)
	if err != nil {
		return SignResult{}, err
	}
	// The purchase is a point-in-time charge: window_start = window_end =
	// sign time (DECISIONS B2-04).
	// The body carries the plan terms that defined the purchase
	// (IMPLEMENTATION.md §6.13: contract_id, price, currency, quota,
	// valid_days, overflow_policy) plus the charge reference.
	ledgerBody, err := json.Marshal(struct {
		ContractID     string `json:"contract_id"`
		ChargeID       string `json:"charge_id"`
		Kind           string `json:"kind"`
		Amount         string `json:"amount"`
		Currency       string `json:"currency"`
		QuotaIn        int64  `json:"quota_in"`
		QuotaOut       int64  `json:"quota_out"`
		QuotaCache     int64  `json:"quota_cache"`
		ValidDays      int    `json:"valid_days"`
		OverflowPolicy string `json:"overflow_policy"`
	}{
		ContractID: row.ID, ChargeID: chargeID, Kind: chargeKindPlanPurchase,
		Amount: price.ValueString(), Currency: walletRow.Currency,
		QuotaIn: c.Plan.Quota.In, QuotaOut: c.Plan.Quota.Out, QuotaCache: c.Plan.Quota.Cache,
		ValidDays: c.Plan.ValidDays, OverflowPolicy: c.Plan.OverflowPolicy,
	})
	if err != nil {
		return SignResult{}, err
	}
	entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
		RegionID: row.RegionID, Kind: LedgerPlanPurchase, RefID: row.ID,
		Body: ledgerBody, CreatedAt: now,
	})
	if err != nil {
		return SignResult{}, err
	}
	if err := q.InsertCharge(ctx, db.InsertChargeParams{
		ID: chargeID, LeaseID: pgtype.Text{}, ContractID: nullableText(row.ID), Kind: chargeKindPlanPurchase,
		Currency: walletRow.Currency, WindowStart: ts(now), WindowEnd: ts(now),
		LedgerSeq: entry.Seq, Amount: price.ValueString(),
	}); err != nil {
		return SignResult{}, err
	}
	// plan_quotas: totals start equal to remaining; valid_until = sign time
	// + valid_days; the guarantee fields come from the signed term.
	// throttled defaults to false (hard_stop exhaustion is B2-05); refunded_*
	// stay NULL until the plan.expire worker (B2-06).
	validUntil := now.AddDate(0, 0, c.Plan.ValidDays)
	if err := q.InsertPlanQuotas(ctx, db.InsertPlanQuotasParams{
		ContractID:             row.ID,
		TokensInTotal:          c.Plan.Quota.In,
		TokensOutTotal:         c.Plan.Quota.Out,
		TokensCacheTotal:       c.Plan.Quota.Cache,
		TokensInRemaining:      c.Plan.Quota.In,
		TokensOutRemaining:     c.Plan.Quota.Out,
		TokensCacheRemaining:   c.Plan.Quota.Cache,
		ValidUntil:             ts(validUntil),
		MaxConcurrency:         int32(c.Plan.MaxConcurrency),
		MaxContext:             int32(c.Plan.MaxContext),
		OverflowPolicy:         c.Plan.OverflowPolicy,
		Price:                  price.ValueString(),
		Currency:               walletRow.Currency,
		PurchasedAt:            ts(now),
		GuaranteeWindowMinutes: int32(c.Plan.ThroughputGuarantee.WindowMinutes),
		GuaranteeMinDecodeTokS: c.Plan.ThroughputGuarantee.MinDecodeTokS.String(),
		GuaranteeMaxTtftMs:     c.Plan.ThroughputGuarantee.MaxTTFTMs.String(),
	}); err != nil {
		return SignResult{}, err
	}
	if err := tokencontract.SignAsLessor(ctx, &c, s.signer, now); err != nil {
		return SignResult{}, fmt.Errorf("tokenflow: platform sign: %w", err)
	}
	if err := tokencontract.AttachLedger(&c, entry.Hash, entry.Seq); err != nil {
		return SignResult{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	lesseeRaw, err := base64.RawURLEncoding.DecodeString(c.Signatures.LesseeAgent.Sig)
	if err != nil {
		return SignResult{}, ErrInvalidSignature
	}
	lessorRaw, err := base64.RawURLEncoding.DecodeString(c.Signatures.Lessor.Sig)
	if err != nil {
		return SignResult{}, fmt.Errorf("%w: platform signature encoding", ErrContractInvalid)
	}
	rows, err := q.UpdateTokenContractSigned(ctx, db.UpdateTokenContractSignedParams{
		ID:        row.ID,
		LesseeSig: lesseeRaw,
		LessorSig: lessorRaw,
		LedgerSeq: pgtype.Int8{Int64: entry.Seq, Valid: true},
	})
	if err != nil {
		return SignResult{}, err
	}
	if rows != 1 {
		return SignResult{}, ErrInvalidStateTransition
	}
	signedPayload, err := json.Marshal(struct {
		ContractID   string `json:"contract_id"`
		ContractHash string `json:"contract_hash"`
		Kind         string `json:"kind"`
		Region       string `json:"region"`
		LedgerSeq    int64  `json:"ledger_seq"`
	}{ContractID: row.ID, ContractHash: contractHashStr, Kind: row.Kind, Region: row.RegionID, LedgerSeq: entry.Seq})
	if err != nil {
		return SignResult{}, err
	}
	// DESIGN.md §4.1: the plan sign emits BOTH plan.signed and
	// token_contract.signed.
	for _, eventType := range []string{EventPlanSigned, EventSigned} {
		if err := q.InsertEvent(ctx, db.InsertEventParams{
			WalletID:  agent.WalletID,
			AgentID:   nullableText(agent.ID),
			Type:      eventType,
			Payload:   signedPayload,
			CreatedAt: ts(now),
		}); err != nil {
			return SignResult{}, err
		}
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(agent.ID),
		UserID:       nullableText(agent.UserID),
		Action:       EventPlanSigned,
		ParamsDigest: recomputedHash[:],
		Result:       nullableText(StateSigned),
		LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
		CreatedAt:    ts(now),
	}); err != nil {
		return SignResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return SignResult{}, err
	}
	return SignResult{
		ContractID:   row.ID,
		State:        StateSigned,
		Contract:     c,
		ContractHash: contractHashStr,
		LedgerSeq:    entry.Seq,
		PlanState:    planStateAtPurchase(c, now),
	}, nil
}

// signFlow executes the B1 flow sign tail: platform signature, ledger
// anchor, guarded signature update, event and audit — in the transaction
// the Sign prologue already started. Flow contracts never move wallet
// balance (pay per token), so no charge, ledger purchase or plan_quotas
// row is written.
func (s *Service) signFlow(ctx context.Context, tx pgx.Tx, q *db.Queries, row tokenContractRow, c tokencontract.TokenContract, recomputedHash [32]byte, contractHashStr string, agent agentContext, now time.Time) (SignResult, error) {
	if err := tokencontract.SignAsLessor(ctx, &c, s.signer, now); err != nil {
		return SignResult{}, fmt.Errorf("tokenflow: platform sign: %w", err)
	}
	ledgerBody, err := json.Marshal(struct {
		ContractID   string `json:"contract_id"`
		ContractHash string `json:"contract_hash"`
		Kind         string `json:"kind"`
		Region       string `json:"region"`
	}{ContractID: row.ID, ContractHash: contractHashStr, Kind: row.Kind, Region: row.RegionID})
	if err != nil {
		return SignResult{}, err
	}
	entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
		RegionID:  row.RegionID,
		Kind:      EventSigned,
		RefID:     row.ID,
		Body:      ledgerBody,
		CreatedAt: now,
	})
	if err != nil {
		return SignResult{}, err
	}
	if err := tokencontract.AttachLedger(&c, entry.Hash, entry.Seq); err != nil {
		return SignResult{}, fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	lesseeRaw, err := base64.RawURLEncoding.DecodeString(c.Signatures.LesseeAgent.Sig)
	if err != nil {
		return SignResult{}, ErrInvalidSignature
	}
	lessorRaw, err := base64.RawURLEncoding.DecodeString(c.Signatures.Lessor.Sig)
	if err != nil {
		return SignResult{}, fmt.Errorf("%w: platform signature encoding", ErrContractInvalid)
	}
	rows, err := q.UpdateTokenContractSigned(ctx, db.UpdateTokenContractSignedParams{
		ID:        row.ID,
		LesseeSig: lesseeRaw,
		LessorSig: lessorRaw,
		LedgerSeq: pgtype.Int8{Int64: entry.Seq, Valid: true},
	})
	if err != nil {
		return SignResult{}, err
	}
	if rows != 1 {
		return SignResult{}, ErrInvalidStateTransition
	}
	eventPayload, err := json.Marshal(struct {
		ContractID   string `json:"contract_id"`
		ContractHash string `json:"contract_hash"`
		Kind         string `json:"kind"`
		Region       string `json:"region"`
		LedgerSeq    int64  `json:"ledger_seq"`
	}{ContractID: row.ID, ContractHash: contractHashStr, Kind: row.Kind, Region: row.RegionID, LedgerSeq: entry.Seq})
	if err != nil {
		return SignResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  agent.WalletID,
		AgentID:   nullableText(agent.ID),
		Type:      EventSigned,
		Payload:   eventPayload,
		CreatedAt: ts(now),
	}); err != nil {
		return SignResult{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(agent.ID),
		UserID:       nullableText(agent.UserID),
		Action:       EventSigned,
		ParamsDigest: recomputedHash[:],
		Result:       nullableText(StateSigned),
		LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
		CreatedAt:    ts(now),
	}); err != nil {
		return SignResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return SignResult{}, err
	}
	return SignResult{
		ContractID:   row.ID,
		State:        StateSigned,
		Contract:     c,
		ContractHash: contractHashStr,
		LedgerSeq:    entry.Seq,
	}, nil
}
