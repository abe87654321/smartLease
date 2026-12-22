package nodes

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/region"
)

const (
	maxUsageTokensPerBatch = int64(1_000_000_000)
	maxUsageBatchWindow    = 24 * time.Hour
)

var usageBatchIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// UsageBatchInput is one metered usage batch pushed by a node gateway
// (IMPLEMENTATION.md §4.5, §6.6, §6.11). NodeID is never taken from the body;
// it is derived from the authenticated client certificate by the control
// channel. Exactly one owner is required: a lease batch carries LeaseID, a
// pool (contract) batch carries ContractID + SessionID with LeaseID empty
// (0022 enforces the same XOR in the database).
type UsageBatchInput struct {
	BatchID     string    `json:"batch_id"`
	LeaseID     string    `json:"lease_id,omitempty"`
	ContractID  string    `json:"contract_id,omitempty"`
	SessionID   string    `json:"session_id,omitempty"`
	TokensIn    int64     `json:"tokens_in"`
	TokensOut   int64     `json:"tokens_out"`
	TokensCache int64     `json:"tokens_cache"`
	WindowStart time.Time `json:"window_start"`
	WindowEnd   time.Time `json:"window_end"`
	// DurationMS / TTFTMS are the gateway-measured throughput-guarantee
	// samples (B2-07, 0023): non-negative milliseconds, 0 = not measured
	// (stored NULL). They are bounded by the batch window (a request cannot
	// run longer than its own window) and the ttft cannot exceed the
	// duration — fail closed, the gateway clock is the oracle, not the
	// node (DESIGN.md §4.1). Lease/flow batches may omit them (zero).
	DurationMS int64 `json:"duration_ms"`
	TTFTMS     int64 `json:"ttft_ms"`
	// Streaming is B5-03: nil = an old-style gateway batch that did not send
	// the flag (stored as NULL); true/false distinguishes a streaming
	// response from a non-streaming one.
	Streaming *bool `json:"streaming,omitempty"`
}

// Validate checks the batch structural invariants before storage.
func (in UsageBatchInput) Validate() error {
	if !usageBatchIDPattern.MatchString(in.BatchID) {
		return fmt.Errorf("%w: bad batch_id", ErrInvalidNode)
	}
	leaseID := strings.TrimSpace(in.LeaseID)
	contractID := strings.TrimSpace(in.ContractID)
	sessionID := strings.TrimSpace(in.SessionID)
	if len(leaseID) > 128 || len(contractID) > 128 || len(sessionID) > 128 {
		return fmt.Errorf("%w: id fields must be at most 128 characters", ErrInvalidNode)
	}
	switch {
	case leaseID != "" && contractID == "":
		if sessionID != "" {
			return fmt.Errorf("%w: session_id is only valid for contract batches", ErrInvalidNode)
		}
	case leaseID == "" && contractID != "":
		if sessionID == "" {
			return fmt.Errorf("%w: session_id is required for contract batches", ErrInvalidNode)
		}
	case leaseID != "" && contractID != "":
		return fmt.Errorf("%w: exactly one of lease_id or contract_id is required", ErrInvalidNode)
	default:
		return fmt.Errorf("%w: exactly one of lease_id or contract_id is required", ErrInvalidNode)
	}
	if in.TokensIn < 0 || in.TokensOut < 0 || in.TokensCache < 0 {
		return fmt.Errorf("%w: token counts must not be negative", ErrInvalidNode)
	}
	if in.TokensIn > maxUsageTokensPerBatch || in.TokensOut > maxUsageTokensPerBatch || in.TokensCache > maxUsageTokensPerBatch {
		return fmt.Errorf("%w: token counts exceed the per-batch limit", ErrInvalidNode)
	}
	if in.TokensCache > in.TokensIn {
		return fmt.Errorf("%w: tokens_cache must not exceed tokens_in", ErrInvalidNode)
	}
	if in.WindowStart.IsZero() || in.WindowEnd.IsZero() || in.WindowEnd.Before(in.WindowStart) ||
		in.WindowEnd.Sub(in.WindowStart) > maxUsageBatchWindow {
		return fmt.Errorf("%w: invalid usage window", ErrInvalidNode)
	}
	// B2-07 measurement bounds: non-negative, and a request cannot run
	// longer than its own window nor show a first token after its own
	// completion. A batch that violates is rejected fail closed (the
	// gateway re-binds metering; the tokens are not silently kept).
	windowMS := int64(in.WindowEnd.Sub(in.WindowStart) / time.Millisecond)
	if in.DurationMS < 0 || in.TTFTMS < 0 {
		return fmt.Errorf("%w: duration_ms/ttft_ms must not be negative", ErrInvalidNode)
	}
	if in.DurationMS > windowMS {
		return fmt.Errorf("%w: duration_ms exceeds the usage window", ErrInvalidNode)
	}
	if in.TTFTMS > in.DurationMS {
		return fmt.Errorf("%w: ttft_ms must not exceed duration_ms", ErrInvalidNode)
	}
	return nil
}

// maxRequestOutcomeWindow bounds one gateway request-outcome window (B5-03).
const maxRequestOutcomeWindow = 10 * time.Minute

// maxRequestOutcomeAge bounds how far in the past a gateway may backdate a
// request-outcome batch (B5-03 security review LOW 2). Outcomes are
// evidence-only; a valid node certificate must not be able to rewrite old
// board history.
const maxRequestOutcomeAge = 10 * time.Minute

// RequestOutcomeInput is one per-deployment, per-minute request outcome count
// batch from a node gateway (B5-03). Supporting evidence only — never a
// billing input and never the reason for a rank. The node identity comes from
// the verified mTLS client certificate, never this body.
type RequestOutcomeInput struct {
	BatchID      string    `json:"batch_id"`
	DeploymentID string    `json:"deployment_id"`
	WindowStart  time.Time `json:"window_start"`
	WindowEnd    time.Time `json:"window_end"`
	OKCount      int64     `json:"ok_count"`
	HTTP5xxCount int64     `json:"http_5xx_count"`
	TimeoutCount int64     `json:"timeout_count"`
	BrokenCount  int64     `json:"broken_count"`
	TooBusyCount int64     `json:"too_busy_count"`
}

// Validate checks the outcome batch structural invariants before storage.
func (in RequestOutcomeInput) Validate() error {
	if !usageBatchIDPattern.MatchString(in.BatchID) {
		return fmt.Errorf("%w: bad batch_id", ErrInvalidNode)
	}
	if strings.TrimSpace(in.DeploymentID) == "" || len(in.DeploymentID) > 128 {
		return fmt.Errorf("%w: deployment_id is required", ErrInvalidNode)
	}
	for _, count := range []int64{in.OKCount, in.HTTP5xxCount, in.TimeoutCount, in.BrokenCount, in.TooBusyCount} {
		if count < 0 || count > math.MaxInt32 {
			return fmt.Errorf("%w: outcome counts must be between 0 and %d", ErrInvalidNode, math.MaxInt32)
		}
	}
	if in.WindowStart.IsZero() || in.WindowEnd.IsZero() || !in.WindowEnd.After(in.WindowStart) ||
		in.WindowEnd.Sub(in.WindowStart) > maxRequestOutcomeWindow {
		return fmt.Errorf("%w: invalid outcome window", ErrInvalidNode)
	}
	return nil
}

// RequestOutcomeResult reports whether an outcome batch was newly stored or
// was an idempotent duplicate for (node_id, batch_id).
type RequestOutcomeResult struct {
	SpecVersion  string `json:"spec_version"`
	BatchID      string `json:"batch_id"`
	DeploymentID string `json:"deployment_id"`
	Accepted     bool   `json:"accepted"`
	Duplicate    bool   `json:"duplicate"`
}

// ReportRequestOutcomes stores one gateway request-outcome batch into
// gateway_outcomes (B5-03). The node comes from the verified client
// certificate; the deployment must be on that node. A retry with the same
// (node_id, batch_id) is idempotent (ON CONFLICT DO NOTHING) and stores one
// row.
func (s *Service) ReportRequestOutcomes(ctx context.Context, nodeID string, in RequestOutcomeInput) (RequestOutcomeResult, error) {
	if strings.TrimSpace(nodeID) == "" {
		return RequestOutcomeResult{}, fmt.Errorf("%w: node_id is required", ErrInvalidNode)
	}
	in.BatchID = strings.TrimSpace(in.BatchID)
	in.DeploymentID = strings.TrimSpace(in.DeploymentID)
	if err := in.Validate(); err != nil {
		return RequestOutcomeResult{}, err
	}
	now := s.now().UTC()
	if in.WindowEnd.After(now.Add(5 * time.Minute)) {
		return RequestOutcomeResult{}, fmt.Errorf("%w: outcome window is too far in the future", ErrInvalidNode)
	}
	if in.WindowEnd.Before(now.Add(-maxRequestOutcomeAge)) {
		return RequestOutcomeResult{}, fmt.Errorf("%w: outcome window is too far in the past", ErrInvalidNode)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return RequestOutcomeResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	nodeRow, err := q.GetNodeByID(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RequestOutcomeResult{}, ErrNodeNotFound
		}
		return RequestOutcomeResult{}, err
	}
	node := nodeFromRow(nodeRow)
	if node.Status == NodeStatusDisabled {
		return RequestOutcomeResult{}, ErrNodeDisabled
	}
	depRow, err := q.GetPoolDeploymentByID(ctx, in.DeploymentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RequestOutcomeResult{}, ErrPoolNotFound
		}
		return RequestOutcomeResult{}, err
	}
	if depRow.NodeID != node.ID {
		return RequestOutcomeResult{}, ErrNodeNotAssigned
	}
	rows, err := q.InsertGatewayOutcome(ctx, db.InsertGatewayOutcomeParams{
		NodeID:       node.ID,
		BatchID:      in.BatchID,
		DeploymentID: depRow.ID,
		WindowStart:  ts(in.WindowStart),
		WindowEnd:    ts(in.WindowEnd),
		OkCount:      int32(in.OKCount),
		Http5xxCount: int32(in.HTTP5xxCount),
		TimeoutCount: int32(in.TimeoutCount),
		BrokenCount:  int32(in.BrokenCount),
		TooBusyCount: int32(in.TooBusyCount),
		ReceivedAt:   ts(now),
	})
	if err != nil {
		return RequestOutcomeResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RequestOutcomeResult{}, err
	}
	return RequestOutcomeResult{
		SpecVersion:  SpecVersion,
		BatchID:      in.BatchID,
		DeploymentID: depRow.ID,
		Accepted:     rows == 1,
		Duplicate:    rows == 0,
	}, nil
}

// UsageBatchResult reports whether a batch was newly stored or was an
// idempotent duplicate for (node_id, batch_id).
type UsageBatchResult struct {
	SpecVersion string `json:"spec_version"`
	LeaseID     string `json:"lease_id,omitempty"`
	ContractID  string `json:"contract_id,omitempty"`
	SessionID   string `json:"session_id,omitempty"`
	BatchID     string `json:"batch_id"`
	Accepted    bool   `json:"accepted"`
	Duplicate   bool   `json:"duplicate"`
}

// ReportUsageBatch stores a metered usage batch into usage_batches. A lease
// batch is verified against the node's assigned lease; a contract (pool)
// batch is verified against the token session's contract and the session's
// deployment node. Insert is idempotent on (node_id, batch_id); the worker
// usage.ingest prices and charges pending rows (B1-08 adds the contract
// billing branch).
func (s *Service) ReportUsageBatch(ctx context.Context, nodeID string, in UsageBatchInput) (UsageBatchResult, error) {
	if strings.TrimSpace(nodeID) == "" {
		return UsageBatchResult{}, fmt.Errorf("%w: node_id is required", ErrInvalidNode)
	}
	in.LeaseID = strings.TrimSpace(in.LeaseID)
	in.ContractID = strings.TrimSpace(in.ContractID)
	in.SessionID = strings.TrimSpace(in.SessionID)
	if err := in.Validate(); err != nil {
		return UsageBatchResult{}, err
	}
	now := s.now().UTC()
	if in.WindowEnd.After(now.Add(5 * time.Minute)) {
		return UsageBatchResult{}, fmt.Errorf("%w: usage window is too far in the future", ErrInvalidNode)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return UsageBatchResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	nodeRow, err := q.GetNodeByID(ctx, nodeID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return UsageBatchResult{}, ErrNodeNotFound
		}
		return UsageBatchResult{}, err
	}
	node := nodeFromRow(nodeRow)
	if node.Status == NodeStatusDisabled {
		return UsageBatchResult{}, ErrNodeDisabled
	}

	var leaseID, contractID, sessionID string
	if in.LeaseID != "" {
		leaseRow, err := q.GetLeaseByID(ctx, in.LeaseID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return UsageBatchResult{}, ErrAssignmentNotFound
			}
			return UsageBatchResult{}, err
		}
		if !leaseRow.NodeID.Valid || leaseRow.NodeID.String != node.ID {
			return UsageBatchResult{}, ErrNodeNotAssigned
		}
		if leaseRow.RegionID != node.RegionID {
			return UsageBatchResult{}, &region.RegionMismatchError{Expected: node.RegionID, Got: leaseRow.RegionID}
		}
		if leaseRow.PeriodStart.Valid && in.WindowStart.Before(leaseRow.PeriodStart.Time) {
			return UsageBatchResult{}, fmt.Errorf("%w: usage window starts before the lease period", ErrInvalidNode)
		}
		switch leaseRow.State {
		case "provisioning", "active", "expiring", "terminating":
		default:
			return UsageBatchResult{}, ErrInvalidStateTransition
		}
		leaseID = leaseRow.ID
	} else {
		// Pool (contract) batch: the session must belong to the claimed
		// contract and the session's deployment must live on the reporting
		// node in its region.
		sessionRow, err := q.GetTokenSessionByID(ctx, in.SessionID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return UsageBatchResult{}, ErrAssignmentNotFound
			}
			return UsageBatchResult{}, err
		}
		if sessionRow.ContractID != in.ContractID {
			return UsageBatchResult{}, ErrNodeNotAssigned
		}
		depRow, err := q.GetPoolDeploymentByID(ctx, sessionRow.DeploymentID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return UsageBatchResult{}, ErrPoolNotFound
			}
			return UsageBatchResult{}, err
		}
		if depRow.NodeID != node.ID {
			return UsageBatchResult{}, ErrNodeNotAssigned
		}
		if depRow.RegionID != node.RegionID {
			return UsageBatchResult{}, &region.RegionMismatchError{Expected: node.RegionID, Got: depRow.RegionID}
		}
		switch depRow.Status {
		case PoolStatusProvisioning, PoolStatusActive:
		default:
			return UsageBatchResult{}, ErrInvalidStateTransition
		}
		contractID = sessionRow.ContractID
		sessionID = sessionRow.ID
	}

	rows, err := q.InsertUsageBatch(ctx, db.InsertUsageBatchParams{
		NodeID:      node.ID,
		BatchID:     in.BatchID,
		LeaseID:     nullableText(leaseID),
		ContractID:  nullableText(contractID),
		SessionID:   nullableText(sessionID),
		TokensIn:    pgtype.Int8{Int64: in.TokensIn, Valid: true},
		TokensOut:   pgtype.Int8{Int64: in.TokensOut, Valid: true},
		TokensCache: pgtype.Int8{Int64: in.TokensCache, Valid: true},
		WindowStart: ts(in.WindowStart),
		WindowEnd:   ts(in.WindowEnd),
		// B2-07: 0 = not measured -> NULL (0023 nullable columns); the
		// window bounds above keep any stored value plausible.
		DurationMs: measuredInt8(in.DurationMS),
		TtftMs:     nullableText(measuredIntText(in.TTFTMS)),
		Streaming:  nullableBool(in.Streaming),
	})
	if err != nil {
		return UsageBatchResult{}, err
	}
	// B3-04 (§6.15): undeclared self-use. Runtime use on an OWNED node
	// outside ANY declared window (self_use, declared weekly occurrence or
	// declared sold interval) is a reputation 'violation': one deduped row
	// per (owner, node, usage batch) + event + audit, committed in the SAME
	// transaction as the batch insert (no separate "reconcile later" step).
	// The node is NOT drained on this path — a violation is handled by
	// reputation/admin, never by the calendar. A replayed batch
	// (rows == 0) never double-counts, and the reads below are lock-free
	// (the batch path takes no new locks; the window rows are only ever
	// written by their own transactions).
	//
	// The predicate is sound for every legitimate use of an owned node:
	// tenant lease/sessions only exist inside declared sellable windows
	// (admission step 5) and declared self-use sits inside its own
	// self_use window — so uncovered use on an owned node IS undeclared
	// owner use.
	if nodeRow.OwnerID.Valid && rows == 1 {
		if err := s.recordUndeclaredSelfUse(ctx, q, nodeRow, in, now); err != nil {
			return UsageBatchResult{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return UsageBatchResult{}, err
	}
	return UsageBatchResult{
		SpecVersion: SpecVersion,
		LeaseID:     leaseID,
		ContractID:  contractID,
		SessionID:   sessionID,
		BatchID:     in.BatchID,
		Accepted:    rows == 1,
		Duplicate:   rows == 0,
	}, nil
}

// EventUndeclaredSelfUse is the platform-scoped event emitted with an
// undeclared-self-use violation record (B3-04, §6.15).
const EventUndeclaredSelfUse = "node.undeclared_self_use"

// recordUndeclaredSelfUse records one undeclared-self-use 'violation'
// (B3-04, §6.15) inside the caller's usage-batch transaction: the node's
// region timezone and non-cancelled windows are read lock-free (the batch
// path takes no new locks), the shared UsageCovered predicate decides, and
// an uncovered batch inserts the deduped lessor_reputation_events row
// (ref_id = batch_id, fixed 'violation' weight at record time — B3-06
// recomputes the rolling score from these rows) plus the event and audit
// row. A batch already recorded (HasUndeclaredSelfUseViolation) is skipped,
// so the worst case of two identical concurrent batches is one row.
func (s *Service) recordUndeclaredSelfUse(ctx context.Context, q *db.Queries, nodeRow db.Node, in UsageBatchInput, now time.Time) error {
	row, err := q.GetNodeAdmissionContext(ctx, db.GetNodeAdmissionContextParams{
		NodeID: nodeRow.ID, Now: ts(now),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // the node vanished mid-transaction: nothing to record
		}
		return err
	}
	windows, err := q.ListNodeCalendarWindows(ctx, nodeRow.ID)
	if err != nil {
		return err
	}
	// Weekly expansion needs the region IANA zone. An unknown zone cannot
	// be expanded: fail OPEN for the reputation record (an uncheckable
	// calendar must never mint a false violation) — the admission gate,
	// which fails closed, stays the authoritative sellability check.
	loc, err := time.LoadLocation(row.Timezone)
	if err != nil {
		return nil
	}
	if lessor.UsageCovered(db.CalendarWindowsFromNodeRows(windows), loc, in.WindowStart, in.WindowEnd) {
		return nil
	}
	ownerID := nodeRow.OwnerID.String
	exists, err := q.HasUndeclaredSelfUseViolation(ctx, db.HasUndeclaredSelfUseViolationParams{
		OwnerID: ownerID,
		NodeID:  pgtype.Text{String: nodeRow.ID, Valid: true},
		RefID:   pgtype.Text{String: in.BatchID, Valid: true},
	})
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	if err := q.InsertUndeclaredSelfUseViolation(ctx, db.InsertUndeclaredSelfUseViolationParams{
		OwnerID:   ownerID,
		NodeID:    pgtype.Text{String: nodeRow.ID, Valid: true},
		RefID:     pgtype.Text{String: in.BatchID, Valid: true},
		CreatedAt: ts(now),
		Delta:     lessor.UndeclaredSelfUseDelta,
	}); err != nil {
		return err
	}
	payload, err := json.Marshal(struct {
		NodeID      string    `json:"node_id"`
		OwnerID     string    `json:"owner_id"`
		BatchID     string    `json:"batch_id"`
		WindowStart time.Time `json:"window_start"`
		WindowEnd   time.Time `json:"window_end"`
		Kind        string    `json:"kind"`
		Delta       string    `json:"delta"`
	}{
		NodeID: nodeRow.ID, OwnerID: ownerID, BatchID: in.BatchID,
		WindowStart: in.WindowStart, WindowEnd: in.WindowEnd,
		Kind: "violation", Delta: lessor.UndeclaredSelfUseDelta,
	})
	if err != nil {
		return err
	}
	digest := sha256.Sum256(payload)
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  "",
		AgentID:   pgtype.Text{},
		Type:      EventUndeclaredSelfUse,
		Payload:   payload,
		CreatedAt: ts(now),
	}); err != nil {
		return err
	}
	return q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      pgtype.Text{},
		UserID:       nullableText(ownerID),
		Action:       EventUndeclaredSelfUse,
		ParamsDigest: digest[:],
		Result:       nullableText("ok"),
		CreatedAt:    ts(now),
	})
}

// UsageBatchWindowNow is a small helper for tests/callers building gateway
// batches with a UTC window.
func UsageBatchWindowNow(now time.Time) (time.Time, time.Time) {
	start := now.UTC()
	return start, start.Add(time.Second)
}

// measuredInt8 maps a gateway measurement sample to the nullable column:
// 0 means "not measured" (B2-07) and is stored as NULL; positive values are
// stored as-is.
func measuredInt8(v int64) pgtype.Int8 {
	if v <= 0 {
		return pgtype.Int8{}
	}
	return pgtype.Int8{Int64: v, Valid: true}
}

// measuredIntText is the string form of measuredInt8 for the numeric ttft_ms
// column (0 -> empty -> NULL).
func measuredIntText(v int64) string {
	if v <= 0 {
		return ""
	}
	return strconv.FormatInt(v, 10)
}

// nullableBool maps an optional streaming flag: nil (an old-style gateway
// batch) stores NULL; present true/false stores the value.
func nullableBool(v *bool) pgtype.Bool {
	if v == nil {
		return pgtype.Bool{}
	}
	return pgtype.Bool{Bool: *v, Valid: true}
}
