package lease

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/money"
)

// ListInput identifies the agent/wallet scope for lease listing.
type ListInput struct {
	AgentID  string
	WalletID string
}

// LeaseInput identifies a lease for agent-scoped reads.
type LeaseInput struct {
	LeaseID  string
	AgentID  string
	WalletID string
}

// Summary is the list view of a lease (no contract body).
type Summary struct {
	LeaseID      string
	State        string
	Region       string
	NodeID       string
	ContractID   string
	ContractHash string
	NodeClass    string
	Model        string
	RecipeID     string
	PeriodStart  time.Time
	PeriodEnd    time.Time
	PeriodDays   int
	// PeriodHours is the B3-05 short-slot length in whole hours (0 = day-based).
	PeriodHours    int
	Version        int
	SLAStatus      string
	UsageThrottled bool
	CreatedAt      time.Time
	// v1.2 C-1: suspension window (both zero when not suspended).
	SuspendedAt      time.Time
	SuspendReleaseAt time.Time
}

// Detail is the full agent-scoped lease read including the signed contract.
type Detail struct {
	LeaseID      string
	State        string
	Region       string
	AgentID      string
	WalletID     string
	NodeID       string
	ContractID   string
	ContractHash string
	NodeClass    string
	Model        string
	RecipeID     string
	PeriodStart  time.Time
	PeriodEnd    time.Time
	PeriodDays   int
	// PeriodHours is the B3-05 short-slot length in whole hours (0 = day-based).
	PeriodHours    int
	Version        int
	SLAStatus      string
	UsageThrottled bool
	CreatedAt      time.Time
	Contract       contract.Contract
	// v1.2 C-1: suspension window (both zero when not suspended).
	SuspendedAt      time.Time
	SuspendReleaseAt time.Time
}

// ContractResult is the contract read response.
type ContractResult struct {
	LeaseID      string
	ContractID   string
	ContractHash string
	Contract     contract.Contract
}

// CancelInput requests cancellation of a lease owned by the agent/wallet.
type CancelInput struct {
	LeaseID  string
	AgentID  string
	WalletID string
}

// CancelResult reports the terminated lease and cancel settlement amounts.
type CancelResult struct {
	LeaseID   string
	State     State
	Captured  money.Amount
	Released  money.Amount
	LedgerSeq int64
	Version   int
}

// DeployInput identifies a lease for deploy status/trigger calls.
type DeployInput struct {
	LeaseID  string
	AgentID  string
	WalletID string
}

// DeployStage is one server-recorded deploy stage event.
type DeployStage struct {
	Stage string
	At    time.Time
}

// DeployStatus is the deploy view of a lease and its recorded stages.
type DeployStatus struct {
	LeaseID    string
	LeaseState string
	Status     string
	NodeID     string
	Stages     []DeployStage
}

func contractHashString(hash [32]byte) string {
	return "sha256:" + hex.EncodeToString(hash[:])
}

// periodHoursFrom decodes the nullable leases.period_hours column (B3-05
// short slot; NULL = day-based lease → 0).
func periodHoursFrom(p pgtype.Int4) int32 {
	if !p.Valid {
		return 0
	}
	return p.Int32
}

func decodeContractSummary(body []byte) (nodeClass, model, recipeID string) {
	if len(body) == 0 {
		return "", "", ""
	}
	var c contract.Contract
	if err := json.Unmarshal(body, &c); err != nil {
		return "", "", ""
	}
	return c.Parties.Lessor.NodeClass, c.Workload.Model, c.Workload.RecipeID
}

// List returns the leases owned by the agent/wallet, newest first.
func (s *Service) List(ctx context.Context, in ListInput) ([]Summary, error) {
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	if in.AgentID == "" || in.WalletID == "" {
		return nil, fmt.Errorf("%w: agent_id and wallet_id are required", ErrInvalidInput)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := db.New(tx).ListLeasesByAgent(ctx, db.ListLeasesByAgentParams{
		AgentID: in.AgentID, WalletID: in.WalletID,
	})
	if err != nil {
		return nil, fmt.Errorf("lease: list leases: %w", err)
	}
	out := make([]Summary, 0, len(rows))
	for _, row := range rows {
		nodeClass, model, recipeID := decodeContractSummary(row.ContractBody)
		hash := ""
		if len(row.ContractBody) > 0 {
			var c contract.Contract
			if err := json.Unmarshal(row.ContractBody, &c); err == nil {
				c.Signatures = nil
				if h, herr := contract.Hash(c); herr == nil {
					hash = contractHashString(h)
				}
			}
		}
		out = append(out, Summary{
			LeaseID:          row.ID,
			State:            row.State,
			Region:           row.RegionID,
			NodeID:           row.NodeID.String,
			ContractID:       row.ContractID.String,
			ContractHash:     hash,
			NodeClass:        nodeClass,
			Model:            model,
			RecipeID:         recipeID,
			PeriodStart:      timeFrom(row.PeriodStart),
			PeriodEnd:        timeFrom(row.PeriodEnd),
			PeriodDays:       int(row.PeriodDays),
			PeriodHours:      int(periodHoursFrom(row.PeriodHours)),
			Version:          int(row.Version),
			SLAStatus:        row.SlaStatus,
			UsageThrottled:   row.UsageThrottled,
			CreatedAt:        timeFrom(row.CreatedAt),
			SuspendedAt:      timeFrom(row.SuspendedAt),
			SuspendReleaseAt: timeFrom(row.SuspendReleaseAt),
		})
	}
	return out, nil
}

func (s *Service) loadOwnedLeaseTx(ctx context.Context, q *db.Queries, in LeaseInput) (db.Lease, error) {
	if strings.TrimSpace(in.LeaseID) == "" || strings.TrimSpace(in.AgentID) == "" || strings.TrimSpace(in.WalletID) == "" {
		return db.Lease{}, fmt.Errorf("%w: lease_id, agent_id and wallet_id are required", ErrInvalidInput)
	}
	row, err := q.GetLeaseByID(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return db.Lease{}, ErrLeaseNotFound
		}
		return db.Lease{}, err
	}
	if row.AgentID != in.AgentID || row.WalletID != in.WalletID {
		return db.Lease{}, ErrLeaseNotFound
	}
	return row, nil
}

func loadVerifiedContractRead(ctx context.Context, q *db.Queries, leaseRow db.Lease) (contract.Contract, string, error) {
	if !leaseRow.ContractID.Valid || strings.TrimSpace(leaseRow.ContractID.String) == "" {
		return contract.Contract{}, "", ErrContractNotFound
	}
	row, err := q.GetContractByLeaseID(ctx, nullableText(leaseRow.ID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return contract.Contract{}, "", ErrContractNotFound
		}
		return contract.Contract{}, "", err
	}
	if row.ID != leaseRow.ContractID.String {
		return contract.Contract{}, "", ErrContractNotFound
	}
	var c contract.Contract
	if err := json.Unmarshal(row.Body, &c); err != nil {
		return contract.Contract{}, "", fmt.Errorf("%w: decode body: %v", ErrContractInvalid, err)
	}
	c.Signatures = nil
	if err := c.Validate(); err != nil {
		return contract.Contract{}, "", fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if c.ContractID != row.ID {
		return contract.Contract{}, "", fmt.Errorf("%w: contract_id mismatch", ErrContractInvalid)
	}
	recomputed, err := contract.Hash(c)
	if err != nil {
		return contract.Contract{}, "", fmt.Errorf("%w: %v", ErrContractInvalid, err)
	}
	if len(row.BodyHash) != 32 || subtle.ConstantTimeCompare(recomputed[:], row.BodyHash) != 1 {
		return contract.Contract{}, "", fmt.Errorf("%w: body_hash mismatch", ErrContractInvalid)
	}
	if row.LedgerSeq.Valid || len(row.LesseeSig) > 0 || len(row.LessorSig) > 0 {
		if !row.LedgerSeq.Valid || len(row.LesseeSig) == 0 || len(row.LessorSig) == 0 {
			return contract.Contract{}, "", fmt.Errorf("%w: incomplete signatures", ErrContractInvalid)
		}
		entry, err := q.GetLedgerEntryBySeq(ctx, db.GetLedgerEntryBySeqParams{
			RegionID: leaseRow.RegionID, Seq: row.LedgerSeq.Int64,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return contract.Contract{}, "", fmt.Errorf("%w: ledger entry missing", ErrContractInvalid)
			}
			return contract.Contract{}, "", err
		}
		ts := entry.CreatedAt.Time.UTC().Format(time.RFC3339)
		c.Signatures = &contract.Signatures{
			LesseeAgent: contract.Signature{
				Alg: "ed25519",
				Sig: base64.RawURLEncoding.EncodeToString(row.LesseeSig),
				Ts:  ts,
			},
			Lessor: contract.Signature{
				Alg: "ed25519",
				Sig: base64.RawURLEncoding.EncodeToString(row.LessorSig),
				Ts:  ts,
			},
			Ledger: &contract.LedgerSignature{
				Hash: contractHashString(sha256Array(entry.Hash)),
				Seq:  entry.Seq,
			},
		}
	}
	return c, contractHashString(recomputed), nil
}

func sha256Array(b []byte) [32]byte {
	var out [32]byte
	copy(out[:], b)
	return out
}

// Get returns one agent-scoped lease with its signed contract.
func (s *Service) Get(ctx context.Context, in LeaseInput) (Detail, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Detail{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	row, err := s.loadOwnedLeaseTx(ctx, q, in)
	if err != nil {
		return Detail{}, err
	}
	c, hash, err := loadVerifiedContractRead(ctx, q, row)
	if err != nil {
		return Detail{}, err
	}
	return Detail{
		LeaseID:          row.ID,
		State:            row.State,
		Region:           row.RegionID,
		AgentID:          row.AgentID,
		WalletID:         row.WalletID,
		NodeID:           row.NodeID.String,
		ContractID:       row.ContractID.String,
		ContractHash:     hash,
		NodeClass:        c.Parties.Lessor.NodeClass,
		Model:            c.Workload.Model,
		RecipeID:         c.Workload.RecipeID,
		PeriodStart:      timeFrom(row.PeriodStart),
		PeriodEnd:        timeFrom(row.PeriodEnd),
		PeriodDays:       int(row.PeriodDays),
		PeriodHours:      int(periodHoursFrom(row.PeriodHours)),
		Version:          int(row.Version),
		SLAStatus:        row.SlaStatus,
		UsageThrottled:   row.UsageThrottled,
		CreatedAt:        timeFrom(row.CreatedAt),
		Contract:         c,
		SuspendedAt:      timeFrom(row.SuspendedAt),
		SuspendReleaseAt: timeFrom(row.SuspendReleaseAt),
	}, nil
}

// GetContract returns the verified contract body with reconstructed signatures
// and ledger anchor.
func (s *Service) GetContract(ctx context.Context, in LeaseInput) (ContractResult, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return ContractResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	row, err := s.loadOwnedLeaseTx(ctx, q, in)
	if err != nil {
		return ContractResult{}, err
	}
	c, hash, err := loadVerifiedContractRead(ctx, q, row)
	if err != nil {
		return ContractResult{}, err
	}
	return ContractResult{
		LeaseID:      row.ID,
		ContractID:   c.ContractID,
		ContractHash: hash,
		Contract:     c,
	}, nil
}

// RequestRenewal evaluates renewal for an active lease immediately. It
// returns Action "not_due" before the contract's renewal notice window.
func (s *Service) RequestRenewal(ctx context.Context, leaseID, agentID string) (RenewalResult, error) {
	leaseID = strings.TrimSpace(leaseID)
	agentID = strings.TrimSpace(agentID)
	if leaseID == "" || agentID == "" {
		return RenewalResult{}, fmt.Errorf("%w: lease_id and agent_id are required", ErrInvalidInput)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return RenewalResult{}, err
	}
	q := db.New(tx)
	row, err := q.GetLeaseByID(ctx, leaseID)
	var currency string
	if err == nil {
		wallet, werr := q.GetWalletByID(ctx, row.WalletID)
		if werr != nil {
			err = werr
		} else {
			currency = wallet.Currency
		}
	}
	_ = tx.Rollback(ctx)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RenewalResult{}, ErrLeaseNotFound
		}
		return RenewalResult{}, err
	}
	if row.AgentID != agentID {
		return RenewalResult{}, ErrLeaseNotFound
	}
	res, err := s.evaluateRenewalLease(ctx, leaseID, s.now().UTC())
	if err != nil {
		return RenewalResult{}, err
	}
	if res.Action == "" {
		zero, zerr := money.Parse("0", currency)
		if zerr != nil {
			return RenewalResult{}, zerr
		}
		return RenewalResult{
			LeaseID:     leaseID,
			Action:      "not_due",
			Hold:        zero,
			PeriodStart: timeFrom(row.PeriodStart),
			PeriodEnd:   timeFrom(row.PeriodEnd),
		}, nil
	}
	return res, nil
}

// RequestMigration accepts a pending same-region migration offer when one
// exists (placing the lease on the offered target node) or records a
// lessee-requested migration offer for an active lease as before.
//
// Lock order: when a pending offer exists the node rows are locked (sorted id
// order) BEFORE the lease row — the same node -> lease order used by the
// outage-offer worker and the other node control paths — so a concurrent
// offer sweep and placement request cannot deadlock. The initial lease and
// offer reads are lock-free; if an offer appears between the read and the
// lease lock, the transaction rolls back and retries through the node-first
// path.
func (s *Service) RequestMigration(ctx context.Context, leaseID, agentID string) (TransitionResult, error) {
	leaseID = strings.TrimSpace(leaseID)
	agentID = strings.TrimSpace(agentID)
	if leaseID == "" || agentID == "" {
		return TransitionResult{}, fmt.Errorf("%w: lease_id and agent_id are required", ErrInvalidInput)
	}
	now := s.now().UTC()
	const maxAttempts = 3
	for attempt := 0; attempt < maxAttempts; attempt++ {
		tx, err := s.db.Begin(ctx)
		if err != nil {
			return TransitionResult{}, err
		}
		q := db.New(tx)
		pre, err := q.GetLeaseByID(ctx, leaseID)
		if err != nil {
			_ = tx.Rollback(ctx)
			if errors.Is(err, pgx.ErrNoRows) {
				return TransitionResult{}, ErrLeaseNotFound
			}
			return TransitionResult{}, err
		}
		if pre.AgentID != agentID {
			_ = tx.Rollback(ctx)
			return TransitionResult{}, ErrLeaseNotFound
		}
		offer, err := q.FindPendingMigrationOfferForLease(ctx, pre.ID)
		if err == nil {
			tr, err := s.acceptPendingMigrationOffer(ctx, tx, q, pre, offer, now)
			if err != nil {
				_ = tx.Rollback(ctx)
				return TransitionResult{}, err
			}
			if err := tx.Commit(ctx); err != nil {
				return TransitionResult{}, err
			}
			return tr, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			_ = tx.Rollback(ctx)
			return TransitionResult{}, err
		}
		// No pending offer: lock the lease only and record the lessee
		// migration offer.
		row, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
		if err != nil {
			_ = tx.Rollback(ctx)
			if errors.Is(err, pgx.ErrNoRows) {
				return TransitionResult{}, ErrLeaseNotFound
			}
			return TransitionResult{}, err
		}
		// An offer may have been committed between the lock-free read and the
		// lease lock. Do not lock nodes while holding the lease: roll back and
		// retry via the node-first offer path.
		if _, err := q.FindPendingMigrationOfferForLease(ctx, leaseID); err == nil {
			_ = tx.Rollback(ctx)
			continue
		} else if !errors.Is(err, pgx.ErrNoRows) {
			_ = tx.Rollback(ctx)
			return TransitionResult{}, err
		}
		if row.State != StateActive {
			_ = tx.Rollback(ctx)
			return TransitionResult{}, ErrInvalidStateTransition
		}
		tr, err := transitionLocked(ctx, tx, row, TriggerMigrationOffered, "", nil, now)
		if err != nil {
			_ = tx.Rollback(ctx)
			return TransitionResult{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return TransitionResult{}, err
		}
		return tr, nil
	}
	return TransitionResult{}, ErrVersionConflict
}

// Cancel settles the open hold with the cancel minimum-billable rule and
// transitions an active (or terminating) lease through active->terminating->
// terminated atomically.
func (s *Service) Cancel(ctx context.Context, in CancelInput) (CancelResult, error) {
	in.LeaseID = strings.TrimSpace(in.LeaseID)
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	if in.LeaseID == "" || in.AgentID == "" || in.WalletID == "" {
		return CancelResult{}, fmt.Errorf("%w: lease_id, agent_id and wallet_id are required", ErrInvalidInput)
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return CancelResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	pre, err := q.GetLeaseByID(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CancelResult{}, ErrLeaseNotFound
		}
		return CancelResult{}, err
	}
	if pre.AgentID != in.AgentID || pre.WalletID != in.WalletID {
		return CancelResult{}, ErrLeaseNotFound
	}
	wallet, err := q.GetWalletByIDForUpdate(ctx, pre.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CancelResult{}, ErrLeaseNotFound
		}
		return CancelResult{}, err
	}
	row, err := q.GetLeaseByIDForUpdate(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CancelResult{}, ErrLeaseNotFound
		}
		return CancelResult{}, err
	}
	if row.AgentID != in.AgentID || row.WalletID != in.WalletID {
		return CancelResult{}, ErrLeaseNotFound
	}
	switch State(row.State) {
	case StateActive, StateSuspended:
		// v1.2 C-1: a suspended lease cancels like an active one
		// (suspended -> terminating -> terminated, hold settled).
		tr, err := transitionLocked(ctx, tx, row, TriggerLesseeCancel, "", nil, now)
		if err != nil {
			return CancelResult{}, err
		}
		row.State = string(tr.To)
		row.Version = int32(tr.Version)
		if tr.From == StateSuspended {
			if err := q.ClearLeaseSuspensionOnCancel(ctx, db.ClearLeaseSuspensionOnCancelParams{
				ID: row.ID, Version: int32(tr.Version),
			}); err != nil {
				return CancelResult{}, err
			}
		}
	case StateTerminating:
	default:
		return CancelResult{}, ErrInvalidStateTransition
	}

	settlement, err := billing.SettleCancelInTx(ctx, tx, s.catalog, row.ID, now, s.ownerShareBPS)
	if err != nil && !errors.Is(err, billing.ErrNoOpenHold) {
		return CancelResult{}, err
	}
	var captured, released money.Amount
	if err == nil {
		captured = settlement.Captured
		released = settlement.Released
	} else {
		zero, zerr := money.Parse("0", wallet.Currency)
		if zerr != nil {
			return CancelResult{}, zerr
		}
		captured, released = zero, zero
	}
	row, err = q.GetLeaseByIDForUpdate(ctx, row.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CancelResult{}, ErrLeaseNotFound
		}
		return CancelResult{}, err
	}
	if row.State != StateTerminating {
		return CancelResult{}, ErrInvalidStateTransition
	}
	tr, err := transitionLocked(ctx, tx, row, TriggerTerminated, "", nil, now)
	if err != nil {
		return CancelResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return CancelResult{}, err
	}
	return CancelResult{
		LeaseID:   row.ID,
		State:     State(tr.To),
		Captured:  captured,
		Released:  released,
		LedgerSeq: tr.LedgerSeq,
		Version:   tr.Version,
	}, nil
}

func deployStatusFromRow(row db.Lease, stages []db.ListDeployStagesForLeaseRow) DeployStatus {
	status := row.State
	switch State(row.State) {
	case StateActive, StateExpiring:
		status = "ready"
	case StateFailed:
		status = "failed"
	case StateTerminated:
		status = "terminated"
	case StateDraft:
		status = "draft"
	case StateTerminating:
		status = "terminating"
	case StateSigned:
		status = "pending"
	case StateProvisioning:
		status = "scheduling"
		if len(stages) > 0 {
			for _, s := range stages {
				if s.Stage != "" {
					status = s.Stage
				}
			}
		}
	}
	out := DeployStatus{
		LeaseID:    row.ID,
		LeaseState: row.State,
		Status:     status,
		NodeID:     row.NodeID.String,
		Stages:     make([]DeployStage, 0, len(stages)),
	}
	for _, s := range stages {
		out.Stages = append(out.Stages, DeployStage{Stage: s.Stage, At: timeFrom(s.CreatedAt)})
	}
	return out
}

// DeployStatus returns the lease state and recorded deploy.stage events.
func (s *Service) DeployStatus(ctx context.Context, in DeployInput) (DeployStatus, error) {
	in.LeaseID = strings.TrimSpace(in.LeaseID)
	if in.LeaseID == "" || strings.TrimSpace(in.AgentID) == "" || strings.TrimSpace(in.WalletID) == "" {
		return DeployStatus{}, fmt.Errorf("%w: lease_id, agent_id and wallet_id are required", ErrInvalidInput)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return DeployStatus{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// The lease and its stages must come from one snapshot: under READ COMMITTED
	// an activation committing between the two reads would report status "ready"
	// with lease_state "provisioning".
	if _, err := tx.Exec(ctx, `SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY`); err != nil {
		return DeployStatus{}, fmt.Errorf("lease: deploy status snapshot: %w", err)
	}
	q := db.New(tx)
	row, err := s.loadOwnedLeaseTx(ctx, q, LeaseInput(in))
	if err != nil {
		return DeployStatus{}, err
	}
	stages, err := q.ListDeployStagesForLease(ctx, row.ID)
	if err != nil {
		return DeployStatus{}, fmt.Errorf("lease: list deploy stages: %w", err)
	}
	return deployStatusFromRow(row, stages), nil
}

// TriggerDeploy verifies a signed lease is eligible for deployment and returns
// its current status. Scheduling itself happens on node heartbeat (A1-11).
func (s *Service) TriggerDeploy(ctx context.Context, in DeployInput) (DeployStatus, error) {
	st, err := s.DeployStatus(ctx, in)
	if err != nil {
		return DeployStatus{}, err
	}
	switch State(st.LeaseState) {
	case StateSigned, StateProvisioning, StateActive, StateExpiring:
		return st, nil
	default:
		return DeployStatus{}, ErrInvalidStateTransition
	}
}
