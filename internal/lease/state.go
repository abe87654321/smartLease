package lease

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
)

// Lease states from DESIGN.md §4.2.
const (
	StateDraft        = "draft"
	StateSigned       = "signed"
	StateProvisioning = "provisioning"
	StateActive       = "active"
	StateExpiring     = "expiring"
	StateSuspended    = "suspended"
	StateTerminating  = "terminating"
	StateTerminated   = "terminated"
	StateFailed       = "failed"
)

// Transition triggers from DESIGN.md §4.2 and §5.4.
const (
	TriggerSign                 = "sign"
	TriggerDraftExpired         = "draft_expired"
	TriggerSchedulingOK         = "scheduling_ok"
	TriggerSchedulingFail       = "scheduling_fail"
	TriggerHealthcheckPass      = "healthcheck_pass"
	TriggerWeightsPullFail      = "weights_pull_fail"
	TriggerRenewalAllowed       = "renewal_allowed"
	TriggerRenewalNeedsApproval = "renewal_needs_approval"
	TriggerRenewalOffOrDenied   = "renewal_off_or_denied"
	TriggerRenewalApproved      = "renewal_approved"
	TriggerGraceExpired         = "grace_expired"
	TriggerLesseeCancel         = "lessee_cancel"
	TriggerTerminated           = "terminated"
	TriggerMigrationOffered     = "migration_offered"
	// v1.2 C-1 (DESIGN.md §4.2): lessee suspension at the retention rate.
	TriggerSuspend        = "suspend"
	TriggerResume         = "resume"
	TriggerSuspendExpired = "suspend_expired"
)

// State is a lease state machine state.
type State string

// Valid reports whether s is a known lease state.
func (s State) Valid() bool {
	switch s {
	case StateDraft, StateSigned, StateProvisioning, StateActive, StateExpiring, StateSuspended, StateTerminating, StateTerminated, StateFailed:
		return true
	default:
		return false
	}
}

// IsTerminal reports whether no further transitions are allowed from s.
func (s State) IsTerminal() bool {
	return s == StateTerminated || s == StateFailed
}

// Trigger is a state-machine transition trigger.
type Trigger string

// Valid reports whether t is a known transition trigger.
func (t Trigger) Valid() bool {
	switch t {
	case TriggerSign, TriggerDraftExpired, TriggerSchedulingOK, TriggerSchedulingFail,
		TriggerHealthcheckPass, TriggerWeightsPullFail, TriggerRenewalAllowed,
		TriggerRenewalNeedsApproval, TriggerRenewalOffOrDenied, TriggerRenewalApproved,
		TriggerGraceExpired, TriggerLesseeCancel, TriggerTerminated, TriggerMigrationOffered,
		TriggerSuspend, TriggerResume, TriggerSuspendExpired:
		return true
	default:
		return false
	}
}

// Transition is one allowed state-machine edge from DESIGN.md §4.2.
type Transition struct {
	From    State   `json:"from"`
	To      State   `json:"to"`
	Trigger Trigger `json:"trigger"`
	Event   string  `json:"event"`
}

// transitions is the complete state machine table. From+Trigger is unique so a
// trigger determines the next state unambiguously.
var transitions = []Transition{
	{From: StateDraft, To: StateSigned, Trigger: TriggerSign, Event: "lease.signed"},
	{From: StateDraft, To: StateFailed, Trigger: TriggerDraftExpired, Event: "lease.failed"},
	{From: StateSigned, To: StateProvisioning, Trigger: TriggerSchedulingOK, Event: "lease.provisioning"},
	{From: StateSigned, To: StateFailed, Trigger: TriggerSchedulingFail, Event: "lease.failed"},
	{From: StateProvisioning, To: StateActive, Trigger: TriggerHealthcheckPass, Event: "lease.ready"},
	{From: StateProvisioning, To: StateFailed, Trigger: TriggerWeightsPullFail, Event: "lease.failed"},
	{From: StateActive, To: StateActive, Trigger: TriggerRenewalAllowed, Event: "lease.renewed"},
	{From: StateActive, To: StateActive, Trigger: TriggerMigrationOffered, Event: "lease.migration_offered"},
	{From: StateActive, To: StateExpiring, Trigger: TriggerRenewalNeedsApproval, Event: "lease.expiring"},
	{From: StateActive, To: StateExpiring, Trigger: TriggerRenewalOffOrDenied, Event: "lease.expiring"},
	{From: StateExpiring, To: StateActive, Trigger: TriggerRenewalApproved, Event: "lease.renewed"},
	{From: StateExpiring, To: StateTerminated, Trigger: TriggerGraceExpired, Event: "lease.terminated"},
	{From: StateActive, To: StateTerminating, Trigger: TriggerLesseeCancel, Event: "lease.terminating"},
	{From: StateTerminating, To: StateTerminated, Trigger: TriggerTerminated, Event: "lease.terminated"},
	// v1.2 C-1 (DESIGN.md §4.2): suspended lifecycle. A suspended lease keeps
	// its hold and bills the retention rate; it can resume, be cancelled or
	// expire out of its suspension window.
	{From: StateActive, To: StateSuspended, Trigger: TriggerSuspend, Event: "lease.suspended"},
	{From: StateSuspended, To: StateActive, Trigger: TriggerResume, Event: "lease.resumed"},
	{From: StateSuspended, To: StateTerminating, Trigger: TriggerLesseeCancel, Event: "lease.terminating"},
	{From: StateSuspended, To: StateTerminated, Trigger: TriggerSuspendExpired, Event: "lease.terminated"},
}

// Transitions returns a copy of the allowed state-machine table.
func Transitions() []Transition {
	return append([]Transition(nil), transitions...)
}

// TransitionFor resolves the unique transition for from+trigger.
func TransitionFor(from State, trigger Trigger) (Transition, error) {
	if !from.Valid() {
		return Transition{}, fmt.Errorf("%w: unknown state %q", ErrInvalidStateTransition, from)
	}
	if !trigger.Valid() {
		return Transition{}, fmt.Errorf("%w: unknown trigger %q", ErrInvalidStateTransition, trigger)
	}
	for _, tr := range transitions {
		if tr.From == from && tr.Trigger == trigger {
			return tr, nil
		}
	}
	return Transition{}, fmt.Errorf("%w: state %s cannot handle trigger %s", ErrInvalidStateTransition, from, trigger)
}

// ValidateTransition rejects any from->to edge/trigger combination not in the
// state-machine table (including transitions from terminal states).
func ValidateTransition(from, to State, trigger Trigger) error {
	if !from.Valid() || !to.Valid() || !trigger.Valid() {
		return fmt.Errorf("%w: invalid transition %s -> %s via %s", ErrInvalidStateTransition, from, to, trigger)
	}
	for _, tr := range transitions {
		if tr.From == from && tr.To == to && tr.Trigger == trigger {
			return nil
		}
	}
	return fmt.Errorf("%w: %s -> %s via %s is not allowed", ErrInvalidStateTransition, from, to, trigger)
}

const maxRemediationOptions = 8

// allowedFailureReasons is the server-owned allow-list for failed transition
// reasons. Free-form or third-party text must never enter the ledger/events.
var allowedFailureReasons = map[string]struct{}{
	"DRAFT_EXPIRED":        {},
	"SCHEDULING_FAILED":    {},
	"WEIGHTS_PULL_FAILED":  {},
	"HEALTHCHECK_FAILED":   {},
	"NODE_UNAVAILABLE":     {},
	"PROVISIONING_TIMEOUT": {},
}

// allowedRemediations is the server-owned allow-list for failed transition
// remediation strings.
var allowedRemediations = map[string]struct{}{
	"create a new lease":      {},
	"retry the request":       {},
	"try another node class":  {},
	"reduce the lease period": {},
	"top up the wallet":       {},
	"contact support":         {},
}

// validateFailureDetails ensures failure reason/remediation are bounded
// server-owned allow-listed values and only appear on transitions to failed.
func validateFailureDetails(tr Transition, reason string, remediation []string) error {
	if tr.To != StateFailed {
		if reason != "" || len(remediation) > 0 {
			return fmt.Errorf("%w: failure details are only allowed for transitions to failed", ErrInvalidInput)
		}
		return nil
	}
	if reason == "" {
		return fmt.Errorf("%w: failed transition requires a reason code", ErrInvalidInput)
	}
	if _, ok := allowedFailureReasons[reason]; !ok {
		return fmt.Errorf("%w: unknown failure reason %q", ErrInvalidInput, reason)
	}
	if len(remediation) == 0 {
		return fmt.Errorf("%w: failed transition requires remediation", ErrInvalidInput)
	}
	if len(remediation) > maxRemediationOptions {
		return fmt.Errorf("%w: too many remediation options (max %d)", ErrInvalidInput, maxRemediationOptions)
	}
	seen := make(map[string]bool, len(remediation))
	for _, option := range remediation {
		if _, ok := allowedRemediations[option]; !ok {
			return fmt.Errorf("%w: unknown remediation %q", ErrInvalidInput, option)
		}
		if seen[option] {
			return fmt.Errorf("%w: duplicate remediation %q", ErrInvalidInput, option)
		}
		seen[option] = true
	}
	return nil
}

// TransitionInput describes one optimistic state transition.
type TransitionInput struct {
	LeaseID         string
	ExpectedVersion int
	Trigger         Trigger
	// Reason and Remediation are server-supplied failure details for failed
	// transitions; they are recorded in the ledger/event payload.
	Reason      string
	Remediation []string
}

// TransitionResult reports the committed state change and its ledger anchor.
type TransitionResult struct {
	LeaseID   string
	From      State
	To        State
	Version   int
	EventType string
	LedgerSeq int64
	// SuspendedAt and SuspendReleaseAt are set by Suspend so the API can
	// report the committed suspension window without a second read of the
	// lease row (state and window are written in one transaction; a
	// post-commit re-fetch could race a concurrent resume). Nil otherwise.
	SuspendedAt      *time.Time
	SuspendReleaseAt *time.Time
}

// Transition applies one state-machine transition to lease in a transaction
// with optimistic concurrency: the lease row is locked FOR UPDATE, its current
// version must equal ExpectedVersion, and the UPDATE also guards on state and
// version. The state change, ledger entry and event are committed atomically.
func (s *Service) Transition(ctx context.Context, in TransitionInput) (TransitionResult, error) {
	if strings.TrimSpace(in.LeaseID) == "" {
		return TransitionResult{}, fmt.Errorf("%w: lease_id is required", ErrInvalidInput)
	}
	if strings.TrimSpace(string(in.Trigger)) == "" {
		return TransitionResult{}, fmt.Errorf("%w: trigger is required", ErrInvalidInput)
	}
	if in.ExpectedVersion < 0 {
		return TransitionResult{}, fmt.Errorf("%w: expected_version must not be negative", ErrInvalidInput)
	}
	if !in.Trigger.Valid() {
		return TransitionResult{}, fmt.Errorf("%w: unknown trigger %q", ErrInvalidStateTransition, in.Trigger)
	}
	reason := strings.TrimSpace(in.Reason)
	remediation := make([]string, 0, len(in.Remediation))
	for _, option := range in.Remediation {
		remediation = append(remediation, strings.TrimSpace(option))
	}
	now := s.now().UTC()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return TransitionResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return TransitionResult{}, ErrLeaseNotFound
		}
		return TransitionResult{}, err
	}
	if int(leaseRow.Version) != in.ExpectedVersion {
		return TransitionResult{}, fmt.Errorf("%w: expected version %d, current version %d",
			ErrVersionConflict, in.ExpectedVersion, leaseRow.Version)
	}
	res, err := transitionLocked(ctx, tx, leaseRow, in.Trigger, reason, remediation, now)
	if err != nil {
		return TransitionResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return TransitionResult{}, err
	}
	return res, nil
}

// transitionLocked applies one state-machine transition using a lease row that
// the caller already locked FOR UPDATE. It writes the lease state/version,
// ledger entry, outbox event and audit row in the caller's transaction.
func transitionLocked(ctx context.Context, tx pgx.Tx, leaseRow db.Lease, trigger Trigger, reason string, remediation []string, now time.Time) (TransitionResult, error) {
	// draft->signed must go through Service.Sign (lessee signature, hold
	// reservation, lessor signature, ledger) rather than this generic path.
	if trigger == TriggerSign {
		return TransitionResult{}, fmt.Errorf("%w: draft->signed must use Service.Sign", ErrInvalidStateTransition)
	}
	from := State(leaseRow.State)
	tr, err := TransitionFor(from, trigger)
	if err != nil {
		return TransitionResult{}, err
	}
	if err := validateFailureDetails(tr, reason, remediation); err != nil {
		return TransitionResult{}, err
	}
	q := db.New(tx)
	rows, err := q.TransitionLeaseState(ctx, db.TransitionLeaseStateParams{
		ID:      leaseRow.ID,
		State:   string(tr.To),
		State_2: leaseRow.State,
		Version: leaseRow.Version,
	})
	if err != nil {
		return TransitionResult{}, err
	}
	if rows != 1 {
		return TransitionResult{}, fmt.Errorf("%w: lease %s changed concurrently", ErrVersionConflict, leaseRow.ID)
	}
	nextVersion := int(leaseRow.Version) + 1
	payload, err := json.Marshal(struct {
		LeaseID     string   `json:"lease_id"`
		From        State    `json:"from"`
		To          State    `json:"to"`
		Trigger     Trigger  `json:"trigger"`
		Version     int      `json:"version"`
		Reason      string   `json:"reason,omitempty"`
		Remediation []string `json:"remediation,omitempty"`
	}{
		LeaseID:     leaseRow.ID,
		From:        from,
		To:          tr.To,
		Trigger:     tr.Trigger,
		Version:     nextVersion,
		Reason:      reason,
		Remediation: append([]string(nil), remediation...),
	})
	if err != nil {
		return TransitionResult{}, err
	}
	entry, err := ledger.Append(ctx, tx, ledger.AppendInput{
		RegionID:  leaseRow.RegionID,
		Kind:      tr.Event,
		RefID:     leaseRow.ID,
		Body:      payload,
		CreatedAt: now,
	})
	if err != nil {
		return TransitionResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  leaseRow.WalletID,
		AgentID:   nullableText(leaseRow.AgentID),
		Type:      tr.Event,
		Payload:   payload,
		CreatedAt: ts(now),
	}); err != nil {
		return TransitionResult{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(leaseRow.AgentID),
		UserID:       nullableText(""),
		Action:       tr.Event,
		ParamsDigest: entry.Hash[:],
		Result:       nullableText(string(tr.To)),
		LedgerSeq:    pgtype.Int8{Int64: entry.Seq, Valid: true},
		CreatedAt:    ts(now),
	}); err != nil {
		return TransitionResult{}, err
	}
	return TransitionResult{
		LeaseID:   leaseRow.ID,
		From:      from,
		To:        tr.To,
		Version:   nextVersion,
		EventType: tr.Event,
		LedgerSeq: entry.Seq,
	}, nil
}
