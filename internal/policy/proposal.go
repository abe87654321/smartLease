package policy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/canonjson"
)

// DefaultProposalTTL is how long a pending policy proposal waits for human
// approval before expiring.
const DefaultProposalTTL = 24 * time.Hour

// Proposal statuses stored in policy_proposals.status.
const (
	ProposalPending  = "pending"
	ProposalApproved = "approved"
	ProposalDenied   = "denied"
	ProposalExpired  = "expired"
)

var (
	// ErrNotFound is returned when no policy exists for an agent.
	ErrNotFound = errors.New("policy: not found")
	// ErrProposalNotFound is returned when a proposal does not exist.
	ErrProposalNotFound = errors.New("policy: proposal not found")
	// ErrProposalNotPending is returned when a proposal is not pending.
	ErrProposalNotPending = errors.New("policy: proposal is not pending")
	// ErrProposalExpired is returned after a proposal's expiry.
	ErrProposalExpired = errors.New("policy: proposal expired")
	// ErrProposalStale is returned when the current policy version changed
	// after the proposal was created.
	ErrProposalStale = errors.New("policy: proposal is stale")
	// ErrAgentNotActive is returned when the agent is not active.
	ErrAgentNotActive = errors.New("policy: agent is not active")
	// ErrVersionConflict is returned when an owner policy edit is based on an
	// old policy version.
	ErrVersionConflict = errors.New("policy: version conflict")
	// ErrHumanApprovalRequired is returned when a human_token is missing.
	ErrHumanApprovalRequired = errors.New("policy: human approval required")
	// ErrHumanTokenInvalid is returned when a human_token is unknown or bound
	// to a different confirmation/proposal.
	ErrHumanTokenInvalid = errors.New("policy: human token invalid")
	// ErrHumanTokenUsed is returned when a human_token was already consumed.
	ErrHumanTokenUsed = errors.New("policy: human token already used")
	// ErrHumanTokenExpired is returned when a human_token has expired.
	ErrHumanTokenExpired = errors.New("policy: human token expired")
	// ErrConfirmationExpired is returned when the confirmation deadline passed.
	ErrConfirmationExpired = errors.New("policy: confirmation expired")
	// ErrConfirmationMismatch is returned when the confirmation does not match
	// the policy proposal.
	ErrConfirmationMismatch = errors.New("policy: confirmation mismatch")
)

// AgentContext is the agent/wallet information needed to propose policies.
type AgentContext struct {
	AgentID     string
	WalletID    string
	UserID      string
	Currency    string
	AgentStatus string
}

// PolicyRecord is a persisted policy version.
type PolicyRecord struct {
	ID         string
	Version    int
	AgentID    string
	Body       []byte
	BodyHash   [32]byte
	ApprovedAt time.Time
}

// CreateProposalParams is passed to Store.CreateProposal atomically.
type CreateProposalParams struct {
	ProposalID            string
	ConfirmationID        string
	AgentID               string
	WalletID              string
	UserID                string
	ExpectedPolicyVersion int
	Body                  []byte
	BodyHash              [32]byte
	Subject               []byte
	SubjectHash           [32]byte
	CreatedAt             time.Time
	ExpiresAt             time.Time
}

// ApproveProposalParams is passed to Store.ApproveProposal atomically.
type ApproveProposalParams struct {
	ProposalID string
	AgentID    string
	TokenHash  []byte
	Now        time.Time
}

// SetPolicyAsOwnerParams is passed to Store.SetPolicyAsOwner atomically.
type SetPolicyAsOwnerParams struct {
	UserID                 string
	AgentID                string
	ExpectedVersion        int
	SpendPerMonthMax       string
	SpendPerLeaseMax       string
	UsagePerLeasePerDayMax string
	MaxConcurrentLeases    int
	RenewalMode            string
	Now                    time.Time
}

// Store is the persistence contract for policy reads, versions and proposals.
type Store interface {
	GetPolicyAgentContext(ctx context.Context, agentID string) (AgentContext, error)
	GetLatestPolicy(ctx context.Context, agentID string) (PolicyRecord, error)
	CreateProposal(ctx context.Context, params CreateProposalParams) error
	ApproveProposal(ctx context.Context, params ApproveProposalParams) (PolicyRecord, error)
	SetPolicyAsOwner(ctx context.Context, params SetPolicyAsOwnerParams) (PolicyRecord, error)
}

// Change is one server-computed policy field difference.
type Change struct {
	Field    string `json:"field"`
	Current  string `json:"current"`
	Proposed string `json:"proposed"`
}

// ProposalSubject is the server-built summary shown on the approval page and
// hashed into confirmations.subject_hash.
type ProposalSubject struct {
	Action           string   `json:"action"`
	ProposalID       string   `json:"proposal_id"`
	AgentID          string   `json:"agent_id"`
	ConfirmationID   string   `json:"confirmation_id"`
	Currency         string   `json:"currency"`
	CurrentVersion   int      `json:"current_version"`
	ProposedVersion  int      `json:"proposed_version"`
	PolicyBodyHash   string   `json:"policy_body_hash"`
	Changes          []Change `json:"changes"`
	VerificationPath string   `json:"verification_path"`
}

// ProposalResult is returned when a proposal is created.
type ProposalResult struct {
	ProposalID     string
	ConfirmationID string
	Policy         Policy
	Body           []byte
	BodyHash       [32]byte
	Changes        []Change
	Subject        []byte
	SubjectHash    [32]byte
	CreatedAt      time.Time
	ExpiresAt      time.Time
}

// Service implements policy reads, proposals and human-approved version
// activation.
type Service struct {
	store Store
	now   func() time.Time
	ttl   time.Duration
}

// NewService builds a policy service.
func NewService(store Store, now func() time.Time) (*Service, error) {
	if store == nil {
		return nil, errors.New("policy: store is required")
	}
	if now == nil {
		now = time.Now
	}
	return &Service{store: store, now: now, ttl: DefaultProposalTTL}, nil
}

// Get returns the current policy for agentID.
func (s *Service) Get(ctx context.Context, agentID string) (Policy, error) {
	if strings.TrimSpace(agentID) == "" {
		return Policy{}, ErrNotFound
	}
	rec, err := s.store.GetLatestPolicy(ctx, agentID)
	if err != nil {
		return Policy{}, err
	}
	return Parse(rec.Body)
}

// ApplyProposal builds the server-normalized next policy version from current
// and proposed. The server always owns agent, version and currency.
func ApplyProposal(current, proposed Policy) (Policy, error) {
	if err := current.Validate(); err != nil {
		return Policy{}, err
	}
	if proposed.Currency != "" && proposed.Currency != current.Currency {
		return Policy{}, fmt.Errorf("%w: currency must be %s, got %s", ErrInvalidPolicy, current.Currency, proposed.Currency)
	}
	next := proposed
	next.Agent = current.Agent
	next.Version = current.Version + 1
	next.Currency = current.Currency
	if err := next.Validate(); err != nil {
		return Policy{}, err
	}
	return next, nil
}

// Diff returns the server-computed differences between current and next.
func Diff(current, next Policy) []Change {
	cur := flattenPolicy(current)
	prop := flattenPolicy(next)
	var changes []Change
	for _, key := range diffFieldOrder {
		if cur[key] != prop[key] {
			changes = append(changes, Change{Field: key, Current: cur[key], Proposed: prop[key]})
		}
	}
	return changes
}

var diffFieldOrder = []string{
	"caps.spend_per_lease_max",
	"caps.spend_per_month_max",
	"caps.usage_per_lease_per_day_max",
	"caps.max_concurrent_leases",
	"renewal.mode",
	"renewal.renew_period_days",
	"renewal.max_cost_per_renewal",
	"renewal.if_last_period_actual_cost_per_day_le",
	"renewal.if_sla_rolling_7d_ge",
	"renewal.stop_after",
	"topup",
	"confirm_required",
	"notify",
}

func flattenPolicy(p Policy) map[string]string {
	topup := ""
	if p.Topup != nil {
		topup = marshalCompact(p.Topup)
	}
	confirmRequired := ""
	if len(p.ConfirmRequired) > 0 {
		confirmRequired = marshalCompact(p.ConfirmRequired)
	}
	notify := ""
	if p.Notify != nil {
		notify = marshalCompact(p.Notify)
	}
	return map[string]string{
		"caps.spend_per_lease_max":                      p.Caps.SpendPerLeaseMax,
		"caps.spend_per_month_max":                      p.Caps.SpendPerMonthMax,
		"caps.usage_per_lease_per_day_max":              p.Caps.UsagePerLeasePerDayMax,
		"caps.max_concurrent_leases":                    strconv.Itoa(p.Caps.MaxConcurrentLeases),
		"renewal.mode":                                  p.Renewal.Mode,
		"renewal.renew_period_days":                     strconv.Itoa(p.Renewal.RenewPeriodDays),
		"renewal.max_cost_per_renewal":                  p.Renewal.MaxCostPerRenewal,
		"renewal.if_last_period_actual_cost_per_day_le": p.Renewal.IfLastPeriodActualCostPerDayLe,
		"renewal.if_sla_rolling_7d_ge":                  p.Renewal.IfSLARolling7dGe,
		"renewal.stop_after":                            p.Renewal.StopAfter,
		"topup":                                         topup,
		"confirm_required":                              confirmRequired,
		"notify":                                        notify,
	}
}

func marshalCompact(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// BuildProposalSubject builds the server-computed confirmation subject and
// its JCS SHA-256 hash for a policy proposal.
func BuildProposalSubject(proposalID, confirmationID string, current, next Policy, bodyHash [32]byte) ([]byte, [32]byte, []Change, error) {
	changes := Diff(current, next)
	subject := ProposalSubject{
		Action:           "policy_change",
		ProposalID:       proposalID,
		AgentID:          next.Agent,
		ConfirmationID:   confirmationID,
		Currency:         next.Currency,
		CurrentVersion:   current.Version,
		ProposedVersion:  next.Version,
		PolicyBodyHash:   "sha256:" + hex.EncodeToString(bodyHash[:]),
		Changes:          changes,
		VerificationPath: "/confirm/" + confirmationID,
	}
	raw, err := json.Marshal(subject)
	if err != nil {
		return nil, [32]byte{}, nil, fmt.Errorf("%w: subject marshal: %v", ErrInvalidPolicy, err)
	}
	canonical, err := canonjson.Canonicalize(raw)
	if err != nil {
		return nil, [32]byte{}, nil, fmt.Errorf("%w: subject canonicalize: %v", ErrInvalidPolicy, err)
	}
	hash := sha256.Sum256(canonical)
	return canonical, hash, changes, nil
}

// Propose validates proposed against the current policy, stores a pending
// proposal + policy_change confirmation + policy.proposed event/audit entry,
// and returns the proposal details.
func (s *Service) Propose(ctx context.Context, agentID string, proposed Policy) (ProposalResult, error) {
	if strings.TrimSpace(agentID) == "" {
		return ProposalResult{}, ErrNotFound
	}
	agent, err := s.store.GetPolicyAgentContext(ctx, agentID)
	if err != nil {
		return ProposalResult{}, err
	}
	if agent.AgentID != agentID {
		return ProposalResult{}, ErrNotFound
	}
	if agent.AgentStatus != "active" {
		return ProposalResult{}, ErrAgentNotActive
	}
	currentRec, err := s.store.GetLatestPolicy(ctx, agentID)
	if err != nil {
		return ProposalResult{}, err
	}
	current, err := Parse(currentRec.Body)
	if err != nil {
		return ProposalResult{}, err
	}
	if proposed.Currency == "" {
		proposed.Currency = agent.Currency
	}
	next, err := ApplyProposal(current, proposed)
	if err != nil {
		return ProposalResult{}, err
	}
	if next.Currency != agent.Currency {
		return ProposalResult{}, fmt.Errorf("%w: policy currency %s does not match wallet currency %s", ErrInvalidPolicy, next.Currency, agent.Currency)
	}
	body, bodyHash, err := CanonicalBody(next)
	if err != nil {
		return ProposalResult{}, err
	}
	proposalID, err := s.newID("pp")
	if err != nil {
		return ProposalResult{}, err
	}
	confirmationID := proposalID
	subject, subjectHash, changes, err := BuildProposalSubject(proposalID, confirmationID, current, next, bodyHash)
	if err != nil {
		return ProposalResult{}, err
	}
	now := s.now().UTC()
	expiresAt := now.Add(s.ttl)
	if err := s.store.CreateProposal(ctx, CreateProposalParams{
		ProposalID:            proposalID,
		ConfirmationID:        confirmationID,
		AgentID:               agentID,
		WalletID:              agent.WalletID,
		UserID:                agent.UserID,
		ExpectedPolicyVersion: current.Version,
		Body:                  body,
		BodyHash:              bodyHash,
		Subject:               subject,
		SubjectHash:           subjectHash,
		CreatedAt:             now,
		ExpiresAt:             expiresAt,
	}); err != nil {
		return ProposalResult{}, err
	}
	return ProposalResult{
		ProposalID:     proposalID,
		ConfirmationID: confirmationID,
		Policy:         next,
		Body:           body,
		BodyHash:       bodyHash,
		Changes:        changes,
		Subject:        subject,
		SubjectHash:    subjectHash,
		CreatedAt:      now,
		ExpiresAt:      expiresAt,
	}, nil
}

// Approve activates a pending proposal only after a human_token bound to its
// confirmation is presented. Agent credentials alone never reach the store.
func (s *Service) Approve(ctx context.Context, proposalID, agentID, humanToken string) (Policy, error) {
	if strings.TrimSpace(proposalID) == "" || strings.TrimSpace(agentID) == "" {
		return Policy{}, ErrProposalNotFound
	}
	if strings.TrimSpace(humanToken) == "" {
		return Policy{}, ErrHumanApprovalRequired
	}
	tokenHash := sha256.Sum256([]byte(humanToken))
	rec, err := s.store.ApproveProposal(ctx, ApproveProposalParams{
		ProposalID: proposalID,
		AgentID:    agentID,
		TokenHash:  tokenHash[:],
		Now:        s.now().UTC(),
	})
	if err != nil {
		return Policy{}, err
	}
	return Parse(rec.Body)
}

// SetPolicyAsOwner stores a direct owner change of the five limit fields. The
// store resolves the agent through the user's wallet and writes the next
// policy version, event and audit row atomically.
func (s *Service) SetPolicyAsOwner(ctx context.Context, params SetPolicyAsOwnerParams) (Policy, error) {
	params.UserID = strings.TrimSpace(params.UserID)
	params.AgentID = strings.TrimSpace(params.AgentID)
	if params.UserID == "" || params.AgentID == "" {
		return Policy{}, ErrNotFound
	}
	if params.Now.IsZero() {
		params.Now = s.now().UTC()
	}
	if params.ExpectedVersion < 0 {
		return Policy{}, ErrVersionConflict
	}
	rec, err := s.store.SetPolicyAsOwner(ctx, params)
	if err != nil {
		return Policy{}, err
	}
	return Parse(rec.Body)
}

func (s *Service) newID(prefix string) (string, error) {
	var raw [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(s.now().UnixMilli()))
	copy(raw[:6], ms[2:])
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("policy: generate id: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	return prefix + "_" + enc, nil
}
