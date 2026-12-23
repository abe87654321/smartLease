package lease

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/db"
)

const (
	// DefaultContractProposalTTL is the default human approval deadline for a
	// platform-side contract change proposal.
	DefaultContractProposalTTL = 72 * time.Hour
	maxContractProposalChanges = 20
	maxContractProposalNote    = 2000
)

var (
	// ErrContractProposalPending is returned when a pending contract proposal
	// already exists for the lease (one pending proposal per lease).
	ErrContractProposalPending = errors.New("contract proposal already pending")
)

// ContractTermChange is one server-built proposed contract term change row.
type ContractTermChange struct {
	Field    string `json:"field"`
	Current  string `json:"current"`
	Proposed string `json:"proposed"`
}

// ContractProposalInput is a platform-side contract change proposal request.
type ContractProposalInput struct {
	LeaseID string
	Changes []ContractTermChange
	// Note is optional platform free text carried in the event/payload as
	// untrusted data (SI-19).
	Note     string
	Deadline time.Time
}

// ContractProposalResult is a generated pending contract proposal.
type ContractProposalResult struct {
	ProposalID     string
	ConfirmationID string
	LeaseID        string
	ContractID     string
	ContractHash   string
	Deadline       time.Time
	Status         string
	Changes        []ContractTermChange
}

// contractProposalBody is the persisted contract_proposals.body document.
type contractProposalBody struct {
	LeaseID      string               `json:"lease_id"`
	ContractID   string               `json:"contract_id"`
	ContractHash string               `json:"contract_hash"`
	Changes      []ContractTermChange `json:"changes"`
	Note         string               `json:"note,omitempty"`
}

func validateContractProposalInput(in ContractProposalInput, now time.Time) ([]ContractTermChange, string, string, time.Time, error) {
	leaseID := strings.TrimSpace(in.LeaseID)
	if leaseID == "" {
		return nil, "", "", time.Time{}, fmt.Errorf("%w: lease_id is required", ErrInvalidInput)
	}
	if len(in.Changes) == 0 || len(in.Changes) > maxContractProposalChanges {
		return nil, "", "", time.Time{}, fmt.Errorf("%w: between 1 and %d changes are required", ErrInvalidInput, maxContractProposalChanges)
	}
	changes := make([]ContractTermChange, 0, len(in.Changes))
	seen := make(map[string]bool, len(in.Changes))
	for _, ch := range in.Changes {
		field := strings.TrimSpace(ch.Field)
		current := strings.TrimSpace(ch.Current)
		proposed := strings.TrimSpace(ch.Proposed)
		if field == "" || proposed == "" || len(field) > 120 || len(current) > 500 || len(proposed) > 500 {
			return nil, "", "", time.Time{}, fmt.Errorf("%w: invalid contract change row", ErrInvalidInput)
		}
		if seen[field] {
			return nil, "", "", time.Time{}, fmt.Errorf("%w: duplicate contract change field %q", ErrInvalidInput, field)
		}
		seen[field] = true
		if hasControlChars(field) || hasControlChars(current) || hasControlChars(proposed) {
			return nil, "", "", time.Time{}, fmt.Errorf("%w: contract change fields must not contain control characters", ErrInvalidInput)
		}
		changes = append(changes, ContractTermChange{Field: field, Current: current, Proposed: proposed})
	}
	note := strings.TrimSpace(in.Note)
	if len(note) > maxContractProposalNote {
		return nil, "", "", time.Time{}, fmt.Errorf("%w: note is too long", ErrInvalidInput)
	}
	if hasControlChars(note) {
		return nil, "", "", time.Time{}, fmt.Errorf("%w: note must not contain control characters", ErrInvalidInput)
	}
	deadline := in.Deadline.UTC()
	if deadline.IsZero() {
		deadline = now.Add(DefaultContractProposalTTL)
	}
	if !deadline.After(now) {
		return nil, "", "", time.Time{}, fmt.Errorf("%w: deadline must be in the future", ErrInvalidInput)
	}
	return changes, leaseID, note, deadline, nil
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 && s[i] != '\n' && s[i] != '\t' && s[i] != '\r' {
			return true
		}
	}
	return false
}

// ProposeContractChange generates a platform-side contract change proposal for
// a live lease (DESIGN §5.4 condition 5, §6.3 contract.proposed): it locks the
// lease, verifies the stored contract (same hash/wallet/region checks as
// renewal), ensures no proposal is already pending, inserts the pending
// contract_proposals row together with its contract_change confirmation (same
// id, approved by a human via /confirm/{id}), emits the wallet-scoped
// contract.proposed event with "untrusted": true (SI-19), and writes the audit
// row. Human approval marks the proposal approved (db.ApproveConfirmation);
// expiry marks it expired (db.ExpireDueConfirmations).
func (s *Service) ProposeContractChange(ctx context.Context, in ContractProposalInput) (ContractProposalResult, error) {
	now := s.now().UTC()
	changes, leaseID, note, deadline, err := validateContractProposalInput(in, now)
	if err != nil {
		return ContractProposalResult{}, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return ContractProposalResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	pre, err := q.GetLeaseByID(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ContractProposalResult{}, ErrLeaseNotFound
		}
		return ContractProposalResult{}, err
	}
	// Same lock order as Sign/cancel/billing: wallet -> lease -> contract.
	walletRow, err := q.GetWalletByIDForUpdate(ctx, pre.WalletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ContractProposalResult{}, ErrLeaseNotFound
		}
		return ContractProposalResult{}, err
	}
	leaseRow, err := q.GetLeaseByIDForUpdate(ctx, leaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ContractProposalResult{}, ErrLeaseNotFound
		}
		return ContractProposalResult{}, err
	}
	if leaseRow.WalletID != walletRow.ID {
		return ContractProposalResult{}, ErrInvalidInput
	}
	if leaseRow.RegionID != walletRow.RegionID {
		return ContractProposalResult{}, fmt.Errorf("%w: lease and wallet regions differ", ErrInvalidInput)
	}
	if leaseRow.State != StateActive && leaseRow.State != StateExpiring {
		return ContractProposalResult{}, ErrInvalidStateTransition
	}
	c, contractHash, err := loadVerifiedContractForLease(ctx, tx, leaseRow, walletRow)
	if err != nil {
		return ContractProposalResult{}, err
	}
	pending, err := q.HasPendingContractProposal(ctx, leaseRow.ID)
	if err != nil {
		return ContractProposalResult{}, err
	}
	if pending {
		return ContractProposalResult{}, ErrContractProposalPending
	}
	proposalID, err := newID("cp", now)
	if err != nil {
		return ContractProposalResult{}, err
	}
	contractHashStr := "sha256:" + hex.EncodeToString(contractHash[:])
	body := contractProposalBody{
		LeaseID: leaseRow.ID, ContractID: c.ContractID, ContractHash: contractHashStr,
		Changes: changes, Note: note,
	}
	bodyRaw, err := json.Marshal(body)
	if err != nil {
		return ContractProposalResult{}, err
	}
	// The confirmation subject contains only the server-built approval view
	// (no free-text note); its canonical hash is stored alongside.
	subject := struct {
		Action             string               `json:"action"`
		Currency           string               `json:"currency"`
		ContractHashPrefix string               `json:"contract_hash_prefix"`
		Changes            []ContractTermChange `json:"changes"`
	}{
		Action:             "contract_change",
		Currency:           walletRow.Currency,
		ContractHashPrefix: contractHashPrefix(contractHashStr),
		Changes:            changes,
	}
	subjectRaw, err := json.Marshal(subject)
	if err != nil {
		return ContractProposalResult{}, err
	}
	canonical, err := canonjson.Canonicalize(subjectRaw)
	if err != nil {
		return ContractProposalResult{}, err
	}
	subjectHash := sha256.Sum256(canonical)
	if err := q.InsertContractChangeConfirmation(ctx, db.InsertContractChangeConfirmationParams{
		ID: proposalID, AgentID: leaseRow.AgentID, Subject: string(canonical),
		SubjectHash: subjectHash[:], Deadline: ts(deadline), CreatedAt: ts(now),
	}); err != nil {
		return ContractProposalResult{}, err
	}
	if err := q.InsertContractProposal(ctx, db.InsertContractProposalParams{
		ID: proposalID, LeaseID: leaseRow.ID, Body: string(bodyRaw),
		Deadline: ts(deadline), CreatedAt: ts(now),
	}); err != nil {
		return ContractProposalResult{}, err
	}
	eventPayload, err := json.Marshal(struct {
		ProposalID     string               `json:"proposal_id"`
		ConfirmationID string               `json:"confirmation_id"`
		LeaseID        string               `json:"lease_id"`
		ContractID     string               `json:"contract_id"`
		ContractHash   string               `json:"contract_hash"`
		Deadline       time.Time            `json:"deadline"`
		Changes        []ContractTermChange `json:"changes"`
		Note           string               `json:"note,omitempty"`
		Untrusted      bool                 `json:"untrusted"`
	}{
		ProposalID: proposalID, ConfirmationID: proposalID, LeaseID: leaseRow.ID,
		ContractID: c.ContractID, ContractHash: contractHashStr, Deadline: deadline,
		Changes: changes, Note: note, Untrusted: true,
	})
	if err != nil {
		return ContractProposalResult{}, err
	}
	if err := q.InsertEvent(ctx, db.InsertEventParams{
		WalletID: walletRow.ID, AgentID: nullableText(leaseRow.AgentID),
		Type: "contract.proposed", Payload: eventPayload, CreatedAt: ts(now),
	}); err != nil {
		return ContractProposalResult{}, err
	}
	if err := q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID: nullableText(leaseRow.AgentID), UserID: pgtype.Text{},
		Action: "contract.proposed", ParamsDigest: subjectHash[:],
		Result: nullableText(proposalID), CreatedAt: ts(now),
	}); err != nil {
		return ContractProposalResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ContractProposalResult{}, err
	}
	return ContractProposalResult{
		ProposalID: proposalID, ConfirmationID: proposalID, LeaseID: leaseRow.ID,
		ContractID: c.ContractID, ContractHash: contractHashStr, Deadline: deadline,
		Status: "pending", Changes: append([]ContractTermChange(nil), changes...),
	}, nil
}
