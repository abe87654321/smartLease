package approval

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Confirmation statuses stored in confirmations.status.
const (
	ConfirmationPending  = "pending"
	ConfirmationApproved = "approved"
	ConfirmationDenied   = "denied"
	ConfirmationExpired  = "expired"
	ConfirmationConsumed = "consumed"
)

// HumanTokenTTL is the lifetime of a single-use human_token bound to one
// confirmation (DESIGN.md §3.3).
const HumanTokenTTL = 15 * time.Minute

const humanTokenPrefix = "qht_"

var (
	// ErrConfirmationNotFound is returned when a confirmation does not exist.
	ErrConfirmationNotFound = errors.New("confirmation not found")
	// ErrConfirmationNotPending is returned when a confirmation is no longer pending.
	ErrConfirmationNotPending = errors.New("confirmation is not pending")
	// ErrConfirmationExpired is returned when a confirmation deadline has passed.
	ErrConfirmationExpired = errors.New("confirmation expired")
	// ErrConfirmationForbidden is returned when the user/agent does not own the confirmation.
	ErrConfirmationForbidden = errors.New("confirmation forbidden")
	// ErrConfirmationMismatch is returned when a confirmation subject/token binding is invalid.
	ErrConfirmationMismatch = errors.New("confirmation mismatch")
	// ErrHumanTokenInvalid is returned when a human_token is unknown.
	ErrHumanTokenInvalid = errors.New("human token invalid")
	// ErrHumanTokenUsed is returned when a human_token was already consumed.
	ErrHumanTokenUsed = errors.New("human token already used")
	// ErrHumanTokenExpired is returned when a human_token has expired.
	ErrHumanTokenExpired = errors.New("human token expired")
)

// Confirmation is a persisted confirmation row joined with the agent/wallet
// ownership information needed by the server-rendered approval page.
type Confirmation struct {
	ID           string
	AgentID      string
	Kind         string
	Subject      json.RawMessage
	SubjectHash  [32]byte
	Status       string
	Deadline     time.Time
	ApprovedAt   time.Time
	CreatedAt    time.Time
	AgentName    string
	AgentKeyFP   string
	WalletUserID string
}

// ApproveConfirmationParams is passed to Store.ApproveConfirmation atomically.
type ApproveConfirmationParams struct {
	ConfirmationID string
	UserID         string
	TokenHash      []byte
	Now            time.Time
	ExpiresAt      time.Time
}

// ConsumeHumanTokenParams is passed to Store.ConsumeHumanToken atomically.
type ConsumeHumanTokenParams struct {
	ConfirmationID string
	AgentID        string
	TokenHash      []byte
	Now            time.Time
}

// ConfirmationChange is one server-computed policy diff row for display.
type ConfirmationChange struct {
	Field    string
	Current  string
	Proposed string
}

// ConfirmationView is the strict allow-listed view model rendered on
// /confirm/{id}. Unknown subject fields are never copied into it.
type ConfirmationView struct {
	LoggedIn         bool
	CSRF             string
	ConfirmationID   string
	Kind             string
	Status           string
	AgentName        string
	AgentKeyFP       string
	Deadline         string
	CreatedAt        string
	ApprovedAt       string
	Action           string
	Currency         string
	Amount           string
	Region           string
	NodeClass        string
	Model            string
	PeriodDays       string
	MonthToDateAfter string
	ContractHashPfx  string
	PolicyID         string
	CurrentVersion   int
	ProposedVersion  int
	PolicyBodyHash   string
	Changes          []ConfirmationChange
	Pending          bool
	Approved         bool
	Expired          bool
}

// Confirmation returns a confirmation with ownership/agent display metadata.
func (s *Service) Confirmation(ctx context.Context, confirmationID string) (Confirmation, error) {
	if strings.TrimSpace(confirmationID) == "" {
		return Confirmation{}, ErrConfirmationNotFound
	}
	return s.store.GetConfirmation(ctx, confirmationID)
}

// ApproveConfirmation marks a pending confirmation approved and mints a
// single-use human_token bound to it. The plaintext token is returned exactly
// once; only its SHA-256 hash is persisted.
func (s *Service) ApproveConfirmation(ctx context.Context, userID, confirmationID string) (Confirmation, string, error) {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(confirmationID) == "" {
		return Confirmation{}, "", ErrConfirmationNotFound
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Confirmation{}, "", fmt.Errorf("approval: generate human token: %w", err)
	}
	plaintext := humanTokenPrefix + base64.RawURLEncoding.EncodeToString(raw[:])
	hash := sha256.Sum256([]byte(plaintext))
	now := s.cfg.Now().UTC()
	conf, err := s.store.ApproveConfirmation(ctx, ApproveConfirmationParams{
		ConfirmationID: confirmationID,
		UserID:         userID,
		TokenHash:      hash[:],
		Now:            now,
		ExpiresAt:      now.Add(HumanTokenTTL),
	})
	if err != nil {
		return Confirmation{}, "", err
	}
	return conf, plaintext, nil
}

// ConsumeHumanToken redeems a human_token bound to confirmationID for agentID.
// A token bound to another confirmation, already used, or expired is rejected.
func (s *Service) ConsumeHumanToken(ctx context.Context, confirmationID, agentID, humanToken string) (Confirmation, error) {
	if strings.TrimSpace(confirmationID) == "" || strings.TrimSpace(agentID) == "" {
		return Confirmation{}, ErrConfirmationNotFound
	}
	if strings.TrimSpace(humanToken) == "" {
		return Confirmation{}, ErrHumanTokenInvalid
	}
	hash := sha256.Sum256([]byte(humanToken))
	return s.store.ConsumeHumanToken(ctx, ConsumeHumanTokenParams{
		ConfirmationID: confirmationID,
		AgentID:        agentID,
		TokenHash:      hash[:],
		Now:            s.cfg.Now().UTC(),
	})
}

// ConfirmationViewFor builds the strict confirmation page view model using
// only server-built fields. Unknown subject keys are ignored.
func ConfirmationViewFor(conf Confirmation, now time.Time) ConfirmationView {
	v := ConfirmationView{
		ConfirmationID: conf.ID,
		Kind:           conf.Kind,
		Status:         conf.Status,
		AgentName:      conf.AgentName,
		AgentKeyFP:     conf.AgentKeyFP,
		PolicyID:       "",
		Pending:        conf.Status == ConfirmationPending,
		Approved:       conf.Status == ConfirmationApproved || conf.Status == ConfirmationConsumed,
		Expired:        now.After(conf.Deadline) || conf.Status == ConfirmationExpired,
	}
	if !conf.CreatedAt.IsZero() {
		v.CreatedAt = conf.CreatedAt.UTC().Format(time.RFC3339)
	}
	if !conf.Deadline.IsZero() {
		v.Deadline = conf.Deadline.UTC().Format(time.RFC3339)
	}
	if !conf.ApprovedAt.IsZero() {
		v.ApprovedAt = conf.ApprovedAt.UTC().Format(time.RFC3339)
	}
	var subject struct {
		Action             string `json:"action"`
		Currency           string `json:"currency"`
		Amount             string `json:"amount"`
		Region             string `json:"region"`
		NodeClass          string `json:"node_class"`
		Model              string `json:"model"`
		PeriodDays         string `json:"period_days"`
		MonthToDateAfter   string `json:"month_to_date_after"`
		ContractHashPrefix string `json:"contract_hash_prefix"`
		PolicyID           string `json:"policy_id"`
		CurrentVersion     int    `json:"current_version"`
		ProposedVersion    int    `json:"proposed_version"`
		PolicyBodyHash     string `json:"policy_body_hash"`
		Changes            []struct {
			Field    string `json:"field"`
			Current  string `json:"current"`
			Proposed string `json:"proposed"`
		} `json:"changes"`
	}
	if err := json.Unmarshal(conf.Subject, &subject); err == nil {
		v.Action = subject.Action
		v.Currency = subject.Currency
		v.Amount = subject.Amount
		v.Region = subject.Region
		v.NodeClass = subject.NodeClass
		v.Model = subject.Model
		v.PeriodDays = subject.PeriodDays
		v.MonthToDateAfter = subject.MonthToDateAfter
		v.ContractHashPfx = subject.ContractHashPrefix
		v.PolicyID = subject.PolicyID
		v.CurrentVersion = subject.CurrentVersion
		v.ProposedVersion = subject.ProposedVersion
		v.PolicyBodyHash = subject.PolicyBodyHash
		for _, ch := range subject.Changes {
			v.Changes = append(v.Changes, ConfirmationChange{Field: ch.Field, Current: ch.Current, Proposed: ch.Proposed})
		}
	}
	return v
}
