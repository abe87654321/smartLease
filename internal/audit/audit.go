// Package audit implements wallet-scoped reads over the append-only audit_log
// table (DESIGN.md §8.5, §10.1): every agent action with actor, parameter
// digest, result and ledger sequence.
package audit

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	// DefaultLimit is the default page size for audit reads.
	DefaultLimit = 50
	// MaxLimit is the largest allowed page size for audit reads.
	MaxLimit = 100
	// DefaultSince is the default lookback window when since is omitted.
	DefaultSince = 7 * 24 * time.Hour
	maxAgentLen  = 128
)

var (
	// ErrInvalidWallet is returned when a wallet ID is blank.
	ErrInvalidWallet = errors.New("audit: wallet id is required")
	// ErrInvalidSince is returned when since is not RFC 3339 or a relative duration.
	ErrInvalidSince = errors.New("audit: invalid since")
	// ErrInvalidCursor is returned when the after cursor is negative.
	ErrInvalidCursor = errors.New("audit: cursor must be non-negative")
	// ErrInvalidLimit is returned when a page size is out of range.
	ErrInvalidLimit = errors.New("audit: limit out of range")
	// ErrInvalidAgent is returned when the agent filter is malformed.
	ErrInvalidAgent = errors.New("audit: invalid agent filter")
	// ErrInvalidInput is returned for otherwise invalid service inputs.
	ErrInvalidInput = errors.New("audit: invalid input")
)

var (
	relativeSincePattern = regexp.MustCompile(`^([0-9]{1,4})([mhdw])$`)
	agentFilterPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// Entry is one audit_log row. ParamsDigest is the raw digest bytes (stored as
// bytea); wire handlers render it as lowercase hex. LedgerSeq is nil for
// actions that do not append a ledger entry.
type Entry struct {
	ID           int64
	AgentID      string
	Action       string
	ParamsDigest []byte
	Result       string
	LedgerSeq    *int64
	CreatedAt    time.Time
}

// Query is a validated-by-Service request for one wallet's audit entries.
type Query struct {
	WalletID string
	Since    string
	AgentID  string
	AfterID  int64
	Limit    int
}

// Page is one keyset-paginated page of audit entries ordered by id ascending.
type Page struct {
	Entries    []Entry
	NextCursor int64
	HasMore    bool
}

// ListParams is the store-level query after validation and since resolution.
type ListParams struct {
	WalletID   string
	Since      time.Time
	AgentID    string
	AfterID    int64
	FetchLimit int
}

// Store is the persistence contract for wallet-scoped audit reads. It MUST
// filter to the requested wallet and never return rows from another wallet.
type Store interface {
	ListAuditEntries(ctx context.Context, p ListParams) ([]Entry, error)
}

// Config configures a Service.
type Config struct {
	Now func() time.Time
}

// Service validates audit queries and paginates store results.
type Service struct {
	store Store
	now   func() time.Time
}

// NewService validates dependencies and builds the audit service.
func NewService(store Store, cfg Config) (*Service, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrInvalidInput)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{store: store, now: cfg.Now}, nil
}

// ParseSince resolves an RFC 3339 timestamp or relative duration (m/h/d/w)
// into a UTC lower bound. Empty input means the trailing DefaultSince window.
func ParseSince(raw string, now time.Time) (time.Time, error) {
	now = now.UTC()
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return now.Add(-DefaultSince), nil
	}
	if m := relativeSincePattern.FindStringSubmatch(raw); m != nil {
		var n int
		if _, err := fmt.Sscanf(m[1], "%d", &n); err != nil || n <= 0 {
			return time.Time{}, fmt.Errorf("%w: relative duration must be positive", ErrInvalidSince)
		}
		switch m[2] {
		case "m":
			return now.Add(-time.Duration(n) * time.Minute), nil
		case "h":
			return now.Add(-time.Duration(n) * time.Hour), nil
		case "d":
			return now.Add(-time.Duration(n) * 24 * time.Hour), nil
		case "w":
			return now.Add(-time.Duration(n) * 7 * 24 * time.Hour), nil
		}
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: want RFC 3339 timestamp or relative duration like 7d", ErrInvalidSince)
	}
	return parsed.UTC(), nil
}

// ValidateAgentFilter accepts an empty filter or a bounded agent identifier.
func ValidateAgentFilter(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	if len(raw) > maxAgentLen || !agentFilterPattern.MatchString(raw) {
		return ErrInvalidAgent
	}
	return nil
}

// List returns wallet-scoped audit entries with id > AfterID, oldest first.
func (s *Service) List(ctx context.Context, q Query) (Page, error) {
	walletID := strings.TrimSpace(q.WalletID)
	if walletID == "" {
		return Page{}, ErrInvalidWallet
	}
	if q.AfterID < 0 {
		return Page{}, ErrInvalidCursor
	}
	limit := q.Limit
	if limit == 0 {
		limit = DefaultLimit
	}
	if limit < 0 || limit > MaxLimit {
		return Page{}, ErrInvalidLimit
	}
	agentID := strings.TrimSpace(q.AgentID)
	if err := ValidateAgentFilter(agentID); err != nil {
		return Page{}, err
	}
	since, err := ParseSince(q.Since, s.now())
	if err != nil {
		return Page{}, err
	}
	rows, err := s.store.ListAuditEntries(ctx, ListParams{
		WalletID:   walletID,
		Since:      since,
		AgentID:    agentID,
		AfterID:    q.AfterID,
		FetchLimit: limit + 1,
	})
	if err != nil {
		return Page{}, err
	}
	page := Page{
		Entries:    rows,
		NextCursor: q.AfterID,
		HasMore:    len(rows) > limit,
	}
	if page.HasMore {
		page.Entries = rows[:limit]
	}
	if n := len(page.Entries); n > 0 {
		page.NextCursor = page.Entries[n-1].ID
	}
	return page, nil
}
