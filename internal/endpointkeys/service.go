package endpointkeys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/nodeagent/tunnel"
)

// TxBeginner starts a database transaction (satisfied by *pgxpool.Pool).
type TxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Config configures the endpoint key service.
type Config struct {
	Now            func() time.Time
	EndpointDomain string // defaults to tunnel.DefaultEndpointDomain
}

// Service manages lease endpoint keys.
type Service struct {
	db             TxBeginner
	now            func() time.Time
	endpointDomain string
}

// NewService validates cfg and builds the service.
func NewService(beginner TxBeginner, cfg Config) (*Service, error) {
	if beginner == nil {
		return nil, fmt.Errorf("%w: database is required", ErrInvalidInput)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	domain := strings.TrimSpace(cfg.EndpointDomain)
	if domain == "" {
		domain = tunnel.DefaultEndpointDomain
	}
	if _, err := tunnel.LeaseDomain("ls_check", "cn-gd", domain); err != nil {
		return nil, fmt.Errorf("%w: endpoint domain: %v", ErrInvalidInput, err)
	}
	return &Service{db: beginner, now: cfg.Now, endpointDomain: domain}, nil
}

// CreateInput requests a new endpoint key for a lease. When the lease already
// has active keys this is a rotation: those keys get expires_at =
// min(existing, now+Overlap) (Overlap nil means DefaultOverlap; 0..24h).
type CreateInput struct {
	LeaseID   string
	AgentID   string
	WalletID  string
	Overlap   *time.Duration
	ExpiresAt *time.Time
	IPAllow   []netip.Prefix
}

// GetInput requests secret-free endpoint metadata.
type GetInput struct {
	LeaseID  string
	AgentID  string
	WalletID string
}

// RevokeInput revokes one endpoint key by id within a lease.
type RevokeInput struct {
	LeaseID  string
	KeyID    string
	AgentID  string
	WalletID string
}

// RevokeResult reports the revoked key (Idempotent is true when it was
// already revoked and no new event/audit was written).
type RevokeResult struct {
	Key        Key
	Idempotent bool
}

func ts(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()}
}

func timeFrom(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

func timePtr(t pgtype.Timestamptz) *time.Time {
	if !t.Valid {
		return nil
	}
	tm := t.Time.UTC()
	return &tm
}

func nullableText(s string) pgtype.Text {
	return pgtype.Text{String: s, Valid: s != ""}
}

func copyPrefixes(in []netip.Prefix) []netip.Prefix {
	if len(in) == 0 {
		return nil
	}
	return append([]netip.Prefix(nil), in...)
}

func keyFromListRow(row db.ListEndpointKeysForLeaseRow, now time.Time) Key {
	return Key{
		ID:        row.ID,
		LeaseID:   row.LeaseID.String,
		Last4:     row.Last4,
		IPAllow:   copyPrefixes(row.IpAllow),
		CreatedAt: timeFrom(row.CreatedAt),
		ExpiresAt: timePtr(row.ExpiresAt),
		RevokedAt: timePtr(row.RevokedAt),
		Status:    ComputeStatus(timePtr(row.RevokedAt), timePtr(row.ExpiresAt), now),
	}
}

func keyFromRevokeRow(row db.GetEndpointKeyForLeaseForUpdateRow, now time.Time) Key {
	return Key{
		ID:        row.ID,
		LeaseID:   row.LeaseID.String,
		Last4:     row.Last4,
		IPAllow:   copyPrefixes(row.IpAllow),
		CreatedAt: timeFrom(row.CreatedAt),
		ExpiresAt: timePtr(row.ExpiresAt),
		RevokedAt: timePtr(row.RevokedAt),
		Status:    ComputeStatus(timePtr(row.RevokedAt), timePtr(row.ExpiresAt), now),
	}
}

func prefixStrings(in []netip.Prefix) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, p := range in {
		out[i] = p.String()
	}
	return out
}

func (s *Service) insertEvent(ctx context.Context, q *db.Queries, leaseID, walletID, agentID, eventType string, payload any, now time.Time) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return q.InsertEvent(ctx, db.InsertEventParams{
		WalletID:  walletID,
		AgentID:   nullableText(agentID),
		Type:      eventType,
		Payload:   raw,
		CreatedAt: ts(now),
	})
}

func (s *Service) insertAudit(ctx context.Context, q *db.Queries, agentID, action, result string, now time.Time) error {
	return q.InsertAuditLog(ctx, db.InsertAuditLogParams{
		AgentID:      nullableText(agentID),
		UserID:       pgtype.Text{},
		Action:       action,
		ParamsDigest: nil,
		Result:       nullableText(result),
		LedgerSeq:    pgtype.Int8{},
		CreatedAt:    ts(now),
	})
}

// CreateKey creates a new endpoint key (or rotates existing active keys) and
// returns the plaintext once. The database stores only SHA-256 hash + last4;
// events and audit rows never carry the secret.
func (s *Service) CreateKey(ctx context.Context, in CreateInput) (CreateResult, error) {
	in.LeaseID = strings.TrimSpace(in.LeaseID)
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	if in.LeaseID == "" || in.AgentID == "" || in.WalletID == "" {
		return CreateResult{}, fmt.Errorf("%w: lease_id, agent_id and wallet_id are required", ErrInvalidInput)
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	overlap := DefaultOverlap
	if in.Overlap != nil {
		overlap = *in.Overlap
	}
	if overlap < 0 || overlap > MaxOverlap {
		return CreateResult{}, fmt.Errorf("%w: overlap must be between 0 and %s", ErrInvalidInput, MaxOverlap)
	}
	var expiresAt *time.Time
	if in.ExpiresAt != nil {
		t := in.ExpiresAt.UTC().Truncate(time.Microsecond)
		if !t.After(now) {
			return CreateResult{}, fmt.Errorf("%w: expires_at must be in the future", ErrInvalidInput)
		}
		expiresAt = &t
	}
	ipAllow, err := normalizeIPAllow(in.IPAllow)
	if err != nil {
		return CreateResult{}, err
	}
	if len(ipAllow) > 0 {
		return CreateResult{}, ErrIPAllowUnsupported
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return CreateResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	lease, err := q.GetLeaseForEndpointForUpdate(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return CreateResult{}, ErrLeaseNotFound
		}
		return CreateResult{}, err
	}
	if lease.WalletID != in.WalletID || lease.AgentID != in.AgentID {
		return CreateResult{}, ErrLeaseNotFound
	}
	if lease.AgentStatus != "active" {
		return CreateResult{}, ErrAgentNotActive
	}
	if !issuableLeaseState(lease.State) {
		return CreateResult{}, ErrLeaseNotActive
	}
	url, err := EndpointURL(lease.ID, lease.RegionID, s.endpointDomain)
	if err != nil {
		return CreateResult{}, err
	}
	gen, err := GenerateKey(lease.RegionID)
	if err != nil {
		return CreateResult{}, err
	}
	keyID, err := newKeyID()
	if err != nil {
		return CreateResult{}, err
	}
	expiresTS := pgtype.Timestamptz{}
	if expiresAt != nil {
		expiresTS = ts(*expiresAt)
	}
	if err := q.InsertEndpointKey(ctx, db.InsertEndpointKeyParams{
		ID:        keyID,
		LeaseID:   nullableText(lease.ID),
		KeyHash:   gen.Hash,
		Last4:     gen.Last4,
		IpAllow:   ipAllow,
		CreatedAt: ts(now),
		ExpiresAt: expiresTS,
	}); err != nil {
		return CreateResult{}, err
	}

	rotatedRows, err := q.ExpireOtherEndpointKeys(ctx, db.ExpireOtherEndpointKeysParams{
		LeaseID: nullableText(lease.ID),
		ID:      keyID,
		Column3: ts(now.Add(overlap)),
	})
	if err != nil {
		return CreateResult{}, err
	}
	rotatedIDs := make([]string, 0, len(rotatedRows))
	for _, row := range rotatedRows {
		rotatedIDs = append(rotatedIDs, row.ID)
	}
	sort.Strings(rotatedIDs)

	issuedPayload := struct {
		LeaseID   string     `json:"lease_id"`
		KeyID     string     `json:"key_id"`
		Last4     string     `json:"last4"`
		CreatedAt time.Time  `json:"created_at"`
		ExpiresAt *time.Time `json:"expires_at,omitempty"`
		IPAllow   []string   `json:"ip_allow,omitempty"`
	}{
		LeaseID: lease.ID, KeyID: keyID, Last4: gen.Last4, CreatedAt: now,
		ExpiresAt: expiresAt, IPAllow: prefixStrings(ipAllow),
	}
	if err := s.insertEvent(ctx, q, lease.ID, lease.WalletID, lease.AgentID, "endpoint.issued", issuedPayload, now); err != nil {
		return CreateResult{}, err
	}
	if err := s.insertAudit(ctx, q, lease.AgentID, "endpoint.issued", keyID, now); err != nil {
		return CreateResult{}, err
	}
	if len(rotatedIDs) > 0 {
		rotatedPayload := struct {
			LeaseID        string   `json:"lease_id"`
			KeyID          string   `json:"key_id"`
			Last4          string   `json:"last4"`
			RotatedKeyIDs  []string `json:"rotated_key_ids"`
			OverlapSeconds int64    `json:"overlap_seconds"`
		}{
			LeaseID: lease.ID, KeyID: keyID, Last4: gen.Last4,
			RotatedKeyIDs: rotatedIDs, OverlapSeconds: int64(overlap / time.Second),
		}
		if err := s.insertEvent(ctx, q, lease.ID, lease.WalletID, lease.AgentID, "endpoint.key_rotated", rotatedPayload, now); err != nil {
			return CreateResult{}, err
		}
		if err := s.insertAudit(ctx, q, lease.AgentID, "endpoint.key_rotated", keyID, now); err != nil {
			return CreateResult{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return CreateResult{}, err
	}
	return CreateResult{
		Key: Key{
			ID: keyID, LeaseID: lease.ID, Last4: gen.Last4,
			IPAllow: copyPrefixes(ipAllow), CreatedAt: now, ExpiresAt: expiresAt,
			Status: ComputeStatus(nil, expiresAt, now),
		},
		APIKey:        gen.Plaintext,
		URL:           url,
		Model:         lease.Model,
		RotatedKeyIDs: rotatedIDs,
		LeaseStatus:   lease.State,
	}, nil
}

// GetEndpoint returns endpoint URL/model/status and key metadata (last4 and
// status only; never the plaintext or hash).
func (s *Service) GetEndpoint(ctx context.Context, in GetInput) (Endpoint, error) {
	in.LeaseID = strings.TrimSpace(in.LeaseID)
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	if in.LeaseID == "" || in.AgentID == "" || in.WalletID == "" {
		return Endpoint{}, fmt.Errorf("%w: lease_id, agent_id and wallet_id are required", ErrInvalidInput)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Endpoint{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	lease, err := q.GetLeaseForEndpoint(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Endpoint{}, ErrLeaseNotFound
		}
		return Endpoint{}, err
	}
	if lease.WalletID != in.WalletID || lease.AgentID != in.AgentID {
		return Endpoint{}, ErrLeaseNotFound
	}
	if lease.AgentStatus != "active" {
		return Endpoint{}, ErrAgentNotActive
	}
	url, err := EndpointURL(lease.ID, lease.RegionID, s.endpointDomain)
	if err != nil {
		return Endpoint{}, err
	}
	rows, err := q.ListEndpointKeysForLease(ctx, nullableText(lease.ID))
	if err != nil {
		return Endpoint{}, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	keys := make([]Key, 0, len(rows))
	for _, row := range rows {
		keys = append(keys, keyFromListRow(row, now))
	}
	return Endpoint{
		LeaseID: lease.ID,
		Region:  lease.RegionID,
		URL:     url,
		Model:   lease.Model,
		Status:  lease.State,
		Keys:    keys,
	}, nil
}

// RevokeKey revokes one key immediately. Revoking an already-revoked key is
// idempotent and does not emit duplicate events.
func (s *Service) RevokeKey(ctx context.Context, in RevokeInput) (RevokeResult, error) {
	in.LeaseID = strings.TrimSpace(in.LeaseID)
	in.KeyID = strings.TrimSpace(in.KeyID)
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	if in.LeaseID == "" || in.KeyID == "" || in.AgentID == "" || in.WalletID == "" {
		return RevokeResult{}, fmt.Errorf("%w: lease_id, key_id, agent_id and wallet_id are required", ErrInvalidInput)
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return RevokeResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	lease, err := q.GetLeaseForEndpointForUpdate(ctx, in.LeaseID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RevokeResult{}, ErrLeaseNotFound
		}
		return RevokeResult{}, err
	}
	if lease.WalletID != in.WalletID || lease.AgentID != in.AgentID {
		return RevokeResult{}, ErrLeaseNotFound
	}
	if lease.AgentStatus != "active" {
		return RevokeResult{}, ErrAgentNotActive
	}
	row, err := q.GetEndpointKeyForLeaseForUpdate(ctx, db.GetEndpointKeyForLeaseForUpdateParams{
		LeaseID: nullableText(lease.ID),
		ID:      in.KeyID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RevokeResult{}, ErrKeyNotFound
		}
		return RevokeResult{}, err
	}
	key := keyFromRevokeRow(row, now)
	if key.RevokedAt != nil {
		key.Status = "revoked"
		return RevokeResult{Key: key, Idempotent: true}, nil
	}
	rows, err := q.RevokeEndpointKey(ctx, db.RevokeEndpointKeyParams{
		LeaseID: nullableText(lease.ID),
		ID:      in.KeyID,
		Column3: ts(now),
	})
	if err != nil {
		return RevokeResult{}, err
	}
	if rows != 1 {
		return RevokeResult{}, ErrKeyNotFound
	}
	revokedAt := now
	key.RevokedAt = &revokedAt
	key.Status = "revoked"
	payload := struct {
		LeaseID   string    `json:"lease_id"`
		KeyID     string    `json:"key_id"`
		Last4     string    `json:"last4"`
		Reason    string    `json:"reason"`
		RevokedAt time.Time `json:"revoked_at"`
	}{
		LeaseID: lease.ID, KeyID: key.ID, Last4: key.Last4, Reason: "revoked", RevokedAt: now,
	}
	if err := s.insertEvent(ctx, q, lease.ID, lease.WalletID, lease.AgentID, "endpoint.key_revoked", payload, now); err != nil {
		return RevokeResult{}, err
	}
	if err := s.insertAudit(ctx, q, lease.AgentID, "endpoint.key_revoked", key.ID, now); err != nil {
		return RevokeResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RevokeResult{}, err
	}
	return RevokeResult{Key: key}, nil
}
