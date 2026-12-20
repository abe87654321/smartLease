package endpointkeys

// Pool keys (B1-05, IMPLEMENTATION.md §6.11): contract-scoped endpoint keys
// on signed flow or plan token contracts (scope_kind 'flow'/'plan' = the
// contract's kind, contract_id set, no lease). They follow the same
// show-once / hashed / rotation / revocation rules as lease endpoint keys,
// with additive contract_id + scope_kind in the event payloads. Revoking a
// pool key cascades in the same transaction to the non-revoked, unexpired
// token sessions of the key (B1-01).

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/tokencontract"
)

var (
	// ErrPoolContractNotFound is returned when a contract does not exist for
	// the calling agent/wallet. Unknown ids, foreign ownership and lease-kind
	// ids (kind-pinned queries) all collapse here: no existence oracle.
	ErrPoolContractNotFound = errors.New("endpointkeys: pool key contract not found")
	// ErrPoolContractUnsigned is returned when the contract lacks both
	// signatures and the ledger anchor (draft).
	ErrPoolContractUnsigned = errors.New("endpointkeys: pool key contract is not signed")
	// ErrPoolContractKind is returned for token contract kinds that do not
	// support pool keys (lease-kind ids only; flow and plan both qualify).
	ErrPoolContractKind = errors.New("endpointkeys: contract kind does not support pool keys")
	// ErrPoolContractNotServiceable is returned when the contract is a signed
	// plan whose plan_quotas row says the plan has expired (valid_until <=
	// now) or been refunded (refunded_at set). New pool keys (and therefore
	// rotations) for an expired or refunded plan are rejected fail closed —
	// the same predicate session admission applies (DESIGN.md §4.1) — while
	// listing and revocation stay available so expired plans can be cleaned
	// up (B2-04 fix round 1). The API maps it to 409
	// INVALID_STATE_TRANSITION, like the session-side ErrPlanNotServiceable.
	ErrPoolContractNotServiceable = errors.New("endpointkeys: pool key plan contract is expired or refunded")
	// ErrPoolContractInvalid is returned when stored contract data is
	// inconsistent (server integrity failure, fails closed).
	ErrPoolContractInvalid = errors.New("endpointkeys: pool key contract data invalid")
	// ErrPoolKeyNotFound is returned when a key does not exist for the
	// contract. Unknown ids and keys of another contract collapse here:
	// no existence oracle.
	ErrPoolKeyNotFound = errors.New("endpointkeys: pool key not found")
)

// PoolKeyCreateInput requests a new pool key for a signed token contract.
// When the contract already has active pool keys this is a rotation: those
// keys get expires_at = min(existing, now+Overlap) (Overlap nil means
// DefaultOverlap; 0..24h).
type PoolKeyCreateInput struct {
	ContractID string
	AgentID    string
	WalletID   string
	Overlap    *time.Duration
	ExpiresAt  *time.Time
}

// PoolKeyCreateResult is returned once from pool key creation/rotation.
// APIKey is the only copy of the plaintext and must never be persisted or
// logged.
type PoolKeyCreateResult struct {
	KeyID          string
	APIKey         string
	Last4          string
	ScopeKind      string
	ContractID     string
	Region         string
	CreatedAt      time.Time
	ExpiresAt      *time.Time
	OverlapSeconds int64
	RotatedKeyIDs  []string
}

// LogValue keeps slog from printing the plaintext pool key.
func (r PoolKeyCreateResult) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("contract_id", r.ContractID),
		slog.String("key_id", r.KeyID),
		slog.String("last4", r.Last4),
		slog.Int("rotated_keys", len(r.RotatedKeyIDs)),
	)
}

// ListPoolKeysInput requests secret-free pool key metadata for a contract.
type ListPoolKeysInput struct {
	ContractID string
	AgentID    string
	WalletID   string
}

// PoolKey is pool key metadata. It never contains the plaintext key or its
// hash.
type PoolKey struct {
	ID         string
	ContractID string
	ScopeKind  string
	Last4      string
	CreatedAt  time.Time
	ExpiresAt  *time.Time
	RevokedAt  *time.Time
	Status     string
}

// PoolKeyList is the metadata-only listing for one contract.
type PoolKeyList struct {
	ContractID string
	ScopeKind  string
	Region     string
	Keys       []PoolKey
}

// RevokePoolKeyInput revokes one pool key by id within a contract.
type RevokePoolKeyInput struct {
	ContractID string
	KeyID      string
	AgentID    string
	WalletID   string
}

// PoolKeyRevokeResult reports the revoked key. Idempotent is true when it
// was already revoked and no new events/audit were written.
// RevokedSessionIDs lists the token sessions cascade-revoked in the same
// transaction (empty on idempotent replays).
type PoolKeyRevokeResult struct {
	Key               PoolKey
	Idempotent        bool
	RevokedSessionIDs []string
}

// PoolKeyLookup is the verified view of an active pool key for the session
// service (B1-07). The contract body is re-verified against its stored hash
// before it is returned.
type PoolKeyLookup struct {
	KeyID      string
	Last4      string
	ScopeKind  string
	ContractID string
	Kind       string
	WalletID   string
	AgentID    string
	RegionID   string
	Currency   string
	Contract   tokencontract.TokenContract
	BodyHash   [32]byte
	ExpiresAt  *time.Time
}

func poolKeyFromRow(row db.ListPoolKeysForContractRow, now time.Time) PoolKey {
	return PoolKey{
		ID:         row.ID,
		ContractID: row.ContractID.String,
		ScopeKind:  row.ScopeKind,
		Last4:      row.Last4,
		CreatedAt:  timeFrom(row.CreatedAt),
		ExpiresAt:  timePtr(row.ExpiresAt),
		RevokedAt:  timePtr(row.RevokedAt),
		Status:     ComputeStatus(timePtr(row.RevokedAt), timePtr(row.ExpiresAt), now),
	}
}

func poolKeyFromRevokeRow(row db.GetPoolKeyForContractForUpdateRow, now time.Time) PoolKey {
	return PoolKey{
		ID:         row.ID,
		ContractID: row.ContractID.String,
		ScopeKind:  row.ScopeKind,
		Last4:      row.Last4,
		CreatedAt:  timeFrom(row.CreatedAt),
		ExpiresAt:  timePtr(row.ExpiresAt),
		RevokedAt:  timePtr(row.RevokedAt),
		Status:     ComputeStatus(timePtr(row.RevokedAt), timePtr(row.ExpiresAt), now),
	}
}

// poolContractRef is the normalized view of the token contract query rows
// shared by the pool key operations.
type poolContractRef struct {
	ID       string
	Kind     string
	WalletID string
	AgentID  string
	RegionID string
	// Signed requires both signatures and the ledger anchor (DESIGN.md §4.2).
	Signed bool
}

func poolContractRefFrom(row any) (poolContractRef, bool) {
	switch r := row.(type) {
	case db.GetTokenContractRow:
		return poolContractRef{
			ID: r.ID, Kind: r.Kind, WalletID: r.WalletID, AgentID: r.AgentID, RegionID: r.RegionID,
			Signed: len(r.LesseeSig) > 0 && len(r.LessorSig) > 0 && r.LedgerSeq.Valid,
		}, true
	case db.GetTokenContractForUpdateRow:
		return poolContractRef{
			ID: r.ID, Kind: r.Kind, WalletID: r.WalletID, AgentID: r.AgentID, RegionID: r.RegionID,
			Signed: len(r.LesseeSig) > 0 && len(r.LessorSig) > 0 && r.LedgerSeq.Valid,
		}, true
	}
	return poolContractRef{}, false
}

// poolAgentContext is the normalized view of the agent context query rows.
type poolAgentContext struct {
	ID       string
	WalletID string
	Status   string
	RegionID string
	Currency string
}

func poolAgentContextFrom(row any) (poolAgentContext, bool) {
	switch r := row.(type) {
	case db.GetLeaseAgentContextRow:
		return poolAgentContext{ID: r.ID, WalletID: r.WalletID, Status: r.Status, RegionID: r.RegionID, Currency: r.Currency}, true
	case db.GetLeaseAgentContextForUpdateRow:
		return poolAgentContext{ID: r.ID, WalletID: r.WalletID, Status: r.Status, RegionID: r.RegionID, Currency: r.Currency}, true
	}
	return poolAgentContext{}, false
}

// loadPoolContractContext loads the token contract row the caller owns and
// its agent context, enforcing the pool key preconditions: kind flow or plan
// (B1: flow only, B2-04: plan), ownership, agent active, and region/currency
// consistency (hard rule 10). Unknown ids, foreign ownership and lease-kind
// ids all fail with ErrPoolContractNotFound (no existence oracle).
func (s *Service) loadPoolContractContext(ctx context.Context, q *db.Queries, contractID, agentID, walletID string, forUpdate bool) (poolContractRef, poolAgentContext, error) {
	var contract any
	var err error
	if forUpdate {
		contract, err = q.GetTokenContractForUpdate(ctx, contractID)
	} else {
		contract, err = q.GetTokenContract(ctx, contractID)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return poolContractRef{}, poolAgentContext{}, ErrPoolContractNotFound
		}
		return poolContractRef{}, poolAgentContext{}, err
	}
	ref, ok := poolContractRefFrom(contract)
	if !ok {
		return poolContractRef{}, poolAgentContext{}, fmt.Errorf("%w: unknown token contract row type %T", ErrPoolContractInvalid, contract)
	}
	if ref.WalletID != walletID || ref.AgentID != agentID {
		return poolContractRef{}, poolAgentContext{}, ErrPoolContractNotFound
	}
	if ref.Kind != tokencontract.KindFlow && ref.Kind != tokencontract.KindPlan {
		return poolContractRef{}, poolAgentContext{}, ErrPoolContractKind
	}
	var agentRow any
	if forUpdate {
		agentRow, err = q.GetLeaseAgentContextForUpdate(ctx, agentID)
	} else {
		agentRow, err = q.GetLeaseAgentContext(ctx, agentID)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ref, poolAgentContext{}, ErrPoolContractNotFound
		}
		return ref, poolAgentContext{}, err
	}
	agent, ok := poolAgentContextFrom(agentRow)
	if !ok {
		return ref, poolAgentContext{}, fmt.Errorf("%w: unknown agent context row type %T", ErrPoolContractInvalid, agentRow)
	}
	if agent.WalletID != walletID {
		return ref, agent, ErrPoolContractNotFound
	}
	if agent.Status != "active" {
		return ref, agent, ErrAgentNotActive
	}
	if ref.RegionID != agent.RegionID {
		return ref, agent, &region.RegionMismatchError{Expected: agent.RegionID, Got: ref.RegionID}
	}
	reg, err := region.DefaultRegistry().Get(ref.RegionID)
	if err != nil {
		return ref, agent, fmt.Errorf("%w: region: %v", ErrPoolContractInvalid, err)
	}
	if string(reg.Currency) != agent.Currency {
		return ref, agent, &money.CurrencyMismatchError{Expected: money.Currency(string(reg.Currency)), Got: money.Currency(agent.Currency)}
	}
	return ref, agent, nil
}

// CreatePoolKey creates a new pool key (or rotates existing active pool
// keys) for a signed flow or plan token contract and returns the plaintext
// once. The database stores only the SHA-256 hash + last4; events and audit
// rows carry the additive contract_id + scope_kind (the contract's kind) and
// never the secret. For plan contracts the plan must still be serviceable
// (not expired, not refunded — plan_quotas checked under lock); see
// ErrPoolContractNotServiceable.
func (s *Service) CreatePoolKey(ctx context.Context, in PoolKeyCreateInput) (PoolKeyCreateResult, error) {
	in.ContractID = strings.TrimSpace(in.ContractID)
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	if in.ContractID == "" || in.AgentID == "" || in.WalletID == "" {
		return PoolKeyCreateResult{}, fmt.Errorf("%w: contract_id, agent_id and wallet_id are required", ErrInvalidInput)
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	overlap := DefaultOverlap
	if in.Overlap != nil {
		overlap = *in.Overlap
	}
	if overlap < 0 || overlap > MaxOverlap {
		return PoolKeyCreateResult{}, fmt.Errorf("%w: overlap must be between 0 and %s", ErrInvalidInput, MaxOverlap)
	}
	var expiresAt *time.Time
	if in.ExpiresAt != nil {
		t := in.ExpiresAt.UTC().Truncate(time.Microsecond)
		if !t.After(now) {
			return PoolKeyCreateResult{}, fmt.Errorf("%w: expires_at must be in the future", ErrInvalidInput)
		}
		expiresAt = &t
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return PoolKeyCreateResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	ref, agent, err := s.loadPoolContractContext(ctx, q, in.ContractID, in.AgentID, in.WalletID, true)
	if err != nil {
		return PoolKeyCreateResult{}, err
	}
	if !ref.Signed {
		return PoolKeyCreateResult{}, ErrPoolContractUnsigned
	}
	// Plan serviceability guard (B2-04 fix round 1, DESIGN.md §4.1): an
	// expired or refunded plan stops serving, so it stops accepting new pool
	// keys and rotations too — the same valid_until / refunded_at predicate
	// session admission applies, checked under the plan_quotas row lock in
	// this transaction. Lock order is contract -> agent -> plan_quotas: the
	// session path locks contract -> plan_quotas -> endpoint_keys and the
	// revoke path never locks plan_quotas, so no lock cycle can form. A
	// signed plan without the row is data corruption (the sign tx creates it
	// atomically with the signatures) and fails closed as invalid data.
	// Revoke and List deliberately skip the guard: cleanup and inspection of
	// an expired plan must always work.
	if ref.Kind == tokencontract.KindPlan {
		pq, err := q.GetPlanQuotasForUpdate(ctx, ref.ID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return PoolKeyCreateResult{}, fmt.Errorf("%w: signed plan has no plan_quotas row", ErrPoolContractInvalid)
			}
			return PoolKeyCreateResult{}, err
		}
		if pq.RefundedAt.Valid || !pq.ValidUntil.Time.After(now) {
			return PoolKeyCreateResult{}, ErrPoolContractNotServiceable
		}
	}

	gen, err := GenerateKey(ref.RegionID)
	if err != nil {
		return PoolKeyCreateResult{}, err
	}
	keyID, err := newKeyID()
	if err != nil {
		return PoolKeyCreateResult{}, err
	}
	expiresTS := pgtype.Timestamptz{}
	if expiresAt != nil {
		expiresTS = ts(*expiresAt)
	}
	// The scope kind is pinned to the contract's kind (flow or plan), never
	// taken from client input; the insert keeps lease_id explicitly NULL.
	if err := q.InsertPoolKey(ctx, db.InsertPoolKeyParams{
		ID:         keyID,
		ContractID: nullableText(ref.ID),
		ScopeKind:  ref.Kind,
		KeyHash:    gen.Hash,
		Last4:      gen.Last4,
		IpAllow:    nil,
		CreatedAt:  ts(now),
		ExpiresAt:  expiresTS,
	}); err != nil {
		return PoolKeyCreateResult{}, err
	}

	rotatedRows, err := q.ExpireOtherPoolKeys(ctx, db.ExpireOtherPoolKeysParams{
		ContractID: nullableText(ref.ID),
		ID:         keyID,
		Column3:    ts(now.Add(overlap)),
	})
	if err != nil {
		return PoolKeyCreateResult{}, err
	}
	rotatedIDs := make([]string, 0, len(rotatedRows))
	for _, r := range rotatedRows {
		rotatedIDs = append(rotatedIDs, r.ID)
	}
	sort.Strings(rotatedIDs)

	issuedPayload := struct {
		ContractID string     `json:"contract_id"`
		ScopeKind  string     `json:"scope_kind"`
		KeyID      string     `json:"key_id"`
		Last4      string     `json:"last4"`
		CreatedAt  time.Time  `json:"created_at"`
		ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	}{
		ContractID: ref.ID, ScopeKind: ref.Kind,
		KeyID: keyID, Last4: gen.Last4, CreatedAt: now, ExpiresAt: expiresAt,
	}
	if err := s.insertEvent(ctx, q, ref.ID, agent.WalletID, agent.ID, "endpoint.issued", issuedPayload, now); err != nil {
		return PoolKeyCreateResult{}, err
	}
	if err := s.insertAudit(ctx, q, agent.ID, "endpoint.issued", keyID, now); err != nil {
		return PoolKeyCreateResult{}, err
	}
	if len(rotatedIDs) > 0 {
		rotatedPayload := struct {
			ContractID     string   `json:"contract_id"`
			ScopeKind      string   `json:"scope_kind"`
			KeyID          string   `json:"key_id"`
			Last4          string   `json:"last4"`
			RotatedKeyIDs  []string `json:"rotated_key_ids"`
			OverlapSeconds int64    `json:"overlap_seconds"`
		}{
			ContractID: ref.ID, ScopeKind: ref.Kind,
			KeyID: keyID, Last4: gen.Last4,
			RotatedKeyIDs: rotatedIDs, OverlapSeconds: int64(overlap / time.Second),
		}
		if err := s.insertEvent(ctx, q, ref.ID, agent.WalletID, agent.ID, "endpoint.key_rotated", rotatedPayload, now); err != nil {
			return PoolKeyCreateResult{}, err
		}
		if err := s.insertAudit(ctx, q, agent.ID, "endpoint.key_rotated", keyID, now); err != nil {
			return PoolKeyCreateResult{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return PoolKeyCreateResult{}, err
	}
	return PoolKeyCreateResult{
		KeyID:          keyID,
		APIKey:         gen.Plaintext,
		Last4:          gen.Last4,
		ScopeKind:      ref.Kind,
		ContractID:     ref.ID,
		Region:         ref.RegionID,
		CreatedAt:      now,
		ExpiresAt:      expiresAt,
		OverlapSeconds: int64(overlap / time.Second),
		RotatedKeyIDs:  rotatedIDs,
	}, nil
}

// ListPoolKeys returns the pool key metadata of a signed token contract
// (ids, last4, scope, timestamps, computed status). No secret or hash
// material leaves the service.
func (s *Service) ListPoolKeys(ctx context.Context, in ListPoolKeysInput) (PoolKeyList, error) {
	in.ContractID = strings.TrimSpace(in.ContractID)
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	if in.ContractID == "" || in.AgentID == "" || in.WalletID == "" {
		return PoolKeyList{}, fmt.Errorf("%w: contract_id, agent_id and wallet_id are required", ErrInvalidInput)
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return PoolKeyList{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	ref, _, err := s.loadPoolContractContext(ctx, q, in.ContractID, in.AgentID, in.WalletID, false)
	if err != nil {
		return PoolKeyList{}, err
	}
	rows, err := q.ListPoolKeysForContract(ctx, nullableText(ref.ID))
	if err != nil {
		return PoolKeyList{}, err
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	keys := make([]PoolKey, 0, len(rows))
	for _, row := range rows {
		keys = append(keys, poolKeyFromRow(row, now))
	}
	return PoolKeyList{
		ContractID: ref.ID,
		ScopeKind:  ref.Kind,
		Region:     ref.RegionID,
		Keys:       keys,
	}, nil
}

// RevokePoolKey revokes one pool key immediately. In the same transaction
// every non-revoked, unexpired token session of the key is revoked (B1-01)
// and each emits a token_session.revoked event; already-expired sessions are
// left untouched. Revoking an already-revoked key is idempotent and does not
// emit duplicate events.
func (s *Service) RevokePoolKey(ctx context.Context, in RevokePoolKeyInput) (PoolKeyRevokeResult, error) {
	in.ContractID = strings.TrimSpace(in.ContractID)
	in.KeyID = strings.TrimSpace(in.KeyID)
	in.AgentID = strings.TrimSpace(in.AgentID)
	in.WalletID = strings.TrimSpace(in.WalletID)
	if in.ContractID == "" || in.KeyID == "" || in.AgentID == "" || in.WalletID == "" {
		return PoolKeyRevokeResult{}, fmt.Errorf("%w: contract_id, key_id, agent_id and wallet_id are required", ErrInvalidInput)
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return PoolKeyRevokeResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	ref, agent, err := s.loadPoolContractContext(ctx, q, in.ContractID, in.AgentID, in.WalletID, true)
	if err != nil {
		return PoolKeyRevokeResult{}, err
	}
	row, err := q.GetPoolKeyForContractForUpdate(ctx, db.GetPoolKeyForContractForUpdateParams{
		ContractID: nullableText(ref.ID),
		ID:         in.KeyID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PoolKeyRevokeResult{}, ErrPoolKeyNotFound
		}
		return PoolKeyRevokeResult{}, err
	}
	key := poolKeyFromRevokeRow(row, now)
	if key.RevokedAt != nil {
		key.Status = "revoked"
		return PoolKeyRevokeResult{Key: key, Idempotent: true}, nil
	}
	rows, err := q.RevokePoolKey(ctx, db.RevokePoolKeyParams{
		ContractID: nullableText(ref.ID),
		ID:         in.KeyID,
		Column3:    ts(now),
	})
	if err != nil {
		return PoolKeyRevokeResult{}, err
	}
	if rows != 1 {
		return PoolKeyRevokeResult{}, ErrPoolKeyNotFound
	}
	revokedAt := now
	key.RevokedAt = &revokedAt
	key.Status = "revoked"

	// Same-tx session cascade (B1-01 pinned rule): only non-revoked,
	// unexpired sessions are revoked; each emits token_session.revoked.
	revokedSessions, err := q.RevokeTokenSessionsByPoolKey(ctx, db.RevokeTokenSessionsByPoolKeyParams{
		PoolKeyID: in.KeyID,
		Column2:   ts(now),
	})
	if err != nil {
		return PoolKeyRevokeResult{}, err
	}

	revokedPayload := struct {
		ContractID string    `json:"contract_id"`
		ScopeKind  string    `json:"scope_kind"`
		KeyID      string    `json:"key_id"`
		Last4      string    `json:"last4"`
		Reason     string    `json:"reason"`
		RevokedAt  time.Time `json:"revoked_at"`
	}{
		ContractID: ref.ID, ScopeKind: ref.Kind,
		KeyID: key.ID, Last4: key.Last4, Reason: "revoked", RevokedAt: now,
	}
	if err := s.insertEvent(ctx, q, ref.ID, agent.WalletID, agent.ID, "endpoint.key_revoked", revokedPayload, now); err != nil {
		return PoolKeyRevokeResult{}, err
	}
	if err := s.insertAudit(ctx, q, agent.ID, "endpoint.key_revoked", key.ID, now); err != nil {
		return PoolKeyRevokeResult{}, err
	}
	for _, sessionID := range revokedSessions {
		sessionPayload := struct {
			ContractID string `json:"contract_id"`
			SessionID  string `json:"session_id"`
			PoolKeyID  string `json:"pool_key_id"`
			Reason     string `json:"reason"`
		}{
			ContractID: ref.ID, SessionID: sessionID,
			PoolKeyID: key.ID, Reason: "pool_key_revoked",
		}
		if err := s.insertEvent(ctx, q, ref.ID, agent.WalletID, agent.ID, "token_session.revoked", sessionPayload, now); err != nil {
			return PoolKeyRevokeResult{}, err
		}
		if err := s.insertAudit(ctx, q, agent.ID, "token_session.revoked", sessionID, now); err != nil {
			return PoolKeyRevokeResult{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return PoolKeyRevokeResult{}, err
	}
	return PoolKeyRevokeResult{Key: key, RevokedSessionIDs: revokedSessions}, nil
}

// LookupActivePoolKeyByHash resolves an active pool key by its SHA-256 hash
// for session resolution (B1-07). The key must be in the pool scope, not
// revoked, not expired, and bound to a signed flow/plan contract whose agent
// is active and whose region/currency agree with the wallet. Unknown,
// revoked and expired keys all fail with the generic ErrPoolKeyNotFound (no
// existence oracle).
func (s *Service) LookupActivePoolKeyByHash(ctx context.Context, keyHash []byte, now time.Time) (PoolKeyLookup, error) {
	if len(keyHash) != 32 {
		return PoolKeyLookup{}, ErrPoolKeyNotFound
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return PoolKeyLookup{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)

	row, err := q.GetActivePoolKeyByHash(ctx, db.GetActivePoolKeyByHashParams{
		KeyHash: keyHash,
		Column2: ts(now),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PoolKeyLookup{}, ErrPoolKeyNotFound
		}
		return PoolKeyLookup{}, err
	}
	if row.AgentStatus != "active" {
		return PoolKeyLookup{}, ErrAgentNotActive
	}
	if row.RegionID != row.WalletRegionID {
		return PoolKeyLookup{}, fmt.Errorf("%w: contract region does not match the wallet region", ErrPoolContractInvalid)
	}
	reg, err := region.DefaultRegistry().Get(row.RegionID)
	if err != nil || string(reg.Currency) != row.WalletCurrency {
		return PoolKeyLookup{}, fmt.Errorf("%w: contract region currency inconsistent", ErrPoolContractInvalid)
	}
	c, hash, err := verifyPoolContractBody(row.Body, row.BodyHash, row.ContractID.String)
	if err != nil {
		return PoolKeyLookup{}, err
	}
	return PoolKeyLookup{
		KeyID:      row.ID,
		Last4:      row.Last4,
		ScopeKind:  row.ScopeKind,
		ContractID: row.ContractID.String,
		Kind:       row.Kind,
		WalletID:   row.WalletID,
		AgentID:    row.AgentID,
		RegionID:   row.RegionID,
		Currency:   row.WalletCurrency,
		Contract:   c,
		BodyHash:   hash,
		ExpiresAt:  timePtr(row.ExpiresAt),
	}, nil
}

// verifyPoolContractBody decodes the stored contract body, validates it and
// checks the stored body_hash against the recomputed JCS hash (constant
// time), mirroring the tokenflow verification.
func verifyPoolContractBody(body, bodyHash []byte, contractID string) (tokencontract.TokenContract, [32]byte, error) {
	var c tokencontract.TokenContract
	if err := json.Unmarshal(body, &c); err != nil {
		return c, [32]byte{}, fmt.Errorf("%w: decode body: %v", ErrPoolContractInvalid, err)
	}
	c.Signatures = nil
	if err := c.Validate(); err != nil {
		return c, [32]byte{}, fmt.Errorf("%w: %v", ErrPoolContractInvalid, err)
	}
	if c.ContractID != contractID {
		return c, [32]byte{}, fmt.Errorf("%w: contract_id mismatch", ErrPoolContractInvalid)
	}
	recomputed, err := tokencontract.Hash(c)
	if err != nil {
		return c, [32]byte{}, fmt.Errorf("%w: %v", ErrPoolContractInvalid, err)
	}
	if len(bodyHash) != 32 || subtle.ConstantTimeCompare(recomputed[:], bodyHash) != 1 {
		return c, [32]byte{}, fmt.Errorf("%w: body_hash mismatch", ErrPoolContractInvalid)
	}
	return c, recomputed, nil
}
