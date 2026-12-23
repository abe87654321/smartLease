package db

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/policy"
)

// Store implements auth.Store and approval.Store on PostgreSQL.
type Store struct {
	pool *pgxpool.Pool
	q    *Queries
}

// NewStore wraps a pgx pool.
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool, q: New(pool)}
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

func nullableText(s string) pgtype.Text {
	return pgtype.Text{String: s, Valid: s != ""}
}

func deviceFromFields(
	hash []byte,
	userCode, agentName string,
	agentPubkey []byte,
	requesterIP, status string,
	agentID pgtype.Text,
	expiresAt, createdAt pgtype.Timestamptz,
	scopes []string,
) auth.DeviceRequest {
	agent := ""
	if agentID.Valid {
		agent = agentID.String
	}
	return auth.DeviceRequest{
		DeviceCodeHash: hash,
		UserCode:       userCode,
		AgentName:      agentName,
		AgentPubkey:    agentPubkey,
		RequesterIP:    requesterIP,
		Status:         status,
		AgentID:        agent,
		Scopes:         append([]string(nil), scopes...),
		ExpiresAt:      timeFrom(expiresAt),
		CreatedAt:      timeFrom(createdAt),
	}
}

// InsertDeviceRequest implements auth.Store.
func (s *Store) InsertDeviceRequest(ctx context.Context, req auth.DeviceRequest) error {
	ip, err := netip.ParseAddr(req.RequesterIP)
	if err != nil {
		return err
	}
	err = s.q.InsertDeviceRequest(ctx, InsertDeviceRequestParams{
		DeviceCodeHash: req.DeviceCodeHash,
		UserCode:       req.UserCode,
		AgentName:      req.AgentName,
		AgentPubkey:    req.AgentPubkey,
		RequesterIp:    ip,
		Status:         req.Status,
		ExpiresAt:      ts(req.ExpiresAt),
		CreatedAt:      ts(req.CreatedAt),
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			if pgErr.ConstraintName == "device_requests_user_code_key" {
				return auth.ErrUserCodeCollision
			}
			return auth.ErrUserCodeCollision
		}
	}
	return err
}

// GetDeviceRequestByCodeHash implements auth.Store.
func (s *Store) GetDeviceRequestByCodeHash(ctx context.Context, hash []byte) (auth.DeviceRequest, error) {
	row, err := s.q.GetDeviceRequestByCodeHash(ctx, hash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.DeviceRequest{}, auth.ErrNotFound
		}
		return auth.DeviceRequest{}, err
	}
	return deviceFromFields(row.DeviceCodeHash, row.UserCode, row.AgentName, row.AgentPubkey,
		row.RequesterIp, row.Status, row.AgentID, row.ExpiresAt, row.CreatedAt, row.Scopes), nil
}

// MarkDeviceRequestExpired implements auth.Store.
func (s *Store) MarkDeviceRequestExpired(ctx context.Context, hash []byte) error {
	return s.q.MarkDeviceRequestExpired(ctx, hash)
}

// InsertNonce implements auth.Store.
func (s *Store) InsertNonce(ctx context.Context, agentKey, nonce string, seenAt time.Time) (bool, error) {
	rows, err := s.q.InsertNonce(ctx, InsertNonceParams{
		AgentID: agentKey,
		Nonce:   nonce,
		SeenAt:  ts(seenAt),
	})
	if err != nil {
		return false, err
	}
	return rows > 0, nil
}

// DeleteExpiredNonces removes nonce rows seen before cutoff (worker GC).
func (s *Store) DeleteExpiredNonces(ctx context.Context, cutoff time.Time) (int64, error) {
	return s.q.DeleteExpiredNonces(ctx, ts(cutoff))
}

// CompleteDeviceAuthorization implements auth.Store atomically under a row lock.
func (s *Store) CompleteDeviceAuthorization(ctx context.Context, params auth.CompleteParams) (auth.Completion, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return auth.Completion{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	row, err := q.GetDeviceRequestByCodeHashForUpdate(ctx, params.DeviceCodeHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Completion{}, auth.ErrDeviceUnavailable
		}
		return auth.Completion{}, err
	}
	expires := timeFrom(row.ExpiresAt)
	if row.Status != auth.StatusApproved || !row.AgentID.Valid || !params.Now.Before(expires) {
		return auth.Completion{}, auth.ErrDeviceUnavailable
	}
	agentID := row.AgentID.String
	policyRow, err := q.GetLatestPolicyForAgent(ctx, agentID)
	if err != nil {
		return auth.Completion{}, auth.ErrDeviceUnavailable
	}
	if _, err := policy.Parse(policyRow.Body); err != nil {
		return auth.Completion{}, err
	}
	if err := q.MarkDeviceRequestConsumed(ctx, params.DeviceCodeHash); err != nil {
		return auth.Completion{}, err
	}
	if err := q.InsertAccessToken(ctx, InsertAccessTokenParams{
		TokenHash: params.AccessTokenHash,
		AgentID:   agentID,
		Scopes:    row.Scopes,
		ExpiresAt: ts(params.AccessExpiresAt),
	}); err != nil {
		return auth.Completion{}, err
	}
	if err := q.InsertRefreshToken(ctx, InsertRefreshTokenParams{
		TokenHash: params.RefreshTokenHash,
		AgentID:   agentID,
		FamilyID:  params.RefreshFamilyID,
		Scopes:    row.Scopes,
		ExpiresAt: ts(params.RefreshExpiresAt),
	}); err != nil {
		return auth.Completion{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(agentID),
		UserID:       pgtype.Text{},
		Action:       "oauth.token.issued",
		ParamsDigest: nil,
		Result:       nullableText("issued"),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return auth.Completion{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return auth.Completion{}, err
	}
	return auth.Completion{
		AgentID:       agentID,
		Scopes:        append([]string(nil), row.Scopes...),
		PolicyVersion: int(policyRow.Version),
		PolicyBody:    policyRow.Body,
	}, nil
}

// GetAccessTokenByHash implements auth.Store.
func (s *Store) GetAccessTokenByHash(ctx context.Context, hash []byte) (auth.TokenRecord, error) {
	row, err := s.q.GetAccessTokenByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.TokenRecord{}, auth.ErrNotFound
		}
		return auth.TokenRecord{}, err
	}
	return auth.TokenRecord{
		TokenHash:   row.TokenHash,
		AgentID:     row.AgentID,
		WalletID:    row.WalletID,
		Scopes:      append([]string(nil), row.Scopes...),
		ExpiresAt:   timeFrom(row.ExpiresAt),
		AgentPubkey: row.AgentPubkey,
		AgentStatus: row.AgentStatus,
	}, nil
}

// ListAgentsByWallet implements auth.Store.
func (s *Store) ListAgentsByWallet(ctx context.Context, walletID string) ([]auth.AgentSummary, error) {
	rows, err := s.q.ListAgentsByWallet(ctx, walletID)
	if err != nil {
		return nil, err
	}
	out := make([]auth.AgentSummary, 0, len(rows))
	for _, row := range rows {
		item := auth.AgentSummary{
			ID:          row.ID,
			WalletID:    row.WalletID,
			DisplayName: row.DisplayName,
			KeyFP:       row.KeyFp,
			Status:      row.Status,
			Scopes:      append([]string(nil), row.Scopes...),
			CreatedAt:   timeFrom(row.CreatedAt),
		}
		if row.RevokedAt.Valid {
			t := row.RevokedAt.Time.UTC()
			item.RevokedAt = &t
		}
		out = append(out, item)
	}
	return out, nil
}

// RevokeAgent implements auth.Store atomically under a row lock.
func (s *Store) RevokeAgent(ctx context.Context, walletID, agentID string, now time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	row, err := q.GetAgentForWalletForUpdate(ctx, GetAgentForWalletForUpdateParams{ID: agentID, WalletID: walletID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrNotFound
		}
		return err
	}
	if row.Status == "revoked" {
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		return nil
	}
	if err := q.RevokeAgent(ctx, RevokeAgentParams{
		ID:        agentID,
		WalletID:  walletID,
		RevokedAt: ts(now),
	}); err != nil {
		return err
	}
	if err := q.RevokeRefreshTokensForAgent(ctx, RevokeRefreshTokensForAgentParams{
		AgentID: agentID,
		UsedAt:  ts(now),
	}); err != nil {
		return err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(agentID),
		UserID:       pgtype.Text{},
		Action:       "agent.revoked",
		ParamsDigest: nil,
		Result:       nullableText("revoked"),
		CreatedAt:    ts(now),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// GetRefreshTokenByHash implements auth.Store.
func (s *Store) GetRefreshTokenByHash(ctx context.Context, hash []byte) (auth.RefreshTokenRecord, error) {
	row, err := s.q.GetRefreshTokenByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.RefreshTokenRecord{}, auth.ErrNotFound
		}
		return auth.RefreshTokenRecord{}, err
	}
	var usedAt *time.Time
	if row.UsedAt.Valid {
		t := row.UsedAt.Time.UTC()
		usedAt = &t
	}
	return auth.RefreshTokenRecord{
		TokenHash:   row.TokenHash,
		AgentID:     row.AgentID,
		FamilyID:    row.FamilyID,
		UsedAt:      usedAt,
		ExpiresAt:   timeFrom(row.ExpiresAt),
		Scopes:      append([]string(nil), row.Scopes...),
		AgentPubkey: row.AgentPubkey,
		AgentStatus: row.AgentStatus,
	}, nil
}

// RotateRefreshToken implements auth.Store under a row lock. Reuse of an
// already-used token freezes the agent, revokes the family and emits
// agent.frozen atomically before returning auth.ErrRefreshReuse.
func (s *Store) RotateRefreshToken(ctx context.Context, params auth.RotateParams) (auth.Completion, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return auth.Completion{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	// Lock order is agent then refresh token, matching RevokeAgent, to avoid
	// ABBA deadlocks between concurrent revoke and refresh transactions.
	pre, err := q.GetRefreshTokenByHash(ctx, params.TokenHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Completion{}, auth.ErrNotFound
		}
		return auth.Completion{}, err
	}
	agent, err := q.GetAgentForRefresh(ctx, pre.AgentID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Completion{}, auth.ErrAgentRevoked
		}
		return auth.Completion{}, err
	}
	row, err := q.GetRefreshTokenByHashForUpdate(ctx, params.TokenHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.Completion{}, auth.ErrNotFound
		}
		return auth.Completion{}, err
	}

	// Reuse takes precedence over current agent status: a replayed used token
	// always kills the family; it freezes + emits agent.frozen only when the
	// agent was still active.
	if row.UsedAt.Valid {
		frozenNow := false
		if agent.Status == "active" {
			rows, err := q.FreezeAgentForRefreshReuse(ctx, FreezeAgentForRefreshReuseParams{
				ID:           agent.ID,
				FrozenReason: nullableText("REFRESH_REUSE"),
			})
			if err != nil {
				return auth.Completion{}, err
			}
			if rows > 0 {
				frozenNow = true
				payload, err := json.Marshal(struct {
					Reason   string `json:"reason"`
					FamilyID string `json:"family_id"`
				}{Reason: "REFRESH_REUSE", FamilyID: row.FamilyID})
				if err != nil {
					return auth.Completion{}, err
				}
				if err := q.InsertEvent(ctx, InsertEventParams{
					WalletID:  agent.WalletID,
					AgentID:   nullableText(agent.ID),
					Type:      "agent.frozen",
					Payload:   payload,
					CreatedAt: ts(params.Now),
				}); err != nil {
					return auth.Completion{}, err
				}
				if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
					AgentID:      nullableText(agent.ID),
					UserID:       pgtype.Text{},
					Action:       "agent.frozen",
					ParamsDigest: nil,
					Result:       nullableText("REFRESH_REUSE"),
					CreatedAt:    ts(params.Now),
				}); err != nil {
					return auth.Completion{}, err
				}
			}
		}
		if err := q.RevokeRefreshFamily(ctx, RevokeRefreshFamilyParams{
			FamilyID: row.FamilyID,
			UsedAt:   ts(params.Now),
		}); err != nil {
			return auth.Completion{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return auth.Completion{}, err
		}
		if frozenNow {
			return auth.Completion{}, auth.ErrRefreshReuse
		}
		if agent.Status == "frozen" {
			return auth.Completion{}, auth.ErrAgentFrozen
		}
		return auth.Completion{}, auth.ErrAgentRevoked
	}

	switch agent.Status {
	case "frozen":
		return auth.Completion{}, auth.ErrAgentFrozen
	case "revoked":
		return auth.Completion{}, auth.ErrAgentRevoked
	case "active":
	default:
		return auth.Completion{}, auth.ErrAgentRevoked
	}

	if !params.Now.Before(timeFrom(row.ExpiresAt)) {
		return auth.Completion{}, auth.ErrTokenExpired
	}
	policyRow, err := q.GetLatestPolicyForAgent(ctx, agent.ID)
	if err != nil {
		return auth.Completion{}, err
	}
	if _, err := policy.Parse(policyRow.Body); err != nil {
		return auth.Completion{}, err
	}
	if err := q.MarkRefreshTokenUsed(ctx, MarkRefreshTokenUsedParams{
		TokenHash: row.TokenHash,
		UsedAt:    ts(params.Now),
	}); err != nil {
		return auth.Completion{}, err
	}
	if err := q.InsertAccessToken(ctx, InsertAccessTokenParams{
		TokenHash: params.AccessTokenHash,
		AgentID:   agent.ID,
		Scopes:    row.Scopes,
		ExpiresAt: ts(params.AccessExpiresAt),
	}); err != nil {
		return auth.Completion{}, err
	}
	if err := q.InsertRefreshToken(ctx, InsertRefreshTokenParams{
		TokenHash: params.RefreshTokenHash,
		AgentID:   agent.ID,
		FamilyID:  row.FamilyID,
		Scopes:    row.Scopes,
		ExpiresAt: ts(params.RefreshExpiresAt),
	}); err != nil {
		return auth.Completion{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(agent.ID),
		UserID:       pgtype.Text{},
		Action:       "oauth.refresh.rotated",
		ParamsDigest: nil,
		Result:       nullableText("rotated"),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return auth.Completion{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return auth.Completion{}, err
	}
	return auth.Completion{
		AgentID:       agent.ID,
		Scopes:        append([]string(nil), row.Scopes...),
		PolicyVersion: int(policyRow.Version),
		PolicyBody:    policyRow.Body,
	}, nil
}

// CreateUserWithPasskey implements approval.Store. The initial one-time
// recovery-code hashes are inserted in the same transaction (AUTH-X); no
// plaintext code is ever stored.
func (s *Store) CreateUserWithPasskey(ctx context.Context, userID string, cred webauthn.Credential, recoveryCodeHashes [][]byte, createdAt time.Time) error {
	credJSON, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	if err := q.InsertUser(ctx, InsertUserParams{ID: userID, CreatedAt: ts(createdAt)}); err != nil {
		return err
	}
	if err := q.InsertPasskey(ctx, InsertPasskeyParams{
		ID:         cred.ID,
		UserID:     userID,
		PublicKey:  cred.PublicKey,
		SignCount:  int64(cred.Authenticator.SignCount),
		CreatedAt:  ts(createdAt),
		Credential: credJSON,
	}); err != nil {
		return err
	}
	if err := insertRecoveryHashes(ctx, q, userID, recoveryCodeHashes, createdAt); err != nil {
		return err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		UserID:    nullableText(userID),
		Action:    "user.passkey_registered",
		Result:    nullableText("recovery_codes_issued"),
		CreatedAt: ts(createdAt),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func insertRecoveryHashes(ctx context.Context, q *Queries, userID string, hashes [][]byte, now time.Time) error {
	if len(hashes) == 0 {
		return errors.New("approval: recovery code hashes are required")
	}
	for _, hash := range hashes {
		if len(hash) != 32 {
			return errors.New("approval: recovery code hash must be 32 bytes")
		}
		rows, err := q.InsertRecoveryCode(ctx, InsertRecoveryCodeParams{
			UserID:    userID,
			CodeHash:  hash,
			CreatedAt: ts(now),
		})
		if err != nil {
			return err
		}
		if rows != 1 {
			return errors.New("approval: duplicate recovery code hash")
		}
	}
	return nil
}

// SetRecoveryCodes implements approval.Store atomically: revoke every unused
// old code and insert the new hashes, plus one audit row (no code material).
func (s *Store) SetRecoveryCodes(ctx context.Context, userID string, recoveryCodeHashes [][]byte, now time.Time) error {
	return s.rotateRecoveryCodes(ctx, userID, nil, recoveryCodeHashes, now)
}

// RotateRecoveryCodes checks the highest recovery_codes.id under the user row
// lock before applying the same revoke+insert logic as SetRecoveryCodes
// (C4-04 expected state).
func (s *Store) RotateRecoveryCodes(ctx context.Context, userID string, expectedHighestID int64, recoveryCodeHashes [][]byte, now time.Time) error {
	return s.rotateRecoveryCodes(ctx, userID, &expectedHighestID, recoveryCodeHashes, now)
}

func (s *Store) rotateRecoveryCodes(ctx context.Context, userID string, expectedHighestID *int64, recoveryCodeHashes [][]byte, now time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	// Lock the user row first: two concurrent regenerations serialize so the
	// revoke+insert pairs never interleave.
	if _, err := q.GetUserForUpdate(ctx, userID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrNotFound
		}
		return err
	}
	if expectedHighestID != nil {
		highest, err := q.HighestRecoveryCodeIDForUser(ctx, userID)
		if err != nil {
			return err
		}
		if highest != *expectedHighestID {
			return approval.ErrRecoveryCodesChanged
		}
	}
	if _, err := q.RevokeUnusedRecoveryCodes(ctx, RevokeUnusedRecoveryCodesParams{
		Now: ts(now), UserID: userID,
	}); err != nil {
		return err
	}
	if err := insertRecoveryHashes(ctx, q, userID, recoveryCodeHashes, now); err != nil {
		return err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		UserID:    nullableText(userID),
		Action:    "user.recovery_codes_issued",
		Result:    nullableText("issued"),
		CreatedAt: ts(now),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// CountUnusedRecoveryCodes implements approval.Store (C4-04 Settings).
func (s *Store) CountUnusedRecoveryCodes(ctx context.Context, userID string) (int, error) {
	n, err := s.q.CountUnusedRecoveryCodesForUser(ctx, userID)
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// HighestRecoveryCodeID implements approval.Store (C4-04 expected state).
func (s *Store) HighestRecoveryCodeID(ctx context.Context, userID string) (int64, error) {
	return s.q.HighestRecoveryCodeIDForUser(ctx, userID)
}

// ListPasskeysForUser implements approval.Store: non-secret passkey metadata.
func (s *Store) ListPasskeysForUser(ctx context.Context, userID string) ([]approval.PasskeyInfo, error) {
	rows, err := s.q.ListPasskeysByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]approval.PasskeyInfo, 0, len(rows))
	for _, row := range rows {
		out = append(out, approval.PasskeyInfo{
			ID: append([]byte(nil), row.ID...), CreatedAt: timeFrom(row.CreatedAt),
		})
	}
	return out, nil
}

// AddPasskeyForUser implements approval.Store: additional passkey for an
// existing user, locking the user row and writing one audit line.
func (s *Store) AddPasskeyForUser(ctx context.Context, userID string, cred webauthn.Credential, now time.Time) error {
	credJSON, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	if _, err := q.GetUserForUpdate(ctx, userID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrNotFound
		}
		return err
	}
	if err := q.InsertPasskey(ctx, InsertPasskeyParams{
		ID:         cred.ID,
		UserID:     userID,
		PublicKey:  cred.PublicKey,
		SignCount:  int64(cred.Authenticator.SignCount),
		CreatedAt:  ts(now),
		Credential: credJSON,
	}); err != nil {
		return err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		UserID:    nullableText(userID),
		Action:    "user.passkey_added",
		Result:    nullableText("passkey_added"),
		CreatedAt: ts(now),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RemovePasskeyForUser implements approval.Store: lock the user row, count
// passkeys, refuse the last one, delete the matching passkey and audit.
func (s *Store) RemovePasskeyForUser(ctx context.Context, userID string, passkeyID []byte, now time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	if _, err := q.GetUserForUpdate(ctx, userID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrNotFound
		}
		return err
	}
	rows, err := q.ListPasskeysByUser(ctx, userID)
	if err != nil {
		return err
	}
	var target []byte
	for _, pk := range rows {
		if bytes.Equal(pk.ID, passkeyID) {
			target = append([]byte(nil), pk.ID...)
			break
		}
	}
	if target == nil {
		return approval.ErrPasskeyNotFound
	}
	if len(rows) <= 1 {
		return approval.ErrLastPasskey
	}
	deleted, err := q.DeletePasskeyByUser(ctx, DeletePasskeyByUserParams{ID: target, UserID: userID})
	if err != nil {
		return err
	}
	if deleted != 1 {
		return approval.ErrPasskeyNotFound
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		UserID:    nullableText(userID),
		Action:    "user.passkey_removed",
		Result:    nullableText("removed"),
		CreatedAt: ts(now),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// LookupActiveRecoveryCodeByHash implements approval.Store: an unknown or
// already-used code returns ErrRecoveryCodeInvalid (one generic answer).
func (s *Store) LookupActiveRecoveryCodeByHash(ctx context.Context, codeHash []byte) (approval.RecoveryCode, error) {
	row, err := s.q.GetActiveRecoveryCodeByHash(ctx, codeHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return approval.RecoveryCode{}, approval.ErrRecoveryCodeInvalid
		}
		return approval.RecoveryCode{}, err
	}
	return approval.RecoveryCode{ID: row.ID, UserID: row.UserID}, nil
}

// ConsumeRecoveryCodeAndAddPasskey implements approval.Store: one transaction
// marks the unused code used (guarded single-use UPDATE), adds the new
// passkey and writes the audit row. A concurrent second recovery loses with
// ErrRecoveryCodeInvalid and adds no passkey.
func (s *Store) ConsumeRecoveryCodeAndAddPasskey(ctx context.Context, userID string, codeID int64, cred webauthn.Credential, now time.Time) error {
	credJSON, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)
	rows, err := q.ConsumeRecoveryCode(ctx, ConsumeRecoveryCodeParams{
		Now: ts(now), ID: codeID, UserID: userID,
	})
	if err != nil {
		return err
	}
	if rows != 1 {
		return approval.ErrRecoveryCodeInvalid
	}
	if err := q.InsertPasskey(ctx, InsertPasskeyParams{
		ID:         cred.ID,
		UserID:     userID,
		PublicKey:  cred.PublicKey,
		SignCount:  int64(cred.Authenticator.SignCount),
		CreatedAt:  ts(now),
		Credential: credJSON,
	}); err != nil {
		return err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		UserID:    nullableText(userID),
		Action:    "user.passkey_recovered",
		Result:    nullableText("passkey_added"),
		CreatedAt: ts(now),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// GetUser implements approval.Store.
func (s *Store) GetUser(ctx context.Context, userID string) (*approval.User, error) {
	row, err := s.q.GetUser(ctx, userID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, auth.ErrNotFound
		}
		return nil, err
	}
	rows, err := s.q.ListPasskeysByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	creds := make([]webauthn.Credential, 0, len(rows))
	for _, pk := range rows {
		var cred webauthn.Credential
		if err := json.Unmarshal(pk.Credential, &cred); err != nil || len(cred.ID) == 0 || len(cred.PublicKey) == 0 {
			cred = webauthn.Credential{
				ID:        pk.ID,
				PublicKey: pk.PublicKey,
				Authenticator: webauthn.Authenticator{
					SignCount: uint32(pk.SignCount),
				},
			}
		}
		if len(cred.ID) == 0 {
			cred.ID = pk.ID
		}
		if len(cred.PublicKey) == 0 {
			cred.PublicKey = pk.PublicKey
		}
		creds = append(creds, cred)
	}
	return &approval.User{ID: row.ID, Credentials: creds}, nil
}

// UpdatePasskey implements approval.Store.
func (s *Store) UpdatePasskey(ctx context.Context, cred webauthn.Credential) error {
	credJSON, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	return s.q.UpdatePasskeyCredential(ctx, UpdatePasskeyCredentialParams{
		ID:         cred.ID,
		PublicKey:  cred.PublicKey,
		SignCount:  int64(cred.Authenticator.SignCount),
		Credential: credJSON,
	})
}

// GetDeviceRequestByUserCode implements approval.Store.
func (s *Store) GetDeviceRequestByUserCode(ctx context.Context, userCode string) (auth.DeviceRequest, error) {
	row, err := s.q.GetDeviceRequestByUserCode(ctx, userCode)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.DeviceRequest{}, auth.ErrNotFound
		}
		return auth.DeviceRequest{}, err
	}
	return deviceFromFields(row.DeviceCodeHash, row.UserCode, row.AgentName, row.AgentPubkey,
		row.RequesterIp, row.Status, row.AgentID, row.ExpiresAt, row.CreatedAt, row.Scopes), nil
}

// ListWalletsByUser implements approval.Store.
func (s *Store) ListWalletsByUser(ctx context.Context, userID string) ([]approval.Wallet, error) {
	rows, err := s.q.ListWalletsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]approval.Wallet, 0, len(rows))
	for _, row := range rows {
		out = append(out, approval.Wallet{
			ID: row.ID, RegionID: row.RegionID, Currency: row.Currency,
			Balance: row.Balance, Held: row.Held,
		})
	}
	return out, nil
}

// GetWalletForUser implements approval.Store.
func (s *Store) GetWalletForUser(ctx context.Context, userID, walletID string) (approval.Wallet, error) {
	row, err := s.q.GetWalletForUser(ctx, GetWalletForUserParams{ID: walletID, UserID: userID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return approval.Wallet{}, approval.ErrWalletNotFound
		}
		return approval.Wallet{}, err
	}
	return approval.Wallet{
		ID: row.ID, RegionID: row.RegionID, Currency: row.Currency,
		Balance: row.Balance, Held: row.Held,
	}, nil
}

// ApproveDeviceRequest implements approval.Store atomically under a row lock.
func (s *Store) ApproveDeviceRequest(ctx context.Context, params approval.ApproveParams) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	row, err := q.GetDeviceRequestByUserCodeForUpdate(ctx, params.UserCode)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrNotFound
		}
		return err
	}
	if row.Status != auth.StatusPending {
		return approval.ErrDeviceNotPending
	}
	if !params.Now.Before(timeFrom(row.ExpiresAt)) {
		return approval.ErrDeviceExpired
	}
	if _, err := q.GetWalletForUser(ctx, GetWalletForUserParams{ID: params.WalletID, UserID: params.UserID}); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return approval.ErrWalletNotFound
		}
		return err
	}
	if err := q.InsertAgent(ctx, InsertAgentParams{
		ID:          params.AgentID,
		WalletID:    params.WalletID,
		DisplayName: row.AgentName,
		Pubkey:      row.AgentPubkey,
		KeyFp:       auth.KeyFingerprint(row.AgentPubkey),
		Status:      "active",
		CreatedAt:   ts(params.Now),
	}); err != nil {
		return err
	}
	if err := q.InsertPolicy(ctx, InsertPolicyParams{
		ID:         params.PolicyID,
		Version:    int32(params.PolicyVersion),
		AgentID:    params.AgentID,
		Body:       params.PolicyBody,
		BodyHash:   params.PolicyHash[:],
		ApprovedAt: ts(params.Now),
	}); err != nil {
		return err
	}
	if err := q.ApproveDeviceRequest(ctx, ApproveDeviceRequestParams{
		UserCode: params.UserCode,
		AgentID:  nullableText(params.AgentID),
		Scopes:   params.Scopes,
	}); err != nil {
		return err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(params.AgentID),
		UserID:       nullableText(params.UserID),
		Action:       "device.approved",
		ParamsDigest: params.PolicyHash[:],
		Result:       nullableText("approved"),
		CreatedAt:    ts(params.Now),
	}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
