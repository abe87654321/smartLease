package db

// Payout stub (B3-08, IMPLEMENTATION §6.16, SI-39): the request-recording
// implementation of lessor.PayoutRail. It writes ONE row (payouts, status
// 'pending'), ONE event (payout.requested) and ONE audit row in a single
// transaction, and commits. It never touches lessor_accounts, the ledger
// or any wallet — no real money moves here (the stub never debits the
// owner balance, §6.16), and nothing in the repository transitions the
// row out of 'pending' (no automatic payout; a real rail is a launch-gate
// task that lands behind the same interface).

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/money"
)

// PayoutStub implements lessor.PayoutRail by recording the request.
type PayoutStub struct {
	store *Store
}

// NewPayoutStub builds the stub rail over the store's pool.
func NewPayoutStub(store *Store) *PayoutStub {
	return &PayoutStub{store: store}
}

// RequestPayout implements lessor.PayoutRail: payouts row 'pending' +
// payout.requested event + audit row in one transaction. It moves no money.
//
// Dedupe (B3-09, §6.16): one payouts row per (owner, idempotency_key). A
// request whose key is already recorded returns the existing record and
// writes nothing (a re-posted owner-console form is an idempotent replay).
// The 0027 unique index is the concurrent backstop: a racing insert that wins
// the key surfaces as a 23505, which is answered by re-reading the recorded
// row (never a 500, never a second row).
func (s *PayoutStub) RequestPayout(ctx context.Context, in lessor.PayoutRequest) (lessor.PayoutRecord, error) {
	if s.store == nil {
		return lessor.PayoutRecord{}, fmt.Errorf("db: payout stub: store is required")
	}
	if err := in.Amount.CheckCurrency(money.Currency(in.Currency)); err != nil {
		return lessor.PayoutRecord{}, err
	}
	// Fast-path dedupe: a key already recorded returns the existing record
	// outside any transaction (a replay never re-writes the event/audit).
	if existing, err := s.lookupByDedupeKey(ctx, in.OwnerID, in.IdempotencyKey); err != nil {
		return lessor.PayoutRecord{}, err
	} else if existing != nil {
		return *existing, nil
	}

	tx, err := s.store.pool.Begin(ctx)
	if err != nil {
		return lessor.PayoutRecord{}, fmt.Errorf("db: payout begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := New(tx)

	id, err := newPayoutID(in.Now)
	if err != nil {
		return lessor.PayoutRecord{}, err
	}
	row, err := q.InsertPayout(ctx, InsertPayoutParams{
		ID:             id,
		OwnerID:        in.OwnerID,
		RegionID:       in.RegionID,
		Currency:       in.Currency,
		Amount:         in.Amount.ValueString(),
		IdempotencyKey: nullableText(in.IdempotencyKey),
		CreatedAt:      ts(in.Now),
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" &&
			pgErr.ConstraintName == "payouts_owner_idem_idx" {
			// A racing request with the same key won the insert: re-read the
			// recorded row and return it (the idempotent replay).
			if existing, lerr := s.lookupByDedupeKey(ctx, in.OwnerID, in.IdempotencyKey); lerr != nil {
				return lessor.PayoutRecord{}, lerr
			} else if existing != nil {
				return *existing, nil
			}
		}
		return lessor.PayoutRecord{}, fmt.Errorf("db: payout insert: %w", err)
	}

	// The event payload is server-built only (hard rule 7): the request's
	// own identifiers and the exact amount — no agent-supplied text.
	payload, err := json.Marshal(struct {
		PayoutID string       `json:"payout_id"`
		OwnerID  string       `json:"owner_id"`
		RegionID string       `json:"region_id"`
		Currency string       `json:"currency"`
		Amount   money.Amount `json:"amount"`
		Status   string       `json:"status"`
	}{
		PayoutID: id, OwnerID: in.OwnerID, RegionID: in.RegionID,
		Currency: in.Currency, Amount: in.Amount, Status: lessor.PayoutStatusPending,
	})
	if err != nil {
		return lessor.PayoutRecord{}, fmt.Errorf("db: payout event payload: %w", err)
	}
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  in.WalletID,
		AgentID:   nullableText(in.AgentID),
		Type:      "payout.requested",
		Payload:   payload,
		CreatedAt: ts(in.Now),
	}); err != nil {
		return lessor.PayoutRecord{}, fmt.Errorf("db: payout event: %w", err)
	}
	digest := sha256.Sum256(payload)
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      nullableText(in.AgentID),
		UserID:       nullableText(in.OwnerID),
		Action:       "payout.requested",
		ParamsDigest: digest[:],
		Result:       nullableText(id),
		CreatedAt:    ts(in.Now),
	}); err != nil {
		return lessor.PayoutRecord{}, fmt.Errorf("db: payout audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return lessor.PayoutRecord{}, fmt.Errorf("db: payout commit: %w", err)
	}

	amount, err := money.Parse(row.Amount, row.Currency)
	if err != nil {
		return lessor.PayoutRecord{}, fmt.Errorf("db: payout amount: %w", err)
	}
	return lessor.PayoutRecord{
		ID:        row.ID,
		OwnerID:   row.OwnerID,
		RegionID:  row.RegionID,
		Currency:  row.Currency,
		Amount:    amount,
		Status:    row.Status,
		CreatedAt: timeFrom(row.CreatedAt),
	}, nil
}

// lookupByDedupeKey returns the recorded payout for one (owner, key), or nil
// when no such row exists (a fresh request). It is the fast-path dedupe read
// and the 23505 recovery read for RequestPayout.
func (s *PayoutStub) lookupByDedupeKey(ctx context.Context, ownerID, key string) (*lessor.PayoutRecord, error) {
	if strings.TrimSpace(key) == "" {
		return nil, nil
	}
	row, err := s.store.q.GetPayoutByIDempotencyKey(ctx, GetPayoutByIDempotencyKeyParams{
		OwnerID: ownerID, IdempotencyKey: nullableText(key),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("db: payout dedupe lookup: %w", err)
	}
	amount, err := money.Parse(row.Amount, row.Currency)
	if err != nil {
		return nil, fmt.Errorf("db: payout dedupe amount: %w", err)
	}
	rec := lessor.PayoutRecord{
		ID: row.ID, OwnerID: row.OwnerID, RegionID: row.RegionID,
		Currency: row.Currency, Amount: amount, Status: row.Status,
		CreatedAt: timeFrom(row.CreatedAt),
	}
	return &rec, nil
}

// newPayoutID generates a 'po_…' payout id (the same time + random scheme
// as the lease/billing id helpers — 6 timestamp bytes + 10 random bytes,
// standard base32, no padding).
func newPayoutID(now time.Time) (string, error) {
	var raw [16]byte
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(now.UnixMilli()))
	copy(raw[:6], ms[2:])
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("db: generate payout id: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
	return "po_" + enc, nil
}
