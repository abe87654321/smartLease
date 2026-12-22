// Ledger append mechanics, owned by the db layer.
//
// internal/ledger is the domain package (hash definition, verification,
// public Entry/Append API) and imports this package; the domain stores
// inside this package (the lessor retirement fan-out, B3-07) must chain
// entries from within their own transactions WITHOUT importing
// internal/ledger (that would be an import cycle: ledger -> db). So the
// mechanics — region check, per-region advisory lock, tail read, chained
// hash, insert — live here, exactly once, and ledger.Append delegates here. The hash formula itself (IMPLEMENTATION.md §6.7) is
// shared: ledger.ComputeHash is a one-line wrapper over ComputeLedgerHash.

package db

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/canonjson"
)

var (
	// ErrLedgerInvalidInput is returned for malformed append inputs.
	// ledger.Append surfaces it as ledger.ErrInvalidInput.
	ErrLedgerInvalidInput = errors.New("db: ledger invalid input")
	// ErrLedgerUnknownRegion is returned when appending to a region that
	// does not exist in the regions table. ledger.Append surfaces it as
	// ledger.ErrUnknownRegion.
	ErrLedgerUnknownRegion = errors.New("db: ledger unknown region")
	// ErrLedgerSeqOverflow is returned when the region's chain has reached
	// math.MaxInt64. ledger.Append surfaces it as a *ledger.ChainError.
	ErrLedgerSeqOverflow = errors.New("db: ledger seq overflow")
)

// LedgerSeqOverflowError carries the region and the overflowing seq so the
// caller can build its own chain error.
type LedgerSeqOverflowError struct {
	RegionID string
	Seq      int64
}

func (e *LedgerSeqOverflowError) Error() string {
	return fmt.Sprintf("db: ledger chain broken for region %s at seq %d: seq overflow", e.RegionID, e.Seq)
}

func (e *LedgerSeqOverflowError) Unwrap() error { return ErrLedgerSeqOverflow }

// LedgerAppendInput is the caller-supplied data for a new ledger entry
// (same fields as ledger.AppendInput).
type LedgerAppendInput struct {
	RegionID  string
	Kind      string
	RefID     string
	Body      json.RawMessage
	CreatedAt time.Time
	// OwnerID is set only by the B3-08 owner revenue entries
	// (owner.revenue_accrual / owner.revenue_reversal); empty stores NULL.
	// It is not part of the entry hash (the chain formula stays §6.7).
	OwnerID string
}

// LedgerAppendResult is the newly appended entry.
type LedgerAppendResult struct {
	RegionID  string
	Seq       int64
	Kind      string
	RefID     string
	Body      json.RawMessage
	PrevHash  [32]byte
	Hash      [32]byte
	CreatedAt time.Time
}

// ComputeLedgerHash computes the ledger entry hash defined by
// IMPLEMENTATION.md §6.7: sha256(prev_hash || be64(seq) || JCS({body,
// created_at, kind, ref_id})). Body is canonicalized with RFC 8785 (JCS);
// timestamps are normalized to UTC and truncated to PostgreSQL timestamptz
// microsecond precision. It is the single implementation of the formula —
// ledger.ComputeHash delegates here.
func ComputeLedgerHash(prevHash [32]byte, seq int64, kind, refID string, body json.RawMessage, createdAt time.Time) ([32]byte, error) {
	if seq < 1 {
		return [32]byte{}, fmt.Errorf("%w: seq must be >= 1", ErrLedgerInvalidInput)
	}
	if strings.TrimSpace(kind) == "" || strings.TrimSpace(refID) == "" {
		return [32]byte{}, fmt.Errorf("%w: kind and ref_id are required", ErrLedgerInvalidInput)
	}
	if len(body) == 0 {
		return [32]byte{}, fmt.Errorf("%w: body is required", ErrLedgerInvalidInput)
	}
	if createdAt.IsZero() {
		return [32]byte{}, fmt.Errorf("%w: created_at is required", ErrLedgerInvalidInput)
	}
	canonicalBody, err := canonjson.Canonicalize(body)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: body: %v", ErrLedgerInvalidInput, err)
	}
	payload := struct {
		Body      json.RawMessage `json:"body"`
		CreatedAt time.Time       `json:"created_at"`
		Kind      string          `json:"kind"`
		RefID     string          `json:"ref_id"`
	}{
		Body:      json.RawMessage(canonicalBody),
		CreatedAt: normalizeLedgerTime(createdAt),
		Kind:      kind,
		RefID:     refID,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return [32]byte{}, fmt.Errorf("db: marshal ledger hash payload: %w", err)
	}
	canonical, err := canonjson.Canonicalize(raw)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: payload: %v", ErrLedgerInvalidInput, err)
	}

	buf := make([]byte, 0, len(prevHash)+8+len(canonical))
	buf = append(buf, prevHash[:]...)
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], uint64(seq))
	buf = append(buf, seqBytes[:]...)
	buf = append(buf, canonical...)
	return sha256.Sum256(buf), nil
}

// AppendLedgerEntry appends one entry to the region's ledger inside tx. It
// verifies the region exists, serializes appends per region with a
// transaction-scoped advisory lock (needed for the genesis entry where no
// row exists to lock), re-reads the tail (a plain SELECT — the advisory
// lock is the serializer; a row-locking clause would need UPDATE privilege
// that the append-only app role does not have, per migration 0018), computes
// the chained hash and inserts the row. It must run in the same transaction
// as the state change the entry records.
//
// Lock ordering contract: callers that also lock wallet or lease rows must
// acquire those locks before calling AppendLedgerEntry. It takes the
// per-region advisory lock and then reads the ledger tail; never acquire a
// wallet/lease lock after calling it in the same transaction.
func AppendLedgerEntry(ctx context.Context, tx DBTX, in LedgerAppendInput) (LedgerAppendResult, error) {
	if tx == nil {
		return LedgerAppendResult{}, fmt.Errorf("%w: transaction is required", ErrLedgerInvalidInput)
	}
	if strings.TrimSpace(in.RegionID) == "" {
		return LedgerAppendResult{}, fmt.Errorf("%w: region_id is required", ErrLedgerInvalidInput)
	}
	if strings.TrimSpace(in.Kind) == "" || strings.TrimSpace(in.RefID) == "" {
		return LedgerAppendResult{}, fmt.Errorf("%w: kind and ref_id are required", ErrLedgerInvalidInput)
	}
	if len(in.Body) == 0 {
		return LedgerAppendResult{}, fmt.Errorf("%w: body is required", ErrLedgerInvalidInput)
	}
	if in.CreatedAt.IsZero() {
		return LedgerAppendResult{}, fmt.Errorf("%w: created_at is required", ErrLedgerInvalidInput)
	}
	canonicalBody, err := canonjson.Canonicalize(in.Body)
	if err != nil {
		return LedgerAppendResult{}, fmt.Errorf("%w: body: %v", ErrLedgerInvalidInput, err)
	}
	createdAt := normalizeLedgerTime(in.CreatedAt)
	q := New(tx)

	exists, err := q.RegionExists(ctx, in.RegionID)
	if err != nil {
		return LedgerAppendResult{}, fmt.Errorf("db: ledger check region: %w", err)
	}
	if !exists {
		return LedgerAppendResult{}, fmt.Errorf("%w: %q", ErrLedgerUnknownRegion, in.RegionID)
	}
	if err := q.LockLedgerRegion(ctx, in.RegionID); err != nil {
		return LedgerAppendResult{}, fmt.Errorf("db: ledger lock region: %w", err)
	}

	var seq int64 = 1
	var prevHash [32]byte
	last, err := q.GetLastLedgerEntry(ctx, in.RegionID)
	switch {
	case err == nil:
		if last.Seq == math.MaxInt64 {
			return LedgerAppendResult{}, &LedgerSeqOverflowError{RegionID: in.RegionID, Seq: last.Seq}
		}
		seq = last.Seq + 1
		prevHash, err = ledgerHashFromBytes(last.Hash)
		if err != nil {
			return LedgerAppendResult{}, err
		}
	case errors.Is(err, pgx.ErrNoRows):
		// Genesis entry.
	default:
		return LedgerAppendResult{}, fmt.Errorf("db: ledger read tail: %w", err)
	}

	hash, err := ComputeLedgerHash(prevHash, seq, in.Kind, in.RefID, canonicalBody, createdAt)
	if err != nil {
		return LedgerAppendResult{}, err
	}
	// owner_id is stored as NULL for every non-owner entry (pre-B3 rows and
	// all renter-side money entries); an FK to users makes '' fail closed.
	var ownerID pgtype.Text
	if strings.TrimSpace(in.OwnerID) != "" {
		ownerID = pgtype.Text{String: in.OwnerID, Valid: true}
	}
	if err := q.InsertLedgerEntry(ctx, InsertLedgerEntryParams{
		RegionID:  in.RegionID,
		Seq:       seq,
		Kind:      in.Kind,
		RefID:     in.RefID,
		PrevHash:  ledgerHashBytes(prevHash),
		Hash:      ledgerHashBytes(hash),
		CreatedAt: pgtype.Timestamptz{Time: createdAt, Valid: true},
		Body:      string(canonicalBody),
		OwnerID:   ownerID,
	}); err != nil {
		return LedgerAppendResult{}, fmt.Errorf("db: ledger insert entry: %w", err)
	}
	return LedgerAppendResult{
		RegionID:  in.RegionID,
		Seq:       seq,
		Kind:      in.Kind,
		RefID:     in.RefID,
		Body:      append(json.RawMessage(nil), canonicalBody...),
		PrevHash:  prevHash,
		Hash:      hash,
		CreatedAt: createdAt,
	}, nil
}

func ledgerHashFromBytes(b []byte) ([32]byte, error) {
	var out [32]byte
	if len(b) != 32 {
		return out, fmt.Errorf("%w: digest must be 32 bytes, got %d", ErrLedgerInvalidInput, len(b))
	}
	copy(out[:], b)
	return out, nil
}

func ledgerHashBytes(h [32]byte) []byte {
	out := make([]byte, 32)
	copy(out, h[:])
	return out
}

func normalizeLedgerTime(t time.Time) time.Time {
	return t.UTC().Truncate(time.Microsecond)
}
