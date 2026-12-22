// Package ledger implements the append-only, per-region hash-chained ledger.
//
// Entry hash = sha256(prev_hash || be64(seq) || JCS({kind, ref_id, body, created_at}))
// with seq starting at 1 and genesis prev_hash = 32 zero bytes
// (IMPLEMENTATION.md §6.7).
package ledger

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ql/compute-lease/internal/db"
)

var (
	// ErrInvalidInput is returned for malformed append inputs or ranges.
	ErrInvalidInput = errors.New("ledger: invalid input")
	// ErrUnknownRegion is returned when appending to a region that does not
	// exist in the regions table.
	ErrUnknownRegion = errors.New("ledger: unknown region")
	// ErrChainBroken is returned when verification detects a gap, a broken
	// prev_hash link, or a hash mismatch.
	ErrChainBroken = errors.New("ledger: chain verification failed")
)

// ChainError describes the first verification failure in a region's chain.
type ChainError struct {
	RegionID string
	Seq      int64
	Reason   string
}

func (e *ChainError) Error() string {
	if e.RegionID != "" {
		return fmt.Sprintf("ledger chain broken for region %s at seq %d: %s", e.RegionID, e.Seq, e.Reason)
	}
	return fmt.Sprintf("ledger chain broken at seq %d: %s", e.Seq, e.Reason)
}

func (e *ChainError) Unwrap() error { return ErrChainBroken }

// Entry is one ledger record. PrevHash and Hash are 32-byte SHA-256 digests.
type Entry struct {
	RegionID  string
	Seq       int64
	Kind      string
	RefID     string
	Body      json.RawMessage
	PrevHash  [32]byte
	Hash      [32]byte
	CreatedAt time.Time
}

// AppendInput is the caller-supplied data for a new ledger entry.
type AppendInput struct {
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

// ComputeHash computes the ledger entry hash defined by IMPLEMENTATION.md
// §6.7. Body is canonicalized with RFC 8785 (JCS); timestamps are normalized
// to UTC and truncated to PostgreSQL timestamptz microsecond precision. The
// formula itself lives once in db.ComputeLedgerHash (the db layer owns the
// append mechanics; see internal/db/ledger_append.go).
func ComputeHash(prevHash [32]byte, seq int64, kind, refID string, body json.RawMessage, createdAt time.Time) ([32]byte, error) {
	h, err := db.ComputeLedgerHash(prevHash, seq, kind, refID, body, createdAt)
	if err != nil {
		return [32]byte{}, ledgerizeDBError(err)
	}
	return h, nil
}

// Append appends an entry to the region's ledger inside tx. It verifies the
// region exists, serializes appends per region with a transaction-scoped
// advisory lock (needed for the genesis entry where no row exists to lock),
// re-reads the tail (a plain SELECT — the advisory lock is the serializer;
// a row-locking clause would need UPDATE privilege the append-only app role
// does not have), computes the chained hash and inserts the row. It must run
// in the same transaction as the state change the entry records.
//
// Lock ordering contract: callers that also lock wallet or lease rows must
// acquire those locks before calling Append. Append takes the per-region
// advisory lock and then reads the ledger tail; never acquire a wallet/lease
// lock after calling Append in the same transaction.
func Append(ctx context.Context, tx pgx.Tx, in AppendInput) (Entry, error) {
	if tx == nil {
		return Entry{}, fmt.Errorf("%w: transaction is required", ErrInvalidInput)
	}
	if strings.TrimSpace(in.RegionID) == "" {
		return Entry{}, fmt.Errorf("%w: region_id is required", ErrInvalidInput)
	}
	if strings.TrimSpace(in.Kind) == "" || strings.TrimSpace(in.RefID) == "" {
		return Entry{}, fmt.Errorf("%w: kind and ref_id are required", ErrInvalidInput)
	}
	if len(in.Body) == 0 {
		return Entry{}, fmt.Errorf("%w: body is required", ErrInvalidInput)
	}
	if in.CreatedAt.IsZero() {
		return Entry{}, fmt.Errorf("%w: created_at is required", ErrInvalidInput)
	}
	res, err := db.AppendLedgerEntry(ctx, tx, db.LedgerAppendInput{
		RegionID:  in.RegionID,
		Kind:      in.Kind,
		RefID:     in.RefID,
		Body:      in.Body,
		CreatedAt: in.CreatedAt,
		OwnerID:   in.OwnerID,
	})
	if err != nil {
		return Entry{}, ledgerizeDBError(err)
	}
	return Entry{
		RegionID:  res.RegionID,
		Seq:       res.Seq,
		Kind:      res.Kind,
		RefID:     res.RefID,
		Body:      res.Body,
		PrevHash:  res.PrevHash,
		Hash:      res.Hash,
		CreatedAt: res.CreatedAt,
	}, nil
}

// ledgerizeDBError maps the db-layer append sentinels back onto the ledger
// package's public errors so ledger's API contract is unchanged.
func ledgerizeDBError(err error) error {
	var overflow *db.LedgerSeqOverflowError
	switch {
	case errors.As(err, &overflow):
		return &ChainError{RegionID: overflow.RegionID, Seq: overflow.Seq, Reason: "seq overflow"}
	case errors.Is(err, db.ErrLedgerUnknownRegion):
		return fmt.Errorf("%w: %s", ErrUnknownRegion, strings.TrimPrefix(err.Error(), "db: "))
	case errors.Is(err, db.ErrLedgerInvalidInput):
		return fmt.Errorf("%w: %s", ErrInvalidInput, strings.TrimPrefix(err.Error(), "db: "))
	}
	return err
}

// VerifyChain verifies a complete chain beginning at genesis (seq 1 with a
// 32-zero-byte prev_hash). An empty slice is a valid empty chain.
func VerifyChain(entries []Entry) error {
	if len(entries) == 0 {
		return nil
	}
	return VerifyRange(entries, 1, [32]byte{})
}

// VerifyRange verifies entries starting at startSeq and anchored to
// startPrevHash. It requires gapless sequential seq values, matching
// prev_hash links, a single region across all entries, and recomputed hashes.
func VerifyRange(entries []Entry, startSeq int64, startPrevHash [32]byte) error {
	if startSeq < 1 {
		return fmt.Errorf("%w: start seq must be >= 1", ErrInvalidInput)
	}
	if len(entries) == 0 {
		return &ChainError{Seq: startSeq, Reason: "no entries"}
	}
	var regionID string
	expectedPrev := startPrevHash
	for i := range entries {
		e := entries[i]
		wantSeq := startSeq + int64(i)
		if e.RegionID == "" {
			return &ChainError{Seq: e.Seq, Reason: "missing region_id"}
		}
		if i == 0 {
			regionID = e.RegionID
		} else if e.RegionID != regionID {
			return &ChainError{RegionID: e.RegionID, Seq: e.Seq, Reason: fmt.Sprintf("cross-region entry in %s chain", regionID)}
		}
		if e.Seq != wantSeq {
			return &ChainError{RegionID: e.RegionID, Seq: wantSeq, Reason: fmt.Sprintf("expected seq %d, got %d", wantSeq, e.Seq)}
		}
		if subtle.ConstantTimeCompare(e.PrevHash[:], expectedPrev[:]) != 1 {
			return &ChainError{RegionID: e.RegionID, Seq: e.Seq, Reason: "prev_hash mismatch"}
		}
		wantHash, err := ComputeHash(e.PrevHash, e.Seq, e.Kind, e.RefID, e.Body, e.CreatedAt)
		if err != nil {
			return &ChainError{RegionID: e.RegionID, Seq: e.Seq, Reason: fmt.Sprintf("invalid entry: %v", err)}
		}
		if subtle.ConstantTimeCompare(wantHash[:], e.Hash[:]) != 1 {
			return &ChainError{RegionID: e.RegionID, Seq: e.Seq, Reason: "hash mismatch"}
		}
		expectedPrev = e.Hash
	}
	return nil
}

// VerifyRegion loads and verifies entries in [fromSeq, toSeq] for regionID
// from the database. Every seq in the requested range must exist (a range
// past the chain tail is a chain error, not a vacuously valid sub-chain). For
// ranges starting after seq 1, the stored predecessor entry (fromSeq-1)
// provides the anchor prev_hash.
func VerifyRegion(ctx context.Context, dbx db.DBTX, regionID string, fromSeq, toSeq int64) error {
	if dbx == nil {
		return fmt.Errorf("%w: database handle is required", ErrInvalidInput)
	}
	if strings.TrimSpace(regionID) == "" {
		return fmt.Errorf("%w: region_id is required", ErrInvalidInput)
	}
	if fromSeq < 1 || toSeq < fromSeq {
		return fmt.Errorf("%w: require 1 <= from <= to", ErrInvalidInput)
	}
	q := db.New(dbx)
	rows, err := q.ListLedgerEntries(ctx, db.ListLedgerEntriesParams{
		RegionID: regionID,
		Seq:      fromSeq,
		Seq_2:    toSeq,
	})
	if err != nil {
		return fmt.Errorf("ledger: list entries: %w", err)
	}
	wantCount := toSeq - fromSeq + 1
	if int64(len(rows)) != wantCount {
		missingSeq := fromSeq
		for i, row := range rows {
			want := fromSeq + int64(i)
			if row.Seq != want {
				missingSeq = want
				break
			}
			missingSeq = want + 1
		}
		reason := fmt.Sprintf("chain shorter than requested range: have %d of %d entries", len(rows), wantCount)
		if len(rows) > 0 && rows[0].Seq == fromSeq {
			reason = fmt.Sprintf("missing entries in requested range: have %d of %d entries", len(rows), wantCount)
		}
		return &ChainError{RegionID: regionID, Seq: missingSeq, Reason: reason}
	}
	entries := make([]Entry, 0, len(rows))
	for _, row := range rows {
		entry, err := entryFromRow(row)
		if err != nil {
			return fmt.Errorf("ledger: row %s/%d: %w", row.RegionID, row.Seq, err)
		}
		if entry.RegionID != regionID {
			return &ChainError{RegionID: entry.RegionID, Seq: entry.Seq, Reason: fmt.Sprintf("entry belongs to region %s, want %s", entry.RegionID, regionID)}
		}
		entries = append(entries, entry)
	}

	var prevHash [32]byte
	if fromSeq > 1 {
		prior, err := q.GetLedgerEntryBySeq(ctx, db.GetLedgerEntryBySeqParams{
			RegionID: regionID,
			Seq:      fromSeq - 1,
		})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return &ChainError{RegionID: regionID, Seq: fromSeq, Reason: fmt.Sprintf("missing predecessor seq %d", fromSeq-1)}
			}
			return fmt.Errorf("ledger: read predecessor: %w", err)
		}
		prevHash, err = hashFromBytes(prior.Hash)
		if err != nil {
			return err
		}
	}
	return VerifyRange(entries, fromSeq, prevHash)
}

// VerifyRegionTail verifies the complete chain of regionID from genesis to
// its current tail without taking row locks (safe for periodic worker checks).
// An empty chain is valid and returns tail 0.
func VerifyRegionTail(ctx context.Context, dbx db.DBTX, regionID string) (int64, error) {
	if dbx == nil {
		return 0, fmt.Errorf("%w: database handle is required", ErrInvalidInput)
	}
	if strings.TrimSpace(regionID) == "" {
		return 0, fmt.Errorf("%w: region_id is required", ErrInvalidInput)
	}
	q := db.New(dbx)
	tail, err := q.GetLedgerTailSeq(ctx, regionID)
	if err != nil {
		return 0, fmt.Errorf("ledger: read tail seq: %w", err)
	}
	if tail <= 0 {
		return 0, nil
	}
	if err := VerifyRegion(ctx, dbx, regionID, 1, tail); err != nil {
		return tail, err
	}
	return tail, nil
}

func entryFromRow(row db.LedgerEntry) (Entry, error) {
	prevHash, err := hashFromBytes(row.PrevHash)
	if err != nil {
		return Entry{}, err
	}
	hash, err := hashFromBytes(row.Hash)
	if err != nil {
		return Entry{}, err
	}
	var createdAt time.Time
	if row.CreatedAt.Valid {
		createdAt = row.CreatedAt.Time.UTC()
	}
	return Entry{
		RegionID:  row.RegionID,
		Seq:       row.Seq,
		Kind:      row.Kind,
		RefID:     row.RefID,
		Body:      append(json.RawMessage(nil), row.Body...),
		PrevHash:  prevHash,
		Hash:      hash,
		CreatedAt: createdAt,
	}, nil
}

func hashFromBytes(b []byte) ([32]byte, error) {
	var out [32]byte
	if len(b) != 32 {
		return out, fmt.Errorf("%w: digest must be 32 bytes, got %d", ErrChainBroken, len(b))
	}
	copy(out[:], b)
	return out, nil
}
