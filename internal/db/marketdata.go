package db

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/marketdata"
)

// newMarketPriceRefID mints a market_price_refs row id ('mpr_…', 8 random
// bytes — the table-local append-only identity; the version is per pair and
// computed in the import transaction, so the id only needs uniqueness).
func newMarketPriceRefID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("mint market_price_refs id: %w", err)
	}
	return "mpr_" + hex.EncodeToString(buf), nil
}

// ImportMarketPriceVersion implements marketdata.Store atomically: for
// every (region, model) pair in the snapshot, version = MAX+1 for that
// pair, then ONE market_price_refs row — existing versions are NEVER
// touched (no UPDATE/DELETE for the table exists; SI-42). The import
// writes the platform-scoped market_data.updated event (empty wallet id —
// invisible to every wallet-scoped stream, the writeCalendarDrainEvent
// precedent) and the audit row in the SAME transaction.
//
// Prices are exact decimal strings cast to numeric (hard rule 1: never a
// float). A concurrent import of the same version fails the UNIQUE
// (version, region_id, model) constraint — the worker tick holds the
// worker:marketdata.import advisory lock, so this is a fail-closed last
// line of defence, not an expected path.
func (s *Store) ImportMarketPriceVersion(ctx context.Context, p marketdata.ImportParams) (marketdata.ImportResult, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return marketdata.ImportResult{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := s.q.WithTx(tx)

	result := marketdata.ImportResult{Versions: map[string]int{}}
	for _, e := range p.Entries {
		maxVersion, err := q.GetMarketPriceRefVersion(ctx, GetMarketPriceRefVersionParams{
			RegionID: e.RegionID, Model: e.Model,
		})
		if err != nil {
			return marketdata.ImportResult{}, err
		}
		version := maxVersion + 1
		id, err := newMarketPriceRefID()
		if err != nil {
			return marketdata.ImportResult{}, err
		}
		if err := q.InsertMarketPriceRef(ctx, InsertMarketPriceRefParams{
			ID:         id,
			Version:    version,
			Source:     p.SourceLabel,
			AsOf:       ts(p.AsOf),
			RegionID:   e.RegionID,
			Model:      e.Model,
			PriceIn1k:  e.PriceIn1K.String(),
			PriceOut1k: e.PriceOut1K.String(),
			ImportedAt: ts(p.ImportedAt),
		}); err != nil {
			return marketdata.ImportResult{}, err
		}
		result.Imported++
		result.Versions[e.RegionID+"/"+e.Model] = int(version)
	}

	// The import is a platform operation: no acting agent, no single
	// wallet (the rows span regions) — the event carries the empty wallet
	// id and the audit principal is empty too. The payload is
	// server-built identifiers + the source citation (the source label is
	// external text: it is marked untrusted in every client output).
	payload, err := json.Marshal(struct {
		Source   string         `json:"source"`
		AsOf     time.Time      `json:"as_of"`
		Imported int            `json:"imported"`
		Versions map[string]int `json:"versions"`
	}{
		Source:   p.SourceLabel,
		AsOf:     p.AsOf.UTC(),
		Imported: result.Imported,
		Versions: result.Versions,
	})
	if err != nil {
		return marketdata.ImportResult{}, err
	}
	if err := q.InsertEvent(ctx, InsertEventParams{
		WalletID:  "",
		AgentID:   pgtype.Text{},
		Type:      "market_data.updated",
		Payload:   payload,
		CreatedAt: ts(p.ImportedAt),
	}); err != nil {
		return marketdata.ImportResult{}, err
	}
	if err := q.InsertAuditLog(ctx, InsertAuditLogParams{
		AgentID:      pgtype.Text{},
		UserID:       pgtype.Text{},
		Action:       "marketdata.import",
		ParamsDigest: nil,
		Result:       nullableText("imported:" + strconv.Itoa(result.Imported)),
		CreatedAt:    ts(p.ImportedAt),
	}); err != nil {
		return marketdata.ImportResult{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return marketdata.ImportResult{}, err
	}
	return result, nil
}

// ListLatestForRegion implements marketdata.Store (the public catalog
// read): the region's newest entry PER MODEL, exact decimal strings
// (hard rule 1).
func (s *Store) ListLatestForRegion(ctx context.Context, regionID string) ([]marketdata.PriceRef, error) {
	rows, err := s.q.ListRegionLatestMarketPriceRefs(ctx, regionID)
	if err != nil {
		return nil, err
	}
	out := make([]marketdata.PriceRef, 0, len(rows))
	for _, row := range rows {
		out = append(out, marketdata.PriceRef{
			ID:         row.ID,
			Version:    int(row.Version),
			Source:     row.Source,
			AsOf:       timeFrom(row.AsOf),
			RegionID:   regionID,
			Model:      row.Model,
			PriceIn1K:  row.PriceIn1k,
			PriceOut1K: row.PriceOut1k,
			ImportedAt: timeFrom(row.ImportedAt),
		})
	}
	return out, nil
}
