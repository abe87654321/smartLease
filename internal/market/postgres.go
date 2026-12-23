package market

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/perf"
)

// PostgresStore is the PostgreSQL read adapter for the market service.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// NewPostgresStore builds the market read store over the API pool.
func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{pool: pool}
}

func (s *PostgresStore) q() *db.Queries { return db.New(s.pool) }

func ts(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: !t.IsZero()}
}

func timeFrom(t pgtype.Timestamptz) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}

func (s *PostgresStore) WalletRegion(ctx context.Context, walletID string) (string, error) {
	region, err := s.q().GetWalletRegion(ctx, walletID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", fmt.Errorf("market: wallet region not found")
		}
		return "", err
	}
	return region, nil
}

func (s *PostgresStore) LatestSnapshots(ctx context.Context, q SnapshotQuery) ([]Snapshot, error) {
	rows, err := s.q().ListLatestBoardSnapshotsForModel(ctx, db.ListLatestBoardSnapshotsForModelParams{
		RegionID: q.RegionID, Model: q.Model, RequestType: q.RequestType, RecipeID: q.RecipeID,
	})
	if err != nil {
		return nil, err
	}
	out := make([]Snapshot, 0, len(rows))
	for _, row := range rows {
		var board perf.Board
		if err := json.Unmarshal(row.Body, &board); err != nil {
			return nil, fmt.Errorf("market: decode board snapshot %d: %w", row.ID, err)
		}
		computedAt := timeFrom(row.ComputedAt)
		if board.ComputedAt.IsZero() {
			board.ComputedAt = computedAt
		}
		if board.SettingsVersion == "" {
			board.SettingsVersion = row.SettingsVersion
		}
		out = append(out, Snapshot{
			ID: row.ID, RecipeID: row.RecipeID, ComputedAt: computedAt,
			SettingsVersion: row.SettingsVersion, Board: board,
		})
	}
	return out, nil
}

func (s *PostgresStore) ActiveDeployments(ctx context.Context, now time.Time) ([]perf.OfferDeployment, error) {
	rows, err := s.q().ListOfferDeployments(ctx, ts(now))
	if err != nil {
		return nil, err
	}
	out := make([]perf.OfferDeployment, 0, len(rows))
	for _, row := range rows {
		owner := ""
		if row.OwnerID.Valid {
			owner = row.OwnerID.String
		}
		display := ""
		if row.DisplayName.Valid {
			display = row.DisplayName.String
		}
		d := perf.OfferDeployment{
			DeploymentID: row.DeploymentID, NodeID: row.NodeID, NodeClass: row.NodeClass,
			RegionID: row.RegionID, RecipeID: row.RecipeID, Model: row.Model,
			OwnerID: owner, ProviderName: display, Sellable: row.Sellable,
			HealthKnown: row.Up.Valid, HealthUp: row.Up.Bool,
		}
		if row.HealthChangedAt.Valid {
			d.HealthChangedAt = row.HealthChangedAt.Time.UTC()
		}
		if row.HealthCheckedAt.Valid {
			d.HealthCheckedAt = row.HealthCheckedAt.Time.UTC()
		}
		out = append(out, d)
	}
	return out, nil
}

func (s *PostgresStore) WalletContracts(ctx context.Context, q WalletContractsQuery) ([]WalletContract, error) {
	rows, err := s.q().ListWalletMarketContracts(ctx, db.ListWalletMarketContractsParams{
		WalletID: q.WalletID, RegionID: q.RegionID, Model: q.Model,
	})
	if err != nil {
		return nil, err
	}
	out := make([]WalletContract, 0, len(rows))
	for _, row := range rows {
		c := WalletContract{
			RecipeID:          row.RecipeID,
			PreferenceOfferID: row.PreferenceOfferID,
			SessionOfferID:    row.SessionOfferID,
		}
		if row.PreferenceUpdatedAt.Valid {
			t := row.PreferenceUpdatedAt.Time.UTC()
			c.PreferenceUpdatedAt = &t
		}
		if row.SessionOfferAt.Valid {
			t := row.SessionOfferAt.Time.UTC()
			c.SessionCreatedAt = &t
		}
		out = append(out, c)
	}
	return out, nil
}

func (s *PostgresStore) OfferSamples(ctx context.Context, q OfferSamplesQuery) ([]Sample, error) {
	rows, err := s.q().ListPerfSamplesForOfferEvidence(ctx, db.ListPerfSamplesForOfferEvidenceParams{
		OfferID: q.OfferID, RegionID: q.RegionID, RecipeID: q.RecipeID, RequestType: q.RequestType,
		Since: ts(q.Since), Until: ts(q.Until), AfterID: q.AfterID, FetchLimit: int32(q.FetchLimit),
	})
	if err != nil {
		return nil, err
	}
	out := make([]Sample, 0, len(rows))
	for _, row := range rows {
		smp := Sample{
			ID: row.ID, RoundAt: timeFrom(row.RoundAt), StartedAt: timeFrom(row.StartedAt),
			DeploymentID: row.DeploymentID, Outcome: row.Outcome,
		}
		if row.FirstTokenMs.Valid {
			v := int64(row.FirstTokenMs.Int32)
			smp.FirstTokenMS = &v
		}
		if row.TotalMs.Valid {
			v := int64(row.TotalMs.Int32)
			smp.TotalMS = &v
		}
		out = append(out, smp)
	}
	return out, nil
}

func (s *PostgresStore) BoardChanges(ctx context.Context, q BoardChangesQuery) ([]ChangeRow, error) {
	rows, err := s.q().ListBoardChanges(ctx, db.ListBoardChangesParams{
		RegionID: q.RegionID, Model: q.Model, RequestType: q.RequestType,
		BeforeID: q.BeforeID, FetchLimit: int32(q.FetchLimit),
	})
	if err != nil {
		return nil, err
	}
	out := make([]ChangeRow, 0, len(rows))
	for _, row := range rows {
		params := map[string]string{}
		if len(row.ReasonParams) > 0 {
			if err := json.Unmarshal(row.ReasonParams, &params); err != nil {
				return nil, fmt.Errorf("market: decode board change %d reason params: %w", row.ID, err)
			}
		}
		if params == nil {
			params = map[string]string{}
		}
		c := ChangeRow{
			ID: row.ID, At: timeFrom(row.CreatedAt), RecipeID: row.RecipeID, Kind: row.Kind,
			ReasonCode: row.ReasonCode, ReasonText: row.ReasonText, ReasonParams: params,
			SnapshotAfter: row.SnapshotAfter,
		}
		if row.OfferID.Valid {
			v := row.OfferID.String
			c.OfferID = &v
		}
		if row.FromValue.Valid {
			v := row.FromValue.String
			c.FromValue = &v
		}
		if row.ToValue.Valid {
			v := row.ToValue.String
			c.ToValue = &v
		}
		if row.SnapshotBefore.Valid {
			v := row.SnapshotBefore.Int64
			c.SnapshotBefore = &v
		}
		out = append(out, c)
	}
	return out, nil
}

func (s *PostgresStore) OfferProviders(ctx context.Context, q OfferProvidersQuery) ([]OfferProviderRow, error) {
	rows, err := s.q().ListOfferProvidersForModel(ctx, db.ListOfferProvidersForModelParams{
		RegionID: q.RegionID, Model: q.Model,
	})
	if err != nil {
		return nil, err
	}
	out := make([]OfferProviderRow, 0, len(rows))
	for _, row := range rows {
		owner := row.OwnerID
		platform := owner == ""
		out = append(out, OfferProviderRow{
			OfferID:     perf.OfferID(q.RegionID, row.RecipeID, owner),
			RecipeID:    row.RecipeID,
			DisplayName: row.DisplayName,
			Platform:    platform,
		})
	}
	return out, nil
}

func (s *PostgresStore) ResolveOfferFromSamples(ctx context.Context, regionID, offerID string) (*OfferMetaRow, error) {
	row, err := s.q().GetOfferMetaFromSamples(ctx, db.GetOfferMetaFromSamplesParams{
		RegionID: regionID, OfferID: offerID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if perf.OfferID(regionID, row.RecipeID, row.OwnerID) != offerID {
		return nil, nil
	}
	return &OfferMetaRow{
		OfferID: offerID, RecipeID: row.RecipeID, Model: row.Model,
		ProviderName: row.DisplayName, Platform: row.OwnerID == "",
	}, nil
}
