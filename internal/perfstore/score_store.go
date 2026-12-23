package perfstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/routelog"
)

// BoardStore wraps the pool-level reads/writes for the scorer.
type BoardStore struct {
	store *Store
}

// BoardRepo returns the production scorer repository adapter.
func (s *Store) BoardRepo() BoardRepo { return BoardStore{store: s} }

func (b BoardStore) ListBoardKeys(ctx context.Context, now time.Time) ([]BoardKey, error) {
	rows, err := db.New(b.store.pool).ListOfferDeployments(ctx, tsPG(now))
	if err != nil {
		return nil, err
	}
	seen := map[BoardKey]struct{}{}
	for _, row := range rows {
		for _, rt := range []string{perf.RequestChat, perf.RequestCoding, perf.RequestLongDoc} {
			seen[BoardKey{RegionID: row.RegionID, RecipeID: row.RecipeID, Model: row.Model, RequestType: rt}] = struct{}{}
		}
	}
	keys := make([]BoardKey, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].RegionID != keys[j].RegionID {
			return keys[i].RegionID < keys[j].RegionID
		}
		if keys[i].RecipeID != keys[j].RecipeID {
			return keys[i].RecipeID < keys[j].RecipeID
		}
		return keys[i].RequestType < keys[j].RequestType
	})
	return keys, nil
}

func (b BoardStore) LatestBoard(ctx context.Context, key BoardKey) (*BoardSnapshotRef, error) {
	row, err := db.New(b.store.pool).GetLatestBoardSnapshot(ctx, db.GetLatestBoardSnapshotParams{
		RegionID: key.RegionID, RecipeID: key.RecipeID, RequestType: key.RequestType,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	var board perf.Board
	if err := json.Unmarshal(row.Body, &board); err != nil {
		return nil, fmt.Errorf("decode board_snapshot %d: %w", row.ID, err)
	}
	return &BoardSnapshotRef{ID: row.ID, Board: board}, nil
}

func (b BoardStore) LoadBoardInput(ctx context.Context, key BoardKey, now time.Time) (perf.BoardInput, error) {
	q := db.New(b.store.pool)
	rows, err := q.ListOfferDeployments(ctx, tsPG(now))
	if err != nil {
		return perf.BoardInput{}, err
	}
	offerRows := make([]perf.OfferDeployment, 0)
	for _, row := range rows {
		if row.RegionID != key.RegionID || row.RecipeID != key.RecipeID {
			continue
		}
		owner := ""
		if row.OwnerID.Valid {
			owner = row.OwnerID.String
		}
		display := ""
		if row.DisplayName.Valid {
			display = row.DisplayName.String
		}
		od := perf.OfferDeployment{
			DeploymentID: row.DeploymentID, NodeID: row.NodeID, NodeClass: row.NodeClass,
			RegionID: row.RegionID, RecipeID: row.RecipeID, Model: row.Model,
			OwnerID: owner, ProviderName: display, Sellable: row.Sellable,
			HealthKnown: row.Up.Valid, HealthUp: row.Up.Bool,
		}
		if row.HealthChangedAt.Valid {
			od.HealthChangedAt = row.HealthChangedAt.Time.UTC()
		}
		offerRows = append(offerRows, od)
	}
	offers := perf.GroupOffers(offerRows)

	spec, ok := perf.RequestType(key.RequestType)
	if !ok {
		return perf.BoardInput{}, fmt.Errorf("unknown request type %q", key.RequestType)
	}
	since := now.UTC().Add(-spec.Window)
	samplesByDep := map[string][]perf.InputSample{}
	addSamples := func(samples []db.PerfSample) {
		for _, s := range samples {
			in := perf.InputSample{
				RoundAt: s.RoundAt.Time.UTC(), StartedAt: s.StartedAt.Time.UTC(),
				RequestType: s.RequestType, DeploymentID: s.DeploymentID, Outcome: s.Outcome,
			}
			if s.FirstTokenMs.Valid {
				v := int64(s.FirstTokenMs.Int32)
				in.FirstTokenMS = &v
			}
			if s.TotalMs.Valid {
				v := int64(s.TotalMs.Int32)
				in.TotalMS = &v
			}
			if s.TokensOut.Valid {
				v := int64(s.TokensOut.Int32)
				in.TokensOut = &v
			}
			samplesByDep[s.DeploymentID] = append(samplesByDep[s.DeploymentID], in)
		}
	}
	boardSamples, err := q.ListPerfSamplesForBoard(ctx, db.ListPerfSamplesForBoardParams{
		RegionID: key.RegionID, RecipeID: key.RecipeID, RequestType: key.RequestType, Since: tsPG(since),
	})
	if err != nil {
		return perf.BoardInput{}, err
	}
	addSamples(boardSamples)
	if key.RequestType != perf.RequestChat {
		chatSamples, err := q.ListPerfSamplesForBoard(ctx, db.ListPerfSamplesForBoardParams{
			RegionID: key.RegionID, RecipeID: key.RecipeID, RequestType: perf.RequestChat, Since: tsPG(since),
		})
		if err != nil {
			return perf.BoardInput{}, err
		}
		addSamples(chatSamples)
	}

	// B5-15: latest decisive model check per deployment. Inconclusive rows
	// are skipped by the query so they keep the previous effective result;
	// the gate only uses these fields when Settings.RequireModelCheck is true.
	depIDs := make([]string, 0)
	for _, o := range offers {
		for _, d := range o.Deployments {
			depIDs = append(depIDs, d.DeploymentID)
		}
	}
	modelChecks := map[string]db.ListLatestEffectiveModelChecksForDeploymentsRow{}
	if len(depIDs) > 0 {
		rows, err := q.ListLatestEffectiveModelChecksForDeployments(ctx, depIDs)
		if err != nil {
			return perf.BoardInput{}, err
		}
		for _, row := range rows {
			modelChecks[row.DeploymentID] = row
		}
	}

	cat, err := pricing.NewDefaultCatalog()
	if err != nil {
		return perf.BoardInput{}, err
	}
	priceAmount, priceCurrency, err := requestTypePrice(cat, key.RegionID, key.Model, spec)
	if err != nil {
		return perf.BoardInput{}, err
	}

	inputOffers := make([]perf.BoardInputOffer, 0, len(offers))
	for _, o := range offers {
		io := perf.BoardInputOffer{
			OfferID: o.OfferID, RegionID: o.RegionID, RecipeID: o.RecipeID, Model: o.Model,
			OwnerID: o.OwnerID, ProviderName: o.ProviderName, Platform: o.Platform,
			PriceAmount: priceAmount,
		}
		for _, d := range o.Deployments {
			bd := perf.BoardInputDeployment{
				DeploymentID: d.DeploymentID, NodeClass: d.NodeClass,
				HealthKnown: d.HealthKnown, Up: d.HealthUp, StatusSince: d.HealthChangedAt,
				Sellable: d.Sellable, Samples: samplesByDep[d.DeploymentID],
			}
			if chk, ok := modelChecks[d.DeploymentID]; ok {
				bd.ModelCheckDone = true
				bd.ModelCheckPass = chk.Result == "pass"
				if chk.CheckedAt.Valid {
					bd.ModelCheckAt = chk.CheckedAt.Time.UTC()
				}
			}
			io.Deployments = append(io.Deployments, bd)
		}
		inputOffers = append(inputOffers, io)
	}
	return perf.BoardInput{
		Region: key.RegionID, RecipeID: key.RecipeID, Model: key.Model, RequestType: key.RequestType,
		Now: now.UTC(), Settings: perf.DefaultSettings,
		PriceAmount: priceAmount, PriceCurrency: priceCurrency,
		Offers: inputOffers,
	}, nil
}

func requestTypePrice(cat *pricing.Catalog, regionID, model string, spec perf.RequestSpec) (string, string, error) {
	prices, err := cat.TokenMarket(regionID)
	if err != nil {
		return "", "", err
	}
	var chosen *pricing.UsagePrice
	for i := range prices {
		if prices[i].Model == model {
			chosen = &prices[i]
			break
		}
	}
	if chosen == nil {
		return "0", "", nil
	}
	inFactor := decimalFromInt(int64(spec.TokensIn)).Div(decimalFromInt(1_000_000))
	outFactor := decimalFromInt(int64(spec.TokensOut)).Div(decimalFromInt(1_000_000))
	a, err := chosen.Per1MIn.MulDecimal(inFactor)
	if err != nil {
		return "", "", err
	}
	b, err := chosen.Per1MOut.MulDecimal(outFactor)
	if err != nil {
		return "", "", err
	}
	total, err := a.Add(b)
	if err != nil {
		return "", "", err
	}
	return total.ValueString(), string(total.Currency()), nil
}

func (b BoardStore) WithBoardTx(ctx context.Context, key BoardKey, fn func(ctx context.Context, tx BoardTx) error) error {
	tx, err := b.store.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := db.New(tx)
	if err := fn(ctx, &boardTx{q: q, key: key}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type boardTx struct {
	q   *db.Queries
	key BoardKey
}

func (t *boardTx) LockBoardState(ctx context.Context, key BoardKey, now time.Time) (perf.LeaderState, error) {
	if _, err := t.q.InsertBoardStateIfAbsent(ctx, db.InsertBoardStateIfAbsentParams{
		RegionID: key.RegionID, RecipeID: key.RecipeID, RequestType: key.RequestType, UpdatedAt: tsPG(now),
	}); err != nil {
		return perf.LeaderState{}, err
	}
	row, err := t.q.GetBoardStateForUpdate(ctx, db.GetBoardStateForUpdateParams{
		RegionID: key.RegionID, RecipeID: key.RecipeID, RequestType: key.RequestType,
	})
	if err != nil {
		return perf.LeaderState{}, err
	}
	state := perf.LeaderState{}
	if row.LeaderOfferID.Valid {
		state.Leader = row.LeaderOfferID.String
	}
	if row.ChallengerOfferID.Valid {
		state.Challenger = row.ChallengerOfferID.String
	}
	if row.ChallengerSince.Valid {
		state.ChallengerSince = row.ChallengerSince.Time.UTC()
	}
	return state, nil
}

func (t *boardTx) InsertBoardSnapshot(ctx context.Context, board perf.Board) (int64, error) {
	body, err := json.Marshal(board)
	if err != nil {
		return 0, err
	}
	return t.q.InsertBoardSnapshot(ctx, db.InsertBoardSnapshotParams{
		RegionID: board.Region, RecipeID: board.RecipeID, Model: board.Model, RequestType: board.RequestType,
		ComputedAt: tsPG(board.ComputedAt), WindowStart: tsPG(board.WindowStart),
		SettingsVersion: board.SettingsVersion, Seed: board.Seed,
		LeaderOfferID: nullableText(board.Leader), Body: body,
	})
}

func (t *boardTx) InsertBoardChange(ctx context.Context, key BoardKey, change perf.BoardChange, before, after int64, at time.Time) (int64, error) {
	return routelog.RecordBoardChange(ctx, t.q, routelog.BoardEntry{
		RegionID: key.RegionID, RecipeID: key.RecipeID, Model: key.Model, RequestType: key.RequestType,
		Kind: change.Kind, OfferID: change.OfferID, FromValue: change.FromValue, ToValue: change.ToValue,
		Code: change.Code, Params: change.Params,
		SnapshotBefore: before, SnapshotAfter: after, At: at,
	})
}

func (t *boardTx) SaveBoardState(ctx context.Context, key BoardKey, state perf.LeaderState, now time.Time) error {
	since := pgtype.Timestamptz{}
	if !state.ChallengerSince.IsZero() {
		since = tsPG(state.ChallengerSince)
	}
	_, err := t.q.UpsertBoardState(ctx, db.UpsertBoardStateParams{
		RegionID: key.RegionID, RecipeID: key.RecipeID, RequestType: key.RequestType,
		LeaderOfferID: nullableText(state.Leader), ChallengerOfferID: nullableText(state.Challenger),
		ChallengerSince: since, UpdatedAt: tsPG(now),
	})
	return err
}

func nullableText(s string) pgtype.Text {
	if s == "" {
		return pgtype.Text{}
	}
	return pgtype.Text{String: s, Valid: true}
}

func decimalFromInt(v int64) decimal.Decimal {
	return decimal.NewFromInt(v)
}
