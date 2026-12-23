// B5-14: composition-root adapter from the approval /market web pages to the
// market read service and the owner-side route choice/lock service. The web
// layer never imports these domains; this file maps their views and sentinels
// onto approval.MarketData.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/market"
	"github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/routelog"
	"github.com/ql/compute-lease/internal/tokenflow"
)

type marketConsoleTokens interface {
	ListOwnerContracts(ctx context.Context, userID string) ([]tokenflow.OwnerContract, error)
	GetOwnerContract(ctx context.Context, userID, contractID string) (tokenflow.OwnerContract, error)
	ListOwnerWallets(ctx context.Context, userID string) ([]tokenflow.OwnerWallet, error)
	GetRoutePreferenceAsOwner(ctx context.Context, userID, contractID string) (tokenflow.PreferenceView, error)
	SetRoutePreferenceAsOwner(ctx context.Context, in tokenflow.OwnerPreferenceInput) (tokenflow.PreferenceView, error)
	SetRouteLock(ctx context.Context, in tokenflow.OwnerLockInput) (tokenflow.PreferenceView, error)
	GetOwnerRouteChanges(ctx context.Context, in tokenflow.OwnerRouteChangesInput) (tokenflow.RouteChangesResult, error)
}

type marketConsole struct {
	market       marketService
	tokens       marketConsoleTokens
	catalog      *pricing.Catalog
	pool         *pgxpool.Pool
	now          func() time.Time
	snapshotByID func(ctx context.Context, id int64) (db.BoardSnapshot, error)
}

func newMarketConsole(svc marketService, tokens marketConsoleTokens, catalog *pricing.Catalog, pool *pgxpool.Pool, now func() time.Time) *marketConsole {
	if now == nil {
		now = time.Now
	}
	c := &marketConsole{market: svc, tokens: tokens, catalog: catalog, pool: pool, now: now}
	if pool != nil {
		c.snapshotByID = func(ctx context.Context, id int64) (db.BoardSnapshot, error) {
			return db.New(pool).GetBoardSnapshotByID(ctx, id)
		}
	}
	return c
}

func mapMarketConsoleError(err error) error {
	switch {
	case errors.Is(err, tokenflow.ErrContractNotFound),
		errors.Is(err, market.ErrNotFound),
		errors.Is(err, market.ErrUnknownModel):
		return approval.ErrMarketNotFound
	case errors.Is(err, tokenflow.ErrPreferenceVersionConflict),
		errors.Is(err, tokenflow.ErrPreferenceNotFound),
		errors.Is(err, tokenflow.ErrPreferenceLocked):
		return approval.ErrMarketConflict
	case errors.Is(err, tokenflow.ErrInvalidInput),
		errors.Is(err, tokenflow.ErrOfferNotForContract),
		errors.Is(err, market.ErrInvalidInput):
		return approval.ErrMarketInvalid
	default:
		return err
	}
}

func approvalContract(c tokenflow.OwnerContract) approval.MarketContract {
	return approval.MarketContract{
		ID: c.ID, Kind: c.Kind, WalletID: c.WalletID, Region: c.RegionID,
		Currency: c.Currency, Model: c.Model, RecipeID: c.RecipeID, Quant: c.Quant,
	}
}

func approvalContracts(cs []tokenflow.OwnerContract) []approval.MarketContract {
	out := make([]approval.MarketContract, 0, len(cs))
	for _, c := range cs {
		out = append(out, approvalContract(c))
	}
	return out
}

func approvalReason(r market.Reason) approval.MarketReason {
	return approval.MarketReason{Code: r.Code, Text: r.Text, Untrusted: r.Untrusted}
}

func approvalRow(row market.BoardRow) approval.MarketRow {
	out := approval.MarketRow{
		OfferID:  row.OfferID,
		Provider: approval.MarketText{Text: row.Provider.Text, Untrusted: row.Provider.Untrusted},
		Platform: row.Platform, NodeClass: row.NodeClass, NodeCount: row.NodeCount, NodesUp: row.NodesUp,
		Rank: row.Rank, Tied: row.Tied, Recommended: row.Recommended, Current: row.Current,
		State: row.State, Status: row.Status, StatusSince: row.StatusSince,
		TypicalMS: row.TypicalMS, SlowCaseMS: row.SlowCaseMS, FirstWordMS: row.FirstWordMS,
		WritingSpeedTokS: row.WritingSpeedTokS, SuccessPct: row.SuccessPct,
		Checks: row.Checks, Failures: row.Failures, Rounds: row.Rounds,
		PriceAmount: row.Price.Amount, PriceCurrency: row.Price.Currency,
		SameContract: row.Switch.SameContract, LastCheckAt: row.LastCheckAt,
	}
	out.Reasons = make([]approval.MarketReason, 0, len(row.Reasons))
	for _, r := range row.Reasons {
		out.Reasons = append(out.Reasons, approvalReason(r))
	}
	return out
}

func approvalVariant(v market.BoardVariant) approval.MarketVariant {
	out := approval.MarketVariant{
		RecipeID: v.RecipeID, Quant: v.Quant, Stale: v.Stale, SnapshotID: v.SnapshotID,
		Rows: make([]approval.MarketRow, 0, len(v.Rows)),
	}
	if v.ComputedAt != nil {
		out.ComputedAt = v.ComputedAt.UTC()
		out.HasComputed = true
	}
	for _, row := range v.Rows {
		out.Rows = append(out.Rows, approvalRow(row))
	}
	return out
}

func approvalPreference(v tokenflow.PreferenceView) approval.MarketPreference {
	return approval.MarketPreference{
		ContractID: v.ContractID, Mode: v.Mode, OfferID: v.OfferID,
		Offer:    approval.MarketText{Text: v.OfferProviderText, Untrusted: v.OfferProviderUntrusted},
		Fallback: v.Fallback, RequestType: v.RequestType, OwnerLocked: v.OwnerLocked,
		Version: v.Version, SetByKind: v.SetByKind, SetByID: v.SetByID, UpdatedAt: v.UpdatedAt,
	}
}

func defaultPreference(contractID string) approval.MarketPreference {
	return approval.MarketPreference{
		ContractID: contractID, Mode: "default", Fallback: "next_best", RequestType: "chat",
	}
}

func preferenceText(p approval.MarketPreference) approval.MarketText {
	switch p.Mode {
	case "pinned":
		if strings.TrimSpace(p.Offer.Text) != "" {
			return p.Offer
		}
		if p.OfferID != "" {
			return approval.MarketText{Text: p.OfferID}
		}
	case "auto":
		rt := p.RequestType
		if rt == "" {
			rt = "chat"
		}
		return approval.MarketText{Text: "the best provider for " + rt}
	}
	return approval.MarketText{}
}

func sameApprovalPreference(a, b approval.MarketPreference) bool {
	return a.Mode == b.Mode && a.OfferID == b.OfferID && a.Fallback == b.Fallback && a.RequestType == b.RequestType
}

func (c *marketConsole) modelsForRegion(regionID string) []string {
	set := map[string]struct{}{}
	if c.catalog != nil && regionID != "" {
		if recipes, err := c.catalog.Recipes(regionID); err == nil {
			for _, r := range recipes {
				if r.Model != "" {
					set[r.Model] = struct{}{}
				}
			}
		}
	}
	if len(set) == 0 && c.catalog != nil {
		for _, m := range c.catalog.Models() {
			if m.Model != "" {
				set[m.Model] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(set))
	for m := range set {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

func (c *marketConsole) MarketContracts(ctx context.Context, userID string) ([]approval.MarketContract, error) {
	cs, err := c.tokens.ListOwnerContracts(ctx, userID)
	if err != nil {
		return nil, mapMarketConsoleError(err)
	}
	return approvalContracts(cs), nil
}

func (c *marketConsole) MarketPreference(ctx context.Context, userID, contractID string) (approval.MarketPreference, error) {
	pref, err := c.tokens.GetRoutePreferenceAsOwner(ctx, userID, contractID)
	if err != nil {
		return approval.MarketPreference{}, mapMarketConsoleError(err)
	}
	return approvalPreference(pref), nil
}

func (c *marketConsole) MarketBoard(ctx context.Context, userID string, q approval.MarketBoardQuery) (approval.MarketBoard, error) {
	contracts, err := c.tokens.ListOwnerContracts(ctx, userID)
	if err != nil {
		return approval.MarketBoard{}, mapMarketConsoleError(err)
	}
	mapped := approvalContracts(contracts)
	var selected *tokenflow.OwnerContract
	if q.ContractID != "" {
		for i := range contracts {
			if contracts[i].ID == q.ContractID {
				selected = &contracts[i]
				break
			}
		}
		if selected == nil {
			return approval.MarketBoard{}, approval.ErrMarketNotFound
		}
	} else if len(contracts) > 0 {
		selected = &contracts[0]
	}
	wallets, err := c.tokens.ListOwnerWallets(ctx, userID)
	if err != nil {
		return approval.MarketBoard{}, mapMarketConsoleError(err)
	}
	board := approval.MarketBoard{Contracts: mapped}
	if selected != nil {
		board.SelectedContractID = selected.ID
		board.Currency = selected.Currency
	}
	if len(wallets) == 0 {
		board.NoWallet = true
		return board, nil
	}
	walletID, regionID := wallets[0].ID, wallets[0].RegionID
	currency := wallets[0].Currency
	if selected != nil {
		walletID, regionID, currency = selected.WalletID, selected.RegionID, selected.Currency
	}
	models := c.modelsForRegion(regionID)
	model := strings.TrimSpace(q.Model)
	if model == "" && selected != nil {
		model = selected.Model
	}
	if model == "" && len(models) > 0 {
		model = models[0]
	}
	if model == "" {
		return approval.MarketBoard{}, approval.ErrMarketInvalid
	}
	res, err := c.market.Board(ctx, market.BoardQuery{
		WalletID: walletID, Model: model, RequestType: q.RequestType, Sort: q.Sort,
	})
	if err != nil {
		return approval.MarketBoard{}, mapMarketConsoleError(err)
	}
	pref := defaultPreference(board.SelectedContractID)
	if selected != nil {
		pv, err := c.tokens.GetRoutePreferenceAsOwner(ctx, userID, selected.ID)
		if err != nil {
			return approval.MarketBoard{}, mapMarketConsoleError(err)
		}
		pref = approvalPreference(pv)
	}
	board.Region = res.Region
	board.Currency = currency
	board.Models = models
	board.Model = res.Model
	board.RequestType = res.RequestType
	board.Sort = res.Sort
	board.Preference = pref
	board.Variants = make([]approval.MarketVariant, 0, len(res.Variants))
	for _, v := range res.Variants {
		board.Variants = append(board.Variants, approvalVariant(v))
	}
	return board, nil
}

func (c *marketConsole) MarketSetChoice(ctx context.Context, userID string, in approval.MarketChoiceInput) (approval.MarketChoiceResult, error) {
	beforeView, err := c.tokens.GetRoutePreferenceAsOwner(ctx, userID, in.ContractID)
	if err != nil {
		return approval.MarketChoiceResult{}, mapMarketConsoleError(err)
	}
	saved, err := c.tokens.SetRoutePreferenceAsOwner(ctx, tokenflow.OwnerPreferenceInput{
		UserID: userID, ContractID: in.ContractID, Mode: in.Mode, OfferID: in.OfferID,
		Fallback: in.Fallback, RequestType: in.RequestType, Note: in.Note,
		ExpectedVersion: in.ExpectedVersion,
	})
	if err != nil {
		return approval.MarketChoiceResult{}, mapMarketConsoleError(err)
	}
	prev := approvalPreference(beforeView)
	cur := approvalPreference(saved)
	res := approval.MarketChoiceResult{
		Previous: prev, Current: cur,
		From: preferenceText(prev), To: preferenceText(cur),
	}
	res.Switched = !sameApprovalPreference(prev, cur)
	return res, nil
}

func (c *marketConsole) MarketSetLock(ctx context.Context, userID string, in approval.MarketLockInput) (approval.MarketPreference, error) {
	saved, err := c.tokens.SetRouteLock(ctx, tokenflow.OwnerLockInput{
		UserID: userID, ContractID: in.ContractID, Locked: in.Locked,
		ExpectedVersion: in.ExpectedVersion,
	})
	if err != nil {
		return approval.MarketPreference{}, mapMarketConsoleError(err)
	}
	return approvalPreference(saved), nil
}

func approvalPreferenceFromLog(p *routelog.Preference) *approval.MarketPreference {
	if p == nil {
		return nil
	}
	return &approval.MarketPreference{
		Mode: p.Mode, OfferID: p.OfferID, Fallback: p.Fallback,
		RequestType: p.RequestType, OwnerLocked: p.OwnerLocked,
	}
}

func approvalActor(e tokenflow.RouteActorView) approval.MarketHistoryActor {
	return approval.MarketHistoryActor{Kind: e.Kind, ID: e.ID, Name: e.Name}
}

func (c *marketConsole) MarketHistory(ctx context.Context, userID string, q approval.MarketHistoryQuery) (approval.MarketHistory, error) {
	contract, err := c.tokens.GetOwnerContract(ctx, userID, q.ContractID)
	if err != nil {
		return approval.MarketHistory{}, mapMarketConsoleError(err)
	}
	contracts, err := c.tokens.ListOwnerContracts(ctx, userID)
	if err != nil {
		return approval.MarketHistory{}, mapMarketConsoleError(err)
	}
	res, err := c.tokens.GetOwnerRouteChanges(ctx, tokenflow.OwnerRouteChangesInput{
		UserID: userID, ContractID: q.ContractID, Before: q.Before, Limit: q.Limit,
	})
	if err != nil {
		return approval.MarketHistory{}, mapMarketConsoleError(err)
	}
	out := approval.MarketHistory{
		Contract: approvalContract(contract), Contracts: approvalContracts(contracts),
		Changes: make([]approval.MarketHistoryEntry, 0, len(res.Changes)),
		HasMore: res.HasMore, NextBefore: res.NextBefore,
	}
	for _, ch := range res.Changes {
		entry := approval.MarketHistoryEntry{
			ID: ch.ID, At: ch.At, Kind: ch.Kind, Actor: approvalActor(ch.Actor),
			Before: approvalPreferenceFromLog(ch.Before), After: approvalPreferenceFromLog(ch.After),
			Reason: approval.MarketReason{
				Code: ch.Reason.Code, Text: ch.Reason.Text, Untrusted: ch.Reason.Untrusted,
			},
			ReasonParams: map[string]string{},
			Note:         ch.Note, SnapshotID: ch.SnapshotID,
		}
		for k, v := range ch.Reason.Params {
			entry.ReasonParams[k] = v
		}
		if ch.From != nil {
			entry.FromOfferID = ch.From.OfferID
			if ch.From.Provider != nil {
				entry.From = approval.MarketText{Text: ch.From.Provider.Text, Untrusted: ch.From.Provider.Untrusted}
			}
		}
		if ch.To != nil {
			entry.ToOfferID = ch.To.OfferID
			if ch.To.Provider != nil {
				entry.To = approval.MarketText{Text: ch.To.Provider.Text, Untrusted: ch.To.Provider.Untrusted}
			}
		}
		out.Changes = append(out.Changes, entry)
	}
	return out, nil
}

func snapshotRow(o perf.BoardOffer, board perf.Board) approval.MarketRow {
	provider := approval.MarketText{Text: "Platform"}
	if !(o.Platform || o.OwnerID == "") {
		name := strings.TrimSpace(o.ProviderName)
		if name == "" {
			name = "Unknown provider"
		}
		provider = approval.MarketText{Text: name, Untrusted: true}
	}
	row := approval.MarketRow{
		OfferID: o.OfferID, Provider: provider, Platform: o.Platform || o.OwnerID == "",
		NodeClass: o.NodeClasses, NodeCount: o.NodeCount, NodesUp: o.NodesUp,
		Recommended: board.Leader != "" && o.OfferID == board.Leader,
		State:       o.State, Status: o.Status, StatusSince: o.StatusSince,
		WritingSpeedTokS: o.SpeedTokS, SuccessPct: o.SuccessPct,
		Checks: o.Checks, Failures: o.Failures, Rounds: o.Rounds,
		PriceAmount: board.Price.Amount, PriceCurrency: board.Price.Currency,
		LastCheckAt: o.LastCheckAt,
	}
	if o.State == "ranked" {
		if r, ok := o.Ranks[market.SortAnswerTime]; ok && r > 0 {
			rr := r
			row.Rank = &rr
			count := 0
			for _, other := range board.Offers {
				if other.State == "ranked" && other.Ranks[market.SortAnswerTime] == r {
					count++
				}
			}
			row.Tied = count > 1
		}
	}
	if o.TypicalMS != nil {
		v := *o.TypicalMS
		row.TypicalMS = &v
	}
	if o.SlowCaseMS != nil {
		v := *o.SlowCaseMS
		row.SlowCaseMS = &v
	}
	if o.FirstWordMS != nil {
		v := *o.FirstWordMS
		row.FirstWordMS = &v
	}
	return row
}

func (c *marketConsole) MarketSnapshot(ctx context.Context, userID string, q approval.MarketSnapshotQuery) (approval.MarketSnapshot, error) {
	contract, err := c.tokens.GetOwnerContract(ctx, userID, q.ContractID)
	if err != nil {
		return approval.MarketSnapshot{}, mapMarketConsoleError(err)
	}
	if c.snapshotByID == nil {
		return approval.MarketSnapshot{}, approval.ErrMarketNotFound
	}
	snap, err := c.snapshotByID(ctx, q.SnapshotID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return approval.MarketSnapshot{}, approval.ErrMarketNotFound
		}
		return approval.MarketSnapshot{}, err
	}
	// Hard rule 10: the snapshot must belong to the contract's own region and
	// variant; another region/recipe is indistinguishable from nonexistent.
	if snap.RegionID != contract.RegionID || snap.Model != contract.Model || snap.RecipeID != contract.RecipeID {
		return approval.MarketSnapshot{}, approval.ErrMarketNotFound
	}
	var board perf.Board
	if err := json.Unmarshal(snap.Body, &board); err != nil {
		return approval.MarketSnapshot{}, err
	}
	computedAt := board.ComputedAt
	if computedAt.IsZero() {
		computedAt = snap.ComputedAt.Time
	}
	out := approval.MarketSnapshot{
		Contract: approvalContract(contract), SnapshotID: snap.ID,
		Region: snap.RegionID, Model: snap.Model, RequestType: snap.RequestType,
		RecipeID: snap.RecipeID, Quant: contract.Quant, ComputedAt: computedAt.UTC(),
		PriceAmount: board.Price.Amount, PriceCurrency: board.Price.Currency,
		Rows: make([]approval.MarketRow, 0, len(board.Offers)),
	}
	for _, o := range board.Offers {
		out.Rows = append(out.Rows, snapshotRow(o, board))
	}
	return out, nil
}

func (c *marketConsole) MarketEvidence(ctx context.Context, userID, contractID, offerID, requestType string) (approval.MarketEvidence, error) {
	contract, err := c.tokens.GetOwnerContract(ctx, userID, contractID)
	if err != nil {
		return approval.MarketEvidence{}, mapMarketConsoleError(err)
	}
	res, err := c.market.Evidence(ctx, market.EvidenceQuery{
		WalletID: contract.WalletID, OfferID: offerID, RequestType: requestType,
	})
	if err != nil {
		return approval.MarketEvidence{}, mapMarketConsoleError(err)
	}
	out := approval.MarketEvidence{
		OfferID: res.OfferID, Model: res.Model, Region: res.Region, RecipeID: res.RecipeID,
		RequestType: res.RequestType,
		Provider:    approval.MarketText{Text: res.Provider.Text, Untrusted: res.Provider.Untrusted},
		Platform:    res.Platform, NodeClass: res.NodeClass, NodeCount: res.NodeCount,
		NodesUp: res.NodesUp, Stale: res.Stale,
		Definitions: make(map[string]string, len(res.Definitions.Metrics)),
		Checks:      make([]approval.MarketEvidenceCheck, 0, len(res.Checks)),
	}
	if res.ComputedAt != nil {
		out.ComputedAt = res.ComputedAt.UTC()
	}
	for k, v := range res.Definitions.Metrics {
		out.Definitions[k] = v
	}
	for _, ch := range res.Checks {
		item := approval.MarketEvidenceCheck{
			Time: ch.Time, Node: ch.Node, Outcome: ch.Outcome,
		}
		if ch.FirstTokenMS != nil {
			v := *ch.FirstTokenMS
			item.FirstTokenMS = &v
		}
		if ch.TotalMS != nil {
			v := *ch.TotalMS
			item.TotalMS = &v
		}
		out.Checks = append(out.Checks, item)
	}
	return out, nil
}
