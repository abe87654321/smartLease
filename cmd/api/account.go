package main

// Customer account console composition-root adapter
// (docs/CUSTOMER-CONSOLE-BUILD.md). internal/approval stays decoupled from
// the billing/tokenflow/pricing domains; this adapter implements the narrow
// approval.AccountData interface over the store/services and maps errors onto
// the console sentinels.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/account"
	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/money"
	perfpkg "github.com/ql/compute-lease/internal/perf"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/tokenflow"
)

type accountPerfStore interface {
	GetAccountLatestBoard(ctx context.Context, regionID, recipeID string) (db.BoardSnapshot, error)
	ListAccountProviderHours(ctx context.Context, regionID, recipeID string, since time.Time) ([]db.ListAccountProviderHoursRow, error)
}

type accountRouteService interface {
	ListOwnerContracts(ctx context.Context, userID string) ([]tokenflow.OwnerContract, error)
	GetRoutePreferenceAsOwner(ctx context.Context, userID, contractID string) (tokenflow.PreferenceView, error)
	ListOwnerRouteOffers(ctx context.Context, userID, contractID string) ([]tokenflow.OwnerRouteOffer, error)
	GetOwnerRouteChanges(ctx context.Context, in tokenflow.OwnerRouteChangesInput) (tokenflow.RouteChangesResult, error)
	SetRoutePreferenceAsOwner(ctx context.Context, in tokenflow.OwnerPreferenceInput) (tokenflow.PreferenceView, error)
	SetRouteLock(ctx context.Context, in tokenflow.OwnerLockInput) (tokenflow.PreferenceView, error)
}

type accountPolicyService interface {
	SetPolicyAsOwner(ctx context.Context, params policy.SetPolicyAsOwnerParams) (policy.Policy, error)
}

type accountAgentSource interface {
	ListAccountAgents(ctx context.Context, userID string, now time.Time) ([]db.AccountAgentRecord, error)
}

type accountAgentRevoker interface {
	RevokeAgentAsOwner(ctx context.Context, userID, agentID string, now time.Time) error
}

type accountData struct {
	store   approval.Store
	svc     *account.Service
	catalog *pricing.Catalog
	perf    accountPerfStore
	tokens  accountRouteService
	policy  accountPolicyService
	agents  accountAgentSource
	revoker accountAgentRevoker
	now     func() time.Time
}

func (a accountData) nowTime() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

func (a accountData) AccountWallets(ctx context.Context, userID string) ([]approval.AccountWallet, error) {
	rows, err := a.store.ListWalletsByUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]approval.AccountWallet, 0, len(rows))
	for _, w := range rows {
		out = append(out, approval.AccountWallet{
			ID:        w.ID,
			Region:    w.RegionID,
			Currency:  w.Currency,
			Available: w.Balance,
			Held:      w.Held,
		})
	}
	return out, nil
}

func mapAccountError(err error) error {
	switch {
	case errors.Is(err, account.ErrWalletNotFound):
		return approval.ErrConsoleNotFound
	case errors.Is(err, account.ErrInvalidInput):
		return approval.ErrConsoleInvalid
	case errors.Is(err, account.ErrBalanceMismatch):
		return approval.ErrConsoleConflict
	default:
		return err
	}
}

func toApprovalBilling(m account.Month) approval.AccountBilling {
	out := approval.AccountBilling{
		Month: m.Month, Timezone: m.Timezone, Currency: m.Currency,
		Wallet: approval.AccountWallet{
			ID: m.Wallet.ID, Region: m.Wallet.Region, Currency: m.Wallet.Currency,
			Available: m.Wallet.Available, Held: m.Wallet.Held,
		},
		Topups: m.Topups, Charges: m.Charges, Credits: m.Credits, Spent: m.Spent,
		OpeningBalance: m.OpeningBalance, ClosingBalance: m.ClosingBalance,
		TokensIn: m.TokensIn, TokensOut: m.TokensOut, TokensCache: m.TokensCache,
		OpenedAt: m.OpenedAt,
	}
	out.Entries = make([]approval.AccountEntry, 0, len(m.Entries))
	for _, e := range m.Entries {
		out.Entries = append(out.Entries, approval.AccountEntry{
			ID: e.ID, Kind: e.Kind, Amount: e.Amount, Currency: e.Currency,
			LeaseID: e.LeaseID, ContractID: e.ContractID, Model: e.Model,
			LedgerSeq: e.LedgerSeq, LedgerRegion: e.LedgerRegion, BookedAt: e.BookedAt,
			TokensIn: e.TokensIn, TokensOut: e.TokensOut, TokensCache: e.TokensCache,
		})
	}
	return out
}

func (a accountData) AccountBilling(ctx context.Context, userID, walletID, month string) (approval.AccountBilling, error) {
	if a.svc == nil {
		return approval.AccountBilling{}, approval.ErrConsoleNotFound
	}
	m, err := a.svc.Month(ctx, userID, walletID, month)
	if err != nil {
		return approval.AccountBilling{}, mapAccountError(err)
	}
	return toApprovalBilling(m), nil
}

func (a accountData) AccountStatement(ctx context.Context, userID, walletID, month string) (approval.AccountStatement, error) {
	if a.svc == nil {
		return approval.AccountStatement{}, approval.ErrConsoleNotFound
	}
	stmt, err := a.svc.Statement(ctx, userID, walletID, month)
	if err != nil {
		return approval.AccountStatement{}, mapAccountError(err)
	}
	return approval.AccountStatement{AccountBilling: toApprovalBilling(stmt.Month), Number: stmt.Number}, nil
}

func (a accountData) AccountStatementMonths(ctx context.Context, userID, walletID string) ([]string, error) {
	if a.svc == nil {
		return nil, approval.ErrConsoleNotFound
	}
	months, err := a.svc.StatementMonths(ctx, userID, walletID)
	if err != nil {
		return nil, mapAccountError(err)
	}
	return months, nil
}

func (a accountData) AccountModels(ctx context.Context, userID string) (approval.AccountModelsData, error) {
	if a.catalog == nil {
		return approval.AccountModelsData{}, approval.ErrConsoleNotFound
	}
	wallets, err := a.store.ListWalletsByUser(ctx, userID)
	if err != nil {
		return approval.AccountModelsData{}, err
	}
	walletRegions := make(map[string]bool, len(wallets))
	walletZones := make([]string, 0, len(wallets))
	seenWalletZone := make(map[string]bool)
	for _, w := range wallets {
		walletRegions[w.RegionID] = true
		if !seenWalletZone[w.RegionID] {
			seenWalletZone[w.RegionID] = true
			walletZones = append(walletZones, w.RegionID)
		}
	}
	modelsByID := make(map[string]pricing.Model)
	for _, m := range a.catalog.Models() {
		modelsByID[m.Model] = m
	}
	regions := a.catalog.Regions()
	pricesByZone := make(map[string]map[string]pricing.UsagePrice, len(regions))
	for _, reg := range regions {
		prices, perr := a.catalog.TokenMarket(reg.ID)
		if perr != nil {
			continue
		}
		byModel := make(map[string]pricing.UsagePrice, len(prices))
		for _, p := range prices {
			byModel[p.Model] = p
		}
		pricesByZone[reg.ID] = byModel
	}
	priceFor := func(zoneID, model string) approval.AccountZonePrice {
		zoneName := region.DisplayName(zoneID)
		reg, _ := region.DefaultRegistry().Get(zoneID)
		out := approval.AccountZonePrice{ZoneID: zoneID, ZoneName: zoneName, Currency: string(reg.Currency)}
		p, ok := pricesByZone[zoneID][model]
		if !ok {
			return out
		}
		out.HasPrice = true
		out.Currency = string(p.Per1MIn.Currency())
		out.In = p.Per1MIn.ValueString()
		out.Out = p.Per1MOut.ValueString()
		out.Cache = p.Per1MCache.ValueString()
		return out
	}
	data := approval.AccountModelsData{
		WalletZones: walletZones,
		Blocks:      make(map[string][]approval.AccountModelBlock, len(regions)),
	}
	for _, reg := range regions {
		data.Zones = append(data.Zones, approval.AccountZone{
			ID: reg.ID, Name: region.DisplayName(reg.ID), Enabled: reg.Enabled, HasWallet: walletRegions[reg.ID],
		})
		recipes, rerr := a.catalog.Recipes(reg.ID)
		if rerr != nil {
			continue
		}
		blocks := make([]approval.AccountModelBlock, 0, len(recipes))
		for _, rc := range recipes {
			model := modelsByID[rc.Model]
			block := approval.AccountModelBlock{
				RecipeID: rc.RecipeID, Model: rc.Model, DisplayName: model.DisplayName,
				Quant: rc.Quant, Description: model.Description, CtxIn: rc.CtxIn, CtxOut: rc.CtxOut,
				Price: priceFor(reg.ID, rc.Model),
			}
			if block.DisplayName == "" {
				block.DisplayName = rc.Model
			}
			for _, other := range regions {
				if other.ID == reg.ID {
					continue
				}
				block.OtherZones = append(block.OtherZones, priceFor(other.ID, rc.Model))
			}
			if a.perf != nil {
				if snap, serr := a.perf.GetAccountLatestBoard(ctx, reg.ID, rc.RecipeID); serr == nil {
					a.fillAccountProviders(ctx, reg.ID, rc.RecipeID, snap, &block)
				}
			}
			blocks = append(blocks, block)
		}
		data.Blocks[reg.ID] = blocks
	}
	return data, nil
}

func (a accountData) fillAccountProviders(ctx context.Context, regionID, recipeID string, snap db.BoardSnapshot, block *approval.AccountModelBlock) {
	var board perfpkg.Board
	if err := json.Unmarshal(snap.Body, &board); err != nil {
		return
	}
	if snap.ComputedAt.Valid {
		block.BoardUpdatedAt = snap.ComputedAt.Time.UTC()
		if now := a.now(); !now.IsZero() && now.Sub(snap.ComputedAt.Time) > 15*time.Minute {
			block.BoardStale = true
		}
	}
	since := time.Time{}
	if snap.WindowStart.Valid {
		since = snap.WindowStart.Time.UTC()
	} else if snap.ComputedAt.Valid {
		since = snap.ComputedAt.Time.UTC().Add(-24 * time.Hour)
	}
	hoursByOffer := map[string][]approval.AccountProviderHour{}
	for i := range board.Offers {
		hoursByOffer[board.Offers[i].OfferID] = make([]approval.AccountProviderHour, 24)
		for h := range hoursByOffer[board.Offers[i].OfferID] {
			hoursByOffer[board.Offers[i].OfferID][h] = approval.AccountProviderHour{State: "none"}
		}
	}
	if rows, err := a.perf.ListAccountProviderHours(ctx, regionID, recipeID, since); err == nil {
		for _, h := range rows {
			if h.HourIndex < 0 || h.HourIndex >= 24 || h.Checks <= 0 {
				continue
			}
			hs := hoursByOffer[h.OfferID]
			if hs == nil {
				continue
			}
			state := "ok"
			if h.Failures > 0 {
				state = "fail"
			}
			hs[h.HourIndex] = approval.AccountProviderHour{State: state}
		}
	}
	for _, offer := range board.Offers {
		name := strings.TrimSpace(offer.ProviderName)
		untrusted := false
		if name == "" {
			name = "Harbor Compute"
		} else if !offer.Platform {
			untrusted = true
		}
		hours := hoursByOffer[offer.OfferID]
		if hours == nil {
			hours = make([]approval.AccountProviderHour, 24)
			for i := range hours {
				hours[i] = approval.AccountProviderHour{State: "none"}
			}
		}
		block.Providers = append(block.Providers, approval.AccountProviderRow{
			Name: name, OfferID: offer.OfferID, Untrusted: untrusted,
			Up:    offer.NodeCount > 0 && offer.NodesUp > 0,
			Hours: hours, Checks: offer.Checks, Failures: offer.Failures,
			Rounds: offer.Rounds, SuccessPct: offer.SuccessPct,
			FirstWordMS: offer.FirstWordMS, TypicalMS: offer.TypicalMS,
			ButtonLabel: "How to use",
		})
	}
}

func mapAccountRouteError(err error) error {
	switch {
	case errors.Is(err, tokenflow.ErrContractNotFound):
		return approval.ErrConsoleNotFound
	case errors.Is(err, tokenflow.ErrPreferenceVersionConflict),
		errors.Is(err, tokenflow.ErrPreferenceNotFound),
		errors.Is(err, tokenflow.ErrPreferenceLocked):
		return approval.ErrConsoleConflict
	case errors.Is(err, tokenflow.ErrInvalidInput),
		errors.Is(err, tokenflow.ErrOfferNotForContract):
		return approval.ErrConsoleInvalid
	default:
		return err
	}
}

func toApprovalRoutePreference(v tokenflow.PreferenceView) approval.AccountRoutePreference {
	offerName := strings.TrimSpace(v.OfferProviderText)
	untrusted := v.OfferProviderUntrusted
	if v.Mode == tokenflow.PreferenceModePinned && offerName == "" && strings.TrimSpace(v.OfferID) != "" {
		offerName = "Unnamed provider"
		untrusted = true
	}
	return approval.AccountRoutePreference{
		Mode: v.Mode, OfferID: v.OfferID, OfferName: offerName,
		OfferUntrusted: untrusted, Fallback: v.Fallback, RequestType: v.RequestType,
		OwnerLocked: v.OwnerLocked, Version: v.Version, SetByKind: v.SetByKind,
	}
}

func (a accountData) AccountRoutes(ctx context.Context, userID string) (approval.AccountRoutesData, error) {
	if a.tokens == nil {
		return approval.AccountRoutesData{}, nil
	}
	contracts, err := a.tokens.ListOwnerContracts(ctx, userID)
	if err != nil {
		return approval.AccountRoutesData{}, mapAccountRouteError(err)
	}
	data := approval.AccountRoutesData{Contracts: make([]approval.AccountRouteContract, 0, len(contracts))}
	for _, c := range contracts {
		pref, err := a.tokens.GetRoutePreferenceAsOwner(ctx, userID, c.ID)
		if err != nil {
			if errors.Is(err, tokenflow.ErrContractNotFound) {
				continue
			}
			return approval.AccountRoutesData{}, mapAccountRouteError(err)
		}
		offers, err := a.tokens.ListOwnerRouteOffers(ctx, userID, c.ID)
		if err != nil {
			if errors.Is(err, tokenflow.ErrContractNotFound) {
				continue
			}
			return approval.AccountRoutesData{}, mapAccountRouteError(err)
		}
		hist, err := a.tokens.GetOwnerRouteChanges(ctx, tokenflow.OwnerRouteChangesInput{
			UserID: userID, ContractID: c.ID, Limit: 5,
		})
		if err != nil {
			if errors.Is(err, tokenflow.ErrContractNotFound) {
				continue
			}
			return approval.AccountRoutesData{}, mapAccountRouteError(err)
		}
		item := approval.AccountRouteContract{
			ID: c.ID, Kind: c.Kind, Model: c.Model, RecipeID: c.RecipeID,
			Quant: c.Quant, Region: c.RegionID, Currency: c.Currency,
			Preference: toApprovalRoutePreference(pref),
		}
		item.Offers = make([]approval.AccountRouteOffer, 0, len(offers))
		for _, o := range offers {
			item.Offers = append(item.Offers, approval.AccountRouteOffer{
				OfferID: o.OfferID, Name: o.Name, Untrusted: o.Untrusted,
			})
		}
		item.Changes = make([]approval.AccountRouteChange, 0, len(hist.Changes))
		for _, ch := range hist.Changes {
			item.Changes = append(item.Changes, approval.AccountRouteChange{
				ID: ch.ID, At: ch.At, Kind: ch.Kind,
				ActorKind: ch.Actor.Kind, ActorName: ch.Actor.Name,
				Reason: ch.Reason.Text, ReasonUntrusted: ch.Reason.Untrusted,
			})
		}
		data.Contracts = append(data.Contracts, item)
	}
	return data, nil
}

func (a accountData) AccountSetRouteChoice(ctx context.Context, userID string, in approval.AccountRouteChoiceInput) (approval.AccountRoutePreference, error) {
	if a.tokens == nil {
		return approval.AccountRoutePreference{}, approval.ErrConsoleNotFound
	}
	saved, err := a.tokens.SetRoutePreferenceAsOwner(ctx, tokenflow.OwnerPreferenceInput{
		UserID: userID, ContractID: in.ContractID, Mode: in.Mode,
		OfferID: in.OfferID, Fallback: in.Fallback, RequestType: in.RequestType,
		ExpectedVersion: in.ExpectedVersion,
	})
	if err != nil {
		return approval.AccountRoutePreference{}, mapAccountRouteError(err)
	}
	return toApprovalRoutePreference(saved), nil
}

func (a accountData) AccountSetRouteLock(ctx context.Context, userID string, in approval.AccountRouteLockInput) (approval.AccountRoutePreference, error) {
	if a.tokens == nil {
		return approval.AccountRoutePreference{}, approval.ErrConsoleNotFound
	}
	saved, err := a.tokens.SetRouteLock(ctx, tokenflow.OwnerLockInput{
		UserID: userID, ContractID: in.ContractID, Locked: in.Locked,
		ExpectedVersion: in.ExpectedVersion,
	})
	if err != nil {
		return approval.AccountRoutePreference{}, mapAccountRouteError(err)
	}
	return toApprovalRoutePreference(saved), nil
}

func toAccountAgentLimits(p policy.Policy) approval.AccountAgentLimits {
	return approval.AccountAgentLimits{
		Currency: p.Currency, SpendPerMonthMax: p.Caps.SpendPerMonthMax,
		SpendPerLeaseMax:       p.Caps.SpendPerLeaseMax,
		UsagePerLeasePerDayMax: p.Caps.UsagePerLeasePerDayMax,
		MaxConcurrentLeases:    p.Caps.MaxConcurrentLeases,
		RenewalMode:            p.Renewal.Mode,
		MaxCostPerRenewal:      p.Renewal.MaxCostPerRenewal,
		PolicyVersion:          p.Version,
	}
}

func mapAccountPolicyError(err error) error {
	switch {
	case errors.Is(err, policy.ErrNotFound):
		return approval.ErrConsoleNotFound
	case errors.Is(err, policy.ErrVersionConflict),
		errors.Is(err, policy.ErrProposalStale),
		errors.Is(err, policy.ErrAgentNotActive):
		return approval.ErrConsoleConflict
	case errors.Is(err, policy.ErrInvalidPolicy):
		return approval.ErrConsoleInvalid
	default:
		return err
	}
}

func (a accountData) AccountAgents(ctx context.Context, userID string) ([]approval.AccountAgent, error) {
	if a.agents == nil {
		return nil, nil
	}
	rows, err := a.agents.ListAccountAgents(ctx, userID, a.nowTime())
	if err != nil {
		return nil, err
	}
	out := make([]approval.AccountAgent, 0, len(rows))
	for _, r := range rows {
		spent := r.MonthlySpent
		if amt, perr := money.Parse(spent, r.Currency); perr == nil {
			spent = amt.ValueString()
		}
		item := approval.AccountAgent{
			ID: r.ID, WalletID: r.WalletID, Region: r.RegionID,
			DisplayName: r.DisplayName, KeyFingerprint: r.KeyFp,
			Status: r.Status, CreatedAt: r.CreatedAt, RevokedAt: r.RevokedAt,
			MonthlySpent: spent, HasPolicy: r.HasPolicy,
		}
		if r.HasPolicy {
			item.Limits = toAccountAgentLimits(r.Policy)
		}
		item.RunningLeases = make([]approval.AccountRunningLease, 0, len(r.RunningLeases))
		for _, l := range r.RunningLeases {
			item.RunningLeases = append(item.RunningLeases, approval.AccountRunningLease{
				ID: l.ID, Model: l.Model, State: l.State,
				PeriodStart: l.PeriodStart, PeriodEnd: l.PeriodEnd,
			})
		}
		out = append(out, item)
	}
	return out, nil
}

func (a accountData) AccountAgentLimits(ctx context.Context, userID, agentID string) (approval.AccountAgentLimits, error) {
	agents, err := a.AccountAgents(ctx, userID)
	if err != nil {
		return approval.AccountAgentLimits{}, err
	}
	for _, ag := range agents {
		if ag.ID == agentID {
			if !ag.HasPolicy {
				return approval.AccountAgentLimits{}, approval.ErrConsoleConflict
			}
			return ag.Limits, nil
		}
	}
	return approval.AccountAgentLimits{}, approval.ErrConsoleNotFound
}

func (a accountData) AccountSetLimits(ctx context.Context, userID, agentID string, in approval.AccountLimitsInput) (approval.AccountAgentLimits, error) {
	if a.policy == nil {
		return approval.AccountAgentLimits{}, approval.ErrConsoleNotFound
	}
	pol, err := a.policy.SetPolicyAsOwner(ctx, policy.SetPolicyAsOwnerParams{
		UserID: userID, AgentID: agentID, ExpectedVersion: in.ExpectedVersion,
		SpendPerMonthMax: in.SpendPerMonthMax, SpendPerLeaseMax: in.SpendPerLeaseMax,
		UsagePerLeasePerDayMax: in.UsagePerLeasePerDayMax,
		MaxConcurrentLeases:    in.MaxConcurrentLeases,
		RenewalMode:            in.RenewalMode,
		Now:                    a.nowTime().UTC(),
	})
	if err != nil {
		return approval.AccountAgentLimits{}, mapAccountPolicyError(err)
	}
	return toAccountAgentLimits(pol), nil
}

func (a accountData) AccountDisconnectAgent(ctx context.Context, userID, agentID string) error {
	if a.revoker == nil {
		return approval.ErrConsoleNotFound
	}
	err := a.revoker.RevokeAgentAsOwner(ctx, userID, agentID, a.nowTime().UTC())
	if err != nil {
		if errors.Is(err, auth.ErrNotFound) {
			return approval.ErrConsoleNotFound
		}
		return err
	}
	return nil
}
