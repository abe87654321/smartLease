package reports

// The comparison report (B4-03, IMPLEMENTATION.md §6.19, DESIGN.md §6.1):
// answers "is renting this model here a good deal?" for one wallet — the
// wallet's cost_per_1k_tokens (C-3 basis) over the current local month, its
// current effective per-1k output price, the official-API baseline from the
// C-7 market-data feed (cited, never silently mixed) and the region's
// alternative offerings with honest (possibly negative) savings.
//
// Invariants: wallet/region isolation (hard rule 10 — the wallet section is
// the isolated part; a wallet without rows for the model gets an empty
// wallet section, still a 200), exact decimal Money on every figure (hard
// rule 1), a source_ref for every figure (ledger refs for wallet money,
// market_price_refs id for baseline, catalog refs for offerings), and
// untrusted: true on every third-party text (the baseline source label, the
// lessor display names — hard rule 7). market_price_refs is REFERENCE DATA
// ONLY: this report cites it; billing never reads it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/db"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
)

// comparisonData is the database-loaded input of the comparison report.
type comparisonData struct {
	Model string

	// Wallet figures (wallet-scoped — hard rule 10), model-scoped over the
	// current local month window.
	LeaseCharges    []chargeAgg
	ContractCharges []contractChargeAgg
	TokensOut       int64

	// The NEWEST market_price_refs entry for (region, model) — nil when the
	// model has no market-data entry at all. REFERENCE DATA ONLY: this is
	// the only report read of the table; no billing query ever touches it.
	MarketRef *marketRef

	// The wallet's active token contracts for the model (signed flow;
	// serviceable plan) — the effective-price source.
	ActiveContracts []activeModelContract

	// The region's active pool deployments for the model + the public
	// lessor profiles of their owners (owners without a profile have no
	// entry — the builder keeps the owner id and omits the name).
	PoolDeployments []poolDeploymentInfo
	LessorProfiles  map[string]lessorPublicInfo
}

// marketRef is one market_price_refs row (exact decimal strings — hard rule
// 1: reference prices never pass through a float).
type marketRef struct {
	ID         string
	Version    int32
	Source     string
	AsOf       time.Time
	PriceIn1k  string
	PriceOut1k string
}

// activeModelContract is one signed active contract for the model (the body
// carries the pinned usage price ref — pricing.Usage.PriceRef).
type activeModelContract struct {
	ID   string
	Kind string
	Body []byte
}

// poolDeploymentInfo is one active pool deployment in the region for the
// model (owner "" = platform node).
type poolDeploymentInfo struct {
	ID        string
	NodeClass string
	RecipeID  string
	OwnerID   string
	Trust     string
}

// lessorPublicInfo is the public profile subset for an offering line
// (hard rule 7: DisplayName is agent-supplied — the builder marks it
// untrusted; ReputationScore/UptimePct are server-computed, exact decimal
// strings — B3-06).
type lessorPublicInfo struct {
	DisplayName     string
	ReputationScore string
	UptimePct       string
}

// loadComparisonData reads every comparison input in the caller's read
// transaction (one consistent snapshot like every other report).
func loadComparisonData(ctx context.Context, q *db.Queries, walletID, currency, region, model string, now, from, to time.Time) (comparisonData, error) {
	var out comparisonData
	out.Model = model
	ws, we := reportTS(from), reportTS(to)

	leaseCharges, err := q.SumWalletModelLeaseCharges(ctx, db.SumWalletModelLeaseChargesParams{
		WalletID: walletID, Currency: currency,
		WindowStart: ws, WindowStart_2: we, Model: model,
	})
	if err != nil {
		return comparisonData{}, fmt.Errorf("reports: sum model lease charges: %w", err)
	}
	for _, row := range leaseCharges {
		amt, err := parseDecimal(row.Amount)
		if err != nil {
			return comparisonData{}, err
		}
		out.LeaseCharges = append(out.LeaseCharges, chargeAgg{
			Kind: row.Kind, Amount: amt, Count: row.ChargeCount, MinSeq: row.MinSeq, MaxSeq: row.MaxSeq,
		})
	}

	contractCharges, err := q.SumWalletModelContractCharges(ctx, db.SumWalletModelContractChargesParams{
		WalletID: walletID, Currency: currency,
		WindowStart: ws, WindowStart_2: we, Model: model,
	})
	if err != nil {
		return comparisonData{}, fmt.Errorf("reports: sum model contract charges: %w", err)
	}
	for _, row := range contractCharges {
		amt, err := parseDecimal(row.Amount)
		if err != nil {
			return comparisonData{}, err
		}
		out.ContractCharges = append(out.ContractCharges, contractChargeAgg{
			Kind: row.Kind, Amount: amt, Count: row.ChargeCount, MinSeq: row.MinSeq, MaxSeq: row.MaxSeq,
		})
	}

	tokens, err := q.SumWalletModelUsageTokens(ctx, db.SumWalletModelUsageTokensParams{
		WalletID: walletID, WindowStart: ws, WindowStart_2: we, Model: model,
	})
	if err != nil {
		return comparisonData{}, fmt.Errorf("reports: sum model usage tokens: %w", err)
	}
	out.TokensOut = tokens.LeaseTokensOut + tokens.ContractTokensOut

	ref, err := q.GetNewestMarketPriceRef(ctx, db.GetNewestMarketPriceRefParams{
		RegionID: region, Model: model,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			ref = db.GetNewestMarketPriceRefRow{}
		} else {
			return comparisonData{}, fmt.Errorf("reports: get newest market price ref: %w", err)
		}
	}
	if ref.ID != "" {
		out.MarketRef = &marketRef{
			ID:         ref.ID,
			Version:    ref.Version,
			Source:     ref.Source,
			AsOf:       reportTime(ref.AsOf),
			PriceIn1k:  ref.PriceIn1k,
			PriceOut1k: ref.PriceOut1k,
		}
	}

	contracts, err := q.ListWalletActiveModelContracts(ctx, db.ListWalletActiveModelContractsParams{
		WalletID: walletID, Model: model, Now: reportTS(now),
	})
	if err != nil {
		return comparisonData{}, fmt.Errorf("reports: list active model contracts: %w", err)
	}
	for _, row := range contracts {
		out.ActiveContracts = append(out.ActiveContracts, activeModelContract{
			ID: row.ID, Kind: row.Kind, Body: row.Body,
		})
	}

	// The retiring predicate compares node_retirements.effective_at > now:
	// the report clock MUST be passed (a zero value is a SQL NULL, and
	// `effective_at > NULL` is NULL-false — NOT EXISTS would then always
	// hold and a node with a future-dated retirement notice would be
	// listed as an offering even though the router's admission excludes
	// it, B4-05 MEDIUM fix; the SQL comment in comparison.sql documents
	// the same predicate).
	deployments, err := q.ListRegionPoolDeploymentsForModel(ctx, db.ListRegionPoolDeploymentsForModelParams{
		RegionID: region, Model: model, Now: reportTS(now),
	})
	if err != nil {
		return comparisonData{}, fmt.Errorf("reports: list region pool deployments: %w", err)
	}
	owners := make(map[string]bool)
	for _, row := range deployments {
		d := poolDeploymentInfo{
			ID: row.ID, NodeClass: row.NodeClass, RecipeID: row.RecipeID, Trust: row.Trust,
		}
		if row.OwnerID.Valid {
			d.OwnerID = row.OwnerID.String
			owners[d.OwnerID] = true
		}
		out.PoolDeployments = append(out.PoolDeployments, d)
	}
	if len(owners) > 0 {
		ids := make([]string, 0, len(owners))
		for id := range owners {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		profiles, err := q.ListLessorPublicProfiles(ctx, ids)
		if err != nil {
			return comparisonData{}, fmt.Errorf("reports: list lessor public profiles: %w", err)
		}
		out.LessorProfiles = make(map[string]lessorPublicInfo, len(profiles))
		for _, row := range profiles {
			out.LessorProfiles[row.UserID] = lessorPublicInfo{
				DisplayName:     row.DisplayName,
				ReputationScore: row.ReputationScore,
				UptimePct:       row.UptimePct,
			}
		}
	}
	return out, nil
}

// per1k places: the per-1k figures are exact decimals rounded to the money
// storage precision (6 places) — the same rounding as the router's
// TOU-adjusted price (priceDisplayPlaces).
const per1KPlaces = 6

// touMultiplierGate returns the current local hour's TOU multiplier, or a
// wrapped ErrInvalidInput when the schedule is corrupt (the multiplier
// outside (0,1]). The (0,1] contract is the BILLING one (the list price is
// the upper bound of the hourly charge): a corrupt schedule fails closed —
// never a silently wrong comparison. The catalog constructor already
// rejects corrupt schedules (pricing package tests); this gate is the
// read-time re-check (the defense-in-depth branch of effectivePer1KOut),
// extracted as a pure function so the invariant is unit-testable.
func touMultiplierGate(sched pricing.TOUSchedule, at time.Time, loc *time.Location) (decimal.Decimal, error) {
	m := sched.Hours[at.In(loc).Hour()]
	if !m.IsPositive() || m.GreaterThan(decimal.NewFromInt(1)) {
		return decimal.Decimal{}, fmt.Errorf("%w: TOU multiplier %s must be in (0,1]", ErrInvalidInput, m)
	}
	return m, nil
}

// effectivePer1KOut computes the wallet's current effective per-1k OUTPUT
// price: the MINIMUM TOU-adjusted per-1k output price over its active
// (signed) flow + serviceable plan contracts for the model — the same price
// the router ranks on (Per1MOut × the region's current local-hour TOU
// multiplier ÷ 1000, rounded 6 places). It returns ok=false (no error) when
// no active contract carries a usable pinned price; the builder then emits a
// null figure + a note instead of a fabricated price. A corrupt TOU schedule
// is an error (fail closed — touMultiplierGate).
func effectivePer1KOut(currency string, region string, now time.Time, loc *time.Location, cat *pricing.Catalog, contracts []activeModelContract) (money.Amount, string, bool, error) {
	multiplier := decimal.NewFromInt(1)
	touID := ""
	sched, err := cat.TOUSchedule(region, now)
	if err == nil {
		m, err := touMultiplierGate(sched, now, loc)
		if err != nil {
			return money.Amount{}, "", false, err
		}
		multiplier = m
		touID = sched.ID
	} else if !errors.Is(err, pricing.ErrInvalidQuote) {
		return money.Amount{}, "", false, fmt.Errorf("reports: load TOU schedule: %w", err)
	}

	var best *money.Amount
	bestRef := ""
	for i := range contracts {
		c := &contracts[i]
		if len(c.Body) == 0 {
			continue
		}
		var body contract.Contract
		if err := json.Unmarshal(c.Body, &body); err != nil || body.Pricing.Usage.PriceRef == "" {
			continue
		}
		up, err := cat.UsagePriceByID(body.Pricing.Usage.PriceRef)
		if err != nil || !up.Per1MOut.Valid() || !up.Per1MOut.IsPositive() {
			continue // unknown/unpriced ref: the contract has no price term
		}
		per1k := up.Per1MOut.Decimal().Mul(multiplier).Div(decimal.NewFromInt(1000)).Round(per1KPlaces)
		amt, err := money.FromDecimal(per1k, money.Currency(currency))
		if err != nil {
			continue // unrepresentable: degrade (skip the contract)
		}
		ref := "contract:" + c.ID + " + catalog:usage:" + up.ID
		if touID != "" {
			ref += " + " + touID
		}
		if best != nil {
			cmp, err := amt.Cmp(*best)
			if err != nil {
				continue
			}
			if cmp >= 0 {
				continue
			}
		}
		best = &amt
		bestRef = ref
	}
	if best == nil {
		return money.Amount{}, "", false, nil
	}
	return *best, bestRef, true, nil
}

// BuildComparison renders the comparison report. Every figure goes through
// the figure recorder (source_ref per figure); third-party text (the baseline
// source label, lessor display names) always carries untrusted: true.
func BuildComparison(meta buildMeta, d comparisonData, cat *pricing.Catalog, marketDataMaxAgeDays int) (Report, error) {
	w := meta.Window
	f := newFigures()
	baseRef := metricRef("comparison", w.From, w.To)

	// --- wallet section (the isolated part: the wallet's own money) ---
	kt := aggregateCharges(chargeKindRows(d.LeaseCharges, d.ContractCharges))
	costPer1K, costPer1KOK, err := costPer1KTokens(meta.Currency, kt.costBasisNet(), d.TokensOut)
	if err != nil {
		return Report{}, err
	}
	var costPer1KValue any
	if costPer1KOK {
		costPer1KValue = f.money("wallet/cost_per_1k_tokens", costPer1K,
			kt.netRef(meta.Region, w)+" + "+metricRef("usage.tokens_out", w.From, w.To))
	} else {
		costPer1KValue = nil
		f.nil("wallet/cost_per_1k_tokens", metricRef("no_tokens", w.From, w.To))
	}

	effective, effectiveRef, effectiveOK, err := effectivePer1KOut(meta.Currency, meta.Region, meta.Now, w.Loc, cat, d.ActiveContracts)
	if err != nil {
		return Report{}, err
	}
	var effectiveValue any
	if effectiveOK {
		effectiveValue = f.money("wallet/effective_per_1k_out", effective, effectiveRef)
	} else {
		effectiveValue = nil
		f.nil("wallet/effective_per_1k_out", metricRef("no_effective_price", w.From, w.To))
	}

	walletDatum := map[string]any{
		"model":                f.str("wallet/model", d.Model, baseRef),
		"tokens_out":           f.num("wallet/tokens_out", d.TokensOut, metricRef("usage.tokens_out", w.From, w.To)),
		"cost_per_1k_tokens":   costPer1KValue,
		"effective_per_1k_out": effectiveValue,
	}
	if kt.minSeq > 0 || len(d.LeaseCharges) > 0 || len(d.ContractCharges) > 0 {
		rentalAmt, err := amountOf(meta.Currency, kt.amount("rental_hour"))
		if err != nil {
			return Report{}, err
		}
		usageAmt, err := amountOf(meta.Currency, kt.amount("usage"))
		if err != nil {
			return Report{}, err
		}
		creditsAmt, err := amountOf(meta.Currency, kt.amount("credit"))
		if err != nil {
			return Report{}, err
		}
		netAmt, err := amountOf(meta.Currency, kt.costBasisNet())
		if err != nil {
			return Report{}, err
		}
		walletDatum["charges"] = map[string]any{
			"rental":  f.money("wallet/charges/rental", rentalAmt, kt.kindRef(meta.Region, "rental_hour", w)),
			"usage":   f.money("wallet/charges/usage", usageAmt, kt.kindRef(meta.Region, "usage", w)),
			"credits": f.money("wallet/charges/credits", creditsAmt, kt.kindRef(meta.Region, "credit", w)),
			"net":     f.money("wallet/charges/net", netAmt, kt.netRef(meta.Region, w)),
		}
	}
	if len(d.ActiveContracts) > 0 {
		lines := make([]any, 0, len(d.ActiveContracts))
		for i := range d.ActiveContracts {
			c := &d.ActiveContracts[i]
			priceRef := ""
			var body contract.Contract
			if len(c.Body) > 0 {
				if err := json.Unmarshal(c.Body, &body); err == nil {
					priceRef = body.Pricing.Usage.PriceRef
				}
			}
			lines = append(lines, map[string]any{
				"contract_id":     c.ID,
				"kind":            c.Kind,
				"usage_price_ref": f.str("wallet/contracts/"+c.ID+"/usage_price_ref", priceRef, "contract:"+c.ID),
			})
		}
		walletDatum["contracts"] = lines
	}

	// --- baseline (C-7 market data — REFERENCE ONLY, never a billing input)
	suggestions := make([]any, 0, 4)
	addSuggestion := func(code, text string, untrusted bool) {
		suggestions = append(suggestions, map[string]any{
			"code": code,
			"note": map[string]any{"untrusted": untrusted, "text": text},
		})
	}

	var baselineDatum map[string]any
	maxAge := time.Duration(marketDataMaxAgeDays) * 24 * time.Hour
	switch {
	case d.MarketRef == nil:
		addSuggestion("baseline_missing",
			fmt.Sprintf("No official-API baseline data for %s/%s; the baseline section is omitted.", meta.Region, d.Model),
			false)
	case d.MarketRef.AsOf.Before(meta.Now.Add(-maxAge)):
		// A STALE newest entry is omitted and cited as such — never
		// replaced by an older fresh version (no silent mix of vintages,
		// §6.19). The source label is third-party text -> untrusted.
		ageDays := int(meta.Now.Sub(d.MarketRef.AsOf).Hours() / 24)
		addSuggestion("baseline_stale",
			fmt.Sprintf("No fresh official-API baseline for %s/%s: the newest entry (version %d, source: %s, as-of %s) is %d days old, beyond the %d-day freshness bound; the baseline section is omitted.",
				meta.Region, d.Model, d.MarketRef.Version, d.MarketRef.Source, d.MarketRef.AsOf.Format("2006-01-02"), ageDays, marketDataMaxAgeDays),
			true)
	default:
		ref := d.MarketRef
		refID := "mpr:" + ref.ID
		inD, err := parseDecimal(ref.PriceIn1k)
		if err != nil {
			return Report{}, err
		}
		outD, err := parseDecimal(ref.PriceOut1k)
		if err != nil {
			return Report{}, err
		}
		priceIn, err := amountOf(meta.Currency, inD)
		if err != nil {
			return Report{}, err
		}
		priceOut, err := amountOf(meta.Currency, outD)
		if err != nil {
			return Report{}, err
		}
		baselineDatum = map[string]any{
			"source":     map[string]any{"text": ref.Source, "untrusted": true},
			"as_of":      f.str("baseline/as_of", localRFC3339(ref.AsOf, w), refID),
			"version":    f.num("baseline/version", int64(ref.Version), refID),
			"per_1k_in":  f.money("baseline/per_1k_in", priceIn, refID),
			"per_1k_out": f.money("baseline/per_1k_out", priceOut, refID),
		}
		if effectiveOK {
			savings, err := effective.Sub(priceOut)
			if err != nil {
				return Report{}, err
			}
			baselineDatum["savings_per_1k_out"] = f.money("baseline/savings_per_1k_out", savings, effectiveRef+" - "+refID)
			if cmp, err := effective.Cmp(priceOut); err == nil {
				if cmp < 0 {
					addSuggestion("cheaper_than_baseline",
						fmt.Sprintf("Your current effective per-1k output price (%s) is below the official-API baseline (%s).",
							effective.ValueString(), priceOut.ValueString()), false)
				} else {
					addSuggestion("pricier_than_baseline",
						fmt.Sprintf("Your current effective per-1k output price (%s) is at or above the official-API baseline (%s).",
							effective.ValueString(), priceOut.ValueString()), false)
				}
			}
		} else {
			baselineDatum["savings_per_1k_out"] = nil
			f.nil("baseline/savings_per_1k_out", metricRef("no_effective_price", w.From, w.To))
		}
	}

	// --- offerings (the region's alternatives — read-time catalog data) ---
	offerings := make([]any, 0, 4)
	// addSavings appends the honest savings figure (the wallet's effective
	// per-1k output price MINUS the offering's per-1k output price — may be
	// negative: an honest comparison, not marketing); null while the wallet
	// has no effective price.
	addSavings := func(m map[string]any, path string, offeringOut money.Amount, offeringRef string) error {
		if !effectiveOK {
			m["savings_per_1k_out"] = nil
			f.nil(path, metricRef("no_effective_price", w.From, w.To))
			return nil
		}
		savings, err := effective.Sub(offeringOut)
		if err != nil {
			return err
		}
		m["savings_per_1k_out"] = f.money(path, savings, effectiveRef+" - "+offeringRef)
		return nil
	}
	usagePrice, hasUsagePrice := catalogUsagePrice(cat, meta.Region, d.Model)
	if hasUsagePrice {
		one := decimal.NewFromInt(1)
		per1kIn, err := usagePrice.Per1MIn.MulDecimal(one.Div(decimal.NewFromInt(1000)))
		if err != nil {
			return Report{}, err
		}
		per1kOut, err := usagePrice.Per1MOut.MulDecimal(one.Div(decimal.NewFromInt(1000)))
		if err != nil {
			return Report{}, err
		}
		per1kCache, err := usagePrice.Per1MCache.MulDecimal(one.Div(decimal.NewFromInt(1000)))
		if err != nil {
			return Report{}, err
		}
		usageRef := "catalog:usage:" + usagePrice.ID
		usageLine := map[string]any{
			"kind":         "usage",
			"per_1k_in":    f.money("offerings/usage/per_1k_in", per1kIn, usageRef),
			"per_1k_out":   f.money("offerings/usage/per_1k_out", per1kOut, usageRef),
			"per_1k_cache": f.money("offerings/usage/per_1k_cache", per1kCache, usageRef),
		}
		if err := addSavings(usageLine, "offerings/usage/savings_per_1k_out", per1kOut, usageRef); err != nil {
			return Report{}, err
		}
		offerings = append(offerings, usageLine)

		// The plan price is the sum of the signed quotas at the catalog's
		// per-1M prices (PlanPrice, B2), so its pro-rata per-1k OUTPUT price
		// is exactly the catalog per-1M output price ÷ 1000.
		planLine := map[string]any{
			"kind":       "plan",
			"per_1k_out": f.money("offerings/plan/per_1k_out", per1kOut, usageRef),
		}
		if err := addSavings(planLine, "offerings/plan/savings_per_1k_out", per1kOut, usageRef); err != nil {
			return Report{}, err
		}
		offerings = append(offerings, planLine)
	}

	// Node-class lines: the platform list price per day for every node class
	// offered in the region (a daily rate — no per-1k figure, so no savings).
	machines, err := cat.Machines(meta.Region)
	if err != nil {
		return Report{}, fmt.Errorf("reports: list region machines: %w", err)
	}
	classSeen := make(map[string]bool)
	nodeClasses := make([]string, 0)
	for _, m := range machines {
		if !classSeen[m.NodeClass] {
			classSeen[m.NodeClass] = true
			nodeClasses = append(nodeClasses, m.NodeClass)
		}
	}
	sort.Strings(nodeClasses)
	for _, nc := range nodeClasses {
		rate, err := cat.ListRate(meta.Region, nc)
		if err != nil {
			continue // class without a list rate: no line
		}
		line := map[string]any{
			"kind":         "node_class",
			"node_class":   nc,
			"rate_per_day": f.money("offerings/node_class/"+nc+"/rate_per_day", rate.RatePerDay, "catalog:list_rate:"+meta.Region+":"+nc),
		}
		offerings = append(offerings, line)
	}

	// Pool-deployment lines: what the strategy router can actually route to
	// in the region for this model. A lessor-owned line carries the owner's
	// public profile (display name untrusted — hard rule 7; reputation /
	// uptime are server-computed).
	for i := range d.PoolDeployments {
		pd := &d.PoolDeployments[i]
		line := map[string]any{
			"kind":          "pool_deployment",
			"deployment_id": f.str("offerings/pool_deployment/"+pd.ID+"/deployment_id", pd.ID, "catalog:deployment:"+pd.ID),
			"node_class":    pd.NodeClass,
			"recipe_id":     f.str("offerings/pool_deployment/"+pd.ID+"/recipe_id", pd.RecipeID, "catalog:deployment:"+pd.ID),
			"trust":         f.str("offerings/pool_deployment/"+pd.ID+"/trust", pd.Trust, "catalog:deployment:"+pd.ID),
		}
		if pd.OwnerID != "" {
			lessorLine := map[string]any{"id": pd.OwnerID}
			if info, ok := d.LessorProfiles[pd.OwnerID]; ok && info.DisplayName != "" {
				lessorLine["display_name"] = map[string]any{"text": info.DisplayName, "untrusted": true}
			}
			if info, ok := d.LessorProfiles[pd.OwnerID]; ok {
				if info.ReputationScore != "" {
					lessorLine["reputation_score"] = f.str("offerings/pool_deployment/"+pd.ID+"/lessor/reputation_score", info.ReputationScore, "lessor:"+pd.OwnerID)
				}
				if info.UptimePct != "" {
					lessorLine["uptime_pct"] = f.str("offerings/pool_deployment/"+pd.ID+"/lessor/uptime_pct", info.UptimePct, "lessor:"+pd.OwnerID)
				}
			}
			line["lessor"] = lessorLine
		}
		offerings = append(offerings, line)
	}

	// --- wallet-empty note + honest-offering suggestion ---
	if d.TokensOut == 0 && len(d.LeaseCharges) == 0 && len(d.ContractCharges) == 0 && len(d.ActiveContracts) == 0 {
		addSuggestion("no_wallet_data",
			fmt.Sprintf("This wallet has no %s usage or active token contracts in the current month; the wallet section is empty.", d.Model),
			false)
	}
	if !effectiveOK {
		addSuggestion("no_effective_price",
			fmt.Sprintf("The wallet has no active flow/plan contract with a usable usage price for %s; the effective per-1k price and savings figures are null.", d.Model),
			false)
	}
	if effectiveOK {
		cheaper := 0
		bestKind, bestSavings := "", money.Amount{}
		for _, line := range offerings {
			l, ok := line.(map[string]any)
			if !ok {
				continue
			}
			s, ok := l["savings_per_1k_out"].(money.Amount)
			if !ok || !s.IsPositive() {
				continue
			}
			cheaper++
			if bestKind == "" {
				bestKind, bestSavings = l["kind"].(string), s
			} else {
				if c, err := s.Cmp(bestSavings); err == nil && c > 0 {
					bestKind, bestSavings = l["kind"].(string), s
				}
			}
		}
		if cheaper > 0 {
			addSuggestion("cheaper_offering_available",
				fmt.Sprintf("%d offering line(s) are cheaper than your current effective per-1k output price (best: %s, saving %s per 1k).",
					cheaper, bestKind, bestSavings.ValueString()), false)
		}
	}

	data := map[string]any{
		"window":      windowMap(w),
		"wallet":      walletDatum,
		"offerings":   offerings,
		"suggestions": suggestions,
	}
	// The baseline section is present only when a fresh entry exists (a
	// stale/missing entry omits the section and explains itself in the
	// suggestions — §6.19).
	if baselineDatum != nil {
		data["baseline"] = baselineDatum
	}
	return Report{
		Type: TypeComparison, Region: meta.Region, Currency: meta.Currency, Timezone: meta.Timezone,
		GeneratedAt: meta.Now, Data: data, SourceRefs: f.refs,
	}, nil
}

// catalogUsagePrice returns the catalog usage price for (region, model) —
// exactly one per region+model by catalog construction.
func catalogUsagePrice(cat *pricing.Catalog, region, model string) (pricing.UsagePrice, bool) {
	ups, err := cat.TokenMarket(region)
	if err != nil {
		return pricing.UsagePrice{}, false
	}
	for i := range ups {
		if ups[i].Model == model {
			return ups[i], true
		}
	}
	return pricing.UsagePrice{}, false
}
