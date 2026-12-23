package reports

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
)

type buildMeta struct {
	Region   string
	Currency string
	Timezone string
	Window   window
	Now      time.Time
	// GroupByLessor is true when the query requested ?group_by=lessor
	// (B3-08): the usage/cost builders add the by_lessor section. The
	// additive per-owner lines on owner-attributed rows are present
	// regardless of this flag.
	GroupByLessor bool
}

type leaseInfo struct {
	ID              string
	State           string
	SLAStatus       string
	CreatedAt       time.Time
	PeriodStart     time.Time
	PeriodEnd       time.Time
	Model           string
	NodeClass       string
	RecipeID        string
	BenchmarkID     string
	UptimeTarget    string
	LatencyTargetMs string
	TOUEnabled      bool
	TOUScheduleRef  string
}

type chargeAgg struct {
	Kind           string
	Amount         decimal.Decimal
	Count          int64
	MinSeq, MaxSeq int64
}

type leaseChargeAgg struct {
	LeaseID        string
	Kind           string
	Amount         decimal.Decimal
	Count          int64
	MinSeq, MaxSeq int64
}

type creditRow struct {
	ChargeID    string
	LeaseID     string
	Amount      decimal.Decimal
	WindowStart time.Time
	WindowEnd   time.Time
	LedgerSeq   int64
}

type usageLeaseAgg struct {
	LeaseID, Model                   string
	TokensIn, TokensOut, TokensCache int64
	Batches, PendingBatches          int64
}

type usageHourAgg struct {
	LeaseID     string
	LocalHour   int
	TokensIn    int64
	TokensOut   int64
	TokensCache int64
}

// Flow contract aggregates (B1-08, DESIGN.md §6.1): wallet-scoped rows keyed
// by contract_id (no lease id); exact decimals, typed Money, source_refs as
// for lease rows. Existing lease rows and report keys are unchanged.
type contractChargeAgg struct {
	ContractID     string
	Kind           string
	Model          string
	Amount         decimal.Decimal
	Count          int64
	MinSeq, MaxSeq int64
}

type usageContractAgg struct {
	ContractID     string
	Model          string
	TokensIn       int64
	TokensOut      int64
	TokensCache    int64
	Batches        int64
	PendingBatches int64
}

// Owner-attributed (lessor) rows (B3-08, DESIGN §6.1): loaded only for the
// usage and cost reports, and only for nodes with a node owner. Empty for
// wallets whose rows are all on platform nodes, so those reports stay
// byte-identical.
type lessorChargeAgg struct {
	OwnerID string
	Kind    string
	Amount  decimal.Decimal
	Count   int64
	MinSeq  int64
	MaxSeq  int64
}

type lessorTokenAgg struct {
	OwnerID        string
	TokensIn       int64
	TokensOut      int64
	TokensCache    int64
	Batches        int64
	PendingBatches int64
}

type lessorLeaseOwner struct {
	LeaseID string
	OwnerID string
}

type lessorContractOwner struct {
	ContractID string
	OwnerID    string
}

type slaSampleRow struct {
	LeaseID string
	At      time.Time
	Source  string
	Up      bool
	RTT     decimal.Decimal
	HasRTT  bool
}

type duplicateChargeRow struct {
	LeaseID        string
	Kind           string
	Amount         decimal.Decimal
	Currency       string
	WindowStart    time.Time
	Count          int64
	MinSeq, MaxSeq int64
}

type failedConfirmationRow struct {
	ID, AgentID, Kind, Status string
	CreatedAt, Deadline       time.Time
}

type endpointKeyRow struct {
	ID                   string
	LeaseID              string
	Last4                string
	CreatedAt            time.Time
	ExpiresAt, RevokedAt *time.Time
}

type reportData struct {
	leases           []leaseInfo
	chargeTotals     []chargeAgg
	chargeByLease    []leaseChargeAgg
	credits          []creditRow
	usageByLease     []usageLeaseAgg
	usageByLeaseHour []usageHourAgg
	// Flow contract rows (B1-08); empty for wallets without flow usage.
	contractChargesByKind     []contractChargeAgg
	contractChargesByContract []contractChargeAgg
	usageByContract           []usageContractAgg
	// Owner-attributed rows (B3-08); nil for every report but usage/cost.
	lessorChargesByOwner []lessorChargeAgg
	lessorTokensByOwner  []lessorTokenAgg
	lessorLeaseOwners    []lessorLeaseOwner
	lessorContractOwners []lessorContractOwner
	// owner_id -> public profile display name (owners without a profile row
	// have no entry; the builder then omits the display name, keeps the id).
	lessorDisplayNames  map[string]string
	slaSamples          []slaSampleRow
	duplicates          []duplicateChargeRow
	failedConfirmations []failedConfirmationRow
	endpointKeys        []endpointKeyRow
}

// figureRecorder records a source_ref for every figure added to report data.
type figureRecorder struct {
	refs map[string]string
}

func newFigures() *figureRecorder {
	return &figureRecorder{refs: make(map[string]string)}
}

func (f *figureRecorder) num(path string, v int64, ref string) int64 {
	f.refs[path] = ref
	return v
}

func (f *figureRecorder) money(path string, v money.Amount, ref string) money.Amount {
	f.refs[path] = ref
	return v
}

func (f *figureRecorder) str(path, v, ref string) string {
	f.refs[path] = ref
	return v
}

// nil records the source_ref of a figure that is null in data (for example a
// rate with no denominator), so the null keeps its basis note traceable.
func (f *figureRecorder) nil(path, ref string) {
	f.refs[path] = ref
}

func windowMap(w window) map[string]any {
	return map[string]any{
		"from":     w.From.In(w.Loc).Format(time.RFC3339),
		"to":       w.To.In(w.Loc).Format(time.RFC3339),
		"timezone": w.Loc.String(),
	}
}

func localRFC3339(t time.Time, w window) string {
	return t.In(w.Loc).Format(time.RFC3339)
}

func ledgerRef(region string, minSeq, maxSeq int64) string {
	if minSeq <= 0 {
		return ""
	}
	if minSeq == maxSeq {
		return fmt.Sprintf("ledger:%s:%d", region, minSeq)
	}
	return fmt.Sprintf("ledger:%s:%d..%d", region, minSeq, maxSeq)
}

func metricRef(kind string, from, to time.Time) string {
	return fmt.Sprintf("metric:%s:%s:%s", kind, from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339))
}

func metricLeaseRef(kind, leaseID string, from, to time.Time) string {
	return fmt.Sprintf("metric:%s:%s:%s:%s", kind, leaseID, from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339))
}

// metricContractRef is the flow-contract analogue of metricLeaseRef: one
// source_ref per (metric, contract_id, window).
func metricContractRef(kind, contractID string, from, to time.Time) string {
	return fmt.Sprintf("metric:%s:%s:%s:%s", kind, contractID, from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339))
}

// metricLessorRef is the B3-08 per-owner analogue of metricLeaseRef: one
// source_ref per (metric, owner_id, window).
func metricLessorRef(kind, ownerID string, from, to time.Time) string {
	return fmt.Sprintf("metric:%s:%s:%s:%s", kind, ownerID, from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339))
}

// lessorDisplayNameNote renders an owner's agent-supplied public display
// name in the Note shape (hard rule 7: third-party text carries
// untrusted: true — the same shape as the lessor public profile, B3-03).
// An owner without a public profile row gets nil: the builder omits the
// display name and keeps the owner id.
func lessorDisplayNameNote(d reportData, ownerID string) map[string]any {
	name, ok := d.lessorDisplayNames[ownerID]
	if !ok {
		return nil
	}
	return map[string]any{"text": name, "untrusted": true}
}

// lessorOwnerLine is the additive per-owner line on an owner-attributed
// report row (DESIGN §6.1, B3-08): always the owner id, plus the untrusted
// display name when a public profile exists.
func lessorOwnerLine(d reportData, ownerID string) map[string]any {
	line := map[string]any{"id": ownerID}
	if note := lessorDisplayNameNote(d, ownerID); note != nil {
		line["display_name"] = note
	}
	return line
}

// lessorOwnersOf returns the sorted distinct node owners of one contract's
// in-window usage batches (B3-08 additive per-contract line).
func lessorOwnersOf(rows []lessorContractOwner, contractID string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, row := range rows {
		if row.ContractID != contractID || seen[row.OwnerID] {
			continue
		}
		seen[row.OwnerID] = true
		out = append(out, row.OwnerID)
	}
	sort.Strings(out)
	return out
}

// chargeKindRows merges the wallet's lease charge rows and flow contract
// charge rows into the per-kind aggregate input (B1-08): summary
// month-to-date and cost totals count flow usage charges in the same kind
// buckets as lease usage. The 0022 exactly-one-owner CHECK means no charge
// appears in both slices, so nothing is double-counted.
func chargeKindRows(leaseRows []chargeAgg, contractRows []contractChargeAgg) []chargeAgg {
	out := make([]chargeAgg, 0, len(leaseRows)+len(contractRows))
	out = append(out, leaseRows...)
	for _, row := range contractRows {
		out = append(out, chargeAgg{
			Kind: row.Kind, Amount: row.Amount, Count: row.Count, MinSeq: row.MinSeq, MaxSeq: row.MaxSeq,
		})
	}
	return out
}

func baselineRef(asOf, model string, from, to time.Time) string {
	return fmt.Sprintf("baseline:%s:%s:%s:%s", asOf, model, from.UTC().Format(time.RFC3339), to.UTC().Format(time.RFC3339))
}

func amountOf(currency string, d decimal.Decimal) (money.Amount, error) {
	a, err := money.FromDecimal(d, money.Currency(currency))
	if err != nil {
		return money.Amount{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return a, nil
}

// costPer1KTokens computes cost per 1k output tokens:
// net / (tokensOut / 1000) with exact decimals, rounded half-up to 6 decimal
// places (DESIGN.md §6.1, C-3). No binary floats are involved. It returns
// ok=false without error when tokensOut is zero so callers emit a null figure
// with a "no_tokens" basis note instead of dividing by zero.
func costPer1KTokens(currency string, net decimal.Decimal, tokensOut int64) (money.Amount, bool, error) {
	if tokensOut < 0 {
		return money.Amount{}, false, fmt.Errorf("%w: tokens_out must not be negative", ErrInvalidInput)
	}
	if tokensOut == 0 {
		return money.Amount{}, false, nil
	}
	rate := net.Div(decimal.NewFromInt(tokensOut).Div(decimal.NewFromInt(1000))).Round(6)
	a, err := amountOf(currency, rate)
	if err != nil {
		return money.Amount{}, false, err
	}
	return a, true, nil
}

func leaseMap(d reportData) map[string]leaseInfo {
	out := make(map[string]leaseInfo, len(d.leases))
	for _, l := range d.leases {
		out[l.ID] = l
	}
	return out
}

func activeishState(state string) bool {
	switch state {
	case "provisioning", "active", "expiring", "terminating":
		return true
	default:
		return false
	}
}

type kindTotals struct {
	amounts        map[string]decimal.Decimal
	counts         map[string]int64
	minSeq, maxSeq int64
	kindMinMax     map[string][2]int64
}

func aggregateCharges(rows []chargeAgg) kindTotals {
	kt := kindTotals{
		amounts:    map[string]decimal.Decimal{},
		counts:     map[string]int64{},
		kindMinMax: map[string][2]int64{},
	}
	for _, row := range rows {
		kt.amounts[row.Kind] = kt.amounts[row.Kind].Add(row.Amount)
		kt.counts[row.Kind] += row.Count
		if row.MinSeq > 0 {
			if kt.minSeq == 0 || row.MinSeq < kt.minSeq {
				kt.minSeq = row.MinSeq
			}
			if kt.maxSeq == 0 || row.MaxSeq > kt.maxSeq {
				kt.maxSeq = row.MaxSeq
			}
			cur := kt.kindMinMax[row.Kind]
			if cur[0] == 0 || row.MinSeq < cur[0] {
				cur[0] = row.MinSeq
			}
			if row.MaxSeq > cur[1] {
				cur[1] = row.MaxSeq
			}
			kt.kindMinMax[row.Kind] = cur
		}
	}
	return kt
}

func (kt kindTotals) amount(kind string) decimal.Decimal {
	if v, ok := kt.amounts[kind]; ok {
		return v
	}
	return decimal.Zero
}

// has reports whether the window produced any charge of the kind (B2-05:
// additive report keys are present-conditional, so lease/flow-only wallets
// keep byte-identical report shapes).
func (kt kindTotals) has(kind string) bool {
	_, ok := kt.amounts[kind]
	return ok
}

func (kt kindTotals) net() decimal.Decimal {
	return kt.amount("rental_hour").Add(kt.amount("usage")).Sub(kt.amount("credit")).Sub(kt.amount("refund"))
}

// costBasisNet is the cost basis for cost_per_1k_tokens (DESIGN.md §6.1 C-3):
// rental + usage - credits. Refunds are excluded by the formula.
func (kt kindTotals) costBasisNet() decimal.Decimal {
	return kt.amount("rental_hour").Add(kt.amount("usage")).Sub(kt.amount("credit"))
}

func (kt kindTotals) kindRef(region, kind string, w window) string {
	if mm, ok := kt.kindMinMax[kind]; ok && mm[0] > 0 {
		return ledgerRef(region, mm[0], mm[1])
	}
	return metricRef("charges."+kind, w.From, w.To)
}

func (kt kindTotals) netRef(region string, w window) string {
	if kt.minSeq > 0 {
		return ledgerRef(region, kt.minSeq, kt.maxSeq)
	}
	return metricRef("charges.net", w.From, w.To)
}

type probeStats struct {
	samples int64
	up      int64
	errors  int64
	rtts    []decimal.Decimal
}

func computeProbeStats(rows []slaSampleRow, leaseID, source string) probeStats {
	var st probeStats
	for _, row := range rows {
		if row.LeaseID != leaseID {
			continue
		}
		if source != "" && row.Source != source {
			continue
		}
		st.samples++
		if row.Up {
			st.up++
		} else {
			st.errors++
		}
		if row.HasRTT {
			st.rtts = append(st.rtts, row.RTT)
		}
	}
	return st
}

func ratioString(up, samples int64) string {
	if samples <= 0 {
		return ""
	}
	return decimal.NewFromInt(up).DivRound(decimal.NewFromInt(samples), 4).StringFixed(4)
}

func ratioExact(up, samples int64) decimal.Decimal {
	return decimal.NewFromInt(up).DivRound(decimal.NewFromInt(samples), 12)
}

func uptimeTargetOf(l leaseInfo) (decimal.Decimal, bool) {
	if strings.TrimSpace(l.UptimeTarget) == "" {
		return decimal.Zero, false
	}
	t, err := decimal.NewFromString(l.UptimeTarget)
	if err != nil {
		return decimal.Zero, false
	}
	return t, true
}

type slaLeaseEntry struct {
	lease                                 leaseInfo
	platform, client                      probeStats
	platformUptime, clientUptime          string
	platformP95, clientP95                string
	breach, degraded                      bool
	uptimeBelowTarget, latencyAboveTarget bool
}

func computeSLAEntries(meta buildMeta, d reportData) []slaLeaseEntry {
	lmap := leaseMap(d)
	included := make(map[string]bool)
	for _, l := range d.leases {
		if activeishState(l.State) || l.SLAStatus != "ok" {
			included[l.ID] = true
		}
	}
	for _, s := range d.slaSamples {
		included[s.LeaseID] = true
	}
	ids := make([]string, 0, len(included))
	for id := range included {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]slaLeaseEntry, 0, len(ids))
	for _, id := range ids {
		l := lmap[id]
		l.ID = id
		platform := computeProbeStats(d.slaSamples, id, "platform")
		client := computeProbeStats(d.slaSamples, id, "client")
		e := slaLeaseEntry{
			lease: l, platform: platform, client: client,
			platformUptime: ratioString(platform.up, platform.samples),
			clientUptime:   ratioString(client.up, client.samples),
			platformP95:    percentile95(platform.rtts),
			clientP95:      percentile95(client.rtts),
		}
		if platform.samples > 0 {
			if target, ok := uptimeTargetOf(l); ok && ratioExact(platform.up, platform.samples).LessThan(target) {
				e.uptimeBelowTarget = true
			}
		}
		if len(platform.rtts) > 0 && strings.TrimSpace(l.LatencyTargetMs) != "" {
			if target, err := decimal.NewFromString(l.LatencyTargetMs); err == nil {
				if p, err := decimal.NewFromString(e.platformP95); err == nil && p.GreaterThan(target) {
					e.latencyAboveTarget = true
				}
			}
		}
		e.breach = l.SLAStatus == "breached" || e.uptimeBelowTarget
		e.degraded = l.SLAStatus == "degraded" || e.latencyAboveTarget
		out = append(out, e)
	}
	return out
}

// --- summary ---

// BuildSummary builds the summary report (DESIGN.md §6.1).
func BuildSummary(meta buildMeta, d reportData, cat *pricing.Catalog) (Report, error) {
	w := meta.Window
	f := newFigures()

	var active, expiring int64
	type modelPerf struct {
		leases   int64
		bench    pricing.Benchmark
		hasBench bool
	}
	byModelPerf := map[string]*modelPerf{}
	for _, l := range d.leases {
		if l.State == "active" || l.State == "expiring" {
			active++
			if l.State == "expiring" {
				expiring++
			}
		}
		if l.State != "active" && l.State != "expiring" {
			continue
		}
		model := l.Model
		if model == "" {
			continue
		}
		mp := byModelPerf[model]
		if mp == nil {
			mp = &modelPerf{}
			byModelPerf[model] = mp
		}
		mp.leases++
		if l.BenchmarkID != "" {
			if b, err := cat.Benchmark(l.BenchmarkID); err == nil {
				if !mp.hasBench || b.DecodeTokS.GreaterThan(mp.bench.DecodeTokS) ||
					(b.DecodeTokS.Equal(mp.bench.DecodeTokS) && b.ID < mp.bench.ID) {
					mp.bench = b
					mp.hasBench = true
				}
			}
		}
	}

	// B1-08: month-to-date cost includes flow contract usage charges in the
	// same kind buckets (DESIGN §6.1); existing keys unchanged.
	kt := aggregateCharges(chargeKindRows(d.chargeTotals, d.contractChargesByKind))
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
	refundsAmt, err := amountOf(meta.Currency, kt.amount("refund"))
	if err != nil {
		return Report{}, err
	}
	netAmt, err := amountOf(meta.Currency, kt.net())
	if err != nil {
		return Report{}, err
	}

	slaEntries := computeSLAEntries(meta, d)
	var platformSamples, platformUp int64
	var target decimal.Decimal
	hasTarget := false
	var breached, degraded int64
	for _, e := range slaEntries {
		platformSamples += e.platform.samples
		platformUp += e.platform.up
		if t, ok := uptimeTargetOf(e.lease); ok {
			if !hasTarget || t.GreaterThan(target) {
				target = t
				hasTarget = true
			}
		}
		if e.breach {
			breached++
		}
		if e.degraded {
			degraded++
		}
	}
	uptime := ratioString(platformUp, platformSamples)

	anomaliesReport, err := BuildAnomalies(meta, d, cat)
	if err != nil {
		return Report{}, err
	}
	anomalyCount := int64(0)
	if v, ok := anomaliesReport.Data["count"].(int64); ok {
		anomalyCount = v
	}

	slaRef := metricRef("sla", w.From, w.To)
	perfByModel := map[string]any{}
	for model, mp := range byModelPerf {
		entry := map[string]any{
			"leases": f.num("performance/by_model/"+model+"/leases", mp.leases, metricRef("leases.model."+model, w.From, w.To)),
		}
		if mp.hasBench {
			entry["benchmark_id"] = mp.bench.ID
			entry["decode_tok_per_s"] = f.str("performance/by_model/"+model+"/decode_tok_per_s", mp.bench.DecodeTokS.String(), mp.bench.ID)
			entry["ttft_ms"] = f.str("performance/by_model/"+model+"/ttft_ms", mp.bench.TtftMs.String(), mp.bench.ID)
		} else {
			entry["decode_tok_per_s"] = nil
			entry["ttft_ms"] = nil
		}
		perfByModel[model] = entry
	}

	slaBlock := map[string]any{
		"samples":         f.num("sla/samples", platformSamples, slaRef),
		"breached_leases": f.num("sla/breached_leases", breached, slaRef),
		"degraded_leases": f.num("sla/degraded_leases", degraded, slaRef),
		"uptime":          nil,
		"uptime_target":   nil,
	}
	if uptime != "" {
		slaBlock["uptime"] = f.str("sla/uptime", uptime, slaRef)
	}
	if hasTarget {
		slaBlock["uptime_target"] = f.str("sla/uptime_target", target.String(), metricRef("sla.target", w.From, w.To))
	}

	suggestions := make([]any, 0, 3)
	addSuggestion := func(code, text string) {
		suggestions = append(suggestions, map[string]any{
			"code": code,
			"note": map[string]any{"untrusted": false, "text": text},
		})
	}
	if expiring > 0 {
		addSuggestion("renewal_expiring", fmt.Sprintf("%d lease(s) are expiring in the selected window.", expiring))
	}
	if breached > 0 || degraded > 0 {
		addSuggestion("sla_breach_recorded", fmt.Sprintf("%d lease(s) are in breach and %d are degraded for the selected window.", breached, degraded))
	}
	if anomalyCount > 0 {
		addSuggestion("anomalies_detected", fmt.Sprintf("%d anomaly item(s) were detected in the selected window.", anomalyCount))
	}
	if active == 0 {
		addSuggestion("no_active_leases", "No active leases in this wallet.")
	}

	netRef := kt.netRef(meta.Region, w)

	// cost_per_1k_tokens (DESIGN.md §6.1 C-3): (rental + usage - credits)
	// per 1k output tokens, refunds excluded; null + no_tokens basis note
	// when the window has no output tokens. B1-08: the output-token
	// denominator includes flow contract tokens (wallet-scoped).
	var totalTokensOut int64
	for _, row := range d.usageByLease {
		totalTokensOut += row.TokensOut
	}
	for _, row := range d.usageByContract {
		totalTokensOut += row.TokensOut
	}
	costPer1K, costPer1KOK, err := costPer1KTokens(meta.Currency, kt.costBasisNet(), totalTokensOut)
	if err != nil {
		return Report{}, err
	}
	var costPer1KValue any
	if costPer1KOK {
		costPer1KValue = f.money("cost_per_1k_tokens", costPer1K,
			netRef+" + "+metricRef("usage.tokens_out", w.From, w.To))
	} else {
		costPer1KValue = nil
		f.nil("cost_per_1k_tokens", metricRef("no_tokens", w.From, w.To))
	}

	// B2-05 (DESIGN.md §6.1): month-to-date cost includes plan purchases.
	// Additive present-conditional key: shown only when the wallet has
	// plan_purchase charges in the window, so lease/flow-only output stays
	// byte-identical (the net formula stays rental + usage − credits −
	// refunds — DECISIONS B2-05).
	monthToDatum := map[string]any{
		"rental":  f.money("month_to_date/rental", rentalAmt, kt.kindRef(meta.Region, "rental_hour", w)),
		"usage":   f.money("month_to_date/usage", usageAmt, kt.kindRef(meta.Region, "usage", w)),
		"credits": f.money("month_to_date/credits", creditsAmt, kt.kindRef(meta.Region, "credit", w)),
		"refunds": f.money("month_to_date/refunds", refundsAmt, kt.kindRef(meta.Region, "refund", w)),
		"net":     f.money("month_to_date/net", netAmt, netRef),
	}
	if kt.has("plan_purchase") {
		planPurchaseAmt, err := amountOf(meta.Currency, kt.amount("plan_purchase"))
		if err != nil {
			return Report{}, err
		}
		monthToDatum["plan_purchase"] = f.money("month_to_date/plan_purchase", planPurchaseAmt, kt.kindRef(meta.Region, "plan_purchase", w))
	}

	data := map[string]any{
		"window":             windowMap(w),
		"active_leases":      f.num("active_leases", active, metricRef("leases", w.From, w.To)),
		"expiring_leases":    f.num("expiring_leases", expiring, metricRef("leases.expiring", w.From, w.To)),
		"cost_per_1k_tokens": costPer1KValue,
		"month_to_date":      monthToDatum,
		"performance":        map[string]any{"by_model": perfByModel},
		"sla":                slaBlock,
		"anomalies":          f.num("anomalies", anomalyCount, metricRef("anomalies", w.From, w.To)),
		"suggestions":        suggestions,
	}
	return Report{
		Type: TypeSummary, Region: meta.Region, Currency: meta.Currency, Timezone: meta.Timezone,
		GeneratedAt: meta.Now, Data: data, SourceRefs: f.refs,
	}, nil
}

// --- usage ---

// BuildUsage builds the token usage report with a time-of-use split.
func BuildUsage(meta buildMeta, d reportData, cat *pricing.Catalog) (Report, error) {
	w := meta.Window
	f := newFigures()
	lmap := leaseMap(d)
	usageRef := metricRef("usage", w.From, w.To)

	// B1-08: token totals include flow contract batches (wallet-scoped,
	// DESIGN §6.1); the lease-only by_lease / by_time_of_use sections are
	// unchanged.
	var totalIn, totalOut, totalCache, totalBatches, totalPending int64
	byLease := map[string]any{}
	leaseIDs := make([]string, 0, len(d.usageByLease))
	usageByLeaseID := make(map[string]usageLeaseAgg, len(d.usageByLease))
	for _, row := range d.usageByLease {
		usageByLeaseID[row.LeaseID] = row
		leaseIDs = append(leaseIDs, row.LeaseID)
		totalIn += row.TokensIn
		totalOut += row.TokensOut
		totalCache += row.TokensCache
		totalBatches += row.Batches
		totalPending += row.PendingBatches
	}
	for _, row := range d.usageByContract {
		totalIn += row.TokensIn
		totalOut += row.TokensOut
		totalCache += row.TokensCache
		totalBatches += row.Batches
		totalPending += row.PendingBatches
	}
	sort.Strings(leaseIDs)
	for _, id := range leaseIDs {
		row := usageByLeaseID[id]
		model := row.Model
		if model == "" {
			model = lmap[id].Model
		}
		ref := metricLeaseRef("usage", id, w.From, w.To)
		byLease[id] = map[string]any{
			"model":           model,
			"tokens_in":       f.num("by_lease/"+id+"/tokens_in", row.TokensIn, ref),
			"tokens_out":      f.num("by_lease/"+id+"/tokens_out", row.TokensOut, ref),
			"tokens_cache":    f.num("by_lease/"+id+"/tokens_cache", row.TokensCache, ref),
			"batches":         f.num("by_lease/"+id+"/batches", row.Batches, ref),
			"pending_batches": f.num("by_lease/"+id+"/pending_batches", row.PendingBatches, ref),
			"source_ref":      ref,
		}
	}
	// B3-08 (DESIGN §6.1): additive per-owner line on owner-attributed rows
	// — the node owner of the lease. Present only for leases whose node has
	// an owner, so wallets without owner nodes stay byte-identical.
	for _, o := range d.lessorLeaseOwners {
		if row, ok := byLease[o.LeaseID].(map[string]any); ok {
			row["lessor"] = lessorOwnerLine(d, o.OwnerID)
		}
	}

	type touTotals struct {
		in, out, cache int64
	}
	tou := map[string]*touTotals{}
	for _, row := range d.usageByLeaseHour {
		lease := lmap[row.LeaseID]
		mult := touMultiplier(cat, lease, row.LocalHour, meta.Region, w)
		b := tou[mult]
		if b == nil {
			b = &touTotals{}
			tou[mult] = b
		}
		b.in += row.TokensIn
		b.out += row.TokensOut
		b.cache += row.TokensCache
	}
	byTOU := map[string]any{}
	for mult, b := range tou {
		byTOU[mult] = map[string]any{
			"multiplier":   mult,
			"tokens_in":    f.num("by_time_of_use/"+mult+"/tokens_in", b.in, metricRef("usage.tou", w.From, w.To)),
			"tokens_out":   f.num("by_time_of_use/"+mult+"/tokens_out", b.out, metricRef("usage.tou", w.From, w.To)),
			"tokens_cache": f.num("by_time_of_use/"+mult+"/tokens_cache", b.cache, metricRef("usage.tou", w.From, w.To)),
		}
	}

	data := map[string]any{
		"window": windowMap(w),
		"tokens": map[string]any{
			"in":              f.num("tokens/in", totalIn, usageRef),
			"out":             f.num("tokens/out", totalOut, usageRef),
			"cache":           f.num("tokens/cache", totalCache, usageRef),
			"batches":         f.num("tokens/batches", totalBatches, usageRef),
			"pending_batches": f.num("tokens/pending_batches", totalPending, usageRef),
		},
		"by_lease":       byLease,
		"by_time_of_use": byTOU,
	}
	// B1-08: flow contract rows, keyed by contract_id (no lease id). The key
	// is present only when the wallet has contract batches in the window, so
	// existing report shapes for lease-only wallets are byte-identical.
	if len(d.usageByContract) > 0 {
		byContract := map[string]any{}
		contractIDs := make([]string, 0, len(d.usageByContract))
		usageByContractID := make(map[string]usageContractAgg, len(d.usageByContract))
		for _, row := range d.usageByContract {
			usageByContractID[row.ContractID] = row
			contractIDs = append(contractIDs, row.ContractID)
		}
		sort.Strings(contractIDs)
		for _, id := range contractIDs {
			row := usageByContractID[id]
			ref := metricContractRef("usage", id, w.From, w.To)
			entry := map[string]any{
				"model":           row.Model,
				"tokens_in":       f.num("by_contract/"+id+"/tokens_in", row.TokensIn, ref),
				"tokens_out":      f.num("by_contract/"+id+"/tokens_out", row.TokensOut, ref),
				"tokens_cache":    f.num("by_contract/"+id+"/tokens_cache", row.TokensCache, ref),
				"batches":         f.num("by_contract/"+id+"/batches", row.Batches, ref),
				"pending_batches": f.num("by_contract/"+id+"/pending_batches", row.PendingBatches, ref),
				"source_ref":      ref,
			}
			// B3-08 (DESIGN §6.1): additive per-owner lines — the distinct
			// node owners of this contract's in-window batches.
			if owners := lessorOwnersOf(d.lessorContractOwners, id); len(owners) > 0 {
				lines := make([]any, 0, len(owners))
				for _, ownerID := range owners {
					lines = append(lines, lessorOwnerLine(d, ownerID))
				}
				entry["lessors"] = lines
			}
			byContract[id] = entry
		}
		data["by_contract"] = byContract
	}
	// B3-08: ?group_by=lessor aggregates the wallet's owner-attributed
	// usage rows per lessor. Present only when grouping is requested AND at
	// least one owner row exists (no-owner output stays byte-identical).
	if meta.GroupByLessor && len(d.lessorTokensByOwner) > 0 {
		// An owner's tokens arrive as up to TWO rows — lease-attributed and
		// contract-attributed (both sources feed lessorTokensByOwner); the
		// merge ACCUMULATES (never overwrites — a second row must not
		// silently drop the first owner's usage).
		tokenByOwner := make(map[string]lessorTokenAgg, len(d.lessorTokensByOwner))
		ownerIDs := make([]string, 0, len(d.lessorTokensByOwner))
		for _, row := range d.lessorTokensByOwner {
			if prev, ok := tokenByOwner[row.OwnerID]; ok {
				prev.TokensIn += row.TokensIn
				prev.TokensOut += row.TokensOut
				prev.TokensCache += row.TokensCache
				prev.Batches += row.Batches
				prev.PendingBatches += row.PendingBatches
				tokenByOwner[row.OwnerID] = prev
			} else {
				tokenByOwner[row.OwnerID] = row
				ownerIDs = append(ownerIDs, row.OwnerID)
			}
		}
		sort.Strings(ownerIDs)
		byLessor := map[string]any{}
		for _, id := range ownerIDs {
			row := tokenByOwner[id]
			ref := metricLessorRef("usage", id, w.From, w.To)
			entry := map[string]any{
				"id":              id,
				"tokens_in":       f.num("by_lessor/"+id+"/tokens_in", row.TokensIn, ref),
				"tokens_out":      f.num("by_lessor/"+id+"/tokens_out", row.TokensOut, ref),
				"tokens_cache":    f.num("by_lessor/"+id+"/tokens_cache", row.TokensCache, ref),
				"batches":         f.num("by_lessor/"+id+"/batches", row.Batches, ref),
				"pending_batches": f.num("by_lessor/"+id+"/pending_batches", row.PendingBatches, ref),
				"source_ref":      ref,
			}
			if note := lessorDisplayNameNote(d, id); note != nil {
				entry["display_name"] = note
			}
			byLessor[id] = entry
		}
		data["by_lessor"] = byLessor
	}
	return Report{
		Type: TypeUsage, Region: meta.Region, Currency: meta.Currency, Timezone: meta.Timezone,
		GeneratedAt: meta.Now, Data: data, SourceRefs: f.refs,
	}, nil
}

func touMultiplier(cat *pricing.Catalog, lease leaseInfo, hour int, region string, w window) string {
	if !lease.TOUEnabled || cat == nil || hour < 0 || hour > 23 {
		return "1"
	}
	var sched pricing.TOUSchedule
	found := false
	if lease.TOUScheduleRef != "" {
		if s, err := cat.TOUScheduleByID(lease.TOUScheduleRef); err == nil {
			sched = s
			found = true
		}
	}
	if !found {
		if s, err := cat.TOUSchedule(region, w.From); err == nil {
			sched = s
			found = true
		}
	}
	if !found {
		return "1"
	}
	return sched.Hours[hour].String()
}

// --- cost ---

// BuildCost builds the cost report with baseline comparison vs official API
// prices and cites the baseline source and date.
func BuildCost(meta buildMeta, d reportData, cat *pricing.Catalog) (Report, error) {
	w := meta.Window
	f := newFigures()
	lmap := leaseMap(d)

	// B1-08: totals include flow contract usage charges in the same kind
	// buckets (DESIGN §6.1); existing keys unchanged.
	kt := aggregateCharges(chargeKindRows(d.chargeTotals, d.contractChargesByKind))
	rental, err := amountOf(meta.Currency, kt.amount("rental_hour"))
	if err != nil {
		return Report{}, err
	}
	usage, err := amountOf(meta.Currency, kt.amount("usage"))
	if err != nil {
		return Report{}, err
	}
	credits, err := amountOf(meta.Currency, kt.amount("credit"))
	if err != nil {
		return Report{}, err
	}
	refunds, err := amountOf(meta.Currency, kt.amount("refund"))
	if err != nil {
		return Report{}, err
	}
	net := kt.net()
	netAmt, err := amountOf(meta.Currency, net)
	if err != nil {
		return Report{}, err
	}
	netRef := kt.netRef(meta.Region, w)

	byLease := map[string]any{}
	perLease := map[string]map[string]leaseChargeAgg{}
	perLeaseMinMax := map[string][2]int64{}
	for _, row := range d.chargeByLease {
		if perLease[row.LeaseID] == nil {
			perLease[row.LeaseID] = map[string]leaseChargeAgg{}
		}
		perLease[row.LeaseID][row.Kind] = row
		mm := perLeaseMinMax[row.LeaseID]
		if row.MinSeq > 0 {
			if mm[0] == 0 || row.MinSeq < mm[0] {
				mm[0] = row.MinSeq
			}
			if row.MaxSeq > mm[1] {
				mm[1] = row.MaxSeq
			}
			perLeaseMinMax[row.LeaseID] = mm
		}
	}
	leaseIDs := make([]string, 0, len(perLease))
	for id := range perLease {
		leaseIDs = append(leaseIDs, id)
	}
	sort.Strings(leaseIDs)
	for _, id := range leaseIDs {
		kinds := perLease[id]
		get := func(kind string) decimal.Decimal {
			if row, ok := kinds[kind]; ok {
				return row.Amount
			}
			return decimal.Zero
		}
		refFor := func(kind string) string {
			if row, ok := kinds[kind]; ok && row.MinSeq > 0 {
				return ledgerRef(meta.Region, row.MinSeq, row.MaxSeq)
			}
			return metricRef("charges."+kind, w.From, w.To)
		}
		lRental, err := amountOf(meta.Currency, get("rental_hour"))
		if err != nil {
			return Report{}, err
		}
		lUsage, err := amountOf(meta.Currency, get("usage"))
		if err != nil {
			return Report{}, err
		}
		lCredits, err := amountOf(meta.Currency, get("credit"))
		if err != nil {
			return Report{}, err
		}
		lRefunds, err := amountOf(meta.Currency, get("refund"))
		if err != nil {
			return Report{}, err
		}
		lNet := get("rental_hour").Add(get("usage")).Sub(get("credit")).Sub(get("refund"))
		lNetAmt, err := amountOf(meta.Currency, lNet)
		if err != nil {
			return Report{}, err
		}
		lNetRef := metricRef("charges.net", w.From, w.To)
		if mm := perLeaseMinMax[id]; mm[0] > 0 {
			lNetRef = ledgerRef(meta.Region, mm[0], mm[1])
		}
		base := "by_lease/" + id + "/"
		byLease[id] = map[string]any{
			"model":      lmap[id].Model,
			"rental":     f.money(base+"rental", lRental, refFor("rental_hour")),
			"usage":      f.money(base+"usage", lUsage, refFor("usage")),
			"credits":    f.money(base+"credits", lCredits, refFor("credit")),
			"refunds":    f.money(base+"refunds", lRefunds, refFor("refund")),
			"net":        f.money(base+"net", lNetAmt, lNetRef),
			"source_ref": lNetRef,
		}
	}
	// B3-08 (DESIGN §6.1): additive per-owner line on owner-attributed rows
	// — the node owner of the lease. Present only for leases whose node has
	// an owner, so wallets without owner nodes stay byte-identical.
	for _, o := range d.lessorLeaseOwners {
		if row, ok := byLease[o.LeaseID].(map[string]any); ok {
			row["lessor"] = lessorOwnerLine(d, o.OwnerID)
		}
	}

	// B1-08: flow contract charges, keyed by contract_id (no lease id; a flow
	// contract has no rental, so net == usage). The key is present only when
	// the wallet has contract charges in the window, so existing report
	// shapes for lease-only wallets are unchanged.
	var byContract map[string]any
	if len(d.contractChargesByContract) > 0 {
		byContract = map[string]any{}
		perContract := map[string]map[string]contractChargeAgg{}
		perContractMinMax := map[string][2]int64{}
		contractModels := map[string]string{}
		for _, row := range d.contractChargesByContract {
			if perContract[row.ContractID] == nil {
				perContract[row.ContractID] = map[string]contractChargeAgg{}
			}
			perContract[row.ContractID][row.Kind] = row
			if contractModels[row.ContractID] == "" {
				contractModels[row.ContractID] = row.Model
			}
			mm := perContractMinMax[row.ContractID]
			if row.MinSeq > 0 {
				if mm[0] == 0 || row.MinSeq < mm[0] {
					mm[0] = row.MinSeq
				}
				if row.MaxSeq > mm[1] {
					mm[1] = row.MaxSeq
				}
				perContractMinMax[row.ContractID] = mm
			}
		}
		contractIDs := make([]string, 0, len(perContract))
		for id := range perContract {
			contractIDs = append(contractIDs, id)
		}
		sort.Strings(contractIDs)
		for _, id := range contractIDs {
			kinds := perContract[id]
			get := func(kind string) decimal.Decimal {
				if row, ok := kinds[kind]; ok {
					return row.Amount
				}
				return decimal.Zero
			}
			refFor := func(kind string) string {
				if row, ok := kinds[kind]; ok && row.MinSeq > 0 {
					return ledgerRef(meta.Region, row.MinSeq, row.MaxSeq)
				}
				return metricContractRef("charges."+kind, id, w.From, w.To)
			}
			cUsage, err := amountOf(meta.Currency, get("usage"))
			if err != nil {
				return Report{}, err
			}
			cNet := get("rental_hour").Add(get("usage")).Sub(get("credit")).Sub(get("refund"))
			cNetAmt, err := amountOf(meta.Currency, cNet)
			if err != nil {
				return Report{}, err
			}
			cNetRef := metricContractRef("charges.net", id, w.From, w.To)
			if mm := perContractMinMax[id]; mm[0] > 0 {
				cNetRef = ledgerRef(meta.Region, mm[0], mm[1])
			}
			base := "by_contract/" + id + "/"
			entry := map[string]any{
				"model":      contractModels[id],
				"usage":      f.money(base+"usage", cUsage, refFor("usage")),
				"net":        f.money(base+"net", cNetAmt, cNetRef),
				"source_ref": cNetRef,
			}
			// B2-05 (DESIGN.md §6.1): plan contracts carry kinds the flow
			// shape has no key for — the purchase, and (from B2-06/07) the
			// expiry refund and guarantee credit. Additive keys, present
			// only when the contract has charges of that kind in the window
			// (flow entries stay byte-identical; net stays rental + usage −
			// credits − refunds).
			for key, kind := range map[string]string{
				"plan_purchase": "plan_purchase",
				"credits":       "credit",
				"refunds":       "refund",
			} {
				row, ok := kinds[kind]
				if !ok {
					continue
				}
				amt, err := amountOf(meta.Currency, row.Amount)
				if err != nil {
					return Report{}, err
				}
				entry[key] = f.money(base+key, amt, refFor(kind))
			}
			// B3-08 (DESIGN §6.1): additive per-owner lines — the distinct
			// node owners of this contract's in-window batches (only
			// OVERFLOW usage is attributed; plan purchase/refund/guarantee
			// are prepaid-price money, never attributed — DECISIONS B3-08).
			if owners := lessorOwnersOf(d.lessorContractOwners, id); len(owners) > 0 {
				lines := make([]any, 0, len(owners))
				for _, ownerID := range owners {
					lines = append(lines, lessorOwnerLine(d, ownerID))
				}
				entry["lessors"] = lines
			}
			byContract[id] = entry
		}
	}

	// Baseline comparison: group usage tokens by model and price them with the
	// official API baseline. Cached tokens clamp to tokens_in like billing.
	type modelTokens struct{ in, out, cache int64 }
	byModelTokens := map[string]*modelTokens{}
	for _, row := range d.usageByLease {
		model := row.Model
		if model == "" {
			model = lmap[row.LeaseID].Model
		}
		if model == "" {
			model = "unknown"
		}
		m := byModelTokens[model]
		if m == nil {
			m = &modelTokens{}
			byModelTokens[model] = m
		}
		m.in += row.TokensIn
		m.out += row.TokensOut
		m.cache += row.TokensCache
	}
	// B1-08: flow contract tokens join the per-model baseline comparison so
	// actual (now including flow) and official API cost stay comparable.
	for _, row := range d.usageByContract {
		model := row.Model
		if model == "" {
			model = "unknown"
		}
		m := byModelTokens[model]
		if m == nil {
			m = &modelTokens{}
			byModelTokens[model] = m
		}
		m.in += row.TokensIn
		m.out += row.TokensOut
		m.cache += row.TokensCache
	}
	models := make([]string, 0, len(byModelTokens))
	for m := range byModelTokens {
		models = append(models, m)
	}
	sort.Strings(models)

	baselineByModel := map[string]any{}
	allAvailable := len(models) > 0
	officialTotal := decimal.Zero
	pricedModels := make([]string, 0, len(models))
	for _, model := range models {
		toks := byModelTokens[model]
		entry := map[string]any{
			"tokens_in":    f.num("baseline/by_model/"+model+"/tokens_in", toks.in, metricRef("usage.model."+model, w.From, w.To)),
			"tokens_out":   f.num("baseline/by_model/"+model+"/tokens_out", toks.out, metricRef("usage.model."+model, w.From, w.To)),
			"tokens_cache": f.num("baseline/by_model/"+model+"/tokens_cache", toks.cache, metricRef("usage.model."+model, w.From, w.To)),
		}
		if bp, ok := cat.BaselinePrice(meta.Region, model); ok {
			// Never mix currencies: the baseline amounts must match the wallet
			// currency (SI-14) before any decimal sum/difference is computed.
			bpCur := bp.Per1MIn.Currency()
			if bp.Per1MOut.Currency() != bpCur || bp.Per1MCache.Currency() != bpCur || string(bpCur) != meta.Currency {
				return Report{}, fmt.Errorf("reports: baseline price currency %s does not match wallet currency %s", bpCur, meta.Currency)
			}
			cost, cerr := baselineCost(bp, toks.in, toks.out, toks.cache)
			if cerr != nil {
				return Report{}, cerr
			}
			officialTotal = officialTotal.Add(cost.Decimal())
			pricedModels = append(pricedModels, model)
			entry["baseline_available"] = true
			entry["official_api_cost"] = f.money("baseline/by_model/"+model+"/official_api_cost", cost,
				baselineRef(bp.AsOf, model, w.From, w.To))
			entry["source"] = bp.Source
			entry["as_of"] = bp.AsOf
		} else {
			allAvailable = false
			entry["baseline_available"] = false
			entry["official_api_cost"] = nil
		}
		baselineByModel[model] = entry
	}

	baseline := map[string]any{
		"available":         allAvailable,
		"source":            pricing.BaselineSource,
		"as_of":             pricing.BaselineAsOf,
		"actual_cost":       f.money("baseline/actual_cost", netAmt, netRef),
		"official_api_cost": nil,
		"difference":        nil,
		"below_baseline":    nil,
		"by_model":          baselineByModel,
	}
	if allAvailable {
		officialAmt, err := amountOf(meta.Currency, officialTotal)
		if err != nil {
			return Report{}, err
		}
		diff := officialTotal.Sub(net)
		diffAmt, err := amountOf(meta.Currency, diff)
		if err != nil {
			return Report{}, err
		}
		combinedRef := baselineRef(pricing.BaselineAsOf, strings.Join(pricedModels, ","), w.From, w.To)
		baseline["official_api_cost"] = f.money("baseline/official_api_cost", officialAmt, combinedRef)
		baseline["difference"] = f.money("baseline/difference", diffAmt, combinedRef)
		baseline["below_baseline"] = diff.IsPositive()
	}

	totals := map[string]any{
		"rental":  f.money("totals/rental", rental, kt.kindRef(meta.Region, "rental_hour", w)),
		"usage":   f.money("totals/usage", usage, kt.kindRef(meta.Region, "usage", w)),
		"credits": f.money("totals/credits", credits, kt.kindRef(meta.Region, "credit", w)),
		"refunds": f.money("totals/refunds", refunds, kt.kindRef(meta.Region, "refund", w)),
		"net":     f.money("totals/net", netAmt, netRef),
	}
	// B2-08 (DESIGN.md §6.1): the cost totals carry the plan purchases
	// (the B2-05 deferral). Additive present-conditional key, like
	// month_to_date.plan_purchase in the summary: shown only when the
	// wallet has plan_purchase charges in the window, so lease/flow-only
	// output stays byte-identical, and the net formula stays rental +
	// usage − credits − refunds (the purchase is not net cost).
	if kt.has("plan_purchase") {
		planPurchase, err := amountOf(meta.Currency, kt.amount("plan_purchase"))
		if err != nil {
			return Report{}, err
		}
		totals["plan_purchase"] = f.money("totals/plan_purchase", planPurchase, kt.kindRef(meta.Region, "plan_purchase", w))
	}

	data := map[string]any{
		"window":   windowMap(w),
		"totals":   totals,
		"by_lease": byLease,
		"baseline": baseline,
	}
	// B1-08: flow contract rows, keyed by contract_id; present only when the
	// wallet has contract charges in the window (lease-only shape unchanged).
	if byContract != nil {
		data["by_contract"] = byContract
	}
	// B3-08: ?group_by=lessor aggregates the wallet's owner-attributed
	// charge rows per lessor (exact Money, source_refs; the display name is
	// untrusted). Present only when grouping is requested AND at least one
	// owner row exists. The per-owner net is rental + usage − credits: the
	// attributed kinds are node money only (plan purchase/refund/guarantee
	// are never attributed — DECISIONS B3-08).
	if meta.GroupByLessor && len(d.lessorChargesByOwner) > 0 {
		// An owner's charges arrive as up to TWO rows per kind —
		// lease-attributed and contract-attributed (both sources feed
		// lessorChargesByOwner); the merge ACCUMULATES (amounts add, counts
		// sum, the ledger seq range spans both rows — never overwrites,
		// which would silently drop the first owner's charges).
		perOwner := map[string]map[string]lessorChargeAgg{}
		ownerIDs := make([]string, 0, len(d.lessorChargesByOwner))
		for _, row := range d.lessorChargesByOwner {
			kinds := perOwner[row.OwnerID]
			if kinds == nil {
				kinds = map[string]lessorChargeAgg{}
				perOwner[row.OwnerID] = kinds
				ownerIDs = append(ownerIDs, row.OwnerID)
			}
			if prev, ok := kinds[row.Kind]; ok {
				prev.Amount = prev.Amount.Add(row.Amount)
				prev.Count += row.Count
				// A zero min means "no ledger basis" and loses to the
				// other row's range; a present range spans both rows.
				if row.MinSeq > 0 {
					if prev.MinSeq == 0 || row.MinSeq < prev.MinSeq {
						prev.MinSeq = row.MinSeq
					}
					if row.MaxSeq > prev.MaxSeq {
						prev.MaxSeq = row.MaxSeq
					}
				}
				kinds[row.Kind] = prev
			} else {
				kinds[row.Kind] = row
			}
		}
		sort.Strings(ownerIDs)
		byLessor := map[string]any{}
		for _, id := range ownerIDs {
			kinds := perOwner[id]
			get := func(kind string) decimal.Decimal {
				if row, ok := kinds[kind]; ok {
					return row.Amount
				}
				return decimal.Zero
			}
			refFor := func(kind string) string {
				if row, ok := kinds[kind]; ok && row.MinSeq > 0 {
					return ledgerRef(meta.Region, row.MinSeq, row.MaxSeq)
				}
				return metricLessorRef("charges."+kind, id, w.From, w.To)
			}
			lRental, err := amountOf(meta.Currency, get("rental_hour"))
			if err != nil {
				return Report{}, err
			}
			lUsage, err := amountOf(meta.Currency, get("usage"))
			if err != nil {
				return Report{}, err
			}
			lCredits, err := amountOf(meta.Currency, get("credit"))
			if err != nil {
				return Report{}, err
			}
			lNet := get("rental_hour").Add(get("usage")).Sub(get("credit"))
			lNetAmt, err := amountOf(meta.Currency, lNet)
			if err != nil {
				return Report{}, err
			}
			lNetRef := metricLessorRef("charges.net", id, w.From, w.To)
			var minMax [2]int64
			for _, row := range kinds {
				if row.MinSeq > 0 {
					if minMax[0] == 0 || row.MinSeq < minMax[0] {
						minMax[0] = row.MinSeq
					}
					if row.MaxSeq > minMax[1] {
						minMax[1] = row.MaxSeq
					}
				}
			}
			if minMax[0] > 0 {
				lNetRef = ledgerRef(meta.Region, minMax[0], minMax[1])
			}
			base := "by_lessor/" + id + "/"
			entry := map[string]any{
				"id":         id,
				"rental":     f.money(base+"rental", lRental, refFor("rental_hour")),
				"usage":      f.money(base+"usage", lUsage, refFor("usage")),
				"credits":    f.money(base+"credits", lCredits, refFor("credit")),
				"net":        f.money(base+"net", lNetAmt, lNetRef),
				"source_ref": lNetRef,
			}
			if note := lessorDisplayNameNote(d, id); note != nil {
				entry["display_name"] = note
			}
			byLessor[id] = entry
		}
		data["by_lessor"] = byLessor
	}
	return Report{
		Type: TypeCost, Region: meta.Region, Currency: meta.Currency, Timezone: meta.Timezone,
		GeneratedAt: meta.Now, Data: data, SourceRefs: f.refs,
	}, nil
}

func baselineCost(bp pricing.BaselinePrice, tokensIn, tokensOut, tokensCache int64) (money.Amount, error) {
	if tokensIn < 0 || tokensOut < 0 || tokensCache < 0 {
		return money.Amount{}, fmt.Errorf("%w: token counts must not be negative", ErrInvalidInput)
	}
	currency := bp.Per1MIn.Currency()
	cached := tokensCache
	if cached > tokensIn {
		cached = tokensIn
	}
	nonCached := tokensIn - cached
	total := bp.Per1MIn.Decimal().Mul(decimal.NewFromInt(nonCached)).
		Add(bp.Per1MCache.Decimal().Mul(decimal.NewFromInt(cached))).
		Add(bp.Per1MOut.Decimal().Mul(decimal.NewFromInt(tokensOut))).
		Div(decimal.NewFromInt(1_000_000))
	places, err := currency.Decimals()
	if err != nil {
		return money.Amount{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	rounded := total.Round(places)
	return money.Parse(rounded.StringFixed(places), string(currency))
}

// --- performance ---

// BuildPerformance builds the latency/throughput/errors report by lease, model
// and period. Benchmarks are cited by benchmark_id; probe errors and latency
// come from SLA samples.
func BuildPerformance(meta buildMeta, d reportData, cat *pricing.Catalog) (Report, error) {
	w := meta.Window
	f := newFigures()
	lmap := leaseMap(d)
	usageByLease := map[string]usageLeaseAgg{}
	for _, row := range d.usageByLease {
		usageByLease[row.LeaseID] = row
	}
	// Per-lease charge kinds for the cost_per_1k_tokens basis
	// (rental + usage - credits, refunds excluded).
	perLeaseKinds := map[string]map[string]leaseChargeAgg{}
	perLeaseMinMax := map[string][2]int64{}
	for _, row := range d.chargeByLease {
		if perLeaseKinds[row.LeaseID] == nil {
			perLeaseKinds[row.LeaseID] = map[string]leaseChargeAgg{}
		}
		perLeaseKinds[row.LeaseID][row.Kind] = row
		mm := perLeaseMinMax[row.LeaseID]
		if row.MinSeq > 0 {
			if mm[0] == 0 || row.MinSeq < mm[0] {
				mm[0] = row.MinSeq
			}
			if row.MaxSeq > mm[1] {
				mm[1] = row.MaxSeq
			}
			perLeaseMinMax[row.LeaseID] = mm
		}
	}
	included := map[string]bool{}
	for _, l := range d.leases {
		if activeishState(l.State) {
			included[l.ID] = true
		}
	}
	for id := range usageByLease {
		included[id] = true
	}
	for _, s := range d.slaSamples {
		included[s.LeaseID] = true
	}
	ids := make([]string, 0, len(included))
	for id := range included {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	leases := map[string]any{}
	type modelAgg struct {
		leases         int64
		in, out, cache int64
		batches        int64
	}
	byModel := map[string]*modelAgg{}
	var totalIn, totalOut, totalCache, totalBatches, totalProbeSamples, totalProbeErrors int64
	for _, id := range ids {
		l := lmap[id]
		l.ID = id
		u := usageByLease[id]
		model := l.Model
		if model == "" {
			model = u.Model
		}
		usageRef := metricLeaseRef("usage", id, w.From, w.To)
		probeRef := metricLeaseRef("probes", id, w.From, w.To)
		entry := map[string]any{
			"model":      model,
			"node_class": l.NodeClass,
			"recipe_id":  l.RecipeID,
		}
		sourceRef := probeRef
		if l.BenchmarkID != "" {
			if b, err := cat.Benchmark(l.BenchmarkID); err == nil {
				entry["benchmark_id"] = b.ID
				entry["decode_tok_per_s"] = f.str("leases/"+id+"/decode_tok_per_s", b.DecodeTokS.String(), b.ID)
				entry["ttft_ms"] = f.str("leases/"+id+"/ttft_ms", b.TtftMs.String(), b.ID)
				entry["benchmark_measured_at"] = b.MeasuredAt.UTC().Format(time.RFC3339)
				sourceRef = b.ID
			} else {
				entry["benchmark_id"] = l.BenchmarkID
				entry["decode_tok_per_s"] = nil
				entry["ttft_ms"] = nil
				entry["benchmark_measured_at"] = nil
			}
		} else {
			entry["benchmark_id"] = ""
			entry["decode_tok_per_s"] = nil
			entry["ttft_ms"] = nil
			entry["benchmark_measured_at"] = nil
		}
		stats := computeProbeStats(d.slaSamples, id, "")
		entry["tokens_in"] = f.num("leases/"+id+"/tokens_in", u.TokensIn, usageRef)
		entry["tokens_out"] = f.num("leases/"+id+"/tokens_out", u.TokensOut, usageRef)
		entry["tokens_cache"] = f.num("leases/"+id+"/tokens_cache", u.TokensCache, usageRef)
		entry["batches"] = f.num("leases/"+id+"/batches", u.Batches, usageRef)
		// cost_per_1k_tokens for this lease's window (DESIGN.md §6.1 C-3).
		kinds := perLeaseKinds[id]
		kindAmount := func(kind string) decimal.Decimal {
			if row, ok := kinds[kind]; ok {
				return row.Amount
			}
			return decimal.Zero
		}
		lNet := kindAmount("rental_hour").Add(kindAmount("usage")).Sub(kindAmount("credit"))
		lNetRef := metricRef("charges.net", w.From, w.To)
		if mm := perLeaseMinMax[id]; mm[0] > 0 {
			lNetRef = ledgerRef(meta.Region, mm[0], mm[1])
		}
		lTokensOutRef := metricLeaseRef("usage.tokens_out", id, w.From, w.To)
		lCost, lCostOK, err := costPer1KTokens(meta.Currency, lNet, u.TokensOut)
		if err != nil {
			return Report{}, err
		}
		if lCostOK {
			entry["cost_per_1k_tokens"] = f.money("leases/"+id+"/cost_per_1k_tokens", lCost, lNetRef+" + "+lTokensOutRef)
		} else {
			entry["cost_per_1k_tokens"] = nil
			f.nil("leases/"+id+"/cost_per_1k_tokens", metricLeaseRef("no_tokens", id, w.From, w.To))
		}
		entry["probe_samples"] = f.num("leases/"+id+"/probe_samples", stats.samples, probeRef)
		entry["probe_errors"] = f.num("leases/"+id+"/probe_errors", stats.errors, probeRef)
		p95 := percentile95(stats.rtts)
		if p95 != "" {
			entry["probe_rtt_ms_p95"] = f.str("leases/"+id+"/probe_rtt_ms_p95", p95, metricLeaseRef("probes.rtt_p95", id, w.From, w.To))
		} else {
			entry["probe_rtt_ms_p95"] = nil
		}
		entry["source_ref"] = sourceRef
		leases[id] = entry

		totalIn += u.TokensIn
		totalOut += u.TokensOut
		totalCache += u.TokensCache
		totalBatches += u.Batches
		totalProbeSamples += stats.samples
		totalProbeErrors += stats.errors

		if model != "" {
			ma := byModel[model]
			if ma == nil {
				ma = &modelAgg{}
				byModel[model] = ma
			}
			if activeishState(l.State) {
				ma.leases++
			}
			ma.in += u.TokensIn
			ma.out += u.TokensOut
			ma.cache += u.TokensCache
			ma.batches += u.Batches
		}
	}
	byModelData := map[string]any{}
	for model, ma := range byModel {
		ref := metricRef("usage.model."+model, w.From, w.To)
		byModelData[model] = map[string]any{
			"leases":       f.num("by_model/"+model+"/leases", ma.leases, metricRef("performance.model."+model, w.From, w.To)),
			"tokens_in":    f.num("by_model/"+model+"/tokens_in", ma.in, ref),
			"tokens_out":   f.num("by_model/"+model+"/tokens_out", ma.out, ref),
			"tokens_cache": f.num("by_model/"+model+"/tokens_cache", ma.cache, ref),
			"batches":      f.num("by_model/"+model+"/batches", ma.batches, ref),
		}
	}
	perfRef := metricRef("performance", w.From, w.To)
	data := map[string]any{
		"window":   windowMap(w),
		"leases":   leases,
		"by_model": byModelData,
		"totals": map[string]any{
			"tokens_in":     f.num("totals/tokens_in", totalIn, perfRef),
			"tokens_out":    f.num("totals/tokens_out", totalOut, perfRef),
			"tokens_cache":  f.num("totals/tokens_cache", totalCache, perfRef),
			"batches":       f.num("totals/batches", totalBatches, perfRef),
			"probe_samples": f.num("totals/probe_samples", totalProbeSamples, perfRef),
			"probe_errors":  f.num("totals/probe_errors", totalProbeErrors, perfRef),
		},
	}
	return Report{
		Type: TypePerformance, Region: meta.Region, Currency: meta.Currency, Timezone: meta.Timezone,
		GeneratedAt: meta.Now, Data: data, SourceRefs: f.refs,
	}, nil
}

// --- SLA ---

// BuildSLA builds the SLA report: uptime vs target, platform vs client probes,
// breaches and credits.
func BuildSLA(meta buildMeta, d reportData, _ *pricing.Catalog) (Report, error) {
	w := meta.Window
	f := newFigures()
	entries := computeSLAEntries(meta, d)
	slaRef := metricRef("sla", w.From, w.To)

	var totalSamples, platformSamples, clientSamples, platformUp, breaches, degraded int64
	var target decimal.Decimal
	hasTarget := false
	byLease := map[string]any{}
	breachItems := make([]any, 0)
	for _, e := range entries {
		id := e.lease.ID
		platformSamples += e.platform.samples
		clientSamples += e.client.samples
		totalSamples += e.platform.samples + e.client.samples
		platformUp += e.platform.up
		if t, ok := uptimeTargetOf(e.lease); ok {
			if !hasTarget || t.GreaterThan(target) {
				target = t
				hasTarget = true
			}
		}
		if e.breach {
			breaches++
		}
		if e.degraded {
			degraded++
		}
		pRef := metricLeaseRef("sla.platform", id, w.From, w.To)
		cRef := metricLeaseRef("sla.client", id, w.From, w.To)
		base := "by_lease/" + id + "/"
		platform := map[string]any{
			"samples":    f.num(base+"platform/samples", e.platform.samples, pRef),
			"up":         f.num(base+"platform/up", e.platform.up, pRef),
			"uptime":     nil,
			"rtt_ms_p95": nil,
		}
		if e.platformUptime != "" {
			platform["uptime"] = f.str(base+"platform/uptime", e.platformUptime, pRef)
		}
		if e.platformP95 != "" {
			platform["rtt_ms_p95"] = f.str(base+"platform/rtt_ms_p95", e.platformP95, metricLeaseRef("sla.platform.rtt_p95", id, w.From, w.To))
		}
		client := map[string]any{
			"samples":    f.num(base+"client/samples", e.client.samples, cRef),
			"up":         f.num(base+"client/up", e.client.up, cRef),
			"uptime":     nil,
			"rtt_ms_p95": nil,
		}
		if e.clientUptime != "" {
			client["uptime"] = f.str(base+"client/uptime", e.clientUptime, cRef)
		}
		if e.clientP95 != "" {
			client["rtt_ms_p95"] = f.str(base+"client/rtt_ms_p95", e.clientP95, metricLeaseRef("sla.client.rtt_p95", id, w.From, w.To))
		}
		entry := map[string]any{
			"sla_status":        e.lease.SLAStatus,
			"uptime_target":     nil,
			"latency_target_ms": nil,
			"platform":          platform,
			"client":            client,
			"breach":            e.breach,
			"degraded":          e.degraded,
			"source_ref":        metricLeaseRef("sla", id, w.From, w.To),
		}
		if target, ok := uptimeTargetOf(e.lease); ok {
			entry["uptime_target"] = f.str(base+"uptime_target", target.String(), metricLeaseRef("sla.target", id, w.From, w.To))
		}
		if strings.TrimSpace(e.lease.LatencyTargetMs) != "" {
			entry["latency_target_ms"] = f.str(base+"latency_target_ms", e.lease.LatencyTargetMs, metricLeaseRef("sla.latency_target", id, w.From, w.To))
		}
		byLease[id] = entry

		if e.breach {
			idx := len(breachItems)
			itemBase := fmt.Sprintf("breaches/%d/", idx)
			item := map[string]any{
				"lease_id":        id,
				"target_uptime":   nil,
				"observed_uptime": nil,
				"samples":         f.num(itemBase+"samples", e.platform.samples, pRef),
				"source_ref":      metricLeaseRef("sla", id, w.From, w.To),
			}
			if target, ok := uptimeTargetOf(e.lease); ok {
				item["target_uptime"] = f.str(itemBase+"target_uptime", target.String(), metricLeaseRef("sla.target", id, w.From, w.To))
			}
			if e.platformUptime != "" {
				item["observed_uptime"] = f.str(itemBase+"observed_uptime", e.platformUptime, pRef)
			}
			breachItems = append(breachItems, item)
		}
	}

	creditTotal := decimal.Zero
	creditItems := make([]any, 0, len(d.credits))
	credits := append([]creditRow(nil), d.credits...)
	sort.Slice(credits, func(i, j int) bool {
		if credits[i].LedgerSeq != credits[j].LedgerSeq {
			return credits[i].LedgerSeq < credits[j].LedgerSeq
		}
		return credits[i].ChargeID < credits[j].ChargeID
	})
	var creditMin, creditMax int64
	for i, c := range credits {
		creditTotal = creditTotal.Add(c.Amount)
		if creditMin == 0 || c.LedgerSeq < creditMin {
			creditMin = c.LedgerSeq
		}
		if c.LedgerSeq > creditMax {
			creditMax = c.LedgerSeq
		}
		idx := i
		ref := ledgerRef(meta.Region, c.LedgerSeq, c.LedgerSeq)
		itemBase := fmt.Sprintf("credits/items/%d/", idx)
		amount, err := amountOf(meta.Currency, c.Amount)
		if err != nil {
			return Report{}, err
		}
		creditItems = append(creditItems, map[string]any{
			"charge_id":    c.ChargeID,
			"lease_id":     c.LeaseID,
			"amount":       f.money(itemBase+"amount", amount, ref),
			"window_start": localRFC3339(c.WindowStart, w),
			"ledger_seq":   f.num(itemBase+"ledger_seq", c.LedgerSeq, ref),
			"source_ref":   ref,
		})
	}
	creditTotalAmt, err := amountOf(meta.Currency, creditTotal)
	if err != nil {
		return Report{}, err
	}
	creditRef := metricRef("charges.credit", w.From, w.To)
	if creditMin > 0 {
		creditRef = ledgerRef(meta.Region, creditMin, creditMax)
	}

	overallUptime := ratioString(platformUp, platformSamples)
	overall := map[string]any{
		"samples":          f.num("overall/samples", totalSamples, slaRef),
		"platform_samples": f.num("overall/platform_samples", platformSamples, slaRef),
		"client_samples":   f.num("overall/client_samples", clientSamples, slaRef),
		"uptime":           nil,
		"breaches":         f.num("overall/breaches", breaches, slaRef),
		"degraded_leases":  f.num("overall/degraded_leases", degraded, slaRef),
	}
	if overallUptime != "" {
		overall["uptime"] = f.str("overall/uptime", overallUptime, slaRef)
	}
	data := map[string]any{
		"window":        windowMap(w),
		"uptime_target": nil,
		"overall":       overall,
		"by_lease":      byLease,
		"breaches":      breachItems,
		"credits": map[string]any{
			"total": f.money("credits/total", creditTotalAmt, creditRef),
			"count": f.num("credits/count", int64(len(credits)), creditRef),
			"items": creditItems,
		},
	}
	if hasTarget {
		data["uptime_target"] = f.str("uptime_target", target.String(), metricRef("sla.target", w.From, w.To))
	}
	return Report{
		Type: TypeSLA, Region: meta.Region, Currency: meta.Currency, Timezone: meta.Timezone,
		GeneratedAt: meta.Now, Data: data, SourceRefs: f.refs,
	}, nil
}

// --- anomalies ---

const (
	maxActiveKeysPerLease       = 2
	maxKeyCreationsPerReportWin = 3
	// minProbeDivergenceSamples is how many platform AND client samples a
	// lease needs in the window before a >1 percentage-point uptime divergence
	// is reported as persistent (one or two client probes are not a pattern).
	minProbeDivergenceSamples = 3
)

// BuildAnomalies builds the anomalies report: duplicate charges, failed
// approvals, performance drops and unusual endpoint-key usage.
func BuildAnomalies(meta buildMeta, d reportData, _ *pricing.Catalog) (Report, error) {
	w := meta.Window
	f := newFigures()
	lmap := leaseMap(d)
	items := make([]any, 0)

	dupes := append([]duplicateChargeRow(nil), d.duplicates...)
	sort.Slice(dupes, func(i, j int) bool {
		if dupes[i].LeaseID != dupes[j].LeaseID {
			return dupes[i].LeaseID < dupes[j].LeaseID
		}
		if dupes[i].Kind != dupes[j].Kind {
			return dupes[i].Kind < dupes[j].Kind
		}
		if !dupes[i].WindowStart.Equal(dupes[j].WindowStart) {
			return dupes[i].WindowStart.Before(dupes[j].WindowStart)
		}
		return dupes[i].Amount.LessThan(dupes[j].Amount)
	})
	for _, dup := range dupes {
		idx := len(items)
		base := fmt.Sprintf("items/%d/", idx)
		currency := dup.Currency
		if currency == "" {
			currency = meta.Currency
		}
		amount, err := amountOf(currency, dup.Amount)
		if err != nil {
			return Report{}, err
		}
		ref := ledgerRef(meta.Region, dup.MinSeq, dup.MaxSeq)
		if ref == "" {
			ref = metricRef("charges.duplicate", w.From, w.To)
		}
		items = append(items, map[string]any{
			"type":         "duplicate_charge",
			"severity":     "warning",
			"lease_id":     dup.LeaseID,
			"model":        lmap[dup.LeaseID].Model,
			"kind":         dup.Kind,
			"amount":       f.money(base+"amount", amount, ref),
			"window_start": localRFC3339(dup.WindowStart, w),
			"count":        f.num(base+"count", dup.Count, ref),
			"source_ref":   ref,
		})
	}

	failed := append([]failedConfirmationRow(nil), d.failedConfirmations...)
	sort.Slice(failed, func(i, j int) bool {
		if !failed[i].CreatedAt.Equal(failed[j].CreatedAt) {
			return failed[i].CreatedAt.Before(failed[j].CreatedAt)
		}
		return failed[i].ID < failed[j].ID
	})
	for _, fc := range failed {
		ref := "confirmation:" + fc.ID
		items = append(items, map[string]any{
			"type":            "failed_approval",
			"severity":        "info",
			"confirmation_id": fc.ID,
			"agent_id":        fc.AgentID,
			"kind":            fc.Kind,
			"status":          fc.Status,
			"created_at":      localRFC3339(fc.CreatedAt, w),
			"source_ref":      ref,
		})
	}

	for _, e := range computeSLAEntries(meta, d) {
		reasons := make([]string, 0, 3)
		if e.lease.SLAStatus == "breached" {
			reasons = append(reasons, "sla_breached")
		}
		if e.uptimeBelowTarget {
			reasons = append(reasons, "uptime_below_target")
		}
		if e.latencyAboveTarget {
			reasons = append(reasons, "latency_above_target")
		}
		if len(reasons) == 0 {
			continue
		}
		id := e.lease.ID
		idx := len(items)
		base := fmt.Sprintf("items/%d/", idx)
		probeRef := metricLeaseRef("sla.platform", id, w.From, w.To)
		item := map[string]any{
			"type":            "performance_drop",
			"severity":        "warning",
			"lease_id":        id,
			"model":           e.lease.Model,
			"sla_status":      e.lease.SLAStatus,
			"reasons":         reasons,
			"observed_uptime": nil,
			"target_uptime":   nil,
			"samples":         f.num(base+"samples", e.platform.samples, probeRef),
			"rtt_ms_p95":      nil,
			"rtt_target_ms":   nil,
			"source_ref":      metricLeaseRef("sla", id, w.From, w.To),
		}
		if e.platformUptime != "" {
			item["observed_uptime"] = f.str(base+"observed_uptime", e.platformUptime, probeRef)
		}
		if target, ok := uptimeTargetOf(e.lease); ok {
			item["target_uptime"] = f.str(base+"target_uptime", target.String(), metricLeaseRef("sla.target", id, w.From, w.To))
		}
		if e.latencyAboveTarget {
			if e.platformP95 != "" {
				item["rtt_ms_p95"] = f.str(base+"rtt_ms_p95", e.platformP95, metricLeaseRef("probes.rtt_p95", id, w.From, w.To))
			}
			if strings.TrimSpace(e.lease.LatencyTargetMs) != "" {
				item["rtt_target_ms"] = f.str(base+"rtt_target_ms", e.lease.LatencyTargetMs, metricLeaseRef("sla.latency_target", id, w.From, w.To))
			}
		}
		items = append(items, item)
	}

	// Persistent client/platform SLA probe divergence: both sides have at
	// least minProbeDivergenceSamples samples and their uptimes differ by more
	// than 1 percentage point (same boundary as the SLA effective-uptime rule —
	// more favourable to the user applies, but the divergence is surfaced as an
	// anomaly for disputes). Deterministic by lease id.
	for _, e := range computeSLAEntries(meta, d) {
		if e.platform.samples < minProbeDivergenceSamples || e.client.samples < minProbeDivergenceSamples {
			continue
		}
		ps, cs := e.platform.samples, e.client.samples
		cross := decimal.NewFromInt(e.platform.up).Mul(decimal.NewFromInt(cs)).
			Sub(decimal.NewFromInt(e.client.up).Mul(decimal.NewFromInt(ps))).Abs()
		threshold := decimal.NewFromInt(ps).Mul(decimal.NewFromInt(cs)).Div(decimal.NewFromInt(100))
		if !cross.GreaterThan(threshold) {
			continue
		}
		id := e.lease.ID
		idx := len(items)
		base := fmt.Sprintf("items/%d/", idx)
		pRef := metricLeaseRef("sla.platform", id, w.From, w.To)
		cRef := metricLeaseRef("sla.client", id, w.From, w.To)
		dRef := metricLeaseRef("sla.probe_divergence", id, w.From, w.To)
		diffPP := cross.Mul(decimal.NewFromInt(100)).DivRound(decimal.NewFromInt(ps).Mul(decimal.NewFromInt(cs)), 4).StringFixed(4)
		items = append(items, map[string]any{
			"type":             "probe_divergence",
			"severity":         "warning",
			"lease_id":         id,
			"model":            lmap[id].Model,
			"reason":           "platform_client_uptime_disagreement",
			"platform_uptime":  f.str(base+"platform_uptime", e.platformUptime, pRef),
			"client_uptime":    f.str(base+"client_uptime", e.clientUptime, cRef),
			"platform_samples": f.num(base+"platform_samples", e.platform.samples, pRef),
			"client_samples":   f.num(base+"client_samples", e.client.samples, cRef),
			"difference_pp":    f.str(base+"difference_pp", diffPP, dRef),
			"source_ref":       dRef,
		})
	}

	// Unusual key usage: many active keys or a creation burst per lease.
	type keyAgg struct{ active, created int64 }
	keyByLease := map[string]*keyAgg{}
	for _, k := range d.endpointKeys {
		agg := keyByLease[k.LeaseID]
		if agg == nil {
			agg = &keyAgg{}
			keyByLease[k.LeaseID] = agg
		}
		active := k.RevokedAt == nil && (k.ExpiresAt == nil || k.ExpiresAt.After(meta.Now))
		if active {
			agg.active++
		}
		if !k.CreatedAt.Before(w.From) && k.CreatedAt.Before(w.To) {
			agg.created++
		}
	}
	keyLeaseIDs := make([]string, 0, len(keyByLease))
	for id := range keyByLease {
		keyLeaseIDs = append(keyLeaseIDs, id)
	}
	sort.Strings(keyLeaseIDs)
	for _, id := range keyLeaseIDs {
		agg := keyByLease[id]
		ref := metricLeaseRef("endpoint_keys", id, w.From, w.To)
		if agg.active > maxActiveKeysPerLease {
			idx := len(items)
			base := fmt.Sprintf("items/%d/", idx)
			items = append(items, map[string]any{
				"type":        "unusual_key_usage",
				"severity":    "info",
				"lease_id":    id,
				"model":       lmap[id].Model,
				"reason":      "active_key_count",
				"active_keys": f.num(base+"active_keys", agg.active, ref),
				"source_ref":  ref,
			})
		}
		if agg.created > maxKeyCreationsPerReportWin {
			idx := len(items)
			base := fmt.Sprintf("items/%d/", idx)
			items = append(items, map[string]any{
				"type":         "unusual_key_usage",
				"severity":     "info",
				"lease_id":     id,
				"model":        lmap[id].Model,
				"reason":       "key_creation_burst",
				"created_keys": f.num(base+"created_keys", agg.created, ref),
				"source_ref":   ref,
			})
		}
	}

	data := map[string]any{
		"window": windowMap(w),
		"count":  f.num("count", int64(len(items)), metricRef("anomalies", w.From, w.To)),
		"items":  items,
	}
	return Report{
		Type: TypeAnomalies, Region: meta.Region, Currency: meta.Currency, Timezone: meta.Timezone,
		GeneratedAt: meta.Now, Data: data, SourceRefs: f.refs,
	}, nil
}
