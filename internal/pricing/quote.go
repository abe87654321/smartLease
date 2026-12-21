package pricing

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/region"
)

var (
	// ErrInvalidQuote is returned when a quote request is malformed or
	// references unknown catalog identifiers.
	ErrInvalidQuote = errors.New("invalid quote request")
	// ErrNoBenchmark is returned when a node class/recipe combination has no
	// measured benchmark, so no performance claim can be quoted (DESIGN.md §4.5).
	ErrNoBenchmark = errors.New("no benchmark")
	// ErrWorkloadDoesNotFit is returned when the requested workload exceeds
	// node memory or the recipe's context limits.
	ErrWorkloadDoesNotFit = errors.New("workload does not fit")
)

// tpCandidates are the tensor-parallel degrees the fit check considers, in
// preference order (DESIGN.md §4.5, C-2). A tensor-parallel group may only
// span cards of a single accelerator model; mixed or non-power-of-two card
// classes are never fitted on summed VRAM alone and fail closed when no
// single-model group fits.
var tpCandidates = []int{1, 2, 4, 8, 16, 32}

const (
	// MaxSlotHours is the hard maximum short-slot length (7 days). A slot
	// longer than this is a day-based lease (IMPLEMENTATION §6.15, B3-05).
	MaxSlotHours = 168
	// DefaultMinSlotHours is the default minimum short-slot length; a declared
	// sale window shorter than this is not sellable as a slot (DESIGN §9.3:
	// default 4 h, server-configurable via the lease service / LEASE_MIN_SLOT_HOURS).
	DefaultMinSlotHours = 4
)

// SlotHold is the pro-rated list-rate prepay hold for a short slot
// (IMPLEMENTATION §6.15, B3-05): rate_per_day × hours / 24, rounded
// half-away-from-zero to the currency's minor units. Exact decimal
// arithmetic throughout (hard rule 1: money is never a float). The operation
// order mirrors billing.HourlyCharge — multiply first (exact), then divide
// by 24, then round — so a slot's hold and its hourly settlement use the
// same rate semantics; dividing the ratio first would leak finite-precision
// error into the rounding (e.g. 69.00 × 5/24 = 14.375 must round to 14.38).
func SlotHold(ratePerDay money.Amount, hours int) (money.Amount, error) {
	if !ratePerDay.Valid() || !ratePerDay.IsPositive() {
		return money.Amount{}, fmt.Errorf("%w: rate_per_day must be a positive valid amount", ErrInvalidQuote)
	}
	if hours < 1 || hours > MaxSlotHours {
		return money.Amount{}, fmt.Errorf("%w: slot hours must be in %d..%d, got %d", ErrInvalidQuote, 1, MaxSlotHours, hours)
	}
	places, err := ratePerDay.Currency().Decimals()
	if err != nil {
		return money.Amount{}, fmt.Errorf("%w: %v", ErrInvalidQuote, err)
	}
	value := ratePerDay.Decimal().
		Mul(decimal.NewFromInt(int64(hours))).
		Div(decimal.NewFromInt(24)).
		Round(places)
	return money.FromDecimal(value, ratePerDay.Currency())
}

// FitError carries the memory/context fit failure details and remediation
// options (API code WORKLOAD_DOES_NOT_FIT).
type FitError struct {
	NodeClass            string
	RecipeID             string
	RequiredMemoryGB     decimal.Decimal
	AvailableMemoryGB    int // total class memory (sum across all cards)
	UsableMemoryGB       int // max memory usable by one homogeneous TP group
	TensorParallelDegree int // largest degree any card group can form
	Reason               string
	RemediationOptions   []string
}

func (e *FitError) Error() string { return e.Reason }

// Unwrap makes errors.Is(err, ErrWorkloadDoesNotFit) true.
func (e *FitError) Unwrap() error { return ErrWorkloadDoesNotFit }

// FitResult is the successful memory-fit evaluation (fits is true; fit
// failures are returned as *FitError).
type FitResult struct {
	Fits                 bool
	RequiredMemoryGB     decimal.Decimal
	AvailableMemoryGB    int // total class memory (sum across all cards)
	UsableMemoryGB       int // max memory usable by one homogeneous TP group
	TensorParallelDegree int // chosen degree (0 until evaluated)
	PerCardMemoryGB      decimal.Decimal
	Remediation          string
}

// BenchmarkRef cites the benchmark backing every performance figure in a quote.
type BenchmarkRef struct {
	BenchmarkID string
	DecodeTokS  decimal.Decimal
	TtftMs      decimal.Decimal
}

// QuoteLeaseRequest is the input to QuoteLease. Exactly one of PeriodDays
// (day-based lease) and PeriodHours (B3-05 short slot, 1..MaxSlotHours) is
// set; the configured minimum slot length is enforced by the caller (lease
// service / quote handler), not here.
type QuoteLeaseRequest struct {
	Region      string
	NodeClass   string
	RecipeID    string
	PeriodDays  int
	PeriodHours int
	CtxIn       int // 0 = recipe default
	CtxOut      int // 0 = recipe default
}

// LeaseQuote is the result of QuoteLease.
type LeaseQuote struct {
	Region    string
	Currency  money.Currency
	NodeClass string
	RecipeID  string
	// PeriodDays is the calendar-day figure (>= 1); for short slots it is
	// ceil(PeriodHours/24) so every day-based consumer stays valid.
	PeriodDays int
	// PeriodHours is the B3-05 short-slot length in whole hours (0 =
	// day-based lease).
	PeriodHours    int
	ListRatePerDay money.Amount
	// RetentionRatePerDay is the v1.2 (C-1) suspended-lease daily rate signed
	// into the lease contract (list rate x RetentionRateMultiplier, rounded to
	// region minor units).
	RetentionRatePerDay money.Amount
	// SuspendReleaseHours is the suspension window (in hours) signed into the
	// lease contract; suspended leases are released after it elapses.
	SuspendReleaseHours int
	TOUScheduleRef      string
	UsagePriceRef       string
	PrepayHold          money.Amount
	Fit                 FitResult
	Benchmark           BenchmarkRef
	GeneratedAt         time.Time
}

// QuoteDeployRequest is the input to QuoteDeploy. NodeClass and RecipeID are
// optional; when omitted the first fitting, benchmarked option in
// deterministic catalog order is chosen.
type QuoteDeployRequest struct {
	Region     string
	Model      string
	NodeClass  string
	RecipeID   string
	PeriodDays int
	CtxIn      int // 0 = recipe default
	CtxOut     int // 0 = recipe default
}

// DeployQuote is the result of QuoteDeploy.
type DeployQuote struct {
	Region              string
	Currency            money.Currency
	NodeClass           string
	Model               string
	RecipeID            string
	PeriodDays          int
	EstimatedCostPerDay money.Amount
	PrepayHold          money.Amount
	TOUScheduleRef      string
	Fit                 FitResult
	Benchmark           BenchmarkRef
}

func resolveContext(recipe Recipe, ctxIn, ctxOut int) (int, int, error) {
	if ctxIn == 0 {
		ctxIn = recipe.CtxIn
	}
	if ctxOut == 0 {
		ctxOut = recipe.CtxOut
	}
	if ctxIn < 0 || ctxOut < 0 {
		return 0, 0, fmt.Errorf("%w: ctx_in and ctx_out must be positive", ErrInvalidQuote)
	}
	return ctxIn, ctxOut, nil
}

func (c *Catalog) machineOfferedInRegion(regionID, nodeClass string) bool {
	for _, m := range c.nodeCatalog.Machines(regionID) {
		if m.NodeClass == nodeClass {
			return true
		}
	}
	return false
}

// maxTPCandidate returns the largest tensor-parallel candidate usable by a
// group of cardCount identical cards (0 when none). Degrees above a group's
// card count can never be formed, so a 33-card class caps at 32 and a
// 3-card class caps at 2 (fail closed, DESIGN.md §4.5).
func maxTPCandidate(cardCount int) int {
	max := 0
	for _, tp := range tpCandidates {
		if tp > cardCount {
			break
		}
		max = tp
	}
	return max
}

// groupFitDegree returns the smallest candidate degree that holds required
// memory on one homogeneous card group (required <= vramGB * tp with
// tp <= count), or 0 when no degree fits.
func groupFitDegree(count, vramGB int, required decimal.Decimal) int {
	for _, tp := range tpCandidates {
		if tp > count {
			continue
		}
		if required.LessThanOrEqual(decimal.NewFromInt(int64(vramGB * tp))) {
			return tp
		}
	}
	return 0
}

// tpFit returns the class's tensor-parallel fit: the smallest degree across
// all homogeneous (single-model) card groups that holds required memory, plus
// that group's per-card VRAM. A class fits only if some single-model group
// fits — mixed card classes are never fitted on summed VRAM and fail closed
// (DESIGN.md §4.5, C-2).
func tpFit(nc nodes.NodeClass, required decimal.Decimal) (tp int, perCardGB int) {
	for _, g := range nc.TPGroups() {
		if d := groupFitDegree(g.Count, g.VRAMGB, required); d > 0 && (tp == 0 || d < tp) {
			tp, perCardGB = d, g.VRAMGB
		}
	}
	return tp, perCardGB
}

// bestGroup returns the class's largest usable homogeneous TP group: the
// group whose (vramGB * largest candidate degree <= count) capacity is
// greatest, ties broken by model name (groups are sorted). It defines the
// class's usable capacity, the failure context, and the ctx-reduction
// remediation ceiling.
func bestGroup(nc nodes.NodeClass) (group nodes.AcceleratorGroup, capacity int) {
	groups := nc.TPGroups()
	for i, g := range groups {
		if cap := g.VRAMGB * maxTPCandidate(g.Count); i == 0 || cap > capacity {
			group, capacity = g, cap
		}
	}
	return group, capacity
}

// usableMemoryGB returns the maximum memory (GB) a single homogeneous
// tensor-parallel group of the class can use — the honest ceiling below the
// class's summed total for mixed or non-power-of-two card classes.
func usableMemoryGB(nc nodes.NodeClass) int {
	_, capacity := bestGroup(nc)
	return capacity
}

// maxTPTried returns the largest degree any of the class's homogeneous card
// groups can form; it is the failure context carried by
// FitError.TensorParallelDegree.
func maxTPTried(nc nodes.NodeClass) int {
	max := 0
	for _, g := range nc.TPGroups() {
		if tp := maxTPCandidate(g.Count); tp > max {
			max = tp
		}
	}
	return max
}

// classFits reports whether required memory fits the node class under the
// same homogeneous-group TP rule as evaluateFit. It is the check remediation
// alternatives must use, so they never suggest a class that would fail the
// fit check (e.g. a 3x16 GB class totals 48 GB but can only use 32 GB).
func classFits(nc nodes.NodeClass, required decimal.Decimal) bool {
	tp, _ := tpFit(nc, required)
	return tp != 0
}

func (c *Catalog) evaluateFit(regionID string, nc nodes.NodeClass, recipe Recipe, ctxIn, ctxOut int) (FitResult, *FitError) {
	required := recipe.RequiredMemoryAt(ctxIn)
	usable := usableMemoryGB(nc)
	fit := FitResult{
		Fits:                 true,
		RequiredMemoryGB:     required,
		AvailableMemoryGB:    nc.MemoryGB,
		UsableMemoryGB:       usable,
		TensorParallelDegree: 0,
	}
	var reasons []string
	if ctxIn > recipe.CtxIn {
		reasons = append(reasons, fmt.Sprintf("ctx_in %d exceeds recipe %s maximum %d", ctxIn, recipe.RecipeID, recipe.CtxIn))
	}
	if ctxOut > recipe.CtxOut {
		reasons = append(reasons, fmt.Sprintf("ctx_out %d exceeds recipe %s maximum %d", ctxOut, recipe.RecipeID, recipe.CtxOut))
	}
	// Homogeneous-group TP fit (DESIGN.md §4.5, C-2): only cards of a single
	// accelerator model may form a tensor-parallel group; the workload is
	// sized per card per group, never on summed VRAM alone.
	tp, perCardGB := tpFit(nc, required)
	fit.TensorParallelDegree = tp
	if tp > 0 {
		fit.PerCardMemoryGB = decimal.NewFromInt(int64(perCardGB))
	} else {
		best, _ := bestGroup(nc)
		fit.PerCardMemoryGB = decimal.NewFromInt(int64(best.VRAMGB))
	}
	memoryShort := tp == 0
	if memoryShort {
		reasons = append(reasons, fmt.Sprintf("recipe %s requires %s GB at ctx_in %d but node class %s has %d GB total, only %d GB usable in its largest homogeneous tensor-parallel group (tp %d) with no single-model group fitting",
			recipe.RecipeID, required.String(), ctxIn, nc.ID, nc.MemoryGB, usable, maxTPTried(nc)))
	}
	if len(reasons) == 0 {
		return fit, nil
	}
	fit.Fits = false
	options := c.remediationOptions(regionID, nc, recipe, ctxIn, ctxOut, required, memoryShort)
	fit.Remediation = strings.Join(options, "; ")
	return fit, &FitError{
		NodeClass:            nc.ID,
		RecipeID:             recipe.RecipeID,
		RequiredMemoryGB:     required,
		AvailableMemoryGB:    nc.MemoryGB,
		UsableMemoryGB:       usable,
		TensorParallelDegree: maxTPTried(nc),
		Reason:               strings.Join(reasons, "; "),
		RemediationOptions:   options,
	}
}

func (c *Catalog) remediationOptions(regionID string, nc nodes.NodeClass, recipe Recipe, ctxIn, ctxOut int, required decimal.Decimal, memoryShort bool) []string {
	var opts []string
	minCtx := recipe.CtxIn
	needsCtxReduction := ctxIn > recipe.CtxIn

	if memoryShort {
		needsCtxReduction = true
		// Capacity = the class's largest usable homogeneous TP group: a mixed
		// or non-power-of-two class cannot use all of its cards (fail closed,
		// DESIGN.md §4.5).
		capacity := decimal.NewFromInt(int64(usableMemoryGB(nc)))
		if capacity.GreaterThan(recipe.WeightsGB) {
			maxCtx := capacity.Sub(recipe.WeightsGB).Div(recipe.KVPerTokenGB).Floor().IntPart()
			if maxCtx < int64(minCtx) {
				minCtx = int(maxCtx)
			}
		} else {
			minCtx = 0 // weights alone exceed the class's TP capacity
		}
	}
	if needsCtxReduction && minCtx >= 1 && minCtx < ctxIn {
		opts = append(opts, fmt.Sprintf("reduce ctx_in to <= %d", minCtx))
	}
	if ctxOut > recipe.CtxOut {
		opts = append(opts, fmt.Sprintf("reduce ctx_out to <= %d", recipe.CtxOut))
	}
	if memoryShort {
		addedAlternative := false
		// Machines are sorted by region then node class, so alternatives are
		// deterministic. Only classes that pass the same homogeneous-group TP
		// fit check and are benchmarked are offered: no benchmark means no
		// performance claim in a quote, and an unfitted class must not be
		// suggested even if its total memory looks sufficient (e.g. 3x16 GB
		// totals 48 GB but can only use 32 GB).
		for _, m := range c.nodeCatalog.Machines(regionID) {
			if m.NodeClass == nc.ID {
				continue
			}
			alt, err := c.nodeCatalog.NodeClass(m.NodeClass)
			if err != nil {
				continue
			}
			if !classFits(alt, required) {
				continue
			}
			if _, ok := c.benchmarkFor(alt.ID, recipe.RecipeID); !ok {
				continue
			}
			opts = append(opts, fmt.Sprintf("use node class %s (%d GB)", alt.ID, alt.MemoryGB))
			addedAlternative = true
		}
		if !addedAlternative && len(opts) == 0 {
			opts = append(opts, fmt.Sprintf("use a node class with at least %s GB or a different region than %s",
				required.String(), regionID))
		}
	}
	if len(opts) == 0 {
		opts = append(opts, "adjust the quote request")
	}
	return opts
}

func (c *Catalog) touEstimatedCostPerDay(reg region.Region, rate ListRate, sched TOUSchedule) (money.Amount, error) {
	scaled, err := rate.RatePerDay.MulDecimal(sched.AverageMultiplier())
	if err != nil {
		return money.Amount{}, err
	}
	places, err := reg.Currency.Decimals()
	if err != nil {
		return money.Amount{}, err
	}
	return scaled.Round(places)
}

// QuoteLease prices a concrete node class + recipe lease in a region. It
// returns list rate, prepay hold, memory/context fit, TOU schedule reference
// and the benchmark backing the performance figures. A fit failure returns a
// *FitError wrapping ErrWorkloadDoesNotFit. No benchmark returns ErrNoBenchmark.
func (c *Catalog) QuoteLease(req QuoteLeaseRequest, now time.Time) (LeaseQuote, error) {
	if c == nil {
		return LeaseQuote{}, fmt.Errorf("%w: catalog is nil", ErrInvalidQuote)
	}
	isSlot := req.PeriodHours > 0
	switch {
	case isSlot && req.PeriodDays != 0:
		return LeaseQuote{}, fmt.Errorf("%w: period_days and period_hours are mutually exclusive", ErrInvalidQuote)
	case isSlot && (req.PeriodHours < 1 || req.PeriodHours > MaxSlotHours):
		return LeaseQuote{}, fmt.Errorf("%w: period_hours must be in %d..%d, got %d", ErrInvalidQuote, 1, MaxSlotHours, req.PeriodHours)
	case !isSlot && req.PeriodDays < 1:
		return LeaseQuote{}, fmt.Errorf("%w: period_days must be at least 1", ErrInvalidQuote)
	}
	reg, err := c.regions.Get(req.Region)
	if err != nil {
		return LeaseQuote{}, err
	}
	if req.NodeClass == "" || req.RecipeID == "" {
		return LeaseQuote{}, fmt.Errorf("%w: node_class and recipe_id are required", ErrInvalidQuote)
	}
	recipe, err := c.Recipe(req.RecipeID)
	if err != nil {
		return LeaseQuote{}, fmt.Errorf("%w: unknown recipe %q", ErrInvalidQuote, req.RecipeID)
	}
	nc, err := c.NodeClass(req.NodeClass)
	if err != nil {
		return LeaseQuote{}, fmt.Errorf("%w: unknown node class %q", ErrInvalidQuote, req.NodeClass)
	}
	if !c.machineOfferedInRegion(req.Region, req.NodeClass) {
		return LeaseQuote{}, fmt.Errorf("%w: node class %q is not offered in region %q", ErrInvalidQuote, req.NodeClass, req.Region)
	}
	ctxIn, ctxOut, err := resolveContext(recipe, req.CtxIn, req.CtxOut)
	if err != nil {
		return LeaseQuote{}, err
	}
	fit, fitErr := c.evaluateFit(req.Region, nc, recipe, ctxIn, ctxOut)
	if fitErr != nil {
		return LeaseQuote{}, fitErr
	}
	bench, ok := c.benchmarkFor(req.NodeClass, req.RecipeID)
	if !ok {
		return LeaseQuote{}, fmt.Errorf("%w: no benchmark for node class %q and recipe %q", ErrNoBenchmark, req.NodeClass, req.RecipeID)
	}
	rate, err := c.ListRate(req.Region, req.NodeClass)
	if err != nil {
		return LeaseQuote{}, err
	}
	retention, err := c.RetentionRatePerDay(req.Region, req.NodeClass)
	if err != nil {
		return LeaseQuote{}, err
	}
	sched, err := c.TOUSchedule(req.Region, now)
	if err != nil {
		return LeaseQuote{}, err
	}
	// Day-based: rate_per_day x days (unchanged). Short slot (B3-05):
	// pro-rated list rate, rate_per_day x hours / 24 rounded to minor units.
	var prepay money.Amount
	if isSlot {
		prepay, err = SlotHold(rate.RatePerDay, req.PeriodHours)
	} else {
		prepay, err = rate.RatePerDay.MulInt(int64(req.PeriodDays))
	}
	if err != nil {
		return LeaseQuote{}, err
	}
	periodDays := req.PeriodDays
	if isSlot {
		// ceil(hours/24) — keep in sync with contract.CeilPeriodDays (pinned
		// by TestSlotQuoteProrationMatchesCeilPeriodDays).
		periodDays = (req.PeriodHours + 23) / 24
	}
	out := LeaseQuote{
		Region:              req.Region,
		Currency:            reg.Currency,
		NodeClass:           req.NodeClass,
		RecipeID:            req.RecipeID,
		PeriodDays:          periodDays,
		PeriodHours:         req.PeriodHours,
		ListRatePerDay:      rate.RatePerDay,
		RetentionRatePerDay: retention,
		SuspendReleaseHours: DefaultSuspendReleaseHours,
		TOUScheduleRef:      sched.ID,
		PrepayHold:          prepay,
		Fit:                 fit,
		Benchmark: BenchmarkRef{
			BenchmarkID: bench.ID,
			DecodeTokS:  bench.DecodeTokS,
			TtftMs:      bench.TtftMs,
		},
	}
	if usage, ok := c.usageFor(req.Region, recipe.Model); ok {
		out.UsagePriceRef = usage.ID
	}
	if !now.IsZero() {
		out.GeneratedAt = now.UTC()
	}
	return out, nil
}

// QuoteDeploy prices a deployment for a model in a region. When node_class or
// recipe_id is omitted, the first fitting, benchmarked candidate in
// deterministic catalog order (recipe_id, then node_class) is selected. Every
// performance figure cites a benchmark_id; a fit failure returns a *FitError
// wrapping ErrWorkloadDoesNotFit.
func (c *Catalog) QuoteDeploy(req QuoteDeployRequest, now time.Time) (DeployQuote, error) {
	if c == nil {
		return DeployQuote{}, fmt.Errorf("%w: catalog is nil", ErrInvalidQuote)
	}
	if req.PeriodDays < 1 {
		return DeployQuote{}, fmt.Errorf("%w: period_days must be at least 1", ErrInvalidQuote)
	}
	reg, err := c.regions.Get(req.Region)
	if err != nil {
		return DeployQuote{}, err
	}
	if req.Model == "" {
		return DeployQuote{}, fmt.Errorf("%w: model is required", ErrInvalidQuote)
	}
	if _, ok := c.models[req.Model]; !ok {
		return DeployQuote{}, fmt.Errorf("%w: unknown model %q", ErrInvalidQuote, req.Model)
	}

	var recipes []Recipe
	if req.RecipeID != "" {
		r, ok := c.recipes[req.RecipeID]
		if !ok {
			return DeployQuote{}, fmt.Errorf("%w: unknown recipe %q", ErrInvalidQuote, req.RecipeID)
		}
		if r.Model != req.Model {
			return DeployQuote{}, fmt.Errorf("%w: recipe %q is for model %q, not %q", ErrInvalidQuote, r.RecipeID, r.Model, req.Model)
		}
		recipes = []Recipe{r}
	} else {
		all, err := c.Recipes("")
		if err != nil {
			return DeployQuote{}, err
		}
		for _, r := range all {
			if r.Model == req.Model {
				recipes = append(recipes, r)
			}
		}
		if len(recipes) == 0 {
			return DeployQuote{}, fmt.Errorf("%w: no recipe for model %q", ErrInvalidQuote, req.Model)
		}
	}

	var nodeClasses []nodes.NodeClass
	if req.NodeClass != "" {
		nc, err := c.NodeClass(req.NodeClass)
		if err != nil {
			return DeployQuote{}, fmt.Errorf("%w: unknown node class %q", ErrInvalidQuote, req.NodeClass)
		}
		if !c.machineOfferedInRegion(req.Region, req.NodeClass) {
			return DeployQuote{}, fmt.Errorf("%w: node class %q is not offered in region %q", ErrInvalidQuote, req.NodeClass, req.Region)
		}
		nodeClasses = []nodes.NodeClass{nc}
	} else {
		for _, m := range c.nodeCatalog.Machines(req.Region) {
			nc, err := c.NodeClass(m.NodeClass)
			if err != nil {
				continue
			}
			nodeClasses = append(nodeClasses, nc)
		}
	}

	explicitCombo := req.NodeClass != "" && req.RecipeID != ""
	var firstFitErr *FitError
	var firstOtherErr error
	for _, recipe := range recipes {
		ctxIn, ctxOut, err := resolveContext(recipe, req.CtxIn, req.CtxOut)
		if err != nil {
			return DeployQuote{}, err
		}
		for _, nc := range nodeClasses {
			fit, fitErr := c.evaluateFit(req.Region, nc, recipe, ctxIn, ctxOut)
			if fitErr != nil {
				if firstFitErr == nil {
					firstFitErr = fitErr
				}
				continue
			}
			bench, ok := c.benchmarkFor(nc.ID, recipe.RecipeID)
			if !ok {
				err := fmt.Errorf("%w: no benchmark for node class %q and recipe %q", ErrNoBenchmark, nc.ID, recipe.RecipeID)
				if explicitCombo {
					return DeployQuote{}, err
				}
				if firstOtherErr == nil {
					firstOtherErr = err
				}
				continue
			}
			rate, err := c.ListRate(req.Region, nc.ID)
			if err != nil {
				return DeployQuote{}, err
			}
			sched, err := c.TOUSchedule(req.Region, now)
			if err != nil {
				return DeployQuote{}, err
			}
			estimate, err := c.touEstimatedCostPerDay(reg, rate, sched)
			if err != nil {
				return DeployQuote{}, err
			}
			prepay, err := rate.RatePerDay.MulInt(int64(req.PeriodDays))
			if err != nil {
				return DeployQuote{}, err
			}
			return DeployQuote{
				Region:              req.Region,
				Currency:            reg.Currency,
				NodeClass:           nc.ID,
				Model:               req.Model,
				RecipeID:            recipe.RecipeID,
				PeriodDays:          req.PeriodDays,
				EstimatedCostPerDay: estimate,
				PrepayHold:          prepay,
				TOUScheduleRef:      sched.ID,
				Fit:                 fit,
				Benchmark: BenchmarkRef{
					BenchmarkID: bench.ID,
					DecodeTokS:  bench.DecodeTokS,
					TtftMs:      bench.TtftMs,
				},
			}, nil
		}
	}
	// A fitting candidate that lacks a benchmark is the real blocker (no
	// performance claim can be made); report it ahead of fit failures from
	// other candidates.
	if firstOtherErr != nil {
		return DeployQuote{}, firstOtherErr
	}
	if firstFitErr != nil {
		return DeployQuote{}, firstFitErr
	}
	return DeployQuote{}, fmt.Errorf("%w: no node class offered in region %q", ErrInvalidQuote, req.Region)
}
