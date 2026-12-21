package reports

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
)

// RenderMarkdown renders a report as human-readable Markdown in the wallet's
// local timezone and currency. Output is deterministic for snapshot tests.
func RenderMarkdown(r Report) ([]byte, error) {
	if !r.Type.Valid() {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedType, r.Type)
	}
	wm, _ := r.Data["window"].(map[string]any)
	gen := r.GeneratedAt.UTC()
	if loc, err := time.LoadLocation(r.Timezone); err == nil && r.Timezone != "" {
		gen = r.GeneratedAt.In(loc)
	}
	header := fmt.Sprintf("# Report: %s\n\n- Region: %s\n- Currency: %s\n- Window: %s to %s (%s)\n- Generated: %s\n\n",
		r.Type, mdCell(r.Region), mdCell(r.Currency),
		mdCell(fmtAny(wm["from"])), mdCell(fmtAny(wm["to"])), mdCell(fmtAny(wm["timezone"])),
		gen.Format(time.RFC3339))

	var sections []mdSection
	switch r.Type {
	case TypeSummary:
		sections = summarySections(r.Data)
	case TypeUsage:
		sections = usageSections(r.Data)
	case TypeCost:
		sections = costSections(r.Data)
	case TypePerformance:
		sections = performanceSections(r.Data)
	case TypeSLA:
		sections = slaSections(r.Data)
	case TypeAnomalies:
		sections = anomaliesSections(r.Data)
	case TypeComparison:
		sections = comparisonSections(r.Data)
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedType, r.Type)
	}

	var b strings.Builder
	b.WriteString(header)
	for i, s := range sections {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString("## ")
		b.WriteString(s.title)
		b.WriteString("\n\n")
		b.WriteString(strings.TrimRight(s.body, "\n"))
		b.WriteString("\n")
	}
	return []byte(b.String()), nil
}

type mdSection struct {
	title string
	body  string
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "|", `\|`)
}

func mdTable(headers []string, rows [][]string) string {
	var b strings.Builder
	cells := make([]string, len(headers))
	for i, h := range headers {
		cells[i] = mdCell(h)
	}
	b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
	b.WriteString("|" + strings.Repeat("---|", len(headers)) + "\n")
	for _, row := range rows {
		out := make([]string, len(row))
		for i, c := range row {
			// Cells may contain pre-formatted text; escape table delimiters.
			out[i] = mdCell(c)
		}
		b.WriteString("| " + strings.Join(out, " | ") + " |\n")
	}
	return b.String()
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func fmtAny(v any) string {
	switch x := v.(type) {
	case nil:
		return "n/a"
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case money.Amount:
		return x.String()
	case []string:
		return strings.Join(x, ",")
	case []any:
		parts := make([]string, 0, len(x))
		for _, item := range x {
			parts = append(parts, fmtAny(item))
		}
		return strings.Join(parts, ",")
	default:
		return fmt.Sprint(x)
	}
}

func fmtMoney(v any) string {
	if a, ok := v.(money.Amount); ok {
		return a.String()
	}
	return fmtAny(v)
}

// costPer1KV renders the cost_per_1k_tokens figure: the typed amount, or an
// explicit n/a basis note when the window (or lease) has no output tokens.
func costPer1KV(v any) string {
	if a, ok := v.(money.Amount); ok {
		return a.String()
	}
	return "n/a (no output tokens)"
}

// costKindRows renders the summary/cost "Item, Amount" table rows. The plan
// purchases row is present-conditional (B2-08): it appears only when the
// report carries a plan_purchase figure, so lease/flow-only markdown stays
// byte-identical to the pre-plan shape.
func costKindRows(m map[string]any) [][]string {
	rows := [][]string{
		{"Rental", fmtMoney(m["rental"])},
		{"Usage", fmtMoney(m["usage"])},
	}
	if m["plan_purchase"] != nil {
		rows = append(rows, []string{"Plan purchases", fmtMoney(m["plan_purchase"])})
	}
	return append(rows,
		[]string{"Credits", fmtMoney(m["credits"])},
		[]string{"Refunds", fmtMoney(m["refunds"])},
		[]string{"Net", fmtMoney(m["net"])},
	)
}

// anyEntryHas reports whether any entry of a by-contract (or by-lease) map
// carries the key (B2-08: the conditional cost columns appear only when the
// wallet has contract charges of that kind in the window).
func anyEntryHas(entries map[string]any, key string) bool {
	for _, raw := range entries {
		e, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if v, ok := e[key]; ok && v != nil {
			return true
		}
	}
	return false
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// --- summary ---

func summarySections(data map[string]any) []mdSection {
	mtd := asMap(data["month_to_date"])
	sla := asMap(data["sla"])
	overview := strings.Join([]string{
		fmt.Sprintf("- Active leases: %s (expiring: %s)", fmtAny(data["active_leases"]), fmtAny(data["expiring_leases"])),
		fmt.Sprintf("- Month-to-date net: %s (rental %s + usage %s - credits %s - refunds %s)",
			fmtMoney(mtd["net"]), fmtMoney(mtd["rental"]), fmtMoney(mtd["usage"]), fmtMoney(mtd["credits"]), fmtMoney(mtd["refunds"])),
		fmt.Sprintf("- Cost per 1k output tokens: %s", costPer1KV(data["cost_per_1k_tokens"])),
		fmt.Sprintf("- SLA uptime: %s (target %s, samples %s, breaches %s, degraded %s)",
			fmtAny(sla["uptime"]), fmtAny(sla["uptime_target"]), fmtAny(sla["samples"]),
			fmtAny(sla["breached_leases"]), fmtAny(sla["degraded_leases"])),
		fmt.Sprintf("- Anomalies: %s", fmtAny(data["anomalies"])),
	}, "\n") + "\n"

	byModel := asMap(asMap(data["performance"])["by_model"])
	var perfBody string
	if len(byModel) == 0 {
		perfBody = "No benchmarked active leases.\n"
	} else {
		rows := make([][]string, 0, len(byModel))
		for _, model := range sortedMapKeys(byModel) {
			m := asMap(byModel[model])
			rows = append(rows, []string{
				model, fmtAny(m["leases"]), fmtAny(m["decode_tok_per_s"]), fmtAny(m["ttft_ms"]), fmtAny(m["benchmark_id"]),
			})
		}
		perfBody = mdTable([]string{"Model", "Leases", "Decode tok/s", "TTFT ms", "Benchmark"}, rows)
	}

	// B2-08: the Cost breakdown rows carry a present-conditional "Plan
	// purchases" row (the month_to_date figure added by B2-05).
	costBody := mdTable([]string{"Item", "Amount"}, costKindRows(mtd))

	slaBody := strings.Join([]string{
		fmt.Sprintf("- Platform samples: %s", fmtAny(sla["samples"])),
		fmt.Sprintf("- Uptime: %s", fmtAny(sla["uptime"])),
		fmt.Sprintf("- Uptime target: %s", fmtAny(sla["uptime_target"])),
		fmt.Sprintf("- Breached leases: %s", fmtAny(sla["breached_leases"])),
		fmt.Sprintf("- Degraded leases: %s", fmtAny(sla["degraded_leases"])),
	}, "\n") + "\n"

	var suggestions strings.Builder
	sugg := asSlice(data["suggestions"])
	if len(sugg) == 0 {
		suggestions.WriteString("No suggestions.\n")
	} else {
		for _, raw := range sugg {
			item := asMap(raw)
			note := asMap(item["note"])
			fmt.Fprintf(&suggestions, "- %s: %s\n", fmtAny(item["code"]), fmtAny(note["text"]))
		}
	}

	return []mdSection{
		{"Overview", overview},
		{"Performance by model", perfBody},
		{"Cost breakdown", costBody},
		{"SLA", slaBody},
		{"Suggestions", suggestions.String()},
	}
}

// comparisonSections renders the B4-03 comparison report: the wallet's
// current cost + effective per-1k price, the cited official-API baseline
// (or the stale/missing note), and the region's alternative offerings with
// honest (possibly negative) savings.
func comparisonSections(data map[string]any) []mdSection {
	wallet := asMap(data["wallet"])
	baseline := asMap(data["baseline"])
	charges := asMap(wallet["charges"])

	walletBody := strings.Join([]string{
		fmt.Sprintf("- Model: %s", fmtAny(wallet["model"])),
		fmt.Sprintf("- Output tokens (current month): %s", fmtAny(wallet["tokens_out"])),
		fmt.Sprintf("- Cost per 1k output tokens: %s", costPer1KV(wallet["cost_per_1k_tokens"])),
		fmt.Sprintf("- Effective per-1k output price: %s", fmtMoney(wallet["effective_per_1k_out"])),
	}, "\n")
	if len(charges) > 0 {
		walletBody += fmt.Sprintf("\n- Charges (model, month): rental %s + usage %s - credits %s = net %s",
			fmtMoney(charges["rental"]), fmtMoney(charges["usage"]), fmtMoney(charges["credits"]), fmtMoney(charges["net"]))
	}
	if cons := asSlice(wallet["contracts"]); len(cons) > 0 {
		walletBody += "\n- Active contracts:"
		for _, raw := range cons {
			c := asMap(raw)
			walletBody += fmt.Sprintf("\n  - %s (%s) price ref %s",
				fmtAny(c["contract_id"]), fmtAny(c["kind"]), fmtAny(c["usage_price_ref"]))
		}
	}
	walletBody += "\n"

	var baselineBody string
	if len(baseline) == 0 {
		baselineBody = "No fresh official-API baseline (see suggestions).\n"
	} else {
		src := asMap(baseline["source"])
		baselineBody = strings.Join([]string{
			fmt.Sprintf("- Source: %s (untrusted)", fmtAny(src["text"])),
			fmt.Sprintf("- As of: %s (version %s)", fmtAny(baseline["as_of"]), fmtAny(baseline["version"])),
			fmt.Sprintf("- Per 1k in: %s / out: %s", fmtMoney(baseline["per_1k_in"]), fmtMoney(baseline["per_1k_out"])),
			fmt.Sprintf("- Savings vs. wallet effective (per 1k out): %s", fmtMoney(baseline["savings_per_1k_out"])),
		}, "\n") + "\n"
	}

	var offerBody string
	offerings := asSlice(data["offerings"])
	if len(offerings) == 0 {
		offerBody = "No alternative offerings for this model in the region.\n"
	} else {
		rows := make([][]string, 0, len(offerings))
		for _, raw := range offerings {
			o := asMap(raw)
			lessor := ""
			if l := asMap(o["lessor"]); len(l) > 0 {
				name := ""
				if n := asMap(l["display_name"]); len(n) > 0 {
					name = fmtAny(n["text"]) + " (untrusted)"
				}
				lessor = fmt.Sprintf("%s rep %s up %s", name, fmtAny(l["reputation_score"]), fmtAny(l["uptime_pct"]))
			}
			rows = append(rows, []string{
				fmtAny(o["kind"]),
				fmtAny(firstPresent(o, "deployment_id", "node_class")),
				fmtAny(o["recipe_id"]),
				fmtMoney(firstPresent(o, "rate_per_day")),
				fmtMoney(o["per_1k_in"]),
				fmtMoney(o["per_1k_out"]),
				fmtMoney(o["savings_per_1k_out"]),
				lessor,
			})
		}
		offerBody = mdTable([]string{"Kind", "ID / class", "Recipe", "Rate/day", "Per 1k in", "Per 1k out", "Savings (per 1k out)", "Lessor"}, rows)
	}

	var suggestions strings.Builder
	sugg := asSlice(data["suggestions"])
	if len(sugg) == 0 {
		suggestions.WriteString("No notes.\n")
	} else {
		for _, raw := range sugg {
			item := asMap(raw)
			note := asMap(item["note"])
			fmt.Fprintf(&suggestions, "- %s: %s\n", fmtAny(item["code"]), fmtAny(note["text"]))
		}
	}

	return []mdSection{
		{"Wallet", walletBody},
		{"Official-API baseline", baselineBody},
		{"Alternative offerings", offerBody},
		{"Notes", suggestions.String()},
	}
}

// firstPresent returns the first non-nil value among the named keys.
func firstPresent(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if k == "" {
			continue
		}
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}

// --- usage ---

func usageSections(data map[string]any) []mdSection {
	tokens := asMap(data["tokens"])
	totalsBody := mdTable([]string{"Metric", "Count"}, [][]string{
		{"Input tokens", fmtAny(tokens["in"])},
		{"Output tokens", fmtAny(tokens["out"])},
		{"Cache-read tokens", fmtAny(tokens["cache"])},
		{"Batches", fmtAny(tokens["batches"])},
		{"Pending batches", fmtAny(tokens["pending_batches"])},
	})

	byLease := asMap(data["by_lease"])
	var leaseBody string
	if len(byLease) == 0 {
		leaseBody = "No usage recorded in the selected window.\n"
	} else {
		rows := make([][]string, 0, len(byLease))
		for _, id := range sortedMapKeys(byLease) {
			m := asMap(byLease[id])
			rows = append(rows, []string{
				id, fmtAny(m["model"]), fmtAny(m["tokens_in"]), fmtAny(m["tokens_out"]),
				fmtAny(m["tokens_cache"]), fmtAny(m["batches"]), fmtAny(m["pending_batches"]),
			})
		}
		leaseBody = mdTable([]string{"Lease", "Model", "Input", "Output", "Cache read", "Batches", "Pending"}, rows)
	}

	byTOU := asMap(data["by_time_of_use"])
	var touBody string
	if len(byTOU) == 0 {
		touBody = "No usage recorded in the selected window.\n"
	} else {
		keys := sortedMapKeys(byTOU)
		// Sort multipliers numerically when parseable, otherwise lexically.
		sort.SliceStable(keys, func(i, j int) bool {
			return numericLess(keys[i], keys[j])
		})
		rows := make([][]string, 0, len(keys))
		for _, mult := range keys {
			m := asMap(byTOU[mult])
			rows = append(rows, []string{
				fmtAny(m["multiplier"]), fmtAny(m["tokens_in"]), fmtAny(m["tokens_out"]), fmtAny(m["tokens_cache"]),
			})
		}
		touBody = mdTable([]string{"Multiplier", "Input", "Output", "Cache read"}, rows)
	}

	sections := []mdSection{
		{"Token totals", totalsBody},
		{"By lease", leaseBody},
		{"Time-of-use split", touBody},
	}
	// B1-08: flow contract rows, keyed by contract_id; rendered only when the
	// wallet has contract batches in the window (existing snapshots unchanged).
	byContract := asMap(data["by_contract"])
	if len(byContract) > 0 {
		rows := make([][]string, 0, len(byContract))
		for _, id := range sortedMapKeys(byContract) {
			m := asMap(byContract[id])
			rows = append(rows, []string{
				id, fmtAny(m["model"]), fmtAny(m["tokens_in"]), fmtAny(m["tokens_out"]),
				fmtAny(m["tokens_cache"]), fmtAny(m["batches"]), fmtAny(m["pending_batches"]),
			})
		}
		sections = append(sections, mdSection{
			"By contract",
			mdTable([]string{"Contract", "Model", "Input", "Output", "Cache read", "Batches", "Pending"}, rows),
		})
	}
	return sections
}

func numericLess(a, b string) bool {
	da, errA := decimal.NewFromString(a)
	db, errB := decimal.NewFromString(b)
	if errA == nil && errB == nil && !da.Equal(db) {
		return da.LessThan(db)
	}
	return a < b
}

// --- cost ---

func costSections(data map[string]any) []mdSection {
	// B2-08: the Totals rows carry a present-conditional "Plan purchases"
	// row (the totals figure added by B2-08).
	totals := asMap(data["totals"])
	totalsBody := mdTable([]string{"Item", "Amount"}, costKindRows(totals))

	byLease := asMap(data["by_lease"])
	var leaseBody string
	if len(byLease) == 0 {
		leaseBody = "No charges recorded in the selected window.\n"
	} else {
		rows := make([][]string, 0, len(byLease))
		for _, id := range sortedMapKeys(byLease) {
			m := asMap(byLease[id])
			rows = append(rows, []string{
				id, fmtAny(m["model"]), fmtMoney(m["rental"]), fmtMoney(m["usage"]),
				fmtMoney(m["credits"]), fmtMoney(m["refunds"]), fmtMoney(m["net"]),
			})
		}
		leaseBody = mdTable([]string{"Lease", "Model", "Rental", "Usage", "Credits", "Refunds", "Net"}, rows)
	}

	baseline := asMap(data["baseline"])
	var baselineBody strings.Builder
	fmt.Fprintf(&baselineBody, "- Source: %s\n", fmtAny(baseline["source"]))
	fmt.Fprintf(&baselineBody, "- As of: %s\n", fmtAny(baseline["as_of"]))
	fmt.Fprintf(&baselineBody, "- Actual cost: %s\n", fmtMoney(baseline["actual_cost"]))
	fmt.Fprintf(&baselineBody, "- Official API baseline: %s\n", fmtMoney(baseline["official_api_cost"]))
	fmt.Fprintf(&baselineBody, "- Difference (positive = below baseline): %s\n", fmtMoney(baseline["difference"]))
	fmt.Fprintf(&baselineBody, "- Below baseline: %s\n", fmtAny(baseline["below_baseline"]))
	byModel := asMap(baseline["by_model"])
	if len(byModel) > 0 {
		baselineBody.WriteString("\n")
		rows := make([][]string, 0, len(byModel))
		for _, model := range sortedMapKeys(byModel) {
			m := asMap(byModel[model])
			rows = append(rows, []string{
				model, fmtAny(m["tokens_in"]), fmtAny(m["tokens_out"]), fmtAny(m["tokens_cache"]),
				fmtMoney(m["official_api_cost"]),
			})
		}
		baselineBody.WriteString(mdTable([]string{"Model", "Input", "Output", "Cache read", "Official API cost"}, rows))
	} else {
		baselineBody.WriteString("\nNo usage tokens in the selected window.\n")
	}

	sections := []mdSection{
		{"Totals", totalsBody},
		{"By lease", leaseBody},
	}
	// B1-08: flow contract charges, keyed by contract_id; rendered only when
	// the wallet has contract charges in the window. B2-08: plan contracts
	// carry the extra figures (purchase, credits, refunds) — the columns are
	// present-conditional, appearing only when some entry has the key, so
	// lease/flow-only markdown stays byte-identical.
	byContract := asMap(data["by_contract"])
	if len(byContract) > 0 {
		headers := []string{"Contract", "Model", "Usage"}
		var cols []struct{ key, label string }
		for _, c := range []struct{ key, label string }{
			{"plan_purchase", "Plan purchase"},
			{"credits", "Credits"},
			{"refunds", "Refunds"},
		} {
			if anyEntryHas(byContract, c.key) {
				headers = append(headers, c.label)
				cols = append(cols, c)
			}
		}
		headers = append(headers, "Net")
		rows := make([][]string, 0, len(byContract))
		for _, id := range sortedMapKeys(byContract) {
			m := asMap(byContract[id])
			row := []string{id, fmtAny(m["model"]), fmtMoney(m["usage"])}
			for _, c := range cols {
				row = append(row, fmtMoney(m[c.key]))
			}
			row = append(row, fmtMoney(m["net"]))
			rows = append(rows, row)
		}
		sections = append(sections, mdSection{"By contract", mdTable(headers, rows)})
	}
	sections = append(sections, mdSection{"Baseline comparison", baselineBody.String()})
	return sections
}

// --- performance ---

func performanceSections(data map[string]any) []mdSection {
	leases := asMap(data["leases"])
	var leaseBody string
	if len(leases) == 0 {
		leaseBody = "No lease performance data in the selected window.\n"
	} else {
		rows := make([][]string, 0, len(leases))
		for _, id := range sortedMapKeys(leases) {
			m := asMap(leases[id])
			rows = append(rows, []string{
				id, fmtAny(m["model"]), fmtAny(m["benchmark_id"]),
				fmtAny(m["decode_tok_per_s"]), fmtAny(m["ttft_ms"]),
				fmtAny(m["tokens_in"]), fmtAny(m["tokens_out"]), fmtAny(m["tokens_cache"]), fmtAny(m["batches"]),
				costPer1KV(m["cost_per_1k_tokens"]),
				fmtAny(m["probe_samples"]), fmtAny(m["probe_errors"]), fmtAny(m["probe_rtt_ms_p95"]),
			})
		}
		leaseBody = mdTable([]string{
			"Lease", "Model", "Benchmark", "Decode tok/s", "TTFT ms",
			"Input", "Output", "Cache read", "Batches", "Cost /1k out tokens",
			"Probe samples", "Probe errors", "Probe RTT p95 ms",
		}, rows)
	}

	byModel := asMap(data["by_model"])
	var modelBody string
	if len(byModel) == 0 {
		modelBody = "No model data in the selected window.\n"
	} else {
		rows := make([][]string, 0, len(byModel))
		for _, model := range sortedMapKeys(byModel) {
			m := asMap(byModel[model])
			rows = append(rows, []string{
				model, fmtAny(m["leases"]), fmtAny(m["tokens_in"]), fmtAny(m["tokens_out"]),
				fmtAny(m["tokens_cache"]), fmtAny(m["batches"]),
			})
		}
		modelBody = mdTable([]string{"Model", "Leases", "Input", "Output", "Cache read", "Batches"}, rows)
	}

	totals := asMap(data["totals"])
	totalsBody := mdTable([]string{"Metric", "Value"}, [][]string{
		{"Input tokens", fmtAny(totals["tokens_in"])},
		{"Output tokens", fmtAny(totals["tokens_out"])},
		{"Cache-read tokens", fmtAny(totals["tokens_cache"])},
		{"Batches", fmtAny(totals["batches"])},
		{"Probe samples", fmtAny(totals["probe_samples"])},
		{"Probe errors", fmtAny(totals["probe_errors"])},
	})

	return []mdSection{
		{"By lease", leaseBody},
		{"By model", modelBody},
		{"Totals", totalsBody},
	}
}

// --- SLA ---

func slaSections(data map[string]any) []mdSection {
	overall := asMap(data["overall"])
	overallBody := strings.Join([]string{
		fmt.Sprintf("- Samples: %s", fmtAny(overall["samples"])),
		fmt.Sprintf("- Platform samples: %s", fmtAny(overall["platform_samples"])),
		fmt.Sprintf("- Client samples: %s", fmtAny(overall["client_samples"])),
		fmt.Sprintf("- Uptime (platform probes): %s", fmtAny(overall["uptime"])),
		fmt.Sprintf("- Uptime target: %s", fmtAny(data["uptime_target"])),
		fmt.Sprintf("- Breaches: %s", fmtAny(overall["breaches"])),
		fmt.Sprintf("- Degraded leases: %s", fmtAny(overall["degraded_leases"])),
	}, "\n") + "\n"

	byLease := asMap(data["by_lease"])
	var leaseBody string
	if len(byLease) == 0 {
		leaseBody = "No lease SLA data in the selected window.\n"
	} else {
		rows := make([][]string, 0, len(byLease))
		for _, id := range sortedMapKeys(byLease) {
			m := asMap(byLease[id])
			platform := asMap(m["platform"])
			client := asMap(m["client"])
			rows = append(rows, []string{
				id, fmtAny(m["sla_status"]), fmtAny(m["uptime_target"]),
				fmtAny(platform["samples"]), fmtAny(platform["uptime"]), fmtAny(platform["rtt_ms_p95"]),
				fmtAny(client["samples"]), fmtAny(client["uptime"]), fmtAny(client["rtt_ms_p95"]),
				fmtAny(m["breach"]), fmtAny(m["degraded"]),
			})
		}
		leaseBody = mdTable([]string{
			"Lease", "SLA status", "Target uptime",
			"Platform samples", "Platform uptime", "Platform RTT p95 ms",
			"Client samples", "Client uptime", "Client RTT p95 ms",
			"Breach", "Degraded",
		}, rows)
	}

	breaches := asSlice(data["breaches"])
	var breachBody string
	if len(breaches) == 0 {
		breachBody = "No SLA breaches in the selected window.\n"
	} else {
		rows := make([][]string, 0, len(breaches))
		for _, raw := range breaches {
			m := asMap(raw)
			rows = append(rows, []string{
				fmtAny(m["lease_id"]), fmtAny(m["target_uptime"]), fmtAny(m["observed_uptime"]), fmtAny(m["samples"]),
			})
		}
		breachBody = mdTable([]string{"Lease", "Target uptime", "Observed uptime", "Samples"}, rows)
	}

	credits := asMap(data["credits"])
	var creditsBody strings.Builder
	fmt.Fprintf(&creditsBody, "- Total: %s\n", fmtMoney(credits["total"]))
	fmt.Fprintf(&creditsBody, "- Entries: %s\n", fmtAny(credits["count"]))
	items := asSlice(credits["items"])
	if len(items) > 0 {
		creditsBody.WriteString("\n")
		rows := make([][]string, 0, len(items))
		for _, raw := range items {
			m := asMap(raw)
			rows = append(rows, []string{
				fmtAny(m["charge_id"]), fmtAny(m["lease_id"]), fmtMoney(m["amount"]), fmtAny(m["source_ref"]),
			})
		}
		creditsBody.WriteString(mdTable([]string{"Charge", "Lease", "Amount", "Source"}, rows))
	}

	return []mdSection{
		{"Overall", overallBody},
		{"By lease", leaseBody},
		{"Breaches", breachBody},
		{"Credits", creditsBody.String()},
	}
}

// --- anomalies ---

func anomaliesSections(data map[string]any) []mdSection {
	summaryBody := fmt.Sprintf("- Anomalies: %s\n", fmtAny(data["count"]))
	items := asSlice(data["items"])
	var itemsBody string
	if len(items) == 0 {
		itemsBody = "No anomalies detected in the selected window.\n"
	} else {
		rows := make([][]string, 0, len(items))
		for i, raw := range items {
			m := asMap(raw)
			lease := m["lease_id"]
			if lease == nil {
				lease = ""
			}
			rows = append(rows, []string{
				strconv.Itoa(i + 1), fmtAny(m["type"]), fmtAny(m["severity"]),
				fmtAny(lease), anomalyDetail(m), fmtAny(m["source_ref"]),
			})
		}
		itemsBody = mdTable([]string{"#", "Type", "Severity", "Lease", "Detail", "Source"}, rows)
	}
	return []mdSection{
		{"Summary", summaryBody},
		{"Items", itemsBody},
	}
}

func anomalyDetail(item map[string]any) string {
	switch fmtAny(item["type"]) {
	case "duplicate_charge":
		return fmt.Sprintf("kind=%s amount=%s window=%s count=%s",
			fmtAny(item["kind"]), fmtMoney(item["amount"]), fmtAny(item["window_start"]), fmtAny(item["count"]))
	case "failed_approval":
		return fmt.Sprintf("confirmation=%s kind=%s status=%s agent=%s",
			fmtAny(item["confirmation_id"]), fmtAny(item["kind"]), fmtAny(item["status"]), fmtAny(item["agent_id"]))
	case "performance_drop":
		base := fmt.Sprintf("reasons=%s uptime=%s target=%s samples=%s",
			fmtAny(item["reasons"]), fmtAny(item["observed_uptime"]), fmtAny(item["target_uptime"]), fmtAny(item["samples"]))
		if item["rtt_ms_p95"] != nil || item["rtt_target_ms"] != nil {
			base += fmt.Sprintf(" rtt_p95_ms=%s rtt_target_ms=%s", fmtAny(item["rtt_ms_p95"]), fmtAny(item["rtt_target_ms"]))
		}
		return base
	case "unusual_key_usage":
		if v, ok := item["active_keys"]; ok {
			return fmt.Sprintf("active_keys=%s", fmtAny(v))
		}
		return fmt.Sprintf("created_keys=%s", fmtAny(item["created_keys"]))
	default:
		return ""
	}
}
