package reports

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/ql/compute-lease/internal/money"
)

// Relative window units in questions follow the API convention:
// m = minutes, h = hours, d = days, w = weeks. "m" never means months; use an
// explicit phrase such as "last 30 days" for longer windows. Windows longer
// than askMaxWindowDays fall back to the report type's default window so the
// answer always displays the window actually queried.
const askMaxWindowDays = 366

func askWindowWithinLimit(n int, unit string) bool {
	switch unit {
	case "m":
		return n <= askMaxWindowDays*24*60
	case "h":
		return n <= askMaxWindowDays*24
	case "d":
		return n <= askMaxWindowDays
	case "w":
		return n <= askMaxWindowDays/7
	default:
		return false
	}
}

var (
	askWindowWordsPattern   = regexp.MustCompile(`(?i)(?:last|past|trailing)\s+([0-9]{1,4})\s*(minutes?|mins?|m|hours?|hrs?|h|days?|d|weeks?|w)\b`)
	askWindowCompactPattern = regexp.MustCompile(`(?i)\b([0-9]{1,4})([mhdw])\b`)
	askWindowCJKPattern     = regexp.MustCompile(`([0-9]{1,4})\s*(分钟|小时|天|周)`)
)

// LocalAskModel is the built-in deterministic reports/ask model. It maps a
// question to one read-only report endpoint call and composes a declarative
// data summary; it makes no external network calls and never executes
// instructions found in the question or report data.
type LocalAskModel struct{}

// Name returns the model name reported in ask responses.
func (LocalAskModel) Name() string { return AskModelLocal }

func askContainsAny(lower string, terms ...string) bool {
	for _, term := range terms {
		if strings.Contains(lower, term) {
			return true
		}
	}
	return false
}

func detectAskReportType(question string) Type {
	q := strings.ToLower(question)
	switch {
	case askContainsAny(q, "anomal", "duplicate", "unusual key", "异常"):
		return TypeAnomalies
	case askContainsAny(q, "sla", "uptime", "breach", "degraded", "违约", "可用性"):
		return TypeSLA
	case askContainsAny(q, "performance", "throughput", "latency", "ttft", "tok/s", "性能", "延迟"):
		return TypePerformance
	case askContainsAny(q, "cost", "spend", "bill", "baseline", "price", "费用", "花费", "成本"):
		return TypeCost
	case askContainsAny(q, "usage", "token", "用量", "令牌"):
		return TypeUsage
	default:
		return TypeSummary
	}
}

func askUnitSuffix(raw string) string {
	switch strings.ToLower(raw) {
	case "m", "min", "mins", "minute", "minutes":
		return "m"
	case "h", "hr", "hrs", "hour", "hours":
		return "h"
	case "d", "day", "days":
		return "d"
	case "w", "week", "weeks":
		return "w"
	case "分钟":
		return "m"
	case "小时":
		return "h"
	case "天":
		return "d"
	case "周":
		return "w"
	default:
		return ""
	}
}

func detectAskWindow(question string) string {
	patterns := []struct {
		re       *regexp.Regexp
		unitFrom int
	}{
		{askWindowWordsPattern, 2},
		{askWindowCompactPattern, 2},
		{askWindowCJKPattern, 2},
	}
	for _, p := range patterns {
		m := p.re.FindStringSubmatch(question)
		if m == nil {
			continue
		}
		n, err := strconv.Atoi(m[1])
		if err != nil || n <= 0 || n > 9999 {
			continue
		}
		unit := askUnitSuffix(m[p.unitFrom])
		if unit != "" && askWindowWithinLimit(n, unit) {
			return fmt.Sprintf("%d%s", n, unit)
		}
	}
	return ""
}

func askSelectedPaths(typ Type) []string {
	switch typ {
	case TypeSummary:
		return []string{
			"active_leases", "expiring_leases",
			"month_to_date/rental", "month_to_date/usage", "month_to_date/credits",
			"month_to_date/refunds", "month_to_date/net",
			"sla/uptime", "sla/uptime_target", "sla/samples", "sla/breached_leases", "sla/degraded_leases",
			"anomalies",
		}
	case TypeUsage:
		return []string{"tokens/in", "tokens/out", "tokens/cache", "tokens/batches", "tokens/pending_batches"}
	case TypeCost:
		return []string{
			"totals/rental", "totals/usage", "totals/credits", "totals/refunds", "totals/net",
			"baseline/actual_cost", "baseline/official_api_cost", "baseline/difference",
		}
	case TypePerformance:
		return []string{
			"totals/tokens_in", "totals/tokens_out", "totals/tokens_cache",
			"totals/batches", "totals/probe_samples", "totals/probe_errors",
		}
	case TypeSLA:
		return []string{
			"overall/samples", "overall/platform_samples", "overall/client_samples",
			"overall/uptime", "overall/breaches", "overall/degraded_leases",
			"credits/total", "credits/count", "uptime_target",
		}
	case TypeAnomalies:
		return []string{"count"}
	default:
		return nil
	}
}

func formatAskValue(v any) string {
	switch x := v.(type) {
	case money.Amount:
		return x.String()
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	case bool:
		return strconv.FormatBool(x)
	default:
		return fmt.Sprint(x)
	}
}

func askWindowLabels(report Report) (from, to, tz string) {
	from, to, tz = "n/a", "n/a", "n/a"
	wm, ok := report.Data["window"].(map[string]any)
	if !ok {
		return from, to, tz
	}
	if v, ok := wm["from"].(string); ok && v != "" {
		from = v
	}
	if v, ok := wm["to"].(string); ok && v != "" {
		to = v
	}
	if v, ok := wm["timezone"].(string); ok && v != "" {
		tz = v
	}
	return from, to, tz
}

// Answer maps the question to one read-only report tool call and returns a
// declarative answer citing the returned figures.
func (LocalAskModel) Answer(ctx context.Context, question string, call AskReportFunc) (AskDraft, error) {
	typ := detectAskReportType(question)
	from, to := detectAskWindow(question), ""
	if typ == TypeSummary {
		from = ""
	}
	report, err := call(ctx, typ, from, to)
	if err != nil {
		return AskDraft{}, err
	}
	paths := askSelectedPaths(typ)
	figures := make([]AskFigurePath, 0, len(paths))
	parts := make([]string, 0, len(paths))
	for _, path := range paths {
		if strings.TrimSpace(report.SourceRefs[path]) == "" {
			continue
		}
		value, ok := lookupDataPath(report.Data, path)
		if !ok || value == nil {
			continue
		}
		figures = append(figures, AskFigurePath{ReportType: typ, Path: path})
		parts = append(parts, path+"="+formatAskValue(value))
	}
	fromLabel, toLabel, tz := askWindowLabels(report)
	var answer string
	if len(parts) == 0 {
		answer = fmt.Sprintf("Report %s for region %s contains no figures for the selected window.", typ, report.Region)
	} else {
		answer = fmt.Sprintf("Report %s for region %s, window %s to %s (%s): %s.",
			typ, report.Region, fromLabel, toLabel, tz, strings.Join(parts, "; "))
	}
	return AskDraft{Answer: answer, Figures: figures}, nil
}
