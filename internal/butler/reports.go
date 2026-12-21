package butler

import (
	"context"
	"io"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/reports"
)

// GetReport calls GET /v1/reports/{type} and returns the raw response body in
// the requested format (json or md), preserving exact server-rendered content.
func (c *Client) GetReport(ctx context.Context, typ reports.Type, from, to, format string) ([]byte, error) {
	if _, err := reports.ParseType(string(typ)); err != nil {
		return nil, err
	}
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	from = strings.TrimSpace(from)
	to = strings.TrimSpace(to)
	format = strings.ToLower(strings.TrimSpace(format))
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.doReportRequest(ctx, typ, from, to, format, "", "", ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	return body, nil
}

// GetReportComparison calls GET /v1/reports/comparison?region=&model=
// (B4-03): the wallet's cost_per_1k_tokens and effective per-1k price for one
// model against the official-API baseline and the region's alternative
// offerings. region may be empty (the wallet's region is used); model is
// required.
func (c *Client) GetReportComparison(ctx context.Context, region, model, format string) ([]byte, error) {
	model = strings.TrimSpace(model)
	if model == "" {
		return nil, &apiError{Status: http.StatusBadRequest, Body: []byte(`{"code":"INVALID_INPUT","detail":"model is required for the comparison report"}`)}
	}
	region = strings.TrimSpace(region)
	format = strings.ToLower(strings.TrimSpace(format))
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.doReportRequest(ctx, reports.TypeComparison, "", "", format, region, model, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	return body, nil
}

func (c *Client) doReportRequest(ctx context.Context, typ reports.Type, from, to, format, region, model string, ed api.RequestEditorFn) (*http.Response, error) {
	switch typ {
	case reports.TypeSummary:
		params := &api.GetReportSummaryParams{}
		if format == "md" {
			f := api.GetReportSummaryParamsFormatMd
			params.Format = &f
		}
		return c.http.GetReportSummary(ctx, params, ed)
	case reports.TypeUsage:
		params := &api.GetReportUsageParams{From: reportFromQuery(from), To: reportToQuery(to)}
		if format == "md" {
			f := api.GetReportUsageParamsFormatMd
			params.Format = &f
		}
		return c.http.GetReportUsage(ctx, params, ed)
	case reports.TypeCost:
		params := &api.GetReportCostParams{From: reportFromQuery(from), To: reportToQuery(to)}
		if format == "md" {
			f := api.GetReportCostParamsFormatMd
			params.Format = &f
		}
		return c.http.GetReportCost(ctx, params, ed)
	case reports.TypePerformance:
		params := &api.GetReportPerformanceParams{From: reportFromQuery(from), To: reportToQuery(to)}
		if format == "md" {
			f := api.GetReportPerformanceParamsFormatMd
			params.Format = &f
		}
		return c.http.GetReportPerformance(ctx, params, ed)
	case reports.TypeSLA:
		params := &api.GetReportSLAParams{From: reportFromQuery(from), To: reportToQuery(to)}
		if format == "md" {
			f := api.GetReportSLAParamsFormatMd
			params.Format = &f
		}
		return c.http.GetReportSLA(ctx, params, ed)
	case reports.TypeAnomalies:
		params := &api.GetReportAnomaliesParams{From: reportFromQuery(from), To: reportToQuery(to)}
		if format == "md" {
			f := api.GetReportAnomaliesParamsFormatMd
			params.Format = &f
		}
		return c.http.GetReportAnomalies(ctx, params, ed)
	case reports.TypeComparison:
		params := &api.GetReportComparisonParams{Model: api.ModelQuery(model)}
		if region != "" {
			v := api.RegionQuery(region)
			params.Region = &v
		}
		if format == "md" {
			f := api.GetReportComparisonParamsFormatMd
			params.Format = &f
		}
		return c.http.GetReportComparison(ctx, params, ed)
	default:
		return nil, reports.ErrUnsupportedType
	}
}

func reportFromQuery(s string) *api.FromQuery {
	if s == "" {
		return nil
	}
	v := api.FromQuery(s)
	return &v
}

func reportToQuery(s string) *api.ToQuery {
	if s == "" {
		return nil
	}
	v := api.ToQuery(s)
	return &v
}

func (a *App) newReportsCommand(opts *globalOptions) *cobra.Command {
	reportsCmd := &cobra.Command{
		Use:   "reports",
		Short: "Wallet reports (summary, usage, cost, performance, sla, anomalies, comparison)",
	}
	for _, spec := range []struct {
		typ      reports.Type
		short    string
		windowed bool
	}{
		{reports.TypeSummary, "Summary report", false},
		{reports.TypeUsage, "Token usage report with time-of-use split", true},
		{reports.TypeCost, "Cost report with official API baseline comparison", true},
		{reports.TypePerformance, "Latency, throughput and errors by lease and model", true},
		{reports.TypeSLA, "Uptime, probe latency, breaches and credits", true},
		{reports.TypeAnomalies, "Duplicate charges, failed approvals, performance drops and key usage", true},
	} {
		typ := spec.typ
		var from, to string
		cmd := &cobra.Command{
			Use:   string(typ),
			Short: spec.short,
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				format, err := opts.resolvedFormat()
				if err != nil {
					return err
				}
				client, err := a.newClient(*opts)
				if err != nil {
					return err
				}
				body, err := client.GetReport(cmd.Context(), typ, from, to, format)
				if err != nil {
					return a.fail(err)
				}
				return writeRawOutput(a.Stdout, body)
			},
		}
		if spec.windowed {
			cmd.Flags().StringVar(&from, "from", "", "window start (RFC 3339 or relative duration, e.g. 24h, 7d)")
			cmd.Flags().StringVar(&to, "to", "", "window end (RFC 3339 timestamp, default now)")
		}
		reportsCmd.AddCommand(cmd)
	}
	// B4-03: the comparison report is model-scoped (no window params — the
	// window is always the current local month).
	{
		var region, model string
		cmd := &cobra.Command{
			Use:   string(reports.TypeComparison),
			Short: "Cost comparison and recommendation report for one model (current month vs. official-API baseline + regional offerings)",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				format, err := opts.resolvedFormat()
				if err != nil {
					return err
				}
				client, err := a.newClient(*opts)
				if err != nil {
					return err
				}
				body, err := client.GetReportComparison(cmd.Context(), region, model, format)
				if err != nil {
					return a.fail(err)
				}
				return writeRawOutput(a.Stdout, body)
			},
		}
		cmd.Flags().StringVar(&region, "region", "", "region to compare in (default: the wallet's region)")
		cmd.Flags().StringVar(&model, "model", "", "model to compare (required)")
		_ = cmd.MarkFlagRequired("model")
		reportsCmd.AddCommand(cmd)
	}
	return reportsCmd
}

func writeRawOutput(w io.Writer, body []byte) error {
	if _, err := w.Write(body); err != nil {
		return err
	}
	if len(body) == 0 || body[len(body)-1] != '\n' {
		_, err := io.WriteString(w, "\n")
		return err
	}
	return nil
}
