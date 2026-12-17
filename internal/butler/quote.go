package butler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ql/compute-lease/api"
)

// QuoteLease calls POST /v1/quotes/lease with a signed agent request.
func (c *Client) QuoteLease(ctx context.Context, req api.QuoteLeaseRequest) (*api.LeaseQuote, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		payload, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		return c.http.QuoteLeaseWithBody(ctx, "application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.LeaseQuote
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// QuoteDeploy calls POST /v1/quotes/deploy with a signed agent request.
func (c *Client) QuoteDeploy(ctx context.Context, req api.QuoteDeployRequest) (*api.DeployQuote, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		payload, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		return c.http.QuoteDeployWithBody(ctx, "application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.DeployQuote
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

func (a *App) newQuoteCommand(opts *globalOptions) *cobra.Command {
	quoteCmd := &cobra.Command{
		Use:   "quote",
		Short: "Price a lease or deployment",
	}

	var (
		leaseRegion, leaseNodeClass, leaseRecipe string
		leasePeriod, leaseCtxIn, leaseCtxOut     int
	)
	leaseCmd := &cobra.Command{
		Use:   "lease",
		Short: "Quote a lease for a node class and recipe",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			region := strings.TrimSpace(leaseRegion)
			nodeClass := strings.TrimSpace(leaseNodeClass)
			recipe := strings.TrimSpace(leaseRecipe)
			if region == "" {
				return errors.New("--region is required")
			}
			if nodeClass == "" {
				return errors.New("--node-class is required")
			}
			if recipe == "" {
				return errors.New("--recipe is required")
			}
			if leasePeriod < 1 {
				return errors.New("--period-days must be at least 1")
			}
			req := api.QuoteLeaseRequest{
				Region:     region,
				NodeClass:  nodeClass,
				RecipeId:   recipe,
				PeriodDays: leasePeriod,
			}
			if cmd.Flags().Changed("ctx-in") {
				if leaseCtxIn < 1 {
					return errors.New("--ctx-in must be at least 1")
				}
				v := leaseCtxIn
				req.CtxIn = &v
			}
			if cmd.Flags().Changed("ctx-out") {
				if leaseCtxOut < 1 {
					return errors.New("--ctx-out must be at least 1")
				}
				v := leaseCtxOut
				req.CtxOut = &v
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			quote, err := client.QuoteLease(cmd.Context(), req)
			if err != nil {
				return a.fail(err)
			}
			return a.writeLeaseQuote(format, quote)
		},
	}
	leaseCmd.Flags().StringVar(&leaseRegion, "region", "", "region, e.g. cn-gd")
	leaseCmd.Flags().StringVar(&leaseNodeClass, "node-class", "", "node class, e.g. dgx-spark-128g")
	leaseCmd.Flags().StringVar(&leaseRecipe, "recipe", "", "recipe id, e.g. rc-12")
	leaseCmd.Flags().IntVar(&leasePeriod, "period-days", 1, "lease period in days")
	leaseCmd.Flags().IntVar(&leaseCtxIn, "ctx-in", 0, "input context tokens (default: recipe maximum)")
	leaseCmd.Flags().IntVar(&leaseCtxOut, "ctx-out", 0, "output context tokens (default: recipe maximum)")

	var (
		deployRegion, deployModel, deployNodeClass, deployRecipe string
		deployPeriod, deployCtxIn, deployCtxOut                  int
	)
	deployCmd := &cobra.Command{
		Use:   "deploy",
		Short: "Quote a deployment for a model in a region",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			region := strings.TrimSpace(deployRegion)
			model := strings.TrimSpace(deployModel)
			if region == "" {
				return errors.New("--region is required")
			}
			if model == "" {
				return errors.New("--model is required")
			}
			if deployPeriod < 1 {
				return errors.New("--period-days must be at least 1")
			}
			req := api.QuoteDeployRequest{
				Region:     region,
				Model:      model,
				PeriodDays: deployPeriod,
			}
			if nodeClass := strings.TrimSpace(deployNodeClass); nodeClass != "" {
				req.NodeClass = &nodeClass
			}
			if recipe := strings.TrimSpace(deployRecipe); recipe != "" {
				req.RecipeId = &recipe
			}
			if cmd.Flags().Changed("ctx-in") {
				if deployCtxIn < 1 {
					return errors.New("--ctx-in must be at least 1")
				}
				v := deployCtxIn
				req.CtxIn = &v
			}
			if cmd.Flags().Changed("ctx-out") {
				if deployCtxOut < 1 {
					return errors.New("--ctx-out must be at least 1")
				}
				v := deployCtxOut
				req.CtxOut = &v
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			quote, err := client.QuoteDeploy(cmd.Context(), req)
			if err != nil {
				return a.fail(err)
			}
			return a.writeDeployQuote(format, quote)
		},
	}
	deployCmd.Flags().StringVar(&deployRegion, "region", "", "region, e.g. cn-gd")
	deployCmd.Flags().StringVar(&deployModel, "model", "", "model name, e.g. DeepSeek-V4.1-Flash")
	deployCmd.Flags().StringVar(&deployNodeClass, "node-class", "", "node class constraint (optional)")
	deployCmd.Flags().StringVar(&deployRecipe, "recipe", "", "recipe id constraint (optional)")
	deployCmd.Flags().IntVar(&deployPeriod, "period-days", 1, "lease period in days")
	deployCmd.Flags().IntVar(&deployCtxIn, "ctx-in", 0, "input context tokens (default: recipe maximum)")
	deployCmd.Flags().IntVar(&deployCtxOut, "ctx-out", 0, "output context tokens (default: recipe maximum)")

	quoteCmd.AddCommand(leaseCmd, deployCmd)
	return quoteCmd
}

func quoteMoney(m api.Money) string {
	return m.Amount + " " + m.Currency
}

func quoteFitLine(f api.QuoteFit) string {
	req := optFloat32(f.RequiredMemoryGb)
	avail := optFloat32(f.AvailableMemoryGb)
	if !f.Fits {
		if rem := optString(f.Remediation); rem != "" {
			return fmt.Sprintf("no (required %s GB, available %s GB; %s)", req, avail, rem)
		}
		return fmt.Sprintf("no (required %s GB, available %s GB)", req, avail)
	}
	return fmt.Sprintf("yes (required %s GB, available %s GB)", req, avail)
}

func quoteBenchmarkLine(b api.QuoteBenchmark) string {
	decode := optFloat32(&b.DecodeTokS)
	ttft := optFloat32(&b.TtftMs)
	return fmt.Sprintf("%s (decode %s tok/s, TTFT %s ms)", mdCell(b.BenchmarkId), decode, ttft)
}

func quoteRef(p *string) string {
	if v := optString(p); v != "" {
		return mdCell(v)
	}
	return "-"
}

func (a *App) writeLeaseQuote(format string, q *api.LeaseQuote) error {
	if format == "md" {
		generated := "-"
		if q.GeneratedAt != nil {
			generated = q.GeneratedAt.UTC().Format(time.RFC3339)
		}
		_, err := fmt.Fprintf(a.Stdout,
			"# Lease quote\n\n"+
				"- Region: %s (%s)\n"+
				"- Node class: %s\n"+
				"- Recipe: %s\n"+
				"- Period days: %d\n"+
				"- List rate per day: %s\n"+
				"- Prepay hold: %s\n"+
				"- TOU schedule: %s\n"+
				"- Usage price: %s\n"+
				"- Fit: %s\n"+
				"- Benchmark: %s\n"+
				"- Generated at: %s\n",
			mdCell(q.Region), mdCell(q.Currency), mdCell(q.NodeClass), mdCell(q.RecipeId), q.PeriodDays,
			quoteMoney(q.ListRatePerDay), quoteMoney(q.PrepayHold),
			quoteRef(q.TouScheduleRef), quoteRef(q.UsagePriceRef),
			quoteFitLine(q.Fit), quoteBenchmarkLine(q.Benchmark), generated)
		return err
	}
	return writeJSONLine(a.Stdout, q)
}

func (a *App) writeDeployQuote(format string, q *api.DeployQuote) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout,
			"# Deploy quote\n\n"+
				"- Region: %s (%s)\n"+
				"- Model: %s\n"+
				"- Node class: %s\n"+
				"- Recipe: %s\n"+
				"- Period days: %d\n"+
				"- Estimated cost per day: %s\n"+
				"- Prepay hold: %s\n"+
				"- TOU schedule: %s\n"+
				"- Fit: %s\n"+
				"- Benchmark: %s\n",
			mdCell(q.Region), mdCell(q.Currency), mdCell(q.Model), quoteRef(q.NodeClass), mdCell(q.RecipeId),
			q.PeriodDays, quoteMoney(q.EstimatedCostPerDay), quoteMoney(q.PrepayHold),
			quoteRef(q.TouScheduleRef), quoteFitLine(q.Fit), quoteBenchmarkLine(q.Benchmark))
		return err
	}
	return writeJSONLine(a.Stdout, q)
}
