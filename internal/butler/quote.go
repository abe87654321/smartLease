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
	"github.com/ql/compute-lease/internal/money"
)

// QuoteLease calls POST /v1/quotes/lease with a signed agent request.
func (c *Client) QuoteLease(ctx context.Context, req api.QuoteLeaseRequest) (*api.LeaseQuote, error) {
	creds, err := c.loadCredentials()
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
	creds, err := c.loadCredentials()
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
		leaseRegion, leaseNodeClass, leaseRecipe, leaseModel, leaseBudgetDay string
		leasePeriod, leaseCtxIn, leaseCtxOut                                 int
	)
	leaseCmd := &cobra.Command{
		Use:   "lease",
		Short: "Quote a lease for a node class and recipe (or resolve by --model)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			region := strings.TrimSpace(leaseRegion)
			nodeClass := strings.TrimSpace(leaseNodeClass)
			recipe := strings.TrimSpace(leaseRecipe)
			model := strings.TrimSpace(leaseModel)
			budgetRaw := strings.TrimSpace(leaseBudgetDay)
			if region == "" {
				return errors.New("--region is required")
			}
			if leasePeriod < 1 {
				return errors.New("--period-days must be at least 1")
			}
			if nodeClass == "" && model == "" {
				return errors.New("--node-class or --model is required")
			}
			if recipe == "" && model == "" {
				return errors.New("--recipe or --model is required")
			}
			periodDays := leasePeriod // day-based lease (B3-05 short slots are API-only)
			baseReq := api.QuoteLeaseRequest{Region: region, NodeClass: nodeClass, RecipeId: recipe, PeriodDays: &periodDays}
			if cmd.Flags().Changed("ctx-in") {
				if leaseCtxIn < 1 {
					return errors.New("--ctx-in must be at least 1")
				}
				v := leaseCtxIn
				baseReq.CtxIn = &v
			}
			if cmd.Flags().Changed("ctx-out") {
				if leaseCtxOut < 1 {
					return errors.New("--ctx-out must be at least 1")
				}
				v := leaseCtxOut
				baseReq.CtxOut = &v
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			if model != "" && recipe == "" {
				pub, perr := a.newPublicClient(*opts)
				if perr != nil {
					return perr
				}
				recipes, rerr := pub.CatalogRecipes(cmd.Context(), region)
				if rerr != nil {
					return a.fail(rerr)
				}
				for _, r := range recipes.Recipes {
					if r.Model == model {
						recipe = r.RecipeId
						break
					}
				}
				if recipe == "" {
					return fmt.Errorf("no recipe for model %q in region %s", model, region)
				}
				baseReq.RecipeId = recipe
			}
			candidates := []string{nodeClass}
			if nodeClass == "" {
				pub, perr := a.newPublicClient(*opts)
				if perr != nil {
					return perr
				}
				machines, merr := pub.CatalogMachines(cmd.Context(), region)
				if merr != nil {
					return a.fail(merr)
				}
				candidates = candidates[:0]
				for _, m := range machines.Machines {
					candidates = append(candidates, m.NodeClass)
				}
				if len(candidates) == 0 {
					return fmt.Errorf("no node classes offered in region %s", region)
				}
			}
			var chosen *api.LeaseQuote
			var lastErr error
			fitOverBudget := false
			for _, candidate := range candidates {
				req := baseReq
				req.NodeClass = candidate
				quote, qerr := client.QuoteLease(cmd.Context(), req)
				if qerr != nil {
					var apiErr *apiError
					if errors.As(qerr, &apiErr) && apiErr.Status == http.StatusUnprocessableEntity {
						lastErr = qerr
						continue
					}
					return a.fail(qerr)
				}
				ok, berr := quoteWithinBudget(quote, budgetRaw)
				if berr != nil {
					return berr
				}
				if !ok {
					fitOverBudget = true
					continue
				}
				chosen = quote
				break
			}
			if chosen == nil {
				if fitOverBudget {
					return fmt.Errorf("no fitting node class in region %s is within --budget-day %s", region, budgetRaw)
				}
				if lastErr != nil {
					return a.fail(lastErr)
				}
				return fmt.Errorf("no fitting node class in region %s", region)
			}
			return a.writeLeaseQuote(format, chosen)
		},
	}
	leaseCmd.Flags().StringVar(&leaseRegion, "region", "", "region, e.g. cn-gd")
	leaseCmd.Flags().StringVar(&leaseNodeClass, "node-class", "", "node class, e.g. dgx-spark-128g (optional with --model)")
	leaseCmd.Flags().StringVar(&leaseRecipe, "recipe", "", "recipe id, e.g. rc-12 (optional with --model)")
	leaseCmd.Flags().StringVar(&leaseModel, "model", "", "model name; resolves a recipe and fitting node class")
	leaseCmd.Flags().StringVar(&leaseBudgetDay, "budget-day", "", "maximum list rate per day, e.g. 69")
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

func quoteWithinBudget(q *api.LeaseQuote, budgetRaw string) (bool, error) {
	if q == nil || strings.TrimSpace(budgetRaw) == "" {
		return true, nil
	}
	budget, err := money.Parse(strings.TrimSpace(budgetRaw), q.Currency)
	if err != nil || budget.IsNegative() {
		return false, fmt.Errorf("--budget-day must be a valid %s amount", q.Currency)
	}
	rate, err := money.Parse(q.ListRatePerDay.Amount, q.Currency)
	if err != nil {
		return false, fmt.Errorf("invalid quoted list rate")
	}
	cmp, err := rate.Cmp(budget)
	if err != nil {
		return false, fmt.Errorf("compare budget: %w", err)
	}
	return cmp <= 0, nil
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
