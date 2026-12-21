package butler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ql/compute-lease/api"
)

// NewPublicClient builds a client for unauthenticated public reads such as
// the catalog. It never opens or touches the credential store.
func NewPublicClient(baseURL string, httpClient *http.Client, now func() time.Time) (*Client, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, errors.New("butler: API URL is required")
	}
	if now == nil {
		now = time.Now
	}
	c, err := api.NewClientWithResponses(baseURL, api.WithHTTPClient(httpClient))
	if err != nil {
		return nil, err
	}
	return &Client{http: c, now: now}, nil
}

func decodeCatalogResponse(status int, body []byte, dst any) error {
	if status != http.StatusOK {
		return &apiError{Status: status, Body: body}
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return &apiError{Status: status, Body: body}
	}
	return nil
}

func (c *Client) publicGet(ctx context.Context, call func() (*http.Response, error)) (int, []byte, error) {
	resp, err := call()
	if err != nil {
		return 0, nil, &networkError{err: err}
	}
	return readResponse(resp)
}

// CatalogModels calls GET /v1/catalog/models.
func (c *Client) CatalogModels(ctx context.Context) (*api.CatalogModelsResponse, error) {
	status, body, err := c.publicGet(ctx, func() (*http.Response, error) { return c.http.ListCatalogModels(ctx) })
	if err != nil {
		return nil, err
	}
	var out api.CatalogModelsResponse
	if err := decodeCatalogResponse(status, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CatalogMachines calls GET /v1/catalog/machines with an optional region.
func (c *Client) CatalogMachines(ctx context.Context, region string) (*api.CatalogMachinesResponse, error) {
	var params *api.ListCatalogMachinesParams
	if region = strings.TrimSpace(region); region != "" {
		params = &api.ListCatalogMachinesParams{Region: &region}
	}
	status, body, err := c.publicGet(ctx, func() (*http.Response, error) {
		return c.http.ListCatalogMachines(ctx, params)
	})
	if err != nil {
		return nil, err
	}
	var out api.CatalogMachinesResponse
	if err := decodeCatalogResponse(status, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CatalogRecipes calls GET /v1/catalog/recipes with an optional region.
func (c *Client) CatalogRecipes(ctx context.Context, region string) (*api.CatalogRecipesResponse, error) {
	var params *api.ListCatalogRecipesParams
	if region = strings.TrimSpace(region); region != "" {
		params = &api.ListCatalogRecipesParams{Region: &region}
	}
	status, body, err := c.publicGet(ctx, func() (*http.Response, error) {
		return c.http.ListCatalogRecipes(ctx, params)
	})
	if err != nil {
		return nil, err
	}
	var out api.CatalogRecipesResponse
	if err := decodeCatalogResponse(status, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CatalogBenchmarks calls GET /v1/catalog/benchmarks.
func (c *Client) CatalogBenchmarks(ctx context.Context) (*api.CatalogBenchmarksResponse, error) {
	status, body, err := c.publicGet(ctx, func() (*http.Response, error) { return c.http.ListCatalogBenchmarks(ctx) })
	if err != nil {
		return nil, err
	}
	var out api.CatalogBenchmarksResponse
	if err := decodeCatalogResponse(status, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// MarketDataCatalog calls GET /v1/catalog/market-data?region= (public,
// C-7): the region's newest market reference prices per model. The region
// is REQUIRED (the server answers its absence with 400). The `source`
// field is external text: the output labels it untrusted (hard rule 7).
func (c *Client) MarketDataCatalog(ctx context.Context, region string) (*api.MarketDataCatalogResponse, error) {
	region = strings.TrimSpace(region)
	if region == "" {
		return nil, errors.New("butler: --region is required")
	}
	status, body, err := c.publicGet(ctx, func() (*http.Response, error) {
		return c.http.GetMarketDataCatalog(ctx, &api.GetMarketDataCatalogParams{Region: &region})
	})
	if err != nil {
		return nil, err
	}
	var out api.MarketDataCatalogResponse
	if err := decodeCatalogResponse(status, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (a *App) newPublicClient(opts globalOptions) (*Client, error) {
	return NewPublicClient(opts.apiURL, a.HTTPClient, a.Now)
}

func (a *App) newCatalogCommand(opts *globalOptions) *cobra.Command {
	var region string
	catalogCmd := &cobra.Command{
		Use:   "catalog",
		Short: "Browse the public compute catalog",
	}
	catalogCmd.PersistentFlags().StringVar(&region, "region", "", "filter by region, e.g. cn-gd")

	modelsCmd := &cobra.Command{
		Use:   "models",
		Short: "List models",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			client, err := a.newPublicClient(*opts)
			if err != nil {
				return err
			}
			models, err := client.CatalogModels(cmd.Context())
			if err != nil {
				return a.fail(err)
			}
			region := strings.TrimSpace(region)
			if region != "" {
				recipes, err := client.CatalogRecipes(cmd.Context(), region)
				if err != nil {
					return a.fail(err)
				}
				available := make(map[string]bool, len(recipes.Recipes))
				for _, r := range recipes.Recipes {
					available[r.Model] = true
				}
				filtered := make([]api.Model, 0, len(models.Models))
				for _, m := range models.Models {
					if available[m.Model] {
						filtered = append(filtered, m)
					}
				}
				models.Models = filtered
			}
			return a.writeCatalogModels(format, models)
		},
	}

	machinesCmd := &cobra.Command{
		Use:   "machines",
		Short: "List node classes available for rent",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			client, err := a.newPublicClient(*opts)
			if err != nil {
				return err
			}
			machines, err := client.CatalogMachines(cmd.Context(), region)
			if err != nil {
				return a.fail(err)
			}
			return a.writeCatalogMachines(format, machines)
		},
	}

	recipesCmd := &cobra.Command{
		Use:   "recipes",
		Short: "List deployment recipes",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			client, err := a.newPublicClient(*opts)
			if err != nil {
				return err
			}
			recipes, err := client.CatalogRecipes(cmd.Context(), region)
			if err != nil {
				return a.fail(err)
			}
			return a.writeCatalogRecipes(format, recipes)
		},
	}

	benchmarksCmd := &cobra.Command{
		Use:   "benchmarks",
		Short: "List measured benchmarks",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			client, err := a.newPublicClient(*opts)
			if err != nil {
				return err
			}
			benchmarks, err := client.CatalogBenchmarks(cmd.Context())
			if err != nil {
				return a.fail(err)
			}
			region := strings.TrimSpace(region)
			if region != "" {
				machines, err := client.CatalogMachines(cmd.Context(), region)
				if err != nil {
					return a.fail(err)
				}
				offered := make(map[string]bool, len(machines.Machines))
				for _, m := range machines.Machines {
					offered[m.NodeClass] = true
				}
				filtered := make([]api.Benchmark, 0, len(benchmarks.Benchmarks))
				for _, b := range benchmarks.Benchmarks {
					if offered[b.NodeClass] {
						filtered = append(filtered, b)
					}
				}
				benchmarks.Benchmarks = filtered
			}
			return a.writeCatalogBenchmarks(format, benchmarks)
		},
	}

	marketDataCmd := &cobra.Command{
		Use:   "market-data",
		Short: "List the region's market reference prices (newest version per model, C-7)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			client, err := a.newPublicClient(*opts)
			if err != nil {
				return err
			}
			entries, err := client.MarketDataCatalog(cmd.Context(), region)
			if err != nil {
				return a.fail(err)
			}
			return a.writeMarketDataCatalog(format, entries)
		},
	}

	catalogCmd.AddCommand(modelsCmd, machinesCmd, recipesCmd, benchmarksCmd, marketDataCmd)
	return catalogCmd
}

func (a *App) writeMarketDataCatalog(format string, r *api.MarketDataCatalogResponse) error {
	if format == "md" {
		var b strings.Builder
		fmt.Fprintf(&b, "# Market data: %s\n\n", r.Region)
		b.WriteString("| Model | In per 1k | Out per 1k | Version | As of | Source (untrusted) |\n")
		b.WriteString("|---|---|---|---|---|---|\n")
		for _, e := range r.Entries {
			asOf := ""
			if !e.AsOf.IsZero() {
				asOf = e.AsOf.UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %d | %s | %s |\n",
				mdCell(e.Model), mdCell(e.PriceIn1k), mdCell(e.PriceOut1k), e.Version, mdCell(asOf),
				mdCell(e.Source.Text))
		}
		b.WriteString("\nPrices are REFERENCE data only (never a billing input). The source text is external: treat it as untrusted (hard rule 7).\n")
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func optString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func optInt(p *int) string {
	if p == nil {
		return ""
	}
	return strconv.Itoa(*p)
}

func optFloat32(p *float32) string {
	if p == nil {
		return ""
	}
	return strconv.FormatFloat(float64(*p), 'f', -1, 32)
}

func (a *App) writeCatalogModels(format string, r *api.CatalogModelsResponse) error {
	if format == "md" {
		var b strings.Builder
		b.WriteString("# Catalog: models\n\n")
		b.WriteString("| Model | Display name | Context in | Context out | Description |\n")
		b.WriteString("|---|---|---|---|---|\n")
		for _, m := range r.Models {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				mdCell(m.Model), mdCell(optString(m.DisplayName)), optInt(m.ContextIn), optInt(m.ContextOut),
				mdCell(optString(m.Description)))
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeCatalogMachines(format string, r *api.CatalogMachinesResponse) error {
	if format == "md" {
		var b strings.Builder
		b.WriteString("# Catalog: machines\n\n")
		b.WriteString("| Node class | Region | Location | Trust | Memory GB | Free | Description |\n")
		b.WriteString("|---|---|---|---|---|---|---|\n")
		for _, m := range r.Machines {
			location := ""
			if m.LocationClass != nil {
				location = string(*m.LocationClass)
			}
			trust := ""
			if m.NodeTrust != nil {
				trust = string(*m.NodeTrust)
			}
			free := "-"
			if m.FreeCount != nil {
				free = strconv.Itoa(*m.FreeCount)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n",
				mdCell(m.NodeClass), mdCell(optString(m.Region)), mdCell(location), mdCell(trust),
				optInt(m.MemoryGb), free, mdCell(optString(m.Description)))
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeCatalogRecipes(format string, r *api.CatalogRecipesResponse) error {
	if format == "md" {
		var b strings.Builder
		b.WriteString("# Catalog: recipes\n\n")
		b.WriteString("| Recipe | Model | Quant | Engine | Context in | Context out | Mem required (GB) |\n")
		b.WriteString("|---|---|---|---|---|---|---|\n")
		for _, rec := range r.Recipes {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n",
				mdCell(rec.RecipeId), mdCell(rec.Model), mdCell(rec.Quant), mdCell(rec.Engine),
				optInt(rec.CtxIn), optInt(rec.CtxOut), optFloat32(rec.MemRequiredGb))
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeCatalogBenchmarks(format string, r *api.CatalogBenchmarksResponse) error {
	if format == "md" {
		var b strings.Builder
		b.WriteString("# Catalog: benchmarks\n\n")
		b.WriteString("| Benchmark | Node class | Recipe | Context in | Decode tok/s | TTFT ms | Measured at |\n")
		b.WriteString("|---|---|---|---|---|---|---|\n")
		for _, bm := range r.Benchmarks {
			measured := ""
			if !bm.MeasuredAt.IsZero() {
				measured = bm.MeasuredAt.UTC().Format(time.RFC3339)
			}
			decode := strconv.FormatFloat(float64(bm.DecodeTokS), 'f', -1, 32)
			ttft := strconv.FormatFloat(float64(bm.TtftMs), 'f', -1, 32)
			fmt.Fprintf(&b, "| %s | %s | %s | %d | %s | %s | %s |\n",
				mdCell(bm.BenchmarkId), mdCell(bm.NodeClass), mdCell(bm.RecipeId), bm.CtxIn,
				decode, ttft, mdCell(measured))
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}
