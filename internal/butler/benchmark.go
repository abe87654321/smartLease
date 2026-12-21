package butler

// butler benchmark — the v1.2 Tier 4 user-run benchmark CLI (C-6,
// DESIGN §10.3, IMPLEMENTATION.md §6.20):
//
//	butler benchmark run --recipe rc-12 --node-class l40s-48g \
//	    --node-id <node> --ctx-in 32768 --method vllm-bench-serving \
//	    --decode-tok-s 78.5 --ttft-ms 590
//
// A signed + idempotent write (POST /v1/benchmarks/run, hard rule 9): the
// agent submits a measured result for an EXISTING catalog node class +
// recipe + method; the platform validates it against its own catalog and
// records it (B4: the runner records without executing). The target node
// must be a platform node or the agent's own node, region-scoped to the
// agent's wallet — a cross-region or foreign node is the same no-oracle
// 404. The response is the immutable benchmark record (status recorded) or
// an allow-listed rejection reason.
//
// --node-id is REQUIRED beyond the DESIGN §10.3 example sketch: the API
// requires the consent-gate target node (DECISIONS B4-04).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ql/compute-lease/api"
)

// --- Client method ---------------------------------------------------------

// RunBenchmark sends POST /v1/benchmarks/run (the signed C-6 write) with a
// FRESH per-agent idempotency key (hard rule 9).
func (c *Client) RunBenchmark(ctx context.Context, req api.BenchmarkRunRequest) (*api.BenchmarkRunResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	idem, err := c.idemKey(&creds)
	if err != nil {
		return nil, err
	}
	status, respBody, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.RunBenchmark(ctx, &api.RunBenchmarkParams{IdempotencyKey: idem}, req, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: respBody}
	}
	var out api.BenchmarkRunResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, &apiError{Status: status, Body: respBody}
	}
	return &out, nil
}

// --- Command -----------------------------------------------------------------

func (a *App) newBenchmarkCommand(opts *globalOptions) *cobra.Command {
	benchmarkCmd := &cobra.Command{
		Use:   "benchmark",
		Short: "User-run benchmarks (C-6): submit a measured result for the platform to validate and record",
	}

	var recipe, nodeClass, nodeID, method, decodeTokS, ttftMs string
	var ctxIn int
	runCmd := &cobra.Command{
		Use:   "run",
		Short: "Submit a measured benchmark result (signed + idempotent)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			for name, v := range map[string]string{
				"--recipe":       recipe,
				"--node-class":   nodeClass,
				"--node-id":      nodeID,
				"--method":       method,
				"--decode-tok-s": decodeTokS,
				"--ttft-ms":      ttftMs,
			} {
				if strings.TrimSpace(v) == "" {
					return fmt.Errorf("butler: %s is required", name)
				}
			}
			if ctxIn <= 0 {
				return fmt.Errorf("butler: --ctx-in must be a positive integer")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.RunBenchmark(cmd.Context(), api.BenchmarkRunRequest{
				RecipeId:   strings.TrimSpace(recipe),
				NodeClass:  strings.TrimSpace(nodeClass),
				NodeId:     strings.TrimSpace(nodeID),
				Method:     strings.TrimSpace(method),
				CtxIn:      ctxIn,
				DecodeTokS: strings.TrimSpace(decodeTokS),
				TtftMs:     strings.TrimSpace(ttftMs),
			})
			if err != nil {
				return a.fail(err)
			}
			return a.writeBenchmarkRun(format, res)
		},
	}
	runCmd.Flags().StringVar(&recipe, "recipe", "", "the EXISTING catalog recipe id (e.g. rc-12)")
	runCmd.Flags().StringVar(&nodeClass, "node-class", "", "the node class the measurement ran on (catalog class)")
	runCmd.Flags().StringVar(&nodeID, "node-id", "", "the node the benchmark ran on (platform node or your own node — required)")
	runCmd.Flags().StringVar(&method, "method", "", "the measurement method (catalog-valid, e.g. vllm-bench-serving)")
	runCmd.Flags().IntVar(&ctxIn, "ctx-in", 0, "context length (positive, within the recipe's rated context)")
	runCmd.Flags().StringVar(&decodeTokS, "decode-tok-s", "", "measured decode throughput (exact decimal string)")
	runCmd.Flags().StringVar(&ttftMs, "ttft-ms", "", "measured time-to-first-token ms (exact decimal string)")

	benchmarkCmd.AddCommand(runCmd)
	return benchmarkCmd
}

func (a *App) writeBenchmarkRun(format string, r *api.BenchmarkRunResponse) error {
	if format == "md" {
		var b strings.Builder
		b.WriteString("# Benchmark run\n\n")
		fmt.Fprintf(&b, "| Submission | Status | Reject reason |\n|---|---|---|\n")
		reason := "-"
		if r.RejectReason != nil {
			reason = string(*r.RejectReason)
		}
		fmt.Fprintf(&b, "| %s | %s | %s |\n", mdCell(r.SubmissionId), mdCell(string(r.Status)), mdCell(reason))
		if r.Benchmark != nil {
			bm := r.Benchmark
			source := "-"
			if bm.Source != nil {
				source = string(*bm.Source)
			}
			nodeID := "-"
			if bm.NodeId != nil {
				nodeID = *bm.NodeId
			}
			measured := ""
			if !bm.MeasuredAt.IsZero() {
				measured = bm.MeasuredAt.UTC().Format(time.RFC3339)
			}
			b.WriteString("\n| Record | Node | Source | Decode tok/s | TTFT ms | Measured at |\n")
			b.WriteString("|---|---|---|---|---|---|\n")
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				mdCell(bm.BenchmarkId), mdCell(nodeID), mdCell(source),
				strconv.FormatFloat(float64(bm.DecodeTokS), 'f', -1, 32),
				strconv.FormatFloat(float64(bm.TtftMs), 'f', -1, 32), mdCell(measured))
		}
		if string(r.Status) == "rejected" {
			b.WriteString("\nThe runner could not validate the submission (allow-listed reason above); no record was written.\n")
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}
