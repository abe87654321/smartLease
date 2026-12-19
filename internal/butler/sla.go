package butler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/shopspring/decimal"
	"github.com/spf13/cobra"

	"github.com/ql/compute-lease/api"
)

// RecordSLAProbe records one client-side probe via POST /v1/sla/probes with a
// fresh per-agent idempotency key.
func (c *Client) RecordSLAProbe(ctx context.Context, req api.SlaProbeRequest) (*api.SlaProbeResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	idem, err := newIdempotencyKey(creds)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.CreateSlaProbeWithBody(ctx,
			&api.CreateSlaProbeParams{IdempotencyKey: api.IdempotencyKey(idem)},
			"application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.SlaProbeResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

func (a *App) newSLACommand(opts *globalOptions) *cobra.Command {
	slaCmd := &cobra.Command{
		Use:   "sla",
		Short: "SLA client probe",
	}
	var leaseID, rawURL, timeoutRaw string
	probeCmd := &cobra.Command{
		Use:   "probe",
		Short: "Run a client-side latency/uptime probe and report it to the API",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			timeout := 5 * time.Second
			if strings.TrimSpace(timeoutRaw) != "" {
				d, err := time.ParseDuration(strings.TrimSpace(timeoutRaw))
				if err != nil || d <= 0 {
					return errors.New("--timeout must be a positive duration")
				}
				timeout = d
			}
			var overrideURL *url.URL
			if strings.TrimSpace(rawURL) != "" {
				u, err := url.Parse(strings.TrimSpace(rawURL))
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					return errors.New("--url must be an absolute http(s) URL")
				}
				overrideURL = u
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			resolvedLease := strings.TrimSpace(leaseID)
			if resolvedLease == "" {
				list, err := client.ListLeases(ctx)
				if err != nil {
					return a.fail(err)
				}
				var active []string
				for _, l := range list.Leases {
					if l.State == "active" || l.State == "expiring" {
						active = append(active, l.LeaseId)
					}
				}
				if len(active) != 1 {
					return errors.New("--lease is required when there is not exactly one active lease")
				}
				resolvedLease = active[0]
			}
			target := overrideURL
			if target == nil {
				endpoint, err := client.GetEndpoint(ctx, resolvedLease)
				if err != nil {
					return a.fail(err)
				}
				u, err := url.Parse(strings.TrimSpace(endpoint.Url))
				if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					return errors.New("lease endpoint URL is unavailable")
				}
				target = u
			}
			up, rtt := probeClientEndpoint(ctx, target, timeout)
			at := a.Now().UTC()
			req := api.SlaProbeRequest{LeaseId: resolvedLease, At: &at, Up: up}
			if rtt != nil {
				v := rtt.String()
				req.RttMs = &v
			}
			resp, err := client.RecordSLAProbe(ctx, req)
			if err != nil {
				return a.fail(err)
			}
			return a.writeSLAProbe(format, resp)
		},
	}
	probeCmd.Flags().StringVar(&leaseID, "lease", "", "lease id to probe (optional when exactly one lease is active)")
	probeCmd.Flags().StringVar(&rawURL, "url", "", "override probe URL (defaults to the lease endpoint URL)")
	probeCmd.Flags().StringVar(&timeoutRaw, "timeout", "5s", "probe timeout duration")
	slaCmd.AddCommand(probeCmd)
	return slaCmd
}

// probeClientEndpoint performs the client-side probe. Any HTTP response below
// 500 counts as reachable; redirects are not followed. RTT is measured in
// milliseconds as an exact decimal (empty when down).
func probeClientEndpoint(ctx context.Context, target *url.URL, timeout time.Duration) (bool, *decimal.Decimal) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	u := *target
	u.Path = strings.TrimRight(u.Path, "/") + "/health"
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false, nil
	}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		return false, nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 500 {
		return false, nil
	}
	rtt := decimal.NewFromInt(elapsed.Nanoseconds()).DivRound(decimal.NewFromInt(1_000_000), 3)
	return true, &rtt
}

func (a *App) writeSLAProbe(format string, resp *api.SlaProbeResponse) error {
	if format == "md" {
		rtt := "n/a"
		if resp.RttMs != nil {
			rtt = *resp.RttMs
		}
		_, err := fmt.Fprintf(a.Stdout,
			"# SLA probe\n\n- Lease: %s\n- At: %s\n- Source: %s\n- Up: %t\n- RTT ms: %s\n- Inserted: %t\n- SLA status: %s\n",
			mdCell(resp.LeaseId), resp.At.UTC().Format(time.RFC3339), mdCell(resp.Source),
			resp.Up, mdCell(rtt), resp.Inserted, mdCell(resp.SlaStatus))
		return err
	}
	return writeJSONLine(a.Stdout, resp)
}
