package butler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"
	"github.com/spf13/cobra"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/money"
)

// GetPolicy calls GET /v1/policy.
func (c *Client) GetPolicy(ctx context.Context) (*api.PolicyResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetPolicy(ctx, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.PolicyResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// ProposePolicy calls POST /v1/policy/proposals.
func (c *Client) ProposePolicy(ctx context.Context, req api.PolicyProposalRequest) (*api.PolicyProposalResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	idem, err := newIdempotencyKey(creds)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		payload, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		return c.http.ProposePolicyWithBody(ctx, &api.ProposePolicyParams{IdempotencyKey: api.IdempotencyKey(idem)}, "application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.PolicyProposalResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

func (a *App) newPolicyCommand(opts *globalOptions) *cobra.Command {
	policyCmd := &cobra.Command{Use: "policy", Short: "Show the policy and propose changes"}

	showCmd := &cobra.Command{
		Use:   "show",
		Short: "Show the current policy version",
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
			res, err := client.GetPolicy(cmd.Context())
			if err != nil {
				return a.fail(err)
			}
			return a.writePolicyResponse(format, res)
		},
	}

	var (
		fromFile                     string
		spendPerLease, spendPerMonth string
		usagePerDay                  string
		maxConcurrent                int
		renewMode                    string
		renewPeriodDays              int
		maxCostPerRenewal            string
		ifLastCostLe, ifSLAGe        string
		stopAfter                    string
	)
	proposeCmd := &cobra.Command{
		Use:   "propose",
		Short: "Propose a policy change (requires human approval on the phone)",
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
			var req api.PolicyProposalRequest
			if strings.TrimSpace(fromFile) != "" {
				raw, rerr := os.ReadFile(strings.TrimSpace(fromFile))
				if rerr != nil {
					return fmt.Errorf("read --from-file: %w", rerr)
				}
				if uerr := json.Unmarshal(raw, &req); uerr != nil {
					return fmt.Errorf("parse --from-file JSON: %w", uerr)
				}
			} else {
				pol, perr := client.GetPolicy(cmd.Context())
				if perr != nil {
					return a.fail(perr)
				}
				currency := pol.Policy.Currency
				takeMoney := func(flag, raw string, required bool) (api.Money, error) {
					raw = strings.TrimSpace(raw)
					if raw == "" {
						if required {
							return api.Money{}, fmt.Errorf("--%s is required", flag)
						}
						return api.Money{}, nil
					}
					amt, perr := money.Parse(raw, currency)
					if perr != nil {
						return api.Money{}, fmt.Errorf("--%s must be a valid %s amount", flag, currency)
					}
					return api.Money{Amount: amt.ValueString(), Currency: currency}, nil
				}
				leaseMax, err := takeMoney("spend-per-lease-max", spendPerLease, true)
				if err != nil {
					return err
				}
				monthMax, err := takeMoney("spend-per-month-max", spendPerMonth, true)
				if err != nil {
					return err
				}
				usageMax, err := takeMoney("usage-per-lease-per-day-max", usagePerDay, true)
				if err != nil {
					return err
				}
				renewMax, err := takeMoney("max-cost-per-renewal", maxCostPerRenewal, true)
				if err != nil {
					return err
				}
				mode := strings.TrimSpace(renewMode)
				if mode != "off" && mode != "ask" && mode != "auto" {
					return errors.New("--renew-mode must be off, ask or auto")
				}
				if renewPeriodDays < 1 {
					return errors.New("--renew-period-days must be at least 1")
				}
				if !cmd.Flags().Changed("max-concurrent-leases") || maxConcurrent < 0 {
					return errors.New("--max-concurrent-leases is required and must not be negative")
				}
				req.Caps = api.Caps{
					SpendPerLeaseMax:       leaseMax,
					SpendPerMonthMax:       monthMax,
					UsagePerLeasePerDayMax: usageMax,
					MaxConcurrentLeases:    maxConcurrent,
				}
				renewal := api.PolicyRenewal{
					Mode:              api.PolicyRenewalMode(mode),
					RenewPeriodDays:   renewPeriodDays,
					MaxCostPerRenewal: renewMax,
				}
				if v := strings.TrimSpace(ifLastCostLe); v != "" {
					m, merr := takeMoney("if-last-period-actual-cost-per-day-le", v, true)
					if merr != nil {
						return merr
					}
					renewal.IfLastPeriodActualCostPerDayLe = &m
				}
				if v := strings.TrimSpace(ifSLAGe); v != "" {
					renewal.IfSlaRolling7dGe = &v
				}
				if v := strings.TrimSpace(stopAfter); v != "" {
					t, terr := time.Parse("2006-01-02", v)
					if terr != nil {
						return errors.New("--stop-after must be YYYY-MM-DD")
					}
					d := openapi_types.Date{Time: t}
					renewal.StopAfter = &d
				}
				req.Renewal = renewal
			}
			res, err := client.ProposePolicy(cmd.Context(), req)
			if err != nil {
				return a.fail(err)
			}
			return a.writePolicyProposal(format, res)
		},
	}
	proposeCmd.Flags().StringVar(&fromFile, "from-file", "", "read a PolicyProposalRequest JSON file instead of flags")
	proposeCmd.Flags().StringVar(&spendPerLease, "spend-per-lease-max", "", "spend cap per lease")
	proposeCmd.Flags().StringVar(&spendPerMonth, "spend-per-month-max", "", "spend cap per month")
	proposeCmd.Flags().StringVar(&usagePerDay, "usage-per-lease-per-day-max", "", "daily usage cap per lease")
	proposeCmd.Flags().IntVar(&maxConcurrent, "max-concurrent-leases", 0, "max concurrent leases")
	proposeCmd.Flags().StringVar(&renewMode, "renew-mode", "", "renewal mode: off, ask or auto")
	proposeCmd.Flags().IntVar(&renewPeriodDays, "renew-period-days", 1, "renewal period in days")
	proposeCmd.Flags().StringVar(&maxCostPerRenewal, "max-cost-per-renewal", "", "max cost per renewal")
	proposeCmd.Flags().StringVar(&ifLastCostLe, "if-last-period-actual-cost-per-day-le", "", "auto-renew cost condition")
	proposeCmd.Flags().StringVar(&ifSLAGe, "if-sla-rolling-7d-ge", "", "auto-renew 7-day SLA condition")
	proposeCmd.Flags().StringVar(&stopAfter, "stop-after", "", "stop renewals after YYYY-MM-DD")

	policyCmd.AddCommand(showCmd, proposeCmd)
	return policyCmd
}

func (a *App) writePolicyResponse(format string, r *api.PolicyResponse) error {
	if format == "md" {
		p := r.Policy
		_, err := fmt.Fprintf(a.Stdout,
			"# Policy %s (v%d)\n\n- Currency: %s\n- Spend per lease max: %s\n- Spend per month max: %s\n- Usage per lease per day max: %s\n- Max concurrent leases: %d\n- Renewal mode: %s\n- Renew period days: %d\n- Max cost per renewal: %s\n",
			mdCell(p.Agent), p.Version, mdCell(p.Currency), quoteMoney(p.Caps.SpendPerLeaseMax),
			quoteMoney(p.Caps.SpendPerMonthMax), quoteMoney(p.Caps.UsagePerLeasePerDayMax),
			p.Caps.MaxConcurrentLeases, mdCell(string(p.Renewal.Mode)), p.Renewal.RenewPeriodDays,
			quoteMoney(p.Renewal.MaxCostPerRenewal))
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writePolicyProposal(format string, r *api.PolicyProposalResponse) error {
	if format == "md" {
		var b strings.Builder
		fmt.Fprintf(&b, "# Policy proposal %s\n\n- Status: %s\n- Confirmation: %s\n- Approve at: %s\n- Expires: %s\n- Body hash: %s\n\n| Field | Current | Proposed |\n|---|---|---|\n",
			mdCell(r.ProposalId), mdCell(string(r.Status)), mdCell(r.ConfirmationId), mdCell(r.VerificationUri),
			r.ExpiresAt.UTC().Format(time.RFC3339), mdCell(r.PolicyBodyHash))
		for _, ch := range r.Changes {
			fmt.Fprintf(&b, "| %s | %s | %s |\n", mdCell(ch.Field), mdCell(ch.Current), mdCell(ch.Proposed))
		}
		_, err := a.Stdout.Write([]byte(b.String()))
		return err
	}
	return writeJSONLine(a.Stdout, r)
}
