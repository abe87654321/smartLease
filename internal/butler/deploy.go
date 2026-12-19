package butler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ql/compute-lease/api"
)

// TriggerDeploy calls POST /v1/leases/{id}/deploy.
func (c *Client) TriggerDeploy(ctx context.Context, leaseID string) (*api.DeployStatusResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	idem, err := newIdempotencyKey(creds)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.TriggerLeaseDeploy(ctx, leaseID, &api.TriggerLeaseDeployParams{IdempotencyKey: api.IdempotencyKey(idem)}, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK && status != http.StatusAccepted {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.DeployStatusResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// GetDeployStatus calls GET /v1/leases/{id}/deploy.
func (c *Client) GetDeployStatus(ctx context.Context, leaseID string) (*api.DeployStatusResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetLeaseDeployStatus(ctx, leaseID, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.DeployStatusResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

func deployReady(st *api.DeployStatusResponse) bool {
	return st.Status == "ready" || st.LeaseState == "active" || st.LeaseState == "expiring"
}

func deployTerminalFailure(st *api.DeployStatusResponse) bool {
	return st.Status == "failed" || st.Status == "terminated" || st.LeaseState == "failed" || st.LeaseState == "terminated"
}

func (a *App) newDeployCommand(opts *globalOptions) *cobra.Command {
	deployCmd := &cobra.Command{Use: "deploy", Short: "Run and inspect lease deployments"}

	var timeout, interval time.Duration
	runCmd := &cobra.Command{
		Use:   "run [lease_id]",
		Short: "Trigger deployment and wait until the lease is ready",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			if timeout <= 0 {
				return errors.New("--timeout must be positive")
			}
			if interval <= 0 {
				return errors.New("--interval must be positive")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			explicit := ""
			if len(args) == 1 {
				explicit = args[0]
			}
			leaseID, err := resolveCLILeaseID(cmd.Context(), client, explicit)
			if err != nil {
				return a.fail(err)
			}
			st, err := client.TriggerDeploy(cmd.Context(), leaseID)
			if err != nil {
				return a.fail(err)
			}
			deadline := a.Now().Add(timeout)
			for !deployReady(st) {
				if deployTerminalFailure(st) {
					if werr := a.writeDeployStatus(format, st); werr != nil {
						return werr
					}
					return &ExitError{Code: ExitAPIError}
				}
				if !a.Now().Before(deadline) {
					if werr := a.writeDeployStatus(format, st); werr != nil {
						return werr
					}
					return errors.New("deploy did not become ready before timeout")
				}
				a.Sleep(interval)
				st, err = client.GetDeployStatus(cmd.Context(), leaseID)
				if err != nil {
					return a.fail(err)
				}
			}
			return a.writeDeployStatus(format, st)
		},
	}
	runCmd.Flags().DurationVar(&timeout, "timeout", 5*time.Minute, "maximum time to wait for ready")
	runCmd.Flags().DurationVar(&interval, "interval", time.Second, "poll interval")

	statusCmd := &cobra.Command{
		Use:   "status [lease_id]",
		Short: "Show deployment status and recorded stages",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			explicit := ""
			if len(args) == 1 {
				explicit = args[0]
			}
			leaseID, err := resolveCLILeaseID(cmd.Context(), client, explicit)
			if err != nil {
				return a.fail(err)
			}
			st, err := client.GetDeployStatus(cmd.Context(), leaseID)
			if err != nil {
				return a.fail(err)
			}
			return a.writeDeployStatus(format, st)
		},
	}
	deployCmd.AddCommand(runCmd, statusCmd)
	return deployCmd
}

func (a *App) writeDeployStatus(format string, st *api.DeployStatusResponse) error {
	if format == "md" {
		var b strings.Builder
		fmt.Fprintf(&b, "# Deploy %s\n\n- Lease state: %s\n- Status: %s\n- Node: %s\n", mdCell(st.LeaseId), mdCell(st.LeaseState), mdCell(st.Status), mdCell(optString(st.NodeId)))
		if len(st.Stages) > 0 {
			b.WriteString("\n| Stage | At |\n|---|---|\n")
			for _, stage := range st.Stages {
				fmt.Fprintf(&b, "| %s | %s |\n", mdCell(stage.Stage), stage.At.UTC().Format(time.RFC3339))
			}
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, st)
}
