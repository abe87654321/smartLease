package butler

import (
	"bytes"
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

// GetEndpoint calls GET /v1/leases/{id}/endpoint.
func (c *Client) GetEndpoint(ctx context.Context, leaseID string) (*api.EndpointResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetLeaseEndpoint(ctx, leaseID, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.EndpointResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// CreateEndpointKey calls POST /v1/leases/{id}/endpoint/keys (create or rotate).
func (c *Client) CreateEndpointKey(ctx context.Context, leaseID string, req api.CreateEndpointKeyRequest) (*api.EndpointKeyCreatedResponse, error) {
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
		return c.http.CreateLeaseEndpointKeyWithBody(ctx, leaseID, &api.CreateLeaseEndpointKeyParams{IdempotencyKey: api.IdempotencyKey(idem)}, "application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.EndpointKeyCreatedResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// RevokeEndpointKey calls DELETE /v1/leases/{id}/endpoint/keys/{key_id}.
func (c *Client) RevokeEndpointKey(ctx context.Context, leaseID, keyID string) error {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return err
	}
	idem, err := newIdempotencyKey(creds)
	if err != nil {
		return err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.RevokeLeaseEndpointKey(ctx, leaseID, keyID, &api.RevokeLeaseEndpointKeyParams{IdempotencyKey: api.IdempotencyKey(idem)}, ed)
	})
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return &apiError{Status: status, Body: body}
	}
	return nil
}

func parseOverlapSeconds(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 3600, nil
	}
	if n, err := strconv.Atoi(raw); err == nil {
		if n < 0 || n > 86400 {
			return 0, fmt.Errorf("--overlap must be between 0 and 86400 seconds (or 0..24h)")
		}
		return n, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 || d > 24*time.Hour {
		return 0, fmt.Errorf("--overlap must be between 0 and 24h, e.g. 0 or 1h")
	}
	return int(d / time.Second), nil
}

func resolveCLILeaseID(ctx context.Context, client *Client, explicit string) (string, error) {
	if v := strings.TrimSpace(explicit); v != "" {
		return v, nil
	}
	list, err := client.ListLeases(ctx)
	if err != nil {
		return "", err
	}
	var active, all []string
	for _, l := range list.Leases {
		all = append(all, l.LeaseId)
		switch l.State {
		case "provisioning", "active", "expiring":
			active = append(active, l.LeaseId)
		}
	}
	if len(active) == 1 {
		return active[0], nil
	}
	if len(active) > 1 {
		return "", errors.New("multiple active leases; pass <lease_id>")
	}
	if len(all) == 1 {
		return all[0], nil
	}
	if len(all) == 0 {
		return "", errors.New("no lease found; create one first or pass <lease_id>")
	}
	return "", errors.New("multiple leases found; pass <lease_id>")
}

func (a *App) newEndpointCommand(opts *globalOptions) *cobra.Command {
	endpointCmd := &cobra.Command{Use: "endpoint", Short: "Inference endpoint URL and API keys"}
	showCmd := &cobra.Command{
		Use:   "show [lease_id]",
		Short: "Show endpoint URL and key metadata (no secrets)",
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
			res, err := client.GetEndpoint(cmd.Context(), leaseID)
			if err != nil {
				return a.fail(err)
			}
			return a.writeEndpoint(format, res)
		},
	}

	keyCmd := &cobra.Command{Use: "key", Short: "Endpoint API key lifecycle"}

	var (
		createExpires, createIPAllow = "", []string(nil)
		rotateExpires, rotateIPAllow = "", []string(nil)
		rotateOverlap                = "1h"
	)
	makeCreateRunE := func(rotate bool) func(cmd *cobra.Command, args []string) error {
		return func(cmd *cobra.Command, args []string) error {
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
			req := api.CreateEndpointKeyRequest{}
			expiresRaw, ipAllow := createExpires, createIPAllow
			if rotate {
				expiresRaw, ipAllow = rotateExpires, rotateIPAllow
				secs, perr := parseOverlapSeconds(rotateOverlap)
				if perr != nil {
					return perr
				}
				req.OverlapSeconds = &secs
			}
			if strings.TrimSpace(expiresRaw) != "" {
				t, perr := time.Parse(time.RFC3339, strings.TrimSpace(expiresRaw))
				if perr != nil {
					return fmt.Errorf("--expires-at must be RFC3339")
				}
				req.ExpiresAt = &t
			}
			if len(ipAllow) > 0 {
				ips := append([]string(nil), ipAllow...)
				req.IpAllow = &ips
			}
			res, err := client.CreateEndpointKey(cmd.Context(), leaseID, req)
			if err != nil {
				return a.fail(err)
			}
			return a.writeEndpointKeyCreated(format, res)
		}
	}
	createCmd := &cobra.Command{
		Use:   "create [lease_id]",
		Short: "Create an endpoint API key (plaintext shown once)",
		Args:  cobra.RangeArgs(0, 1),
		RunE:  makeCreateRunE(false),
	}
	createCmd.Flags().StringVar(&createExpires, "expires-at", "", "optional RFC3339 expiry")
	createCmd.Flags().StringSliceVar(&createIPAllow, "ip-allow", nil, "optional CIDR allow-list entries")
	rotateCmd := &cobra.Command{
		Use:   "rotate [lease_id]",
		Short: "Rotate the endpoint API key with an overlap window",
		Args:  cobra.RangeArgs(0, 1),
		RunE:  makeCreateRunE(true),
	}
	rotateCmd.Flags().StringVar(&rotateOverlap, "overlap", "1h", "overlap window for old keys (0..24h, e.g. 0 or 1h)")
	rotateCmd.Flags().StringVar(&rotateExpires, "expires-at", "", "optional RFC3339 expiry")
	rotateCmd.Flags().StringSliceVar(&rotateIPAllow, "ip-allow", nil, "optional CIDR allow-list entries")

	revokeCmd := &cobra.Command{
		Use:   "revoke [lease_id] <key_id>",
		Short: "Revoke an endpoint API key immediately",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			explicit, keyID := "", strings.TrimSpace(args[len(args)-1])
			if len(args) == 2 {
				explicit = strings.TrimSpace(args[0])
			}
			if keyID == "" || (len(args) == 2 && explicit == "") {
				return fmt.Errorf("lease id and key id are required")
			}
			leaseID, rerr := resolveCLILeaseID(cmd.Context(), client, explicit)
			if rerr != nil {
				return a.fail(rerr)
			}
			if err := client.RevokeEndpointKey(cmd.Context(), leaseID, keyID); err != nil {
				return a.fail(err)
			}
			if format == "md" {
				_, err := fmt.Fprintf(a.Stdout, "Revoked endpoint key %s on lease %s\n", mdCell(keyID), mdCell(leaseID))
				return err
			}
			return writeJSONLine(a.Stdout, map[string]string{
				"spec_version": "1.1",
				"status":       "revoked",
				"lease_id":     leaseID,
				"key_id":       keyID,
			})
		},
	}
	keyCmd.AddCommand(createCmd, rotateCmd, revokeCmd)
	endpointCmd.AddCommand(showCmd, keyCmd)
	return endpointCmd
}

func (a *App) writeEndpoint(format string, e *api.EndpointResponse) error {
	if format == "md" {
		var b strings.Builder
		fmt.Fprintf(&b, "# Endpoint %s\n\n- URL: %s\n- Model: %s\n- Lease status: %s\n\n| Key | Last4 | Status | Created |\n|---|---|---|---|\n",
			mdCell(e.LeaseId), mdCell(e.Url), mdCell(e.Model), mdCell(e.Status))
		for _, k := range e.Keys {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
				mdCell(k.KeyId), mdCell(k.Last4), mdCell(k.Status), k.CreatedAt.UTC().Format(time.RFC3339))
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, e)
}

func (a *App) writeEndpointKeyCreated(format string, r *api.EndpointKeyCreatedResponse) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout,
			"# Endpoint key %s\n\n- Lease: %s\n- URL: %s\n- Model: %s\n- Last4: %s\n- Status: %s\n\n**API key (shown once, store it now):** `%s`\n",
			mdCell(r.KeyId), mdCell(r.LeaseId), mdCell(r.Url), mdCell(r.Model), mdCell(r.Last4), mdCell(r.Status), r.ApiKey)
		return err
	}
	return writeJSONLine(a.Stdout, r)
}
