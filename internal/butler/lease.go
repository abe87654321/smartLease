package butler

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ql/compute-lease/api"
)

func newIdempotencyKey(creds Credentials) (string, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	return creds.AgentID + ":" + u.String(), nil
}

// CreateLease calls POST /v1/leases. A 202 response returns the pending
// confirmation summary instead of a draft.
func (c *Client) CreateLease(ctx context.Context, req api.CreateLeaseRequest) (*api.LeaseResponse, *api.PendingConfirmationResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, nil, err
	}
	idem, err := newIdempotencyKey(creds)
	if err != nil {
		return nil, nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		payload, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		return c.http.CreateLeaseWithBody(ctx, &api.CreateLeaseParams{IdempotencyKey: api.IdempotencyKey(idem)}, "application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, nil, err
	}
	switch status {
	case http.StatusCreated:
		var out api.LeaseResponse
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, nil, &apiError{Status: status, Body: body}
		}
		return &out, nil, nil
	case http.StatusAccepted:
		var pending api.PendingConfirmationResponse
		if err := json.Unmarshal(body, &pending); err != nil {
			return nil, nil, &apiError{Status: status, Body: body}
		}
		return nil, &pending, nil
	default:
		return nil, nil, &apiError{Status: status, Body: body}
	}
}

// SignLease signs the contract hash with the stored agent key and calls
// POST /v1/leases/{id}/sign with a fresh idempotency key.
func (c *Client) SignLease(ctx context.Context, leaseID, contractHash string) (*api.LeaseResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	hashRaw, err := decodeContractHash(contractHash)
	if err != nil {
		return nil, err
	}
	priv, err := creds.privateKey()
	if err != nil {
		return nil, err
	}
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, hashRaw[:]))
	idem, err := newIdempotencyKey(creds)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		payload, err := json.Marshal(api.SignLeaseRequest{LesseeSig: sig})
		if err != nil {
			return nil, err
		}
		return c.http.SignLeaseWithBody(ctx, leaseID, &api.SignLeaseParams{IdempotencyKey: api.IdempotencyKey(idem)}, "application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.LeaseResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

func decodeContractHash(s string) ([32]byte, error) {
	var out [32]byte
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "sha256:") {
		return out, fmt.Errorf("invalid contract hash %q", s)
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(s, "sha256:"))
	if err != nil || len(raw) != 32 {
		return out, fmt.Errorf("invalid contract hash %q", s)
	}
	copy(out[:], raw)
	return out, nil
}

// ListLeases calls GET /v1/leases.
func (c *Client) ListLeases(ctx context.Context) (*api.LeaseListResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.ListLeases(ctx, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.LeaseListResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// GetLease calls GET /v1/leases/{id}.
func (c *Client) GetLease(ctx context.Context, leaseID string) (*api.LeaseDetailResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetLease(ctx, leaseID, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.LeaseDetailResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// GetLeaseContract calls GET /v1/leases/{id}/contract.
func (c *Client) GetLeaseContract(ctx context.Context, leaseID string) (*api.LeaseContractResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetLeaseContract(ctx, leaseID, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.LeaseContractResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// RenewLease calls POST /v1/leases/{id}/renew.
func (c *Client) RenewLease(ctx context.Context, leaseID, confirmationID, humanToken string) (*api.LeaseRenewalResponse, *api.PendingConfirmationResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, nil, err
	}
	idem, err := newIdempotencyKey(creds)
	if err != nil {
		return nil, nil, err
	}
	reqBody := api.RenewLeaseRequest{}
	if strings.TrimSpace(confirmationID) != "" {
		v := strings.TrimSpace(confirmationID)
		reqBody.ConfirmationId = &v
	}
	if strings.TrimSpace(humanToken) != "" {
		v := strings.TrimSpace(humanToken)
		reqBody.HumanToken = &v
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		payload, err := json.Marshal(reqBody)
		if err != nil {
			return nil, err
		}
		return c.http.RenewLeaseWithBody(ctx, leaseID, &api.RenewLeaseParams{IdempotencyKey: api.IdempotencyKey(idem)}, "application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, nil, err
	}
	switch status {
	case http.StatusOK:
		var out api.LeaseRenewalResponse
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, nil, &apiError{Status: status, Body: body}
		}
		return &out, nil, nil
	case http.StatusAccepted:
		var pending api.PendingConfirmationResponse
		if err := json.Unmarshal(body, &pending); err != nil {
			return nil, nil, &apiError{Status: status, Body: body}
		}
		return nil, &pending, nil
	default:
		return nil, nil, &apiError{Status: status, Body: body}
	}
}

// CancelLease calls POST /v1/leases/{id}/cancel.
func (c *Client) CancelLease(ctx context.Context, leaseID string) (*api.LeaseCancelResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	idem, err := newIdempotencyKey(creds)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.CancelLease(ctx, leaseID, &api.CancelLeaseParams{IdempotencyKey: api.IdempotencyKey(idem)}, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.LeaseCancelResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// MigrateLease calls POST /v1/leases/{id}/migrate.
func (c *Client) MigrateLease(ctx context.Context, leaseID string) (*api.LeaseMigrateResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	idem, err := newIdempotencyKey(creds)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.MigrateLease(ctx, leaseID, &api.MigrateLeaseParams{IdempotencyKey: api.IdempotencyKey(idem)}, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.LeaseMigrateResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

func parseLeasePeriod(v string, defaultDays int) (int, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return defaultDays, nil
	}
	if strings.HasSuffix(v, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(v, "d"))
		if err != nil || n < 1 {
			return 0, fmt.Errorf("invalid --period %q (want e.g. 1d)", v)
		}
		return n, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("invalid --period %q (want e.g. 1d)", v)
	}
	return n, nil
}

func (a *App) newLeaseCommand(opts *globalOptions) *cobra.Command {
	leaseCmd := &cobra.Command{Use: "lease", Short: "Create, inspect and manage leases"}

	var (
		region, nodeClass, recipe, period string
		periodDays, ctxIn, ctxOut         int
		confirmationID, humanToken        string
	)
	createCmd := &cobra.Command{
		Use:   "create",
		Short: "Create and sign a lease within policy caps",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			days, err := parseLeasePeriod(period, periodDays)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("period-days") && cmd.Flags().Changed("period") {
				return fmt.Errorf("--period and --period-days cannot be combined")
			}
			nodeClass = strings.TrimSpace(nodeClass)
			recipe = strings.TrimSpace(recipe)
			if nodeClass == "" {
				return fmt.Errorf("--node-class is required")
			}
			if recipe == "" {
				return fmt.Errorf("--recipe is required")
			}
			if days < 1 {
				return fmt.Errorf("--period-days must be at least 1")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			regionID := strings.TrimSpace(region)
			if regionID == "" {
				wallet, werr := client.GetWallet(cmd.Context())
				if werr != nil {
					return a.fail(werr)
				}
				regionID = wallet.Region
			}
			req := api.CreateLeaseRequest{
				Region: regionID, NodeClass: nodeClass, RecipeId: recipe, PeriodDays: days,
			}
			if cmd.Flags().Changed("ctx-in") {
				if ctxIn < 1 {
					return fmt.Errorf("--ctx-in must be at least 1")
				}
				v := ctxIn
				req.CtxIn = &v
			}
			if cmd.Flags().Changed("ctx-out") {
				if ctxOut < 1 {
					return fmt.Errorf("--ctx-out must be at least 1")
				}
				v := ctxOut
				req.CtxOut = &v
			}
			if v := strings.TrimSpace(confirmationID); v != "" {
				req.ConfirmationId = &v
			}
			if v := strings.TrimSpace(humanToken); v != "" {
				req.HumanToken = &v
			}
			created, pending, err := client.CreateLease(cmd.Context(), req)
			if err != nil {
				return a.fail(err)
			}
			if pending != nil {
				if err := a.writePending(format, pending); err != nil {
					return err
				}
				return &ExitError{Code: ExitPendingConfirmation}
			}
			if created.State == "draft" {
				signed, serr := client.SignLease(cmd.Context(), created.LeaseId, created.ContractHash)
				if serr != nil {
					return a.fail(serr)
				}
				created = signed
			}
			return a.writeLeaseResponse(format, created)
		},
	}
	createCmd.Flags().StringVar(&region, "region", "", "region (default: wallet region)")
	createCmd.Flags().StringVar(&nodeClass, "node-class", "", "node class, e.g. dgx-spark-128g")
	createCmd.Flags().StringVar(&recipe, "recipe", "", "recipe id, e.g. rc-12")
	createCmd.Flags().StringVar(&period, "period", "", "lease period, e.g. 1d")
	createCmd.Flags().IntVar(&periodDays, "period-days", 1, "lease period in days")
	createCmd.Flags().IntVar(&ctxIn, "ctx-in", 0, "input context tokens")
	createCmd.Flags().IntVar(&ctxOut, "ctx-out", 0, "output context tokens")
	createCmd.Flags().StringVar(&confirmationID, "confirmation-id", "", "approved create_lease confirmation id")
	createCmd.Flags().StringVar(&humanToken, "human-token", "", "single-use human token bound to the confirmation")

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List leases for this agent",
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
			res, err := client.ListLeases(cmd.Context())
			if err != nil {
				return a.fail(err)
			}
			return a.writeLeaseList(format, res)
		},
	}
	getCmd := &cobra.Command{
		Use:   "get <lease_id>",
		Short: "Get one lease with its contract",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			leaseID := strings.TrimSpace(args[0])
			if leaseID == "" {
				return fmt.Errorf("lease id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.GetLease(cmd.Context(), leaseID)
			if err != nil {
				return a.fail(err)
			}
			return a.writeLeaseDetail(format, res)
		},
	}
	contractCmd := &cobra.Command{
		Use:   "contract <lease_id>",
		Short: "Get the signed lease contract",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			leaseID := strings.TrimSpace(args[0])
			if leaseID == "" {
				return fmt.Errorf("lease id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.GetLeaseContract(cmd.Context(), leaseID)
			if err != nil {
				return a.fail(err)
			}
			return a.writeLeaseContract(format, res)
		},
	}
	renewCmd := &cobra.Command{
		Use:   "renew <lease_id>",
		Short: "Evaluate or complete a lease renewal",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			leaseID := strings.TrimSpace(args[0])
			if leaseID == "" {
				return fmt.Errorf("lease id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, pending, err := client.RenewLease(cmd.Context(), leaseID, confirmationID, humanToken)
			if err != nil {
				return a.fail(err)
			}
			if pending != nil {
				if err := a.writePending(format, pending); err != nil {
					return err
				}
				return &ExitError{Code: ExitPendingConfirmation}
			}
			return a.writeLeaseRenewal(format, res)
		},
	}
	renewCmd.Flags().StringVar(&confirmationID, "confirmation-id", "", "approved renew confirmation id")
	renewCmd.Flags().StringVar(&humanToken, "human-token", "", "single-use human token bound to the confirmation")
	cancelCmd := &cobra.Command{
		Use:   "cancel <lease_id>",
		Short: "Cancel an active lease and release unused prepay",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			leaseID := strings.TrimSpace(args[0])
			if leaseID == "" {
				return fmt.Errorf("lease id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.CancelLease(cmd.Context(), leaseID)
			if err != nil {
				return a.fail(err)
			}
			return a.writeLeaseCancel(format, res)
		},
	}
	migrateCmd := &cobra.Command{
		Use:   "migrate <lease_id>",
		Short: "Request a same-region migration offer",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			leaseID := strings.TrimSpace(args[0])
			if leaseID == "" {
				return fmt.Errorf("lease id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.MigrateLease(cmd.Context(), leaseID)
			if err != nil {
				return a.fail(err)
			}
			return a.writeLeaseMigrate(format, res)
		},
	}
	leaseCmd.AddCommand(createCmd, listCmd, getCmd, contractCmd, renewCmd, cancelCmd, migrateCmd)
	return leaseCmd
}

func (a *App) writePending(format string, p *api.PendingConfirmationResponse) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout, "# Confirmation required\n\n- Confirmation: %s\n- Reason: %s\n- Open: %s\n\n%s\n",
			mdCell(p.ConfirmationId), mdCell(p.ReasonCode), mdCell(p.VerificationUri), mdCell(p.Note.Text))
		return err
	}
	return writeJSONLine(a.Stdout, p)
}

func (a *App) writeLeaseResponse(format string, r *api.LeaseResponse) error {
	if format == "md" {
		seq := int64(0)
		if r.LedgerSeq != nil {
			seq = int64(*r.LedgerSeq)
		}
		hold := ""
		if r.HoldId != nil {
			hold = *r.HoldId
		}
		_, err := fmt.Fprintf(a.Stdout,
			"# Lease %s\n\n- State: %s\n- Contract: %s\n- Hash: %s\n- Hold: %s\n- Ledger seq: %d\n",
			mdCell(r.LeaseId), mdCell(r.State), mdCell(r.Contract.ContractId), mdCell(r.ContractHash), mdCell(hold), seq)
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeLeaseList(format string, r *api.LeaseListResponse) error {
	if format == "md" {
		var b strings.Builder
		b.WriteString("| Lease | State | Region | Node class | Model | Period days | Version |\n")
		b.WriteString("|---|---|---|---|---|---|---|\n")
		for _, l := range r.Leases {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %d | %d |\n",
				mdCell(l.LeaseId), mdCell(l.State), mdCell(l.Region), mdCell(optString(l.NodeClass)),
				mdCell(optString(l.Model)), l.PeriodDays, l.Version)
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeLeaseDetail(format string, r *api.LeaseDetailResponse) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout,
			"# Lease %s\n\n- State: %s\n- Region: %s\n- Node: %s\n- Node class: %s\n- Model: %s\n- Recipe: %s\n- Contract: %s\n- Version: %d\n- SLA: %s\n",
			mdCell(r.LeaseId), mdCell(r.State), mdCell(optString(r.Region)), mdCell(optString(r.NodeId)),
			mdCell(optString(r.NodeClass)), mdCell(optString(r.Model)), mdCell(optString(r.RecipeId)),
			mdCell(leaseContractID(r)), r.Version, mdCell(optString(r.SlaStatus)))
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func leaseContractID(r *api.LeaseDetailResponse) string {
	if r.ContractId != nil {
		return *r.ContractId
	}
	return r.Contract.ContractId
}

func (a *App) writeLeaseContract(format string, r *api.LeaseContractResponse) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout,
			"# Lease contract %s\n\n- Lease: %s\n- Contract: %s\n- Hash: %s\n",
			mdCell(r.ContractId), mdCell(r.LeaseId), mdCell(r.ContractId), mdCell(r.ContractHash))
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeLeaseRenewal(format string, r *api.LeaseRenewalResponse) error {
	if format == "md" {
		reason := optString(r.ReasonCode)
		_, err := fmt.Fprintf(a.Stdout,
			"# Lease renewal %s\n\n- Action: %s\n- Mode: %s\n- Reason: %s\n- Period: %s to %s\n- Hold: %s\n",
			mdCell(r.LeaseId), mdCell(r.Action), mdCell(r.Mode), mdCell(reason),
			r.PeriodStart.UTC().Format(time.RFC3339), r.PeriodEnd.UTC().Format(time.RFC3339),
			quoteMoney(r.Hold))
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeLeaseCancel(format string, r *api.LeaseCancelResponse) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout,
			"# Lease cancelled %s\n\n- State: %s\n- Captured: %s\n- Released: %s\n- Version: %d\n",
			mdCell(r.LeaseId), mdCell(r.State), quoteMoney(r.Captured), quoteMoney(r.Released), r.Version)
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeLeaseMigrate(format string, r *api.LeaseMigrateResponse) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout,
			"# Lease migration %s\n\n- State: %s\n- Migration offered: %t\n- Version: %d\n",
			mdCell(r.LeaseId), mdCell(r.State), r.MigrationOffered, r.Version)
		return err
	}
	return writeJSONLine(a.Stdout, r)
}
