package butler

// butler lessor — the v1.2 Tier 3 owner CLI (DESIGN §10.3):
//
//	butler lessor apply|profile|nodes|calendar|retire|revenue
//
//   - apply: signed write (POST /v1/lessors/applications) — the application
//     is PENDING a human passkey approval (the /confirm page); the CLI exits
//     3 (pending confirmation) with the verification URI. Agent credentials
//     can never approve their own onboarding (hard rule 3).
//   - profile: GET /v1/lessors/me — the agent-supplied fields (display name,
//     hardware summary) are labelled untrusted in the output (hard rule 7).
//   - nodes: GET /v1/lessors/nodes (own nodes only).
//   - calendar: manage the declared availability calendar (list / declare /
//     cancel — weekly + ad-hoc self_use/sold).
//   - retire: POST /v1/lessors/nodes/{id}/retire — body-less: the server
//     computes the effective time (now + the notice period).
//   - revenue: GET /v1/lessors/me/revenue (exact-decimal accruals, reversals
//     and balances — never floats).
//
// Every write carries a FRESH per-agent idempotency key (hard rule 9); the
// output never contains secrets.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ql/compute-lease/api"
)

// --- Client methods -------------------------------------------------------

// idemKey builds a FRESH per-agent idempotency key for one write (hard rule
// 9: scoped per agent; a rerun of the command is a new request, never a
// replay of the previous key).
func (c *Client) idemKey(creds *Credentials) (string, error) {
	u, err := uuid.NewV7()
	if err != nil {
		return "", err
	}
	return creds.AgentID + ":" + u.String(), nil
}

// ApplyLessorOnboarding sends POST /v1/lessors/applications (the signed
// onboarding write).
func (c *Client) ApplyLessorOnboarding(ctx context.Context, displayName, hardwareSummary string) (*api.LessorApplicationResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	idem, err := c.idemKey(&creds)
	if err != nil {
		return nil, err
	}
	body := api.LessorApplicationRequest{DisplayName: displayName}
	if s := strings.TrimSpace(hardwareSummary); s != "" {
		body.HardwareSummary = &s
	}
	status, respBody, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.ApplyLessorOnboarding(ctx, &api.ApplyLessorOnboardingParams{IdempotencyKey: idem}, body, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, &apiError{Status: status, Body: respBody}
	}
	var out api.LessorApplicationResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, &apiError{Status: status, Body: respBody}
	}
	return &out, nil
}

// GetMyLessorProfile sends GET /v1/lessors/me.
func (c *Client) GetMyLessorProfile(ctx context.Context) (*api.LessorProfileResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	status, respBody, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetMyLessorProfile(ctx, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: respBody}
	}
	var out api.LessorProfileResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, &apiError{Status: status, Body: respBody}
	}
	return &out, nil
}

// ListMyLessorNodes sends GET /v1/lessors/nodes.
func (c *Client) ListMyLessorNodes(ctx context.Context) (*api.LessorNodesResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	status, respBody, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.ListMyLessorNodes(ctx, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: respBody}
	}
	var out api.LessorNodesResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, &apiError{Status: status, Body: respBody}
	}
	return &out, nil
}

// GetMyLessorRevenue sends GET /v1/lessors/me/revenue.
func (c *Client) GetMyLessorRevenue(ctx context.Context) (*api.LessorRevenueResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	status, respBody, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetMyLessorRevenue(ctx, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: respBody}
	}
	var out api.LessorRevenueResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, &apiError{Status: status, Body: respBody}
	}
	return &out, nil
}

// RetireLessorNode sends POST /v1/lessors/nodes/{id}/retire (body-less: the
// server computes the effective time — the owner never sets it).
func (c *Client) RetireLessorNode(ctx context.Context, nodeID string) (*api.LessorRetirementResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	idem, err := c.idemKey(&creds)
	if err != nil {
		return nil, err
	}
	status, respBody, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.RetireLessorNode(ctx, nodeID, &api.RetireLessorNodeParams{IdempotencyKey: idem}, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, &apiError{Status: status, Body: respBody}
	}
	var out api.LessorRetirementResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, &apiError{Status: status, Body: respBody}
	}
	return &out, nil
}

// ListLessorCalendar sends GET /v1/lessors/calendar.
func (c *Client) ListLessorCalendar(ctx context.Context) (*api.LessorCalendarListResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	status, respBody, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.ListLessorCalendar(ctx, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: respBody}
	}
	var out api.LessorCalendarListResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, &apiError{Status: status, Body: respBody}
	}
	return &out, nil
}

// DeclareLessorCalendarWindow sends POST /v1/lessors/calendar.
func (c *Client) DeclareLessorCalendarWindow(ctx context.Context, req api.LessorCalendarDeclareRequest) (*api.LessorCalendarResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	idem, err := c.idemKey(&creds)
	if err != nil {
		return nil, err
	}
	status, respBody, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.DeclareLessorCalendarWindow(ctx, &api.DeclareLessorCalendarWindowParams{IdempotencyKey: idem}, req, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, &apiError{Status: status, Body: respBody}
	}
	var out api.LessorCalendarResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, &apiError{Status: status, Body: respBody}
	}
	return &out, nil
}

// CancelLessorCalendarWindow sends POST /v1/lessors/calendar/{id}/cancel.
func (c *Client) CancelLessorCalendarWindow(ctx context.Context, windowID string) (*api.LessorCalendarResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	idem, err := c.idemKey(&creds)
	if err != nil {
		return nil, err
	}
	status, respBody, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.CancelLessorCalendarWindow(ctx, windowID, &api.CancelLessorCalendarWindowParams{IdempotencyKey: idem}, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: respBody}
	}
	var out api.LessorCalendarResponse
	if err := json.Unmarshal(respBody, &out); err != nil {
		return nil, &apiError{Status: status, Body: respBody}
	}
	return &out, nil
}

// --- Command ----------------------------------------------------------------

func (a *App) newLessorCommand(opts *globalOptions) *cobra.Command {
	lessorCmd := &cobra.Command{
		Use:   "lessor",
		Short: "Lessor owner commands (onboarding, nodes, calendar, revenue)",
	}

	lessorCmd.AddCommand(
		a.newLessorApplyCommand(opts),
		a.newLessorProfileCommand(opts),
		a.newLessorNodesCommand(opts),
		a.newLessorRetireCommand(opts),
		a.newLessorRevenueCommand(opts),
		a.newLessorCalendarCommand(opts),
	)
	return lessorCmd
}

func (a *App) newLessorApplyCommand(opts *globalOptions) *cobra.Command {
	var name, hardwareSummary string
	applyCmd := &cobra.Command{
		Use:   "apply",
		Short: "Apply for lessor onboarding (signed write; human approval required)",
		Long: `Creates the onboarding application. The application stays PENDING until
the wallet owner approves it with a passkey on the verification URI
(/confirm page). Agent credentials can never approve their own onboarding.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			name = strings.TrimSpace(name)
			if name == "" {
				return fmt.Errorf("a display name is required (--name)")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.ApplyLessorOnboarding(cmd.Context(), name, hardwareSummary)
			if err != nil {
				return a.fail(err)
			}
			if err := a.writeLessorApply(format, res); err != nil {
				return err
			}
			// The application is pending a human passkey approval.
			return &ExitError{Code: ExitPendingConfirmation}
		},
	}
	applyCmd.Flags().StringVar(&name, "name", "", "agent display name (required)")
	applyCmd.Flags().StringVar(&hardwareSummary, "hardware-summary", "", "agent hardware summary (optional)")
	return applyCmd
}

func (a *App) newLessorProfileCommand(opts *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "profile",
		Short: "Show this agent's lessor profile (untrusted fields labelled)",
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
			res, err := client.GetMyLessorProfile(cmd.Context())
			if err != nil {
				return a.fail(err)
			}
			return a.writeLessorProfile(format, res)
		},
	}
}

func (a *App) newLessorNodesCommand(opts *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "nodes",
		Short: "List this lessor's nodes",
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
			res, err := client.ListMyLessorNodes(cmd.Context())
			if err != nil {
				return a.fail(err)
			}
			return a.writeLessorNodes(format, res)
		},
	}
}

func (a *App) newLessorRetireCommand(opts *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "retire <node_id>",
		Short: "Request node retirement (body-less; the server computes the effective time)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			nodeID := strings.TrimSpace(args[0])
			if nodeID == "" {
				return fmt.Errorf("node id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.RetireLessorNode(cmd.Context(), nodeID)
			if err != nil {
				return a.fail(err)
			}
			return a.writeLessorRetirement(format, res)
		},
	}
}

func (a *App) newLessorRevenueCommand(opts *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "revenue",
		Short: "Show this lessor's revenue (accruals, reversals, balances)",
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
			res, err := client.GetMyLessorRevenue(cmd.Context())
			if err != nil {
				return a.fail(err)
			}
			return a.writeLessorRevenue(format, res)
		},
	}
}

func (a *App) newLessorCalendarCommand(opts *globalOptions) *cobra.Command {
	calendarCmd := &cobra.Command{
		Use:   "calendar",
		Short: "Manage the declared availability calendar",
	}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List declared calendar windows",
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
			res, err := client.ListLessorCalendar(cmd.Context())
			if err != nil {
				return a.fail(err)
			}
			return a.writeLessorCalendar(format, res)
		},
	}

	var (
		declareNode     string
		declareKind     string
		declareWeekday  int
		declareStartLoc string
		declareEndLoc   string
		declareStartsAt string
		declareEndsAt   string
	)
	declareCmd := &cobra.Command{
		Use:   "declare",
		Short: "Declare a calendar window (weekly or ad-hoc self_use/sold)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			declareNode = strings.TrimSpace(declareNode)
			declareKind = strings.ToLower(strings.TrimSpace(declareKind))
			if declareNode == "" {
				return fmt.Errorf("a node id is required (--node)")
			}
			if declareKind != "weekly" && declareKind != "self_use" && declareKind != "sold" {
				return fmt.Errorf("kind must be weekly, self_use or sold (--kind)")
			}
			req := api.LessorCalendarDeclareRequest{
				NodeId: declareNode,
				Kind:   api.LessorCalendarDeclareRequestKind(declareKind),
			}
			switch declareKind {
			case "weekly":
				if declareStartLoc == "" || declareEndLoc == "" {
					return fmt.Errorf("weekly windows need --start-local and --end-local (HH:00)")
				}
				wd := declareWeekday
				req.Weekday = &wd
				sl, el := declareStartLoc, declareEndLoc
				req.StartLocal = &sl
				req.EndLocal = &el
			default: // self_use / sold
				if declareStartsAt == "" || declareEndsAt == "" {
					return fmt.Errorf("ad-hoc windows need --starts-at and --ends-at (RFC 3339 UTC)")
				}
				start, err := time.Parse(time.RFC3339, declareStartsAt)
				if err != nil {
					return fmt.Errorf("--starts-at must be RFC 3339 UTC: %v", err)
				}
				end, err := time.Parse(time.RFC3339, declareEndsAt)
				if err != nil {
					return fmt.Errorf("--ends-at must be RFC 3339 UTC: %v", err)
				}
				s, e := start.UTC(), end.UTC()
				req.StartsAt = &s
				req.EndsAt = &e
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.DeclareLessorCalendarWindow(cmd.Context(), req)
			if err != nil {
				return a.fail(err)
			}
			return a.writeLessorWindow(format, res.Window)
		},
	}
	declareCmd.Flags().StringVar(&declareNode, "node", "", "node id")
	declareCmd.Flags().StringVar(&declareKind, "kind", "", "weekly | self_use | sold")
	declareCmd.Flags().IntVar(&declareWeekday, "weekday", 0, "weekday 0..6 (0 = Sunday; weekly only)")
	declareCmd.Flags().StringVar(&declareStartLoc, "start-local", "", "node-local start HH:00 (weekly only)")
	declareCmd.Flags().StringVar(&declareEndLoc, "end-local", "", "node-local end HH:00 (weekly only)")
	declareCmd.Flags().StringVar(&declareStartsAt, "starts-at", "", "RFC 3339 UTC start (ad-hoc only)")
	declareCmd.Flags().StringVar(&declareEndsAt, "ends-at", "", "RFC 3339 UTC end (ad-hoc only)")

	cancelCmd := &cobra.Command{
		Use:   "cancel <window_id>",
		Short: "Cancel a declared calendar window (outside its lead boundary)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			windowID := strings.TrimSpace(args[0])
			if windowID == "" {
				return fmt.Errorf("window id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.CancelLessorCalendarWindow(cmd.Context(), windowID)
			if err != nil {
				return a.fail(err)
			}
			return a.writeLessorWindow(format, res.Window)
		},
	}

	calendarCmd.AddCommand(listCmd, declareCmd, cancelCmd)
	return calendarCmd
}

// --- Writers ---------------------------------------------------------------

func (a *App) writeLessorApply(format string, r *api.LessorApplicationResponse) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout,
			"# Lessor onboarding (pending)\n\nApplication: %s\n\nOpen %s and approve with your passkey.\n\nExpires %s.\n",
			mdCell(r.ApplicationId), r.VerificationUri, r.ExpiresAt.UTC().Format(time.RFC3339))
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeLessorProfile(format string, r *api.LessorProfileResponse) error {
	if format == "md" {
		var b strings.Builder
		b.WriteString("# Lessor profile\n\n")
		fmt.Fprintf(&b, "Lessor: %s\nRegion: %s\nStatus: %s\n", mdCell(r.LessorId), mdCell(r.Region), mdCell(string(r.Status)))
		if r.DisplayName.Untrusted {
			fmt.Fprintf(&b, "Display name: %s _(agent-supplied, untrusted)_\n", mdCell(r.DisplayName.Text))
		} else {
			fmt.Fprintf(&b, "Display name: %s\n", mdCell(r.DisplayName.Text))
		}
		if r.HardwareSummary.Text != "" {
			fmt.Fprintf(&b, "Hardware: %s _(agent-supplied, untrusted)_\n", mdCell(r.HardwareSummary.Text))
		}
		if r.ReputationScore != nil {
			fmt.Fprintf(&b, "Reputation: %.1f", *r.ReputationScore)
			if r.ReputationTier != nil {
				fmt.Fprintf(&b, " (tier %s)", *r.ReputationTier)
			}
			b.WriteString("\n")
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeLessorNodes(format string, r *api.LessorNodesResponse) error {
	if format == "md" {
		var b strings.Builder
		b.WriteString("| Node | Region | Class | Location | Trust | Status | Retiring |\n")
		b.WriteString("|---|---|---|---|---|---|---|\n")
		for _, n := range r.Nodes {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %t |\n",
				mdCell(n.NodeId), mdCell(n.RegionId), mdCell(n.NodeClass), mdCell(n.LocationClass), mdCell(string(n.Trust)), mdCell(string(n.Status)), n.Retiring)
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeLessorRetirement(format string, r *api.LessorRetirementResponse) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout,
			"# Node retirement requested\n\nNode: %s (%s)\nStatus: %s\nAnnounced: %s\nEffective: %s\n\nThe node stays running until the effective time; the owner cannot cancel a retirement from the CLI.\n",
			mdCell(r.NodeId), mdCell(r.NodeClass), mdCell(string(r.Status)),
			r.AnnouncedAt.UTC().Format(time.RFC3339), r.EffectiveAt.UTC().Format(time.RFC3339))
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeLessorRevenue(format string, r *api.LessorRevenueResponse) error {
	if format == "md" {
		var b strings.Builder
		b.WriteString("# Lessor revenue\n\n## Accounts\n\n")
		b.WriteString("| Region | Currency | Balance | Updated |\n|---|---|---|---|\n")
		for _, acc := range r.Accounts {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", mdCell(acc.Region), mdCell(acc.Currency), mdCell(acc.Balance), acc.UpdatedAt.UTC().Format(time.RFC3339))
		}
		b.WriteString("\n## By month\n\n| Region | Currency | Month | Accrued | Reversed |\n|---|---|---|---|---|\n")
		for _, m := range r.Months {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", mdCell(m.Region), mdCell(m.Currency), mdCell(m.Month), mdCell(m.Accrued), mdCell(m.Reversed))
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeLessorCalendar(format string, r *api.LessorCalendarListResponse) error {
	if format == "md" {
		var b strings.Builder
		b.WriteString("| Window | Node | Kind | When | Status |\n|---|---|---|---|---|\n")
		for _, w := range r.Windows {
			when := ""
			if w.Weekday != nil {
				when = fmt.Sprintf("weekly %d %s–%s", *w.Weekday, windowStr(w.StartLocal), windowStr(w.EndLocal))
			} else if w.StartsAt != nil {
				when = w.StartsAt.UTC().Format(time.RFC3339) + " → " + windowTimeStr(w.EndsAt)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				mdCell(w.Id), mdCell(w.NodeId), mdCell(string(w.Kind)), mdCell(when), mdCell(string(w.Status)))
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeLessorWindow(format string, w api.LessorCalendarWindow) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout, "Window %s (%s) on %s — %s\n", mdCell(w.Id), mdCell(string(w.Kind)), mdCell(w.NodeId), mdCell(string(w.Status)))
		return err
	}
	return writeJSONLine(a.Stdout, map[string]any{
		"spec_version": string(api.N11),
		"window":       w,
	})
}

func windowStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func windowTimeStr(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
