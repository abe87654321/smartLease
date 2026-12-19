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
	auditpkg "github.com/ql/compute-lease/internal/audit"
)

const auditMaxLimit = auditpkg.MaxLimit

// AuditEntry is one wallet audit row from GET /v1/audit.
type AuditEntry struct {
	SpecVersion  string    `json:"spec_version"`
	ID           int64     `json:"id"`
	AgentID      string    `json:"agent_id,omitempty"`
	Action       string    `json:"action"`
	ParamsDigest string    `json:"params_digest,omitempty"`
	Result       string    `json:"result,omitempty"`
	LedgerSeq    *int64    `json:"ledger_seq,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// AuditPage is one cursor page from GET /v1/audit.
type AuditPage struct {
	SpecVersion string       `json:"spec_version"`
	Entries     []AuditEntry `json:"entries"`
	NextCursor  int64        `json:"next_cursor"`
	HasMore     bool         `json:"has_more"`
}

// ListAudit calls GET /v1/audit with optional filters and cursor parameters.
func (c *Client) ListAudit(ctx context.Context, since, agentID string, after *int64, limit *int) (*AuditPage, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	params := &api.ListAuditParams{}
	if since = strings.TrimSpace(since); since != "" {
		v := api.AuditSinceQuery(since)
		params.Since = &v
	}
	if agentID = strings.TrimSpace(agentID); agentID != "" {
		v := api.AuditAgentQuery(agentID)
		params.Agent = &v
	}
	if after != nil {
		v := api.AuditAfterQuery(*after)
		params.After = &v
	}
	if limit != nil {
		v := api.LimitQuery(*limit)
		params.Limit = &v
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.ListAudit(ctx, params, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out AuditPage
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

func (a *App) newAuditCommand(opts *globalOptions) *cobra.Command {
	var since, agentID string
	var after int64
	var limit int
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Show wallet audit entries with agent, digest, result and ledger seq",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			sinceRaw := strings.TrimSpace(since)
			if sinceRaw == "" {
				return errors.New("--since must not be empty")
			}
			if _, err := auditpkg.ParseSince(sinceRaw, a.Now()); err != nil {
				return errors.New("--since must be an RFC 3339 timestamp or relative duration like 7d")
			}
			agentFilter := strings.TrimSpace(agentID)
			if err := auditpkg.ValidateAgentFilter(agentFilter); err != nil {
				return errors.New("--agent must be an agent id (letters, digits, underscore, hyphen)")
			}
			var afterPtr *int64
			if cmd.Flags().Changed("after") {
				if after < 0 {
					return errors.New("--after must be non-negative")
				}
				v := after
				afterPtr = &v
			}
			var limitPtr *int
			if cmd.Flags().Changed("limit") {
				if limit < 1 || limit > auditMaxLimit {
					return fmt.Errorf("--limit must be between 1 and %d", auditMaxLimit)
				}
				v := limit
				limitPtr = &v
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			page, err := client.ListAudit(cmd.Context(), sinceRaw, agentFilter, afterPtr, limitPtr)
			if err != nil {
				return a.fail(err)
			}
			return a.writeAuditPage(format, page)
		},
	}
	cmd.Flags().StringVar(&since, "since", "7d", "lookback window (RFC 3339 or relative duration such as 7d, 24h)")
	cmd.Flags().StringVar(&agentID, "agent", "", "filter to one agent id in this wallet")
	cmd.Flags().Int64Var(&after, "after", 0, "audit entry id cursor")
	cmd.Flags().IntVar(&limit, "limit", 0, "maximum entries to return (1-100)")
	return cmd
}

func (a *App) writeAuditPage(format string, page *AuditPage) error {
	if format == "md" {
		var b strings.Builder
		fmt.Fprintf(&b, "# Audit log\n\nNext cursor: %d\nHas more: %t\n\n", page.NextCursor, page.HasMore)
		if len(page.Entries) > 0 {
			b.WriteString("| ID | Time | Agent | Action | Result | Ledger seq | Params digest |\n|---|---|---|---|---|---|---|\n")
			for _, e := range page.Entries {
				ledger := "-"
				if e.LedgerSeq != nil {
					ledger = strconv.FormatInt(*e.LedgerSeq, 10)
				}
				digest := e.ParamsDigest
				if digest == "" {
					digest = "-"
				}
				result := e.Result
				if result == "" {
					result = "-"
				}
				fmt.Fprintf(&b, "| %d | %s | %s | %s | %s | %s | %s |\n",
					e.ID, e.CreatedAt.UTC().Format(time.RFC3339), mdCell(e.AgentID),
					mdCell(e.Action), mdCell(result), mdCell(ledger), mdCell(digest))
			}
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, page)
}
