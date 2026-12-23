package butler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/money"
)

// GetWallet calls GET /v1/wallet for the current agent's wallet.
func (c *Client) GetWallet(ctx context.Context) (*api.Wallet, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetWallet(ctx, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.Wallet
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// TopupWallet credits the current agent's wallet with a fresh per-agent
// idempotency key.
func (c *Client) TopupWallet(ctx context.Context, amount api.Money) (*api.Wallet, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	u, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}
	idem := creds.AgentID + ":" + u.String()
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		payload, err := json.Marshal(api.WalletTopupRequest{Amount: amount})
		if err != nil {
			return nil, err
		}
		return c.http.TopupWalletWithBody(ctx, &api.TopupWalletParams{IdempotencyKey: idem}, "application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.Wallet
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// ListWalletTransactions calls GET /v1/wallet/transactions for the current
// agent's wallet.
func (c *Client) ListWalletTransactions(ctx context.Context, params api.ListWalletTransactionsParams) (*api.WalletTransactionsResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.ListWalletTransactions(ctx, &params, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.WalletTransactionsResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

func (a *App) newWalletCommand(opts *globalOptions) *cobra.Command {
	walletCmd := &cobra.Command{
		Use:   "wallet",
		Short: "Wallet balance and top-up",
	}

	getCmd := &cobra.Command{
		Use:   "get",
		Short: "Show wallet balances",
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
			w, err := client.GetWallet(cmd.Context())
			if err != nil {
				return a.fail(err)
			}
			return a.writeWallet(format, "# Wallet", w)
		},
	}

	var amount string
	topupCmd := &cobra.Command{
		Use:   "topup",
		Short: "Top up the wallet balance (dev Fake payment rail)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			raw := strings.TrimSpace(amount)
			if raw == "" {
				return errors.New("--amount is required")
			}
			// Validate syntax and positivity before touching the API.
			prelim, err := money.Parse(raw, "USD")
			if err != nil {
				return errors.New("--amount must be a valid decimal amount")
			}
			if !prelim.IsPositive() {
				return errors.New("--amount must be positive")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			current, err := client.GetWallet(cmd.Context())
			if err != nil {
				return a.fail(err)
			}
			amt, err := money.Parse(raw, current.Currency)
			if err != nil {
				return fmt.Errorf("--amount must be a valid decimal amount in %s", current.Currency)
			}
			if !amt.IsPositive() {
				return errors.New("--amount must be positive")
			}
			updated, err := client.TopupWallet(cmd.Context(), api.Money{Amount: amt.ValueString(), Currency: string(amt.Currency())})
			if err != nil {
				return a.fail(err)
			}
			return a.writeWallet(format, "# Wallet topup", updated)
		},
	}
	topupCmd.Flags().StringVar(&amount, "amount", "", "amount to top up, e.g. 100.00")

	var (
		txFrom   string
		txTo     string
		txCursor string
		txLimit  int
	)
	txCmd := &cobra.Command{
		Use:   "tx",
		Short: "List wallet ledger transactions (newest first)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			params := api.ListWalletTransactionsParams{}
			if strings.TrimSpace(txFrom) != "" {
				v := api.FromQuery(strings.TrimSpace(txFrom))
				params.From = &v
			}
			if strings.TrimSpace(txTo) != "" {
				v := api.ToQuery(strings.TrimSpace(txTo))
				params.To = &v
			}
			if strings.TrimSpace(txCursor) != "" {
				v := api.CursorQuery(strings.TrimSpace(txCursor))
				params.Cursor = &v
			}
			if txLimit < 0 || txLimit > 100 {
				return errors.New("--limit must be between 1 and 100")
			}
			if txLimit > 0 {
				v := api.LimitQuery(txLimit)
				params.Limit = &v
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.ListWalletTransactions(cmd.Context(), params)
			if err != nil {
				return a.fail(err)
			}
			return a.writeWalletTransactions(format, res)
		},
	}
	txCmd.Flags().StringVar(&txFrom, "from", "", "start of window (RFC 3339 or relative duration like 24h/7d)")
	txCmd.Flags().StringVar(&txTo, "to", "", "end of window (RFC 3339)")
	txCmd.Flags().StringVar(&txCursor, "cursor", "", "cursor from a previous next_cursor")
	txCmd.Flags().IntVar(&txLimit, "limit", 0, "page size 1..100 (default 50)")

	walletCmd.AddCommand(getCmd, topupCmd, txCmd)
	return walletCmd
}

func (a *App) writeWalletTransactions(format string, res *api.WalletTransactionsResponse) error {
	if format == "md" {
		var b strings.Builder
		b.WriteString("# Wallet transactions\n\n")
		if len(res.Transactions) == 0 {
			b.WriteString("No transactions.\n")
		} else {
			b.WriteString("| Time (UTC) | Kind | Amount | Ledger seq | Source ref |\n")
			b.WriteString("|---|---|---|---|---|\n")
			for _, tx := range res.Transactions {
				fmt.Fprintf(&b, "| %s | %s | %s | %d | %s |\n",
					mdCell(tx.CreatedAt.UTC().Format(time.RFC3339)),
					mdCell(string(tx.Kind)),
					quoteMoney(tx.Amount),
					tx.LedgerSeq,
					mdCell(derefStringPtr(tx.SourceRef)))
			}
		}
		if res.NextCursor != nil && *res.NextCursor != "" {
			fmt.Fprintf(&b, "\nNext cursor: `%s`\n", mdCell(*res.NextCursor))
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, res)
}

func derefStringPtr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (a *App) writeWallet(format, heading string, w *api.Wallet) error {
	if format == "md" {
		var b strings.Builder
		fmt.Fprintf(&b, "%s\n\n", heading)
		fmt.Fprintf(&b, "- ID: %s\n", mdCell(w.Id))
		fmt.Fprintf(&b, "- Region: %s\n", mdCell(w.Region))
		fmt.Fprintf(&b, "- Currency: %s\n", mdCell(w.Currency))
		fmt.Fprintf(&b, "- Balance: %s\n", quoteMoney(w.Balance))
		fmt.Fprintf(&b, "- Held: %s\n", quoteMoney(w.Held))
		fmt.Fprintf(&b, "- Available: %s\n", quoteMoney(w.Available))
		if w.Status != nil && *w.Status != "" {
			fmt.Fprintf(&b, "- Status: %s\n", mdCell(*w.Status))
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, w)
}
