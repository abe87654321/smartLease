package butler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/ql/compute-lease/api"
)

// Ask calls POST /v1/reports/ask and returns the raw JSON response body. The
// route is read-only, so it does not carry an Idempotency-Key.
func (c *Client) Ask(ctx context.Context, question string) ([]byte, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(api.ReportAskRequest{Q: question})
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.AskReportWithBody(ctx, "application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	return body, nil
}

type askMDResponse struct {
	Question  string `json:"question"`
	Answer    string `json:"answer"`
	Model     string `json:"model"`
	Generated bool   `json:"generated"`
	Untrusted bool   `json:"untrusted"`
	Figures   []struct {
		Key        string          `json:"key"`
		ReportType string          `json:"report_type"`
		Value      json.RawMessage `json:"value"`
		SourceRef  string          `json:"source_ref"`
	} `json:"figures"`
}

func formatAskMDValue(raw json.RawMessage) string {
	var moneyVal struct {
		Amount   string `json:"amount"`
		Currency string `json:"currency"`
	}
	if err := json.Unmarshal(raw, &moneyVal); err == nil && moneyVal.Amount != "" && moneyVal.Currency != "" {
		return moneyVal.Amount + " " + moneyVal.Currency
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return ""
	}
	return string(bytes.TrimSpace(raw))
}

func (a *App) writeAskMD(body []byte) error {
	var resp askMDResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return errors.New("butler: invalid ask response")
	}
	var b strings.Builder
	b.WriteString("# Ask\n\n")
	fmt.Fprintf(&b, "- Question: %s\n", mdCell(resp.Question))
	fmt.Fprintf(&b, "- Model: %s\n", mdCell(resp.Model))
	fmt.Fprintf(&b, "- Generated: %t\n- Untrusted: %t\n\n", resp.Generated, resp.Untrusted)
	fmt.Fprintf(&b, "> Generated answer (untrusted): %s\n\n", mdCell(resp.Answer))
	if len(resp.Figures) > 0 {
		b.WriteString("| Key | Report type | Value | Source ref |\n|---|---|---|---|\n")
		for _, fig := range resp.Figures {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
				mdCell(fig.Key), mdCell(fig.ReportType), mdCell(formatAskMDValue(fig.Value)), mdCell(fig.SourceRef))
		}
	}
	_, err := a.Stdout.Write([]byte(b.String()))
	return err
}

func (a *App) newAskCommand(opts *globalOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   `ask "<question>"`,
		Short: "Ask a question over wallet reports (generated, untrusted answer)",
		Long: "Ask a question over the wallet's reports (summary, usage, cost, performance, sla, anomalies).\n" +
			"The answer is generated and untrusted, with source_refs for every figure.\n" +
			"Relative windows in the built-in model use m=minutes, h=hours, d=days, w=weeks\n" +
			`(e.g. "last 24 hours" or "7d"); "m" means minutes, not months.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			question := strings.TrimSpace(strings.Join(args, " "))
			if question == "" {
				return errors.New("question is required")
			}
			if utf8.RuneCountInString(question) > 2000 {
				return errors.New("question must be at most 2000 characters")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			body, err := client.Ask(cmd.Context(), question)
			if err != nil {
				return a.fail(err)
			}
			if format == "md" {
				return a.writeAskMD(body)
			}
			return writeRawOutput(a.Stdout, body)
		},
	}
	return cmd
}
