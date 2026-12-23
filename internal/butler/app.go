package butler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
)

// CLI exit codes from IMPLEMENTATION.md §4.3.
const (
	ExitOK                  = 0
	ExitUsage               = 2
	ExitPendingConfirmation = 3
	ExitAPIError            = 4
	ExitNetwork             = 5
)

// ExitError carries a CLI exit code without printing a duplicate message.
type ExitError struct{ Code int }

func (e *ExitError) Error() string { return fmt.Sprintf("exit status %d", e.Code) }

// App is the butler CLI with injectable IO, clock, sleep and HTTP client for
// tests.
type App struct {
	Stdout       io.Writer
	Stderr       io.Writer
	Getenv       func(string) string
	Now          func() time.Time
	Sleep        func(time.Duration)
	HTTPClient   *http.Client
	Store        SecretStore
	PollInterval time.Duration
}

// NewApp returns a CLI wired to the process environment.
func NewApp() *App {
	return &App{
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
		Getenv:     os.Getenv,
		Now:        time.Now,
		Sleep:      time.Sleep,
		HTTPClient: &http.Client{Timeout: 30 * time.Second},
	}
}

func (a *App) normalize() {
	if a.Stdout == nil {
		a.Stdout = io.Discard
	}
	if a.Stderr == nil {
		a.Stderr = io.Discard
	}
	if a.Getenv == nil {
		a.Getenv = os.Getenv
	}
	if a.Now == nil {
		a.Now = time.Now
	}
	if a.Sleep == nil {
		a.Sleep = time.Sleep
	}
}

type globalOptions struct {
	apiURL string
	format string
	md     bool
}

func (o globalOptions) resolvedFormat() (string, error) {
	f := strings.ToLower(strings.TrimSpace(o.format))
	if o.md {
		f = "md"
	}
	switch f {
	case "json", "md":
		return f, nil
	default:
		return "", fmt.Errorf("invalid --format %q (want json or md)", o.format)
	}
}

// Run executes the CLI command line and returns the process exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	a.normalize()
	root := a.newRootCommand()
	root.SetArgs(args)
	root.SetOut(a.Stdout)
	root.SetErr(a.Stderr)
	if err := root.ExecuteContext(ctx); err != nil {
		var exitErr *ExitError
		if errors.As(err, &exitErr) {
			return exitErr.Code
		}
		fmt.Fprintln(a.Stderr, err)
		return ExitUsage
	}
	return ExitOK
}

func (a *App) newClient(opts globalOptions) (*Client, error) {
	store := a.Store
	if store == nil {
		var err error
		store, err = OpenSecretStore(a.Getenv)
		if err != nil {
			return nil, err
		}
	}
	lockPath := ""
	if loc, ok := store.(interface{ LockPath() string }); ok {
		lockPath = loc.LockPath()
	}
	if lockPath == "" {
		dir, err := defaultConfigDir(a.Getenv)
		if err != nil {
			return nil, err
		}
		lockPath = filepath.Join(dir, "refresh.lock")
	}
	return NewClient(opts.apiURL, store, a.HTTPClient, a.Now, a.Sleep, a.PollInterval, lockPath)
}

func (a *App) newRootCommand() *cobra.Command {
	defaultAPI := strings.TrimSpace(a.Getenv("BUTLER_API_URL"))
	if defaultAPI == "" {
		defaultAPI = "http://localhost:8080"
	}
	opts := &globalOptions{}
	root := &cobra.Command{
		Use:           "butler",
		Short:         "smartLease agent CLI",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.PersistentFlags().StringVar(&opts.apiURL, "api", defaultAPI, "control-plane API base URL")
	root.PersistentFlags().StringVar(&opts.format, "format", "json", "output format: json or md")
	root.PersistentFlags().BoolVar(&opts.md, "md", false, "shorthand for --format md")
	root.AddCommand(a.newAuthCommand(opts))
	root.AddCommand(a.newPolicyCommand(opts))
	root.AddCommand(a.newCatalogCommand(opts))
	root.AddCommand(a.newQuoteCommand(opts))
	root.AddCommand(a.newLeaseCommand(opts))
	root.AddCommand(a.newDeployCommand(opts))
	root.AddCommand(a.newEndpointCommand(opts))
	root.AddCommand(a.newTokenCommand(opts))
	root.AddCommand(a.newWalletCommand(opts))
	root.AddCommand(a.newEventsCommand(opts))
	root.AddCommand(a.newWatchCommand(opts))
	root.AddCommand(a.newReportsCommand(opts))
	root.AddCommand(a.newMarketCommand(opts))
	root.AddCommand(a.newSLACommand(opts))
	root.AddCommand(a.newAuditCommand(opts))
	root.AddCommand(a.newAskCommand(opts))
	root.AddCommand(a.newLessorCommand(opts))
	root.AddCommand(a.newBenchmarkCommand(opts))
	return root
}

func (a *App) newAuthCommand(opts *globalOptions) *cobra.Command {
	authCmd := &cobra.Command{
		Use:   "auth",
		Short: "Agent binding and credentials",
	}
	var agentName string
	loginCmd := &cobra.Command{
		Use:   "login",
		Short: "Bind this agent using the device flow",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			name := strings.TrimSpace(agentName)
			if name == "" {
				name = defaultAgentName()
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			result, err := client.Login(cmd.Context(), name, func(p LoginPrompt) error {
				return a.writeLoginPrompt(format, p)
			})
			if err != nil {
				return a.fail(err)
			}
			return a.writeLoginResult(format, result)
		},
	}
	loginCmd.Flags().StringVar(&agentName, "name", "", "agent display name (default: hostname)")

	whoamiCmd := &cobra.Command{
		Use:   "whoami",
		Short: "Show the current bound agent",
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
			result, err := client.WhoAmI(cmd.Context())
			if err != nil {
				return a.fail(err)
			}
			return a.writeWhoAmI(format, result)
		},
	}

	agentsCmd := &cobra.Command{
		Use:   "agents",
		Short: "List agents bound to the wallet",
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
			result, err := client.ListAgents(cmd.Context())
			if err != nil {
				return a.fail(err)
			}
			return a.writeAgents(format, result)
		},
	}

	revokeCmd := &cobra.Command{
		Use:   "revoke <agent_id>",
		Short: "Revoke an agent in the wallet",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			agentID := strings.TrimSpace(args[0])
			if agentID == "" {
				return errors.New("agent id is required")
			}
			if err := client.RevokeAgent(cmd.Context(), agentID); err != nil {
				return a.fail(err)
			}
			return a.writeRevoke(format, agentID)
		},
	}

	authCmd.AddCommand(loginCmd, whoamiCmd, agentsCmd, revokeCmd)
	return authCmd
}

func defaultAgentName() string {
	if host, err := os.Hostname(); err == nil && strings.TrimSpace(host) != "" {
		return host
	}
	return "butler-agent"
}

func (a *App) fail(err error) error {
	var apiErr *apiError
	if errors.As(err, &apiErr) {
		a.writeAPIError(apiErr.Status, apiErr.Body)
		return &ExitError{Code: ExitAPIError}
	}
	var netErr *networkError
	if errors.As(err, &netErr) {
		fmt.Fprintf(a.Stderr, "butler: network error: %v\n", netErr)
		return &ExitError{Code: ExitNetwork}
	}
	return err
}

func (a *App) writeAPIError(status int, body []byte) {
	body = bytes.TrimSpace(body)
	if len(body) > 0 && json.Valid(body) {
		_, _ = a.Stdout.Write(append(body, '\n'))
		return
	}
	e := apierr.New(apierr.CodeInternal, http.StatusText(status))
	e.HTTP = status
	_ = json.NewEncoder(a.Stdout).Encode(apierr.Response{SpecVersion: apierr.SpecVersion, Error: e})
}

func writeJSONLine(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}

type loginPromptOutput struct {
	SpecVersion     string `json:"spec_version"`
	Status          string `json:"status"`
	AgentName       string `json:"agent_name"`
	KeyFingerprint  string `json:"key_fingerprint"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	QR              string `json:"qr"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

type loginResultOutput struct {
	SpecVersion    string    `json:"spec_version"`
	Status         string    `json:"status"`
	AgentID        string    `json:"agent_id"`
	AgentName      string    `json:"agent_name"`
	KeyFingerprint string    `json:"key_fingerprint"`
	Scopes         []string  `json:"scopes"`
	Caps           *api.Caps `json:"caps,omitempty"`
	PolicyVersion  int       `json:"policy_version"`
	ExpiresIn      int       `json:"expires_in"`
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.ReplaceAll(s, "|", `\|`)
}

func (a *App) writeLoginPrompt(format string, p LoginPrompt) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout,
			"# Link this agent\n\nAgent: %s (fingerprint %s)\n\nOpen %s and enter code **%s**\n\nExpires in %d seconds.\n",
			mdCell(p.AgentName), mdCell(p.KeyFingerprint), p.Device.VerificationUri, p.Device.UserCode, p.Device.ExpiresIn)
		return err
	}
	return writeJSONLine(a.Stdout, loginPromptOutput{
		SpecVersion:     "1.1",
		Status:          "pending",
		AgentName:       p.AgentName,
		KeyFingerprint:  p.KeyFingerprint,
		UserCode:        p.Device.UserCode,
		VerificationURI: p.Device.VerificationUri,
		QR:              p.Device.Qr,
		ExpiresIn:       p.Device.ExpiresIn,
		Interval:        p.Device.Interval,
	})
}

func (a *App) writeLoginResult(format string, r *LoginResult) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout,
			"# Linked\n\nAgent ID: %s\nName: %s\nFingerprint: %s\nScopes: %s\nPolicy version: %d\n",
			r.AgentID, r.AgentName, r.KeyFingerprint, strings.Join(r.Scopes, ", "), r.PolicyVersion)
		return err
	}
	return writeJSONLine(a.Stdout, loginResultOutput{
		SpecVersion:    "1.1",
		Status:         "linked",
		AgentID:        r.AgentID,
		AgentName:      r.AgentName,
		KeyFingerprint: r.KeyFingerprint,
		Scopes:         r.Scopes,
		Caps:           r.Caps,
		PolicyVersion:  r.PolicyVersion,
		ExpiresIn:      r.ExpiresIn,
	})
}

func (a *App) writeWhoAmI(format string, r *WhoAmIResult) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout,
			"# whoami\n\nAgent ID: %s\nWallet: %s\nName: %s\nFingerprint: %s\nStatus: %s\nScopes: %s\n",
			mdCell(r.AgentID), mdCell(r.WalletID), mdCell(r.DisplayName), mdCell(r.KeyFingerprint), mdCell(r.Status), mdCell(strings.Join(r.Scopes, ", ")))
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeAgents(format string, r *api.AgentsResponse) error {
	if format == "md" {
		var b strings.Builder
		b.WriteString("| Agent | Name | Status | Fingerprint | Scopes |\n")
		b.WriteString("|---|---|---|---|---|\n")
		for _, ag := range r.Agents {
			scopes := ""
			if ag.Scopes != nil {
				scopes = strings.Join(*ag.Scopes, ", ")
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				mdCell(ag.Id), mdCell(ag.DisplayName), mdCell(string(ag.Status)), mdCell(ag.KeyFp), mdCell(scopes))
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeRevoke(format, agentID string) error {
	if format == "md" {
		_, err := fmt.Fprintf(a.Stdout, "Revoked agent %s\n", mdCell(agentID))
		return err
	}
	return writeJSONLine(a.Stdout, map[string]string{
		"spec_version": "1.1",
		"status":       "revoked",
		"agent_id":     agentID,
	})
}
