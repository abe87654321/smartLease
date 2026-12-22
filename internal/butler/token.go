package butler

// Token CLI shim (v1.2 Tier 2, B1+B2): token contracts (flow pay-per-token,
// plan prepaid quota), contract pool keys and per-session inference
// resolution (DESIGN.md §3.5, §4.1, §8.6, §10.3). Every write carries a
// fresh per-agent idempotency key; show-once secrets (pool api_key, session
// key) are printed to stdout only and are never logged or persisted by the
// CLI. Plan contracts are created with the signed plan term (the price is
// server-computed and never a client field), signed with the same local JCS
// hash path as flow, and expose plan state (quota, lifetime, guarantee,
// refund) on get.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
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
	"github.com/ql/compute-lease/internal/tokencontract"
)

// APIErrorStatus reports the HTTP status of a typed API error (B5-06 prober
// session-outcome classification). ok=false means err was not an API error.
func APIErrorStatus(err error) (status int, ok bool) {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Status, true
	}
	return 0, false
}

// APIErrorCode reports the server error code of a typed API error.
func APIErrorCode(err error) (code string, ok bool) {
	var ae *apiError
	if errors.As(err, &ae) {
		return errorCode(ae.Body), true
	}
	return "", false
}

// CreateTokenContract calls POST /v1/token-contracts with a fresh
// per-agent idempotency key.
func (c *Client) CreateTokenContract(ctx context.Context, req api.TokenContractCreateRequest) (*api.TokenContractResponse, error) {
	creds, err := c.loadCredentials()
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
		return c.http.CreateTokenContractWithBody(ctx, &api.CreateTokenContractParams{IdempotencyKey: idem}, "application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.TokenContractResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// GetTokenContract calls GET /v1/token-contracts/{id}. Besides the typed
// response it returns the exact JSON bytes of the response's "contract"
// field: a plan contract's signed term carries exact decimals (SI-1) that
// the generated API struct stores as binary floats, so the CLI recomputes
// the body hash over the raw bytes instead of a re-marshalled typed view.
func (c *Client) GetTokenContract(ctx context.Context, contractID string) (*api.TokenContractResponse, []byte, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetTokenContract(ctx, contractID, ed)
	})
	if err != nil {
		return nil, nil, err
	}
	if status != http.StatusOK {
		return nil, nil, &apiError{Status: status, Body: body}
	}
	var out api.TokenContractResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, nil, &apiError{Status: status, Body: body}
	}
	var raw struct {
		Contract json.RawMessage `json:"contract"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, nil, &apiError{Status: status, Body: body}
	}
	return &out, []byte(raw.Contract), nil
}

// SignTokenContract fetches the contract, recomputes the JCS body hash
// locally (failing closed when it differs from the server-reported hash or
// the body does not validate) and POSTs the agent's Ed25519 lessee
// signature over the 32-byte hash with a fresh idempotency key. The platform
// verifies the signature, signs as lessor and anchors the contract in the
// region ledger. The hash covers the full body including the signed plan
// term (B2); the raw fetched bytes decode directly into the signing type so
// the exact-decimal plan fields (SI-1) never round-trip through the
// generated API struct's float fields.
func (c *Client) SignTokenContract(ctx context.Context, contractID string) (*api.TokenContractResponse, error) {
	detail, rawContract, err := c.GetTokenContract(ctx, contractID)
	if err != nil {
		return nil, err
	}
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	priv, err := creds.privateKey()
	if err != nil {
		return nil, err
	}
	var tc tokencontract.TokenContract
	if err := json.Unmarshal(rawContract, &tc); err != nil {
		// Fixed message: the fetched body is server-supplied and its
		// contents must never surface in CLI output (hard rule 7).
		return nil, errors.New("butler: the fetched contract body does not validate; refusing to sign")
	}
	localHash, err := tokencontract.Hash(tc)
	if err != nil {
		// Fixed message: the fetched body is server-supplied and its
		// contents must never surface in CLI output (hard rule 7).
		return nil, errors.New("butler: the fetched contract body does not validate; refusing to sign")
	}
	serverHash, err := decodeContractHash(detail.ContractHash)
	if err != nil {
		// Fixed message: the hash string is server-supplied; do not echo it.
		return nil, errors.New("butler: the server-reported contract hash is malformed; refusing to sign")
	}
	if localHash != serverHash {
		return nil, errors.New("butler: contract hash mismatch between the fetched contract body and the server-reported hash; refusing to sign")
	}
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, localHash[:]))
	idem, err := newIdempotencyKey(creds)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		payload, err := json.Marshal(api.TokenContractSignRequest{LesseeSig: sig})
		if err != nil {
			return nil, err
		}
		return c.http.SignTokenContractWithBody(ctx, contractID, &api.SignTokenContractParams{IdempotencyKey: idem}, "application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.TokenContractResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// CreatePoolKey calls POST /v1/token-contracts/{id}/keys. The plaintext
// api_key exists only in this response (shown once); the platform stores a
// hash and last-4 only.
func (c *Client) CreatePoolKey(ctx context.Context, contractID string, req api.PoolKeyCreateRequest) (*api.PoolKeyIssuedResponse, error) {
	creds, err := c.loadCredentials()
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
		return c.http.CreateTokenContractPoolKeyWithBody(ctx, contractID, &api.CreateTokenContractPoolKeyParams{IdempotencyKey: idem}, "application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.PoolKeyIssuedResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// ListPoolKeys calls GET /v1/token-contracts/{id}/keys (metadata only, no
// secret material).
func (c *Client) ListPoolKeys(ctx context.Context, contractID string) (*api.PoolKeyListResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.ListTokenContractPoolKeys(ctx, contractID, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.PoolKeyListResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// RevokePoolKey calls DELETE /v1/token-contracts/{id}/keys/{key_id} with a
// fresh idempotency key. Revocation also revokes the key's live sessions in
// the same server-side transaction.
func (c *Client) RevokePoolKey(ctx context.Context, contractID, keyID string) error {
	creds, err := c.loadCredentials()
	if err != nil {
		return err
	}
	idem, err := newIdempotencyKey(creds)
	if err != nil {
		return err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.RevokeTokenContractPoolKey(ctx, contractID, keyID, &api.RevokeTokenContractPoolKeyParams{IdempotencyKey: idem}, ed)
	})
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return &apiError{Status: status, Body: body}
	}
	return nil
}

// CreateTokenSession calls POST /v1/token/sessions with a fresh
// idempotency key. The plaintext qls_ session key exists only in this
// response (shown once); the platform stores a hash and last-4 only.
// strategy is "" (omit the field — the server default is cheapest) or one
// of cheapest | best_value | strongest (DESIGN §8.8/§10.3, decision D2:
// session-sticky — it applies at creation only and never changes for the
// session's TTL). The caller validates it locally.
func (c *Client) CreateTokenSession(ctx context.Context, poolKey, strategy string, deploymentID ...string) (*api.TokenSessionResponse, error) {
	req := api.TokenSessionCreateRequest{PoolKey: poolKey}
	if strategy != "" {
		s := api.TokenSessionCreateRequestStrategy(strategy)
		req.Strategy = &s
	}
	if len(deploymentID) > 0 {
		if d := strings.TrimSpace(deploymentID[0]); d != "" {
			req.DeploymentId = &d
		}
	}
	return c.createTokenSession(ctx, req)
}

// CreateTokenSessionAimed opens a probe session aimed at deploymentID with
// the requested TTL (B5-06: the prober reuses a session for up to 23 hours).
func (c *Client) CreateTokenSessionAimed(ctx context.Context, poolKey, deploymentID string, ttlSeconds int) (*api.TokenSessionResponse, error) {
	req := api.TokenSessionCreateRequest{PoolKey: poolKey}
	if d := strings.TrimSpace(deploymentID); d != "" {
		req.DeploymentId = &d
	}
	if ttlSeconds > 0 {
		t := ttlSeconds
		req.TtlSeconds = &t
	}
	return c.createTokenSession(ctx, req)
}

func (c *Client) createTokenSession(ctx context.Context, req api.TokenSessionCreateRequest) (*api.TokenSessionResponse, error) {
	creds, err := c.loadCredentials()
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
		return c.http.CreateTokenSessionWithBody(ctx, &api.CreateTokenSessionParams{IdempotencyKey: idem}, "application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.TokenSessionResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

func (a *App) newTokenCommand(opts *globalOptions) *cobra.Command {
	tokenCmd := &cobra.Command{
		Use:   "token",
		Short: "Token contracts (flow or plan), pool keys and inference sessions",
	}
	contractCmd := &cobra.Command{Use: "contract", Short: "Create, sign and inspect flow or plan token contracts"}
	keyCmd := &cobra.Command{Use: "key", Short: "Pool key lifecycle for token contracts"}

	// Signed plan-term bounds (DESIGN §4.1, IMPLEMENTATION §6.13) — the same
	// ranges the server enforces; checked locally so bad flags exit 2 before
	// any request is signed and sent.
	const (
		planQuotaMin       int64 = 1
		planQuotaCacheMin  int64 = 0
		planQuotaMax       int64 = 1_000_000_000_000
		planValidDaysMin         = 1
		planValidDaysMax         = 365
		planConcurrencyMin       = 1
		planConcurrencyMax       = 1024
		planContextMin           = 1
	)

	var (
		createRegion, createRecipe, createModel                 string
		createKind                                              string
		createQuotaIn, createQuotaOut, createQuotaCache         int64
		createValidDays, createMaxConcurrency, createMaxContext int
		createOverflowPolicy, createBenchmarkID                 string
	)
	createCmd := &cobra.Command{
		Use:   "create",
		Short: "Create a draft flow or plan token contract (no rental, no hold; plan price is server-computed and purchased at sign)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			regionID := strings.TrimSpace(createRegion)
			recipeID := strings.TrimSpace(createRecipe)
			model := strings.TrimSpace(createModel)
			if regionID == "" {
				return fmt.Errorf("--region is required")
			}
			if recipeID == "" {
				return fmt.Errorf("--recipe is required")
			}
			kind := strings.TrimSpace(createKind)
			if kind == "" {
				kind = "flow"
			}
			// --benchmark-id is plan-only too, so it is part of the plan-flag
			// combination check below.
			planFlags := []struct {
				name    string
				changed bool
			}{
				{"quota-in", cmd.Flags().Changed("quota-in")},
				{"quota-out", cmd.Flags().Changed("quota-out")},
				{"quota-cache", cmd.Flags().Changed("quota-cache")},
				{"valid-days", cmd.Flags().Changed("valid-days")},
				{"max-concurrency", cmd.Flags().Changed("max-concurrency")},
				{"max-context", cmd.Flags().Changed("max-context")},
				{"overflow-policy", cmd.Flags().Changed("overflow-policy")},
				{"benchmark-id", cmd.Flags().Changed("benchmark-id")},
			}
			switch kind {
			case "flow":
				for _, pf := range planFlags {
					if pf.changed {
						return errors.New(`plan flags (--quota-in, --quota-out, --quota-cache, --valid-days, --max-concurrency, --max-context, --overflow-policy, --benchmark-id) require --kind plan`)
					}
				}
			case "plan":
				for _, pf := range planFlags {
					if pf.name == "benchmark-id" {
						continue // optional: absent uses the workload's pinned benchmark
					}
					if !pf.changed {
						return fmt.Errorf("--%s is required with --kind plan", pf.name)
					}
				}
				if createQuotaIn < planQuotaMin || createQuotaIn > planQuotaMax {
					return fmt.Errorf("--quota-in must be between %d and %d", planQuotaMin, planQuotaMax)
				}
				if createQuotaOut < planQuotaMin || createQuotaOut > planQuotaMax {
					return fmt.Errorf("--quota-out must be between %d and %d", planQuotaMin, planQuotaMax)
				}
				if createQuotaCache < planQuotaCacheMin || createQuotaCache > planQuotaMax {
					return fmt.Errorf("--quota-cache must be between %d and %d", planQuotaCacheMin, planQuotaMax)
				}
				if createValidDays < planValidDaysMin || createValidDays > planValidDaysMax {
					return fmt.Errorf("--valid-days must be between %d and %d", planValidDaysMin, planValidDaysMax)
				}
				if createMaxConcurrency < planConcurrencyMin || createMaxConcurrency > planConcurrencyMax {
					return fmt.Errorf("--max-concurrency must be between %d and %d", planConcurrencyMin, planConcurrencyMax)
				}
				if createMaxContext < planContextMin {
					return fmt.Errorf("--max-context must be at least %d (the server caps it at the workload's ctx_in)", planContextMin)
				}
				if createOverflowPolicy != tokencontract.OverflowFlow && createOverflowPolicy != tokencontract.OverflowHardStop {
					return fmt.Errorf(`--overflow-policy must be %q or %q`, tokencontract.OverflowFlow, tokencontract.OverflowHardStop)
				}
			default:
				return fmt.Errorf(`--kind must be "flow" or "plan"`)
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			req := api.TokenContractCreateRequest{
				Kind: api.TokenContractCreateRequestKind(kind), Region: regionID, RecipeId: recipeID,
			}
			if model != "" {
				m := model
				req.Model = &m
			}
			if kind == "plan" {
				// The request carries the signed plan term only — the price
				// is server-computed and signed in (the client can never set
				// it), so no price field exists in the request.
				qin, qout, qcache := createQuotaIn, createQuotaOut, createQuotaCache
				vd, mc, mctx := createValidDays, createMaxConcurrency, createMaxContext
				op := api.TokenContractCreateRequestOverflowPolicy(createOverflowPolicy)
				req.QuotaIn = &qin
				req.QuotaOut = &qout
				req.QuotaCache = &qcache
				req.ValidDays = &vd
				req.MaxConcurrency = &mc
				req.MaxContext = &mctx
				req.OverflowPolicy = &op
				if benchmark := strings.TrimSpace(createBenchmarkID); benchmark != "" {
					b := benchmark
					req.BenchmarkId = &b
				}
			}
			res, err := client.CreateTokenContract(cmd.Context(), req)
			if err != nil {
				return a.fail(err)
			}
			return a.writeTokenContract(format, res)
		},
	}
	createCmd.Flags().StringVar(&createRegion, "region", "", "region (must match the agent's wallet region)")
	createCmd.Flags().StringVar(&createRecipe, "recipe", "", "recipe id, e.g. rc-12")
	createCmd.Flags().StringVar(&createModel, "model", "", "optional model pin (must match the recipe's model)")
	createCmd.Flags().StringVar(&createKind, "kind", "flow", `contract kind: "flow" (pay per token) or "plan" (prepaid quota; purchase happens at sign)`)
	createCmd.Flags().Int64Var(&createQuotaIn, "quota-in", 0, "plan only: signed input-token quota (1..1000000000000)")
	createCmd.Flags().Int64Var(&createQuotaOut, "quota-out", 0, "plan only: signed output-token quota (1..1000000000000)")
	createCmd.Flags().Int64Var(&createQuotaCache, "quota-cache", 0, "plan only: signed cache-token quota, 0 when unused (0..1000000000000)")
	createCmd.Flags().IntVar(&createValidDays, "valid-days", 0, "plan only: quota lifetime in days from signing (1..365)")
	createCmd.Flags().IntVar(&createMaxConcurrency, "max-concurrency", 0, "plan only: maximum active concurrent token sessions (1..1024)")
	createCmd.Flags().IntVar(&createMaxContext, "max-context", 0, "plan only: signed per-request context bound (capped by the workload's ctx_in)")
	createCmd.Flags().StringVar(&createOverflowPolicy, "overflow-policy", "", `plan only: overflow policy, "flow" (charge at the pinned usage price) or "hard_stop" (absorbed, plan throttled at zero remaining)`)
	createCmd.Flags().StringVar(&createBenchmarkID, "benchmark-id", "", "plan only: optional benchmark pin for the throughput guarantee (must match the workload's pinned benchmark; absent uses the workload's)")

	signCmd := &cobra.Command{
		Use:   "sign <contract_id>",
		Short: "Sign a draft token contract with this agent's key (the platform signs as lessor)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			contractID := strings.TrimSpace(args[0])
			if contractID == "" {
				return fmt.Errorf("contract id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.SignTokenContract(cmd.Context(), contractID)
			if err != nil {
				return a.fail(err)
			}
			return a.writeTokenContract(format, res)
		},
	}

	getCmd := &cobra.Command{
		Use:   "get <contract_id>",
		Short: "Get one token contract with its signatures",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			contractID := strings.TrimSpace(args[0])
			if contractID == "" {
				return fmt.Errorf("contract id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, _, err := client.GetTokenContract(cmd.Context(), contractID)
			if err != nil {
				return a.fail(err)
			}
			return a.writeTokenContract(format, res)
		},
	}
	contractCmd.AddCommand(createCmd, signCmd, getCmd)

	var (
		keyCreateOverlap int
		keyCreateExpires string
	)
	keyCreateCmd := &cobra.Command{
		Use:   "create <contract_id>",
		Short: "Create or rotate a contract pool key (plaintext shown once)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			contractID := strings.TrimSpace(args[0])
			if contractID == "" {
				return fmt.Errorf("contract id is required")
			}
			req := api.PoolKeyCreateRequest{}
			if cmd.Flags().Changed("overlap-seconds") {
				if keyCreateOverlap < 0 || keyCreateOverlap > 86400 {
					return fmt.Errorf("--overlap-seconds must be between 0 and 86400")
				}
				v := keyCreateOverlap
				req.OverlapSeconds = &v
			}
			if raw := strings.TrimSpace(keyCreateExpires); raw != "" {
				t, perr := time.Parse(time.RFC3339, raw)
				if perr != nil {
					return fmt.Errorf("--expires-at must be RFC3339")
				}
				if !t.After(a.Now()) {
					return fmt.Errorf("--expires-at must be in the future")
				}
				req.ExpiresAt = &t
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.CreatePoolKey(cmd.Context(), contractID, req)
			if err != nil {
				return a.fail(err)
			}
			return a.writePoolKeyIssued(format, res)
		},
	}
	keyCreateCmd.Flags().IntVar(&keyCreateOverlap, "overlap-seconds", 0, "rotation overlap window in seconds for previous active keys (0..86400; default: server default)")
	keyCreateCmd.Flags().StringVar(&keyCreateExpires, "expires-at", "", "optional RFC3339 expiry (must be in the future)")

	keyListCmd := &cobra.Command{
		Use:   "list <contract_id>",
		Short: "List pool key metadata for a token contract (no secrets)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			contractID := strings.TrimSpace(args[0])
			if contractID == "" {
				return fmt.Errorf("contract id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.ListPoolKeys(cmd.Context(), contractID)
			if err != nil {
				return a.fail(err)
			}
			return a.writePoolKeyList(format, res)
		},
	}

	keyRevokeCmd := &cobra.Command{
		Use:   "revoke <contract_id> <key_id>",
		Short: "Revoke a pool key immediately (its live sessions fail closed)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			contractID := strings.TrimSpace(args[0])
			keyID := strings.TrimSpace(args[1])
			if contractID == "" {
				return fmt.Errorf("contract id is required")
			}
			if keyID == "" {
				return fmt.Errorf("key id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			if err := client.RevokePoolKey(cmd.Context(), contractID, keyID); err != nil {
				return a.fail(err)
			}
			if format == "md" {
				_, err := fmt.Fprintf(a.Stdout, "Revoked pool key %s on contract %s\n", mdCell(keyID), mdCell(contractID))
				return err
			}
			return writeJSONLine(a.Stdout, map[string]string{
				"spec_version": "1.1",
				"status":       "revoked",
				"contract_id":  contractID,
				"key_id":       keyID,
			})
		},
	}
	keyCmd.AddCommand(keyCreateCmd, keyListCmd, keyRevokeCmd)

	var sessionPoolKey, sessionStrategy string
	sessionCmd := &cobra.Command{
		Use:   "session",
		Short: "Resolve a pool key to a short-lived inference session (session key shown once)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			poolKey := strings.TrimSpace(sessionPoolKey)
			if poolKey == "" {
				return fmt.Errorf("--pool-key is required")
			}
			// Pool keys are always qlk_-prefixed (shown once at creation).
			// The check is local guidance only; the error never echoes the
			// value the user passed.
			if !strings.HasPrefix(poolKey, "qlk_") {
				return errors.New("--pool-key must be a pool key (qlk_...) as shown at pool key creation")
			}
			// The routing strategy (DESIGN §8.8/§10.3, decision D2):
			// session-sticky, server-side default is cheapest. Validated
			// locally so a bad value exits 2 before anything is signed and
			// sent (the server answers the same 400 INVALID_INPUT).
			strategy := strings.TrimSpace(sessionStrategy)
			switch strategy {
			case "", "cheapest", "best_value", "strongest":
			default:
				return fmt.Errorf(`--strategy must be "cheapest", "best_value" or "strongest" (default cheapest)`)
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.CreateTokenSession(cmd.Context(), poolKey, strategy)
			if err != nil {
				return a.fail(err)
			}
			return a.writeTokenSession(format, res)
		},
	}
	sessionCmd.Flags().StringVar(&sessionPoolKey, "pool-key", "", "pool key (qlk_...) to resolve")
	sessionCmd.Flags().StringVar(&sessionStrategy, "strategy", "", "routing strategy: cheapest (default) | best_value | strongest — session-sticky (DESIGN §8.8, decision D2)")

	tokenCmd.AddCommand(contractCmd, keyCmd, sessionCmd)
	return tokenCmd
}

// writePlanTermMD renders the plan term of a kind-plan contract (present in
// the body from draft — the server-computed price is shown in the draft and
// signed in at sign; purchase happens at sign; DESIGN §4.1/§10.3). The
// heading reflects the contract state: drafts are not signed yet. Money
// stays an exact decimal string (SI-1); the guarantee floors in the contract
// body are the signed values.
func writePlanTermMD(b *strings.Builder, r *api.TokenContractResponse) {
	p := r.Contract.Plan
	state := "signed"
	priceNote := " (server-computed; signed and purchased at sign)"
	if r.State == "draft" {
		state = "draft"
		priceNote = " (server-computed, signed at sign; purchase happens at sign)"
	}
	fmt.Fprintf(b, "\n## Plan term (%s)\n\n- Price: %s %s%s\n",
		state, mdCell(p.Price.Amount), mdCell(p.Price.Currency), priceNote)
	fmt.Fprintf(b, "- Quota: in %d / out %d / cache %d\n- Valid days: %d\n- Max concurrency: %d\n- Max context: %d\n- Overflow policy: %s\n",
		p.Quota.In, p.Quota.Out, p.Quota.Cache, p.ValidDays, p.MaxConcurrency, p.MaxContext, mdCell(string(p.OverflowPolicy)))
	fmt.Fprintf(b, "- Throughput guarantee: window %d min, benchmark %s (min decode %s tok/s, max TTFT %s ms)\n",
		p.ThroughputGuarantee.WindowMinutes, mdCell(p.ThroughputGuarantee.BenchmarkId),
		strconv.FormatFloat(float64(p.ThroughputGuarantee.MinDecodeTokS), 'f', -1, 32),
		strconv.FormatFloat(float64(p.ThroughputGuarantee.MaxTtftMs), 'f', -1, 32))
}

// writePlanStateMD renders the purchased plan state of a signed kind-plan
// contract (plan_quotas counters, lifetime, guarantee, refund — DESIGN
// §10.3). All money and guarantee figures are exact decimal strings (SI-1).
func writePlanStateMD(b *strings.Builder, r *api.TokenContractResponse) {
	ps := r.PlanState
	fmt.Fprintf(b, "\n## Plan state\n\n- Purchased at: %s\n- Valid until: %s\n",
		ps.PurchasedAt.UTC().Format(time.RFC3339), ps.ValidUntil.UTC().Format(time.RFC3339))
	fmt.Fprintf(b, "- Quota remaining: in %d/%d, out %d/%d, cache %d/%d\n",
		ps.QuotaInRemaining, ps.QuotaInTotal, ps.QuotaOutRemaining, ps.QuotaOutTotal,
		ps.QuotaCacheRemaining, ps.QuotaCacheTotal)
	throttled := "no"
	if ps.Throttled {
		// Gateway-only: session admission still accepts sessions for a
		// throttled plan; the gateway answers 429 CAP_REACHED to requests
		// from the plan's sessions until settlement (the flag clears at
		// settlement — B2-05/B2-06).
		throttled = "yes (zero remaining; requests from this plan's sessions get 429 CAP_REACHED until settlement)"
	}
	fmt.Fprintf(b, "- Throttled: %s\n- Overflow policy: %s\n- Max concurrency: %d\n- Max context: %d\n",
		throttled, mdCell(string(ps.OverflowPolicy)), ps.MaxConcurrency, ps.MaxContext)
	if g := ps.Guarantee; g != nil {
		line := fmt.Sprintf("- Guarantee: window %d min", g.WindowMinutes)
		if g.BenchmarkId != nil {
			line += fmt.Sprintf(", benchmark %s", mdCell(*g.BenchmarkId))
		}
		if g.MinDecodeTokS != nil {
			line += fmt.Sprintf(", min decode %s tok/s", mdCell(*g.MinDecodeTokS))
		}
		if g.MaxTtftMs != nil {
			line += fmt.Sprintf(", max TTFT %s ms", mdCell(*g.MaxTtftMs))
		}
		if g.CreditTiers != nil {
			tiers := make([]string, 0, len(*g.CreditTiers))
			for _, t := range *g.CreditTiers {
				tiers = append(tiers, fmt.Sprintf("%s≥%s→%d%%", mdCell(string(t.Metric)), mdCell(t.Threshold), t.CreditPct))
			}
			line += "; credit tiers " + strings.Join(tiers, ", ")
		}
		b.WriteString(line + "\n")
	}
	if ps.RefundedAt != nil {
		amount := ""
		if ps.RefundAmount != nil {
			amount = fmt.Sprintf(" — %s %s", mdCell(ps.RefundAmount.Amount), mdCell(ps.RefundAmount.Currency))
		}
		fmt.Fprintf(b, "- Refunded at: %s%s (unused quota refunded pro-rata)\n",
			ps.RefundedAt.UTC().Format(time.RFC3339), amount)
	}
}

func (a *App) writeTokenContract(format string, r *api.TokenContractResponse) error {
	if format == "md" {
		ledgerSeq := int64(0)
		if r.LedgerSeq != nil {
			ledgerSeq = int64(*r.LedgerSeq)
		}
		var b strings.Builder
		fmt.Fprintf(&b, "# Token contract %s\n\n- Kind: %s\n- State: %s\n- Region: %s\n- Model: %s\n- Recipe: %s\n- Usage price: %s (%s)\n- Hash: %s\n- Ledger seq: %d\n",
			mdCell(r.ContractId), mdCell(string(r.Kind)), mdCell(r.State), mdCell(r.Contract.Region),
			mdCell(r.Contract.Workload.Model), mdCell(r.Contract.Workload.RecipeId),
			mdCell(r.Contract.Pricing.Usage.PriceRef), mdCell(r.Contract.Pricing.Usage.Unit),
			mdCell(r.ContractHash), ledgerSeq)
		if r.Contract.Plan != nil {
			writePlanTermMD(&b, r)
		}
		if r.PlanState != nil {
			writePlanStateMD(&b, r)
		}
		if r.State == "draft" {
			fmt.Fprintf(&b, "\nNext: `butler token contract sign %s`\n", mdCell(r.ContractId))
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writePoolKeyIssued(format string, r *api.PoolKeyIssuedResponse) error {
	if format == "md" {
		expires := "not set (until revoked)"
		if r.ExpiresAt != nil {
			expires = r.ExpiresAt.UTC().Format(time.RFC3339)
		}
		overlap := "server default"
		if r.OverlapSeconds != nil {
			overlap = strconv.Itoa(*r.OverlapSeconds) + " s"
		}
		_, err := fmt.Fprintf(a.Stdout,
			"# Pool key %s\n\n- Contract: %s\n- Region: %s\n- Scope: %s\n- Last4: %s\n- Created: %s\n- Expires: %s\n- Overlap: %s\n\n**API key (shown once — store it now; it is never returned again and is not logged):** `%s`\n\nResolve inference sessions with `butler token session --pool-key <key>`.\n",
			mdCell(r.KeyId), mdCell(r.ContractId), mdCell(r.Region), mdCell(string(r.ScopeKind)),
			mdCell(r.Last4), r.CreatedAt.UTC().Format(time.RFC3339), mdCell(expires), mdCell(overlap),
			mdCell(r.ApiKey))
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writePoolKeyList(format string, r *api.PoolKeyListResponse) error {
	if format == "md" {
		var b strings.Builder
		fmt.Fprintf(&b, "# Pool keys for %s\n\n", mdCell(r.ContractId))
		b.WriteString("| Key | Scope | Last4 | Status | Created | Expires |\n")
		b.WriteString("|---|---|---|---|---|---|\n")
		for _, k := range r.Keys {
			expires := ""
			if k.ExpiresAt != nil {
				expires = k.ExpiresAt.UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				mdCell(k.KeyId), mdCell(string(k.ScopeKind)), mdCell(k.Last4), mdCell(k.Status),
				k.CreatedAt.UTC().Format(time.RFC3339), mdCell(expires))
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, r)
}

func (a *App) writeTokenSession(format string, r *api.TokenSessionResponse) error {
	if format == "md" {
		// B4-02: the routing outcome (strategy is the server-echoed value —
		// decision D2 session-sticky; score_components/reasons stay in the
		// JSON output, the md keeps the OpenAI export focus).
		strategy := ""
		if r.Strategy != nil {
			strategy = "\n- Strategy: " + string(*r.Strategy)
		}
		_, err := fmt.Fprintf(a.Stdout,
			"# Token session %s\n\n- Contract: %s\n- Model: %s%s- Node URL: %s\n- Expires at: %s (TTL %d s)\n\n**Session key shown once — store it now; it is never returned again and is not logged.**\n\nOpenAI-compatible export:\n\n```\nexport OPENAI_BASE_URL=%s\nexport OPENAI_API_KEY=%s\n```\n\nThe session lives until expiry; resolve a new one with `butler token session --pool-key <pool key>`.\n",
			mdCell(r.SessionId), mdCell(r.ContractId), mdCell(r.Model), strategy, mdCell(r.NodeUrl),
			r.ExpiresAt.UTC().Format(time.RFC3339), r.SessionTtlSeconds,
			mdCell(r.NodeUrl), mdCell(r.SessionKey))
		return err
	}
	return writeJSONLine(a.Stdout, r)
}
