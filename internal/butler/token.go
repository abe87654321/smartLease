package butler

// Token flow CLI shim (v1.2 Tier 2, B1): flow token contracts, contract
// pool keys and per-session inference resolution (DESIGN.md §3.5, §4.1,
// §8.6, §10.3). Every write carries a fresh per-agent idempotency key;
// show-once secrets (pool api_key, session key) are printed to stdout only
// and are never logged or persisted by the CLI.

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

// GetTokenContract calls GET /v1/token-contracts/{id}.
func (c *Client) GetTokenContract(ctx context.Context, contractID string) (*api.TokenContractResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetTokenContract(ctx, contractID, ed)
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

// apiTokenContractToTokenContract maps the API contract body onto the
// tokencontract package type so the CLI recomputes the exact RFC 8785 (JCS)
// hash the platform uses. Signatures are dropped: the body hash excludes
// the signatures object.
func apiTokenContractToTokenContract(a api.TokenContract) tokencontract.TokenContract {
	return tokencontract.TokenContract{
		ContractID:  a.ContractId,
		SpecVersion: a.SpecVersion,
		Kind:        string(a.Kind),
		Region:      a.Region,
		Currency:    a.Currency,
		Parties: tokencontract.Parties{
			Wallet:     a.Parties.Wallet,
			Agent:      a.Parties.Agent,
			AgentKeyFP: a.Parties.AgentKeyFp,
			Platform:   a.Parties.Platform,
		},
		Authorization: tokencontract.Authorization{
			PolicyRef:     a.Authorization.PolicyRef,
			PolicyVersion: a.Authorization.PolicyVersion,
			PolicyHash:    a.Authorization.PolicyHash,
			ApprovedBy:    a.Authorization.ApprovedBy,
		},
		Workload: tokencontract.Workload{
			Model:         a.Workload.Model,
			Quant:         a.Workload.Quant,
			Engine:        a.Workload.Engine,
			RecipeID:      a.Workload.RecipeId,
			EngineImage:   a.Workload.EngineImage,
			EngineVersion: a.Workload.EngineVersion,
			CtxIn:         a.Workload.CtxIn,
			CtxOut:        a.Workload.CtxOut,
			BenchmarkID:   a.Workload.BenchmarkId,
		},
		Pricing: tokencontract.Pricing{
			Usage: tokencontract.Usage{
				Enabled:  a.Pricing.Usage.Enabled,
				PriceRef: a.Pricing.Usage.PriceRef,
				Unit:     a.Pricing.Usage.Unit,
			},
		},
	}
}

// SignTokenContract fetches the contract, recomputes the JCS body hash
// locally (failing closed when it differs from the server-reported hash or
// the body does not validate) and POSTs the agent's Ed25519 lessee
// signature over the 32-byte hash with a fresh idempotency key. The platform
// verifies the signature, signs as lessor and anchors the contract in the
// region ledger.
func (c *Client) SignTokenContract(ctx context.Context, contractID string) (*api.TokenContractResponse, error) {
	detail, err := c.GetTokenContract(ctx, contractID)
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
	localHash, err := tokencontract.Hash(apiTokenContractToTokenContract(detail.Contract))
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
func (c *Client) CreateTokenSession(ctx context.Context, poolKey string) (*api.TokenSessionResponse, error) {
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	idem, err := newIdempotencyKey(creds)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		payload, err := json.Marshal(api.TokenSessionCreateRequest{PoolKey: poolKey})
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
		Short: "Flow token contracts, pool keys and inference sessions (pay per token)",
	}
	contractCmd := &cobra.Command{Use: "contract", Short: "Create, sign and inspect flow token contracts"}
	keyCmd := &cobra.Command{Use: "key", Short: "Pool key lifecycle for token contracts"}

	var (
		createRegion, createRecipe, createModel string
	)
	createCmd := &cobra.Command{
		Use:   "create",
		Short: "Create a draft flow token contract (no rental, no hold)",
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
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			req := api.TokenContractCreateRequest{
				Kind: api.TokenContractCreateRequestKindFlow, Region: regionID, RecipeId: recipeID,
			}
			if model != "" {
				m := model
				req.Model = &m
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
			res, err := client.GetTokenContract(cmd.Context(), contractID)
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

	var sessionPoolKey string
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
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.CreateTokenSession(cmd.Context(), poolKey)
			if err != nil {
				return a.fail(err)
			}
			return a.writeTokenSession(format, res)
		},
	}
	sessionCmd.Flags().StringVar(&sessionPoolKey, "pool-key", "", "pool key (qlk_...) to resolve")

	tokenCmd.AddCommand(contractCmd, keyCmd, sessionCmd)
	return tokenCmd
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
		_, err := fmt.Fprintf(a.Stdout,
			"# Token session %s\n\n- Contract: %s\n- Model: %s\n- Node URL: %s\n- Expires at: %s (TTL %d s)\n\n**Session key shown once — store it now; it is never returned again and is not logged.**\n\nOpenAI-compatible export:\n\n```\nexport OPENAI_BASE_URL=%s\nexport OPENAI_API_KEY=%s\n```\n\nThe session lives until expiry; resolve a new one with `butler token session --pool-key <pool key>`.\n",
			mdCell(r.SessionId), mdCell(r.ContractId), mdCell(r.Model), mdCell(r.NodeUrl),
			r.ExpiresAt.UTC().Format(time.RFC3339), r.SessionTtlSeconds,
			mdCell(r.NodeUrl), mdCell(r.SessionKey))
		return err
	}
	return writeJSONLine(a.Stdout, r)
}
