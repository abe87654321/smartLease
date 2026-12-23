package butler

// Market board, evidence and route-choice CLI and client support
// (docs/PERFORMANCE-BILLBOARD-BUILD.md B5-13). All reads/writes go through
// the signed control-plane client; third-party text in markdown output is
// escaped with mdCell.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/ql/compute-lease/api"
)

// ValidMarketRequestType reports whether raw is empty (server default chat)
// or one of the standard probe request types.
func ValidMarketRequestType(raw string) bool {
	switch strings.TrimSpace(raw) {
	case "", "chat", "coding", "long_doc":
		return true
	default:
		return false
	}
}

// ValidMarketSort reports whether raw is empty (server default answer_time)
// or one of the billboard sort columns.
func ValidMarketSort(raw string) bool {
	switch strings.TrimSpace(raw) {
	case "", "answer_time", "first_word", "writing_speed", "slow_case", "price":
		return true
	default:
		return false
	}
}

func decodeMarketResponse(status int, body []byte, dst any) error {
	if status != http.StatusOK {
		return &apiError{Status: status, Body: body}
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return &apiError{Status: status, Body: body}
	}
	return nil
}

func marketBoardParams(requestType, sort, recipeID string) *api.GetMarketBoardParams {
	params := &api.GetMarketBoardParams{}
	if v := strings.TrimSpace(requestType); v != "" {
		rt := api.GetMarketBoardParamsRequestType(v)
		params.RequestType = &rt
	}
	if v := strings.TrimSpace(sort); v != "" {
		s := api.GetMarketBoardParamsSort(v)
		params.Sort = &s
	}
	if v := strings.TrimSpace(recipeID); v != "" {
		params.RecipeId = &v
	}
	return params
}

// GetMarketBoard calls GET /v1/market/models/{model}/board.
func (c *Client) GetMarketBoard(ctx context.Context, model, requestType, sort, recipeID string) (*api.MarketBoardResponse, error) {
	model = strings.TrimSpace(model)
	if model == "" {
		return nil, errors.New("butler: model is required")
	}
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	params := marketBoardParams(requestType, sort, recipeID)
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetMarketBoard(ctx, model, params, ed)
	})
	if err != nil {
		return nil, err
	}
	var out api.MarketBoardResponse
	if err := decodeMarketResponse(status, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WatchMarketBoard opens GET /v1/market/models/{model}/stream and invokes
// onBoard for every `board` SSE event until the stream closes or ctx ends.
func (c *Client) WatchMarketBoard(ctx context.Context, model, requestType, sort string, onBoard func(api.MarketBoardResponse) error) error {
	model = strings.TrimSpace(model)
	if model == "" {
		return errors.New("butler: model is required")
	}
	if onBoard == nil {
		return errors.New("butler: market board callback is required")
	}
	creds, err := c.loadCredentials()
	if err != nil {
		return err
	}
	if creds.needsRefresh(c.now()) {
		if err := c.refreshIfNeeded(ctx, &creds, ""); err != nil {
			return err
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		resp, err := c.openMarketStream(ctx, creds, model, requestType, sort)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return &networkError{err: err}
		}
		if resp.StatusCode != http.StatusOK {
			status, body, rerr := readResponse(resp)
			if rerr != nil {
				return rerr
			}
			if status == http.StatusUnauthorized && errorCode(body) == "TOKEN_EXPIRED" && attempt == 0 && creds.RefreshToken != "" {
				stale := creds.AccessToken
				if err := c.refreshIfNeeded(ctx, &creds, stale); err != nil {
					return err
				}
				continue
			}
			return &apiError{Status: status, Body: body}
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			return &networkError{err: fmt.Errorf("unexpected market stream content type %q", ct)}
		}
		parseErr := parseMarketBoardStream(ctx, resp.Body, onBoard)
		_ = resp.Body.Close()
		return parseErr
	}
	return &networkError{err: errors.New("market stream token refresh retry exhausted")}
}

func (c *Client) openMarketStream(ctx context.Context, creds Credentials, model, requestType, sort string) (*http.Response, error) {
	path := "/v1/market/models/" + url.PathEscape(model) + "/stream"
	q := url.Values{}
	if v := strings.TrimSpace(requestType); v != "" {
		q.Set("request_type", v)
	}
	if v := strings.TrimSpace(sort); v != "" {
		q.Set("sort", v)
	}
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return nil, err
	}
	priv, err := creds.privateKey()
	if err != nil {
		return nil, err
	}
	editor := c.signedEditor(priv, creds.AgentID, creds.AccessToken)
	if err := editor(ctx, req); err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	hc := c.streamHTTP
	if hc == nil {
		hc = &http.Client{Timeout: 0}
	}
	return hc.Do(req)
}

func parseMarketBoardStream(ctx context.Context, body io.Reader, onBoard func(api.MarketBoardResponse) error) error {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 64*1024), 16<<20)
	var (
		frameEvent string
		dataLines  []string
	)
	dispatch := func() error {
		defer func() {
			frameEvent = ""
			dataLines = nil
		}()
		if len(dataLines) == 0 {
			return nil
		}
		if frameEvent != "" && frameEvent != "board" {
			return nil
		}
		raw := strings.Join(dataLines, "\n")
		var board api.MarketBoardResponse
		if err := json.Unmarshal([]byte(raw), &board); err != nil {
			return &networkError{err: errors.New("butler: invalid market board stream frame")}
		}
		return onBoard(board)
	}
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if err := dispatch(); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimPrefix(value, " ")
		switch field {
		case "event":
			frameEvent = value
		case "data":
			dataLines = append(dataLines, value)
		}
	}
	if err := scanner.Err(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &networkError{err: err}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}

// GetMarketEvidence calls GET /v1/market/offers/{offer_id}/evidence.
func (c *Client) GetMarketEvidence(ctx context.Context, offerID, requestType string, after *int64, limit *int) (*api.MarketEvidenceResponse, error) {
	offerID = strings.TrimSpace(offerID)
	if offerID == "" {
		return nil, errors.New("butler: offer_id is required")
	}
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	params := &api.GetMarketOfferEvidenceParams{}
	if v := strings.TrimSpace(requestType); v != "" {
		rt := api.GetMarketOfferEvidenceParamsRequestType(v)
		params.RequestType = &rt
	}
	if after != nil {
		v := *after
		params.After = &v
	}
	if limit != nil {
		v := *limit
		params.Limit = &v
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetMarketOfferEvidence(ctx, offerID, params, ed)
	})
	if err != nil {
		return nil, err
	}
	var out api.MarketEvidenceResponse
	if err := decodeMarketResponse(status, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetMarketChanges calls GET /v1/market/models/{model}/changes.
func (c *Client) GetMarketChanges(ctx context.Context, model, requestType string, before *int64, limit *int) (*api.MarketChangesResponse, error) {
	model = strings.TrimSpace(model)
	if model == "" {
		return nil, errors.New("butler: model is required")
	}
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	params := &api.GetMarketModelChangesParams{}
	if v := strings.TrimSpace(requestType); v != "" {
		rt := api.GetMarketModelChangesParamsRequestType(v)
		params.RequestType = &rt
	}
	if before != nil {
		v := *before
		params.Before = &v
	}
	if limit != nil {
		v := *limit
		params.Limit = &v
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetMarketModelChanges(ctx, model, params, ed)
	})
	if err != nil {
		return nil, err
	}
	var out api.MarketChangesResponse
	if err := decodeMarketResponse(status, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetRoutePreference calls GET /v1/token-contracts/{id}/route-preference.
func (c *Client) GetRoutePreference(ctx context.Context, contractID string) (*api.RoutePreferenceResponse, error) {
	contractID = strings.TrimSpace(contractID)
	if contractID == "" {
		return nil, errors.New("butler: contract_id is required")
	}
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.GetRoutePreference(ctx, contractID, ed)
	})
	if err != nil {
		return nil, err
	}
	var out api.RoutePreferenceResponse
	if err := decodeMarketResponse(status, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PutRoutePreference calls PUT /v1/token-contracts/{id}/route-preference with
// a fresh per-agent idempotency key. It never sets owner_locked (the schema
// has no such field).
func (c *Client) PutRoutePreference(ctx context.Context, contractID string, req api.RoutePreferenceUpdateRequest) (*api.RoutePreferenceResponse, error) {
	contractID = strings.TrimSpace(contractID)
	if contractID == "" {
		return nil, errors.New("butler: contract_id is required")
	}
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
		return c.http.PutRoutePreferenceWithBody(ctx, contractID,
			&api.PutRoutePreferenceParams{IdempotencyKey: api.IdempotencyKey(idem)},
			"application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	var out api.RoutePreferenceResponse
	if err := decodeMarketResponse(status, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListRouteChanges calls GET /v1/token-contracts/{id}/route-changes for one
// page (newest first). A nil before/limit leaves the server default.
func (c *Client) ListRouteChanges(ctx context.Context, contractID string, before *int64, limit *int) (*api.RouteChangesResponse, error) {
	contractID = strings.TrimSpace(contractID)
	if contractID == "" {
		return nil, errors.New("butler: contract_id is required")
	}
	creds, err := c.loadCredentials()
	if err != nil {
		return nil, err
	}
	params := &api.ListRouteChangesParams{}
	if before != nil {
		v := *before
		params.Before = &v
	}
	if limit != nil {
		v := *limit
		params.Limit = &v
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.ListRouteChanges(ctx, contractID, params, ed)
	})
	if err != nil {
		return nil, err
	}
	var out api.RouteChangesResponse
	if err := decodeMarketResponse(status, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAllRouteChanges reads every page of a contract's route trail and
// returns one combined response (full rows, newest first).
func (c *Client) ListAllRouteChanges(ctx context.Context, contractID string) (*api.RouteChangesResponse, error) {
	all := make([]api.RouteChange, 0)
	var firstSpec api.SpecVersion
	var firstContract string
	var before *int64
	seen := map[int64]bool{}
	for {
		page, err := c.ListRouteChanges(ctx, contractID, before, nil)
		if err != nil {
			return nil, err
		}
		if firstSpec == "" {
			firstSpec = page.SpecVersion
			firstContract = page.ContractId
		}
		all = append(all, page.Changes...)
		if !page.HasMore {
			break
		}
		next := page.NextBefore
		if next <= 0 || seen[next] {
			break
		}
		seen[next] = true
		before = &next
	}
	if firstSpec == "" {
		firstSpec = api.N11
	}
	if firstContract == "" {
		firstContract = strings.TrimSpace(contractID)
	}
	return &api.RouteChangesResponse{
		SpecVersion: firstSpec,
		ContractId:  firstContract,
		Changes:     all,
		HasMore:     false,
		NextBefore:  0,
	}, nil
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func msText(v *int64) string {
	if v == nil {
		return "-"
	}
	return strconv.FormatInt(*v, 10)
}

func (a *App) newMarketCommand(opts *globalOptions) *cobra.Command {
	marketCmd := &cobra.Command{
		Use:   "market",
		Short: "Provider performance board, evidence and change trail",
	}

	// board <model> --request-type --sort --watch
	{
		var requestType, sortBy string
		var watch bool
		boardCmd := &cobra.Command{
			Use:   "board <model>",
			Short: "Show the ranked provider board for one model",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				format, err := opts.resolvedFormat()
				if err != nil {
					return err
				}
				model := strings.TrimSpace(args[0])
				if model == "" {
					return errors.New("model is required")
				}
				if !ValidMarketRequestType(requestType) {
					return errors.New(`--request-type must be "chat", "coding" or "long_doc"`)
				}
				if !ValidMarketSort(sortBy) {
					return errors.New(`--sort must be "answer_time", "first_word", "writing_speed", "slow_case" or "price"`)
				}
				if watch {
					client, err := a.newClient(*opts)
					if err != nil {
						return err
					}
					return a.watchMarketBoard(cmd.Context(), client, model, requestType, sortBy, format)
				}
				client, err := a.newClient(*opts)
				if err != nil {
					return err
				}
				res, err := client.GetMarketBoard(cmd.Context(), model, requestType, sortBy, "")
				if err != nil {
					return a.fail(err)
				}
				return a.writeMarketBoard(format, res)
			},
		}
		boardCmd.Flags().StringVar(&requestType, "request-type", "", "request type: chat (default), coding or long_doc")
		boardCmd.Flags().StringVar(&sortBy, "sort", "", "ranking column: answer_time (default), first_word, writing_speed, slow_case or price")
		boardCmd.Flags().BoolVar(&watch, "watch", false, "stream board updates over Server-Sent Events")
		marketCmd.AddCommand(boardCmd)
	}

	// why <offer_id> [--request-type --after --limit]
	{
		var offerID, requestType string
		var after int64
		var limit int
		whyCmd := &cobra.Command{
			Use:   "why <offer_id>",
			Short: "Show the evidence behind one board row",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				format, err := opts.resolvedFormat()
				if err != nil {
					return err
				}
				offerID = strings.TrimSpace(args[0])
				if offerID == "" {
					return errors.New("offer_id is required")
				}
				if !strings.HasPrefix(offerID, "of_") {
					return errors.New("offer_id must be a market offer id (of_...)")
				}
				if !ValidMarketRequestType(requestType) {
					return errors.New(`--request-type must be "chat", "coding" or "long_doc"`)
				}
				if cmd.Flags().Changed("after") && after < 0 {
					return errors.New("--after must be non-negative")
				}
				if cmd.Flags().Changed("limit") && (limit < 1 || limit > 100) {
					return errors.New("--limit must be between 1 and 100")
				}
				var afterPtr *int64
				if cmd.Flags().Changed("after") {
					v := after
					afterPtr = &v
				}
				var limitPtr *int
				if cmd.Flags().Changed("limit") {
					v := limit
					limitPtr = &v
				}
				client, err := a.newClient(*opts)
				if err != nil {
					return err
				}
				res, err := client.GetMarketEvidence(cmd.Context(), offerID, requestType, afterPtr, limitPtr)
				if err != nil {
					return a.fail(err)
				}
				return a.writeMarketEvidence(format, res)
			},
		}
		whyCmd.Flags().StringVar(&requestType, "request-type", "", "request type: chat (default), coding or long_doc")
		whyCmd.Flags().Int64Var(&after, "after", 0, "last seen check id cursor")
		whyCmd.Flags().IntVar(&limit, "limit", 0, "page size (1-100)")
		marketCmd.AddCommand(whyCmd)
	}

	// changes <model> [--request-type --before --limit]
	{
		var requestType string
		var before int64
		var limit int
		changesCmd := &cobra.Command{
			Use:   "changes <model>",
			Short: "Show the board change trail for one model",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				format, err := opts.resolvedFormat()
				if err != nil {
					return err
				}
				model := strings.TrimSpace(args[0])
				if model == "" {
					return errors.New("model is required")
				}
				if !ValidMarketRequestType(requestType) {
					return errors.New(`--request-type must be "chat", "coding" or "long_doc"`)
				}
				if cmd.Flags().Changed("before") && before < 0 {
					return errors.New("--before must be non-negative")
				}
				if cmd.Flags().Changed("limit") && (limit < 1 || limit > 100) {
					return errors.New("--limit must be between 1 and 100")
				}
				var beforePtr *int64
				if cmd.Flags().Changed("before") {
					v := before
					beforePtr = &v
				}
				var limitPtr *int
				if cmd.Flags().Changed("limit") {
					v := limit
					limitPtr = &v
				}
				client, err := a.newClient(*opts)
				if err != nil {
					return err
				}
				res, err := client.GetMarketChanges(cmd.Context(), model, requestType, beforePtr, limitPtr)
				if err != nil {
					return a.fail(err)
				}
				return a.writeMarketChanges(format, res)
			},
		}
		changesCmd.Flags().StringVar(&requestType, "request-type", "", "request type: chat (default), coding or long_doc")
		changesCmd.Flags().Int64Var(&before, "before", 0, "return rows with id strictly less than this cursor")
		changesCmd.Flags().IntVar(&limit, "limit", 0, "page size (1-100)")
		marketCmd.AddCommand(changesCmd)
	}
	return marketCmd
}

func (a *App) watchMarketBoard(ctx context.Context, client *Client, model, requestType, sortBy, format string) error {
	const reconnectDelay = time.Second
	for {
		if ctx.Err() != nil {
			return nil
		}
		err := client.WatchMarketBoard(ctx, model, requestType, sortBy, func(board api.MarketBoardResponse) error {
			return a.writeMarketBoard(format, &board)
		})
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				return nil
			}
			var apiErr *apiError
			if errors.As(err, &apiErr) {
				if apiErr.Status == http.StatusTooManyRequests || apiErr.Status >= http.StatusInternalServerError {
					a.Sleep(reconnectDelay)
					continue
				}
				return a.fail(err)
			}
			var netErr *networkError
			if errors.As(err, &netErr) {
				a.Sleep(reconnectDelay)
				continue
			}
			return a.fail(err)
		}
		if ctx.Err() != nil {
			return nil
		}
		a.Sleep(reconnectDelay)
	}
}

func (a *App) writeMarketBoard(format string, r *api.MarketBoardResponse) error {
	if format != "md" {
		return writeJSONLine(a.Stdout, r)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Market board: %s\n\n- Region: %s\n- Request type: %s\n- Sort: %s\n",
		mdCell(r.Model), mdCell(r.Region), mdCell(string(r.RequestType)), mdCell(string(r.Sort)))
	for _, v := range r.Variants {
		computed := "-"
		if v.ComputedAt != nil {
			computed = v.ComputedAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(&b, "\n## Variant %s (%s)\n\n- Snapshot: %d\n- Computed at: %s\n- Settings version: %s\n- Stale: %s\n\n",
			mdCell(v.RecipeId), mdCell(v.Quant), v.SnapshotId, computed, mdCell(v.SettingsVersion), yesNo(v.Stale))
		b.WriteString("| Rank | Offer | Provider | Typical ms | Slow case ms | Success | Price | State | Status | Recommended | Current | Reasons |\n")
		b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|\n")
		for _, row := range v.Rows {
			rank := "-"
			if row.Tied {
				rank = "Tied"
			} else if row.Rank != nil {
				rank = strconv.Itoa(*row.Rank)
			}
			reasons := make([]string, 0, len(row.Reasons))
			for _, rs := range row.Reasons {
				reasons = append(reasons, rs.Text)
			}
			price := strings.TrimSpace(row.Price.Amount + " " + row.Price.Currency)
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
				mdCell(rank), mdCell(row.OfferId), mdCell(row.Provider.Text),
				msText(row.TypicalMs), msText(row.SlowCaseMs), mdCell(row.SuccessPct), mdCell(price),
				mdCell(string(row.State)), mdCell(string(row.Status)),
				yesNo(row.Recommended), yesNo(row.Current), mdCell(strings.Join(reasons, "; ")))
		}
	}
	_, err := io.WriteString(a.Stdout, b.String())
	return err
}

func (a *App) writeMarketEvidence(format string, r *api.MarketEvidenceResponse) error {
	if format != "md" {
		return writeJSONLine(a.Stdout, r)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Evidence for %s\n\n- Model: %s\n- Region: %s\n- Recipe: %s\n- Request type: %s\n- Provider: %s\n- Platform: %s\n- Node class: %s\n- Nodes: %d/%d up\n- Snapshot: %d\n",
		mdCell(r.OfferId), mdCell(r.Model), mdCell(r.Region), mdCell(r.RecipeId),
		mdCell(string(r.RequestType)), mdCell(r.Provider.Text), yesNo(r.Platform),
		mdCell(r.NodeClass), r.NodesUp, r.NodeCount, r.SnapshotId)
	computed := "-"
	if r.ComputedAt != nil {
		computed = r.ComputedAt.UTC().Format(time.RFC3339)
	}
	fmt.Fprintf(&b, "- Computed at: %s\n- Stale: %s\n", computed, yesNo(r.Stale))
	fmt.Fprintf(&b, "\n## Settings\n\n- Version: %s\n- Min gap: %s%%\n- Min rounds: %d\n- Max failure rate: %s%%\n- Leader hold minutes: %d\n- Slow case margin: %s%%\n- Model check max age hours: %d\n- Require model check: %s\n",
		mdCell(r.Settings.Version), mdCell(r.Settings.MinGapPct), r.Settings.MinRounds,
		mdCell(r.Settings.MaxFailureRatePct), r.Settings.LeaderHoldMinutes,
		mdCell(r.Settings.SlowCaseMarginPct), r.Settings.ModelCheckMaxAgeHours,
		yesNo(r.Settings.RequireModelCheck))
	d := r.Definitions
	fmt.Fprintf(&b, "\n## Definitions\n\n- Request type: %s\n- Tokens in: %d\n- Tokens out: %d\n- Interval seconds: %d\n- Window seconds: %d\n- Rounds: %d\n- Timeout seconds: %d\n",
		mdCell(d.RequestType), d.TokensIn, d.TokensOut, d.IntervalSeconds,
		d.WindowSeconds, d.Rounds, d.TimeoutSeconds)
	metricKeys := make([]string, 0, len(d.Metrics))
	for k := range d.Metrics {
		metricKeys = append(metricKeys, k)
	}
	sort.Strings(metricKeys)
	b.WriteString("- Metrics:\n")
	for _, k := range metricKeys {
		fmt.Fprintf(&b, "  - %s: %s\n", mdCell(k), mdCell(d.Metrics[k]))
	}
	b.WriteString("- Outcomes:\n")
	for _, o := range d.Outcomes {
		fmt.Fprintf(&b, "  - %s: counted=%s failure=%s — %s\n",
			mdCell(o.Code), yesNo(o.Counted), yesNo(o.Failure), mdCell(o.Description))
	}
	if r.Row != nil {
		row := r.Row
		fmt.Fprintf(&b, "\n## Row\n\n- State: %s\n- Status: %s\n- Recommended: %s\n- Current: %s\n",
			mdCell(string(row.State)), mdCell(string(row.Status)), yesNo(row.Recommended), yesNo(row.Current))
		for _, rs := range row.Reasons {
			fmt.Fprintf(&b, "- Reason: %s\n", mdCell(rs.Text))
		}
	}
	b.WriteString("\n## Checks\n\n| Time (UTC) | Node | Outcome | First token ms | Total ms |\n|---|---|---|---|---|\n")
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
			c.Time.UTC().Format(time.RFC3339), mdCell(c.Node), mdCell(c.Outcome),
			msText(c.FirstTokenMs), msText(c.TotalMs))
	}
	_, err := io.WriteString(a.Stdout, b.String())
	return err
}

func (a *App) writeMarketChanges(format string, r *api.MarketChangesResponse) error {
	if format != "md" {
		return writeJSONLine(a.Stdout, r)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Market changes: %s\n\n- Region: %s\n- Request type: %s\n\n",
		mdCell(r.Model), mdCell(r.Region), mdCell(string(r.RequestType)))
	b.WriteString("| Time (UTC) | Recipe | Kind | Offer | From | To | Why | Snapshot before | Snapshot after | Change |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|\n")
	for _, c := range r.Changes {
		offer, from, to := "-", "-", "-"
		if c.OfferId != nil && strings.TrimSpace(*c.OfferId) != "" {
			offer = *c.OfferId
		}
		if c.FromValue != nil && strings.TrimSpace(*c.FromValue) != "" {
			from = *c.FromValue
		}
		if c.ToValue != nil && strings.TrimSpace(*c.ToValue) != "" {
			to = *c.ToValue
		}
		snapBefore, snapAfter := "-", strconv.FormatInt(c.SnapshotAfter, 10)
		if c.SnapshotBefore != nil {
			snapBefore = strconv.FormatInt(*c.SnapshotBefore, 10)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
			c.At.UTC().Format(time.RFC3339), mdCell(c.RecipeId), mdCell(string(c.Kind)),
			mdCell(offer), mdCell(from), mdCell(to), mdCell(c.Reason.Text),
			mdCell(snapBefore), mdCell(snapAfter), mdCell(c.Id))
	}
	_, err := io.WriteString(a.Stdout, b.String())
	return err
}

func (a *App) newTokenRouteCommand(opts *globalOptions) *cobra.Command {
	routeCmd := &cobra.Command{
		Use:   "route",
		Short: "Saved route choice and provider trail for a token contract",
	}
	showCmd := &cobra.Command{
		Use:   "show <contract_id>",
		Short: "Show a token contract's saved route choice",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			contractID := strings.TrimSpace(args[0])
			if contractID == "" {
				return errors.New("contract id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.GetRoutePreference(cmd.Context(), contractID)
			if err != nil {
				return a.fail(err)
			}
			return a.writeRoutePreference(format, res)
		},
	}

	routeCmd.AddCommand(showCmd)

	{
		var fallback, note string
		useCmd := &cobra.Command{
			Use:   "use <contract_id> <offer_id>",
			Short: "Pin one provider offer for a token contract",
			Args:  cobra.ExactArgs(2),
			RunE: func(cmd *cobra.Command, args []string) error {
				format, err := opts.resolvedFormat()
				if err != nil {
					return err
				}
				contractID := strings.TrimSpace(args[0])
				if contractID == "" {
					return errors.New("contract id is required")
				}
				offerID := strings.TrimSpace(args[1])
				if offerID == "" {
					return errors.New("offer_id is required")
				}
				if !strings.HasPrefix(offerID, "of_") {
					return errors.New("offer_id must be a contract offer id (of_...)")
				}
				fallback = strings.TrimSpace(fallback)
				if fallback != "" && fallback != "next_best" && fallback != "stop" {
					return errors.New(`--fallback must be "next_best" or "stop"`)
				}
				note = strings.TrimSpace(note)
				if utf8.RuneCountInString(note) > 300 {
					return errors.New("--note must be at most 300 characters")
				}
				client, err := a.newClient(*opts)
				if err != nil {
					return err
				}
				cur, err := client.GetRoutePreference(cmd.Context(), contractID)
				if err != nil {
					return a.fail(err)
				}
				req := api.RoutePreferenceUpdateRequest{
					Mode:            api.RoutePreferenceUpdateRequestModePinned,
					OfferId:         &offerID,
					ExpectedVersion: cur.Version,
				}
				if fallback != "" {
					f := api.RoutePreferenceUpdateRequestFallback(fallback)
					req.Fallback = &f
				}
				if note != "" {
					n := note
					req.Note = &n
				}
				res, err := client.PutRoutePreference(cmd.Context(), contractID, req)
				if err != nil {
					return a.fail(err)
				}
				return a.writeRoutePreference(format, res)
			},
		}
		useCmd.Flags().StringVar(&fallback, "fallback", "", `fallback when the pinned offer cannot accept a session: next_best (default) or stop`)
		useCmd.Flags().StringVar(&note, "note", "", "optional note stored on the route trail (max 300 characters)")
		routeCmd.AddCommand(useCmd)
	}

	bestCmd := &cobra.Command{
		Use:   "best <contract_id>",
		Short: "Always use the best provider for a token contract",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			contractID := strings.TrimSpace(args[0])
			if contractID == "" {
				return errors.New("contract id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			cur, err := client.GetRoutePreference(cmd.Context(), contractID)
			if err != nil {
				return a.fail(err)
			}
			res, err := client.PutRoutePreference(cmd.Context(), contractID, api.RoutePreferenceUpdateRequest{
				Mode:            api.RoutePreferenceUpdateRequestModeAuto,
				ExpectedVersion: cur.Version,
			})
			if err != nil {
				return a.fail(err)
			}
			return a.writeRoutePreference(format, res)
		},
	}
	routeCmd.AddCommand(bestCmd)

	{
		var all bool
		historyCmd := &cobra.Command{
			Use:   "history <contract_id>",
			Short: "Show a token contract's provider trail (newest first)",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				format, err := opts.resolvedFormat()
				if err != nil {
					return err
				}
				contractID := strings.TrimSpace(args[0])
				if contractID == "" {
					return errors.New("contract id is required")
				}
				client, err := a.newClient(*opts)
				if err != nil {
					return err
				}
				var res *api.RouteChangesResponse
				if all {
					res, err = client.ListAllRouteChanges(cmd.Context(), contractID)
				} else {
					res, err = client.ListRouteChanges(cmd.Context(), contractID, nil, nil)
				}
				if err != nil {
					return a.fail(err)
				}
				return a.writeRouteHistory(format, res)
			},
		}
		historyCmd.Flags().BoolVar(&all, "all", false, "read every page of the trail")
		routeCmd.AddCommand(historyCmd)
	}
	return routeCmd
}

func optionalText(v *string) string {
	if v == nil {
		return ""
	}
	return strings.TrimSpace(*v)
}

func (a *App) writeRoutePreference(format string, r *api.RoutePreferenceResponse) error {
	if format != "md" {
		return writeJSONLine(a.Stdout, r)
	}
	offer := optionalText(r.OfferId)
	if offer == "" {
		offer = "-"
	}
	setBy := "-"
	if r.SetByKind != nil {
		setBy = string(*r.SetByKind)
		if r.SetById != nil && strings.TrimSpace(*r.SetById) != "" {
			setBy += " " + strings.TrimSpace(*r.SetById)
		}
	}
	updated := "-"
	if r.UpdatedAt != nil {
		updated = r.UpdatedAt.UTC().Format(time.RFC3339)
	}
	_, err := fmt.Fprintf(a.Stdout,
		"# Route choice for %s\n\n- Mode: %s\n- Offer: %s\n- Fallback: %s\n- Request type: %s\n- Owner locked: %t\n- Version: %d\n- Set by: %s\n- Updated at: %s\n",
		mdCell(r.ContractId), mdCell(string(r.Mode)), mdCell(offer), mdCell(string(r.Fallback)),
		mdCell(string(r.RequestType)), r.OwnerLocked, r.Version, mdCell(setBy), mdCell(updated))
	return err
}

func routeActorLabel(a api.RouteActor) string {
	kind := strings.TrimSpace(string(a.Kind))
	if a.Id != nil && strings.TrimSpace(*a.Id) != "" {
		return kind + " " + strings.TrimSpace(*a.Id)
	}
	return kind
}

func routeOfferLabel(ref *api.RouteOfferRef) string {
	if ref == nil {
		return ""
	}
	if ref.Provider != nil && strings.TrimSpace(ref.Provider.Text) != "" {
		return ref.Provider.Text
	}
	return ref.OfferId
}

func (a *App) writeRouteHistory(format string, r *api.RouteChangesResponse) error {
	if format != "md" {
		return writeJSONLine(a.Stdout, r)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# Route history for %s\n\n", mdCell(r.ContractId))
	b.WriteString("| Time (UTC) | Who | From | To | Why | Note |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, c := range r.Changes {
		note := ""
		if c.Note != nil {
			note = c.Note.Text
		}
		why := c.Reason.Text
		if strings.TrimSpace(why) == "" {
			why = c.Reason.Code
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
			c.At.UTC().Format(time.RFC3339), mdCell(routeActorLabel(c.Actor)),
			mdCell(routeOfferLabel(c.From)), mdCell(routeOfferLabel(c.To)),
			mdCell(why), mdCell(note))
	}
	_, err := io.WriteString(a.Stdout, b.String())
	return err
}
