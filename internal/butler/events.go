package butler

import (
	"bufio"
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

// eventsMaxLimit mirrors the API page-size cap.
const eventsMaxLimit = 100

// Event is one event frame from GET /v1/events or the SSE stream. Payload is
// kept as raw JSON so server-built decimals and numbers are never re-encoded
// through a float.
type Event struct {
	SpecVersion string          `json:"spec_version"`
	ID          int64           `json:"id"`
	Type        string          `json:"type"`
	AgentID     string          `json:"agent_id,omitempty"`
	Payload     json.RawMessage `json:"payload"`
	CreatedAt   time.Time       `json:"created_at"`
}

// EventPage is one cursor page from GET /v1/events.
type EventPage struct {
	SpecVersion string  `json:"spec_version"`
	Events      []Event `json:"events"`
	NextCursor  int64   `json:"next_cursor"`
	HasMore     bool    `json:"has_more"`
}

// ListEvents calls GET /v1/events with optional cursor and limit.
func (c *Client) ListEvents(ctx context.Context, after *int64, limit *int) (*EventPage, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	params := &api.ListEventsParams{}
	if after != nil {
		v := api.EventAfterQuery(*after)
		params.After = &v
	}
	if limit != nil {
		v := api.LimitQuery(*limit)
		params.Limit = &v
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.ListEvents(ctx, params, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out EventPage
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// CreateEventSubscription calls POST /v1/events/subscriptions with a fresh
// per-agent idempotency key. The response carries the webhook secret once.
func (c *Client) CreateEventSubscription(ctx context.Context, req api.EventSubscriptionRequest) (*api.EventSubscriptionCreatedResponse, error) {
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
		return c.http.CreateEventSubscriptionWithBody(ctx,
			&api.CreateEventSubscriptionParams{IdempotencyKey: api.IdempotencyKey(idem)},
			"application/json", bytes.NewReader(payload), ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusCreated {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.EventSubscriptionCreatedResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// ListEventSubscriptions calls GET /v1/events/subscriptions.
func (c *Client) ListEventSubscriptions(ctx context.Context) (*api.EventSubscriptionListResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.ListEventSubscriptions(ctx, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.EventSubscriptionListResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// RevokeEventSubscription calls DELETE /v1/events/subscriptions/{id}.
func (c *Client) RevokeEventSubscription(ctx context.Context, subscriptionID string) (*api.EventSubscriptionResponse, error) {
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return nil, err
	}
	idem, err := newIdempotencyKey(creds)
	if err != nil {
		return nil, err
	}
	status, body, err := c.authedCall(ctx, &creds, func(ed api.RequestEditorFn) (*http.Response, error) {
		return c.http.RevokeEventSubscription(ctx, subscriptionID,
			&api.RevokeEventSubscriptionParams{IdempotencyKey: api.IdempotencyKey(idem)}, ed)
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, &apiError{Status: status, Body: body}
	}
	var out api.EventSubscriptionResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &apiError{Status: status, Body: body}
	}
	return &out, nil
}

// WatchEvents opens GET /v1/events/stream and invokes onEvent for every SSE
// event frame. It returns nil on clean EOF (caller may reconnect with the last
// event id), a context error on cancellation, an *apiError for HTTP failures,
// or a *networkError for transport/parse failures.
func (c *Client) WatchEvents(ctx context.Context, after int64, onEvent func(Event) error) error {
	if onEvent == nil {
		return errors.New("butler: event callback is required")
	}
	creds, err := loadCurrentCredentials(c.store)
	if err != nil {
		return err
	}
	if creds.needsRefresh(c.now()) {
		if err := c.refreshIfNeeded(ctx, &creds, ""); err != nil {
			return err
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		resp, err := c.openEventStream(ctx, creds, after)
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
			return &networkError{err: fmt.Errorf("unexpected event stream content type %q", ct)}
		}
		parseErr := parseEventStream(ctx, resp.Body, onEvent)
		_ = resp.Body.Close()
		return parseErr
	}
	return &networkError{err: errors.New("event stream token refresh retry exhausted")}
}

func (c *Client) openEventStream(ctx context.Context, creds Credentials, after int64) (*http.Response, error) {
	path := "/v1/events/stream"
	if after > 0 {
		path += "?after=" + strconv.FormatInt(after, 10)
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

func parseEventStream(ctx context.Context, body io.Reader, onEvent func(Event) error) error {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 64*1024), 2<<20)
	var (
		frameID    string
		frameEvent string
		dataLines  []string
	)
	dispatch := func() error {
		defer func() {
			frameID = ""
			frameEvent = ""
			dataLines = nil
		}()
		if len(dataLines) == 0 {
			return nil
		}
		frameID = strings.TrimSpace(frameID)
		if frameID == "" {
			return nil
		}
		if len(frameID) > 19 {
			return nil
		}
		wireID, err := strconv.ParseInt(frameID, 10, 64)
		if err != nil || wireID <= 0 {
			return nil
		}
		raw := strings.Join(dataLines, "\n")
		var ev Event
		if err := json.Unmarshal([]byte(raw), &ev); err != nil {
			return nil
		}
		if ev.ID <= 0 {
			ev.ID = wireID
		}
		if ev.Type == "" {
			ev.Type = frameEvent
		}
		if ev.Payload == nil {
			ev.Payload = json.RawMessage(`{}`)
		}
		return onEvent(ev)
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
		case "id":
			frameID = value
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

func (a *App) newEventsCommand(opts *globalOptions) *cobra.Command {
	eventsCmd := &cobra.Command{
		Use:   "events",
		Short: "Poll and subscribe to wallet events",
	}
	var after int64
	var limit int
	pollCmd := &cobra.Command{
		Use:   "poll",
		Short: "Poll wallet events after a cursor",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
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
				if limit < 1 || limit > eventsMaxLimit {
					return fmt.Errorf("--limit must be between 1 and %d", eventsMaxLimit)
				}
				v := limit
				limitPtr = &v
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			page, err := client.ListEvents(cmd.Context(), afterPtr, limitPtr)
			if err != nil {
				return a.fail(err)
			}
			return a.writeEventsPage(format, page)
		},
	}
	pollCmd.Flags().Int64Var(&after, "after", 0, "event id cursor (default: 0)")
	pollCmd.Flags().IntVar(&limit, "limit", 0, "maximum events to return (1-100)")

	var subURL string
	var subEvents []string
	subscribeCmd := &cobra.Command{
		Use:   "subscribe",
		Short: "Register a webhook subscription for matching wallet events",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			rawURL := strings.TrimSpace(subURL)
			if rawURL == "" {
				return errors.New("--url is required")
			}
			var globs []string
			for _, raw := range subEvents {
				pattern := strings.TrimSpace(raw)
				if pattern == "" {
					return errors.New("--event globs must be non-empty")
				}
				globs = append(globs, pattern)
			}
			if len(globs) == 0 {
				return errors.New("at least one --event glob is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.CreateEventSubscription(cmd.Context(), api.EventSubscriptionRequest{
				Url: rawURL, EventGlobs: globs,
			})
			if err != nil {
				return a.fail(err)
			}
			return a.writeSubscriptionCreated(format, res)
		},
	}
	subscribeCmd.Flags().StringVar(&subURL, "url", "", "HTTPS webhook URL resolving to a public address")
	subscribeCmd.Flags().StringArrayVar(&subEvents, "event", nil, "event glob to subscribe to (repeatable, e.g. lease.*)")

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List wallet webhook subscriptions (secret-free)",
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
			res, err := client.ListEventSubscriptions(cmd.Context())
			if err != nil {
				return a.fail(err)
			}
			return a.writeSubscriptionList(format, res)
		},
	}
	revokeCmd := &cobra.Command{
		Use:   "revoke <id>",
		Short: "Revoke a webhook subscription",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			subID := strings.TrimSpace(args[0])
			if subID == "" {
				return errors.New("subscription id is required")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			res, err := client.RevokeEventSubscription(cmd.Context(), subID)
			if err != nil {
				return a.fail(err)
			}
			if format == "md" {
				_, err := fmt.Fprintf(a.Stdout, "Revoked webhook subscription %s (status %s)\n",
					mdCell(res.Subscription.Id), mdCell(res.Subscription.Status))
				return err
			}
			return writeJSONLine(a.Stdout, res)
		},
	}
	eventsCmd.AddCommand(pollCmd, subscribeCmd, listCmd, revokeCmd)
	return eventsCmd
}

func (a *App) writeSubscriptionCreated(format string, res *api.EventSubscriptionCreatedResponse) error {
	if format == "md" {
		sub := res.Subscription
		_, err := fmt.Fprintf(a.Stdout,
			"# Webhook subscription\n\nID: %s\nURL: %s\nStatus: %s\nEvents: %s\nSecret (shown once): `%s`\n",
			mdCell(sub.Id), mdCell(sub.Url), mdCell(sub.Status),
			mdCell(strings.Join(sub.EventGlobs, ", ")), mdCell(res.Secret))
		return err
	}
	return writeJSONLine(a.Stdout, res)
}

func (a *App) writeSubscriptionList(format string, res *api.EventSubscriptionListResponse) error {
	if format == "md" {
		var b strings.Builder
		b.WriteString("# Webhook subscriptions\n\n")
		if len(res.Subscriptions) > 0 {
			b.WriteString("| ID | URL | Events | Status | Created |\n|---|---|---|---|---|\n")
			for _, sub := range res.Subscriptions {
				fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
					mdCell(sub.Id), mdCell(sub.Url), mdCell(strings.Join(sub.EventGlobs, ", ")),
					mdCell(sub.Status), sub.CreatedAt.UTC().Format(time.RFC3339))
			}
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, res)
}

func (a *App) writeEventsPage(format string, page *EventPage) error {
	if format == "md" {
		var b strings.Builder
		fmt.Fprintf(&b, "# Events\n\nNext cursor: %d\nHas more: %t\n\n", page.NextCursor, page.HasMore)
		if len(page.Events) > 0 {
			b.WriteString("| ID | Type | Agent | Created | Payload |\n|---|---|---|---|---|\n")
			for _, ev := range page.Events {
				fmt.Fprintf(&b, "| %d | %s | %s | %s | %s |\n",
					ev.ID, mdCell(ev.Type), mdCell(ev.AgentID),
					ev.CreatedAt.UTC().Format(time.RFC3339), mdCell(string(ev.Payload)))
			}
		}
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, page)
}

func (a *App) newWatchCommand(opts *globalOptions) *cobra.Command {
	var after int64
	watchCmd := &cobra.Command{
		Use:   "watch",
		Short: "Watch wallet events via Server-Sent Events",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format, err := opts.resolvedFormat()
			if err != nil {
				return err
			}
			if after < 0 {
				return errors.New("--after must be non-negative")
			}
			client, err := a.newClient(*opts)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			cursor := after
			const reconnectDelay = time.Second
			for {
				if ctx.Err() != nil {
					return nil
				}
				err := client.WatchEvents(ctx, cursor, func(ev Event) error {
					cursor = ev.ID
					return a.writeWatchEvent(format, ev)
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
		},
	}
	watchCmd.Flags().Int64Var(&after, "after", 0, "event id cursor to resume from")
	return watchCmd
}

func (a *App) writeWatchEvent(format string, ev Event) error {
	if format == "md" {
		var b strings.Builder
		fmt.Fprintf(&b, "## %s\n\n- Event ID: %d\n- Time: %s\n",
			mdCell(ev.Type), ev.ID, ev.CreatedAt.UTC().Format(time.RFC3339))
		if ev.AgentID != "" {
			fmt.Fprintf(&b, "- Agent: %s\n", mdCell(ev.AgentID))
		}
		if len(ev.Payload) > 0 {
			payload := strings.ReplaceAll(mdCell(string(ev.Payload)), "`", "'")
			fmt.Fprintf(&b, "- Payload: `%s`\n", payload)
		}
		b.WriteString("\n")
		_, err := io.WriteString(a.Stdout, b.String())
		return err
	}
	return writeJSONLine(a.Stdout, ev)
}
