package main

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

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	eventbus "github.com/ql/compute-lease/internal/events"
)

// eventService is the subset of internal/events.Service used by HTTP handlers.
type eventService interface {
	List(ctx context.Context, walletID string, after int64, limit int) (eventbus.Page, error)
	Subscribe(ctx context.Context, owner string) (<-chan struct{}, error)
	PollInterval() time.Duration
	HeartbeatInterval() time.Duration
}

const eventStreamPageLimit = eventbus.MaxLimit

type eventWire struct {
	SpecVersion string          `json:"spec_version"`
	ID          int64           `json:"id"`
	Type        string          `json:"type"`
	AgentID     string          `json:"agent_id,omitempty"`
	Payload     json.RawMessage `json:"payload"`
	CreatedAt   time.Time       `json:"created_at"`
}

type eventsWireResponse struct {
	SpecVersion string      `json:"spec_version"`
	Events      []eventWire `json:"events"`
	NextCursor  int64       `json:"next_cursor"`
	HasMore     bool        `json:"has_more"`
}

func toEventWire(ev eventbus.Event) eventWire {
	payload := ev.Payload
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	} else {
		payload = append(json.RawMessage(nil), payload...)
	}
	return eventWire{
		SpecVersion: string(api.N11),
		ID:          ev.ID,
		Type:        ev.Type,
		AgentID:     ev.AgentID,
		Payload:     payload,
		CreatedAt:   ev.CreatedAt.UTC(),
	}
}

// ListEvents implements GET /v1/events.
func (s *apiServer) ListEvents(w http.ResponseWriter, r *http.Request, params api.ListEventsParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.events == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	after := int64(0)
	if params.After != nil {
		after = int64(*params.After)
	}
	limit := eventbus.DefaultLimit
	if params.Limit != nil {
		limit = int(*params.Limit)
	}
	if after < 0 {
		apierr.WriteError(w, badRequest("after must be non-negative"))
		return
	}
	if limit < 1 || limit > eventbus.MaxLimit {
		apierr.WriteError(w, badRequest("limit must be between 1 and 100"))
		return
	}
	page, err := s.events.List(r.Context(), p.WalletID, after, limit)
	if err != nil {
		switch {
		case errors.Is(err, eventbus.ErrInvalidWallet),
			errors.Is(err, eventbus.ErrInvalidCursor),
			errors.Is(err, eventbus.ErrInvalidLimit),
			errors.Is(err, eventbus.ErrInvalidInput):
			apierr.WriteError(w, badRequest("invalid events request"))
		default:
			apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		}
		return
	}
	out := eventsWireResponse{
		SpecVersion: string(api.N11),
		Events:      make([]eventWire, 0, len(page.Events)),
		NextCursor:  page.NextCursor,
		HasMore:     page.HasMore,
	}
	for _, ev := range page.Events {
		out.Events = append(out.Events, toEventWire(ev))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

func parseStreamCursor(lastEventID *string, after *int64) (int64, error) {
	if lastEventID != nil {
		raw := strings.TrimSpace(*lastEventID)
		if raw != "" {
			if len(raw) > 19 {
				return 0, errors.New("invalid Last-Event-ID")
			}
			for i := 0; i < len(raw); i++ {
				if raw[i] < '0' || raw[i] > '9' {
					return 0, errors.New("invalid Last-Event-ID")
				}
			}
			v, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || v < 0 {
				return 0, errors.New("invalid Last-Event-ID")
			}
			return v, nil
		}
	}
	if after != nil {
		if *after < 0 {
			return 0, errors.New("after must be non-negative")
		}
		return int64(*after), nil
	}
	return 0, nil
}

func sseEventName(t string) string {
	if t == "" || len(t) > 128 {
		return "message"
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' {
			continue
		}
		return "message"
	}
	return t
}

func writeSSEComment(w io.Writer, text string) error {
	_, err := fmt.Fprintf(w, ": %s\n\n", text)
	return err
}

func writeSSEEvent(w io.Writer, ev eventbus.Event) error {
	data, err := json.Marshal(toEventWire(ev))
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "id: %d\nevent: %s\n", ev.ID, sseEventName(ev.Type))
	// SSE data fields that contain line breaks must be split into multiple
	// data: lines so no payload can inject or corrupt frame framing.
	normalized := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(data))
	for _, line := range strings.Split(normalized, "\n") {
		b.WriteString("data: ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	_, err = io.WriteString(w, b.String())
	return err
}

// StreamEvents implements GET /v1/events/stream using Server-Sent Events.
func (s *apiServer) StreamEvents(w http.ResponseWriter, r *http.Request, params api.StreamEventsParams) {
	p, ok := auth.PrincipalFromContext(r.Context())
	if !ok {
		apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
		return
	}
	if s.events == nil {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	cursor, err := parseStreamCursor(params.LastEventID, params.After)
	if err != nil {
		apierr.WriteError(w, badRequest(err.Error()))
		return
	}
	// A stream must not outlive the access token that authenticated it; the
	// CLI reconnects with last event id after refreshing its token.
	var streamCtx context.Context
	var cancel context.CancelFunc
	if !p.ExpiresAt.IsZero() {
		remaining := p.ExpiresAt.Sub(s.clock())
		if remaining <= 0 {
			apierr.WriteError(w, apierr.New(apierr.CodeTokenExpired, "access token expired"))
			return
		}
		streamCtx, cancel = context.WithTimeout(r.Context(), remaining)
	} else {
		streamCtx, cancel = context.WithCancel(r.Context())
	}
	defer cancel()
	notify, err := s.events.Subscribe(streamCtx, p.AgentID)
	if err != nil {
		if errors.Is(err, eventbus.ErrTooManyStreams) {
			w.Header().Set("Retry-After", "1")
			apierr.Write(w, apierr.New(apierr.CodeRateLimited, "too many concurrent event streams", "retry after 1 s"))
			return
		}
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-store")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	flush := func() error {
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
			return nil
		}
		return rc.Flush()
	}
	if err := writeSSEComment(w, "connected"); err != nil {
		return
	}
	if err := flush(); err != nil {
		return
	}

	drain := func() error {
		for {
			page, err := s.events.List(streamCtx, p.WalletID, cursor, eventStreamPageLimit)
			if err != nil {
				return err
			}
			for _, ev := range page.Events {
				if ev.ID <= cursor {
					continue
				}
				if err := writeSSEEvent(w, ev); err != nil {
					return err
				}
				if err := flush(); err != nil {
					return err
				}
				cursor = ev.ID
			}
			if page.NextCursor > cursor {
				cursor = page.NextCursor
			}
			if !page.HasMore || len(page.Events) == 0 {
				return nil
			}
		}
	}
	if err := drain(); err != nil {
		return
	}

	poll := s.events.PollInterval()
	if poll <= 0 {
		poll = eventbus.DefaultPollInterval
	}
	heartbeat := s.events.HeartbeatInterval()
	if heartbeat <= 0 {
		heartbeat = eventbus.DefaultHeartbeatInterval
	}
	pollTicker := time.NewTicker(poll)
	defer pollTicker.Stop()
	heartbeatTicker := time.NewTicker(heartbeat)
	defer heartbeatTicker.Stop()
	reauthInterval := heartbeat
	if reauthInterval > 30*time.Second {
		reauthInterval = 30 * time.Second
	}
	if reauthInterval <= 0 {
		reauthInterval = 30 * time.Second
	}
	reauthTicker := time.NewTicker(reauthInterval)
	defer reauthTicker.Stop()
	authorized := func() bool {
		if s.authMW == nil {
			return true
		}
		_, err := s.authMW.CheckToken(streamCtx, r)
		return err == nil
	}

	for {
		select {
		case <-streamCtx.Done():
			return
		case _, ok := <-notify:
			if !ok {
				return
			}
			if err := drain(); err != nil {
				return
			}
		case <-pollTicker.C:
			if !authorized() {
				return
			}
			if err := drain(); err != nil {
				return
			}
		case <-reauthTicker.C:
			if !authorized() {
				return
			}
		case <-heartbeatTicker.C:
			if err := writeSSEComment(w, "keepalive"); err != nil {
				return
			}
			if err := flush(); err != nil {
				return
			}
		}
	}
}
