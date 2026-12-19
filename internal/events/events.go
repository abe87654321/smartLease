// Package events implements the transactional outbox delivery surface:
// cursor-based polling over the events table and Server-Sent Events backed by
// PostgreSQL LISTEN/NOTIFY (DESIGN.md §6.2, §6.3, IMPLEMENTATION.md §6.10).
package events

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultLimit is the default page size for GET /v1/events.
	DefaultLimit = 50
	// MaxLimit is the largest allowed page size for GET /v1/events.
	MaxLimit = 100
	// Retention is how long events are kept for cursor-based polling and SSE
	// replay (DESIGN.md §6.2: 7-day retention).
	Retention = 7 * 24 * time.Hour
	// NotifyChannel is the PostgreSQL NOTIFY channel fired by the events
	// insert trigger and consumed by SSE streams.
	NotifyChannel = "events_new"
	// DefaultPollInterval is the SSE fallback poll interval when LISTEN
	// notifications are missed or unavailable.
	DefaultPollInterval = 5 * time.Second
	// DefaultHeartbeatInterval is how often an idle SSE stream emits a
	// keepalive comment.
	DefaultHeartbeatInterval = 15 * time.Second
	// DefaultMaxConcurrentStreams bounds the number of simultaneous SSE
	// listeners across all agents so query load stays predictable.
	DefaultMaxConcurrentStreams = 64
	// DefaultMaxConcurrentStreamsPerAgent bounds one agent's SSE listeners so
	// a single credential cannot occupy every stream slot.
	DefaultMaxConcurrentStreamsPerAgent = 8
)

var (
	// ErrInvalidWallet is returned when a wallet ID is blank.
	ErrInvalidWallet = errors.New("events: wallet id is required")
	// ErrInvalidCursor is returned when a cursor is negative.
	ErrInvalidCursor = errors.New("events: cursor must be non-negative")
	// ErrInvalidLimit is returned when a page size is out of range.
	ErrInvalidLimit = errors.New("events: limit out of range")
	// ErrInvalidInput is returned for otherwise invalid service inputs.
	ErrInvalidInput = errors.New("events: invalid input")
	// ErrNoSubscriber is returned when Subscribe is called without a notifier.
	ErrNoSubscriber = errors.New("events: no event subscriber configured")
	// ErrTooManyStreams is returned when the SSE listener cap is reached.
	ErrTooManyStreams = errors.New("events: too many concurrent event streams")
)

// Event is one server-built wallet event from the outbox.
type Event struct {
	ID        int64
	WalletID  string
	AgentID   string
	Type      string
	Payload   json.RawMessage
	CreatedAt time.Time
}

// Page is one cursor page returned to polling clients.
type Page struct {
	Events     []Event
	NextCursor int64
	HasMore    bool
}

// Store is the persistence contract for the events outbox.
type Store interface {
	ListEventsAfter(ctx context.Context, walletID string, afterID int64, limit int) ([]Event, error)
	DeleteEventsBefore(ctx context.Context, before time.Time) (int64, error)
}

// Subscriber registers for notifications that new events committed.
type Subscriber interface {
	// Subscribe returns a coalescing notification channel. It must close the
	// channel when ctx is cancelled or the underlying listener fails.
	Subscribe(ctx context.Context) (<-chan struct{}, error)
}

// Config configures a Service. Zero values use production defaults.
type Config struct {
	Now                          func() time.Time
	PollInterval                 time.Duration
	HeartbeatInterval            time.Duration
	MaxConcurrentStreams         int
	MaxConcurrentStreamsPerAgent int
}

// Service exposes polling, retention pruning and SSE subscription primitives.
type Service struct {
	store             Store
	subscriber        Subscriber
	now               func() time.Time
	pollInterval      time.Duration
	heartbeatInterval time.Duration
	slots             chan struct{}
	maxPerAgent       int

	mu          sync.Mutex
	agentCounts map[string]int
}

// NewService validates dependencies and builds the events service.
func NewService(store Store, subscriber Subscriber, cfg Config) (*Service, error) {
	if store == nil {
		return nil, errors.New("events: store is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if cfg.MaxConcurrentStreams <= 0 {
		cfg.MaxConcurrentStreams = DefaultMaxConcurrentStreams
	}
	if cfg.MaxConcurrentStreamsPerAgent <= 0 {
		cfg.MaxConcurrentStreamsPerAgent = DefaultMaxConcurrentStreamsPerAgent
	}
	return &Service{
		store:             store,
		subscriber:        subscriber,
		now:               cfg.Now,
		pollInterval:      cfg.PollInterval,
		heartbeatInterval: cfg.HeartbeatInterval,
		slots:             make(chan struct{}, cfg.MaxConcurrentStreams),
		maxPerAgent:       cfg.MaxConcurrentStreamsPerAgent,
		agentCounts:       make(map[string]int),
	}, nil
}

// PollInterval returns the configured SSE fallback poll interval.
func (s *Service) PollInterval() time.Duration { return s.pollInterval }

// HeartbeatInterval returns the configured SSE keepalive interval.
func (s *Service) HeartbeatInterval() time.Duration { return s.heartbeatInterval }

// List returns events for walletID strictly after cursor, oldest first.
// limit == 0 uses DefaultLimit; limit > MaxLimit is rejected.
func (s *Service) List(ctx context.Context, walletID string, after int64, limit int) (Page, error) {
	if strings.TrimSpace(walletID) == "" {
		return Page{}, ErrInvalidWallet
	}
	if after < 0 {
		return Page{}, ErrInvalidCursor
	}
	if limit == 0 {
		limit = DefaultLimit
	}
	if limit < 0 || limit > MaxLimit {
		return Page{}, ErrInvalidLimit
	}
	rows, err := s.store.ListEventsAfter(ctx, walletID, after, limit+1)
	if err != nil {
		return Page{}, err
	}
	page := Page{
		Events:     rows,
		NextCursor: after,
		HasMore:    len(rows) > limit,
	}
	if page.HasMore {
		page.Events = rows[:limit]
	}
	if n := len(page.Events); n > 0 {
		page.NextCursor = page.Events[n-1].ID
	}
	return page, nil
}

// Subscribe opens one notification subscription against both the global and
// per-agent stream caps. Closing the returned channel (or cancelling ctx)
// releases the slot.
func (s *Service) Subscribe(ctx context.Context, owner string) (<-chan struct{}, error) {
	if strings.TrimSpace(owner) == "" {
		return nil, ErrInvalidInput
	}
	if s.subscriber == nil {
		return nil, ErrNoSubscriber
	}
	select {
	case s.slots <- struct{}{}:
	default:
		return nil, ErrTooManyStreams
	}
	s.mu.Lock()
	if s.agentCounts[owner] >= s.maxPerAgent {
		s.mu.Unlock()
		<-s.slots
		return nil, ErrTooManyStreams
	}
	s.agentCounts[owner]++
	s.mu.Unlock()

	release := func() {
		s.mu.Lock()
		if n := s.agentCounts[owner]; n <= 1 {
			delete(s.agentCounts, owner)
		} else {
			s.agentCounts[owner] = n - 1
		}
		s.mu.Unlock()
		<-s.slots
	}

	src, err := s.subscriber.Subscribe(ctx)
	if err != nil {
		release()
		return nil, err
	}
	out := make(chan struct{}, 1)
	go func() {
		defer close(out)
		defer release()
		for {
			select {
			case _, ok := <-src:
				if !ok {
					return
				}
				select {
				case out <- struct{}{}:
				default:
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

// Prune deletes events older than before and returns the number removed.
func (s *Service) Prune(ctx context.Context, before time.Time) (int64, error) {
	if before.IsZero() {
		return 0, ErrInvalidInput
	}
	return s.store.DeleteEventsBefore(ctx, before.UTC())
}

type webhookDeliveryPruner interface {
	DeleteResolvedWebhookDeliveriesBefore(ctx context.Context, before time.Time) (int64, error)
}

// PruneWebhookDeliveries deletes resolved (delivered/failed) webhook delivery
// rows older than before when the store supports webhook retention.
func (s *Service) PruneWebhookDeliveries(ctx context.Context, before time.Time) (int64, error) {
	if before.IsZero() {
		return 0, ErrInvalidInput
	}
	pruner, ok := s.store.(webhookDeliveryPruner)
	if !ok {
		return 0, nil
	}
	return pruner.DeleteResolvedWebhookDeliveriesBefore(ctx, before.UTC())
}
