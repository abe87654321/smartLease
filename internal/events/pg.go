package events

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PGSubscriber keeps one dedicated PostgreSQL LISTEN events_new connection
// per process and fans coalesced notifications out to every active SSE
// stream. It intentionally connects outside the pgx pool: a long-lived LISTEN
// connection must never consume a pooled connection and starve normal API
// queries.
type PGSubscriber struct {
	connConfig *pgx.ConnConfig

	mu   sync.Mutex
	conn *pgx.Conn
	subs map[chan struct{}]struct{}
}

// NewPGSubscriber builds a shared PostgreSQL LISTEN/NOTIFY subscriber using a
// copy of the pool's connection configuration. The listener connects lazily
// on the first Subscribe call.
func NewPGSubscriber(pool *pgxpool.Pool) *PGSubscriber {
	var cfg *pgx.ConnConfig
	if pool != nil {
		if pc := pool.Config(); pc != nil && pc.ConnConfig != nil {
			cfg = pc.ConnConfig.Copy()
		}
	}
	return &PGSubscriber{
		connConfig: cfg,
		subs:       make(map[chan struct{}]struct{}),
	}
}

// Subscribe returns a coalescing notification channel registered with the
// shared listener. If the listener is not running it connects and executes
// LISTEN events_new before returning so events committed afterwards are not
// missed. Connection setup is bounded so callers fail fast instead of hanging
// for the stream lifetime.
func (p *PGSubscriber) Subscribe(ctx context.Context) (<-chan struct{}, error) {
	if p == nil || p.connConfig == nil {
		return nil, errors.New("events: postgres connection config is required")
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil {
		connectCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		conn, err := pgx.ConnectConfig(connectCtx, p.connConfig)
		if err != nil {
			return nil, err
		}
		if _, err := conn.Exec(connectCtx, "LISTEN "+NotifyChannel); err != nil {
			closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = conn.Close(closeCtx)
			closeCancel()
			return nil, err
		}
		p.conn = conn
		go p.listen(conn)
	}
	ch := make(chan struct{}, 1)
	p.subs[ch] = struct{}{}
	go func() {
		<-ctx.Done()
		p.remove(ch)
	}()
	return ch, nil
}

func (p *PGSubscriber) remove(ch chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.subs[ch]; ok {
		delete(p.subs, ch)
		close(ch)
	}
}

func (p *PGSubscriber) listen(conn *pgx.Conn) {
	for {
		notification, err := conn.WaitForNotification(context.Background())
		if err != nil {
			p.listenerFailed(conn)
			return
		}
		if notification.Channel != NotifyChannel {
			continue
		}
		p.mu.Lock()
		if p.conn != conn {
			p.mu.Unlock()
			return
		}
		for ch := range p.subs {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
		p.mu.Unlock()
	}
}

func (p *PGSubscriber) listenerFailed(conn *pgx.Conn) {
	p.mu.Lock()
	if p.conn == conn {
		p.conn = nil
		for ch := range p.subs {
			delete(p.subs, ch)
			close(ch)
		}
	}
	p.mu.Unlock()
	closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = conn.Close(closeCtx)
}

// Close stops the shared listener connection and closes all subscriber
// channels. A subsequent Subscribe reconnects lazily.
func (p *PGSubscriber) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	conn := p.conn
	p.conn = nil
	for ch := range p.subs {
		delete(p.subs, ch)
		close(ch)
	}
	p.mu.Unlock()
	if conn != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = conn.Close(closeCtx)
	}
}

var _ Subscriber = (*PGSubscriber)(nil)
