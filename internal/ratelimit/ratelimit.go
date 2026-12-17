// Package ratelimit implements a fixed-window, per-key HTTP rate limiter.
// Denied requests return 429 RATE_LIMITED with transparent Retry-After,
// X-RateLimit-Limit and X-RateLimit-Remaining headers (DESIGN.md §7 rule 7).
package ratelimit

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
)

const (
	defaultMaxKeys = 100_000
	maxInlineKey   = 256
)

// KeyFunc derives the rate-limit bucket key for a request.
type KeyFunc func(*http.Request) string

// Option configures a Limiter.
type Option func(*Limiter)

// WithClock overrides the time source (tests and deterministic replay).
func WithClock(now func() time.Time) Option {
	return func(l *Limiter) {
		if now != nil {
			l.now = now
		}
	}
}

// WithMaxKeys bounds the number of tracked keys to protect memory under
// hostile or rotating key sets. When the table is full with live buckets,
// requests for new keys are denied (fail closed) until a bucket expires;
// existing buckets are retained so their quotas are never reset.
func WithMaxKeys(n int) Option {
	return func(l *Limiter) {
		if n > 0 {
			l.maxKeys = n
		}
	}
}

// Limiter enforces limit requests per key per fixed window.
type Limiter struct {
	limit   int
	window  time.Duration
	maxKeys int
	now     func() time.Time

	mu      sync.Mutex
	buckets map[string]*list.Element
	order   *list.List // oldest bucket at the front (start times are non-decreasing)
}

type entry struct {
	key   string
	start time.Time
	count int
}

// New validates the limit and window and returns a Limiter. limit and window
// must be positive.
func New(limit int, window time.Duration, opts ...Option) (*Limiter, error) {
	if limit <= 0 {
		return nil, errors.New("ratelimit: limit must be positive")
	}
	if window <= 0 {
		return nil, errors.New("ratelimit: window must be positive")
	}
	l := &Limiter{
		limit:   limit,
		window:  window,
		maxKeys: defaultMaxKeys,
		now:     time.Now,
		buckets: make(map[string]*list.Element),
		order:   list.New(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(l)
		}
	}
	return l, nil
}

// Limit returns the configured request quota per window.
func (l *Limiter) Limit() int { return l.limit }

// Allow consumes one request for key. When denied it returns remaining=0 and
// the duration until the current window resets.
func (l *Limiter) Allow(key string) (allowed bool, remaining int, retryAfter time.Duration) {
	now := l.now()
	storedKey := bucketKey(key)

	l.mu.Lock()
	defer l.mu.Unlock()

	// Expired buckets are always the prefix of order (start times are
	// non-decreasing), so freeing them is O(number of expired keys) and keeps
	// the table bounded without evicting live buckets.
	l.evictExpiredLocked(now)

	elem, ok := l.buckets[storedKey]
	var e *entry
	if ok {
		e = elem.Value.(*entry)
		if !now.Before(e.start.Add(l.window)) {
			// Defensive: only reachable if the clock moved backwards.
			e.start = now
			e.count = 0
			l.order.MoveToBack(elem)
		}
	} else {
		if len(l.buckets) >= l.maxKeys {
			retry := l.window
			if front := l.order.Front(); front != nil {
				fe := front.Value.(*entry)
				if d := fe.start.Add(l.window).Sub(now); d > 0 {
					retry = d
				} else {
					retry = 0
				}
			}
			return false, 0, retry
		}
		e = &entry{key: storedKey, start: now}
		l.buckets[storedKey] = l.order.PushBack(e)
	}

	if e.count >= l.limit {
		retry := e.start.Add(l.window).Sub(now)
		if retry < 0 {
			retry = 0
		}
		return false, 0, retry
	}
	e.count++
	return true, l.limit - e.count, 0
}

func (l *Limiter) evictExpiredLocked(now time.Time) {
	for {
		front := l.order.Front()
		if front == nil {
			return
		}
		e := front.Value.(*entry)
		if now.Before(e.start.Add(l.window)) {
			return
		}
		l.order.Remove(front)
		delete(l.buckets, e.key)
	}
}

// bucketKey bounds memory per key: arbitrarily long client-derived keys are
// hashed instead of stored verbatim.
func bucketKey(key string) string {
	if len(key) <= maxInlineKey {
		return key
	}
	sum := sha256.Sum256([]byte(key))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Middleware applies the limiter keyed by the request's remote IP address.
// X-Forwarded-For is deliberately ignored: it is client-controlled unless a
// trusted proxy layer overrides the key with MiddlewareWithKey.
func (l *Limiter) Middleware(next http.Handler) http.Handler {
	return l.MiddlewareWithKey(KeyByRemoteAddr)(next)
}

// MiddlewareWithKey applies the limiter keyed by keyFn. keyFn must derive a
// trusted, server-side key (for example the authenticated agent ID from
// context, or the remote IP); never key on unauthenticated client headers or
// query parameters. Empty keys fall back to "anonymous".
func (l *Limiter) MiddlewareWithKey(keyFn KeyFunc) func(http.Handler) http.Handler {
	if keyFn == nil {
		keyFn = KeyByRemoteAddr
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := keyFn(r)
			if key == "" {
				key = "anonymous"
			}
			allowed, remaining, retryAfter := l.Allow(key)
			h := w.Header()
			h.Set("X-RateLimit-Limit", strconv.Itoa(l.limit))
			h.Set("X-RateLimit-Remaining", strconv.Itoa(remaining))
			if !allowed {
				seconds := int(math.Ceil(retryAfter.Seconds()))
				if seconds < 1 {
					seconds = 1
				}
				h.Set("Retry-After", strconv.Itoa(seconds))
				apierr.Write(w, apierr.New(
					apierr.CodeRateLimited,
					"rate limit exceeded",
					fmt.Sprintf("retry after %d s", seconds),
				))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// KeyByRemoteAddr keys requests by their TCP peer IP address without the port.
func KeyByRemoteAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}
