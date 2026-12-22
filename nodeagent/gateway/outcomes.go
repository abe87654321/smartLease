package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sort"
	"sync"
	"time"
)

type outcomeKind int

const (
	outcomeOK outcomeKind = iota
	outcomeHTTP5xx
	outcomeTimeout
	outcomeBroken
	outcomeTooBusy
)

type outcomeBucket struct {
	deploymentID string
	windowStart  time.Time
}

type outcomeCounts struct {
	ok      int
	http5xx int
	timeout int
	broken  int
	tooBusy int
}

// outcomeTracker counts pool request outcomes per deployment per minute. The
// counts have their own mutex, separate from the gateway routing state.
type outcomeTracker struct {
	mu      sync.Mutex
	buckets map[outcomeBucket]*outcomeCounts
	counter uint64
}

func (t *outcomeTracker) record(deploymentID string, kind outcomeKind, at time.Time) {
	start := at.UTC().Truncate(time.Minute)
	key := outcomeBucket{deploymentID: deploymentID, windowStart: start}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.buckets == nil {
		t.buckets = make(map[outcomeBucket]*outcomeCounts)
	}
	c := t.buckets[key]
	if c == nil {
		c = &outcomeCounts{}
		t.buckets[key] = c
	}
	switch kind {
	case outcomeOK:
		c.ok++
	case outcomeHTTP5xx:
		c.http5xx++
	case outcomeTimeout:
		c.timeout++
	case outcomeBroken:
		c.broken++
	case outcomeTooBusy:
		c.tooBusy++
	}
}

// RequestOutcomeBatch is one per-deployment, per-minute request outcome count
// batch in the shape of the gateway_outcomes table (B5-03).
type RequestOutcomeBatch struct {
	BatchID      string    `json:"batch_id"`
	DeploymentID string    `json:"deployment_id"`
	WindowStart  time.Time `json:"window_start"`
	WindowEnd    time.Time `json:"window_end"`
	OKCount      int       `json:"ok_count"`
	HTTP5xxCount int       `json:"http_5xx_count"`
	TimeoutCount int       `json:"timeout_count"`
	BrokenCount  int       `json:"broken_count"`
	TooBusyCount int       `json:"too_busy_count"`
}

// RequestOutcomeSink receives one request outcome batch from the reporter.
type RequestOutcomeSink interface {
	ReportRequestOutcomes(ctx context.Context, batch RequestOutcomeBatch) error
}

// CollectRequestOutcomes moves every completed, non-empty per-deployment
// minute bucket whose window end is at or before now into batches. Each batch
// gets a fresh batch_id that is reused by retries. The returned batches are
// ordered deterministically by window start then deployment id.
func (g *Gateway) CollectRequestOutcomes(now time.Time) []RequestOutcomeBatch {
	t := &g.outcomes
	t.mu.Lock()
	defer t.mu.Unlock()
	now = now.UTC()
	keys := make([]outcomeBucket, 0, len(t.buckets))
	for key := range t.buckets {
		if !key.windowStart.Add(time.Minute).After(now) {
			keys = append(keys, key)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if !keys[i].windowStart.Equal(keys[j].windowStart) {
			return keys[i].windowStart.Before(keys[j].windowStart)
		}
		return keys[i].deploymentID < keys[j].deploymentID
	})
	out := make([]RequestOutcomeBatch, 0, len(keys))
	for _, key := range keys {
		c := t.buckets[key]
		delete(t.buckets, key)
		if c == nil || c.ok+c.http5xx+c.timeout+c.broken+c.tooBusy == 0 {
			continue
		}
		out = append(out, RequestOutcomeBatch{
			BatchID:      t.newBatchID(key.windowStart),
			DeploymentID: key.deploymentID,
			WindowStart:  key.windowStart,
			WindowEnd:    key.windowStart.Add(time.Minute),
			OKCount:      c.ok,
			HTTP5xxCount: c.http5xx,
			TimeoutCount: c.timeout,
			BrokenCount:  c.broken,
			TooBusyCount: c.tooBusy,
		})
	}
	return out
}

// newBatchID generates an outcome batch id. Caller holds t.mu.
func (t *outcomeTracker) newBatchID(windowStart time.Time) string {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err == nil {
		return "ro_" + hex.EncodeToString(raw[:])
	}
	t.counter++
	return fmt.Sprintf("ro_%d_%d", windowStart.Unix(), t.counter)
}

// MaxPendingRequestOutcomeBatches bounds the retry queue (60 minutes of
// one-deployment batches); the oldest are dropped when exceeded.
const MaxPendingRequestOutcomeBatches = 60

// RequestOutcomeQueue holds unsent outcome batches in order. A batch that
// failed to send stays at the head and is retried with the same batch_id.
type RequestOutcomeQueue struct {
	mu      sync.Mutex
	pending []RequestOutcomeBatch
}

// Enqueue appends batches and returns how many of the oldest were dropped to
// keep the queue at most MaxPendingRequestOutcomeBatches.
func (q *RequestOutcomeQueue) Enqueue(batches ...RequestOutcomeBatch) int {
	if len(batches) == 0 {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pending = append(q.pending, batches...)
	if len(q.pending) > MaxPendingRequestOutcomeBatches {
		dropped := len(q.pending) - MaxPendingRequestOutcomeBatches
		q.pending = append([]RequestOutcomeBatch(nil), q.pending[dropped:]...)
		return dropped
	}
	return 0
}

// Len returns the number of pending batches.
func (q *RequestOutcomeQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.pending)
}

// Drain sends pending batches in order. On the first failure the failing
// batch and everything after it stay queued for the next retry.
func (q *RequestOutcomeQueue) Drain(ctx context.Context, sink RequestOutcomeSink) error {
	return q.drain(ctx, sink, 0)
}

// drain sends pending batches in order, optionally giving each batch its own
// deadline so a slow channel cannot consume the whole drain budget before the
// rest of the queue is tried.
func (q *RequestOutcomeQueue) drain(ctx context.Context, sink RequestOutcomeSink, perBatchTimeout time.Duration) error {
	if sink == nil {
		return errors.New("gateway: request outcome sink is required")
	}
	for {
		q.mu.Lock()
		if len(q.pending) == 0 {
			q.mu.Unlock()
			return nil
		}
		batch := q.pending[0]
		q.mu.Unlock()
		var err error
		if perBatchTimeout > 0 {
			sendCtx, cancel := context.WithTimeout(ctx, perBatchTimeout)
			err = sink.ReportRequestOutcomes(sendCtx, batch)
			cancel()
		} else {
			err = sink.ReportRequestOutcomes(ctx, batch)
		}
		if err != nil {
			return err
		}
		q.mu.Lock()
		if len(q.pending) > 0 && q.pending[0].BatchID == batch.BatchID {
			q.pending = q.pending[1:]
			if len(q.pending) == 0 {
				q.pending = nil
			}
		}
		q.mu.Unlock()
	}
}

// RunRequestOutcomeReporter flushes completed outcome buckets on every
// interval (one minute in production) and retries failed batches with the
// same batch_id. The oldest pending batches are dropped and logged when more
// than MaxPendingRequestOutcomeBatches accumulate.
func (g *Gateway) RunRequestOutcomeReporter(ctx context.Context, sink RequestOutcomeSink, interval time.Duration, logger *slog.Logger) {
	if interval <= 0 {
		interval = time.Minute
	}
	if logger == nil {
		logger = slog.Default()
	}
	q := &RequestOutcomeQueue{}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			batches := g.CollectRequestOutcomes(g.now().UTC())
			if dropped := q.Enqueue(batches...); dropped > 0 {
				logger.Warn("gateway: dropped request outcome batches", "dropped", dropped)
			}
			if q.Len() == 0 {
				continue
			}
			if err := q.drain(ctx, sink, usageEmitTimeout); err != nil && ctx.Err() == nil {
				logger.Warn("gateway: request outcome report failed; will retry", "error", err)
			}
		}
	}
}

// isDeadlineExceeded reports whether an upstream request failure happened
// because a deadline passed (timeout) rather than another transport failure.
func isDeadlineExceeded(err error, ctx context.Context) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// recordPoolOutcomeIf records one outcome for a pool request only (lease
// requests are not counted).
func (g *Gateway) recordPoolOutcomeIf(auth authScope, kind outcomeKind, at time.Time) {
	if auth.kind == "pool" {
		g.outcomes.record(auth.deployment, kind, at)
	}
}
