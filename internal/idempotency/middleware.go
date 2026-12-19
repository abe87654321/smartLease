// Package idempotency implements the per-agent Idempotency-Key middleware
// (DESIGN.md §7 rule 5, IMPLEMENTATION.md SI-13): all state-changing writes
// require the header; the same agent + key + request replays the stored
// response; the same agent + key + different request returns 409
// IDEMPOTENCY_KEY_REUSED. Keys are retained for 24h.
package idempotency

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/canonjson"
)

var (
	// ErrNotFound is returned when no idempotency record exists for a key.
	ErrNotFound = errors.New("idempotency record not found")
	// ErrInProgress is returned internally when a concurrent request holds a
	// pending placeholder and does not complete within the wait window.
	ErrInProgress = errors.New("idempotency request in progress")
)

// Record is a persisted idempotency entry. ResponseStatus == 0 means the
// request is still in progress (placeholder).
type Record struct {
	AgentID        string
	Key            string
	RequestHash    []byte
	ResponseStatus int
	ResponseBody   []byte
	CreatedAt      time.Time
}

// Store is the persistence contract for idempotency records.
type Store interface {
	Get(ctx context.Context, agentID, key string) (Record, error)
	// Insert stores a pending placeholder; it returns false (no error) if the
	// (agentID, key) record already exists.
	Insert(ctx context.Context, rec Record) (bool, error)
	// Complete stores the response only if the record is still pending
	// (response_status IS NULL). It returns false if the row was completed or
	// replaced by another owner.
	Complete(ctx context.Context, agentID, key string, status int, body []byte) (bool, error)
	// Delete removes the record only if created_at still matches the observed
	// value (compare-and-swap), preventing one request from deleting a newer
	// placeholder inserted after TTL expiry. It returns false if nothing matched.
	Delete(ctx context.Context, agentID, key string, createdAt time.Time) (bool, error)
}

// Config configures the middleware. Zero values use production defaults.
type Config struct {
	Now          func() time.Time
	TTL          time.Duration
	WaitTimeout  time.Duration
	PollInterval time.Duration
	// Principal extracts the authenticated agent ID. Defaults to
	// auth.PrincipalFromContext.
	Principal func(ctx context.Context) (agentID string, ok bool)
	// RedactResponse optionally transforms the response body before it is
	// persisted for replay (e.g. to strip show-once secrets such as endpoint
	// keys). The first response to the client is unaffected. Returning nil
	// skips body persistence.
	RedactResponse func(req *http.Request, status int, body []byte) []byte
}

// Middleware enforces per-agent idempotency for /v1 writes.
type Middleware struct {
	store          Store
	now            func() time.Time
	ttl            time.Duration
	waitTimeout    time.Duration
	pollInterval   time.Duration
	principal      func(ctx context.Context) (string, bool)
	redactResponse func(req *http.Request, status int, body []byte) []byte
}

const (
	defaultTTL          = 24 * time.Hour
	defaultWaitTimeout  = 5 * time.Second
	defaultPollInterval = 25 * time.Millisecond
	maxKeyLength        = 200
	maxBodyBytes        = 1 << 20
	maxHandleAttempts   = 5
	completeAttempts    = 3
	completeRetryDelay  = 250 * time.Millisecond
)

// New validates dependencies and builds the idempotency middleware.
func New(store Store, cfg Config) (*Middleware, error) {
	if store == nil {
		return nil, errors.New("idempotency: store is required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.TTL <= 0 {
		cfg.TTL = defaultTTL
	}
	if cfg.WaitTimeout <= 0 {
		cfg.WaitTimeout = defaultWaitTimeout
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = defaultPollInterval
	}
	if cfg.Principal == nil {
		cfg.Principal = func(ctx context.Context) (string, bool) {
			p, ok := auth.PrincipalFromContext(ctx)
			return p.AgentID, ok
		}
	}
	return &Middleware{
		store:          store,
		now:            cfg.Now,
		ttl:            cfg.TTL,
		waitTimeout:    cfg.WaitTimeout,
		pollInterval:   cfg.PollInterval,
		principal:      cfg.Principal,
		redactResponse: cfg.RedactResponse,
	}, nil
}

// idempotencyExemptWrites are POST routes that do not change server state (or
// verify their own single-use proof, e.g. OAuth exchange) and therefore do
// not take an Idempotency-Key. Every other non-safe /v1 method requires one.
var idempotencyExemptWrites = map[string]struct{}{
	"POST /v1/oauth/device":  {},
	"POST /v1/oauth/token":   {},
	"POST /v1/oauth/refresh": {},
	"POST /v1/quotes/deploy": {},
	"POST /v1/quotes/lease":  {},
	// reports/ask is a read-only query over the wallet's reports.
	"POST /v1/reports/ask": {},
}

func requiresIdempotency(r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, "/v1/") && r.URL.Path != "/v1" {
		return false
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return false
	}
	_, exempt := idempotencyExemptWrites[r.Method+" "+r.URL.Path]
	return !exempt
}

// Wrap returns next protected by per-agent idempotency for write routes.
func (m *Middleware) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !requiresIdempotency(r) {
			next.ServeHTTP(w, r)
			return
		}
		agentID, ok := m.principal(r.Context())
		if !ok || strings.TrimSpace(agentID) == "" {
			apierr.WriteError(w, apierr.New(apierr.CodeUnauthenticated, "authentication required"))
			return
		}
		key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
		if key == "" {
			apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyRequired, "Idempotency-Key header is required"))
			return
		}
		if len(key) > maxKeyLength {
			apierr.WriteError(w, validationError("Idempotency-Key must be at most 200 characters"))
			return
		}
		body, err := readAndRestoreBody(r)
		if err != nil {
			apierr.WriteError(w, err)
			return
		}
		m.handle(w, r, next, agentID, key, hashRequest(r, body))
	})
}

func readAndRestoreBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return nil, validationError("invalid request body")
	}
	if len(body) > maxBodyBytes {
		e := apierr.New(apierr.CodeInternal, "request body too large")
		e.HTTP = http.StatusRequestEntityTooLarge
		return nil, e
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}

func validationError(detail string) apierr.Error {
	e := apierr.New(apierr.CodeInternal, detail)
	e.HTTP = http.StatusBadRequest
	return e
}

func inProgressError() apierr.Error {
	e := apierr.New(apierr.CodeInternal,
		"request with this Idempotency-Key is still in progress or its previous attempt did not complete",
		"retry with the same Idempotency-Key shortly")
	e.HTTP = http.StatusConflict
	return e
}

// hashRequest binds the key to method, path+query and the canonical (JCS) JSON
// body, so a key reused for any different request is rejected with 409.
func hashRequest(r *http.Request, body []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(r.Method))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(r.URL.RequestURI()))
	_, _ = h.Write([]byte{0})
	if len(body) > 0 {
		if json.Valid(body) {
			if canonical, err := canonjson.Canonicalize(body); err == nil {
				_, _ = h.Write(canonical)
			} else {
				_, _ = h.Write(body)
			}
		} else {
			_, _ = h.Write(body)
		}
	}
	return h.Sum(nil)
}

func (m *Middleware) handle(w http.ResponseWriter, r *http.Request, next http.Handler, agentID, key string, hash []byte) {
	ctx := r.Context()
	now := m.now().UTC().Truncate(time.Microsecond)
	for attempt := 0; attempt < maxHandleAttempts; attempt++ {
		rec, err := m.store.Get(ctx, agentID, key)
		if err == nil {
			if m.now().Sub(rec.CreatedAt) >= m.ttl {
				// Compare-and-swap delete: never remove a newer placeholder
				// inserted by another request after this record expired.
				if _, err := m.store.Delete(ctx, agentID, key, rec.CreatedAt); err != nil {
					apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
					return
				}
				continue
			}
			m.handleExisting(w, r, next, agentID, key, hash, rec)
			return
		}
		if !errors.Is(err, ErrNotFound) {
			apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
			return
		}
		inserted, err := m.store.Insert(ctx, Record{
			AgentID:     agentID,
			Key:         key,
			RequestHash: hash,
			CreatedAt:   now,
		})
		if err != nil {
			apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
			return
		}
		if inserted {
			// Verify the placeholder is still ours before executing: another
			// request could have expired/replaced it between insert and use.
			own, err := m.store.Get(ctx, agentID, key)
			if err != nil {
				apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
				return
			}
			if !bytes.Equal(own.RequestHash, hash) || !own.CreatedAt.Equal(now) {
				continue
			}
			m.executeOwner(w, r, next, agentID, key, now)
			return
		}
	}
	apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
}

func (m *Middleware) handleExisting(w http.ResponseWriter, r *http.Request, next http.Handler, agentID, key string, hash []byte, rec Record) {
	if !bytes.Equal(rec.RequestHash, hash) {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyReused,
			"Idempotency-Key was already used with a different request",
			"use a new Idempotency-Key for a different request"))
		return
	}
	if rec.ResponseStatus != 0 {
		writeReplay(w, rec.ResponseStatus, rec.ResponseBody)
		return
	}
	// Pending: another request with the same key is executing. Wait for it to
	// complete and replay its response, or fail with 409 if it stalls.
	completed, err := m.waitForCompletion(r.Context(), agentID, key)
	if err != nil {
		// ErrNotFound here means the owner aborted (e.g. panicked) and cleaned
		// up its placeholder; treat it as a retryable conflict, not a 500.
		if errors.Is(err, ErrInProgress) || errors.Is(err, ErrNotFound) {
			apierr.WriteError(w, inProgressError())
			return
		}
		if r.Context().Err() != nil {
			return
		}
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	if !bytes.Equal(completed.RequestHash, hash) {
		apierr.WriteError(w, apierr.New(apierr.CodeIdempotencyKeyReused,
			"Idempotency-Key was already used with a different request",
			"use a new Idempotency-Key for a different request"))
		return
	}
	if completed.ResponseStatus == 0 {
		apierr.WriteError(w, inProgressError())
		return
	}
	writeReplay(w, completed.ResponseStatus, completed.ResponseBody)
}

func (m *Middleware) waitForCompletion(ctx context.Context, agentID, key string) (Record, error) {
	deadline := time.NewTimer(m.waitTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(m.pollInterval)
	defer ticker.Stop()
	for {
		rec, err := m.store.Get(ctx, agentID, key)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return Record{}, ErrNotFound
			}
			return Record{}, err
		}
		if rec.ResponseStatus != 0 {
			return rec, nil
		}
		select {
		case <-ctx.Done():
			return Record{}, ctx.Err()
		case <-deadline.C:
			return Record{}, ErrInProgress
		case <-ticker.C:
		}
	}
}

type captureWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (c *captureWriter) Header() http.Header { return c.header }
func (c *captureWriter) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
}
func (c *captureWriter) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.body.Write(p)
}

func (m *Middleware) executeOwner(w http.ResponseWriter, r *http.Request, next http.Handler, agentID, key string, createdAt time.Time) {
	cap := &captureWriter{header: make(http.Header)}
	completed := false
	keepPending := false
	// On a panic or other abnormal exit the placeholder is removed so a retry
	// can proceed. Once the handler has returned, a persistence failure keeps
	// the pending row (fail closed) rather than allowing re-execution.
	defer func() {
		if completed || keepPending {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = m.store.Delete(cleanupCtx, agentID, key, createdAt)
	}()

	next.ServeHTTP(cap, r)
	status := cap.status
	if status == 0 {
		status = http.StatusOK
	}
	body := cap.body.Bytes()
	storeBody := body
	if m.redactResponse != nil {
		storeBody = m.redactResponse(r, status, append([]byte(nil), body...))
	}
	if len(storeBody) == 0 || !json.Valid(storeBody) {
		// All /v1 write responses are JSON or empty; non-JSON payloads are not
		// stored in the jsonb response_body column.
		storeBody = nil
	}
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	keepPending = true
	persisted := false
	for attempt := 0; attempt < completeAttempts; attempt++ {
		ok, err := m.store.Complete(persistCtx, agentID, key, status, append([]byte(nil), storeBody...))
		if err == nil && ok {
			persisted = true
			break
		}
		if err == nil && !ok {
			// Ownership was lost (the placeholder was replaced); do not
			// overwrite another request's record and do not retry.
			break
		}
		if attempt < completeAttempts-1 {
			time.Sleep(completeRetryDelay)
		}
	}
	if !persisted {
		apierr.WriteError(w, apierr.New(apierr.CodeInternal, apierr.InternalDetail))
		return
	}
	keepPending = false
	completed = true

	for k, vals := range cap.header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(status)
	if len(body) > 0 {
		_, _ = w.Write(body)
	}
}

func writeReplay(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Cache-Control", "no-store")
	if len(body) > 0 {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.WriteHeader(status)
	if len(body) > 0 {
		_, _ = w.Write(body)
	}
}
