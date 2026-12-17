// Package requestid assigns a request identifier to every HTTP request and
// exposes it through the request context for logging and tracing.
package requestid

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"sync/atomic"
	"time"
)

// Header is the request/response header carrying the request identifier.
const Header = "X-Request-ID"

// validID accepts client-supplied IDs only when they are bounded and safe for
// logs/headers (no whitespace, control characters or markup).
var validID = regexp.MustCompile(`^[A-Za-z0-9._-]{8,128}$`)

type ctxKey struct{}

var fallbackCounter atomic.Uint64

// New returns a fresh 128-bit random request identifier as 32 hex chars.
func New() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("%016x%016x", uint64(time.Now().UnixNano()), fallbackCounter.Add(1))
}

// WithContext stores id in ctx.
func WithContext(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// FromContext returns the request identifier stored in ctx, or "".
func FromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(ctxKey{}).(string)
	return id
}

// Middleware reuses a valid incoming X-Request-ID or generates a new one,
// stores it in the request context, and echoes it on the response.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(Header)
		if !validID.MatchString(id) {
			id = New()
		}
		w.Header().Set(Header, id)
		next.ServeHTTP(w, r.WithContext(WithContext(r.Context(), id)))
	})
}
