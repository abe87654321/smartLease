package gateway

import (
	"context"
	"net/http"
)

// RequestTelemetry is one gateway-served inference request's latency/error
// telemetry record. It never carries bearer tokens, keys, headers, request or
// response bodies, or upstream text; Path is the request URL path only (query
// omitted) and the scope identifiers are server-assigned ids.
type RequestTelemetry struct {
	NodeID       string
	ScopeKind    string // "lease" or "pool"; "" for rejected/unauthenticated requests
	LeaseID      string
	ContractID   string
	DeploymentID string
	Method       string
	Path         string
	Status       int
	Outcome      string
	LatencyMS    int64
	Streaming    bool
}

// RequestTelemetrySink receives one RequestTelemetry per gateway request. It
// must be fast and must not log/secrets; nil disables telemetry.
type RequestTelemetrySink interface {
	RecordRequestTelemetry(ctx context.Context, rec RequestTelemetry)
}

func telemetryOutcome(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "ok"
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "auth_error"
	case status == http.StatusBadRequest:
		return "bad_request"
	case status == http.StatusNotFound:
		return "not_found"
	case status == http.StatusMethodNotAllowed:
		return "method_not_allowed"
	case status == http.StatusRequestEntityTooLarge:
		return "body_too_large"
	case status == http.StatusUnsupportedMediaType:
		return "unsupported_media_type"
	case status == http.StatusTooManyRequests:
		return "rate_limited"
	case status == http.StatusBadGateway:
		return "upstream_error"
	case status == http.StatusServiceUnavailable:
		return "unavailable"
	case status >= 500:
		return "error"
	default:
		return "client_error"
	}
}

// telemetryResponseWriter captures the response status for request telemetry
// while preserving Flush/Unwrap for streaming/ResponseController callers.
type telemetryResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *telemetryResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *telemetryResponseWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (w *telemetryResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *telemetryResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
