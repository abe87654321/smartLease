package redact

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ql/compute-lease/internal/requestid"
)

func TestMiddlewareNilLoggerStillRedacts(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	defer slog.SetDefault(prev)

	h := Middleware(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/v1/x/qla_PATH_SECRET_123456", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	out := buf.String()
	if strings.Contains(out, "qla_PATH_SECRET_123456") {
		t.Errorf("Middleware(nil) logged secret path:\n%s", out)
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Errorf("Middleware(nil) did not redact path:\n%s", out)
	}
}

func TestMiddlewareLogsRequestWithoutSecrets(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, nil)

	h := requestid.Middleware(Middleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		logger.InfoContext(r.Context(), "handler qla_HANDLER_SECRET", "cookie", "PASSKEY_COOKIE")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("body qla_RESPONSE_SECRET"))
	})))

	req := httptest.NewRequest(http.MethodPost, "/v1/oauth/token?refresh_token=qlr_QUERY_SECRET", nil)
	req.Header.Set("Authorization", "Bearer qla_HEADER_SECRET")
	req.Header.Set("Cookie", "session=PASSKEY_COOKIE")
	req.Header.Set(requestid.Header, "req-12345678")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", rec.Code)
	}
	out := buf.String()
	for _, raw := range []string{
		"qla_HANDLER_SECRET", "PASSKEY_COOKIE", "qla_RESPONSE_SECRET",
		"qlr_QUERY_SECRET", "qla_HEADER_SECRET",
	} {
		if strings.Contains(out, raw) {
			t.Errorf("request log leaked %q:\n%s", raw, out)
		}
	}
	for _, want := range []string{
		`"msg":"http_request"`, `"method":"POST"`, `"path":"/v1/oauth/token"`,
		`"status":201`, `"request_id":"req-12345678"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("request log missing %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "?refresh_token") {
		t.Errorf("request log included query string:\n%s", out)
	}
}

func TestMiddlewareDoesNotCommitStatusBeforeHandler(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, nil)
	h := Middleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/wallet", nil))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", rec.Code)
	}
	if !strings.Contains(buf.String(), `"status":202`) {
		t.Errorf("log did not record status 202:\n%s", buf.String())
	}
}

type flushRecorder struct {
	header  http.Header
	status  int
	flushed bool
}

func (f *flushRecorder) Header() http.Header { return f.header }
func (f *flushRecorder) WriteHeader(code int) {
	f.status = code
}
func (f *flushRecorder) Write(p []byte) (int, error) {
	if f.status == 0 {
		f.status = http.StatusOK
	}
	return len(p), nil
}
func (f *flushRecorder) Flush() { f.flushed = true }

func TestMiddlewarePreservesFlusher(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(&buf, nil)
	h := Middleware(logger)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := w.(http.Flusher)
		if !ok {
			t.Error("wrapped ResponseWriter does not implement http.Flusher")
			return
		}
		f.Flush()
	}))
	fr := &flushRecorder{header: make(http.Header)}
	req := httptest.NewRequest(http.MethodGet, "/v1/events/stream", nil)
	h.ServeHTTP(fr, req)
	if !fr.flushed {
		t.Error("underlying Flusher was not called")
	}
	if fr.status != http.StatusOK {
		t.Errorf("status = %d, want 200", fr.status)
	}
}
