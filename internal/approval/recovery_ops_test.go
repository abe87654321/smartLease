package approval

import (
	"bytes"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/ratelimit"
)

func TestRecoveryFailuresLogOpsLineWithoutCode(t *testing.T) {
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	store := newFakeApprovalStore()
	svc := newTestService(t, store, &now)
	codec, err := NewSessionCodec([]byte(testSessionSecret), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	limiter, err := ratelimit.New(1, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h, err := NewHandler(HandlerConfig{
		Service: svc, Codec: codec, SecureCookies: false, CodeLimiter: limiter, Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	b := &testBrowser{t: t, mux: mux, codec: codec}
	if rec := b.request(http.MethodGet, "/link/recover", nil, "", false); rec.Code != http.StatusOK {
		t.Fatalf("GET /link/recover = %d", rec.Code)
	}
	const attempted = "QLRC-AAAA-AAAA-AAAA-AAAA-AAAA"
	body := `{"code":"` + attempted + `"}`
	rec := b.request(http.MethodPost, "/link/passkey/recover/begin", strings.NewReader(body), "application/json", true)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("invalid recover/begin = %d body=%s", rec.Code, rec.Body.String())
	}
	text := logs.String()
	if !strings.Contains(text, "recovery attempt rejected") || !strings.Contains(text, "route=recover/begin") ||
		!strings.Contains(text, "reason=invalid_code") {
		t.Fatalf("ops log missing invalid recovery event: %s", text)
	}
	if strings.Contains(text, attempted) || strings.Contains(text, "QLRC-") {
		t.Fatalf("ops log leaked the submitted recovery code: %s", text)
	}
	// The same IP hits the per-minute limiter; the next attempt logs the
	// rate-limited reason and still never contains the code.
	logs.Reset()
	rec = b.request(http.MethodPost, "/link/passkey/recover/begin", strings.NewReader(body), "application/json", true)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("rate limited recover/begin = %d body=%s", rec.Code, rec.Body.String())
	}
	text = logs.String()
	if !strings.Contains(text, "recovery attempt rejected") || !strings.Contains(text, "reason=rate_limited") {
		t.Fatalf("ops log missing rate-limited recovery event: %s", text)
	}
	if strings.Contains(text, attempted) || strings.Contains(text, "QLRC-") {
		t.Fatalf("rate-limited ops log leaked the submitted recovery code: %s", text)
	}
}
