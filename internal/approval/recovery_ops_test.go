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

	// The finish path logs its rejection too, without the WebAuthn body or any
	// user id/code material.
	logs.Reset()
	b2 := &testBrowser{t: t, mux: mux, codec: codec}
	if rec := b2.request(http.MethodGet, "/link/recover", nil, "", false); rec.Code != http.StatusOK {
		t.Fatalf("GET /link/recover (finish browser) = %d", rec.Code)
	}
	const authBodySentinel = `{"id":"AUTHENTICATOR_SENTINEL","rawId":"RAW_SENTINEL","response":{}}`
	rec = b2.request(http.MethodPost, "/link/passkey/recover/finish", strings.NewReader(authBodySentinel), "application/json", true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("recover/finish without ceremony = %d body=%s, want 400", rec.Code, rec.Body.String())
	}
	text = logs.String()
	if !strings.Contains(text, "recovery attempt rejected") || !strings.Contains(text, "route=recover/finish") ||
		!strings.Contains(text, "reason=no_ceremony") {
		t.Fatalf("ops log missing finish rejection event: %s", text)
	}
	for _, leak := range []string{authBodySentinel, "AUTHENTICATOR_SENTINEL", "RAW_SENTINEL", "QLRC-"} {
		if strings.Contains(text, leak) {
			t.Fatalf("finish ops log leaked %q: %s", leak, text)
		}
	}
}
