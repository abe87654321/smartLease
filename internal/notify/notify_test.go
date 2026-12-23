package notify

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/events"
)

type fakeResolver struct{}

func (fakeResolver) LookupIP(context.Context, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLogNotifierAndServiceRouting(t *testing.T) {
	var buf strings.Builder
	logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	svc, err := NewService(logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := Message{WalletID: "w_1", ChannelRef: "homebot:feishu-xxx", Event: "reports.nightly", Subject: "Daily summary", Text: "# Summary\n- cost: 10.00 CNY"}
	if err := svc.Notify(context.Background(), msg); err != nil {
		t.Fatalf("Notify log: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"notify: message", "w_1", "homebot:[redacted]", "reports.nightly", "Daily summary", "# Summary"} {
		if !strings.Contains(out, want) {
			t.Errorf("log output missing %q: %s", want, out)
		}
	}
	if strings.Contains(out, "feishu-xxx") {
		t.Fatalf("log output leaked the raw channel_ref: %s", out)
	}
	// webhook: channel without a configured webhook notifier fails closed
	// without echoing the secret-bearing URL in the error.
	err = svc.Notify(context.Background(), Message{ChannelRef: "webhook:https://hooks.example.test/services/T1/B2/secret-path"})
	if err == nil {
		t.Fatal("webhook channel succeeded without webhook notifier")
	}
	if strings.Contains(err.Error(), "secret-path") {
		t.Fatalf("error leaked the webhook URL path: %v", err)
	}
}

func TestWebhookNotifierValidatesPostsAndRejectsSSRF(t *testing.T) {
	var gotBody map[string]string
	var gotPath, gotMethod string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotMethod, gotPath = r.Method, r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(raw, &gotBody); err != nil {
			t.Errorf("webhook body: %v", err)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok")), Header: make(http.Header)}, nil
	})}
	notifier := &WebhookNotifier{Client: client, Resolver: fakeResolver{}, Timeout: time.Second}
	msg := Message{WalletID: "w_1", ChannelRef: "webhook:https://hooks.example.test/notify", Event: "reports.nightly", Subject: "Daily summary", Text: "cost 10.00 CNY"}
	if err := notifier.Notify(context.Background(), msg); err != nil {
		t.Fatalf("Notify webhook: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/notify" ||
		gotBody["wallet_id"] != "w_1" || gotBody["event"] != "reports.nightly" ||
		gotBody["subject"] != "Daily summary" || gotBody["text"] != "cost 10.00 CNY" {
		t.Fatalf("webhook request method=%q path=%q body=%v", gotMethod, gotPath, gotBody)
	}

	// SSRF/HTTPS validation happens before any HTTP call.
	for _, bad := range []string{
		"webhook:http://hooks.example.test/notify",
		"webhook:https://127.0.0.1/notify",
		"webhook:https://localhost/notify",
		"webhook:https://hooks.example.test/notify#frag",
	} {
		called := false
		n := &WebhookNotifier{
			Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				called = true
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			})},
			Resolver: fakeResolver{}, Timeout: time.Second,
		}
		if err := n.Notify(context.Background(), Message{ChannelRef: bad}); err == nil {
			t.Errorf("Notify(%q) succeeded, want rejection", bad)
		}
		if called {
			t.Errorf("Notify(%q) made an HTTP call despite rejection", bad)
		}
	}
	// Non-2xx response is an error.
	n := &WebhookNotifier{
		Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusBadGateway, Body: io.NopCloser(strings.NewReader("bad")), Header: make(http.Header)}, nil
		})},
		Resolver: fakeResolver{}, Timeout: time.Second,
	}
	if err := n.Notify(context.Background(), msg); err == nil {
		t.Fatal("webhook 502 succeeded, want error")
	}
	// Non-webhook channel is refused by the webhook notifier itself.
	if err := n.Notify(context.Background(), Message{ChannelRef: "homebot:x"}); err == nil {
		t.Fatal("non-webhook channel accepted by WebhookNotifier")
	}
}

func TestMaskChannelRefHidesSecrets(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"homebot:feishu-xxx", "homebot:[redacted]"},
		{"webhook:https://hooks.example.test/services/T1/B2/secret?token=abc", "webhook:https://hooks.example.test/[redacted]"},
		{"webhook:http://127.0.0.1/x", "webhook:http://127.0.0.1/[redacted]"},
		{"webhook:not-a-url", "webhook:[redacted]"},
		{"raw-token-without-scheme", "[redacted]"},
	}
	for _, tc := range cases {
		if got := MaskChannelRef(tc.in); got != tc.want {
			t.Errorf("MaskChannelRef(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if strings.Contains(MaskChannelRef(tc.in), "secret") || strings.Contains(MaskChannelRef(tc.in), "feishu-xxx") ||
			strings.Contains(MaskChannelRef(tc.in), "raw-token") {
			t.Errorf("MaskChannelRef(%q) leaked secret content: %q", tc.in, MaskChannelRef(tc.in))
		}
	}
}

func TestNightlyDateLocalTimezoneAndHourGate(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatalf("load location: %v", err)
	}
	// 14:00 UTC = 22:00 Asia/Shanghai: before 23:00 local, not due.
	if date, due := NightlyDate(time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC), loc, 23); date != "2026-12-23" || due {
		t.Fatalf("22:00 local = date %q due %v, want 2026-12-23 false", date, due)
	}
	// 15:30 UTC = 23:30 Asia/Shanghai: due.
	if date, due := NightlyDate(time.Date(2026, 12, 23, 15, 30, 0, 0, time.UTC), loc, 23); date != "2026-12-23" || !due {
		t.Fatalf("23:30 local = date %q due %v, want 2026-12-23 true", date, due)
	}
	// 16:30 UTC = 00:30 next day local: new date key, not due at hour 23.
	if date, due := NightlyDate(time.Date(2026, 12, 23, 16, 30, 0, 0, time.UTC), loc, 23); date != "2026-12-24" || due {
		t.Fatalf("00:30 local = date %q due %v, want 2026-12-24 false", date, due)
	}
	// Out-of-range hour falls back to DefaultNightlyHour; nil loc uses UTC.
	if _, due := NightlyDate(time.Date(2026, 12, 23, 23, 0, 0, 0, time.UTC), nil, 99); !due {
		t.Fatal("nil loc at 23:00 UTC with invalid hour should be due via default 23")
	}
}

var _ events.IPResolver = fakeResolver{}
