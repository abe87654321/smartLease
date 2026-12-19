package events

import (
	"testing"
	"time"
)

func TestNextWebhookRetrySchedule(t *testing.T) {
	created := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	now := created.Add(30 * time.Second)
	wantDelays := []time.Duration{
		1 * time.Minute,
		2 * time.Minute,
		4 * time.Minute,
		8 * time.Minute,
		16 * time.Minute,
		32 * time.Minute,
		64 * time.Minute,
		128 * time.Minute,
		256 * time.Minute,
		6 * time.Hour,
	}
	for i, wantDelay := range wantDelays {
		attempts := i + 1
		next, retry := NextWebhookRetry(now, created, attempts)
		if !retry {
			t.Fatalf("attempts=%d: retry=false, want true", attempts)
		}
		if got := next.Sub(now); got != wantDelay {
			t.Errorf("attempts=%d: delay=%s, want %s", attempts, got, wantDelay)
		}
	}
	if _, retry := NextWebhookRetry(now, created, 1+WebhookMaxRetries); retry {
		t.Fatalf("attempts=%d: retry=true, want false (10 retries exhausted)", 1+WebhookMaxRetries)
	}
	// A retry whose scheduled time falls past the 24h window is not attempted.
	lateNow := created.Add(WebhookRetryWindow - 30*time.Second)
	if _, retry := NextWebhookRetry(lateNow, created, 1); retry {
		t.Fatal("retry scheduled beyond 24h window, want false")
	}
	// A failure exactly at the window boundary cannot retry.
	boundaryNow := created.Add(WebhookRetryWindow - time.Minute)
	next, retry := NextWebhookRetry(boundaryNow, created, 1)
	if retry {
		t.Fatalf("retry at boundary = %s retry=true, want false", next)
	}
	// Attempts below 1 are treated as the first failed attempt (defensive).
	next, retry = NextWebhookRetry(now, created, 0)
	if !retry || next.Sub(now) != WebhookInitialBackoff {
		t.Fatalf("attempts=0: next=%s retry=%v, want initial backoff", next, retry)
	}
}

func TestWebhookRetryConstants(t *testing.T) {
	if WebhookMaxRetries != 10 {
		t.Fatalf("WebhookMaxRetries=%d, want 10", WebhookMaxRetries)
	}
	if WebhookRetryWindow != 24*time.Hour {
		t.Fatalf("WebhookRetryWindow=%s, want 24h", WebhookRetryWindow)
	}
	if WebhookMaxBackoff > WebhookRetryWindow {
		t.Fatalf("WebhookMaxBackoff=%s exceeds window", WebhookMaxBackoff)
	}
}

func TestMatchEventGlob(t *testing.T) {
	tests := []struct {
		pattern string
		event   string
		want    bool
	}{
		{"*", "lease.signed", true},
		{"lease.*", "lease.signed", true},
		{"lease.*", "lease", false},
		{"lease.*", "invoice.issued", false},
		{"*.issued", "invoice.issued", true},
		{"lease.signed", "lease.signed", true},
		{"lease.signed", "lease.renewed", false},
		{"cap.*", "cap.warning", true},
		{"cap.warning", "cap.warning", true},
		{"*warning", "cap.warning", true},
		{"lease.*.x", "lease.signed.x", true},
		{"", "lease.signed", false},
	}
	for _, tt := range tests {
		if got := MatchEventGlob(tt.pattern, tt.event); got != tt.want {
			t.Errorf("MatchEventGlob(%q,%q)=%v, want %v", tt.pattern, tt.event, got, tt.want)
		}
	}
}
