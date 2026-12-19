package events

import "time"

// Webhook delivery retry policy (DESIGN.md §6.2: 10 retries with exponential
// backoff within 24h).
const (
	// WebhookMaxRetries is the number of retries after the initial attempt.
	WebhookMaxRetries = 10
	// WebhookInitialBackoff is the delay before the first retry.
	WebhookInitialBackoff = time.Minute
	// WebhookMaxBackoff caps a single retry delay.
	WebhookMaxBackoff = 6 * time.Hour
	// WebhookRetryWindow is the maximum time after event creation during
	// which delivery attempts are made.
	WebhookRetryWindow = 24 * time.Hour
)

// NextWebhookRetry computes the next retry time after a failed delivery
// attempt. attempts is the number of attempts already completed including the
// failed one. It returns retry=false when the retry count is exhausted or the
// next attempt would fall outside the 24h window.
func NextWebhookRetry(now, eventCreatedAt time.Time, attempts int) (time.Time, bool) {
	if attempts < 1 {
		attempts = 1
	}
	if attempts > WebhookMaxRetries {
		return time.Time{}, false
	}
	delay := WebhookInitialBackoff << (attempts - 1)
	if delay > WebhookMaxBackoff || delay <= 0 {
		delay = WebhookMaxBackoff
	}
	next := now.Add(delay)
	if !next.Before(eventCreatedAt.Add(WebhookRetryWindow)) {
		return time.Time{}, false
	}
	return next, true
}
