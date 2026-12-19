package events

import (
	"encoding/json"
	"net/http"
	"regexp"
)

var webhookSubscriptionCreatePathRe = regexp.MustCompile(`^/v1/events/subscriptions$`)

// RedactWebhookResponse is an idempotency.Config.RedactResponse hook for
// show-once webhook subscription secrets. The first response is unchanged;
// persisted/replayed responses store "[REDACTED]" instead of the secret.
// Malformed bodies are dropped rather than risking persistence of the secret.
func RedactWebhookResponse(r *http.Request, _ int, body []byte) []byte {
	if r == nil || r.Method != http.MethodPost || r.URL == nil ||
		!webhookSubscriptionCreatePathRe.MatchString(r.URL.Path) {
		return body
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}
	if _, ok := doc["secret"]; !ok {
		return body
	}
	doc["secret"] = json.RawMessage(`"[REDACTED]"`)
	out, err := json.Marshal(doc)
	if err != nil {
		return nil
	}
	return out
}
