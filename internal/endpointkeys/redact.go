package endpointkeys

import (
	"encoding/json"
	"net/http"
	"regexp"
)

// endpointKeyCreatePathRe matches the show-once key creation routes: the
// lease endpoint key create and the contract-scoped pool key create (B1-05).
var endpointKeyCreatePathRe = regexp.MustCompile(`^/(?:v1/leases/[^/]+/endpoint|v1/token-contracts/[^/]+)/keys$`)

// RedactResponse is an idempotency.Config.RedactResponse hook for show-once
// endpoint key creation responses. It replaces the plaintext api_key with
// "[REDACTED]" before the response is persisted, so replays and the
// idempotency table never hold the secret; the first client response is
// unchanged. If the body cannot be parsed it is dropped rather than risking
// persistence of the plaintext key.
func RedactResponse(r *http.Request, _ int, body []byte) []byte {
	if r == nil || r.Method != http.MethodPost || r.URL == nil ||
		!endpointKeyCreatePathRe.MatchString(r.URL.Path) {
		return body
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}
	if _, ok := doc["api_key"]; !ok {
		return body
	}
	doc["api_key"] = json.RawMessage(`"[REDACTED]"`)
	out, err := json.Marshal(doc)
	if err != nil {
		return nil
	}
	return out
}
