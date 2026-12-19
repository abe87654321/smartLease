package reports

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/ql/compute-lease/internal/canonjson"
)

// ETag returns a deterministic strong entity tag for the report content and
// representation format. generated_at is deliberately excluded so ETags stay
// stable for cheap polling while the underlying data is unchanged.
func (r Report) ETag(format string) string {
	payload := struct {
		Type       Type              `json:"report_type"`
		Region     string            `json:"region"`
		Currency   string            `json:"currency"`
		Data       map[string]any    `json:"data"`
		SourceRefs map[string]string `json:"source_refs"`
	}{
		Type: r.Type, Region: r.Region, Currency: r.Currency,
		Data: r.Data, SourceRefs: r.SourceRefs,
	}
	raw, err := json.Marshal(payload)
	if err == nil {
		if canonical, cerr := canonjson.Canonicalize(raw); cerr == nil {
			raw = canonical
		}
	}
	h := sha256.New()
	h.Write([]byte(format))
	h.Write([]byte{0})
	h.Write(raw)
	return `"` + hex.EncodeToString(h.Sum(nil)) + `"`
}
