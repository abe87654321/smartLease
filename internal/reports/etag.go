package reports

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/ql/compute-lease/internal/canonjson"
)

// ETag returns a deterministic strong entity tag for the report content and
// representation format. generated_at and the window bounds that follow the
// clock are deliberately excluded so ETags stay stable for cheap polling while
// the underlying data is unchanged.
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
	if r.clockBounds != (clockBounds{}) {
		payload.Data, payload.SourceRefs = r.withoutClockBounds()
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

// withoutClockBounds returns copies of the data and source refs in which the
// clock-driven window bounds are replaced by fixed markers. Only data.window
// and the metric refs ("metric:...:<from>:<to>", alone or joined to a ledger
// ref) carry them.
func (r Report) withoutClockBounds() (map[string]any, map[string]string) {
	bounds := []struct {
		at          time.Time
		key, marker string
	}{
		{r.clockBounds.From, "from", "clock-from"},
		{r.clockBounds.To, "to", "clock-to"},
	}

	data := r.Data
	if win, ok := r.Data["window"].(map[string]any); ok {
		fixed := make(map[string]any, len(win))
		for k, v := range win {
			fixed[k] = v
		}
		for _, b := range bounds {
			if !b.at.IsZero() {
				fixed[b.key] = b.marker
			}
		}
		data = make(map[string]any, len(r.Data))
		for k, v := range r.Data {
			data[k] = v
		}
		data["window"] = fixed
	}

	refs := make(map[string]string, len(r.SourceRefs))
	for path, ref := range r.SourceRefs {
		if strings.Contains(ref, "metric:") {
			for _, b := range bounds {
				if !b.at.IsZero() {
					ref = strings.ReplaceAll(ref, b.at.UTC().Format(time.RFC3339), b.marker)
				}
			}
		}
		refs[path] = ref
	}
	return data, refs
}
