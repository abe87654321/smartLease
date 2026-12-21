package gateway_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// TestGatewayRefusesBodiesTheUpstreamReadsDifferently: the inference runtime
// parses request bodies more leniently than the gateway (1 and "true" are
// booleans, NaN is a number). Such a body would stream without the forced
// include_usage and so without metering; it must never reach the upstream.
func TestGatewayRefusesBodiesTheUpstreamReadsDifferently(t *testing.T) {
	var calls int64
	_, sink, client, base := startStreamingGateway(t, func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"free\"}}]}\n\ndata: [DONE]\n\n")
	})
	for name, body := range map[string]string{
		"stream one":           `{"model":"m","messages":[],"stream":1}`,
		"stream float":         `{"model":"m","messages":[],"stream":1.0}`,
		"stream string true":   `{"model":"m","messages":[],"stream":"true"}`,
		"stream string yes":    `{"model":"m","messages":[],"stream":"yes"}`,
		"stream array":         `{"model":"m","messages":[],"stream":[true]}`,
		"duplicate, last lax":  `{"model":"m","messages":[],"stream":false,"stream":1}`,
		"escaped key":          `{"model":"m","messages":[],"\u0073tream":1}`,
		"NaN":                  `{"model":"m","messages":[],"stream":true,"x":NaN}`,
		"Infinity":             `{"model":"m","messages":[],"stream":true,"x":Infinity}`,
		"byte order mark":      "\ufeff" + `{"model":"m","messages":[],"stream":true}`,
		"trailing data":        `{"model":"m","messages":[],"stream":true} {}`,
		"top-level array":      `[{"stream":true}]`,
		"top-level null":       `null`,
		"form encoded":         `stream=true&model=m`,
		"truncated":            `{"model":"m","stream":true`,
		"control char literal": "{\"model\":\"a\nb\",\"stream\":true}",
	} {
		t.Run(name, func(t *testing.T) {
			resp, raw := postInference(t, client, base, body)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d body = %s, want 400", resp.StatusCode, raw)
			}
		})
	}
	if got := atomic.LoadInt64(&calls); got != 0 {
		t.Fatalf("upstream calls = %d, want 0", got)
	}
	if n := len(sink.snapshot()); n != 0 {
		t.Fatalf("usage batches = %d, want 0", n)
	}
	// A refused request does not flag the lease: a valid one still goes through.
	if resp, raw := postInference(t, client, base, `{"model":"m","messages":[],"stream":true}`); resp.StatusCode != http.StatusOK {
		t.Fatalf("valid request status = %d body = %s, want 200", resp.StatusCode, raw)
	}
}

// TestGatewayForwardsWhatItParsed: the upstream receives one unambiguous
// "stream" value with all other fields intact, and null means "not streaming".
func TestGatewayForwardsWhatItParsed(t *testing.T) {
	var got atomic.Value
	_, sink, client, base := startStreamingGateway(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got.Store(string(raw))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	})
	tests := []struct {
		name, body, stream string
		includeUsage       bool
	}{
		{"absent", `{"model":"m","seed":9007199254740993,"messages":[{"role":"user","content":"a<b & é"}]}`, "", false},
		{"null", `{"model":"m","seed":9007199254740993,"messages":[{"role":"user","content":"a<b & é"}],"stream":null}`, "null", false},
		{"false", `{"model":"m","seed":9007199254740993,"messages":[{"role":"user","content":"a<b & é"}],"stream":false}`, "false", false},
		{"duplicate keys", `{"stream":false,"model":"m","seed":9007199254740993,"messages":[{"role":"user","content":"a<b & é"}],"stream":true}`, "true", true},
		{"client opts out of usage", `{"model":"m","seed":9007199254740993,"messages":[{"role":"user","content":"a<b & é"}],"stream":true,"stream_options":{"include_usage":false}}`, "true", true},
		{"null options", `{"model":"m","seed":9007199254740993,"messages":[{"role":"user","content":"a<b & é"}],"stream":true,"stream_options":null}`, "true", true},
	}
	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, raw := postInference(t, client, base, tc.body)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d body = %s, want 200", resp.StatusCode, raw)
			}
			sent := got.Load().(string)
			if n := strings.Count(sent, `"stream":`); (tc.stream == "" && n != 0) || (tc.stream != "" && n != 1) {
				t.Fatalf("upstream body has %d stream keys: %s", n, sent)
			}
			var req struct {
				Seed     json.Number     `json:"seed"`
				Stream   json.RawMessage `json:"stream"`
				Messages []struct {
					Content string `json:"content"`
				} `json:"messages"`
				Options struct {
					IncludeUsage bool `json:"include_usage"`
				} `json:"stream_options"`
			}
			if err := json.Unmarshal([]byte(sent), &req); err != nil {
				t.Fatal(err)
			}
			if string(req.Stream) != tc.stream || req.Options.IncludeUsage != tc.includeUsage {
				t.Fatalf("upstream stream=%s include_usage=%v, want %s/%v", req.Stream, req.Options.IncludeUsage, tc.stream, tc.includeUsage)
			}
			if req.Seed != "9007199254740993" || len(req.Messages) != 1 || req.Messages[0].Content != "a<b & é" {
				t.Fatalf("request fields changed on the way upstream: %s", sent)
			}
			if n := len(sink.snapshot()); n != i+1 {
				t.Fatalf("usage batches = %d, want %d", n, i+1)
			}
		})
	}
}

func postInference(t *testing.T, client *http.Client, base, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/v1/chat/completions", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer qlk_cn-gd_stream_key_1234567890")
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(raw)
}
