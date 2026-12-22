package prober

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ql/compute-lease/internal/perf"
)

// Probe outcomes (docs/PERFORMANCE-BILLBOARD-BUILD.md §5.3).
const (
	OutcomeOK            = "ok"
	OutcomeShortOutput   = "short_output"
	OutcomeHTTP5xx       = "http_5xx"
	OutcomeTooBusy       = "too_busy"
	OutcomeTimeout       = "timeout"
	OutcomeBrokenStream  = "broken_stream"
	OutcomeConnectError  = "connect_error"
	OutcomeDraining      = "draining"
	OutcomeCapReached    = "cap_reached"
	OutcomeClientError   = "client_error"
	OutcomePlatformError = "platform_error"
)

// CheckRequest is one probe check against a deployment's node endpoint.
type CheckRequest struct {
	NodeURL     string
	SessionKey  string
	Model       string
	RequestType string
	Prompt      string
	// Timeout optionally overrides the request type's standard timeout
	// (tests use a short value).
	Timeout time.Duration
}

// CheckResult is one perf_samples-shaped check outcome.
type CheckResult struct {
	Outcome        string
	StartedAt      time.Time
	FirstTokenMS   *int64
	TotalMS        *int64
	TokensIn       *int
	TokensOut      *int
	OutputChars    *int
	HTTPStatus     *int
	SessionRefresh bool // 401 / CAP_REACHED: the caller should open a new session
}

// CheckClient sends one standard streaming test request and parses the SSE
// stream. It never stores or logs answer text or key material.
type CheckClient struct {
	HTTPClient *http.Client
	Now        func() time.Time
}

// NewCheckClient builds a check client. nil httpClient uses a keep-alive
// transport (connection reuse for the /health warm-up).
func NewCheckClient(httpClient *http.Client, now func() time.Time) *CheckClient {
	if now == nil {
		now = time.Now
	}
	return &CheckClient{HTTPClient: httpClient, Now: now}
}

func (c *CheckClient) checkClient() *http.Client {
	base := c.HTTPClient
	if base == nil {
		base = &http.Client{}
	}
	tr := base.Transport
	if tr == nil {
		tr = &http.Transport{
			// Direct only: never send a probe session key through an
			// environment-configured proxy.
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		}
	}
	if t, ok := tr.(*http.Transport); ok {
		clone := t.Clone()
		clone.MaxConnsPerHost = 1
		clone.MaxIdleConnsPerHost = 1
		clone.DisableKeepAlives = false
		tr = clone
	}
	return &http.Client{
		Transport: tr,
		Timeout:   0,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }

// Check runs one probe request: open a connection with GET /health, then
// send the streaming POST on that connection. Errors are mapped to the §5.3
// outcome vocabulary; partial results are retained where available.
func (c *CheckClient) Check(ctx context.Context, req CheckRequest) CheckResult {
	spec, ok := perf.RequestType(req.RequestType)
	if !ok {
		return CheckResult{Outcome: OutcomePlatformError, StartedAt: c.Now().UTC()}
	}
	timeout := spec.Timeout
	if req.Timeout > 0 {
		timeout = req.Timeout
	}
	if ctx.Err() != nil {
		return CheckResult{Outcome: OutcomePlatformError, StartedAt: c.Now().UTC()}
	}
	// Hard rule 11: the probe session key is presented only over TLS
	// terminated at the node gateway. EndpointURL is https today; fail
	// closed here as defense in depth if a non-https URL ever reaches the
	// prober.
	baseURL := strings.TrimRight(strings.TrimSpace(req.NodeURL), "/")
	parsedURL, err := url.Parse(baseURL)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Host == "" {
		return CheckResult{Outcome: OutcomePlatformError, StartedAt: c.Now().UTC()}
	}
	client := c.checkClient()

	// Open the connection first with GET /health (no key; the gateway may
	// answer 401). Any response is enough to warm the connection.
	hctx, hcancel := context.WithTimeout(ctx, 5*time.Second)
	hreq, err := http.NewRequestWithContext(hctx, http.MethodGet, baseURL+"/health", nil)
	if err != nil {
		hcancel()
		return CheckResult{Outcome: OutcomeConnectError, StartedAt: c.Now().UTC()}
	}
	hresp, err := client.Do(hreq)
	if err != nil {
		hcancel()
		if ctx.Err() != nil {
			return CheckResult{Outcome: OutcomePlatformError, StartedAt: c.Now().UTC()}
		}
		return CheckResult{Outcome: OutcomeConnectError, StartedAt: c.Now().UTC()}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(hresp.Body, 4096))
	_ = hresp.Body.Close()
	hcancel()

	body, err := json.Marshal(map[string]any{
		"model":          req.Model,
		"messages":       []map[string]string{{"role": "user", "content": req.Prompt}},
		"stream":         true,
		"stream_options": map[string]any{"include_usage": true},
		"temperature":    0,
		"max_tokens":     spec.TokensOut,
	})
	if err != nil {
		return CheckResult{Outcome: OutcomePlatformError, StartedAt: c.Now().UTC()}
	}
	startedAt := c.Now().UTC()
	start := time.Now()
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, baseURL+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return CheckResult{Outcome: OutcomePlatformError, StartedAt: startedAt}
	}
	httpReq.Header.Set("Authorization", "Bearer "+req.SessionKey)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "text/event-stream")
	resp, err := client.Do(httpReq)
	if err != nil {
		if ctx.Err() != nil {
			return CheckResult{Outcome: OutcomePlatformError, StartedAt: startedAt}
		}
		if isTimeoutErr(err, reqCtx) {
			return CheckResult{Outcome: OutcomeTimeout, StartedAt: startedAt}
		}
		return CheckResult{Outcome: OutcomeConnectError, StartedAt: startedAt}
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	res := CheckResult{StartedAt: startedAt, HTTPStatus: intPtr(status)}
	if status < 200 || status >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		code := errorCode(raw)
		switch {
		case status == http.StatusServiceUnavailable && code == "NODE_DRAINING":
			res.Outcome = OutcomeDraining
		case status == http.StatusTooManyRequests && code == "RATE_LIMITED":
			res.Outcome = OutcomeTooBusy
		case status == http.StatusTooManyRequests && code == "CAP_REACHED":
			res.Outcome = OutcomeCapReached
			res.SessionRefresh = true
		case status == http.StatusUnauthorized:
			res.Outcome = OutcomeClientError
			res.SessionRefresh = true
		case status >= 500:
			res.Outcome = OutcomeHTTP5xx
		default:
			res.Outcome = OutcomeClientError
		}
		return res
	}

	var (
		firstTokenAt  time.Time
		lastContentAt time.Time
		finishReason  string
		tokensIn      int
		tokensOut     int
		hasUsage      bool
		outputChars   int
		readErr       error
	)
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		payload := bytes.TrimSpace(line[len("data:"):])
		if len(payload) == 0 {
			continue
		}
		if bytes.Equal(payload, []byte("[DONE]")) {
			break
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
				} `json:"delta"`
				FinishReason *string `json:"finish_reason"`
			} `json:"choices"`
			Usage *struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(payload, &chunk); err != nil {
			continue
		}
		for _, ch := range chunk.Choices {
			if ch.Delta.Content != "" || ch.Delta.ReasoningContent != "" {
				now := time.Now()
				if firstTokenAt.IsZero() {
					firstTokenAt = now
				}
				lastContentAt = now
				outputChars += utf8.RuneCountInString(ch.Delta.Content) + utf8.RuneCountInString(ch.Delta.ReasoningContent)
			}
			if ch.FinishReason != nil && *ch.FinishReason != "" {
				finishReason = *ch.FinishReason
			}
		}
		if chunk.Usage != nil {
			tokensIn = chunk.Usage.PromptTokens
			tokensOut = chunk.Usage.CompletionTokens
			hasUsage = true
		}
	}
	readErr = scanner.Err()
	if ctx.Err() != nil {
		res.Outcome = OutcomePlatformError
		return res
	}
	end := time.Now()
	if !lastContentAt.IsZero() {
		end = lastContentAt
	}
	if !firstTokenAt.IsZero() {
		ms := firstTokenAt.Sub(start).Milliseconds()
		if ms < 0 {
			ms = 0
		}
		res.FirstTokenMS = int64Ptr(ms)
	}
	totalMS := end.Sub(start).Milliseconds()
	if totalMS < 0 {
		totalMS = 0
	}
	res.TotalMS = int64Ptr(totalMS)
	if hasUsage {
		res.TokensIn = intPtr(tokensIn)
		res.TokensOut = intPtr(tokensOut)
	}
	res.OutputChars = intPtr(outputChars)

	if readErr != nil {
		if isTimeoutErr(readErr, reqCtx) || (reqCtx.Err() != nil && errors.Is(reqCtx.Err(), context.DeadlineExceeded)) {
			res.Outcome = OutcomeTimeout
		} else {
			res.Outcome = OutcomeBrokenStream
		}
		return res
	}
	if reqCtx.Err() != nil && errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
		res.Outcome = OutcomeTimeout
		return res
	}
	if finishReason == "" || !hasUsage {
		res.Outcome = OutcomeBrokenStream
		return res
	}
	switch finishReason {
	case "length":
		res.Outcome = OutcomeOK
	case "stop":
		res.Outcome = OutcomeShortOutput
	default:
		res.Outcome = OutcomeBrokenStream
	}
	return res
}

func isTimeoutErr(err error, ctx context.Context) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func errorCode(body []byte) string {
	var env struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &env) == nil {
		return env.Error.Code
	}
	return ""
}
