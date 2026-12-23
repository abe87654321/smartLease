package prober

// B5-15 model checks (docs/PERFORMANCE-BILLBOARD-BUILD.md §9 B5-15): a small
// fixed test set sent to a reference deployment and to every candidate
// deployment of the same recipe. It catches a clearly wrong or damaged model;
// it never proves which exact weights are running, so callers must say
// "Model check passed" and never "Verified model".
//
// Failed or unfinished requests produce "inconclusive" (which changes
// nothing). A completed run below the pass thresholds is a fail; the runner
// retries it once within RetryDelay and stores "fail" only when both runs
// fail. "pass" is stored as soon as either run passes.

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Model check results (model_checks.result CHECK).
const (
	ModelCheckPass         = "pass"
	ModelCheckFail         = "fail"
	ModelCheckInconclusive = "inconclusive"
)

// ModelCheckTestVersion is the test-set version stored in model_checks.
const ModelCheckTestVersion = "v1"

//go:embed testdata/modelcheck/v1.json
var modelCheckV1JSON []byte

// ModelCheckQuestion is one short-answer question.
type ModelCheckQuestion struct {
	ID     string `json:"id"`
	Prompt string `json:"prompt"`
	Answer string `json:"answer"`
}

// ModelCheckTool describes one tool call request and its JSON schema.
type ModelCheckTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Parameters  json.RawMessage `json:"parameters"`
}

// ModelCheckToolRequest is one tool-call prompt.
type ModelCheckToolRequest struct {
	ID     string         `json:"id"`
	Prompt string         `json:"prompt"`
	Tool   ModelCheckTool `json:"tool"`
}

// ModelCheckLongOutput asks the model to count from Start to End in order.
type ModelCheckLongOutput struct {
	ID     string `json:"id"`
	Prompt string `json:"prompt"`
	Start  int    `json:"start"`
	End    int    `json:"end"`
}

// ModelCheckSet is the versioned model-check test set.
type ModelCheckSet struct {
	Version     string                  `json:"version"`
	Questions   []ModelCheckQuestion    `json:"questions"`
	ToolCalls   []ModelCheckToolRequest `json:"tool_calls"`
	LongOutputs []ModelCheckLongOutput  `json:"long_outputs"`
}

// TotalRequests is the number of independent requests in one run of the set.
func (s ModelCheckSet) TotalRequests() int {
	return len(s.Questions) + len(s.ToolCalls) + len(s.LongOutputs)
}

// LoadModelCheckSet parses and validates the embedded v1 test set.
func LoadModelCheckSet() (ModelCheckSet, error) {
	var set ModelCheckSet
	if err := json.Unmarshal(modelCheckV1JSON, &set); err != nil {
		return ModelCheckSet{}, fmt.Errorf("prober: parse model check v1: %w", err)
	}
	if set.Version != ModelCheckTestVersion {
		return ModelCheckSet{}, fmt.Errorf("prober: model check version %q, want %q", set.Version, ModelCheckTestVersion)
	}
	if len(set.Questions) != 24 || len(set.ToolCalls) != 6 || len(set.LongOutputs) != 2 {
		return ModelCheckSet{}, fmt.Errorf("prober: model check v1 has %d/%d/%d questions/tools/long, want 24/6/2",
			len(set.Questions), len(set.ToolCalls), len(set.LongOutputs))
	}
	seen := map[string]bool{}
	for _, q := range set.Questions {
		if strings.TrimSpace(q.ID) == "" || strings.TrimSpace(q.Prompt) == "" || strings.TrimSpace(q.Answer) == "" {
			return ModelCheckSet{}, errors.New("prober: model check question needs id, prompt and answer")
		}
		if seen[q.ID] {
			return ModelCheckSet{}, fmt.Errorf("prober: duplicate model check id %q", q.ID)
		}
		seen[q.ID] = true
	}
	for _, t := range set.ToolCalls {
		if strings.TrimSpace(t.ID) == "" || strings.TrimSpace(t.Prompt) == "" || strings.TrimSpace(t.Tool.Name) == "" {
			return ModelCheckSet{}, errors.New("prober: model check tool request needs id, prompt and tool name")
		}
		if seen[t.ID] {
			return ModelCheckSet{}, fmt.Errorf("prober: duplicate model check id %q", t.ID)
		}
		seen[t.ID] = true
		var schema any
		dec := json.NewDecoder(bytes.NewReader(t.Tool.Parameters))
		dec.UseNumber()
		if err := dec.Decode(&schema); err != nil {
			return ModelCheckSet{}, fmt.Errorf("prober: model check tool %q schema: %w", t.Tool.Name, err)
		}
		if _, ok := schema.(map[string]any); !ok {
			return ModelCheckSet{}, fmt.Errorf("prober: model check tool %q schema must be a JSON object", t.Tool.Name)
		}
	}
	for _, l := range set.LongOutputs {
		if strings.TrimSpace(l.ID) == "" || strings.TrimSpace(l.Prompt) == "" {
			return ModelCheckSet{}, errors.New("prober: model check long output needs id and prompt")
		}
		if seen[l.ID] {
			return ModelCheckSet{}, fmt.Errorf("prober: duplicate model check id %q", l.ID)
		}
		seen[l.ID] = true
		if l.Start <= 0 || l.End < l.Start {
			return ModelCheckSet{}, errors.New("prober: model check long output range is invalid")
		}
	}
	return set, nil
}

// ModelCheckOutcome is the measured result of one run of the test set.
type ModelCheckOutcome struct {
	QuestionsTotal      int
	CorrectAnswers      int
	ToolCallsTotal      int
	ValidToolCalls      int
	LongOutputsComplete []bool
	FailedRequests      int
}

// ModelCheckScores is the JSON stored in model_checks.scores. It contains only
// counts and booleans — never prompts, answers, model output or keys.
type ModelCheckScores struct {
	QuestionsTotal               int    `json:"questions_total"`
	CorrectAnswers               int    `json:"correct_answers"`
	ReferenceCorrectAnswers      int    `json:"reference_correct_answers"`
	ToolCallsTotal               int    `json:"tool_calls_total"`
	ValidToolCalls               int    `json:"valid_tool_calls"`
	ReferenceValidToolCalls      int    `json:"reference_valid_tool_calls"`
	ReferenceSupportsTools       bool   `json:"reference_supports_tools"`
	LongOutputsTotal             int    `json:"long_outputs_total"`
	LongOutputsComplete          []bool `json:"long_outputs_complete"`
	ReferenceLongOutputsComplete []bool `json:"reference_long_outputs_complete"`
	CandidateFailedRequests      int    `json:"candidate_failed_requests"`
	ReferenceFailedRequests      int    `json:"reference_failed_requests"`
	Retried                      bool   `json:"retried,omitempty"`
	FirstAttemptResult           string `json:"first_attempt_result,omitempty"`
}

// CompareModelCheck applies the B5-15 pass rule:
//   - candidate correct answers >= reference - 3
//   - valid tool calls >= reference - 1 (unless the reference cannot do tool calls)
//   - each long output the reference completed is also complete in the candidate
//
// A failed or unfinished request on either side gives inconclusive.
func CompareModelCheck(candidate, reference ModelCheckOutcome) (string, ModelCheckScores) {
	longTotal := len(reference.LongOutputsComplete)
	if len(candidate.LongOutputsComplete) > longTotal {
		longTotal = len(candidate.LongOutputsComplete)
	}
	candLong := make([]bool, longTotal)
	refLong := make([]bool, longTotal)
	copy(candLong, candidate.LongOutputsComplete)
	copy(refLong, reference.LongOutputsComplete)
	scores := ModelCheckScores{
		QuestionsTotal:               maxInt(candidate.QuestionsTotal, reference.QuestionsTotal),
		CorrectAnswers:               candidate.CorrectAnswers,
		ReferenceCorrectAnswers:      reference.CorrectAnswers,
		ToolCallsTotal:               maxInt(candidate.ToolCallsTotal, reference.ToolCallsTotal),
		ValidToolCalls:               candidate.ValidToolCalls,
		ReferenceValidToolCalls:      reference.ValidToolCalls,
		ReferenceSupportsTools:       reference.ValidToolCalls > 0,
		LongOutputsTotal:             longTotal,
		LongOutputsComplete:          candLong,
		ReferenceLongOutputsComplete: refLong,
		CandidateFailedRequests:      candidate.FailedRequests,
		ReferenceFailedRequests:      reference.FailedRequests,
	}
	if candidate.FailedRequests > 0 || reference.FailedRequests > 0 {
		return ModelCheckInconclusive, scores
	}
	if candidate.CorrectAnswers < reference.CorrectAnswers-3 {
		return ModelCheckFail, scores
	}
	if reference.ValidToolCalls > 0 && candidate.ValidToolCalls < reference.ValidToolCalls-1 {
		return ModelCheckFail, scores
	}
	for i := 0; i < longTotal; i++ {
		if refLong[i] && !candLong[i] {
			return ModelCheckFail, scores
		}
	}
	return ModelCheckPass, scores
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// ResolveModelCheckAttempt implements the "after a fail, repeat within 10
// minutes; store fail only if both fail" rule. A first inconclusive result
// stays inconclusive (it changes nothing); one fail followed by a pass is a
// pass; one fail followed by inconclusive is inconclusive; two fails give fail.
func ResolveModelCheckAttempt(first, retry string) string {
	switch first {
	case ModelCheckPass:
		return ModelCheckPass
	case ModelCheckInconclusive:
		return ModelCheckInconclusive
	case ModelCheckFail:
		switch retry {
		case ModelCheckPass:
			return ModelCheckPass
		case ModelCheckFail:
			return ModelCheckFail
		default:
			return ModelCheckInconclusive
		}
	default:
		return ModelCheckInconclusive
	}
}

// ModelCheckEndpoint is one deployment endpoint for a model-check run.
type ModelCheckEndpoint struct {
	NodeURL    string
	SessionKey string
	Model      string
}

// ModelCheckClient sends the model-check test set directly to a deployment.
// Like the probe CheckClient it refuses non-HTTPS URLs and never logs keys,
// prompts or model output.
type ModelCheckClient struct {
	HTTPClient *http.Client
	Now        func() time.Time
	// QuestionTimeout / ToolTimeout / LongTimeout override the per-request
	// defaults when positive.
	QuestionTimeout time.Duration
	ToolTimeout     time.Duration
	LongTimeout     time.Duration
}

// NewModelCheckClient builds a model-check client. nil httpClient uses the
// same direct keep-alive transport rules as CheckClient.
func NewModelCheckClient(httpClient *http.Client, now func() time.Time) *ModelCheckClient {
	if now == nil {
		now = time.Now
	}
	return &ModelCheckClient{HTTPClient: httpClient, Now: now}
}

func (c *ModelCheckClient) client() *http.Client {
	return (&CheckClient{HTTPClient: c.HTTPClient}).checkClient()
}

type modelCheckChatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type modelCheckToolFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters"`
}

type modelCheckToolDef struct {
	Type     string                 `json:"type"`
	Function modelCheckToolFunction `json:"function"`
}

type modelCheckChatRequest struct {
	Model       string                  `json:"model"`
	Messages    []modelCheckChatMessage `json:"messages"`
	Tools       []modelCheckToolDef     `json:"tools,omitempty"`
	ToolChoice  any                     `json:"tool_choice,omitempty"`
	Temperature int                     `json:"temperature"`
	MaxTokens   int                     `json:"max_tokens"`
	Stream      bool                    `json:"stream"`
}

type modelCheckChatResponse struct {
	Choices []struct {
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Content   string `json:"content"`
			ToolCalls []struct {
				Type     string `json:"type"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
	} `json:"choices"`
}

func (c *ModelCheckClient) post(ctx context.Context, endpoint ModelCheckEndpoint, body modelCheckChatRequest, timeout time.Duration) (modelCheckChatResponse, bool) {
	var zero modelCheckChatResponse
	baseURL := strings.TrimRight(strings.TrimSpace(endpoint.NodeURL), "/")
	parsed, err := url.Parse(baseURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || strings.TrimSpace(endpoint.SessionKey) == "" {
		return zero, false
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return zero, false
	}
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, baseURL+"/v1/chat/completions", bytes.NewReader(raw))
	if err != nil {
		return zero, false
	}
	req.Header.Set("Authorization", "Bearer "+endpoint.SessionKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client().Do(req)
	if err != nil {
		return zero, false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return zero, false
	}
	var out modelCheckChatResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return zero, false
	}
	if len(out.Choices) == 0 {
		return zero, false
	}
	return out, true
}

// RunSet runs the complete test set once against one deployment endpoint.
func (c *ModelCheckClient) RunSet(ctx context.Context, endpoint ModelCheckEndpoint, set ModelCheckSet) ModelCheckOutcome {
	out := ModelCheckOutcome{
		QuestionsTotal:      len(set.Questions),
		ToolCallsTotal:      len(set.ToolCalls),
		LongOutputsComplete: make([]bool, len(set.LongOutputs)),
	}
	qTimeout := c.QuestionTimeout
	if qTimeout <= 0 {
		qTimeout = 60 * time.Second
	}
	tTimeout := c.ToolTimeout
	if tTimeout <= 0 {
		tTimeout = 60 * time.Second
	}
	lTimeout := c.LongTimeout
	if lTimeout <= 0 {
		lTimeout = 180 * time.Second
	}
	for _, q := range set.Questions {
		resp, ok := c.post(ctx, endpoint, modelCheckChatRequest{
			Model:       endpoint.Model,
			Messages:    []modelCheckChatMessage{{Role: "user", Content: q.Prompt}},
			Temperature: 0, MaxTokens: 32, Stream: false,
		}, qTimeout)
		if !ok || len(resp.Choices) == 0 {
			out.FailedRequests++
			continue
		}
		content := resp.Choices[0].Message.Content
		if strings.TrimSpace(content) == "" {
			out.FailedRequests++
			continue
		}
		if normalizeModelAnswer(content) == normalizeModelAnswer(q.Answer) {
			out.CorrectAnswers++
		}
	}
	for _, t := range set.ToolCalls {
		resp, ok := c.post(ctx, endpoint, modelCheckChatRequest{
			Model:    endpoint.Model,
			Messages: []modelCheckChatMessage{{Role: "user", Content: t.Prompt}},
			Tools: []modelCheckToolDef{{
				Type:     "function",
				Function: modelCheckToolFunction{Name: t.Tool.Name, Description: t.Tool.Description, Parameters: t.Tool.Parameters},
			}},
			ToolChoice: map[string]any{
				"type":     "function",
				"function": map[string]string{"name": t.Tool.Name},
			},
			Temperature: 0, MaxTokens: 256, Stream: false,
		}, tTimeout)
		if !ok || len(resp.Choices) == 0 {
			out.FailedRequests++
			continue
		}
		msg := resp.Choices[0].Message
		if len(msg.ToolCalls) == 0 {
			if strings.TrimSpace(msg.Content) == "" {
				out.FailedRequests++
			}
			continue
		}
		valid := false
		for _, tc := range msg.ToolCalls {
			if tc.Function.Name != t.Tool.Name {
				continue
			}
			if ValidateModelCheckToolArgs(t.Tool.Parameters, tc.Function.Arguments) {
				valid = true
				break
			}
		}
		if valid {
			out.ValidToolCalls++
		}
	}
	for i, l := range set.LongOutputs {
		resp, ok := c.post(ctx, endpoint, modelCheckChatRequest{
			Model:       endpoint.Model,
			Messages:    []modelCheckChatMessage{{Role: "user", Content: l.Prompt}},
			Temperature: 0, MaxTokens: 2048, Stream: false,
		}, lTimeout)
		if !ok || len(resp.Choices) == 0 {
			out.FailedRequests++
			continue
		}
		content := resp.Choices[0].Message.Content
		if strings.TrimSpace(content) == "" {
			out.FailedRequests++
			continue
		}
		out.LongOutputsComplete[i] = CountSequenceComplete(content, l.Start, l.End)
	}
	return out
}

func normalizeModelAnswer(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.Trim(s, "\"'`")
	s = strings.TrimRight(s, ".!?;:")
	s = strings.Join(strings.Fields(s), " ")
	return s
}

// CountSequenceComplete reports whether every integer from start to end
// appears in order in text. Other words and separators are ignored.
func CountSequenceComplete(text string, start, end int) bool {
	if start > end {
		return true
	}
	expect := start
	for i := 0; i < len(text); {
		if text[i] < '0' || text[i] > '9' {
			i++
			continue
		}
		j := i
		for j < len(text) && text[j] >= '0' && text[j] <= '9' {
			j++
		}
		n, err := strconv.Atoi(text[i:j])
		if err == nil && n == expect {
			expect++
			if expect > end {
				return true
			}
		}
		i = j
	}
	return expect > end
}

// ValidateModelCheckToolArgs checks that arguments is valid JSON conforming
// to the given JSON schema object.
func ValidateModelCheckToolArgs(schemaRaw json.RawMessage, arguments string) bool {
	var schema any
	dec := json.NewDecoder(bytes.NewReader(schemaRaw))
	dec.UseNumber()
	if err := dec.Decode(&schema); err != nil {
		return false
	}
	var args any
	adec := json.NewDecoder(strings.NewReader(arguments))
	adec.UseNumber()
	if err := adec.Decode(&args); err != nil {
		return false
	}
	var extra any
	if err := adec.Decode(&extra); err != io.EOF {
		return false
	}
	return validateJSONSchema(schema, args)
}

func validateJSONSchema(schema any, value any) bool {
	sm, ok := schema.(map[string]any)
	if !ok {
		return true
	}
	if enum, ok := sm["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			if reflect.DeepEqual(e, value) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if typ, ok := sm["type"].(string); ok {
		switch typ {
		case "object":
			m, ok := value.(map[string]any)
			if !ok {
				return false
			}
			props, _ := sm["properties"].(map[string]any)
			if req, ok := sm["required"].([]any); ok {
				for _, r := range req {
					name, ok := r.(string)
					if !ok {
						return false
					}
					if _, exists := m[name]; !exists {
						return false
					}
				}
			}
			if add, ok := sm["additionalProperties"].(bool); ok && !add && props != nil {
				for k := range m {
					if _, ok := props[k]; !ok {
						return false
					}
				}
			}
			for k, v := range m {
				if propSchema, ok := props[k]; ok {
					if !validateJSONSchema(propSchema, v) {
						return false
					}
				}
			}
		case "array":
			arr, ok := value.([]any)
			if !ok {
				return false
			}
			if items, ok := sm["items"]; ok {
				for _, v := range arr {
					if !validateJSONSchema(items, v) {
						return false
					}
				}
			}
		case "string":
			if _, ok := value.(string); !ok {
				return false
			}
		case "boolean":
			if _, ok := value.(bool); !ok {
				return false
			}
		case "number":
			num, ok := value.(json.Number)
			if !ok {
				return false
			}
			if _, ok := new(big.Rat).SetString(num.String()); !ok {
				return false
			}
		case "integer":
			num, ok := value.(json.Number)
			if !ok {
				return false
			}
			r, ok := new(big.Rat).SetString(num.String())
			if !ok || !r.IsInt() {
				return false
			}
		case "null":
			if value != nil {
				return false
			}
		}
	}
	return true
}

// ModelCheckRecord is one model_checks insert.
type ModelCheckRecord struct {
	DeploymentID string
	OfferID      string
	RecipeID     string
	TestVersion  string
	Result       string
	Scores       ModelCheckScores
	CheckedAt    time.Time
}

// ModelCheckWriter stores one model_checks row.
type ModelCheckWriter interface {
	InsertModelCheck(ctx context.Context, rec ModelCheckRecord) error
}

// ModelCheckRunner runs the model-check test set for every active deployment
// in the provided targets (already region-scoped by the caller), using the
// owner-configured reference deployment for each recipe.
type ModelCheckRunner struct {
	Config     Config
	Sessions   SessionOpener
	Client     *ModelCheckClient
	Now        func() time.Time
	Sleep      func(ctx context.Context, d time.Duration) error
	RetryDelay time.Duration
	Logger     *slog.Logger
}

// NewModelCheckRunner builds a runner with production defaults.
func NewModelCheckRunner(cfg Config, sessions SessionOpener, client *ModelCheckClient, logger *slog.Logger) *ModelCheckRunner {
	if logger == nil {
		logger = slog.Default()
	}
	if client == nil {
		client = NewModelCheckClient(nil, time.Now)
	}
	return &ModelCheckRunner{
		Config: cfg, Sessions: sessions, Client: client,
		Now: time.Now, Sleep: sleepWithContext, RetryDelay: 5 * time.Minute, Logger: logger,
	}
}

func (r *ModelCheckRunner) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *ModelCheckRunner) sleep(ctx context.Context, d time.Duration) error {
	if r.Sleep != nil {
		return r.Sleep(ctx, d)
	}
	return sleepWithContext(ctx, d)
}

func (r *ModelCheckRunner) retryDelay() time.Duration {
	if r.RetryDelay > 0 {
		return r.RetryDelay
	}
	return 5 * time.Minute
}

func modelCheckIdentity(identities []Identity, recipe string) (Identity, bool) {
	for _, id := range identities {
		if strings.TrimSpace(id.PoolKeys[recipe]) != "" {
			return id, true
		}
	}
	return Identity{}, false
}

// RunCycle runs the model-check set for every recipe that has a configured
// reference deployment and writes one model_checks row per target. A first
// fail is retried once after RetryDelay; fail is stored only when both runs
// fail. A reference that is not among the active targets is skipped.
func (r *ModelCheckRunner) RunCycle(ctx context.Context, targets []Target, writer ModelCheckWriter, now time.Time) error {
	if writer == nil {
		return errors.New("prober: model check writer is required")
	}
	set, err := LoadModelCheckSet()
	if err != nil {
		return err
	}
	if r.Client == nil {
		r.Client = NewModelCheckClient(nil, time.Now)
	}
	if r.Sessions == nil {
		return errors.New("prober: model check sessions are required")
	}
	if r.Logger == nil {
		r.Logger = slog.Default()
	}
	byRecipe := map[string][]Target{}
	for _, t := range targets {
		byRecipe[t.RecipeID] = append(byRecipe[t.RecipeID], t)
	}
	recipes := make([]string, 0, len(byRecipe))
	for recipe := range byRecipe {
		recipes = append(recipes, recipe)
	}
	sort.Strings(recipes)
	var errs []error
	for _, recipe := range recipes {
		refID := strings.TrimSpace(r.Config.ModelCheckReferences[recipe])
		if refID == "" {
			continue
		}
		group := byRecipe[recipe]
		var refTarget *Target
		for i := range group {
			if group[i].DeploymentID == refID {
				refTarget = &group[i]
				break
			}
		}
		if refTarget == nil {
			r.Logger.Warn("prober: model check reference deployment is not active", "recipe_id", recipe, "deployment_id", refID)
			continue
		}
		identity, ok := modelCheckIdentity(r.Config.Identities, recipe)
		if !ok {
			r.Logger.Warn("prober: no prober identity has a pool key for recipe", "recipe_id", recipe)
			continue
		}
		runOne := func(target Target) ModelCheckOutcome {
			nodeURL, sessionKey, err := r.Sessions.Open(ctx, identity, target, r.now())
			if err != nil {
				r.Logger.Warn("prober: model check session failed", "deployment_id", target.DeploymentID, "error", err)
				return ModelCheckOutcome{FailedRequests: set.TotalRequests(), QuestionsTotal: len(set.Questions),
					ToolCallsTotal: len(set.ToolCalls), LongOutputsComplete: make([]bool, len(set.LongOutputs))}
			}
			return r.Client.RunSet(ctx, ModelCheckEndpoint{NodeURL: nodeURL, SessionKey: sessionKey, Model: target.Model}, set)
		}
		refOutcome := runOne(*refTarget)
		for _, target := range group {
			if ctx.Err() != nil {
				errs = append(errs, ctx.Err())
				return errors.Join(errs...)
			}
			candidate := refOutcome
			if target.DeploymentID != refTarget.DeploymentID {
				candidate = runOne(target)
			}
			result, scores := CompareModelCheck(candidate, refOutcome)
			if result == ModelCheckFail {
				if err := r.sleep(ctx, r.retryDelay()); err != nil {
					errs = append(errs, fmt.Errorf("model check retry wait for %s: %w", target.DeploymentID, err))
					continue
				}
				retryOutcome := runOne(target)
				retryResult, retryScores := CompareModelCheck(retryOutcome, refOutcome)
				retryScores.Retried = true
				retryScores.FirstAttemptResult = result
				result = ResolveModelCheckAttempt(result, retryResult)
				scores = retryScores
			}
			rec := ModelCheckRecord{
				DeploymentID: target.DeploymentID, OfferID: target.OfferID, RecipeID: recipe,
				TestVersion: set.Version, Result: result, Scores: scores, CheckedAt: r.now(),
			}
			if err := writer.InsertModelCheck(ctx, rec); err != nil {
				errs = append(errs, fmt.Errorf("insert model check %s: %w", target.DeploymentID, err))
			}
		}
	}
	return errors.Join(errs...)
}

// ModelCheckPlan holds the randomized schedule: one run every day at
// DailyOffset (UTC time of day), plus one extra run on a random weekday each
// week at WeeklyOffset.
type ModelCheckPlan struct {
	DailyOffset   time.Duration
	WeeklyWeekday time.Weekday
	WeeklyOffset  time.Duration
}

func randomDurationInDay(r io.Reader) (time.Duration, error) {
	if r == nil {
		r = rand.Reader
	}
	n, err := rand.Int(r, big.NewInt(int64(24*time.Hour/time.Second)))
	if err != nil {
		return 0, err
	}
	return time.Duration(n.Int64()) * time.Second, nil
}

// NewModelCheckPlan chooses a random daily time and a random weekly extra day
// and time using r (crypto/rand.Reader in production; deterministic readers in
// tests).
func NewModelCheckPlan(r io.Reader) (ModelCheckPlan, error) {
	if r == nil {
		r = rand.Reader
	}
	daily, err := randomDurationInDay(r)
	if err != nil {
		return ModelCheckPlan{}, err
	}
	wd, err := rand.Int(r, big.NewInt(7))
	if err != nil {
		return ModelCheckPlan{}, err
	}
	weekly, err := randomDurationInDay(r)
	if err != nil {
		return ModelCheckPlan{}, err
	}
	return ModelCheckPlan{
		DailyOffset: daily, WeeklyWeekday: time.Weekday(wd.Int64()), WeeklyOffset: weekly,
	}, nil
}

// NextAfter returns the next model-check run strictly after now (UTC).
func (p ModelCheckPlan) NextAfter(now time.Time) time.Time {
	now = now.UTC()
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	daily := dayStart.Add(p.DailyOffset)
	if !daily.After(now) {
		daily = daily.Add(24 * time.Hour)
	}
	delta := (int(p.WeeklyWeekday) - int(now.Weekday()) + 7) % 7
	weekly := dayStart.Add(time.Duration(delta) * 24 * time.Hour).Add(p.WeeklyOffset)
	if !weekly.After(now) {
		weekly = weekly.Add(7 * 24 * time.Hour)
	}
	if weekly.Before(daily) {
		return weekly
	}
	return daily
}
