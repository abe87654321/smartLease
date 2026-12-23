package prober

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoadModelCheckSetShape(t *testing.T) {
	set, err := LoadModelCheckSet()
	if err != nil {
		t.Fatalf("LoadModelCheckSet: %v", err)
	}
	if set.Version != "v1" || len(set.Questions) != 24 || len(set.ToolCalls) != 6 || len(set.LongOutputs) != 2 {
		t.Fatalf("set shape = version %q %d/%d/%d", set.Version, len(set.Questions), len(set.ToolCalls), len(set.LongOutputs))
	}
	for _, l := range set.LongOutputs {
		if l.Start != 1 || l.End != 400 {
			t.Fatalf("long output %s range = %d..%d, want 1..400", l.ID, l.Start, l.End)
		}
	}
}

func TestCompareModelCheckPassRuleAtLimits(t *testing.T) {
	ref := ModelCheckOutcome{
		QuestionsTotal: 24, CorrectAnswers: 20,
		ToolCallsTotal: 6, ValidToolCalls: 4,
		LongOutputsComplete: []bool{true, true},
	}
	base := func() ModelCheckOutcome { return ref }
	cases := []struct {
		name string
		edit func(*ModelCheckOutcome)
		want string
	}{
		{"correct at reference minus 3", func(c *ModelCheckOutcome) { c.CorrectAnswers = 17; c.ValidToolCalls = 3 }, ModelCheckPass},
		{"correct one below limit", func(c *ModelCheckOutcome) { c.CorrectAnswers = 16; c.ValidToolCalls = 3 }, ModelCheckFail},
		{"tools at reference minus 1", func(c *ModelCheckOutcome) { c.CorrectAnswers = 17; c.ValidToolCalls = 3 }, ModelCheckPass},
		{"tools one below limit", func(c *ModelCheckOutcome) { c.CorrectAnswers = 17; c.ValidToolCalls = 2 }, ModelCheckFail},
		{"both long complete", func(c *ModelCheckOutcome) { c.CorrectAnswers = 20; c.ValidToolCalls = 4 }, ModelCheckPass},
		{"candidate second long incomplete", func(c *ModelCheckOutcome) {
			c.CorrectAnswers = 20
			c.ValidToolCalls = 4
			c.LongOutputsComplete = []bool{true, false}
		}, ModelCheckFail},
		{"reference long incomplete is ignored", func(c *ModelCheckOutcome) {
			c.CorrectAnswers = 20
			c.ValidToolCalls = 4
			c.LongOutputsComplete = []bool{true, false}
		}, ModelCheckPass},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cand := base()
			tc.edit(&cand)
			gotRef := ref
			if tc.name == "reference long incomplete is ignored" {
				gotRef.LongOutputsComplete = []bool{true, false}
			}
			got, scores := CompareModelCheck(cand, gotRef)
			if got != tc.want {
				t.Fatalf("CompareModelCheck = %s, want %s (scores=%+v)", got, tc.want, scores)
			}
		})
	}

	// Reference cannot do tool calls: the tool part is left out.
	refNoTools := ref
	refNoTools.ValidToolCalls = 0
	candNoTools := ref
	candNoTools.CorrectAnswers = 17
	candNoTools.ValidToolCalls = 0
	if got, scores := CompareModelCheck(candNoTools, refNoTools); got != ModelCheckPass || scores.ReferenceSupportsTools {
		t.Fatalf("no-tool reference = %s scores=%+v, want pass/unsupported", got, scores)
	}
	// Even a low candidate tool count passes when the reference has none.
	candNoTools.ValidToolCalls = 2
	if got, _ := CompareModelCheck(candNoTools, refNoTools); got != ModelCheckPass {
		t.Fatalf("no-tool reference with low candidate tools = %s, want pass", got)
	}

	// Failed or unfinished requests on either side are inconclusive.
	candFail := ref
	candFail.CorrectAnswers = 20
	candFail.ValidToolCalls = 4
	candFail.FailedRequests = 1
	if got, _ := CompareModelCheck(candFail, ref); got != ModelCheckInconclusive {
		t.Fatalf("candidate failed request = %s, want inconclusive", got)
	}
	refFail := ref
	refFail.FailedRequests = 1
	if got, _ := CompareModelCheck(ref, refFail); got != ModelCheckInconclusive {
		t.Fatalf("reference failed request = %s, want inconclusive", got)
	}
}

func TestResolveModelCheckAttempt(t *testing.T) {
	cases := []struct{ first, retry, want string }{
		{ModelCheckFail, ModelCheckPass, ModelCheckPass},
		{ModelCheckFail, ModelCheckFail, ModelCheckFail},
		{ModelCheckFail, ModelCheckInconclusive, ModelCheckInconclusive},
		{ModelCheckInconclusive, ModelCheckPass, ModelCheckInconclusive},
		{ModelCheckInconclusive, ModelCheckFail, ModelCheckInconclusive},
		{ModelCheckPass, "", ModelCheckPass},
		{"", "", ModelCheckInconclusive},
	}
	for _, tc := range cases {
		if got := ResolveModelCheckAttempt(tc.first, tc.retry); got != tc.want {
			t.Errorf("ResolveModelCheckAttempt(%s,%s) = %s, want %s", tc.first, tc.retry, got, tc.want)
		}
	}
}

func TestCountSequenceComplete(t *testing.T) {
	var seq []string
	for i := 1; i <= 400; i++ {
		seq = append(seq, itoa(i))
	}
	if !CountSequenceComplete(strings.Join(seq, " "), 1, 400) {
		t.Fatal("complete sequence not accepted")
	}
	if !CountSequenceComplete("Here are the numbers:\n"+strings.Join(seq, "\n")+"\ndone", 1, 400) {
		t.Fatal("complete sequence with prose not accepted")
	}
	missing := append(append([]string{}, seq[:399]...), "401")
	if CountSequenceComplete(strings.Join(missing, " "), 1, 400) {
		t.Fatal("incomplete sequence accepted")
	}
	if !CountSequenceComplete("1 2 3", 1, 3) || CountSequenceComplete("1 2 2 3", 1, 4) {
		t.Fatal("small sequence checks wrong")
	}
}

func itoa(v int) string {
	// tiny local helper to keep the test independent of strconv elsewhere
	if v == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func TestValidateModelCheckToolArgs(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","properties":{"city":{"type":"string"},"limit":{"type":"integer"},"amount":{"type":"number"},"priority":{"type":"string","enum":["low","high"]},"tags":{"type":"array","items":{"type":"string"}}},"required":["city"],"additionalProperties":false}`)
	valid := []string{
		`{"city":"Paris"}`,
		`{"city":"Paris","limit":5,"amount":1.5,"priority":"high","tags":["a","b"]}`,
	}
	for _, s := range valid {
		if !ValidateModelCheckToolArgs(schema, s) {
			t.Errorf("valid args rejected: %s", s)
		}
	}
	invalid := []string{
		`{}`,
		`{"city":4}`,
		`{"city":"Paris","limit":1.5}`,
		`{"city":"Paris","amount":"1"}`,
		`{"city":"Paris","priority":"medium"}`,
		`{"city":"Paris","extra":true}`,
		`{"city":"Paris","tags":[1]}`,
		`{"city":"Paris"} trailing`,
		`not json`,
	}
	for _, s := range invalid {
		if ValidateModelCheckToolArgs(schema, s) {
			t.Errorf("invalid args accepted: %s", s)
		}
	}
}

func TestModelCheckPlanNextAfter(t *testing.T) {
	plan := ModelCheckPlan{DailyOffset: 2 * time.Hour, WeeklyWeekday: time.Wednesday, WeeklyOffset: 5 * time.Hour}
	// Monday 00:00 -> Monday 02:00 (daily is earlier than Wednesday 05:00).
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	if got := plan.NextAfter(now); !got.Equal(time.Date(2026, 12, 21, 2, 0, 0, 0, time.UTC)) {
		t.Fatalf("NextAfter Monday = %v", got)
	}
	// Wednesday 03:00 -> Wednesday 05:00 (weekly extra run is earlier than Thursday 02:00 daily).
	now = time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC)
	if got := plan.NextAfter(now); !got.Equal(time.Date(2026, 12, 23, 5, 0, 0, 0, time.UTC)) {
		t.Fatalf("NextAfter Wednesday = %v", got)
	}
	// At an exact scheduled time the next run is strictly later.
	now = time.Date(2026, 12, 21, 2, 0, 0, 0, time.UTC)
	if got := plan.NextAfter(now); !got.After(now) {
		t.Fatalf("NextAfter exact time = %v, want strictly after %v", got, now)
	}
	// Random planning via a deterministic reader still returns valid values.
	plan2, err := NewModelCheckPlan(strings.NewReader(strings.Repeat("\x01", 64)))
	if err != nil {
		t.Fatalf("NewModelCheckPlan: %v", err)
	}
	if plan2.DailyOffset < 0 || plan2.DailyOffset >= 24*time.Hour || plan2.WeeklyOffset < 0 || plan2.WeeklyOffset >= 24*time.Hour {
		t.Fatalf("plan offsets out of range: %+v", plan2)
	}
}

func TestModelCheckConfigReferencesValidation(t *testing.T) {
	dir := t.TempDir()
	write := func(refs any) string {
		t.Helper()
		seed := dir + "/seed.txt"
		key := dir + "/key.txt"
		if err := writeTestFile(seed, "0123456789abcdef0123456789abcdef"); err != nil {
			t.Fatal(err)
		}
		if err := writeTestFile(key, "qlk_cn-gd_TEST_KEY"); err != nil {
			t.Fatal(err)
		}
		ids := []map[string]any{
			{"name": "a", "butler_config_dir": dir, "pool_key_files": map[string]string{"rc-12": "key.txt"}},
			{"name": "b", "butler_config_dir": dir, "pool_key_files": map[string]string{"rc-12": "key.txt"}},
			{"name": "c", "butler_config_dir": dir, "pool_key_files": map[string]string{"rc-12": "key.txt"}},
		}
		doc, err := json.Marshal(map[string]any{
			"region": "cn-gd", "api_url": "http://127.0.0.1:8080",
			"prompt_seed_file": "seed.txt", "identities": ids, "model_check_references": refs,
		})
		if err != nil {
			t.Fatal(err)
		}
		p := dir + "/config.json"
		if err := writeTestFile(p, string(doc)); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg, err := LoadConfig(write(map[string]string{"rc-12": " pd_ref "}))
	if err != nil || cfg.ModelCheckReferences["rc-12"] != "pd_ref" {
		t.Fatalf("model check refs = %+v err=%v", cfg.ModelCheckReferences, err)
	}
	if _, err := LoadConfig(write(map[string]string{"rc-12": " "})); err == nil {
		t.Fatal("blank reference deployment accepted")
	}
	if _, err := LoadConfig(write(map[string]string{" ": "pd_ref"})); err == nil {
		t.Fatal("blank reference recipe accepted")
	}
}

func writeTestFile(path, body string) error {
	return os.WriteFile(path, []byte(body), 0o600)
}

func TestModelCheckClientRunSet(t *testing.T) {
	set, err := LoadModelCheckSet()
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string]string{}
	for _, q := range set.Questions {
		answers[q.Prompt] = q.Answer
	}
	tools := map[string]ModelCheckTool{}
	for _, tr := range set.ToolCalls {
		tools[tr.Prompt] = tr.Tool
	}
	seq := make([]string, 0, 400)
	for i := 1; i <= 400; i++ {
		seq = append(seq, itoa(i))
	}
	longText := strings.Join(seq, " ")
	var badMode int
	var mu sync.Mutex
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer qls_test" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req modelCheckChatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		prompt := ""
		if len(req.Messages) > 0 {
			prompt = req.Messages[0].Content
		}
		mu.Lock()
		mode := badMode
		mu.Unlock()
		if mode == 1 {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		if mode == 2 {
			// Empty content = unfinished request.
			_, _ = io.WriteString(w, `{"choices":[{"finish_reason":"stop","message":{"content":""}}]}`)
			return
		}
		if ans, ok := answers[prompt]; ok {
			if mode == 3 {
				ans = "definitely wrong"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": ans}}},
			})
			return
		}
		if tool, ok := tools[prompt]; ok {
			args := toolArguments(tool.Name)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"finish_reason": "tool_calls", "message": map[string]any{
					"content": "",
					"tool_calls": []map[string]any{{
						"type":     "function",
						"function": map[string]any{"name": tool.Name, "arguments": args},
					}},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": longText}}},
		})
	}))
	defer srv.Close()
	client := NewModelCheckClient(srv.Client(), func() time.Time { return time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC) })
	endpoint := ModelCheckEndpoint{NodeURL: srv.URL, SessionKey: "qls_test", Model: "DeepSeek-V4.1-Flash"}
	out := client.RunSet(context.Background(), endpoint, set)
	if out.FailedRequests != 0 || out.CorrectAnswers != 24 || out.ValidToolCalls != 6 ||
		len(out.LongOutputsComplete) != 2 || !out.LongOutputsComplete[0] || !out.LongOutputsComplete[1] {
		t.Fatalf("healthy outcome = %+v", out)
	}
	// Wrong answers are completed but incorrect, not failed requests.
	mu.Lock()
	badMode = 3
	mu.Unlock()
	out = client.RunSet(context.Background(), endpoint, set)
	if out.FailedRequests != 0 || out.CorrectAnswers != 0 || out.ValidToolCalls != 6 {
		t.Fatalf("wrong-answer outcome = %+v", out)
	}
	// HTTP 5xx requests count as failed requests -> inconclusive.
	mu.Lock()
	badMode = 1
	mu.Unlock()
	out = client.RunSet(context.Background(), endpoint, set)
	if out.FailedRequests != set.TotalRequests() {
		t.Fatalf("server-error outcome failed=%d, want %d", out.FailedRequests, set.TotalRequests())
	}
	// Empty content is unfinished -> failed requests.
	mu.Lock()
	badMode = 2
	mu.Unlock()
	out = client.RunSet(context.Background(), endpoint, set)
	if out.FailedRequests == 0 {
		t.Fatalf("unfinished outcome = %+v, want failed requests", out)
	}
	// Non-HTTPS is refused before any request.
	mu.Lock()
	badMode = 0
	mu.Unlock()
	out = client.RunSet(context.Background(), ModelCheckEndpoint{
		NodeURL: "http://127.0.0.1:8080", SessionKey: "qls_test", Model: "DeepSeek-V4.1-Flash",
	}, set)
	if out.FailedRequests != set.TotalRequests() {
		t.Fatalf("http endpoint failed=%d, want %d", out.FailedRequests, set.TotalRequests())
	}
}

func toolArguments(name string) string {
	switch name {
	case "get_weather":
		return `{"city":"Paris"}`
	case "create_calendar_event":
		return `{"title":"Sync","start":"2026-01-01T10:00:00Z","end":"2026-01-01T11:00:00Z"}`
	case "search_contacts":
		return `{"query":"Ada","limit":5}`
	case "convert_currency":
		return `{"amount":100,"from":"USD","to":"EUR"}`
	case "send_email":
		return `{"to":"alice@example.com","subject":"Hello","body":"Good morning"}`
	case "create_todo":
		return `{"task":"Buy milk","priority":"high"}`
	default:
		return `{}`
	}
}

// testSessions returns a fixed HTTPS server URL and a per-deployment session
// key so the handler can tell which target is being tested.
type testSessions struct {
	url string
}

func (s testSessions) Open(_ context.Context, _ Identity, target Target, _ time.Time) (string, string, error) {
	return s.url, "qls_" + target.DeploymentID, nil
}
func (s testSessions) Invalidate(Identity, Target) {}

type recordingWriter struct {
	mu      sync.Mutex
	records []ModelCheckRecord
}

func (w *recordingWriter) InsertModelCheck(_ context.Context, rec ModelCheckRecord) error {
	w.mu.Lock()
	w.records = append(w.records, rec)
	w.mu.Unlock()
	return nil
}

func TestModelCheckRunnerRetriesOneFailThenPass(t *testing.T) {
	set, err := LoadModelCheckSet()
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string]string{}
	questionIndex := map[string]int{}
	for i, q := range set.Questions {
		answers[q.Prompt] = q.Answer
		questionIndex[q.Prompt] = i
	}
	tools := map[string]ModelCheckTool{}
	for _, tr := range set.ToolCalls {
		tools[tr.Prompt] = tr.Tool
	}
	seq := make([]string, 0, 400)
	for i := 1; i <= 400; i++ {
		seq = append(seq, itoa(i))
	}
	longText := strings.Join(seq, " ")
	var mu sync.Mutex
	candidateRuns := map[string]int{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req modelCheckChatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		prompt := ""
		if len(req.Messages) > 0 {
			prompt = req.Messages[0].Content
		}
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		if key == "qls_pd_bad" && questionIndex[prompt] == 0 {
			// Each full run starts with question 0: first run wrong, second right.
			candidateRuns[key]++
		}
		run := candidateRuns[key]
		mu.Unlock()
		if ans, ok := answers[prompt]; ok {
			if key == "qls_pd_bad" && run == 1 && questionIndex[prompt] < 4 {
				ans = "wrong"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": ans}}},
			})
			return
		}
		if tool, ok := tools[prompt]; ok {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"finish_reason": "tool_calls", "message": map[string]any{
					"content": "",
					"tool_calls": []map[string]any{{"type": "function", "function": map[string]any{
						"name": tool.Name, "arguments": toolArguments(tool.Name),
					}}},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"content": longText}}},
		})
	}))
	defer srv.Close()
	cfg := Config{
		Identities:           []Identity{{Name: "a", PoolKeys: map[string]string{"rc-12": "qlk_test"}}},
		ModelCheckReferences: map[string]string{"rc-12": "pd_ref"},
	}
	runner := NewModelCheckRunner(cfg, testSessions{url: srv.URL}, NewModelCheckClient(srv.Client(), nil), nil)
	var slept []time.Duration
	runner.Sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	runner.Now = func() time.Time { return now }
	targets := []Target{
		{DeploymentID: "pd_ref", OfferID: "of_ref", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
		{DeploymentID: "pd_bad", OfferID: "of_bad", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
	}
	writer := &recordingWriter{}
	if err := runner.RunCycle(context.Background(), targets, writer, now); err != nil {
		t.Fatalf("RunCycle: %v", err)
	}
	if len(slept) != 1 || slept[0] > 10*time.Minute {
		t.Fatalf("retry sleeps = %v, want one wait within 10m", slept)
	}
	byDep := map[string]ModelCheckRecord{}
	for _, rec := range writer.records {
		byDep[rec.DeploymentID] = rec
	}
	if rec, ok := byDep["pd_bad"]; !ok || rec.Result != ModelCheckPass || !rec.Scores.Retried || rec.Scores.FirstAttemptResult != ModelCheckFail {
		t.Fatalf("candidate record = %+v ok=%v, want pass after retry", rec, ok)
	}
	if rec := byDep["pd_ref"]; rec.Result != ModelCheckPass {
		t.Fatalf("reference record = %+v, want pass", rec)
	}
	if len(writer.records) != 2 {
		t.Fatalf("records = %d, want 2", len(writer.records))
	}
}
