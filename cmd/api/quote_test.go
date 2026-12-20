package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/redact"
)

type quoteTestEnv struct {
	handler http.Handler
	priv    ed25519.PrivateKey
	token   string
	now     time.Time
}

func newQuoteTestEnv(t *testing.T) *quoteTestEnv {
	t.Helper()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeAuthStore()
	const token = "qla_quote_access_token_value"
	hash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(hash[:])] = auth.TokenRecord{
		TokenHash: hash[:], AgentID: "ag_quote", WalletID: "w_quote",
		Scopes: []string{"read"}, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &quoteTestEnv{handler: h, priv: priv, token: token, now: now}
}

func (e *quoteTestEnv) post(t *testing.T, path string, body any) (int, []byte) {
	t.Helper()
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sig := auth.SignRequest(e.priv, "ag_quote", "app.ql.example", http.MethodPost, path, raw, e.token, e.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("X-QL-Agent-Sig", sig)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

type quoteErrorJSON struct {
	SpecVersion string `json:"spec_version"`
	Error       struct {
		Code        string `json:"code"`
		HTTP        int    `json:"http"`
		Detail      string `json:"detail"`
		Remediation struct {
			Untrusted bool     `json:"untrusted"`
			Options   []string `json:"options"`
		} `json:"remediation"`
	} `json:"error"`
}

func decodeQuoteError(t *testing.T, body []byte) quoteErrorJSON {
	t.Helper()
	var env quoteErrorJSON
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode error response: %v (%s)", err, body)
	}
	return env
}

func TestQuoteLeaseEndpoint(t *testing.T) {
	env := newQuoteTestEnv(t)

	status, body := env.post(t, "/v1/quotes/lease", map[string]any{
		"region": "cn-gd", "node_class": "dgx-spark-128g", "recipe_id": "rc-12", "period_days": 1,
	})
	if status != http.StatusOK {
		t.Fatalf("quote lease status = %d body=%s", status, body)
	}
	var q api.LeaseQuote
	if err := json.Unmarshal(body, &q); err != nil {
		t.Fatalf("decode lease quote: %v (%s)", err, body)
	}
	if q.SpecVersion != api.N11 || q.Region != "cn-gd" || q.Currency != "CNY" ||
		q.NodeClass != "dgx-spark-128g" || q.RecipeId != "rc-12" || q.PeriodDays != 1 {
		t.Errorf("lease quote identity = %+v", q)
	}
	if q.ListRatePerDay.Amount != "69.00" || q.ListRatePerDay.Currency != "CNY" ||
		q.PrepayHold.Amount != "69.00" || q.PrepayHold.Currency != "CNY" {
		t.Errorf("lease quote money = %+v / %+v", q.ListRatePerDay, q.PrepayHold)
	}
	if q.TouScheduleRef == nil || *q.TouScheduleRef != "tou-cn-gd-2026" {
		t.Errorf("tou_schedule_ref = %v", q.TouScheduleRef)
	}
	if q.UsagePriceRef == nil || *q.UsagePriceRef != "usage-cn-gd-dsv41f-2026-12" {
		t.Errorf("usage_price_ref = %v", q.UsagePriceRef)
	}
	if !q.Fit.Fits || q.Fit.RequiredMemoryGb == nil || *q.Fit.RequiredMemoryGb != 110 ||
		q.Fit.AvailableMemoryGb == nil || *q.Fit.AvailableMemoryGb != 128 ||
		q.Fit.TensorParallelDegree == nil || *q.Fit.TensorParallelDegree != 1 ||
		q.Fit.UsableMemoryGb == nil || *q.Fit.UsableMemoryGb != 128 {
		t.Errorf("fit = %+v", q.Fit)
	}
	if q.Benchmark.BenchmarkId != "bm-2026-12-dgxspark-dsv41f-fp8" || q.Benchmark.DecodeTokS != 52 || q.Benchmark.TtftMs != 1500 {
		t.Errorf("benchmark = %+v", q.Benchmark)
	}
	if q.GeneratedAt == nil || !q.GeneratedAt.Equal(env.now) {
		t.Errorf("generated_at = %v, want %v", q.GeneratedAt, env.now)
	}

	// Period multiplier and smaller ctx_in adjust prepay hold and fit memory.
	status, body = env.post(t, "/v1/quotes/lease", map[string]any{
		"region": "cn-gd", "node_class": "dgx-spark-128g", "recipe_id": "rc-12", "period_days": 3,
		"ctx_in": 100000, "ctx_out": 16384,
	})
	if status != http.StatusOK {
		t.Fatalf("ctx lease quote status = %d body=%s", status, body)
	}
	q = api.LeaseQuote{}
	if err := json.Unmarshal(body, &q); err != nil {
		t.Fatal(err)
	}
	if q.PrepayHold.Amount != "207.00" || q.Fit.RequiredMemoryGb == nil || *q.Fit.RequiredMemoryGb != 70 {
		t.Errorf("adjusted lease quote = %+v", q)
	}
}

func TestQuoteLeaseEndpointErrors(t *testing.T) {
	env := newQuoteTestEnv(t)

	// Unsigned request is rejected by the auth middleware.
	req := httptest.NewRequest(http.MethodPost, "/v1/quotes/lease", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "UNAUTHENTICATED") {
		t.Fatalf("unsigned quote status = %d body=%s", rec.Code, rec.Body.String())
	}

	for _, tc := range []struct {
		name string
		body any
		want string
	}{
		{"zero period_days", map[string]any{"region": "cn-gd", "node_class": "dgx-spark-128g", "recipe_id": "rc-12", "period_days": 0}, "period_days"},
		{"zero ctx_in", map[string]any{"region": "cn-gd", "node_class": "dgx-spark-128g", "recipe_id": "rc-12", "period_days": 1, "ctx_in": 0}, "ctx_in"},
		{"negative ctx_out", map[string]any{"region": "cn-gd", "node_class": "dgx-spark-128g", "recipe_id": "rc-12", "period_days": 1, "ctx_out": -5}, "ctx_out"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := env.post(t, "/v1/quotes/lease", tc.body)
			if status != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s, want 400", status, body)
			}
			envErr := decodeQuoteError(t, body)
			if envErr.SpecVersion != "1.1" || envErr.Error.Code != "INTERNAL" || envErr.Error.HTTP != 400 ||
				!strings.Contains(envErr.Error.Detail, tc.want) || envErr.Error.Remediation.Options == nil {
				t.Errorf("error response = %+v", envErr)
			}
		})
	}

	// Malformed JSON.
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	badBody := []byte("{bad")
	sig := auth.SignRequest(env.priv, "ag_quote", "app.ql.example", http.MethodPost, "/v1/quotes/lease", badBody, env.token, env.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	req = httptest.NewRequest(http.MethodPost, "/v1/quotes/lease", bytes.NewReader(badBody))
	req.Header.Set("Authorization", "Bearer "+env.token)
	req.Header.Set("X-QL-Agent-Sig", sig)
	rec = httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON status = %d body=%s", rec.Code, rec.Body.String())
	}

	// Unknown region / recipe -> 400.
	for _, body := range []map[string]any{
		{"region": "zz-nowhere", "node_class": "dgx-spark-128g", "recipe_id": "rc-12", "period_days": 1},
		{"region": "cn-gd", "node_class": "dgx-spark-128g", "recipe_id": "rc-99", "period_days": 1},
	} {
		status, resp := env.post(t, "/v1/quotes/lease", body)
		if status != http.StatusBadRequest {
			t.Errorf("region/recipe error status = %d body=%s, want 400", status, resp)
		}
		envErr := decodeQuoteError(t, resp)
		if envErr.Error.Code != "INTERNAL" || envErr.Error.HTTP != 400 {
			t.Errorf("region/recipe error = %+v", envErr)
		}
	}

	// Fit failure -> 422 WORKLOAD_DOES_NOT_FIT with remediation options.
	status, body := env.post(t, "/v1/quotes/lease", map[string]any{
		"region": "cn-gd", "node_class": "l40s-48g", "recipe_id": "rc-12", "period_days": 1,
	})
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("no-fit status = %d body=%s, want 422", status, body)
	}
	envErr := decodeQuoteError(t, body)
	if envErr.SpecVersion != "1.1" || envErr.Error.Code != "WORKLOAD_DOES_NOT_FIT" || envErr.Error.HTTP != 422 ||
		envErr.Error.Remediation.Untrusted || envErr.Error.Remediation.Options == nil {
		t.Errorf("no-fit error = %+v", envErr)
	}
	if !strings.Contains(envErr.Error.Detail, "110") || !strings.Contains(envErr.Error.Detail, "48") {
		t.Errorf("no-fit detail = %q", envErr.Error.Detail)
	}
	if joined := strings.Join(envErr.Error.Remediation.Options, " | "); !strings.Contains(joined, "dgx-spark-128g (128 GB)") {
		t.Errorf("no-fit remediation = %v", envErr.Error.Remediation.Options)
	}

	// Context-limit fit failure -> 422 with smaller ctx remediation.
	status, body = env.post(t, "/v1/quotes/lease", map[string]any{
		"region": "us-west", "node_class": "l40s-48g", "recipe_id": "rc-20", "period_days": 1, "ctx_in": 40000,
	})
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("ctx no-fit status = %d body=%s", status, body)
	}
	envErr = decodeQuoteError(t, body)
	if envErr.Error.Code != "WORKLOAD_DOES_NOT_FIT" ||
		!strings.Contains(strings.Join(envErr.Error.Remediation.Options, " | "), "reduce ctx_in to <= 32768") {
		t.Errorf("ctx no-fit error = %+v", envErr)
	}

	// Fits memory but no benchmark -> no performance claim -> 400.
	status, body = env.post(t, "/v1/quotes/lease", map[string]any{
		"region": "cn-gd", "node_class": "l40s-48g", "recipe_id": "rc-13", "period_days": 1, "ctx_in": 100000,
	})
	if status != http.StatusBadRequest {
		t.Fatalf("no-benchmark status = %d body=%s, want 400", status, body)
	}
	envErr = decodeQuoteError(t, body)
	if envErr.Error.Code != "INTERNAL" || !strings.Contains(envErr.Error.Detail, "benchmark") {
		t.Errorf("no-benchmark error = %+v", envErr)
	}
}

func TestQuoteDeployEndpoint(t *testing.T) {
	env := newQuoteTestEnv(t)

	status, body := env.post(t, "/v1/quotes/deploy", map[string]any{
		"region": "cn-gd", "model": "DeepSeek-V4.1-Flash", "period_days": 1,
	})
	if status != http.StatusOK {
		t.Fatalf("quote deploy status = %d body=%s", status, body)
	}
	var q api.DeployQuote
	if err := json.Unmarshal(body, &q); err != nil {
		t.Fatalf("decode deploy quote: %v (%s)", err, body)
	}
	if q.SpecVersion != api.N11 || q.Region != "cn-gd" || q.Model != "DeepSeek-V4.1-Flash" ||
		q.NodeClass == nil || *q.NodeClass != "dgx-spark-128g" || q.RecipeId != "rc-12" ||
		q.PeriodDays != 1 || q.Currency != "CNY" {
		t.Errorf("deploy quote identity = %+v", q)
	}
	if q.EstimatedCostPerDay.Amount != "58.65" || q.EstimatedCostPerDay.Currency != "CNY" ||
		q.PrepayHold.Amount != "69.00" || q.PrepayHold.Currency != "CNY" {
		t.Errorf("deploy quote money = %+v / %+v", q.EstimatedCostPerDay, q.PrepayHold)
	}
	if q.TouScheduleRef == nil || *q.TouScheduleRef != "tou-cn-gd-2026" {
		t.Errorf("tou_schedule_ref = %v", q.TouScheduleRef)
	}
	if !q.Fit.Fits || q.Fit.RequiredMemoryGb == nil || *q.Fit.RequiredMemoryGb != 110 ||
		q.Fit.AvailableMemoryGb == nil || *q.Fit.AvailableMemoryGb != 128 ||
		q.Fit.TensorParallelDegree == nil || *q.Fit.TensorParallelDegree != 1 ||
		q.Fit.UsableMemoryGb == nil || *q.Fit.UsableMemoryGb != 128 {
		t.Errorf("fit = %+v", q.Fit)
	}
	if q.Benchmark.BenchmarkId != "bm-2026-12-dgxspark-dsv41f-fp8" || q.Benchmark.DecodeTokS != 52 || q.Benchmark.TtftMs != 1500 {
		t.Errorf("benchmark = %+v", q.Benchmark)
	}

	status, body = env.post(t, "/v1/quotes/deploy", map[string]any{
		"region": "us-west", "model": "Qwen3-32B", "period_days": 2, "node_class": "l40s-48g", "recipe_id": "rc-20",
	})
	if status != http.StatusOK {
		t.Fatalf("us-west deploy quote status = %d body=%s", status, body)
	}
	q = api.DeployQuote{}
	if err := json.Unmarshal(body, &q); err != nil {
		t.Fatal(err)
	}
	if q.NodeClass == nil || *q.NodeClass != "l40s-48g" || q.RecipeId != "rc-20" ||
		q.EstimatedCostPerDay.Amount != "6.80" || q.PrepayHold.Amount != "16.00" || q.Currency != "USD" ||
		q.Benchmark.BenchmarkId != "bm-2026-12-l40s-qwen3-32b-fp8" {
		t.Errorf("us-west deploy quote = %+v", q)
	}
	if !q.Fit.Fits || q.Fit.AvailableMemoryGb == nil || *q.Fit.AvailableMemoryGb != 48 ||
		q.Fit.TensorParallelDegree == nil || *q.Fit.TensorParallelDegree != 1 ||
		q.Fit.UsableMemoryGb == nil || *q.Fit.UsableMemoryGb != 48 {
		t.Errorf("us-west deploy fit = %+v", q.Fit)
	}

	// No fitting option -> 422 WORKLOAD_DOES_NOT_FIT with remediation.
	status, body = env.post(t, "/v1/quotes/deploy", map[string]any{
		"region": "us-west", "model": "DeepSeek-V4.1-Flash", "period_days": 1,
	})
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("deploy no-fit status = %d body=%s, want 422", status, body)
	}
	envErr := decodeQuoteError(t, body)
	if envErr.Error.Code != "WORKLOAD_DOES_NOT_FIT" || envErr.Error.HTTP != 422 || len(envErr.Error.Remediation.Options) == 0 {
		t.Errorf("deploy no-fit error = %+v", envErr)
	}

	// Fits memory but no benchmark on the requested node class -> 400.
	status, body = env.post(t, "/v1/quotes/deploy", map[string]any{
		"region": "cn-gd", "model": "DeepSeek-V4.1-Flash", "node_class": "l40s-48g",
		"recipe_id": "rc-13", "period_days": 1, "ctx_in": 100000,
	})
	if status != http.StatusBadRequest {
		t.Fatalf("deploy no-benchmark status = %d body=%s, want 400", status, body)
	}
	envErr = decodeQuoteError(t, body)
	if envErr.Error.Code != "INTERNAL" || envErr.Error.HTTP != 400 || !strings.Contains(envErr.Error.Detail, "benchmark") {
		t.Errorf("deploy no-benchmark error = %+v", envErr)
	}

	for _, tc := range []struct {
		name string
		body any
	}{
		{"zero period_days", map[string]any{"region": "cn-gd", "model": "DeepSeek-V4.1-Flash", "period_days": 0}},
		{"unknown model", map[string]any{"region": "cn-gd", "model": "NoSuchModel", "period_days": 1}},
		{"recipe model mismatch", map[string]any{"region": "cn-gd", "model": "DeepSeek-V4.1-Flash", "recipe_id": "rc-20", "period_days": 1}},
		{"unknown region", map[string]any{"region": "zz-nowhere", "model": "DeepSeek-V4.1-Flash", "period_days": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body := env.post(t, "/v1/quotes/deploy", tc.body)
			if status != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s, want 400", status, body)
			}
			envErr := decodeQuoteError(t, body)
			if envErr.Error.Code != "INTERNAL" || envErr.Error.HTTP != 400 {
				t.Errorf("error = %+v", envErr)
			}
		})
	}
}
