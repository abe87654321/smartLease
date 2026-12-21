package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/redact"
	"github.com/ql/compute-lease/internal/reports"
)

type fakeReportService struct {
	mu    sync.Mutex
	calls []reports.Query
	fn    func(context.Context, reports.Query) (reports.Report, error)
}

func (f *fakeReportService) Generate(ctx context.Context, q reports.Query) (reports.Report, error) {
	f.mu.Lock()
	f.calls = append(f.calls, q)
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, q)
	}
	return sampleReport(q.Type), nil
}

func (f *fakeReportService) snapshotCalls() []reports.Query {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]reports.Query(nil), f.calls...)
}

func sampleReport(typ reports.Type) reports.Report {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	zero := money.MustParse("0.00", "CNY")
	return reports.Report{
		Type: typ, Region: "cn-gd", Currency: "CNY", Timezone: "Asia/Shanghai",
		GeneratedAt: now,
		Data: map[string]any{
			"window": map[string]any{
				"from": "2026-12-01T00:00:00+08:00", "to": "2026-12-18T18:00:00+08:00", "timezone": "Asia/Shanghai",
			},
			"active_leases":   int64(2),
			"expiring_leases": int64(0),
			"month_to_date": map[string]any{
				"rental":  money.MustParse("10.00", "CNY"),
				"usage":   money.MustParse("2.00", "CNY"),
				"credits": zero,
				"refunds": zero,
				"net":     money.MustParse("12.00", "CNY"),
			},
			"performance": map[string]any{"by_model": map[string]any{}},
			"sla": map[string]any{
				"samples": int64(0), "uptime": nil, "uptime_target": nil,
				"breached_leases": int64(0), "degraded_leases": int64(0),
			},
			"anomalies":   int64(0),
			"suggestions": []any{},
		},
		SourceRefs: map[string]string{
			"active_leases":         "metric:leases:2026-12-01T00:00:00Z:2026-12-18T10:00:00Z",
			"month_to_date/rental":  "ledger:cn-gd:1",
			"month_to_date/usage":   "ledger:cn-gd:2",
			"month_to_date/credits": "metric:charges.credit:x",
			"month_to_date/refunds": "metric:charges.refund:x",
			"month_to_date/net":     "ledger:cn-gd:1..2",
			"expiring_leases":       "metric:leases.expiring:x",
			"sla/samples":           "metric:sla:x",
			"sla/breached_leases":   "metric:sla:x",
			"sla/degraded_leases":   "metric:sla:x",
			"anomalies":             "metric:anomalies:x",
		},
	}
}

type reportsAPIEnv struct {
	handler http.Handler
	svc     *fakeReportService
	priv    ed25519.PrivateKey
	token   string
	agent   string
	now     time.Time
}

func newReportsAPIEnv(t *testing.T, svc *fakeReportService) *reportsAPIEnv {
	t.Helper()
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := newFakeAuthStore()
	const token = "qla_reports_api_access_token_value"
	tokenHash := sha256.Sum256([]byte(token))
	store.accessTokens[hex.EncodeToString(tokenHash[:])] = auth.TokenRecord{
		TokenHash: tokenHash[:], AgentID: "ag_reports", WalletID: "w_reports",
		Scopes: []string{"read"}, ExpiresAt: now.Add(time.Hour), AgentPubkey: pub, AgentStatus: "active",
	}
	var reportSvc reportService
	if svc != nil {
		reportSvc = svc
	}
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		Now:           func() time.Time { return now },
		Logger:        redact.NewLogger(io.Discard, nil),
		reports:       reportSvc,
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return &reportsAPIEnv{handler: h, svc: svc, priv: priv, token: token, agent: "ag_reports", now: now}
}

func (e *reportsAPIEnv) do(t *testing.T, method, pathWithQuery string, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sig := auth.SignRequest(e.priv, e.agent, "app.ql.example", method, pathWithQuery, nil, e.token, e.now.Unix(), base64.RawURLEncoding.EncodeToString(nonce))
	req := httptest.NewRequest(method, pathWithQuery, nil)
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("X-QL-Agent-Sig", sig)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Header(), rec.Body.Bytes()
}

func TestReportEndpointsJSONMarkdownETagAnd304(t *testing.T) {
	svc := &fakeReportService{}
	env := newReportsAPIEnv(t, svc)

	code, headers, body := env.do(t, http.MethodGet, "/v1/reports/summary?wallet_id=w_other", nil)
	if code != http.StatusOK {
		t.Fatalf("summary status = %d body=%s", code, body)
	}
	if ct := headers.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q", ct)
	}
	etag := headers.Get("ETag")
	if etag == "" || etag[0] != '"' || etag[len(etag)-1] != '"' {
		t.Fatalf("ETag = %q", etag)
	}
	if headers.Get("Cache-Control") != "private, no-cache" {
		t.Errorf("Cache-Control = %q", headers.Get("Cache-Control"))
	}
	var resp struct {
		SpecVersion string            `json:"spec_version"`
		ReportType  string            `json:"report_type"`
		GeneratedAt time.Time         `json:"generated_at"`
		Region      string            `json:"region"`
		Currency    string            `json:"currency"`
		Data        map[string]any    `json:"data"`
		SourceRefs  map[string]string `json:"source_refs"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode json: %v body=%s", err, body)
	}
	if resp.SpecVersion != "1.1" || resp.ReportType != "summary" || resp.Region != "cn-gd" || resp.Currency != "CNY" {
		t.Fatalf("response envelope = %+v", resp)
	}
	if !resp.GeneratedAt.Equal(env.now) {
		t.Errorf("generated_at = %s, want %s", resp.GeneratedAt, env.now)
	}
	if resp.Data["active_leases"] != float64(2) {
		t.Errorf("data.active_leases = %#v", resp.Data["active_leases"])
	}
	total, _ := resp.Data["month_to_date"].(map[string]any)["net"].(map[string]any)
	if total["amount"] != "12.00" || total["currency"] != "CNY" {
		t.Errorf("data.month_to_date.net = %#v", total)
	}
	if resp.SourceRefs["active_leases"] == "" || resp.SourceRefs["month_to_date/net"] == "" {
		t.Errorf("source_refs = %#v", resp.SourceRefs)
	}
	calls := svc.snapshotCalls()
	if len(calls) != 1 || calls[0].WalletID != "w_reports" || calls[0].Type != reports.TypeSummary || calls[0].From != "" || calls[0].To != "" {
		t.Fatalf("service calls = %+v", calls)
	}

	// Conditional requests: exact, weak, list, wildcard → 304 with ETag and no body.
	for _, inm := range []string{etag, "W/" + etag, `"other", ` + etag, `*`} {
		code, h, b := env.do(t, http.MethodGet, "/v1/reports/summary", map[string]string{"If-None-Match": inm})
		if code != http.StatusNotModified {
			t.Errorf("If-None-Match %q status = %d body=%s", inm, code, b)
		}
		if len(b) != 0 {
			t.Errorf("304 body = %q", b)
		}
		if h.Get("ETag") != etag {
			t.Errorf("304 ETag = %q, want %q", h.Get("ETag"), etag)
		}
	}
	code, _, _ = env.do(t, http.MethodGet, "/v1/reports/summary", map[string]string{"If-None-Match": `"stale"`})
	if code != http.StatusOK {
		t.Errorf("stale If-None-Match status = %d, want 200", code)
	}

	// Markdown representation with its own ETag.
	code, headers, body = env.do(t, http.MethodGet, "/v1/reports/summary?format=md", nil)
	if code != http.StatusOK {
		t.Fatalf("md status = %d body=%s", code, body)
	}
	if ct := headers.Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Errorf("md Content-Type = %q", ct)
	}
	if !bytes.Contains(body, []byte("# Report: summary")) || !bytes.Contains(body, []byte("## Overview")) {
		t.Errorf("md body = %s", body)
	}
	mdETag := headers.Get("ETag")
	if mdETag == "" || mdETag == etag {
		t.Errorf("md ETag = %q, json ETag = %q", mdETag, etag)
	}
	code, _, _ = env.do(t, http.MethodGet, "/v1/reports/summary?format=md", map[string]string{"If-None-Match": mdETag})
	if code != http.StatusNotModified {
		t.Errorf("md conditional status = %d, want 304", code)
	}
}

func TestReportEndpointsPassWindowAndValidate(t *testing.T) {
	svc := &fakeReportService{}
	env := newReportsAPIEnv(t, svc)

	cases := []struct {
		path     string
		wantType reports.Type
		from, to string
	}{
		{"/v1/reports/usage?from=2026-12-10T00:00:00Z&to=2026-12-18T00:00:00Z", reports.TypeUsage, "2026-12-10T00:00:00Z", "2026-12-18T00:00:00Z"},
		{"/v1/reports/cost?from=7d", reports.TypeCost, "7d", ""},
		{"/v1/reports/performance?from=24h&to=2026-12-18T00:00:00Z&wallet_id=w_other", reports.TypePerformance, "24h", "2026-12-18T00:00:00Z"},
		{"/v1/reports/sla", reports.TypeSLA, "", ""},
		{"/v1/reports/anomalies?from=30d", reports.TypeAnomalies, "30d", ""},
	}
	for _, tc := range cases {
		code, _, body := env.do(t, http.MethodGet, tc.path, nil)
		if code != http.StatusOK {
			t.Errorf("%s status = %d body=%s", tc.path, code, body)
			continue
		}
		var resp struct {
			ReportType string `json:"report_type"`
		}
		if err := json.Unmarshal(body, &resp); err != nil || resp.ReportType != string(tc.wantType) {
			t.Errorf("%s report_type = %q err=%v body=%s", tc.path, resp.ReportType, err, body)
		}
	}
	calls := svc.snapshotCalls()
	if len(calls) != len(cases) {
		t.Fatalf("calls = %d, want %d", len(calls), len(cases))
	}
	for i, tc := range cases {
		if calls[i].WalletID != "w_reports" || calls[i].Type != tc.wantType || calls[i].From != tc.from || calls[i].To != tc.to {
			t.Errorf("call[%d] = %+v, want type=%s from=%q to=%q wallet=w_reports", i, calls[i], tc.wantType, tc.from, tc.to)
		}
	}

	// Invalid window maps to 400 with the repo's validation convention.
	svc.fn = func(context.Context, reports.Query) (reports.Report, error) {
		return reports.Report{}, reports.ErrInvalidWindow
	}
	code, _, body := env.do(t, http.MethodGet, "/v1/reports/usage?from=bad", nil)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid window status = %d body=%s", code, body)
	}
	var envErr struct {
		Error struct {
			Code string `json:"code"`
			HTTP int    `json:"http"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &envErr); err != nil || envErr.Error.HTTP != 400 || envErr.Error.Code == "" {
		t.Errorf("invalid window error body = %s", body)
	}

	// Wallet not found maps to 404.
	svc.fn = func(context.Context, reports.Query) (reports.Report, error) {
		return reports.Report{}, reports.ErrWalletNotFound
	}
	code, _, body = env.do(t, http.MethodGet, "/v1/reports/summary", nil)
	if code != http.StatusNotFound {
		t.Errorf("wallet not found status = %d body=%s", code, body)
	}

	// Internal errors map to 500 without leaking internals.
	svc.fn = func(context.Context, reports.Query) (reports.Report, error) {
		return reports.Report{}, errors.New("db exploded secret detail")
	}
	code, _, body = env.do(t, http.MethodGet, "/v1/reports/summary", nil)
	if code != http.StatusInternalServerError {
		t.Errorf("internal error status = %d body=%s", code, body)
	}
	if bytes.Contains(body, []byte("secret detail")) {
		t.Errorf("internal error leaked detail: %s", body)
	}

	// Bad format param rejected with 400.
	svc.fn = nil
	code, _, body = env.do(t, http.MethodGet, "/v1/reports/summary?format=xml", nil)
	if code != http.StatusBadRequest {
		t.Errorf("bad format status = %d body=%s", code, body)
	}

	// Missing report service returns 500.
	envNil := newReportsAPIEnv(t, nil)
	code, _, _ = envNil.do(t, http.MethodGet, "/v1/reports/summary", nil)
	if code != http.StatusInternalServerError {
		t.Errorf("nil reports service status = %d, want 500", code)
	}

	// Error code stays within the published list for validation failures.
	if !apierr.Known(apierr.Code(envErr.Error.Code)) {
		t.Errorf("error code %q is not in the published list", envErr.Error.Code)
	}
}

// TestReportComparisonEndpoint pins the B4-03 comparison handler:
// ?region= (optional, must equal the wallet's region) + ?model= (required)
// pass through to the service, the response envelope carries report_type
// "comparison" with ETag/304, and the region mismatch maps to the generic
// 422 REGION_MISMATCH (no oracle about the wallet's region).
func TestReportComparisonEndpoint(t *testing.T) {
	svc := &fakeReportService{}
	env := newReportsAPIEnv(t, svc)

	// region + model pass through; the acting wallet is used (never a
	// query param).
	code, headers, body := env.do(t, http.MethodGet, "/v1/reports/comparison?region=cn-gd&model=DeepSeek-V4.1-Flash", nil)
	if code != http.StatusOK {
		t.Fatalf("comparison status = %d body=%s", code, body)
	}
	var resp struct {
		ReportType string `json:"report_type"`
		Region     string `json:"region"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.ReportType != "comparison" {
		t.Fatalf("comparison response = %q err=%v body=%s", resp.ReportType, err, body)
	}
	etag := headers.Get("ETag")
	if etag == "" {
		t.Fatalf("comparison ETag = %q", etag)
	}
	code, _, b304 := env.do(t, http.MethodGet, "/v1/reports/comparison?region=cn-gd&model=DeepSeek-V4.1-Flash", map[string]string{"If-None-Match": etag})
	if code != http.StatusNotModified || len(b304) != 0 {
		t.Errorf("comparison 304 status = %d body=%q", code, b304)
	}
	calls := svc.snapshotCalls()
	if len(calls) != 2 || calls[0].WalletID != "w_reports" || calls[0].Type != reports.TypeComparison ||
		calls[0].Region != "cn-gd" || calls[0].Model != "DeepSeek-V4.1-Flash" || calls[0].From != "" || calls[0].To != "" {
		t.Fatalf("service calls = %+v, want the region/model passthrough with the acting wallet", calls)
	}

	// ?region= omitted: the service sees an empty region (it uses the
	// wallet's own region).
	svc.fn = nil
	code, _, _ = env.do(t, http.MethodGet, "/v1/reports/comparison?model=Qwen3-32B", nil)
	if code != http.StatusOK {
		t.Fatalf("comparison without region status = %d", code)
	}
	calls = svc.snapshotCalls()
	if calls[len(calls)-1].Region != "" || calls[len(calls)-1].Model != "Qwen3-32B" {
		t.Fatalf("omitted region call = %+v, want empty region", calls[len(calls)-1])
	}

	// Region mismatch: the generic 422 REGION_MISMATCH (hard rule 10 — the
	// wallet's region is not disclosed).
	svc.fn = func(context.Context, reports.Query) (reports.Report, error) {
		return reports.Report{}, reports.ErrRegionMismatch
	}
	code, _, body = env.do(t, http.MethodGet, "/v1/reports/comparison?region=us-east&model=Qwen3-32B", nil)
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("region mismatch status = %d body=%s, want 422", code, body)
	}
	if !bytes.Contains(body, []byte("REGION_MISMATCH")) {
		t.Fatalf("region mismatch body = %s, want the REGION_MISMATCH code", body)
	}
	if bytes.Contains(body, []byte("cn-gd")) {
		t.Fatalf("region mismatch body leaked the wallet region: %s", body)
	}

	// Missing model: 400 input error (the service validates pre-DB).
	svc.fn = func(context.Context, reports.Query) (reports.Report, error) {
		return reports.Report{}, reports.ErrInvalidInput
	}
	code, _, body = env.do(t, http.MethodGet, "/v1/reports/comparison", nil)
	if code != http.StatusBadRequest {
		t.Fatalf("missing model status = %d body=%s, want 400", code, body)
	}

	// Markdown is additive for the comparison type too.
	svc.fn = nil
	code, headers, body = env.do(t, http.MethodGet, "/v1/reports/comparison?model=Qwen3-32B&format=md", nil)
	if code != http.StatusOK {
		t.Fatalf("comparison md status = %d body=%s", code, body)
	}
	if ct := headers.Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Errorf("comparison md Content-Type = %q", ct)
	}
}

// TestReportInvalidInputDetailStaysGeneric pins the B4-03 review fix (d): a
// service error wrapping reports.ErrInvalidInput carries server-internal
// detail (catalog/TOU/ledger validation) — the handler maps it to 400 with
// a GENERIC detail and never surfaces the wrapped message.
func TestReportInvalidInputDetailStaysGeneric(t *testing.T) {
	const internalDetail = "TOU multiplier 0.9999999999 must be in (0,1]"
	svc := &fakeReportService{fn: func(context.Context, reports.Query) (reports.Report, error) {
		return reports.Report{}, fmt.Errorf("%w: %s", reports.ErrInvalidInput, internalDetail)
	}}
	env := newReportsAPIEnv(t, svc)

	code, _, body := env.do(t, http.MethodGet, "/v1/reports/comparison?region=cn-gd&model=Qwen3-32B", nil)
	if code != http.StatusBadRequest {
		t.Fatalf("invalid input status = %d body=%s, want 400", code, body)
	}
	if bytes.Contains(body, []byte(internalDetail)) {
		t.Fatalf("response leaked the internal validation detail: %s", body)
	}
	if !bytes.Contains(body, []byte("invalid report input")) {
		t.Fatalf("response = %s, want the generic invalid-input detail", body)
	}
}
