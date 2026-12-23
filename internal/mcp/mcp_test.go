package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/butler"
	"github.com/ql/compute-lease/internal/redact"
)

var testNow = time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

const testMCPHTTPToken = "test-mcp-http-bearer-token-0123456789"

func newTestServer(t *testing.T, fake *fakeMCPAPI, withCreds bool) *Server {
	t.Helper()
	client := newTestMCPClient(t, fake, withCreds)
	srv, err := New(client, Options{Logger: testLogger(), Version: "test", AuthToken: testMCPHTTPToken})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return srv
}

func connectInMemory(t *testing.T, srv *Server) *sdk.ClientSession {
	t.Helper()
	ctx := context.Background()
	serverTransport, clientTransport := sdk.NewInMemoryTransports()
	ss, err := srv.sdk.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatalf("server Connect: %v", err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	client := sdk.NewClient(&sdk.Implementation{Name: "mcp-test", Version: "1.0"}, nil)
	cs, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatalf("client Connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func resultText(t *testing.T, res *sdk.CallToolResult) string {
	t.Helper()
	if res == nil {
		t.Fatal("nil CallToolResult")
	}
	if len(res.Content) != 1 {
		t.Fatalf("content blocks = %d, want 1", len(res.Content))
	}
	tc, ok := res.Content[0].(*sdk.TextContent)
	if !ok {
		t.Fatalf("content type = %T, want *TextContent", res.Content[0])
	}
	return tc.Text
}

func callToolOK(t *testing.T, cs *sdk.ClientSession, name string, args map[string]any) (string, map[string]any) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool(%s) protocol error: %v", name, err)
	}
	if res.IsError {
		t.Fatalf("CallTool(%s) IsError=true text=%s", name, resultText(t, res))
	}
	text := resultText(t, res)
	var obj map[string]any
	if err := json.Unmarshal([]byte(text), &obj); err != nil {
		t.Fatalf("CallTool(%s) result is not a JSON object: %v\n%s", name, err, text)
	}
	return text, obj
}

func callToolError(t *testing.T, cs *sdk.ClientSession, name string, args map[string]any) (int, apierr.Response) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("CallTool(%s) protocol error: %v", name, err)
	}
	if !res.IsError {
		t.Fatalf("CallTool(%s) IsError=false text=%s", name, resultText(t, res))
	}
	text := resultText(t, res)
	var raw struct {
		SpecVersion string `json:"spec_version"`
		Error       struct {
			Code        apierr.Code `json:"code"`
			HTTP        int         `json:"http"`
			Detail      string      `json:"detail"`
			Remediation struct {
				Untrusted bool     `json:"untrusted"`
				Options   []string `json:"options"`
			} `json:"remediation"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(text), &raw); err != nil {
		t.Fatalf("error result is not an ErrorResponse JSON: %v\n%s", err, text)
	}
	if raw.SpecVersion != "1.1" || raw.Error.Code == "" || raw.Error.HTTP < 400 || raw.Error.Remediation.Options == nil {
		t.Fatalf("error result malformed: %s", text)
	}
	return raw.Error.HTTP, apierr.Response{
		SpecVersion: raw.SpecVersion,
		Error: apierr.Error{
			Code: raw.Error.Code, HTTP: raw.Error.HTTP, Detail: raw.Error.Detail,
			Remediation: apierr.Remediation{Untrusted: raw.Error.Remediation.Untrusted, Options: raw.Error.Remediation.Options},
		},
	}
}

func namesSorted(xs []string) []string {
	out := append([]string(nil), xs...)
	sort.Strings(out)
	return out
}

func TestMCPListsDESIGN102ToolsAndResources(t *testing.T) {
	fake := newFakeMCPAPI(t, testNow)
	srv := newTestServer(t, fake, true)
	cs := connectInMemory(t, srv)
	ctx := context.Background()

	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var got []string
	for _, tool := range tools.Tools {
		got = append(got, tool.Name)
		if tool.Description == "" {
			t.Errorf("tool %s has empty description", tool.Name)
		}
		if tool.InputSchema == nil {
			t.Errorf("tool %s has nil input schema", tool.Name)
		}
		lower := strings.ToLower(tool.Name)
		if strings.Contains(lower, "approve") || strings.Contains(lower, "confirm") {
			t.Errorf("approval-like tool must not be exposed: %s", tool.Name)
		}
	}
	want := []string{
		"lease.search", "lease.quote", "lease.create", "lease.get", "lease.list",
		"lease.renew", "lease.cancel", "deploy.trigger", "deploy.status",
		"endpoint.get", "endpoint.key_create", "endpoint.key_revoke",
		"wallet.get", "wallet.topup_quote", "policy.get", "policy.propose",
		"reports.summary", "reports.query", "events.poll", "audit.export",
		"market.board", "market.changes", "route.get", "route.history", "route.set",
	}
	if strings.Join(namesSorted(got), ",") != strings.Join(namesSorted(want), ",") {
		t.Fatalf("tools = %v\nwant    %v", namesSorted(got), namesSorted(want))
	}
	if len(got) != len(want) {
		t.Fatalf("tool count = %d, want %d", len(got), len(want))
	}

	resources, err := cs.ListResources(ctx, nil)
	if err != nil {
		t.Fatalf("ListResources: %v", err)
	}
	var gotRes []string
	for _, r := range resources.Resources {
		gotRes = append(gotRes, r.URI)
		if r.MIMEType != "application/json" {
			t.Errorf("resource %s MIMEType = %q", r.URI, r.MIMEType)
		}
	}
	wantRes := []string{"catalog://models", "catalog://machines", "policy://current", "report://summary"}
	if strings.Join(namesSorted(gotRes), ",") != strings.Join(namesSorted(wantRes), ",") {
		t.Fatalf("resources = %v, want %v", namesSorted(gotRes), namesSorted(wantRes))
	}
	templates, err := cs.ListResourceTemplates(ctx, nil)
	if err != nil {
		t.Fatalf("ListResourceTemplates: %v", err)
	}
	if len(templates.ResourceTemplates) != 1 || templates.ResourceTemplates[0].URITemplate != "contract://{lease_id}" {
		t.Fatalf("resource templates = %+v", templates.ResourceTemplates)
	}
}

func TestMCPToolsFlowAllDESIGN102Tools(t *testing.T) {
	fake := newFakeMCPAPI(t, testNow)
	srv := newTestServer(t, fake, true)
	cs := connectInMemory(t, srv)

	// --- Public catalog search and quote ---
	_, search := callToolOK(t, cs, "lease.search", map[string]any{
		"region": "cn-gd", "model": "DeepSeek-V4.1-Flash",
	})
	if search["region"] != "cn-gd" {
		t.Errorf("search region = %v", search["region"])
	}
	if got := len(search["models"].([]any)); got != 1 {
		t.Errorf("search models = %d, want 1", got)
	}
	if got := len(search["machines"].([]any)); got != 2 {
		t.Errorf("search machines = %d, want 2", got)
	}
	if got := len(search["recipes"].([]any)); got != 1 {
		t.Errorf("search recipes = %d, want 1", got)
	}
	if got := len(search["benchmarks"].([]any)); got != 1 {
		t.Errorf("search benchmarks = %d, want 1", got)
	}
	for _, r := range fake.take() {
		if r.Authorization != "" {
			t.Errorf("public search request carried Authorization: %+v", r)
		}
	}

	_, quote := callToolOK(t, cs, "lease.quote", map[string]any{
		"region": "cn-gd", "node_class": "dgx-spark-128g", "recipe_id": "rc-12",
		"period_days": 1, "ctx_in": 1000,
	})
	if quote["node_class"] != "dgx-spark-128g" {
		t.Errorf("quote node_class = %v", quote["node_class"])
	}
	rate := quote["list_rate_per_day"].(map[string]any)
	if rate["amount"] != "69.00" || rate["currency"] != "CNY" {
		t.Errorf("quote list_rate_per_day = %v", rate)
	}
	reqs := fake.take()
	if len(reqs) != 1 || reqs[0].Path != "/v1/quotes/lease" || reqs[0].Method != http.MethodPost {
		t.Fatalf("quote requests = %+v", reqs)
	}
	var quoteReq map[string]any
	if err := json.Unmarshal(reqs[0].Body, &quoteReq); err != nil {
		t.Fatal(err)
	}
	if quoteReq["ctx_in"] != float64(1000) || quoteReq["node_class"] != "dgx-spark-128g" {
		t.Errorf("quote request body = %s", reqs[0].Body)
	}

	// --- Wallet read and read-only top-up quote ---
	_, wallet := callToolOK(t, cs, "wallet.get", nil)
	if wallet["id"] != "w_mcp" || wallet["available"].(map[string]any)["amount"] != "500.00" {
		t.Errorf("wallet = %v", wallet)
	}
	_, topupQuote := callToolOK(t, cs, "wallet.topup_quote", map[string]any{"amount": "100.00"})
	if topupQuote["status"] != "quote" || topupQuote["requires_human_approval"] != true {
		t.Errorf("topup quote = %v", topupQuote)
	}
	if topupQuote["amount"].(map[string]any)["amount"] != "100.00" {
		t.Errorf("topup quote amount = %v", topupQuote["amount"])
	}
	pt := topupQuote["policy_topup"].(map[string]any)
	if pt["enabled"] != true || pt["max_topup"].(map[string]any)["amount"] != "500.00" || pt["within_max_topup"] != true {
		t.Errorf("topup quote policy = %v", pt)
	}
	note := topupQuote["note"].(map[string]any)
	if note["untrusted"] != false || !strings.Contains(note["text"].(string), "no funds") {
		t.Errorf("topup quote note = %v", note)
	}
	for _, r := range fake.take() {
		if strings.Contains(r.Path, "topup") {
			t.Errorf("topup quote must not call a top-up endpoint: %+v", r)
		}
	}

	// --- Policy read and proposal (no approval) ---
	_, pol := callToolOK(t, cs, "policy.get", nil)
	if pol["policy"].(map[string]any)["version"] != float64(3) {
		t.Errorf("policy = %v", pol)
	}
	_, proposal := callToolOK(t, cs, "policy.propose", map[string]any{
		"caps": map[string]any{
			"spend_per_lease_max":         map[string]any{"amount": "250.00", "currency": "CNY"},
			"spend_per_month_max":         map[string]any{"amount": "3000.00", "currency": "CNY"},
			"usage_per_lease_per_day_max": map[string]any{"amount": "50.00", "currency": "CNY"},
			"max_concurrent_leases":       2,
		},
		"renewal": map[string]any{
			"mode": "auto", "renew_period_days": 2,
			"max_cost_per_renewal":                  map[string]any{"amount": "80.00", "currency": "CNY"},
			"if_last_period_actual_cost_per_day_le": map[string]any{"amount": "69.00", "currency": "CNY"},
			"if_sla_rolling_7d_ge":                  "0.99",
			"stop_after":                            "2027-01-31",
		},
		"topup": map[string]any{
			"enabled":          true,
			"if_balance_below": map[string]any{"amount": "100.00", "currency": "CNY"},
			"max_topup":        map[string]any{"amount": "500.00", "currency": "CNY"},
		},
		"confirm_required": []string{"policy_change", "cap_raise"},
		"notify":           map[string]any{"channel_ref": "homebot:test", "events": []string{"lease.*"}},
	})
	if proposal["proposal_id"] != "pp_mcp1" || proposal["confirmation_id"] != "cf_pol1" {
		t.Errorf("proposal = %v", proposal)
	}
	var proposalBody map[string]any
	for _, r := range fake.take() {
		if strings.Contains(r.Path, "approve") {
			t.Errorf("policy.propose must not call an approve endpoint: %+v", r)
		}
		if r.Path == "/v1/policy/proposals" {
			if r.IdempotencyKey == "" {
				t.Error("policy.propose missing Idempotency-Key")
			}
			if err := json.Unmarshal(r.Body, &proposalBody); err != nil {
				t.Errorf("policy.propose body is not JSON: %v", err)
			}
		}
	}
	renewalBody, _ := proposalBody["renewal"].(map[string]any)
	if renewalBody["mode"] != "auto" || renewalBody["renew_period_days"] != float64(2) ||
		renewalBody["stop_after"] != "2027-01-31" || renewalBody["if_sla_rolling_7d_ge"] != "0.99" ||
		renewalBody["if_last_period_actual_cost_per_day_le"].(map[string]any)["amount"] != "69.00" {
		t.Errorf("policy.propose renewal body = %v", renewalBody)
	}
	if proposalBody["confirm_required"].([]any)[1] != "cap_raise" ||
		proposalBody["notify"].(map[string]any)["channel_ref"] != "homebot:test" ||
		proposalBody["topup"].(map[string]any)["max_topup"].(map[string]any)["amount"] != "500.00" {
		t.Errorf("policy.propose optional body = %v", proposalBody)
	}

	// --- Lease create: pending_confirmation is a normal result, approved retry signs ---
	fake.setPendingCreate(true)
	_, pending := callToolOK(t, cs, "lease.create", map[string]any{
		"node_class": "dgx-spark-128g", "recipe_id": "rc-12", "period_days": 1,
	})
	if pending["status"] != "pending_confirmation" || pending["confirmation_id"] != "cf_mcp_1" ||
		pending["verification_uri"] == "" || pending["qr"] == "" {
		t.Errorf("pending create = %v", pending)
	}
	createReqs := fake.take()
	if len(createReqs) != 2 || createReqs[0].Path != "/v1/wallet" || createReqs[1].Path != "/v1/leases" {
		t.Fatalf("pending create requests = %+v", createReqs)
	}
	if createReqs[1].IdempotencyKey == "" {
		t.Error("lease.create missing Idempotency-Key")
	}
	var createBody map[string]any
	if err := json.Unmarshal(createReqs[1].Body, &createBody); err != nil {
		t.Fatal(err)
	}
	if createBody["region"] != "cn-gd" {
		t.Errorf("lease.create did not resolve region from wallet: %s", createReqs[1].Body)
	}
	for _, r := range createReqs {
		if strings.Contains(r.Path, "/sign") {
			t.Errorf("pending create must not sign a lease: %+v", r)
		}
	}

	fake.setPendingCreate(false)
	_, created := callToolOK(t, cs, "lease.create", map[string]any{
		"region": "cn-gd", "node_class": "dgx-spark-128g", "recipe_id": "rc-12",
		"period_days": 1, "confirmation_id": "cf_mcp_1", "human_token": "qht_create_token",
		"renewal": map[string]any{
			"mode": "ask", "renew_period_days": 1,
			"max_cost_per_renewal": map[string]any{"amount": "80.00", "currency": "CNY"},
			"stop_after":           "2027-01-31",
		},
	})
	if created["state"] != "signed" || created["lease_id"] != "ls_mcp_1" || created["hold_id"] != "h_mcp_1" {
		t.Errorf("created lease = %v", created)
	}
	createReqs = fake.take()
	if len(createReqs) != 2 || createReqs[0].Path != "/v1/leases" || createReqs[1].Path != "/v1/leases/ls_mcp_1/sign" {
		t.Fatalf("create+sign requests = %+v", createReqs)
	}
	for _, r := range createReqs {
		if r.IdempotencyKey == "" {
			t.Errorf("write request %s %s missing Idempotency-Key", r.Method, r.Path)
		}
	}
	var retryBody map[string]any
	if err := json.Unmarshal(createReqs[0].Body, &retryBody); err != nil {
		t.Fatal(err)
	}
	if retryBody["confirmation_id"] != "cf_mcp_1" || retryBody["human_token"] != "qht_create_token" {
		t.Errorf("retry body = %s", createReqs[0].Body)
	}
	retryRenewal, _ := retryBody["renewal"].(map[string]any)
	if retryRenewal["mode"] != "ask" || retryRenewal["stop_after"] != "2027-01-31" {
		t.Errorf("retry renewal body = %v", retryRenewal)
	}

	// --- Lease read, renew, cancel, deploy ---
	_, leases := callToolOK(t, cs, "lease.list", nil)
	if len(leases["leases"].([]any)) != 1 {
		t.Errorf("lease list = %v", leases)
	}
	_, lease := callToolOK(t, cs, "lease.get", map[string]any{"lease_id": "ls_mcp_1"})
	if lease["state"] != "active" || lease["lease_id"] != "ls_mcp_1" {
		t.Errorf("lease.get = %v", lease)
	}
	_, renewal := callToolOK(t, cs, "lease.renew", map[string]any{"lease_id": "ls_mcp_1"})
	if renewal["action"] != "not_due" {
		t.Errorf("lease.renew = %v", renewal)
	}
	fake.setPendingRenew(true)
	_, pendingRenewal := callToolOK(t, cs, "lease.renew", map[string]any{
		"lease_id": "ls_mcp_1", "confirmation_id": "cf_renew_1", "human_token": "qht_renew_token",
	})
	if pendingRenewal["status"] != "pending_confirmation" || pendingRenewal["confirmation_id"] != "cf_renew_1" ||
		pendingRenewal["verification_uri"] == "" || pendingRenewal["qr"] == "" {
		t.Errorf("pending lease.renew = %v", pendingRenewal)
	}
	fake.setPendingRenew(false)
	_, cancel := callToolOK(t, cs, "lease.cancel", map[string]any{"lease_id": "ls_mcp_1"})
	if cancel["state"] != "terminated" {
		t.Errorf("lease.cancel = %v", cancel)
	}
	_, deploy := callToolOK(t, cs, "deploy.trigger", map[string]any{"lease_id": "ls_mcp_1"})
	if deploy["status"] != "scheduling" {
		t.Errorf("deploy.trigger = %v", deploy)
	}
	_, deployStatus := callToolOK(t, cs, "deploy.status", map[string]any{"lease_id": "ls_mcp_1"})
	if deployStatus["status"] != "ready" || len(deployStatus["stages"].([]any)) != 2 {
		t.Errorf("deploy.status = %v", deployStatus)
	}
	leaseReqs := fake.take()
	if len(leaseReqs) != 7 {
		t.Fatalf("lease read/renew/cancel/deploy requests = %d: %+v", len(leaseReqs), leaseReqs)
	}
	if leaseReqs[2].Path != "/v1/leases/ls_mcp_1/renew" || leaseReqs[3].Path != "/v1/leases/ls_mcp_1/renew" {
		t.Fatalf("renew requests = %+v", leaseReqs[2:4])
	}
	var plainRenewBody, approvedRenewBody map[string]any
	if err := json.Unmarshal(leaseReqs[2].Body, &plainRenewBody); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(leaseReqs[3].Body, &approvedRenewBody); err != nil {
		t.Fatal(err)
	}
	if _, ok := plainRenewBody["confirmation_id"]; ok {
		t.Errorf("plain renew body unexpectedly carries confirmation_id: %s", leaseReqs[2].Body)
	}
	if approvedRenewBody["confirmation_id"] != "cf_renew_1" || approvedRenewBody["human_token"] != "qht_renew_token" {
		t.Errorf("approved renew body = %s", leaseReqs[3].Body)
	}
	for _, r := range leaseReqs {
		if r.Method != http.MethodGet && (r.Path == "/v1/leases/ls_mcp_1/renew" || r.Path == "/v1/leases/ls_mcp_1/cancel" || r.Path == "/v1/leases/ls_mcp_1/deploy") && r.IdempotencyKey == "" {
			t.Errorf("lease write %s %s missing Idempotency-Key", r.Method, r.Path)
		}
	}

	// --- Endpoint metadata and key lifecycle ---
	_, endpoint := callToolOK(t, cs, "endpoint.get", map[string]any{"lease_id": "ls_mcp_1"})
	if endpoint["url"] == "" || len(endpoint["keys"].([]any)) != 1 {
		t.Errorf("endpoint.get = %v", endpoint)
	}
	_, keyCreated := callToolOK(t, cs, "endpoint.key_create", map[string]any{
		"lease_id": "ls_mcp_1", "overlap_seconds": 0, "ip_allow": []string{"10.0.0.0/8"},
	})
	if keyCreated["api_key"] != "qlk_cn-gd_test_plaintext_secret" || keyCreated["key_id"] != "ek_1" {
		t.Errorf("endpoint.key_create = %v", keyCreated)
	}
	_, revoked := callToolOK(t, cs, "endpoint.key_revoke", map[string]any{
		"lease_id": "ls_mcp_1", "key_id": "ek_1",
	})
	if revoked["status"] != "revoked" || revoked["key_id"] != "ek_1" {
		t.Errorf("endpoint.key_revoke = %v", revoked)
	}
	endpointReqs := fake.take()
	if len(endpointReqs) != 3 || endpointReqs[2].Method != http.MethodDelete ||
		endpointReqs[2].Path != "/v1/leases/ls_mcp_1/endpoint/keys/ek_1" {
		t.Fatalf("endpoint requests = %+v", endpointReqs)
	}
	for _, r := range endpointReqs {
		if r.Method != http.MethodGet && r.IdempotencyKey == "" {
			t.Errorf("endpoint write %s %s missing Idempotency-Key", r.Method, r.Path)
		}
	}

	// --- Reports, events, audit ---
	_, summary := callToolOK(t, cs, "reports.summary", nil)
	if summary["report_type"] != "summary" {
		t.Errorf("reports.summary = %v", summary)
	}
	_, usage := callToolOK(t, cs, "reports.query", map[string]any{
		"report_type": "usage", "from": "7d", "to": "2026-12-19T03:00:00Z",
	})
	if usage["report_type"] != "usage" {
		t.Errorf("reports.query = %v", usage)
	}
	_, cost := callToolOK(t, cs, "reports.query", map[string]any{"type": "cost"})
	if cost["report_type"] != "cost" {
		t.Errorf("reports.query type alias = %v", cost)
	}
	reportReqs := fake.take()
	if len(reportReqs) != 3 || reportReqs[0].Path != "/v1/reports/summary" ||
		reportReqs[1].Path != "/v1/reports/usage" ||
		!strings.Contains(reportReqs[1].RawQuery, "from=7d") ||
		!strings.Contains(reportReqs[1].RawQuery, "to=2026-12-19T03%3A00%3A00Z") ||
		reportReqs[2].Path != "/v1/reports/cost" {
		t.Fatalf("report requests = %+v", reportReqs)
	}

	eventsText, events := callToolOK(t, cs, "events.poll", map[string]any{"after": 5, "limit": 10})
	if events["next_cursor"] != float64(7) || len(events["events"].([]any)) != 1 {
		t.Errorf("events.poll = %v", events)
	}
	if !strings.Contains(eventsText, `"big":12345678901234567890`) {
		t.Errorf("events.poll did not preserve raw payload number: %s", eventsText)
	}
	eventReqs := fake.take()
	if len(eventReqs) != 1 || !strings.Contains(eventReqs[0].RawQuery, "after=5") || !strings.Contains(eventReqs[0].RawQuery, "limit=10") {
		t.Errorf("events request = %+v", eventReqs)
	}
	_, audit := callToolOK(t, cs, "audit.export", map[string]any{
		"since": "24h", "agent": "ag_mcp", "limit": 10,
	})
	if len(audit["entries"].([]any)) != 1 || audit["next_cursor"] != float64(11) {
		t.Errorf("audit.export = %v", audit)
	}
	auditReqs := fake.take()
	if len(auditReqs) != 1 || auditReqs[0].Path != "/v1/audit" ||
		!strings.Contains(auditReqs[0].RawQuery, "since=24h") ||
		!strings.Contains(auditReqs[0].RawQuery, "agent=ag_mcp") ||
		!strings.Contains(auditReqs[0].RawQuery, "limit=10") {
		t.Errorf("audit request = %+v", auditReqs)
	}
}

func TestMCPMarketAndRouteTools(t *testing.T) {
	fake := newFakeMCPAPI(t, testNow)
	srv := newTestServer(t, fake, true)
	cs := connectInMemory(t, srv)

	// market.board
	_, board := callToolOK(t, cs, "market.board", map[string]any{
		"model": "DeepSeek-V4.1-Flash", "request_type": "coding", "sort": "slow_case",
	})
	if board["model"] != "DeepSeek-V4.1-Flash" {
		t.Fatalf("market.board = %v", board)
	}
	reqs := fake.take()
	if len(reqs) != 1 || reqs[0].Path != "/v1/market/models/DeepSeek-V4.1-Flash/board" ||
		reqs[0].RawQuery != "request_type=coding&sort=slow_case" {
		t.Fatalf("market.board requests = %+v", reqs)
	}

	// market.changes
	_, changes := callToolOK(t, cs, "market.changes", map[string]any{
		"model": "DeepSeek-V4.1-Flash", "request_type": "chat", "limit": 2,
	})
	if changes["model"] != "DeepSeek-V4.1-Flash" {
		t.Fatalf("market.changes = %v", changes)
	}
	if got := len(changes["changes"].([]any)); got != 1 {
		t.Fatalf("market.changes rows = %d, want 1", got)
	}
	reqs = fake.take()
	if len(reqs) != 1 || reqs[0].Path != "/v1/market/models/DeepSeek-V4.1-Flash/changes" ||
		reqs[0].RawQuery != "request_type=chat&limit=2" {
		t.Fatalf("market.changes requests = %+v", reqs)
	}

	// route.get default choice.
	_, pref := callToolOK(t, cs, "route.get", map[string]any{"contract_id": "ct_mcp"})
	if pref["contract_id"] != "ct_mcp" || pref["mode"] != "default" || pref["version"] != float64(0) {
		t.Fatalf("route.get default = %v", pref)
	}
	fake.take()

	// route.set pinned fetches the current version, then PUTs with a fresh
	// idempotency key and no lock field.
	_, pinned := callToolOK(t, cs, "route.set", map[string]any{
		"contract_id": "ct_mcp", "mode": "pinned", "offer_id": "of_a",
		"fallback": "stop", "note": "prefer A",
	})
	if pinned["mode"] != "pinned" || pinned["offer_id"] != "of_a" ||
		pinned["fallback"] != "stop" || pinned["owner_locked"] != false || pinned["version"] != float64(1) {
		t.Fatalf("route.set pinned = %v", pinned)
	}
	reqs = fake.take()
	if len(reqs) != 2 || reqs[0].Method != http.MethodGet ||
		reqs[0].Path != "/v1/token-contracts/ct_mcp/route-preference" ||
		reqs[1].Method != http.MethodPut ||
		reqs[1].Path != "/v1/token-contracts/ct_mcp/route-preference" {
		t.Fatalf("route.set pinned requests = %+v", reqs)
	}
	if reqs[1].IdempotencyKey == "" {
		t.Fatal("route.set PUT missing Idempotency-Key")
	}
	var putBody map[string]any
	if err := json.Unmarshal(reqs[1].Body, &putBody); err != nil {
		t.Fatalf("decode route.set body: %v", err)
	}
	if putBody["mode"] != "pinned" || putBody["offer_id"] != "of_a" ||
		putBody["fallback"] != "stop" || putBody["note"] != "prefer A" ||
		putBody["expected_version"] != float64(0) {
		t.Fatalf("route.set pinned body = %v", putBody)
	}
	for _, forbidden := range []string{"owner_locked", "locked", "lock"} {
		if _, ok := putBody[forbidden]; ok {
			t.Fatalf("route.set body carries lock field %q: %v", forbidden, putBody)
		}
	}

	// route.get returns the saved choice.
	_, saved := callToolOK(t, cs, "route.get", map[string]any{"contract_id": "ct_mcp"})
	if saved["mode"] != "pinned" || saved["offer_id"] != "of_a" || saved["version"] != float64(1) {
		t.Fatalf("route.get saved = %v", saved)
	}
	fake.take()

	// route.set auto with an explicit expected_version skips the GET.
	_, auto := callToolOK(t, cs, "route.set", map[string]any{
		"contract_id": "ct_mcp", "mode": "auto", "expected_version": 1,
	})
	if auto["mode"] != "auto" || auto["version"] != float64(2) || auto["offer_id"] != nil {
		t.Fatalf("route.set auto = %v", auto)
	}
	reqs = fake.take()
	if len(reqs) != 1 || reqs[0].Method != http.MethodPut {
		t.Fatalf("route.set auto requests = %+v, want PUT only", reqs)
	}
	var autoBody map[string]any
	if err := json.Unmarshal(reqs[0].Body, &autoBody); err != nil {
		t.Fatalf("decode auto body: %v", err)
	}
	if autoBody["mode"] != "auto" || autoBody["expected_version"] != float64(1) {
		t.Fatalf("route.set auto body = %v", autoBody)
	}
	if _, ok := autoBody["offer_id"]; ok {
		t.Fatalf("route.set auto body must omit offer_id: %v", autoBody)
	}

	// route.history single page and --all (all=true pages to completion).
	_, page := callToolOK(t, cs, "route.history", map[string]any{"contract_id": "ct_mcp"})
	if page["contract_id"] != "ct_mcp" || page["has_more"] != true || len(page["changes"].([]any)) != 1 {
		t.Fatalf("route.history page = %v", page)
	}
	fake.take()
	_, all := callToolOK(t, cs, "route.history", map[string]any{"contract_id": "ct_mcp", "all": true})
	if all["has_more"] != false || len(all["changes"].([]any)) != 2 {
		t.Fatalf("route.history all = %v", all)
	}
	reqs = fake.take()
	if len(reqs) != 2 || reqs[0].RawQuery != "" || reqs[1].RawQuery != "before=10" {
		t.Fatalf("route.history all requests = %+v", reqs)
	}

	// Validation and API errors are machine-readable tool errors.
	status, env := callToolError(t, cs, "route.get", map[string]any{"contract_id": " "})
	if status != http.StatusBadRequest || env.Error.Code == "" {
		t.Fatalf("route.get blank contract error = %d %+v", status, env)
	}
	status, env = callToolError(t, cs, "route.set", map[string]any{"contract_id": "ct_locked", "mode": "auto"})
	if status != http.StatusForbidden || env.Error.Code != apierr.CodeHumanApprovalRequired {
		t.Fatalf("route.set locked error = %d %+v", status, env)
	}
	status, env = callToolError(t, cs, "route.set", map[string]any{"contract_id": "ct_mcp", "mode": "pinned"})
	if status != http.StatusBadRequest || env.Error.Code == "" {
		t.Fatalf("route.set pinned without offer error = %d %+v", status, env)
	}
	status, env = callToolError(t, cs, "market.board", map[string]any{"model": ""})
	if status != http.StatusBadRequest || env.Error.Code == "" {
		t.Fatalf("market.board missing model error = %d %+v", status, env)
	}
	status, env = callToolError(t, cs, "market.changes", map[string]any{"model": "M", "limit": 101})
	if status != http.StatusBadRequest || env.Error.Code == "" {
		t.Fatalf("market.changes bad limit error = %d %+v", status, env)
	}

	// No route tool schema exposes lock fields.
	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	for _, tool := range tools.Tools {
		if tool.Name != "route.set" {
			continue
		}
		raw, _ := json.Marshal(tool.InputSchema)
		lower := strings.ToLower(string(raw))
		for _, forbidden := range []string{"owner_locked", `"locked"`, `"lock"`} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("route.set schema exposes lock field %q: %s", forbidden, raw)
			}
		}
	}
}

func TestMCPToolsReturnMachineErrorsAsToolResults(t *testing.T) {
	fake := newFakeMCPAPI(t, testNow)
	fake.setDeniedLeaseGet("ls_denied")
	srv := newTestServer(t, fake, true)
	cs := connectInMemory(t, srv)

	status, env := callToolError(t, cs, "lease.get", map[string]any{"lease_id": "ls_denied"})
	if status != http.StatusPaymentRequired || env.Error.Code != apierr.CodeInsufficientBalance ||
		len(env.Error.Remediation.Options) != 2 || env.Error.Remediation.Untrusted {
		t.Fatalf("API error envelope = %+v (status %d)", env, status)
	}
	fake.take()

	// Local validation errors are JSON tool errors too and never call the API.
	status, env = callToolError(t, cs, "lease.quote", map[string]any{
		"region": "", "node_class": "dgx-spark-128g", "recipe_id": "rc-12", "period_days": 1,
	})
	if status != http.StatusBadRequest || env.Error.Code != apierr.CodeInternal {
		t.Fatalf("validation error = %+v (status %d)", env, status)
	}
	status, env = callToolError(t, cs, "wallet.topup_quote", map[string]any{"amount": "-5"})
	if status != http.StatusBadRequest || env.Error.Code != apierr.CodeInternal {
		t.Fatalf("topup validation error = %+v (status %d)", env, status)
	}
	if reqs := fake.take(); len(reqs) != 0 {
		t.Fatalf("validation errors reached the API: %+v", reqs)
	}

	// No approval tool exists: an approval-style tool name is not callable.
	if _, err := cs.CallTool(context.Background(), &sdk.CallToolParams{
		Name: "policy.approve", Arguments: map[string]any{"proposal_id": "pp_1"},
	}); err == nil {
		t.Fatal("CallTool(policy.approve) succeeded; approval tools must not exist")
	}
	if _, err := cs.CallTool(context.Background(), &sdk.CallToolParams{
		Name: "confirmations.approve", Arguments: map[string]any{},
	}); err == nil {
		t.Fatal("CallTool(confirmations.approve) succeeded; approval tools must not exist")
	}

	// Missing credentials produce a safe actionable tool error without network I/O.
	noCreds := newTestServer(t, fake, false)
	noCredsCS := connectInMemory(t, noCreds)
	status, env = callToolError(t, noCredsCS, "wallet.get", nil)
	if status != http.StatusUnauthorized && status != http.StatusInternalServerError {
		t.Fatalf("not-logged-in error status = %d", status)
	}
	if !strings.Contains(env.Error.Detail, "not logged in") || len(env.Error.Remediation.Options) == 0 {
		t.Fatalf("not-logged-in error = %+v", env.Error)
	}
	if reqs := fake.take(); len(reqs) != 0 {
		t.Fatalf("not-logged-in wallet.get reached API: %+v", reqs)
	}

	// Unreachable API becomes an INTERNAL tool error with an actionable remediation.
	closed := httptest.NewServer(http.NewServeMux())
	closedURL := closed.URL
	closed.Close()
	store := butler.NewFileStore(t.TempDir() + "/credentials.json")
	networkClient, err := butler.NewClient(closedURL, store, &http.Client{Timeout: time.Second},
		func() time.Time { return testNow }, func(time.Duration) {}, 0, t.TempDir()+"/refresh.lock")
	if err != nil {
		t.Fatal(err)
	}
	// Seed credentials so the call fails at the network layer.
	seedClientCreds(t, store, fake, closedURL)
	networkSrv, err := New(networkClient, Options{Logger: testLogger()})
	if err != nil {
		t.Fatal(err)
	}
	networkCS := connectInMemory(t, networkSrv)
	status, env = callToolError(t, networkCS, "wallet.get", nil)
	if status != http.StatusBadGateway || env.Error.Code != apierr.CodeInternal ||
		len(env.Error.Remediation.Options) == 0 {
		t.Fatalf("network error = %+v (status %d)", env, status)
	}
	if strings.Contains(env.Error.Detail, closedURL) {
		t.Fatalf("network error leaked API URL: %q", env.Error.Detail)
	}
}

func TestMCPResources(t *testing.T) {
	fake := newFakeMCPAPI(t, testNow)
	srv := newTestServer(t, fake, true)
	cs := connectInMemory(t, srv)
	ctx := context.Background()

	read := func(uri string) (*sdk.ResourceContents, error) {
		res, err := cs.ReadResource(ctx, &sdk.ReadResourceParams{URI: uri})
		if err != nil {
			return nil, err
		}
		if len(res.Contents) != 1 {
			t.Fatalf("ReadResource(%s) contents = %d, want 1", uri, len(res.Contents))
		}
		if res.Contents[0].MIMEType != "application/json" {
			t.Errorf("ReadResource(%s) MIMEType = %q", uri, res.Contents[0].MIMEType)
		}
		if res.Contents[0].URI != uri {
			t.Errorf("ReadResource(%s) URI = %q", uri, res.Contents[0].URI)
		}
		return res.Contents[0], nil
	}

	content, err := read("catalog://models")
	if err != nil {
		t.Fatalf("read catalog://models: %v", err)
	}
	var models map[string]any
	if err := json.Unmarshal([]byte(content.Text), &models); err != nil || len(models["models"].([]any)) != 2 {
		t.Errorf("catalog://models = %s err=%v", content.Text, err)
	}
	if reqs := fake.take(); len(reqs) != 1 || reqs[0].Path != "/v1/catalog/models" || reqs[0].Authorization != "" {
		t.Errorf("catalog models request = %+v", reqs)
	}

	content, err = read("catalog://machines")
	if err != nil {
		t.Fatalf("read catalog://machines: %v", err)
	}
	var machines map[string]any
	if err := json.Unmarshal([]byte(content.Text), &machines); err != nil || len(machines["machines"].([]any)) != 3 {
		t.Errorf("catalog://machines = %s err=%v", content.Text, err)
	}
	fake.take()

	content, err = read("policy://current")
	if err != nil {
		t.Fatalf("read policy://current: %v", err)
	}
	var pol map[string]any
	if err := json.Unmarshal([]byte(content.Text), &pol); err != nil || pol["policy"].(map[string]any)["agent"] != "ag_mcp" {
		t.Errorf("policy://current = %s err=%v", content.Text, err)
	}
	if reqs := fake.take(); len(reqs) != 1 || reqs[0].Path != "/v1/policy" || reqs[0].Authorization == "" {
		t.Errorf("policy request = %+v", reqs)
	}

	content, err = read("report://summary")
	if err != nil {
		t.Fatalf("read report://summary: %v", err)
	}
	var rep map[string]any
	if err := json.Unmarshal([]byte(content.Text), &rep); err != nil || rep["report_type"] != "summary" {
		t.Errorf("report://summary = %s err=%v", content.Text, err)
	}
	if reqs := fake.take(); len(reqs) != 1 || reqs[0].Path != "/v1/reports/summary" {
		t.Errorf("report summary request = %+v", reqs)
	}

	content, err = read("contract://ls_mcp_1")
	if err != nil {
		t.Fatalf("read contract://ls_mcp_1: %v", err)
	}
	var contract map[string]any
	if err := json.Unmarshal([]byte(content.Text), &contract); err != nil ||
		contract["lease_id"] != "ls_mcp_1" || contract["contract_id"] != "ct_ls_mcp_1" {
		t.Errorf("contract resource = %s err=%v", content.Text, err)
	}
	if reqs := fake.take(); len(reqs) != 1 || reqs[0].Path != "/v1/leases/ls_mcp_1/contract" || reqs[0].Authorization == "" {
		t.Errorf("contract request = %+v", reqs)
	}

	for _, bad := range []string{"contract://", "contract://bad/id", "contract://..", "unknown://thing", "report://usage"} {
		if _, err := cs.ReadResource(ctx, &sdk.ReadResourceParams{URI: bad}); err == nil {
			t.Errorf("ReadResource(%q) succeeded, want error", bad)
		}
	}
	if reqs := fake.take(); len(reqs) != 0 {
		t.Errorf("invalid resource reads reached API: %+v", reqs)
	}
}

func TestMCPLogsDoNotLeakEndpointKey(t *testing.T) {
	fake := newFakeMCPAPI(t, testNow)
	client := newTestMCPClient(t, fake, true)
	var logs bytes.Buffer
	logger := redact.NewLogger(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})
	srv, err := New(client, Options{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	cs := connectInMemory(t, srv)
	_, created := callToolOK(t, cs, "endpoint.key_create", map[string]any{"lease_id": "ls_mcp_1"})
	apiKey, _ := created["api_key"].(string)
	if apiKey == "" || !strings.HasPrefix(apiKey, "qlk_") {
		t.Fatalf("endpoint.key_create result = %v", created)
	}
	if out := logs.String(); strings.Contains(out, apiKey) || strings.Contains(out, "qlk_") {
		t.Fatalf("MCP logger leaked endpoint key plaintext:\n%s", out)
	}
}

func seedClientCreds(t *testing.T, store butler.SecretStore, fake *fakeMCPAPI, apiOrigin string) {
	t.Helper()
	creds := butler.Credentials{
		AgentID: "ag_mcp", APIOrigin: apiOrigin, AgentName: "mcp test agent",
		PrivateKeySeed:  encodeSeed(fake.priv.Seed()),
		AccessToken:     fakeMCPToken,
		AccessExpiresAt: fake.now.Add(time.Hour),
		Scopes:          []string{"read", "lease"},
		PolicyVersion:   3,
	}
	raw, err := json.Marshal(creds)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set("agent:ag_mcp", string(raw)); err != nil {
		t.Fatal(err)
	}
	if err := store.Set("current", "ag_mcp"); err != nil {
		t.Fatal(err)
	}
}
