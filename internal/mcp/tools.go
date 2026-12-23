package mcp

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
	"github.com/ql/compute-lease/internal/butler"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/reports"
)

// EmptyInput is the input schema for tools without arguments.
type EmptyInput struct{}

// LeaseSearchInput filters the public catalog for machine/recipe candidates.
type LeaseSearchInput struct {
	Region    string `json:"region,omitempty" jsonschema:"optional region filter, e.g. cn-gd"`
	Model     string `json:"model,omitempty" jsonschema:"optional model name filter, e.g. DeepSeek-V4.1-Flash"`
	NodeClass string `json:"node_class,omitempty" jsonschema:"optional node class filter, e.g. dgx-spark-128g"`
	RecipeID  string `json:"recipe_id,omitempty" jsonschema:"optional recipe id filter"`
}

// LeaseSearchResponse is the filtered catalog view returned by lease.search.
type LeaseSearchResponse struct {
	SpecVersion string          `json:"spec_version"`
	Region      string          `json:"region,omitempty"`
	Models      []api.Model     `json:"models"`
	Machines    []api.Machine   `json:"machines"`
	Recipes     []api.Recipe    `json:"recipes"`
	Benchmarks  []api.Benchmark `json:"benchmarks"`
}

// LeaseQuoteInput prices a lease candidate.
type LeaseQuoteInput struct {
	Region     string `json:"region" jsonschema:"region id, e.g. cn-gd"`
	NodeClass  string `json:"node_class" jsonschema:"node class, e.g. dgx-spark-128g"`
	RecipeID   string `json:"recipe_id" jsonschema:"recipe id, e.g. rc-12"`
	PeriodDays int    `json:"period_days,omitempty" jsonschema:"lease period in days (default 1)"`
	CtxIn      *int   `json:"ctx_in,omitempty" jsonschema:"optional input context tokens"`
	CtxOut     *int   `json:"ctx_out,omitempty" jsonschema:"optional output context tokens"`
}

// LeaseRenewalInput overrides renewal terms on lease creation.
type LeaseRenewalInput struct {
	Mode                           *string    `json:"mode,omitempty" jsonschema:"renewal mode override: off, ask or auto"`
	RenewPeriodDays                *int       `json:"renew_period_days,omitempty" jsonschema:"renewal period in days"`
	MaxCostPerRenewal              *api.Money `json:"max_cost_per_renewal,omitempty" jsonschema:"maximum renewal prepay hold"`
	IfLastPeriodActualCostPerDayLe *api.Money `json:"if_last_period_actual_cost_per_day_le,omitempty" jsonschema:"auto-renew last-period cost condition"`
	IfSlaRolling7dGe               *string    `json:"if_sla_rolling_7d_ge,omitempty" jsonschema:"auto-renew 7-day SLA condition, decimal 0..1"`
	StopAfter                      *string    `json:"stop_after,omitempty" jsonschema:"stop renewals after YYYY-MM-DD"`
	NoticeHoursBeforeExpiry        *int       `json:"notice_hours_before_expiry,omitempty" jsonschema:"renewal notice window in hours"`
}

// LeaseCreateInput creates (and when a draft is returned, signs) a lease.
type LeaseCreateInput struct {
	Region         string             `json:"region,omitempty" jsonschema:"region id; defaults to the wallet region"`
	NodeClass      string             `json:"node_class" jsonschema:"node class, e.g. dgx-spark-128g"`
	RecipeID       string             `json:"recipe_id" jsonschema:"recipe id, e.g. rc-12"`
	PeriodDays     int                `json:"period_days,omitempty" jsonschema:"lease period in days (default 1)"`
	CtxIn          *int               `json:"ctx_in,omitempty" jsonschema:"optional input context tokens"`
	CtxOut         *int               `json:"ctx_out,omitempty" jsonschema:"optional output context tokens"`
	Renewal        *LeaseRenewalInput `json:"renewal,omitempty" jsonschema:"optional renewal overrides"`
	ConfirmationID string             `json:"confirmation_id,omitempty" jsonschema:"approved confirmation id to retry a pending create_lease once"`
	HumanToken     string             `json:"human_token,omitempty" jsonschema:"optional single-use human token bound to that confirmation"`
}

// LeaseIDInput targets one lease.
type LeaseIDInput struct {
	LeaseID string `json:"lease_id" jsonschema:"lease id"`
}

// LeaseRenewInput evaluates or completes a lease renewal.
type LeaseRenewInput struct {
	LeaseID        string `json:"lease_id" jsonschema:"lease id"`
	ConfirmationID string `json:"confirmation_id,omitempty" jsonschema:"approved renewal confirmation id"`
	HumanToken     string `json:"human_token,omitempty" jsonschema:"optional single-use human token bound to that confirmation"`
}

// EndpointKeyCreateInput creates or rotates an endpoint key.
type EndpointKeyCreateInput struct {
	LeaseID        string   `json:"lease_id" jsonschema:"lease id"`
	OverlapSeconds *int     `json:"overlap_seconds,omitempty" jsonschema:"rotation overlap window in seconds (0..86400)"`
	ExpiresAt      *string  `json:"expires_at,omitempty" jsonschema:"optional RFC3339 expiry for the new key"`
	IPAllow        []string `json:"ip_allow,omitempty" jsonschema:"optional CIDR allow-list metadata entries"`
}

// EndpointKeyRevokeInput revokes one endpoint key.
type EndpointKeyRevokeInput struct {
	LeaseID string `json:"lease_id" jsonschema:"lease id"`
	KeyID   string `json:"key_id" jsonschema:"endpoint key id"`
}

// WalletTopupQuoteInput requests a read-only top-up quote.
type WalletTopupQuoteInput struct {
	Amount string `json:"amount" jsonschema:"top-up amount as a decimal string in the wallet currency, e.g. 100.00"`
}

// TopupQuotePolicy summarizes the policy's top-up section.
type TopupQuotePolicy struct {
	Enabled        bool       `json:"enabled"`
	IfBalanceBelow *api.Money `json:"if_balance_below,omitempty"`
	MaxTopup       *api.Money `json:"max_topup,omitempty"`
	WithinMaxTopup *bool      `json:"within_max_topup,omitempty"`
}

// WalletTopupQuoteResponse is a read-only top-up quote; it never moves funds.
type WalletTopupQuoteResponse struct {
	SpecVersion           string            `json:"spec_version"`
	Status                string            `json:"status"`
	Wallet                api.Wallet        `json:"wallet"`
	Amount                api.Money         `json:"amount"`
	RequiresHumanApproval bool              `json:"requires_human_approval"`
	PolicyTopup           *TopupQuotePolicy `json:"policy_topup,omitempty"`
	Note                  apierr.Note       `json:"note"`
}

// PolicyCapsInput mirrors Policy.caps.
type PolicyCapsInput struct {
	SpendPerLeaseMax       api.Money `json:"spend_per_lease_max" jsonschema:"maximum prepay hold per lease"`
	SpendPerMonthMax       api.Money `json:"spend_per_month_max" jsonschema:"maximum monthly spend"`
	UsagePerLeasePerDayMax api.Money `json:"usage_per_lease_per_day_max" jsonschema:"maximum daily usage charge per lease"`
	MaxConcurrentLeases    int       `json:"max_concurrent_leases" jsonschema:"maximum concurrent leases"`
}

// PolicyRenewalTermsInput mirrors Policy.renewal in a proposal.
type PolicyRenewalTermsInput struct {
	Mode                           string     `json:"mode" jsonschema:"renewal mode: off, ask or auto"`
	RenewPeriodDays                int        `json:"renew_period_days" jsonschema:"renewal period in days"`
	MaxCostPerRenewal              api.Money  `json:"max_cost_per_renewal" jsonschema:"maximum cost per renewal"`
	IfLastPeriodActualCostPerDayLe *api.Money `json:"if_last_period_actual_cost_per_day_le,omitempty" jsonschema:"auto-renew cost condition"`
	IfSlaRolling7dGe               *string    `json:"if_sla_rolling_7d_ge,omitempty" jsonschema:"auto-renew 7-day SLA condition, decimal 0..1"`
	StopAfter                      *string    `json:"stop_after,omitempty" jsonschema:"stop renewals after YYYY-MM-DD"`
}

// PolicyTopupInput mirrors Policy.topup in a proposal.
type PolicyTopupInput struct {
	Enabled        bool      `json:"enabled" jsonschema:"whether policy permits top-up"`
	IfBalanceBelow api.Money `json:"if_balance_below" jsonschema:"balance threshold that triggers a top-up"`
	MaxTopup       api.Money `json:"max_topup" jsonschema:"maximum top-up amount"`
}

// PolicyNotifyInput mirrors Policy.notify in a proposal.
type PolicyNotifyInput struct {
	ChannelRef string   `json:"channel_ref" jsonschema:"notification channel reference"`
	Events     []string `json:"events" jsonschema:"event globs to notify"`
}

// PolicyProposeInput is a full proposed policy body. Proposing never approves;
// the user approves on the phone.
type PolicyProposeInput struct {
	Caps            PolicyCapsInput         `json:"caps" jsonschema:"proposed caps"`
	Renewal         PolicyRenewalTermsInput `json:"renewal" jsonschema:"proposed renewal terms"`
	Topup           *PolicyTopupInput       `json:"topup,omitempty" jsonschema:"optional proposed top-up policy"`
	ConfirmRequired []string                `json:"confirm_required,omitempty" jsonschema:"optional confirmation requirements"`
	Notify          *PolicyNotifyInput      `json:"notify,omitempty" jsonschema:"optional notification settings"`
}

// ReportsQueryInput selects one wallet-scoped report.
type ReportsQueryInput struct {
	ReportType string `json:"report_type,omitempty" jsonschema:"report type: summary, usage, cost, performance, sla or anomalies"`
	Type       string `json:"type,omitempty" jsonschema:"alias for report_type (summary, usage, cost, performance, sla or anomalies)"`
	From       string `json:"from,omitempty" jsonschema:"window start (RFC 3339 or relative duration like 7d); ignored for summary"`
	To         string `json:"to,omitempty" jsonschema:"window end (RFC 3339 timestamp, default now); ignored for summary"`
}

// EventsPollInput selects a page of wallet events.
type EventsPollInput struct {
	After *int64 `json:"after,omitempty" jsonschema:"event id cursor; omit or 0 to start from the beginning"`
	Limit *int   `json:"limit,omitempty" jsonschema:"maximum events to return (1-100)"`
}

// AuditExportInput selects a page of wallet audit entries.
type AuditExportInput struct {
	Since string `json:"since,omitempty" jsonschema:"lookback window (RFC 3339 or relative duration like 7d); defaults to 7 days"`
	Agent string `json:"agent,omitempty" jsonschema:"optional agent id filter within this wallet"`
	After *int64 `json:"after,omitempty" jsonschema:"audit entry id cursor"`
	Limit *int   `json:"limit,omitempty" jsonschema:"maximum entries to return (1-100)"`
}

// RevokeEndpointKeyResponse is the result of endpoint.key_revoke.
type RevokeEndpointKeyResponse struct {
	SpecVersion string `json:"spec_version"`
	Status      string `json:"status"`
	LeaseID     string `json:"lease_id"`
	KeyID       string `json:"key_id"`
}

// MarketBoardInput selects one model's provider billboard.
type MarketBoardInput struct {
	Model       string `json:"model" jsonschema:"model identifier, e.g. DeepSeek-V4.1-Flash"`
	RequestType string `json:"request_type,omitempty" jsonschema:"standard probe request type: chat, coding or long_doc (default chat)"`
	Sort        string `json:"sort,omitempty" jsonschema:"ranking column: answer_time, first_word, writing_speed, slow_case or price"`
	RecipeID    string `json:"recipe_id,omitempty" jsonschema:"optional variant (recipe id) filter"`
}

// MarketChangesInput selects the board change trail for one model.
type MarketChangesInput struct {
	Model       string `json:"model" jsonschema:"model identifier, e.g. DeepSeek-V4.1-Flash"`
	RequestType string `json:"request_type,omitempty" jsonschema:"standard probe request type: chat, coding or long_doc (default chat)"`
	Before      *int64 `json:"before,omitempty" jsonschema:"return rows with id strictly less than this cursor"`
	Limit       *int   `json:"limit,omitempty" jsonschema:"page size (1-100)"`
}

// RouteContractInput targets one token contract's route choice or trail.
type RouteContractInput struct {
	ContractID string `json:"contract_id" jsonschema:"token contract id (ct_...)"`
}

// RouteHistoryInput selects one page (or every page) of a contract's trail.
type RouteHistoryInput struct {
	ContractID string `json:"contract_id" jsonschema:"token contract id (ct_...)"`
	Before     *int64 `json:"before,omitempty" jsonschema:"return rows with id strictly less than this cursor"`
	Limit      *int   `json:"limit,omitempty" jsonschema:"page size (1-100)"`
	All        bool   `json:"all,omitempty" jsonschema:"read every page and return one combined trail"`
}

// RouteSetInput saves a token contract's route choice. There are no lock
// fields: only the owner web page can lock or unlock a choice.
type RouteSetInput struct {
	ContractID      string `json:"contract_id" jsonschema:"token contract id (ct_...)"`
	Mode            string `json:"mode" jsonschema:"auto = always use the best provider; pinned = always use offer_id"`
	OfferID         string `json:"offer_id,omitempty" jsonschema:"provider offer id (of_...); required when mode is pinned and forbidden when mode is auto"`
	Fallback        string `json:"fallback,omitempty" jsonschema:"fallback when the pinned offer cannot accept a session: next_best (default) or stop"`
	RequestType     string `json:"request_type,omitempty" jsonschema:"board request type for auto mode: chat (default), coding or long_doc"`
	Note            string `json:"note,omitempty" jsonschema:"optional caller note stored on the route trail (max 300 characters)"`
	ExpectedVersion *int   `json:"expected_version,omitempty" jsonschema:"optimistic version; omitted = read the current choice version first"`
}

func readOnlyTool(name, title, description string) *sdk.Tool {
	return &sdk.Tool{
		Name: name, Title: title, Description: description,
		Annotations: &sdk.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
	}
}

const writeRetryNote = " Each call uses a fresh per-agent Idempotency-Key; after an ambiguous failure do not blind-retry: inspect state first (e.g. lease.list, endpoint.get, events.poll)."

func writeTool(name, title, description string) *sdk.Tool {
	return &sdk.Tool{Name: name, Title: title, Description: description + writeRetryNote}
}

func (s *Server) registerTools(srv *sdk.Server) {
	sdk.AddTool(srv, readOnlyTool("lease.search", "Search leases",
		"Search the public catalog for models, machine offerings, recipes and benchmarks matching optional region, model, node class and recipe filters. Read-only."),
		s.handleLeaseSearch)
	sdk.AddTool(srv, readOnlyTool("lease.quote", "Quote a lease",
		"Price a lease candidate with exact decimal list rate and prepay hold, memory fit check and cited benchmark. Read-only."),
		s.handleLeaseQuote)
	sdk.AddTool(srv, writeTool("lease.create", "Create and sign a lease",
		"Create a lease within policy caps and sign a returned draft with the stored agent key. Over-cap requests return a normal pending_confirmation result (QR/verification URI) for the phone; retry once with confirmation_id after approval. Never approves."),
		s.handleLeaseCreate)
	sdk.AddTool(srv, readOnlyTool("lease.get", "Get a lease", "Get one lease with its signed contract details."),
		s.handleLeaseGet)
	sdk.AddTool(srv, readOnlyTool("lease.list", "List leases", "List leases owned by the current agent."),
		s.handleLeaseList)
	sdk.AddTool(srv, writeTool("lease.renew", "Renew a lease",
		"Evaluate a lease renewal, or complete an approved renewal confirmation. Pending renewal confirmations return as a normal result."),
		s.handleLeaseRenew)
	sdk.AddTool(srv, writeTool("lease.cancel", "Cancel a lease",
		"Cancel an active lease and release unused prepay."),
		s.handleLeaseCancel)
	sdk.AddTool(srv, writeTool("deploy.trigger", "Trigger deployment",
		"Trigger provisioning/deployment for a signed lease. Poll deploy.status for progress."),
		s.handleDeployTrigger)
	sdk.AddTool(srv, readOnlyTool("deploy.status", "Deployment status",
		"Show deployment status and recorded deploy stages for a lease."),
		s.handleDeployStatus)
	sdk.AddTool(srv, readOnlyTool("endpoint.get", "Get endpoint",
		"Show the inference endpoint URL and key metadata (no secrets)."),
		s.handleEndpointGet)
	sdk.AddTool(srv, writeTool("endpoint.key_create", "Create endpoint key",
		"Create or rotate an endpoint API key. The plaintext api_key is returned once in this result; store it securely."),
		s.handleEndpointKeyCreate)
	sdk.AddTool(srv, writeTool("endpoint.key_revoke", "Revoke endpoint key",
		"Revoke an endpoint API key immediately."),
		s.handleEndpointKeyRevoke)
	sdk.AddTool(srv, readOnlyTool("wallet.get", "Get wallet", "Show wallet balance, held and available amounts."),
		s.handleWalletGet)
	sdk.AddTool(srv, readOnlyTool("wallet.topup_quote", "Quote a wallet top-up",
		"Read-only top-up quote: returns wallet balances, the requested typed amount, policy top-up terms and approval requirement. Never moves funds."),
		s.handleWalletTopupQuote)
	sdk.AddTool(srv, readOnlyTool("policy.get", "Get policy", "Show the current human-owned policy version."),
		s.handlePolicyGet)
	sdk.AddTool(srv, writeTool("policy.propose", "Propose a policy change",
		"Submit a policy proposal for human approval on the phone and return the pending proposal with verification URI. Never approves or changes the policy directly."),
		s.handlePolicyPropose)
	sdk.AddTool(srv, readOnlyTool("reports.summary", "Summary report",
		"Return the wallet-scoped summary report JSON (active leases, month-to-date cost, performance, SLA, anomalies, suggestions, source_refs)."),
		s.handleReportsSummary)
	sdk.AddTool(srv, readOnlyTool("reports.query", "Query a report",
		"Return one wallet-scoped report as JSON: summary, usage, cost, performance, sla or anomalies, with optional from/to window."),
		s.handleReportsQuery)
	sdk.AddTool(srv, readOnlyTool("events.poll", "Poll events",
		"Poll wallet events after a cursor (oldest first) with raw event payloads preserved."),
		s.handleEventsPoll)
	sdk.AddTool(srv, readOnlyTool("audit.export", "Export audit log",
		"Return a page of wallet-scoped audit entries as JSON with agent, action, params digest, result, ledger_seq and cursor."),
		s.handleAuditExport)
	sdk.AddTool(srv, readOnlyTool("market.board", "Read the provider performance board",
		"Return the ranked provider board for one model in the calling wallet's region, with ranks, provider labels, prices, states and server-built reasons. Read-only."),
		s.handleMarketBoard)
	sdk.AddTool(srv, readOnlyTool("market.changes", "Read the board change trail",
		"Return the newest-first board change trail for one model with reason text, params, untrusted marking and snapshot ids. Read-only."),
		s.handleMarketChanges)
	sdk.AddTool(srv, readOnlyTool("route.get", "Get a contract's saved route choice",
		"Return a token contract's saved route preference (auto or pinned, offer, fallback, request type, owner_locked, version). Read-only."),
		s.handleRouteGet)
	sdk.AddTool(srv, readOnlyTool("route.history", "Read a contract's route trail",
		"Return a token contract's append-only provider/choice trail newest first (full rows); set all=true to read every page. Read-only."),
		s.handleRouteHistory)
	sdk.AddTool(srv, writeTool("route.set", "Save a contract's route choice",
		"Save a token contract's route choice: pinned offer_id or automatic best (mode auto). Never locks or unlocks the choice; only the owner web page can lock it. Uses a fresh per-agent Idempotency-Key."),
		s.handleRouteSet)
}

func (s *Server) handleLeaseSearch(ctx context.Context, _ *sdk.CallToolRequest, in LeaseSearchInput) (*sdk.CallToolResult, any, error) {
	region := strings.TrimSpace(in.Region)
	model := strings.TrimSpace(in.Model)
	nodeClass := strings.TrimSpace(in.NodeClass)
	recipeID := strings.TrimSpace(in.RecipeID)

	modelsResp, err := s.client.CatalogModels(ctx)
	if err != nil {
		return s.fail(err)
	}
	machinesResp, err := s.client.CatalogMachines(ctx, region)
	if err != nil {
		return s.fail(err)
	}
	recipesResp, err := s.client.CatalogRecipes(ctx, region)
	if err != nil {
		return s.fail(err)
	}
	benchmarksResp, err := s.client.CatalogBenchmarks(ctx)
	if err != nil {
		return s.fail(err)
	}

	recipes := make([]api.Recipe, 0, len(recipesResp.Recipes))
	allowedRecipes := make(map[string]bool, len(recipesResp.Recipes))
	modelSet := make(map[string]bool, len(recipesResp.Recipes))
	for _, rec := range recipesResp.Recipes {
		if model != "" && rec.Model != model {
			continue
		}
		if recipeID != "" && rec.RecipeId != recipeID {
			continue
		}
		recipes = append(recipes, rec)
		allowedRecipes[rec.RecipeId] = true
		modelSet[rec.Model] = true
	}

	machines := make([]api.Machine, 0, len(machinesResp.Machines))
	offeredNodes := make(map[string]bool, len(machinesResp.Machines))
	for _, m := range machinesResp.Machines {
		if nodeClass != "" && m.NodeClass != nodeClass {
			continue
		}
		machines = append(machines, m)
		offeredNodes[m.NodeClass] = true
	}

	benchmarks := make([]api.Benchmark, 0, len(benchmarksResp.Benchmarks))
	for _, bm := range benchmarksResp.Benchmarks {
		if nodeClass != "" && bm.NodeClass != nodeClass {
			continue
		}
		if recipeID != "" && bm.RecipeId != recipeID {
			continue
		}
		if !allowedRecipes[bm.RecipeId] {
			continue
		}
		if len(machinesResp.Machines) > 0 && !offeredNodes[bm.NodeClass] {
			continue
		}
		benchmarks = append(benchmarks, bm)
	}

	models := make([]api.Model, 0, len(modelsResp.Models))
	for _, m := range modelsResp.Models {
		if model != "" && m.Model != model {
			continue
		}
		if recipeID != "" && !modelSet[m.Model] {
			continue
		}
		if region != "" && !modelSet[m.Model] {
			continue
		}
		models = append(models, m)
	}

	return s.okJSON(LeaseSearchResponse{
		SpecVersion: string(api.N11),
		Region:      region,
		Models:      models,
		Machines:    machines,
		Recipes:     recipes,
		Benchmarks:  benchmarks,
	})
}

func (s *Server) handleLeaseQuote(ctx context.Context, _ *sdk.CallToolRequest, in LeaseQuoteInput) (*sdk.CallToolResult, any, error) {
	region := strings.TrimSpace(in.Region)
	nodeClass := strings.TrimSpace(in.NodeClass)
	recipeID := strings.TrimSpace(in.RecipeID)
	if region == "" {
		return validationError("region is required")
	}
	if nodeClass == "" {
		return validationError("node_class is required")
	}
	if recipeID == "" {
		return validationError("recipe_id is required")
	}
	periodDays := in.PeriodDays
	if periodDays == 0 {
		periodDays = 1
	}
	if periodDays < 1 {
		return validationError("period_days must be at least 1")
	}
	if in.CtxIn != nil && *in.CtxIn < 1 {
		return validationError("ctx_in must be at least 1")
	}
	if in.CtxOut != nil && *in.CtxOut < 1 {
		return validationError("ctx_out must be at least 1")
	}
	quote, err := s.client.QuoteLease(ctx, api.QuoteLeaseRequest{
		Region: region, NodeClass: nodeClass, RecipeId: recipeID,
		PeriodDays: &periodDays, CtxIn: in.CtxIn, CtxOut: in.CtxOut, // day-based; short slots are REST-only (B3-05)
	})
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(quote)
}

func convertLeaseRenewal(in *LeaseRenewalInput) (*api.LeaseRenewalRequest, error) {
	if in == nil {
		return nil, nil
	}
	out := &api.LeaseRenewalRequest{
		Mode: in.Mode, RenewPeriodDays: in.RenewPeriodDays,
		MaxCostPerRenewal:              in.MaxCostPerRenewal,
		IfLastPeriodActualCostPerDayLe: in.IfLastPeriodActualCostPerDayLe,
		IfSlaRolling7dGe:               in.IfSlaRolling7dGe,
		NoticeHoursBeforeExpiry:        in.NoticeHoursBeforeExpiry,
	}
	if in.StopAfter != nil {
		v := strings.TrimSpace(*in.StopAfter)
		if v != "" {
			t, err := time.Parse("2006-01-02", v)
			if err != nil {
				return nil, errBadStopAfter
			}
			d := openapi_types.Date{Time: t}
			out.StopAfter = &d
		}
	}
	return out, nil
}

var errBadStopAfter = validationErr("stop_after must be YYYY-MM-DD")

type validationErr string

func (e validationErr) Error() string { return string(e) }

func (s *Server) handleLeaseCreate(ctx context.Context, _ *sdk.CallToolRequest, in LeaseCreateInput) (*sdk.CallToolResult, any, error) {
	nodeClass := strings.TrimSpace(in.NodeClass)
	recipeID := strings.TrimSpace(in.RecipeID)
	if nodeClass == "" {
		return validationError("node_class is required")
	}
	if recipeID == "" {
		return validationError("recipe_id is required")
	}
	periodDays := in.PeriodDays
	if periodDays == 0 {
		periodDays = 1
	}
	if periodDays < 1 {
		return validationError("period_days must be at least 1")
	}
	if in.CtxIn != nil && *in.CtxIn < 1 {
		return validationError("ctx_in must be at least 1")
	}
	if in.CtxOut != nil && *in.CtxOut < 1 {
		return validationError("ctx_out must be at least 1")
	}
	renewal, err := convertLeaseRenewal(in.Renewal)
	if err != nil {
		return validationError(err.Error())
	}
	region := strings.TrimSpace(in.Region)
	if region == "" {
		wallet, werr := s.client.GetWallet(ctx)
		if werr != nil {
			return s.fail(werr)
		}
		region = strings.TrimSpace(wallet.Region)
		if region == "" {
			return validationError("wallet region is unavailable; pass region")
		}
	}
	req := api.CreateLeaseRequest{
		Region: region, NodeClass: nodeClass, RecipeId: recipeID,
		PeriodDays: &periodDays, CtxIn: in.CtxIn, CtxOut: in.CtxOut, Renewal: renewal, // day-based; short slots are REST-only (B3-05)
	}
	if v := strings.TrimSpace(in.ConfirmationID); v != "" {
		req.ConfirmationId = &v
	}
	if v := strings.TrimSpace(in.HumanToken); v != "" {
		req.HumanToken = &v
	}
	created, pending, err := s.client.CreateLease(ctx, req)
	if err != nil {
		return s.fail(err)
	}
	if pending != nil {
		// DESIGN §5.3: pending_confirmation is a normal result so the agent relays it.
		return s.okJSON(pending)
	}
	if created.State == "draft" {
		signed, serr := s.client.SignLease(ctx, created.LeaseId, created.ContractHash)
		if serr != nil {
			return s.fail(serr)
		}
		created = signed
	}
	return s.okJSON(created)
}

func (s *Server) handleLeaseGet(ctx context.Context, _ *sdk.CallToolRequest, in LeaseIDInput) (*sdk.CallToolResult, any, error) {
	leaseID := strings.TrimSpace(in.LeaseID)
	if leaseID == "" {
		return validationError("lease_id is required")
	}
	res, err := s.client.GetLease(ctx, leaseID)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(res)
}

func (s *Server) handleLeaseList(ctx context.Context, _ *sdk.CallToolRequest, _ EmptyInput) (*sdk.CallToolResult, any, error) {
	res, err := s.client.ListLeases(ctx)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(res)
}

func (s *Server) handleLeaseRenew(ctx context.Context, _ *sdk.CallToolRequest, in LeaseRenewInput) (*sdk.CallToolResult, any, error) {
	leaseID := strings.TrimSpace(in.LeaseID)
	if leaseID == "" {
		return validationError("lease_id is required")
	}
	res, pending, err := s.client.RenewLease(ctx, leaseID, in.ConfirmationID, in.HumanToken)
	if err != nil {
		return s.fail(err)
	}
	if pending != nil {
		return s.okJSON(pending)
	}
	return s.okJSON(res)
}

func (s *Server) handleLeaseCancel(ctx context.Context, _ *sdk.CallToolRequest, in LeaseIDInput) (*sdk.CallToolResult, any, error) {
	leaseID := strings.TrimSpace(in.LeaseID)
	if leaseID == "" {
		return validationError("lease_id is required")
	}
	res, err := s.client.CancelLease(ctx, leaseID)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(res)
}

func (s *Server) handleDeployTrigger(ctx context.Context, _ *sdk.CallToolRequest, in LeaseIDInput) (*sdk.CallToolResult, any, error) {
	leaseID := strings.TrimSpace(in.LeaseID)
	if leaseID == "" {
		return validationError("lease_id is required")
	}
	res, err := s.client.TriggerDeploy(ctx, leaseID)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(res)
}

func (s *Server) handleDeployStatus(ctx context.Context, _ *sdk.CallToolRequest, in LeaseIDInput) (*sdk.CallToolResult, any, error) {
	leaseID := strings.TrimSpace(in.LeaseID)
	if leaseID == "" {
		return validationError("lease_id is required")
	}
	res, err := s.client.GetDeployStatus(ctx, leaseID)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(res)
}

func (s *Server) handleEndpointGet(ctx context.Context, _ *sdk.CallToolRequest, in LeaseIDInput) (*sdk.CallToolResult, any, error) {
	leaseID := strings.TrimSpace(in.LeaseID)
	if leaseID == "" {
		return validationError("lease_id is required")
	}
	res, err := s.client.GetEndpoint(ctx, leaseID)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(res)
}

func (s *Server) handleEndpointKeyCreate(ctx context.Context, _ *sdk.CallToolRequest, in EndpointKeyCreateInput) (*sdk.CallToolResult, any, error) {
	leaseID := strings.TrimSpace(in.LeaseID)
	if leaseID == "" {
		return validationError("lease_id is required")
	}
	req := api.CreateEndpointKeyRequest{}
	if in.OverlapSeconds != nil {
		if *in.OverlapSeconds < 0 || *in.OverlapSeconds > 86400 {
			return validationError("overlap_seconds must be between 0 and 86400")
		}
		v := *in.OverlapSeconds
		req.OverlapSeconds = &v
	}
	if in.ExpiresAt != nil {
		raw := strings.TrimSpace(*in.ExpiresAt)
		if raw != "" {
			t, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				return validationError("expires_at must be an RFC3339 timestamp")
			}
			req.ExpiresAt = &t
		}
	}
	if in.IPAllow != nil {
		ips := append([]string(nil), in.IPAllow...)
		req.IpAllow = &ips
	}
	res, err := s.client.CreateEndpointKey(ctx, leaseID, req)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(res)
}

func (s *Server) handleEndpointKeyRevoke(ctx context.Context, _ *sdk.CallToolRequest, in EndpointKeyRevokeInput) (*sdk.CallToolResult, any, error) {
	leaseID := strings.TrimSpace(in.LeaseID)
	keyID := strings.TrimSpace(in.KeyID)
	if leaseID == "" {
		return validationError("lease_id is required")
	}
	if keyID == "" {
		return validationError("key_id is required")
	}
	if err := s.client.RevokeEndpointKey(ctx, leaseID, keyID); err != nil {
		return s.fail(err)
	}
	return s.okJSON(RevokeEndpointKeyResponse{
		SpecVersion: string(api.N11), Status: "revoked", LeaseID: leaseID, KeyID: keyID,
	})
}

func (s *Server) handleWalletGet(ctx context.Context, _ *sdk.CallToolRequest, _ EmptyInput) (*sdk.CallToolResult, any, error) {
	w, err := s.client.GetWallet(ctx)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(w)
}

func (s *Server) handleWalletTopupQuote(ctx context.Context, _ *sdk.CallToolRequest, in WalletTopupQuoteInput) (*sdk.CallToolResult, any, error) {
	rawAmount := strings.TrimSpace(in.Amount)
	if rawAmount == "" {
		return validationError("amount is required")
	}
	// Validate syntax and positivity before touching the API.
	prelim, err := money.Parse(rawAmount, "USD")
	if err != nil || !prelim.IsPositive() {
		return validationError("amount must be a positive decimal amount")
	}
	wallet, err := s.client.GetWallet(ctx)
	if err != nil {
		return s.fail(err)
	}
	polResp, err := s.client.GetPolicy(ctx)
	if err != nil {
		return s.fail(err)
	}
	amt, err := money.Parse(rawAmount, wallet.Currency)
	if err != nil || !amt.IsPositive() {
		return validationError("amount must be a positive decimal amount in " + wallet.Currency)
	}
	resp := WalletTopupQuoteResponse{
		SpecVersion: string(api.N11), Status: "quote", Wallet: *wallet,
		Amount:                api.Money{Amount: amt.ValueString(), Currency: wallet.Currency},
		RequiresHumanApproval: true,
		Note: apierr.Note{
			Untrusted: false,
			Text:      "top-up quote only; no funds were moved and no payment was initiated. Top-ups require human approval.",
		},
	}
	if p := polResp.Policy.Topup; p != nil {
		pt := &TopupQuotePolicy{Enabled: p.Enabled}
		if strings.TrimSpace(p.IfBalanceBelow.Amount) != "" {
			v := p.IfBalanceBelow
			pt.IfBalanceBelow = &v
		}
		if strings.TrimSpace(p.MaxTopup.Amount) != "" {
			v := p.MaxTopup
			pt.MaxTopup = &v
			maxAmt, merr := money.Parse(v.Amount, v.Currency)
			if merr != nil {
				return s.fail(merr)
			}
			cmp, cerr := maxAmt.Cmp(amt)
			if cerr != nil {
				return s.fail(cerr)
			}
			within := cmp >= 0
			pt.WithinMaxTopup = &within
		}
		resp.PolicyTopup = pt
	}
	return s.okJSON(resp)
}

func (s *Server) handlePolicyGet(ctx context.Context, _ *sdk.CallToolRequest, _ EmptyInput) (*sdk.CallToolResult, any, error) {
	res, err := s.client.GetPolicy(ctx)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(res)
}

func convertPolicyPropose(in PolicyProposeInput) (api.PolicyProposalRequest, error) {
	req := api.PolicyProposalRequest{
		Caps: api.Caps{
			SpendPerLeaseMax:       in.Caps.SpendPerLeaseMax,
			SpendPerMonthMax:       in.Caps.SpendPerMonthMax,
			UsagePerLeasePerDayMax: in.Caps.UsagePerLeasePerDayMax,
			MaxConcurrentLeases:    in.Caps.MaxConcurrentLeases,
		},
		Renewal: api.PolicyRenewal{
			Mode:                           api.PolicyRenewalMode(strings.TrimSpace(in.Renewal.Mode)),
			RenewPeriodDays:                in.Renewal.RenewPeriodDays,
			MaxCostPerRenewal:              in.Renewal.MaxCostPerRenewal,
			IfLastPeriodActualCostPerDayLe: in.Renewal.IfLastPeriodActualCostPerDayLe,
			IfSlaRolling7dGe:               in.Renewal.IfSlaRolling7dGe,
		},
	}
	if in.Renewal.StopAfter != nil {
		raw := strings.TrimSpace(*in.Renewal.StopAfter)
		if raw != "" {
			t, err := time.Parse("2006-01-02", raw)
			if err != nil {
				return api.PolicyProposalRequest{}, errBadStopAfter
			}
			d := openapi_types.Date{Time: t}
			req.Renewal.StopAfter = &d
		}
	}
	if in.Topup != nil {
		req.Topup = &api.PolicyTopup{
			Enabled:        in.Topup.Enabled,
			IfBalanceBelow: in.Topup.IfBalanceBelow,
			MaxTopup:       in.Topup.MaxTopup,
		}
	}
	if len(in.ConfirmRequired) > 0 {
		items := make([]api.PolicyProposalRequestConfirmRequired, 0, len(in.ConfirmRequired))
		for _, item := range in.ConfirmRequired {
			items = append(items, api.PolicyProposalRequestConfirmRequired(strings.TrimSpace(item)))
		}
		req.ConfirmRequired = &items
	}
	if in.Notify != nil {
		req.Notify = &api.PolicyNotify{
			ChannelRef: in.Notify.ChannelRef,
			Events:     append([]string(nil), in.Notify.Events...),
		}
	}
	return req, nil
}

func (s *Server) handlePolicyPropose(ctx context.Context, _ *sdk.CallToolRequest, in PolicyProposeInput) (*sdk.CallToolResult, any, error) {
	req, err := convertPolicyPropose(in)
	if err != nil {
		return validationError(err.Error())
	}
	res, err := s.client.ProposePolicy(ctx, req)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(res)
}

func (s *Server) handleReportsSummary(ctx context.Context, _ *sdk.CallToolRequest, _ EmptyInput) (*sdk.CallToolResult, any, error) {
	body, err := s.client.GetReport(ctx, reports.TypeSummary, "", "", "json")
	if err != nil {
		return s.fail(err)
	}
	return s.okRaw(body)
}

func (s *Server) handleReportsQuery(ctx context.Context, _ *sdk.CallToolRequest, in ReportsQueryInput) (*sdk.CallToolResult, any, error) {
	rawType := strings.TrimSpace(in.ReportType)
	alias := strings.TrimSpace(in.Type)
	if alias != "" {
		if rawType != "" && !strings.EqualFold(rawType, alias) {
			return validationError("report_type and type disagree")
		}
		rawType = alias
	}
	if rawType == "" {
		return validationError("report_type is required (summary, usage, cost, performance, sla or anomalies)")
	}
	typ, err := reports.ParseType(rawType)
	if err != nil {
		return validationError("report_type must be one of summary, usage, cost, performance, sla, anomalies")
	}
	body, err := s.client.GetReport(ctx, typ, strings.TrimSpace(in.From), strings.TrimSpace(in.To), "json")
	if err != nil {
		return s.fail(err)
	}
	return s.okRaw(body)
}

func (s *Server) handleEventsPoll(ctx context.Context, _ *sdk.CallToolRequest, in EventsPollInput) (*sdk.CallToolResult, any, error) {
	if in.After != nil && *in.After < 0 {
		return validationError("after must be non-negative")
	}
	if in.Limit != nil && (*in.Limit < 1 || *in.Limit > 100) {
		return validationError("limit must be between 1 and 100")
	}
	page, err := s.client.ListEvents(ctx, in.After, in.Limit)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(page)
}

func (s *Server) handleAuditExport(ctx context.Context, _ *sdk.CallToolRequest, in AuditExportInput) (*sdk.CallToolResult, any, error) {
	if in.After != nil && *in.After < 0 {
		return validationError("after must be non-negative")
	}
	if in.Limit != nil && (*in.Limit < 1 || *in.Limit > 100) {
		return validationError("limit must be between 1 and 100")
	}
	page, err := s.client.ListAudit(ctx, strings.TrimSpace(in.Since), strings.TrimSpace(in.Agent), in.After, in.Limit)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(page)
}

func (s *Server) handleMarketBoard(ctx context.Context, _ *sdk.CallToolRequest, in MarketBoardInput) (*sdk.CallToolResult, any, error) {
	model := strings.TrimSpace(in.Model)
	if model == "" {
		return validationError("model is required")
	}
	requestType := strings.TrimSpace(in.RequestType)
	if !butler.ValidMarketRequestType(requestType) {
		return validationError("request_type must be chat, coding or long_doc")
	}
	sortBy := strings.TrimSpace(in.Sort)
	if !butler.ValidMarketSort(sortBy) {
		return validationError("sort must be answer_time, first_word, writing_speed, slow_case or price")
	}
	board, err := s.client.GetMarketBoard(ctx, model, requestType, sortBy, strings.TrimSpace(in.RecipeID))
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(board)
}

func (s *Server) handleMarketChanges(ctx context.Context, _ *sdk.CallToolRequest, in MarketChangesInput) (*sdk.CallToolResult, any, error) {
	model := strings.TrimSpace(in.Model)
	if model == "" {
		return validationError("model is required")
	}
	requestType := strings.TrimSpace(in.RequestType)
	if !butler.ValidMarketRequestType(requestType) {
		return validationError("request_type must be chat, coding or long_doc")
	}
	if in.Before != nil && *in.Before < 0 {
		return validationError("before must be non-negative")
	}
	if in.Limit != nil && (*in.Limit < 1 || *in.Limit > 100) {
		return validationError("limit must be between 1 and 100")
	}
	page, err := s.client.GetMarketChanges(ctx, model, requestType, in.Before, in.Limit)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(page)
}

func (s *Server) handleRouteGet(ctx context.Context, _ *sdk.CallToolRequest, in RouteContractInput) (*sdk.CallToolResult, any, error) {
	contractID := strings.TrimSpace(in.ContractID)
	if contractID == "" {
		return validationError("contract_id is required")
	}
	res, err := s.client.GetRoutePreference(ctx, contractID)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(res)
}

func (s *Server) handleRouteHistory(ctx context.Context, _ *sdk.CallToolRequest, in RouteHistoryInput) (*sdk.CallToolResult, any, error) {
	contractID := strings.TrimSpace(in.ContractID)
	if contractID == "" {
		return validationError("contract_id is required")
	}
	if in.Before != nil && *in.Before < 0 {
		return validationError("before must be non-negative")
	}
	if in.Limit != nil && (*in.Limit < 1 || *in.Limit > 100) {
		return validationError("limit must be between 1 and 100")
	}
	var (
		res *api.RouteChangesResponse
		err error
	)
	if in.All {
		res, err = s.client.ListAllRouteChanges(ctx, contractID)
	} else {
		res, err = s.client.ListRouteChanges(ctx, contractID, in.Before, in.Limit)
	}
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(res)
}

func (s *Server) handleRouteSet(ctx context.Context, _ *sdk.CallToolRequest, in RouteSetInput) (*sdk.CallToolResult, any, error) {
	contractID := strings.TrimSpace(in.ContractID)
	if contractID == "" {
		return validationError("contract_id is required")
	}
	mode := strings.TrimSpace(in.Mode)
	if mode != "auto" && mode != "pinned" {
		return validationError("mode must be auto or pinned")
	}
	offerID := strings.TrimSpace(in.OfferID)
	if offerID != "" && !strings.HasPrefix(offerID, "of_") {
		return validationError("offer_id must be a provider offer id (of_...)")
	}
	if mode == "pinned" && offerID == "" {
		return validationError("offer_id is required when mode is pinned")
	}
	if mode == "auto" && offerID != "" {
		return validationError("offer_id is not allowed when mode is auto")
	}
	fallback := strings.TrimSpace(in.Fallback)
	if fallback != "" && fallback != "next_best" && fallback != "stop" {
		return validationError("fallback must be next_best or stop")
	}
	requestType := strings.TrimSpace(in.RequestType)
	if requestType != "" && requestType != "chat" && requestType != "coding" && requestType != "long_doc" {
		return validationError("request_type must be chat, coding or long_doc")
	}
	note := strings.TrimSpace(in.Note)
	if utf8.RuneCountInString(note) > 300 {
		return validationError("note must be at most 300 characters")
	}
	expected := 0
	if in.ExpectedVersion != nil {
		if *in.ExpectedVersion < 0 {
			return validationError("expected_version must be non-negative")
		}
		expected = *in.ExpectedVersion
	} else {
		cur, err := s.client.GetRoutePreference(ctx, contractID)
		if err != nil {
			return s.fail(err)
		}
		expected = cur.Version
	}
	req := api.RoutePreferenceUpdateRequest{
		Mode:            api.RoutePreferenceUpdateRequestMode(mode),
		ExpectedVersion: expected,
	}
	if offerID != "" {
		o := offerID
		req.OfferId = &o
	}
	if fallback != "" {
		f := api.RoutePreferenceUpdateRequestFallback(fallback)
		req.Fallback = &f
	}
	if requestType != "" {
		rt := api.RoutePreferenceUpdateRequestRequestType(requestType)
		req.RequestType = &rt
	}
	if note != "" {
		n := note
		req.Note = &n
	}
	res, err := s.client.PutRoutePreference(ctx, contractID, req)
	if err != nil {
		return s.fail(err)
	}
	return s.okJSON(res)
}
