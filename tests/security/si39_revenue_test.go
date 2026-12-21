package security

// SI-39 (IMPLEMENTATION.md §7): owner revenue attribution is exact, additive
// and money-safe (B3-08, IMPLEMENTATION §6.16, DESIGN §0.3 decision C).
//
// Invariant set:
//   (a) the split is ONE exact rational division (owner share rounded
//       half-away-from-zero to the minor unit) and the platform keeps the
//       RESIDUAL — the two always sum exactly to the charged amount; no
//       binary float anywhere;
//   (b) ledger owner_id is additive-nullable (narg) and is NOT part of the
//       entry hash — pre-B3 chains verify unchanged;
//   (c) every billable money path on an owned node attributes in the SAME
//       transaction as the charge (rental, lease usage, flow usage, plan
//       overflow, SLA credit); prepaid plan money (plan_purchase, plan
//       expiry refund, plan guarantee credit) is never attributed or
//       reversed;
//   (d) the lessor_accounts balance has NO zero floor: a reversal may
//       drive it negative (tracked owner liability), and the upsert runs in
//       the same transaction, after the ledger append;
//   (e) the payout stub moves NO money: one 'pending' row + one event + one
//       audit row in one transaction; nothing in the repository transitions
//       a payout out of 'pending' (no automatic payout) and there is no API
//       payout route in B3-08;
//   (f) reports: ?group_by is pinned to the usage and cost operations only
//       (enum [lessor]); the lessor display name always carries
//       untrusted: true (hard rule 7);
//   (g) the owner share is server-owned: read once from
//       OWNER_REVENUE_SHARE_BPS at each process entry point (default
//       7000 = 70 %), validated 0..10000, and passed explicitly down.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/ql/compute-lease/api"
)

func si39Read(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// SI-39 (a): the split is exact. The owner share is ONE rational division
// (roundRatDivision, the shared SI-1 half-away-from-zero helper) and the
// platform amount is the residual (charged − owner) — never a second
// independent rounding — so owner + platform == charged exactly.
func TestSec_SI39_SplitSingleRoundExactResidual(t *testing.T) {
	src := si39Read(t, "internal/billing/revenue.go")
	body := si35FuncBody(src, "func SplitOwnerRevenue(")
	if body == "" {
		t.Fatal("internal/billing/revenue.go: SplitOwnerRevenue missing")
	}
	// Exactly ONE division in the whole split (the owner share).
	if n := strings.Count(body, "roundRatDivision("); n != 1 {
		t.Errorf("SplitOwnerRevenue must call roundRatDivision exactly once (found %d); a second division would break the exact residual", n)
	}
	// The platform keeps the residual.
	if !strings.Contains(body, "platform, err = amount.Sub(owner)") {
		t.Error("SplitOwnerRevenue must compute platform = amount − owner (the residual, exact by construction)")
	}
	// SI-1: no binary floating point in the money math.
	if strings.Contains(body, "float64") || strings.Contains(body, "float32") {
		t.Error("SplitOwnerRevenue must not use binary floats (SI-1)")
	}
	// A zero share or a zero amount moves no owner revenue (the platform
	// keeps everything) — no entry, no error.
	if !strings.Contains(body, "shareBPS == 0 || amount.IsZero()") {
		t.Error("SplitOwnerRevenue must short-circuit a zero share or zero amount to (0, amount)")
	}
}

// SI-39 (b): the ledger owner_id column is additive-nullable (narg — every
// existing insert passes NULL and keeps verifying its hash) and it is NOT
// part of the entry hash (the §6.7 chain formula is unchanged).
func TestSec_SI39_LedgerOwnerIDAdditiveNotHashed(t *testing.T) {
	ledgerSQL := si39Read(t, "db/queries/ledger.sql")
	insert := sqlcQueryBlock(ledgerSQL, "InsertLedgerEntry")
	if insert == "" {
		t.Fatal("db/queries/ledger.sql: InsertLedgerEntry missing")
	}
	if !strings.Contains(insert, "sqlc.narg(owner_id)") {
		t.Error("InsertLedgerEntry must insert owner_id via sqlc.narg(owner_id) (additive-nullable: every non-owner entry stores NULL)")
	}

	// The hash payload is EXACTLY {body, created_at, kind, ref_id}.
	appendSrc := si39Read(t, "internal/db/ledger_append.go")
	hashBody := si35FuncBody(appendSrc, "func ComputeLedgerHash(")
	if hashBody == "" {
		t.Fatal("internal/db/ledger_append.go: ComputeLedgerHash missing")
	}
	for _, field := range []string{`json:"body"`, `json:"created_at"`, `json:"kind"`, `json:"ref_id"`} {
		if !strings.Contains(hashBody, field) {
			t.Errorf("ComputeLedgerHash payload missing %q (the §6.7 formula)", field)
		}
	}
	if strings.Contains(hashBody, "OwnerID") || strings.Contains(hashBody, "owner_id") {
		t.Error("ComputeLedgerHash must not include owner_id in the hash payload (pre-B3 chains must keep verifying)")
	}

	// Empty owner_id stores NULL (an FK to users makes '' fail closed), and
	// the ledger package passes the field straight through.
	if !strings.Contains(appendSrc, "var ownerID pgtype.Text") ||
		!strings.Contains(appendSrc, "strings.TrimSpace(in.OwnerID) != \"\"") {
		t.Error("AppendLedgerEntry must store an empty owner_id as NULL (pgtype.Text)")
	}
	ledgerPkg := si39Read(t, "internal/ledger/ledger.go")
	if !strings.Contains(ledgerPkg, "OwnerID:   in.OwnerID") {
		t.Error("ledger.Append must pass AppendInput.OwnerID through to the db layer")
	}
}

// SI-39 (c): every billable money path on an owned node attributes in the
// SAME transaction as the renter-side charge, and only the CHARGED amount
// accrues (absorbed/unbilled amounts were never money). Prepaid plan money
// (plan purchase, plan expiry refund, plan guarantee credit) is never
// attributed or reversed: no accrual exists for it (DECISIONS B3-08).
func TestSec_SI39_AttributionHooksSameTransaction(t *testing.T) {
	readBody := func(rel, signature string) string {
		t.Helper()
		src := si39Read(t, rel)
		body := si35FuncBody(src, signature)
		if body == "" {
			t.Fatalf("%s: %s missing", rel, signature)
		}
		return body
	}

	// (1) Rental: settleLeaseInTx attributes the charged rental hours on
	// the lease's node, guarded by the node being assigned.
	rental := readBody("internal/billing/service.go", "func settleLeaseInTx(")
	if !strings.Contains(rental, "AppendOwnerRevenue(") {
		t.Error("settleLeaseInTx must call AppendOwnerRevenue in the same transaction as the rental charge")
	}
	if !strings.Contains(rental, `SourceKind: "rental_hour"`) {
		t.Error("settleLeaseInTx must attribute with SourceKind \"rental_hour\"")
	}
	if !strings.Contains(rental, "leaseRow.NodeID.Valid") {
		t.Error("settleLeaseInTx must skip attribution for an unassigned lease node (no owner, no error)")
	}

	// (2) Lease usage and (3) flow usage: the batch's node owns the charged
	// usage, same transaction.
	leaseUsage := readBody("internal/billing/usage_service.go", "func (s *Service) ingestUsageBatch(")
	if !strings.Contains(leaseUsage, "AppendOwnerRevenue(") || !strings.Contains(leaseUsage, `SourceKind: "usage"`) {
		t.Error("ingestUsageBatch must attribute the charged lease usage to the batch's node in the same transaction")
	}
	flowUsage := readBody("internal/billing/usage_service.go", "func (s *Service) ingestFlowUsageBatch(")
	if !strings.Contains(flowUsage, "AppendOwnerRevenue(") || !strings.Contains(flowUsage, `SourceKind: "usage"`) {
		t.Error("ingestFlowUsageBatch must attribute the charged flow usage to the batch's node in the same transaction")
	}

	// (4) Plan OVERFLOW usage only: the quota portion is prepaid plan price
	// and is never attributed.
	planOverflow := readBody("internal/billing/plan_usage.go", "func (s *Service) ingestPlanUsageBatch(")
	if !strings.Contains(planOverflow, "AppendOwnerRevenue(") {
		t.Error("ingestPlanUsageBatch must attribute the charged plan overflow to the batch's node in the same transaction")
	}
	if !strings.Contains(planOverflow, "Amount:     charged") {
		t.Error("ingestPlanUsageBatch must attribute the CHARGED (overflow) amount only — the prepaid quota portion is never attributed")
	}

	// (5) SLA credit: the credit REVERSES the owner accrual on the lease's
	// node, same transaction, same rounding, ref = the credit charge.
	slaSrc := si39Read(t, "internal/sla/service.go")
	settlePeriod := si35FuncBody(slaSrc, "func (s *Service) settlePeriod(")
	if settlePeriod == "" {
		t.Fatal("internal/sla/service.go: settlePeriod missing")
	}
	if !strings.Contains(settlePeriod, "billing.AppendOwnerRevenue(") {
		t.Error("settlePeriod must reverse the owner accrual for the SLA credit in the same transaction")
	}
	if !strings.Contains(settlePeriod, "billing.LedgerOwnerRevenueReversal") || !strings.Contains(settlePeriod, `SourceKind: "sla_credit"`) {
		t.Error("settlePeriod must write an owner.revenue_reversal entry (SourceKind \"sla_credit\")")
	}
	if !strings.Contains(settlePeriod, "leaseRow.NodeID.Valid") {
		t.Error("settlePeriod must skip the reversal for an unassigned lease node")
	}

	// Prepaid plan money is never attributed or reversed.
	for _, rel := range []string{
		"internal/tokenflow/plans.go",        // plan_purchase charge
		"internal/billing/plan_expiry.go",    // plan expiry pro-rata refund
		"internal/billing/plan_guarantee.go", // plan guarantee credit
	} {
		src := si39Read(t, rel)
		if strings.Contains(src, "AppendOwnerRevenue") || strings.Contains(src, "SplitOwnerRevenue") {
			t.Errorf("%s must never attribute or reverse owner revenue (prepaid plan money has no node accrual — DECISIONS B3-08)", rel)
		}
	}
}

// SI-39 (d): the owner account is a balance-sheet line with NO zero floor.
// The upsert is a plain balance += delta inside the charge transaction,
// after the ledger append (lock order: row locks -> ledger -> account).
func TestSec_SI39_LessorAccountNoZeroFloorSameTx(t *testing.T) {
	lessorSQL := si39Read(t, "db/queries/lessor.sql")
	upsert := sqlcQueryBlock(lessorSQL, "UpsertLessorAccountBalance")
	if upsert == "" {
		t.Fatal("db/queries/lessor.sql: UpsertLessorAccountBalance missing")
	}
	if !strings.Contains(upsert, "SET balance = lessor_accounts.balance + EXCLUDED.balance") {
		t.Error("UpsertLessorAccountBalance must be a plain balance += delta (a reversal may drive the balance negative)")
	}
	if strings.Contains(upsert, "GREATEST") || strings.Contains(upsert, "MAX(") {
		t.Error("UpsertLessorAccountBalance must have NO zero floor (no GREATEST/MAX clamp)")
	}
	// The 0024 table itself carries no non-negative CHECK on the balance.
	mig := si39Read(t, "db/migrations/0024_lessors.sql")
	acct := strings.Index(mig, "CREATE TABLE lessor_accounts")
	if acct < 0 {
		t.Fatal("0024_lessors.sql: lessor_accounts table missing")
	}
	end := strings.Index(mig[acct:], ");")
	if end < 0 {
		t.Fatal("0024_lessors.sql: lessor_accounts table unterminated")
	}
	acctBlock := mig[acct : acct+end]
	if strings.Contains(acctBlock, "CHECK (balance") {
		t.Error("lessor_accounts must have no CHECK on balance (a negative balance is a tracked owner liability)")
	}

	// The account update runs inside AppendOwnerRevenue, AFTER the ledger
	// append (the per-region advisory lock is already held; the account row
	// lock is the last one taken on the money path).
	revSrc := si39Read(t, "internal/billing/revenue.go")
	body := si35FuncBody(revSrc, "func AppendOwnerRevenue(")
	if body == "" {
		t.Fatal("internal/billing/revenue.go: AppendOwnerRevenue missing")
	}
	idxLedger := strings.Index(body, "ledger.Append(")
	idxAccount := strings.Index(body, "q.UpsertLessorAccountBalance(")
	if idxLedger < 0 || idxAccount < 0 {
		t.Fatal("AppendOwnerRevenue must append the ledger entry and upsert the lessor account in the same transaction")
	}
	if idxAccount <= idxLedger {
		t.Error("AppendOwnerRevenue must update lessor_accounts AFTER the ledger append (lock order: row locks -> ledger -> account)")
	}
	// The reversal is the same rounding applied to the reversed amount,
	// negated as the account delta.
	if !strings.Contains(body, "ownerAmount.Neg()") {
		t.Error("AppendOwnerRevenue must negate the (rounded) owner share for a reversal")
	}
	// Platform nodes accrue nothing: no entry, no account row, no error.
	if !strings.Contains(body, "ownerID == \"\"") {
		t.Error("AppendOwnerRevenue must no-op (ok=false) for a platform node (owner_id NULL)")
	}
}

// SI-39 (e): the payout stub moves no money. It writes one 'pending' row,
// one payout.requested event and one audit row in one transaction, and
// never touches the lessor account, the ledger or any wallet. Nothing in
// the repository transitions a payout out of 'pending' (no automatic
// payout) and there is no API payout route in B3-08 (B3-09 wires the
// owner-console route).
func TestSec_SI39_PayoutStubMovesNoMoney(t *testing.T) {
	stubSrc := si39Read(t, "internal/db/payout_stub.go")
	body := si35FuncBody(stubSrc, "func (s *PayoutStub) RequestPayout(")
	if body == "" {
		t.Fatal("internal/db/payout_stub.go: PayoutStub.RequestPayout missing")
	}
	for _, want := range []string{
		"q.InsertPayout(",
		`Type:      "payout.requested"`,
		"q.InsertAuditLog(",
		"tx.Commit(ctx)",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("PayoutStub.RequestPayout must contain %q (one row, one event, one audit row, one commit)", want)
		}
	}
	for _, forbidden := range []string{
		"UpsertLessorAccountBalance", // never debits the owner balance
		"AppendLedgerEntry",          // no ledger entry
		"ledger.Append",
		"UpdateWallet", // no wallet movement
		"SpendFrom",
	} {
		if strings.Contains(body, forbidden) {
			t.Errorf("PayoutStub.RequestPayout must not call %q (the stub moves no money — §6.16)", forbidden)
		}
	}

	// The INSERT hardcodes 'pending'; there is no other payouts statement in
	// the repository (no status transition exists — nothing pays out).
	lessorSQL := si39Read(t, "db/queries/lessor.sql")
	insert := sqlcQueryBlock(lessorSQL, "InsertPayout")
	if insert == "" {
		t.Fatal("db/queries/lessor.sql: InsertPayout missing")
	}
	if !strings.Contains(insert, "'pending'") {
		t.Error("InsertPayout must hardcode status 'pending' (server-owned)")
	}
	queriesDir := filepath.Join("..", "..", "db", "queries")
	entries, err := os.ReadDir(queriesDir)
	if err != nil {
		t.Fatalf("read db/queries: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(queriesDir, e.Name()))
		if err != nil {
			t.Fatalf("read db/queries/%s: %v", e.Name(), err)
		}
		text := string(src)
		if strings.Contains(text, "UPDATE payouts") || strings.Contains(text, "payouts SET") {
			t.Fatalf("db/queries/%s must not update payouts rows (no automatic payout; a real rail is a launch-gate task)", e.Name())
		}
	}

	// No payout worker job in the worker (only the stub is wired in).
	worker := si39Read(t, "cmd/worker/main.go")
	if !strings.Contains(worker, "db.NewPayoutStub(store)") {
		t.Error("cmd/worker/main.go must wire the payout stub (PayoutRail: db.NewPayoutStub(store))")
	}
	for _, forbidden := range []string{"PayoutTicker", "runPayout", "ListDuePayouts"} {
		if strings.Contains(worker, forbidden) {
			t.Errorf("cmd/worker/main.go must not run a payout job (no automatic payout): found %q", forbidden)
		}
	}

	// No API payout route in B3-08 (the spec never mentions payouts).
	openapi := si39Read(t, "api/openapi.yaml")
	if strings.Contains(strings.ToLower(openapi), "payout") {
		t.Error("api/openapi.yaml must not expose a payout route in B3-08 (no API money route — §6.16)")
	}
}

// SI-39 (f): the report grouping parameter is pinned to the usage and cost
// operations (enum [lessor]); no other report takes it, and the generated
// constants are exactly "lessor". The lessor display name in report output
// always carries untrusted: true (hard rule 7: agent-supplied text).
func TestSec_SI39_ReportGroupByPinned(t *testing.T) {
	swagger, err := api.GetSpec()
	if err != nil {
		t.Fatalf("api.GetSpec: %v", err)
	}
	comp, ok := swagger.Components.Parameters["GroupByQuery"]
	if !ok || comp.Value == nil {
		t.Fatal("OpenAPI missing components/parameters/GroupByQuery")
	}
	if comp.Value.Name != "group_by" || comp.Value.In != openapi3.ParameterInQuery {
		t.Fatal("GroupByQuery must be the query parameter group_by")
	}
	schema := comp.Value.Schema
	if schema == nil || schema.Value == nil || len(schema.Value.Enum) != 1 || schema.Value.Enum[0] != "lessor" {
		t.Fatal("GroupByQuery must be the enum [lessor] (any other value is a 400, never silently ignored)")
	}

	hasGroupBy := func(op *openapi3.Operation) bool {
		if op == nil {
			return false
		}
		for _, p := range op.Parameters {
			if p == nil {
				continue
			}
			if p.Ref == "#/components/parameters/GroupByQuery" {
				return true
			}
			if p.Value != nil && p.Value.Name == "group_by" {
				return true
			}
		}
		return false
	}
	// reportOp returns the report operation: every report is GET except
	// /v1/reports/ask, which is POST.
	reportOp := func(path string) *openapi3.Operation {
		t.Helper()
		item := swagger.Paths.Find(path)
		if item == nil {
			t.Fatalf("OpenAPI missing %s", path)
		}
		var op *openapi3.Operation
		if path == "/v1/reports/ask" {
			op = item.Post
		} else {
			op = item.Get
		}
		if op == nil {
			t.Fatalf("OpenAPI %s has no report operation", path)
		}
		return op
	}
	for _, path := range []string{"/v1/reports/usage", "/v1/reports/cost"} {
		if !hasGroupBy(reportOp(path)) {
			t.Errorf("%s must declare the group_by parameter", path)
		}
	}
	for _, path := range []string{"/v1/reports/ask", "/v1/reports/summary", "/v1/reports/performance", "/v1/reports/sla", "/v1/reports/anomalies"} {
		if hasGroupBy(reportOp(path)) {
			t.Errorf("%s must not declare group_by (usage and cost only)", path)
		}
	}

	if api.GetReportUsageParamsGroupByLessor != "lessor" {
		t.Errorf("generated GetReportUsageParamsGroupByLessor = %q, want \"lessor\"", api.GetReportUsageParamsGroupByLessor)
	}
	if api.GetReportCostParamsGroupByLessor != "lessor" {
		t.Errorf("generated GetReportCostParamsGroupByLessor = %q, want \"lessor\"", api.GetReportCostParamsGroupByLessor)
	}

	// The display name is always marked untrusted in report output.
	builders := si39Read(t, "internal/reports/builders.go")
	note := si35FuncBody(builders, "func lessorDisplayNameNote(")
	if note == "" {
		t.Fatal("internal/reports/builders.go: lessorDisplayNameNote missing")
	}
	if !strings.Contains(note, `map[string]any{"text": name, "untrusted": true}`) {
		t.Error("lessorDisplayNameNote must render the display name with untrusted: true (hard rule 7)")
	}

	// The service rejects unknown values and unsupported combinations.
	svc := si39Read(t, "internal/reports/service.go")
	gen := si35FuncBody(svc, "func (s *Service) Generate(")
	if gen == "" {
		t.Fatal("internal/reports/service.go: Generate missing")
	}
	if !strings.Contains(gen, `group_by=%s is supported by the usage and cost reports only`) {
		t.Error("Generate must 400 group_by on a non-usage/cost report type")
	}
	if !strings.Contains(gen, `unknown group_by %q`) {
		t.Error("Generate must 400 an unknown group_by value (never silently ignored)")
	}
}

// SI-39 (g): the owner share is server-owned. Each process entry point
// reads OWNER_REVENUE_SHARE_BPS (default 7000 = 70 %, the DESIGN §0.3
// decision), validates it into 0..10000, and passes it explicitly down to
// the billing/lease/SLA configs — zero is a legal 0 % and is never
// re-defaulted.
func TestSec_SI39_ShareConfigServerOwned(t *testing.T) {
	revSrc := si39Read(t, "internal/billing/revenue.go")
	if !strings.Contains(revSrc, "DefaultOwnerRevenueShareBPS = 7000") {
		t.Error("internal/billing/revenue.go must define DefaultOwnerRevenueShareBPS = 7000 (70 %, DESIGN §0.3)")
	}
	for _, rel := range []string{"cmd/api/main.go", "cmd/worker/main.go"} {
		src := si39Read(t, rel)
		if !strings.Contains(src, `os.Getenv("OWNER_REVENUE_SHARE_BPS")`) {
			t.Errorf("%s must read OWNER_REVENUE_SHARE_BPS", rel)
		}
		if !strings.Contains(src, "billing.DefaultOwnerRevenueShareBPS") {
			t.Errorf("%s must default the share to billing.DefaultOwnerRevenueShareBPS (7000)", rel)
		}
		if !strings.Contains(src, "0..10000") {
			t.Errorf("%s must validate the share into 0..10000", rel)
		}
	}
	// The worker passes the share into every money-path config.
	worker := si39Read(t, "cmd/worker/main.go")
	if n := strings.Count(worker, "OwnerRevenueShareBPS:"); n < 3 {
		t.Errorf("cmd/worker/main.go must set OwnerRevenueShareBPS on the billing, lease and SLA configs (found %d settings)", n)
	}
	// The share validator bounds 0..10000 (both endpoints legal).
	if !strings.Contains(revSrc, "shareBPS < 0 || shareBPS > 10000") {
		t.Error("ValidateOwnerRevenueShareBPS must bound the share to 0..10000 inclusive")
	}
}
