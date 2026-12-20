package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SI-31 (v1.2 B1-08): flow contract usage billing. Pool (contract) usage
// batches are charged against the wallet with no hold, bounded by the
// agent's monthly spend cap shared with lease charges, after full re-
// verification of the stored signed contract (JCS body hash + lessee and
// lessor signatures, owner/region/currency checks). The invariants are
// pinned at the SQL and source level so a regression must touch the pinned
// text to pass: the cap-union query, the no-hold wallet-lock charge path,
// the both-signatures verification, the append-only ledger write, the
// exactly-one-owner charge insert, the wallet-scoped report reads, and the
// worker's platform signer wiring.

func readQuery(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", name))
	if err != nil {
		t.Fatalf("read db/queries/%s: %v", name, err)
	}
	return strings.Join(strings.Fields(string(raw)), " ")
}

func readSource(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(raw)
}

// funcBody returns the text of one top-level function/method body: from its
// signature to the next top-level declaration.
func funcBody(t *testing.T, src, signature string) string {
	t.Helper()
	start := strings.Index(src, signature)
	if start < 0 {
		t.Fatalf("signature %q not found", signature)
	}
	next := strings.Index(src[start+len(signature):], "\nfunc ")
	if next < 0 {
		t.Fatalf("no following declaration after %q", signature)
	}
	return src[start : start+len(signature)+next]
}

// querySQL returns the normalized SQL statement (comments stripped) of the
// named query in a sqlc query file.
func querySQL(t *testing.T, src, name string) string {
	t.Helper()
	marker := "name: " + name
	start := strings.Index(src, marker)
	if start < 0 {
		t.Fatalf("query %s not found", name)
	}
	rest := src[start:]
	// Skip the header + comment lines to the first SQL statement keyword.
	cut := -1
	for _, kw := range []string{"SELECT ", "INSERT ", "UPDATE ", "DELETE "} {
		if i := strings.Index(rest, kw); i >= 0 && (cut < 0 || i < cut) {
			cut = i
		}
	}
	if cut < 0 {
		t.Fatalf("no SQL statement in query %s", name)
	}
	rest = rest[cut:]
	if i := strings.Index(rest, "name: "); i > 0 {
		rest = rest[:i] // stop at the next query
	}
	return rest
}

// SI-31(1): the monthly spend cap sums lease charges AND flow contract
// charges, filtered per branch by agent + region + currency, counting
// consumption kinds only (rental_hour + usage). Credits and refunds must
// never consume cap headroom (audit M2), and no charge can appear in both
// branches (0022 exactly-one-owner CHECK: lease_id XOR contract_id).
func TestSec_SI31_FlowCapUnionSQL(t *testing.T) {
	q := querySQL(t, readQuery(t, "caps.sql"), "GetCapsMonthlyCharges")
	if !strings.Contains(q, "FROM charges c JOIN leases l ON l.id = c.lease_id") {
		t.Error("GetCapsMonthlyCharges lost the lease-owned charge branch")
	}
	if !strings.Contains(q, "FROM charges c JOIN contracts ct ON ct.id = c.contract_id") {
		t.Error("GetCapsMonthlyCharges is missing the flow contract-owned charge branch")
	}
	for fragment, want := range map[string]int{
		"kind IN ('rental_hour', 'usage', 'plan_purchase')": 2, // one per branch; plan purchases count in the same cap (B2-04)
		"region_id = $2":  2, // region isolation (hard rule 10) per branch
		"c.currency = $3": 2, // currency filter per branch (hard rule 1)
	} {
		if got := strings.Count(q, fragment); got != want {
			t.Errorf("GetCapsMonthlyCharges %q count = %d, want %d", fragment, got, want)
		}
	}
	for _, kind := range []string{"credit", "refund"} {
		if strings.Contains(q, kind) {
			t.Errorf("GetCapsMonthlyCharges must not count %s charges (audit M2)", kind)
		}
	}
}

// SI-31(2): the flow ingest branch takes the wallet row lock before the
// contract and agent locks (same wallet-first prefix as the lease paths),
// opens no hold, charges min(priced, monthlyRemaining, walletAvailable)
// directly from the locked wallet balance, and marks the batch ingested
// inside the same transaction.
func TestSec_SI31_FlowIngestLockOrderAndNoHold(t *testing.T) {
	src := readSource(t, "internal/billing/usage_service.go")
	body := funcBody(t, src, "func (s *Service) ingestFlowUsageBatch(")

	walletLock := strings.Index(body, "GetWalletByIDForUpdate")
	contractLock := strings.Index(body, "GetTokenContractForUpdate")
	agentLock := strings.Index(body, "GetLeaseAgentContextForUpdate")
	if walletLock < 0 || contractLock < 0 || agentLock < 0 ||
		walletLock > contractLock || contractLock > agentLock {
		t.Fatalf("flow ingest lock order wrong: wallet=%d contract=%d agent=%d (want wallet < contract < agent)",
			walletLock, contractLock, agentLock)
	}
	for _, fragment := range []string{
		"flowChargeSplit(priced, monthlyRemaining, walletAvailable)",
		"ChargeWalletBalance(",
		"MarkUsageBatchIngested(",
		"GetTokenSessionByContractAndID(",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("ingestFlowUsageBatch missing %q", fragment)
		}
	}
	// No hold on the flow path: exposure is bounded by cap + balance.
	for _, fragment := range []string{"Reserve(", "InsertHold"} {
		if strings.Contains(body, fragment) {
			t.Errorf("ingestFlowUsageBatch must not open a hold (found %q)", fragment)
		}
	}
}

// SI-31(3): the stored flow contract is re-verified before any money moves:
// JCS body hash in constant time, then both signatures (lessee against the
// agent's stored public key, lessor against the platform key) with a
// fail-closed error when the platform signer is not configured.
func TestSec_SI31_FlowContractVerification(t *testing.T) {
	src := readSource(t, "internal/billing/usage_service.go")
	body := funcBody(t, src, "func (s *Service) verifyStoredFlowContract(")
	for _, fragment := range []string{
		"constantTimeEqual(recomputedHash[:], contractRow.BodyHash)",
		"tokencontract.VerifyLessee(",
		"tokencontract.VerifyLessor(",
		"ErrNoPlatformSigner",
	} {
		if !strings.Contains(body, fragment) {
			t.Errorf("verifyStoredFlowContract missing %q", fragment)
		}
	}
	// Fail closed: the nil-signer check must come before the lessor
	// verification, and an unsigned row (missing sigs/ledger anchor) must
	// be rejected before any verification.
	nilCheck := strings.Index(body, "s.signer == nil")
	lessorVerify := strings.Index(body, "tokencontract.VerifyLessor(")
	if nilCheck < 0 || lessorVerify < 0 || nilCheck > lessorVerify {
		t.Fatalf("nil platform signer must fail closed before VerifyLessor (nil=%d lessor=%d)", nilCheck, lessorVerify)
	}
	unsignedCheck := strings.Index(body, "contract is not signed")
	if unsignedCheck < 0 || unsignedCheck > nilCheck {
		t.Fatal("unsigned-contract rejection must precede signature verification")
	}
}

// SI-31(4): the flow charge is a ledger append (billing.usage, ref
// contract) and an exactly-one-owner charge row; the billing package never
// updates or deletes ledger entries (hard rule 5).
func TestSec_SI31_FlowLedgerAppendOnly(t *testing.T) {
	src := readSource(t, "internal/billing/usage_service.go")
	body := funcBody(t, src, "func (s *Service) ingestFlowUsageBatch(")
	if !strings.Contains(body, "ledger.Append(ctx, tx,") {
		t.Error("flow ingest must write the ledger via ledger.Append")
	}
	if !strings.Contains(body, `Kind: "billing.usage"`) || !strings.Contains(body, "RefID: contractRow.ID") {
		t.Error("flow ledger entry must be kind billing.usage ref'd to the contract")
	}
	if !strings.Contains(body, "ContractID: billingNullableText(contractRow.ID), Kind: \"usage\"") {
		t.Error("flow charge row must carry contract_id with kind usage")
	}
	for _, file := range []string{"billing.go", "usage_service.go", "service.go", "usage.go"} {
		s := readSource(t, filepath.Join("internal", "billing", file))
		for _, stmt := range []string{"UPDATE ledger_entries", "DELETE FROM ledger_entries"} {
			if strings.Contains(s, stmt) {
				t.Errorf("%s contains %q: ledger is append-only (hard rule 5)", file, stmt)
			}
		}
	}
	// The charge insert must keep the exactly-one-owner column set:
	// lease_id XOR contract_id (0022 CHECK) via a nullable contract_id.
	insert := querySQL(t, readQuery(t, "billing.sql"), "InsertCharge")
	if !strings.Contains(insert, "sqlc.narg(contract_id)") {
		t.Error("InsertCharge must carry a nullable contract_id parameter")
	}
}

// SI-31(5): the ingest dispatch and pending-batch reads cover both owners:
// contract batches (contract_id + optional session_id, no lease_id) take
// the flow branch; the session lookup is scoped to the batch's contract.
func TestSec_SI31_FlowDispatchAndSessionScope(t *testing.T) {
	list := querySQL(t, readQuery(t, "usage.sql"), "ListPendingUsageBatches")
	for _, fragment := range []string{"contract_id, session_id", "ingested_at IS NULL"} {
		if !strings.Contains(list, fragment) {
			t.Errorf("ListPendingUsageBatches missing %q", fragment)
		}
	}
	if strings.Contains(list, "lease_id IS NOT NULL") {
		t.Error("ListPendingUsageBatches must not filter to lease batches only")
	}
	src := readSource(t, "internal/billing/usage_service.go")
	body := funcBody(t, src, "func (s *Service) ingestUsageBatch(")
	if !strings.Contains(body, "batch.ContractID.Valid") || !strings.Contains(body, "ingestFlowUsageBatch(ctx, tx, q, batch, now)") {
		t.Error("ingestUsageBatch must dispatch contract batches to the flow branch")
	}
	session := querySQL(t, readQuery(t, "tokenflow.sql"), "GetTokenSessionByContractAndID")
	for _, fragment := range []string{"FROM token_sessions", "WHERE contract_id = $1 AND id = $2"} {
		if !strings.Contains(session, fragment) {
			t.Errorf("GetTokenSessionByContractAndID missing %q", fragment)
		}
	}
}

// SI-31(6): report reads of flow charges/tokens are wallet-scoped through
// contracts.wallet_id (region isolation, hard rule 10) and currency-
// filtered; flow rows are keyed by contract_id.
func TestSec_SI31_FlowReportWalletScoping(t *testing.T) {
	reportsSQL := readQuery(t, "reports.sql")
	for _, name := range []string{
		"SumWalletContractChargesByKind",
		"SumWalletContractChargesByContract",
		"SumWalletContractUsageTokens",
	} {
		q := querySQL(t, reportsSQL, name)
		if !strings.Contains(q, "ct.wallet_id = $1") {
			t.Errorf("%s must be wallet-scoped through contracts.wallet_id", name)
		}
		if !strings.Contains(q, "JOIN contracts ct ON ct.id = ") {
			t.Errorf("%s must join contracts to scope by wallet", name)
		}
	}
	chargeQ := querySQL(t, reportsSQL, "SumWalletContractChargesByKind")
	if !strings.Contains(chargeQ, "c.currency = $2") {
		t.Error("SumWalletContractChargesByKind must filter by currency (hard rule 1)")
	}
}

// SI-31(7): the worker wires the platform signing key from
// PLATFORM_SIGNING_KEY_FILE into the billing service; without it the flow
// branch fails closed while lease billing keeps working.
func TestSec_SI31_WorkerPlatformSignerWiring(t *testing.T) {
	src := readSource(t, "cmd/worker/main.go")
	if !strings.Contains(src, "PLATFORM_SIGNING_KEY_FILE") {
		t.Fatal("cmd/worker/main.go must read PLATFORM_SIGNING_KEY_FILE")
	}
	if !strings.Contains(src, "contract.NewFileSigner(") {
		t.Fatal("cmd/worker/main.go must build the platform signer from the key file")
	}
	if !strings.Contains(src, "PlatformSigner: cfg.PlatformSigner") {
		t.Fatal("cmd/worker/main.go must pass the platform signer into billing.Config")
	}
}
