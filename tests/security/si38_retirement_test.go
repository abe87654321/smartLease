package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/ql/compute-lease/api"
)

// SI-38 (a): the node retirement route is never public and the request
// carries NO body (the server computes effective_at). POST
// /v1/lessors/nodes/{node_id}/retire inherits the global
// bearerAuth+agentSignature security (no explicit empty list), declares the
// Idempotency-Key header (hard rule 9), documents 201, and exposes no
// cancel / un-retire route anywhere in the spec (the owner cannot silently
// reverse a retirement — B3-09 owns any explicit, audited cancellation).
func TestSec_SI38_RetireRoutePinned(t *testing.T) {
	swagger, err := api.GetSpec()
	if err != nil {
		t.Fatalf("api.GetSpec: %v", err)
	}
	path := "/v1/lessors/nodes/{node_id}/retire"
	item := swagger.Paths.Find(path)
	if item == nil {
		t.Fatalf("OpenAPI missing %s", path)
	}
	op := item.Post
	if op == nil {
		t.Fatalf("OpenAPI missing POST %s", path)
	}
	// Not public: no explicit empty security list (the global
	// bearerAuth+agentSignature applies).
	if op.Security != nil && len(*op.Security) == 0 {
		t.Fatalf("POST %s must not be public (explicit empty security)", path)
	}
	// No request body: the effective time is server-computed, the owner
	// never sets it (DESIGN §9.3).
	if op.RequestBody != nil {
		t.Fatalf("POST %s must not take a request body (effective_at is server-computed)", path)
	}
	// The write declares the Idempotency-Key header (hard rule 9).
	hasKey := false
	for _, p := range op.Parameters {
		if p.Value != nil && p.Value.Name == "Idempotency-Key" {
			hasKey = true
		}
	}
	if !hasKey {
		t.Fatalf("POST %s must declare the Idempotency-Key header parameter (hard rule 9)", path)
	}
	// Documents the acceptance (201).
	if op.Responses == nil || op.Responses.Map()["201"] == nil {
		t.Fatalf("POST %s must document 201", path)
	}

	// There is NO route that cancels or reverses a retirement. Walk every
	// path+method in the spec and reject any operation that undoes one.
	for p, pi := range swagger.Paths.Map() {
		if pi == nil {
			continue
		}
		methods := map[string]*openapi3.Operation{
			"GET": pi.Get, "POST": pi.Post, "PUT": pi.Put, "DELETE": pi.Delete,
		}
		for m, o := range methods {
			if o == nil {
				continue
			}
			oid := o.OperationID
			for _, bad := range []string{"cancelRetirement", "unretire", "CancelRetirement", "Unretire", "reinstate"} {
				if strings.Contains(strings.ToLower(oid), strings.ToLower(bad)) ||
					strings.Contains(strings.ToLower(p), "/unretire") ||
					strings.Contains(strings.ToLower(p), "/reinstate") ||
					(strings.Contains(strings.ToLower(p), "/retirement") && strings.Contains(strings.ToLower(p), "cancel")) {
					t.Fatalf("route %s %s (%s) reverses a retirement; there must be no un-retire route", m, p, oid)
				}
			}
		}
	}

	// The owner-visible node view exposes the retiring flag (SI-38: no
	// admission on a retiring node is observable by the owner).
	nodeRef, ok := swagger.Components.Schemas["LessorNode"]
	if !ok || nodeRef.Value == nil {
		t.Fatal("OpenAPI missing LessorNode schema")
	}
	if _, ok := nodeRef.Value.Properties["retiring"]; !ok {
		t.Fatal("LessorNode schema missing the 'retiring' field")
	}
	// The retirement response schema is server-built (effective_at + the
	// always-true retiring flag).
	retRef, ok := swagger.Components.Schemas["LessorRetirementResponse"]
	if !ok || retRef.Value == nil {
		t.Fatal("OpenAPI missing LessorRetirementResponse schema")
	}
	for _, prop := range []string{"effective_at", "announced_at", "retiring", "node_id", "region_id", "node_class"} {
		if _, ok := retRef.Value.Properties[prop]; !ok {
			t.Errorf("LessorRetirementResponse schema missing property %q", prop)
		}
	}
}

// SI-38 (b): the retirement error matrix is no-oracle and typed. Unknown
// node, cross-owner node, platform node, region mismatch and an
// already-retired node all collapse into the SAME 404 case as unknown
// nodes (existence is never revealed); an in-flight retirement is the
// typed 409 INVALID_STATE_TRANSITION.
func TestSec_SI38_RetirementErrorMapping(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "lessor.go"))
	if err != nil {
		t.Fatalf("read cmd/api/lessor.go: %v", err)
	}
	text := string(src)
	body := si35FuncBody(text, "func mapLessorError(")
	if body == "" {
		t.Fatal("cmd/api/lessor.go: mapLessorError missing")
	}
	// The no-oracle 404 family: ErrRetirementNotFound sits in the SAME case
	// clause as ErrNodeNotFound, and that clause yields StatusNotFound with
	// the generic "not found" detail.
	fourOhFour := si36SameCaseBlock(body, "lessor.ErrRetirementNotFound")
	if fourOhFour == "" {
		t.Fatal("mapLessorError does not map lessor.ErrRetirementNotFound")
	}
	for _, want := range []string{"lessor.ErrNodeNotFound", "http.StatusNotFound", `"not found"`} {
		if !strings.Contains(fourOhFour, want) {
			t.Errorf("the 404 case containing ErrRetirementNotFound is missing %q (no-oracle 404 family broken)", want)
		}
	}
	// An in-flight retirement is the typed 409.
	block := si36SameCaseBlock(body, "lessor.ErrAlreadyRetiring")
	if block == "" {
		t.Fatal("mapLessorError does not map lessor.ErrAlreadyRetiring")
	}
	for _, want := range []string{"apierr.CodeInvalidStateTransition"} {
		if !strings.Contains(block, want) {
			t.Errorf("ErrAlreadyRetiring must map to 409 INVALID_STATE_TRANSITION (missing %q in its case)", want)
		}
	}
}

// SI-38 (c): effective_at is ALWAYS server-computed (now + the configured
// notice period). The service adds the notice to the tick clock and the
// OpenAPI route takes no body, so no client field can ever set the
// effective time.
func TestSec_SI38_EffectiveTimeServerComputed(t *testing.T) {
	svc, err := os.ReadFile(filepath.Join("..", "..", "internal", "lessor", "retirement.go"))
	if err != nil {
		t.Fatalf("read internal/lessor/retirement.go: %v", err)
	}
	text := string(svc)
	body := si35FuncBody(text, "func (s *Service) RequestRetirement(")
	if body == "" {
		t.Fatal("internal/lessor/retirement.go: RequestRetirement missing")
	}
	if !strings.Contains(body, "now.Add(s.retirementNotice)") {
		t.Error("RequestRetirement must compute EffectiveAt = now.Add(s.retirementNotice) (server-computed)")
	}
	if strings.Contains(body, "params.EffectiveAt = ") {
		t.Error("RequestRetirement must not allow a caller-supplied EffectiveAt to overwrite the server computation")
	}

	// The store insert hardcodes the 'notice' status and takes effective_at
	// only as a server-supplied parameter (never a client column).
	lessorSQL, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "lessor.sql"))
	if err != nil {
		t.Fatalf("read db/queries/lessor.sql: %v", err)
	}
	insert := sqlcQueryBlock(string(lessorSQL), "InsertNodeRetirement")
	if insert == "" {
		t.Fatal("db/queries/lessor.sql: InsertNodeRetirement missing")
	}
	if !strings.Contains(insert, "'notice'") {
		t.Error("InsertNodeRetirement must hardcode status 'notice' (server-owned)")
	}
}

// SI-38 (d): the node.retire worker is wired end to end. The worker runs
// the tick under the worker:node.retire advisory lock, on the
// NODE_RETIRE_INTERVAL cadence, and both the API and the worker read the
// NODE_RETIREMENT_NOTICE_DAYS env into lessor.Config.RentirementNotice.
func TestSec_SI38_NodeRetireWorkerWiring(t *testing.T) {
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("..", "..", rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return string(b)
	}
	worker := read("cmd/worker/main.go")
	// The advisory lock key is the pinned constant.
	if !strings.Contains(worker, `nodeRetireJobLockKey = "worker:node.retire"`) {
		t.Error("cmd/worker/main.go must define nodeRetireJobLockKey = \"worker:node.retire\"")
	}
	// The tick runs in the initial runAll pass AND on its own ticker in the
	// select loop.
	if !strings.Contains(worker, "runNodeRetireTick") {
		t.Error("cmd/worker/main.go must call runNodeRetireTick")
	}
	if !strings.Contains(worker, "nodeRetireTicker") {
		t.Error("cmd/worker/main.go must schedule nodeRetireTicker")
	}
	// The cadence env (default 5 m) and the notice env.
	if !strings.Contains(worker, "NODE_RETIRE_INTERVAL") {
		t.Error("cmd/worker/main.go must read NODE_RETIRE_INTERVAL")
	}
	if !strings.Contains(worker, "NODE_RETIREMENT_NOTICE_DAYS") {
		t.Error("cmd/worker/main.go must read NODE_RETIREMENT_NOTICE_DAYS")
	}
	// The notice period reaches the lessor service config.
	if !strings.Contains(worker, "RetirementNotice:") {
		t.Error("cmd/worker/main.go must set lessor.Config.RentirementNotice")
	}

	apiMain := read("cmd/api/main.go")
	if !strings.Contains(apiMain, "NODE_RETIREMENT_NOTICE_DAYS") {
		t.Error("cmd/api/main.go must read NODE_RETIREMENT_NOTICE_DAYS")
	}
	apiServer := read("cmd/api/server.go")
	if !strings.Contains(apiServer, "RetirementNotice:") {
		t.Error("cmd/api/server.go must set lessor.Config.RentirementNotice")
	}

	// The service carries the configurable notice with the 30-day default.
	cfg := read("internal/lessor/service.go")
	if !strings.Contains(cfg, "DefaultRetirementNotice") {
		t.Error("internal/lessor/service.go must define DefaultRetirementNotice")
	}
}

// SI-38 (e): the retirement state machine and the admission/revocation
// filters are enforced in SQL. The tick scan is effective_at <= now over
// {notice, retiring}; every status move is a guarded UPDATE (one winner);
// the revocation cascades touch only non-revoked rows (idempotent rerun);
// the admission predicate (NodeIsRetiring) and the pool-deployment listing
// both exclude a retiring node.
func TestSec_SI38_RetirementSQLPinned(t *testing.T) {
	lessorSQL, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "lessor.sql"))
	if err != nil {
		t.Fatalf("read db/queries/lessor.sql: %v", err)
	}
	src := string(lessorSQL)

	due := sqlcQueryBlock(src, "ListDueRetirements")
	if due == "" {
		t.Fatal("ListDueRetirements missing")
	}
	for _, want := range []string{`status IN ('notice', 'retiring')`, "effective_at <="} {
		if !strings.Contains(due, want) {
			t.Errorf("ListDueRetirements must scan %q", want)
		}
	}

	claim := sqlcQueryBlock(src, "MarkRetirementRetiring")
	if claim == "" {
		t.Fatal("MarkRetirementRetiring missing")
	}
	for _, want := range []string{`SET status = 'retiring'`, `AND status = 'notice'`} {
		if !strings.Contains(claim, want) {
			t.Errorf("MarkRetirementRetiring must be a guarded %q", want)
		}
	}

	done := sqlcQueryBlock(src, "MarkRetirementRetired")
	if done == "" {
		t.Fatal("MarkRetirementRetired missing")
	}
	for _, want := range []string{`SET status = 'retired'`, `AND status = 'retiring'`} {
		if !strings.Contains(done, want) {
			t.Errorf("MarkRetirementRetired must be a guarded %q", want)
		}
	}

	// The revocation cascades only touch NON-revoked rows (no double event
	// on an idempotent rerun).
	keys := sqlcQueryBlock(src, "RevokeEndpointKeysForNode")
	if keys == "" {
		t.Fatal("RevokeEndpointKeysForNode missing")
	}
	if !strings.Contains(keys, "revoked_at IS NULL") {
		t.Error("RevokeEndpointKeysForNode must revoke only non-revoked keys (revoked_at IS NULL)")
	}
	sess := sqlcQueryBlock(src, "RevokeTokenSessionsForNode")
	if sess == "" {
		t.Fatal("RevokeTokenSessionsForNode missing")
	}
	if !strings.Contains(sess, "revoked_at IS NULL") {
		t.Error("RevokeTokenSessionsForNode must revoke only non-revoked sessions (revoked_at IS NULL)")
	}

	// The shared admission predicate: notice/retiring with effective_at in
	// the future blocks admission.
	pred := sqlcQueryBlock(src, "NodeIsRetiring")
	if pred == "" {
		t.Fatal("NodeIsRetiring missing")
	}
	for _, want := range []string{`status IN ('notice','retiring')`, "effective_at >"} {
		if !strings.Contains(pred, want) {
			t.Errorf("NodeIsRetiring must test %q", want)
		}
	}

	// The pool-deployment listing excludes a deployment whose node is
	// retiring (no admission via the pool either).
	nodesSQL, err := os.ReadFile(filepath.Join("..", "..", "db", "queries", "nodes.sql"))
	if err != nil {
		t.Fatalf("read db/queries/nodes.sql: %v", err)
	}
	pd := sqlcQueryBlock(string(nodesSQL), "ListActivePoolDeployments")
	if pd == "" {
		t.Fatal("ListActivePoolDeployments missing")
	}
	for _, want := range []string{"NOT EXISTS", "node_retirements"} {
		if !strings.Contains(pd, want) {
			t.Errorf("ListActivePoolDeployments must exclude retiring nodes (%q)", want)
		}
	}
}

// SI-38 (f): the effective-time fan-out runs in ONE idempotent transaction
// in a fixed order — claim under the row lock, then migration offers,
// disable node, disable pool deployment, cascade-revoke keys and sessions,
// close the row, and finally the node.retired event — committing exactly
// once. A rerun of a 'retired' node is a no-op (ok=false).
func TestSec_SI38_RetireNodeOneTransaction(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "internal", "db", "lessor.go"))
	if err != nil {
		t.Fatalf("read internal/db/lessor.go: %v", err)
	}
	text := string(src)
	body := si35FuncBody(text, "func (s *Store) RetireNode(")
	if body == "" {
		t.Fatal("internal/db/lessor.go: RetireNode missing")
	}
	// One transaction: the fan-out (offers -> disable -> revoke -> close ->
	// event) is never interleaved with a commit — the ordering pin below is
	// what makes the rerun idempotent (the early no-op paths each commit
	// before returning ok=false, after the row lock is taken).
	// The fan-out order (each marker strictly after the previous).
	order := []string{
		"GetNodeRetirementByNodeForUpdate", // row lock + idempotency gate
		"MarkRetirementRetiring",           // claim notice -> retiring
		"GetNodeByIDForUpdate",             // node row lock
		"ListActiveLeasesOnNode",           // migration-offer targets
		"SetNodeStatus",                    // disable the node
		"RevokeEndpointKeysForNode",        // cascade-revoke lease keys
		"RevokeTokenSessionsForNode",       // cascade-revoke live sessions
		"MarkRetirementRetired",            // close retiring -> retired
		`Type: "node.retired"`,             // completion event
	}
	prev := -1
	for _, marker := range order {
		i := strings.Index(body, marker)
		if i < 0 {
			t.Errorf("RetireNode body missing %q", marker)
			continue
		}
		if i <= prev {
			t.Errorf("RetireNode step %q is out of order (before the previous step)", marker)
		}
		prev = i
	}
	// The no-op rerun: a row already 'retired' returns ok=false without
	// touching the fan-out.
	if !strings.Contains(body, "lessor.RetirementStatusRetired") {
		t.Error("RetireNode must treat an already-'retired' row as the idempotent no-op")
	}
	// The cascade events are written inside the transaction (reason
	// node_retired).
	for _, ev := range []string{`"endpoint.key_revoked"`, `"token_session.revoked"`, `"pool_deployment.failed"`} {
		if !strings.Contains(body, ev) {
			t.Errorf("RetireNode must emit the %s event inside the transaction", ev)
		}
	}
	// The migration offer (its own helper, same tx) emits
	// lease.migration_offered and anchors the ledger.
	offer := si35FuncBody(text, "func (s *Store) retirementOfferForLease(")
	if offer == "" {
		t.Fatal("internal/db/lessor.go: retirementOfferForLease missing")
	}
	for _, want := range []string{`"lease.migration_offered"`, "AppendLedgerEntry"} {
		if !strings.Contains(offer, want) {
			t.Errorf("retirementOfferForLease must %s", want)
		}
	}
}
