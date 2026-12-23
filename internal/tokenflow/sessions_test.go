package tokenflow_test

// Session resolution unit tests (B1-07): key generation, input validation
// branches, fail-closed admission, the one-transaction write shape and the
// show-once redaction hook. No database is used: the transaction is recorded
// in memory and the pool key lookup / deployment lister are stubs.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/router"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

// stubTxBeginner has no database: it fails Begin so unit tests can exercise
// the pre-transaction branches of CreateSession.
type stubTxBeginner struct{}

func (stubTxBeginner) Begin(context.Context) (pgx.Tx, error) {
	return nil, errors.New("stubTxBeginner: no database in unit tests")
}

// recordingTx records the statements executed inside the session transaction
// without touching a database. Only the methods used by the generated
// queries (and Commit/Rollback) are overridden. QueryRow results are queued
// in call order (the session transaction issues the contract lock, the pool
// key lock, and — per candidate node of the calendar gate (B3-04) — the node
// admission row lock). Query results (the per-node calendar read) are queued
// separately.
type recordingTx struct {
	pgx.Tx    // embedded: unoverridden methods must not be called
	sqls      []string
	args      [][]any
	rows      []pgx.Row
	queryRows []pgx.Rows
	commit    bool
	rowCalls  int
	// tag is the command tag Exec returns; the default ("UPDATE 1") keeps
	// guarded UPDATE ... (execrows) queries reporting one affected row.
	tag pgconn.CommandTag
}

func (r *recordingTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	r.sqls = append(r.sqls, sql)
	r.args = append(r.args, args)
	if r.tag == (pgconn.CommandTag{}) {
		return pgconn.NewCommandTag("UPDATE 1"), nil
	}
	return r.tag, nil
}
func (r *recordingTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	r.sqls = append(r.sqls, sql)
	r.args = append(r.args, args)
	r.rowCalls++
	if len(r.rows) == 0 {
		return queuedRow{err: fmt.Errorf("recordingTx: unexpected QueryRow %q", sql)}
	}
	row, rest := r.rows[0], r.rows[1:]
	r.rows = rest
	return row
}
func (r *recordingTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	r.sqls = append(r.sqls, sql)
	r.args = append(r.args, args)
	if len(r.queryRows) == 0 {
		return nil, fmt.Errorf("recordingTx: unexpected Query %q", sql)
	}
	batch, rest := r.queryRows[0], r.queryRows[1:]
	r.queryRows = rest
	return batch, nil
}
func (r *recordingTx) Commit(context.Context) error   { r.commit = true; return nil }
func (r *recordingTx) Rollback(context.Context) error { return nil }

// queuedRows is a canned pgx.Rows: one queuedRow per result row (the only
// Query the session transaction issues is the per-node calendar read).
type queuedRows struct {
	rows []queuedRow
	pos  int
}

func (q *queuedRows) Close()                                       {}
func (q *queuedRows) Err() error                                   { return nil }
func (q *queuedRows) CommandTag() pgconn.CommandTag                { return pgconn.NewCommandTag("SELECT 0") }
func (q *queuedRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (q *queuedRows) Conn() *pgx.Conn                              { return nil }
func (q *queuedRows) TypeMap() *pgtype.Map                         { return nil }

func (q *queuedRows) Next() bool {
	if q.pos >= len(q.rows) {
		return false
	}
	q.pos++
	return true
}

func (q *queuedRows) Scan(dest ...any) error { return q.rows[q.pos-1].Scan(dest...) }
func (q *queuedRows) Values() ([]any, error) {
	return nil, errors.New("queuedRows: Values not implemented")
}
func (q *queuedRows) RawValues() [][]byte { return nil }

type recordingBeginner struct{ tx *recordingTx }

func (b recordingBeginner) Begin(context.Context) (pgx.Tx, error) { return b.tx, nil }

// queuedRow is a canned pgx.Row for the locked re-verification reads.
type queuedRow struct {
	err  error
	cols []any
}

func (q queuedRow) Scan(dest ...any) error {
	if q.err != nil {
		return q.err
	}
	for i, d := range dest {
		if i >= len(q.cols) {
			return fmt.Errorf("queuedRow: column %d missing", i)
		}
		switch p := d.(type) {
		case *string:
			v, ok := q.cols[i].(string)
			if !ok {
				return fmt.Errorf("queuedRow: column %d is %T, want string", i, q.cols[i])
			}
			*p = v
		case *[]byte:
			v, ok := q.cols[i].([]byte)
			if !ok {
				return fmt.Errorf("queuedRow: column %d is %T, want []byte", i, q.cols[i])
			}
			*p = v
		case *pgtype.Int8:
			v, ok := q.cols[i].(pgtype.Int8)
			if !ok {
				return fmt.Errorf("queuedRow: column %d is %T, want pgtype.Int8", i, q.cols[i])
			}
			*p = v
		case *pgtype.Text:
			v, ok := q.cols[i].(pgtype.Text)
			if !ok {
				return fmt.Errorf("queuedRow: column %d is %T, want pgtype.Text", i, q.cols[i])
			}
			*p = v
		case *pgtype.Timestamptz:
			v, ok := q.cols[i].(pgtype.Timestamptz)
			if !ok {
				return fmt.Errorf("queuedRow: column %d is %T, want pgtype.Timestamptz", i, q.cols[i])
			}
			*p = v
		case *int64:
			v, ok := q.cols[i].(int64)
			if !ok {
				return fmt.Errorf("queuedRow: column %d is %T, want int64", i, q.cols[i])
			}
			*p = v
		case *int32:
			v, ok := q.cols[i].(int32)
			if !ok {
				return fmt.Errorf("queuedRow: column %d is %T, want int32", i, q.cols[i])
			}
			*p = v
		case *bool:
			v, ok := q.cols[i].(bool)
			if !ok {
				return fmt.Errorf("queuedRow: column %d is %T, want bool", i, q.cols[i])
			}
			*p = v
		default:
			return fmt.Errorf("queuedRow: unsupported dest %T", d)
		}
	}
	return nil
}

// lockedContractRow is the row the contract lock read returns: signed (or
// not) flow/plan contract with the given id and kind.
func lockedContractRow(id, kind string, signed bool) queuedRow {
	sig := []byte(nil)
	seq := pgtype.Int8{}
	if signed {
		sig = []byte{1}
		seq = pgtype.Int8{Int64: 1, Valid: true}
	}
	return queuedRow{cols: []any{id, kind, sig, append([]byte(nil), sig...), seq}}
}

// lockedKeyRow is the row the pool key lock read returns.
func lockedKeyRow(id, contractID string, revoked, expired bool, now time.Time) queuedRow {
	revokedAt := pgtype.Timestamptz{}
	if revoked {
		revokedAt = pgtype.Timestamptz{Time: now, Valid: true}
	}
	expiresAt := pgtype.Timestamptz{}
	if expired {
		expiresAt = pgtype.Timestamptz{Time: now.Add(-time.Second), Valid: true}
	}
	return queuedRow{cols: []any{id, pgtype.Text{String: contractID, Valid: true}, "flow", revokedAt, expiresAt}}
}

// planLockedKeyRow is an active, unexpired pool key of scope plan.
func planLockedKeyRow(id, contractID string) queuedRow {
	return queuedRow{cols: []any{id, pgtype.Text{String: contractID, Valid: true}, "plan", pgtype.Timestamptz{}, pgtype.Timestamptz{}}}
}

// planQuotasRow is a GetPlanQuotasForUpdate row: the plan's quota counters,
// lifetime, refund and throttle state (B2-04 session admission; B4-02: the
// throttled flag joins the serviceability check).
func planQuotasRow(contractID string, validUntil pgtype.Timestamptz, maxConcurrency int32, refunded, throttled bool, now time.Time) queuedRow {
	refundedAt := pgtype.Timestamptz{}
	if refunded {
		refundedAt = pgtype.Timestamptz{Time: now, Valid: true}
	}
	return queuedRow{cols: []any{
		contractID,
		int64(200_000_000), int64(10_000_000), int64(40_000_000), // totals in/out/cache
		int64(200_000_000), int64(10_000_000), int64(40_000_000), // remaining in/out/cache
		validUntil, maxConcurrency, int32(300000), "flow",
		"500.00", "CNY", pgtype.Timestamptz{Time: now, Valid: true},
		throttled, refundedAt, "",
		int32(60), "52", "1500",
	}}
}

// admissionContextRow is the GetNodeAdmissionContextForUpdate row the
// strategy router (B4-02, over the B3-04 calendar gate) reads under the node
// row lock: a healthy platform node (no owner, not retiring, a loadable
// region zone). B4-02: the row carries the node trust (the §9.3
// confidential gate is admission) between the timezone and the retirement
// predicate.
func admissionContextRow(nodeID, regionID string) queuedRow {
	return admissionContextRowFull(nodeID, regionID, "active", "", "platform", false)
}

// admissionContextRowFull is a GetNodeAdmissionContextForUpdate row with an
// explicit status/owner/trust/retiring (the B4-02 admission variants).
func admissionContextRowFull(nodeID, regionID, status, owner, trust string, retiring bool) queuedRow {
	ownerCol := pgtype.Text{}
	if owner != "" {
		ownerCol = pgtype.Text{String: owner, Valid: true}
	}
	return queuedRow{cols: []any{nodeID, regionID, status, ownerCol, "Asia/Shanghai", trust, retiring}}
}

// emptyCalendarRows is a ListNodeCalendarWindows result with no windows (the
// node's calendar is empty: admission is allowed).
func emptyCalendarRows() *queuedRows { return &queuedRows{} }

// stubPoolKeys fakes the endpoint-key lookup side of session resolution.
type stubPoolKeys struct {
	lookup  endpointkeys.PoolKeyLookup
	err     error
	queries []stubPoolKeyQuery
}

type stubPoolKeyQuery struct {
	keyHash []byte
	now     time.Time
}

func (s *stubPoolKeys) LookupActivePoolKeyByHash(_ context.Context, keyHash []byte, now time.Time) (endpointkeys.PoolKeyLookup, error) {
	s.queries = append(s.queries, stubPoolKeyQuery{keyHash: append([]byte(nil), keyHash...), now: now})
	if s.err != nil {
		return endpointkeys.PoolKeyLookup{}, s.err
	}
	return s.lookup, nil
}

// stubDeployments fakes the pool deployment admission lister.
type stubDeployments struct {
	refs  []tokenflow.PoolDeploymentRef
	err   error
	calls []stubDeploymentQuery
}

type stubDeploymentQuery struct {
	regionID string
	recipeID string
	model    string
}

func (s *stubDeployments) ListActivePoolDeployments(_ context.Context, regionID, recipeID, model string) ([]tokenflow.PoolDeploymentRef, error) {
	s.calls = append(s.calls, stubDeploymentQuery{regionID: regionID, recipeID: recipeID, model: model})
	if s.err != nil {
		return nil, s.err
	}
	return s.refs, nil
}

// unitRouterStore is an in-memory router.Store for the session unit tests:
// the contract's pinned usage price resolves (so the cheapest / best_value
// price term is scored), while TOU, benchmarks and lessor profiles are
// absent (degraded terms — a missing term never fails an admitted session).
type unitRouterStore struct {
	usage    router.UsagePrice
	usageErr error
}

func (s *unitRouterStore) UsagePrice(_ context.Context, _ string) (router.UsagePrice, error) {
	if s.usageErr != nil {
		return router.UsagePrice{}, s.usageErr
	}
	return s.usage, nil
}
func (s *unitRouterStore) TOUSchedule(context.Context, string, time.Time) (*router.TOUSchedule, error) {
	return nil, nil // no TOU schedule: multiplier 1
}
func (s *unitRouterStore) Benchmarks(context.Context, string, string) ([]router.Benchmark, error) {
	return nil, nil
}
func (s *unitRouterStore) LessorProfile(context.Context, string) (*router.LessorProfile, error) {
	return nil, nil
}

func moneyCNY(t *testing.T, s string) money.Amount {
	t.Helper()
	a, err := money.Parse(s, "CNY")
	if err != nil {
		t.Fatalf("money.Parse(%q): %v", s, err)
	}
	return a
}

// newUnitRouter builds the B4-02 strategy router the session service needs
// (tokenflow.Config.Router — CreateSession fails closed without it).
func newUnitRouter(t *testing.T, store router.Store) *router.Service {
	t.Helper()
	svc, err := router.New(store, router.Config{
		Weights:            router.DefaultBestValueWeights,
		BenchmarkFreshness: router.DefaultBenchmarkFreshness,
	})
	if err != nil {
		t.Fatalf("router.New: %v", err)
	}
	return svc
}

// defaultUnitRouter is the router of the default session unit environment:
// the usage price ref resolves to 1000.000000 CNY per 1M out (per-1k price
// 1.000000 with no TOU schedule) and every other ranking input degrades.
func defaultUnitRouter(t *testing.T) *router.Service {
	t.Helper()
	return newUnitRouter(t, &unitRouterStore{
		usage: router.UsagePrice{Per1MOut: moneyCNY(t, "1000.000000")},
	})
}

func newSessionUnitService(t *testing.T, begin tokenflow.TxBeginner, keys tokenflow.PoolKeyLookup, deps tokenflow.DeploymentLister, rtr *router.Service, now time.Time) *tokenflow.Service {
	t.Helper()
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := tokenflow.NewService(begin, pricing.DefaultCatalog(), platform, tokenflow.Config{
		Now:      func() time.Time { return now },
		PoolKeys: keys, Deployments: deps, Router: rtr,
	})
	if err != nil {
		t.Fatalf("tokenflow.NewService: %v", err)
	}
	return svc
}

// planSessionLookup builds a verified pool key view as the endpoint key
// service would return it for a signed PLAN contract (B2-04).
func planSessionLookup(t *testing.T, keyID, contractID, agentID, walletID, regionID string) endpointkeys.PoolKeyLookup {
	t.Helper()
	return endpointkeys.PoolKeyLookup{
		KeyID: keyID, Last4: "a123", ScopeKind: "plan", ContractID: contractID,
		Kind: tokencontract.KindPlan, WalletID: walletID, AgentID: agentID,
		RegionID: regionID, Currency: "CNY",
		Contract: tokencontract.TokenContract{
			ContractID:  contractID,
			SpecVersion: tokencontract.SpecVersion,
			Kind:        tokencontract.KindPlan,
			Region:      regionID,
			Currency:    "CNY",
			Workload:    tokencontract.Workload{Model: "DeepSeek-V4.1-Flash", RecipeID: "rc-12"},
			Pricing:     tokencontract.Pricing{Usage: tokencontract.Usage{Enabled: true, PriceRef: "usage-1", Unit: "per_1M_tokens"}},
		},
	}
}
func flowSessionLookup(t *testing.T, keyID, contractID, agentID, walletID, regionID string) endpointkeys.PoolKeyLookup {
	t.Helper()
	return endpointkeys.PoolKeyLookup{
		KeyID: keyID, Last4: "a123", ScopeKind: "flow", ContractID: contractID,
		Kind: tokencontract.KindFlow, WalletID: walletID, AgentID: agentID,
		RegionID: regionID, Currency: "CNY",
		Contract: tokencontract.TokenContract{
			ContractID:  contractID,
			SpecVersion: tokencontract.SpecVersion,
			Kind:        tokencontract.KindFlow,
			Region:      regionID,
			Currency:    "CNY",
			Workload:    tokencontract.Workload{Model: "DeepSeek-V4.1-Flash", RecipeID: "rc-12"},
			Pricing:     tokencontract.Pricing{Usage: tokencontract.Usage{Enabled: true, PriceRef: "usage-1", Unit: "per_1M_tokens"}},
		},
	}
}

func TestGenerateSessionKey(t *testing.T) {
	gen, err := tokenflow.GenerateSessionKey("cn-gd")
	if err != nil {
		t.Fatalf("GenerateSessionKey: %v", err)
	}
	// Format: qls_<region>_<32 random bytes base64url>.
	if !strings.HasPrefix(gen.Plaintext, "qls_cn-gd_") {
		t.Fatalf("key = %q, want prefix qls_cn-gd_", gen.Plaintext)
	}
	raw, err := base64.RawURLEncoding.DecodeString(gen.Plaintext[len("qls_cn-gd_"):])
	if err != nil || len(raw) != 32 {
		t.Fatalf("key suffix is not 32 bytes base64url: %v", err)
	}
	sum := sha256.Sum256([]byte(gen.Plaintext))
	if !bytes.Equal(gen.Hash, sum[:]) {
		t.Fatalf("hash = %x, want sha256(plaintext)", gen.Hash)
	}
	if gen.Last4 != gen.Plaintext[len(gen.Plaintext)-4:] {
		t.Fatalf("last4 = %q, want suffix of the key", gen.Last4)
	}
	other, err := tokenflow.GenerateSessionKey("cn-gd")
	if err != nil || other.Plaintext == gen.Plaintext {
		t.Fatalf("second generation must differ: %q vs %q", other.Plaintext, gen.Plaintext)
	}
	// Unknown region is rejected (same guard as the endpoint key generator).
	if _, err := tokenflow.GenerateSessionKey("zz-nope"); err == nil || !errors.Is(err, tokenflow.ErrInvalidInput) {
		t.Fatalf("unknown region err = %v, want ErrInvalidInput", err)
	}
}

func TestCreateSessionInputValidation(t *testing.T) {
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	ctx := context.Background()
	svc := newSessionUnitService(t, stubTxBeginner{}, &stubPoolKeys{}, &stubDeployments{}, defaultUnitRouter(t), now)

	for name, in := range map[string]tokenflow.SessionInput{
		"missing agent":  {WalletID: "w_1", PoolKey: "qlk_cn-gd_abc"},
		"missing wallet": {AgentID: "ag_1", PoolKey: "qlk_cn-gd_abc"},
		"missing key":    {AgentID: "ag_1", WalletID: "w_1"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := svc.CreateSession(ctx, in); !errors.Is(err, tokenflow.ErrInvalidInput) {
				t.Fatalf("err = %v, want ErrInvalidInput", err)
			}
		})
	}

	// B4-02: an unknown routing strategy is an INPUT error (400 at the
	// route), never a capacity condition, and is rejected before any
	// database access (the stub beginner fails Begin).
	for name, in := range map[string]tokenflow.SessionInput{
		"unknown strategy": {AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc", Strategy: "pinned"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := svc.CreateSession(ctx, in); !errors.Is(err, tokenflow.ErrInvalidInput) {
				t.Fatalf("err = %v, want ErrInvalidInput", err)
			}
		})
	}
	// The empty strategy (the default) and every legal one are accepted
	// past the parse gate (the stub lookup then fails with the generic pool
	// key error).
	for _, strategy := range []string{"", "cheapest", "best_value", "strongest", "fastest"} {
		boundary := &stubPoolKeys{err: endpointkeys.ErrPoolKeyNotFound}
		svc := newSessionUnitService(t, stubTxBeginner{}, boundary, &stubDeployments{}, defaultUnitRouter(t), now)
		if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
			AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc", Strategy: strategy,
		}); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
			t.Fatalf("strategy %q err = %v, want ErrPoolKeyNotFound (parse gate passed)", strategy, err)
		}
	}

	// A malformed pool key is indistinguishable from an unknown key (no
	// oracle) and never reaches the lookup.
	keys := &stubPoolKeys{}
	svc = newSessionUnitService(t, stubTxBeginner{}, keys, &stubDeployments{}, defaultUnitRouter(t), now)
	if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: "ag_1", WalletID: "w_1", PoolKey: "qla_cn-gd_notapoolkey",
	}); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
		t.Fatalf("malformed prefix err = %v, want ErrPoolKeyNotFound", err)
	}
	if len(keys.queries) != 0 {
		t.Fatalf("malformed key must not reach the lookup: %v", keys.queries)
	}

	// TTL bounds: 59 s and 86401 s are rejected before any lookup; the
	// boundaries 60 s and 86400 s are accepted (the stub lookup then fails
	// with the generic pool key error).
	ttl := func(secs int64) *time.Duration { d := time.Duration(secs) * time.Second; return &d }
	for _, secs := range []int64{59, 86401} {
		svc := newSessionUnitService(t, stubTxBeginner{}, &stubPoolKeys{}, &stubDeployments{}, defaultUnitRouter(t), now)
		if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
			AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc", TTL: ttl(secs),
		}); !errors.Is(err, tokenflow.ErrInvalidInput) {
			t.Fatalf("ttl %ds err = %v, want ErrInvalidInput", secs, err)
		}
	}
	for _, secs := range []int64{60, 86400} {
		boundary := &stubPoolKeys{err: endpointkeys.ErrPoolKeyNotFound}
		svc := newSessionUnitService(t, stubTxBeginner{}, boundary, &stubDeployments{}, defaultUnitRouter(t), now)
		if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
			AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc", TTL: ttl(secs),
		}); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
			t.Fatalf("ttl %ds err = %v, want ErrPoolKeyNotFound (boundary accepted)", secs, err)
		}
	}
}

func TestCreateSessionNoCapacityAndFailClosed(t *testing.T) {
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	ctx := context.Background()
	lookup := flowSessionLookup(t, "ek_1", "ct_1", "ag_1", "w_1", "cn-gd")
	in := tokenflow.SessionInput{AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc"}

	// No active deployment -> ErrNoCapacity, nothing written, nothing committed.
	tx := &recordingTx{}
	svc := newSessionUnitService(t, recordingBeginner{tx}, &stubPoolKeys{lookup: lookup}, &stubDeployments{}, defaultUnitRouter(t), now)
	if _, err := svc.CreateSession(ctx, in); !errors.Is(err, tokenflow.ErrNoCapacity) {
		t.Fatalf("no-capacity err = %v, want ErrNoCapacity", err)
	}
	if len(tx.sqls) != 0 || tx.commit {
		t.Fatalf("no-capacity must not write or commit: sqls=%d commit=%v", len(tx.sqls), tx.commit)
	}

	// A deployment reported from another region is an admission invariant
	// violation (the lister query lied about its region filter), not a
	// capacity condition: contract integrity error (500), never NO_CAPACITY.
	other := &stubDeployments{refs: []tokenflow.PoolDeploymentRef{
		{ID: "pd_x", RegionID: "us-east", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
	}}
	tx = &recordingTx{}
	svc = newSessionUnitService(t, recordingBeginner{tx}, &stubPoolKeys{lookup: lookup}, other, defaultUnitRouter(t), now)
	if _, err := svc.CreateSession(ctx, in); !errors.Is(err, endpointkeys.ErrPoolContractInvalid) {
		t.Fatalf("cross-region deployment err = %v, want ErrPoolContractInvalid (500, not NO_CAPACITY)", err)
	}
	if len(tx.sqls) != 0 || tx.commit {
		t.Fatalf("cross-region admission must not write: sqls=%d commit=%v", len(tx.sqls), tx.commit)
	}

	// A service without the lookup or the lister fails closed.
	plain := newSessionUnitService(t, stubTxBeginner{}, nil, nil, nil, now)
	if _, err := plain.CreateSession(ctx, in); !errors.Is(err, tokenflow.ErrSessionNotConfigured) {
		t.Fatalf("unconfigured err = %v, want ErrSessionNotConfigured", err)
	}
	// B4-02: a service without the strategy router fails closed too (every
	// session must be routed — a missing router is misconfiguration, never
	// an implicit first-deployment fallback).
	noRouter := newSessionUnitService(t, stubTxBeginner{}, &stubPoolKeys{lookup: lookup}, &stubDeployments{}, nil, now)
	if _, err := noRouter.CreateSession(ctx, in); !errors.Is(err, tokenflow.ErrSessionNotConfigured) {
		t.Fatalf("router-less err = %v, want ErrSessionNotConfigured", err)
	}

	// A foreign (cross-agent/cross-wallet) key is the generic not-found error.
	foreign := &stubPoolKeys{lookup: flowSessionLookup(t, "ek_1", "ct_1", "ag_other", "w_other", "cn-gd")}
	if _, err := newSessionUnitService(t, stubTxBeginner{}, foreign, &stubDeployments{}, defaultUnitRouter(t), now).CreateSession(ctx, in); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
		t.Fatalf("foreign key err = %v, want ErrPoolKeyNotFound", err)
	}

	// A plan contract kind is ADMITTED past the kind gate (B2-04); with the
	// empty stub deployment list it then fails with ErrNoCapacity.
	plan := &stubPoolKeys{lookup: flowSessionLookup(t, "ek_1", "ct_1", "ag_1", "w_1", "cn-gd")}
	plan.lookup.Kind = tokencontract.KindPlan
	if _, err := newSessionUnitService(t, stubTxBeginner{}, plan, &stubDeployments{}, defaultUnitRouter(t), now).CreateSession(ctx, in); !errors.Is(err, tokenflow.ErrNoCapacity) {
		t.Fatalf("plan kind err = %v, want ErrNoCapacity (plan admitted past the kind gate, B2-04)", err)
	}
}

// TestCreateSessionLockedRecheck pins the TOCTOU fix: inside the session
// transaction the contract and the pool key row are re-verified under row
// locks (contracts before endpoint_keys, the revocation path's lock order),
// and every state change that a concurrent RevokePoolKey or rotation can
// commit is seen under the lock and rejected with the pre-transaction error
// mapping — no session row is written, nothing is committed.
func TestCreateSessionLockedRecheck(t *testing.T) {
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	ctx := context.Background()
	lookup := flowSessionLookup(t, "ek_1", "ct_1", "ag_1", "w_1", "cn-gd")
	dep := tokenflow.PoolDeploymentRef{ID: "pd_1", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"}
	in := tokenflow.SessionInput{AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc"}

	newEnv := func(contract, key pgx.Row) (*recordingTx, *tokenflow.Service) {
		tx := &recordingTx{rows: []pgx.Row{contract, key}}
		svc := newSessionUnitService(t, recordingBeginner{tx}, &stubPoolKeys{lookup: lookup},
			&stubDeployments{refs: []tokenflow.PoolDeploymentRef{dep}}, defaultUnitRouter(t), now)
		return tx, svc
	}
	noInsert := func(t *testing.T, tx *recordingTx) {
		t.Helper()
		for i, s := range tx.sqls {
			if strings.Contains(s, "INSERT INTO token_sessions") {
				t.Fatalf("statement %d wrote a session row: %q", i, s)
			}
		}
		if tx.commit {
			t.Fatal("transaction committed")
		}
	}

	t.Run("contract vanished under lock", func(t *testing.T) {
		tx, svc := newEnv(queuedRow{err: pgx.ErrNoRows}, nil)
		_, err := svc.CreateSession(ctx, in)
		if !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
			t.Fatalf("err = %v, want ErrPoolKeyNotFound", err)
		}
		if len(tx.sqls) != 1 || !strings.Contains(tx.sqls[0], "FROM contracts") {
			t.Fatalf("statements = %v, want the contract lock only", tx.sqls)
		}
		noInsert(t, tx)
	})

	t.Run("key revoked or expired under lock", func(t *testing.T) {
		for name, row := range map[string]pgx.Row{
			"revoked": lockedKeyRow("ek_1", "ct_1", true, false, now),
			"expired": lockedKeyRow("ek_1", "ct_1", false, true, now),
			"gone":    queuedRow{err: pgx.ErrNoRows},
		} {
			t.Run(name, func(t *testing.T) {
				tx, svc := newEnv(lockedContractRow("ct_1", tokencontract.KindFlow, true), row)
				_, err := svc.CreateSession(ctx, in)
				if !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
					t.Fatalf("err = %v, want ErrPoolKeyNotFound (no oracle)", err)
				}
				if len(tx.sqls) != 2 {
					t.Fatalf("statements = %d, want both locks", len(tx.sqls))
				}
				noInsert(t, tx)
			})
		}
	})

	t.Run("plan kind under lock requires the plan_quotas row", func(t *testing.T) {
		// Plan is admitted past the kind gate (B2-04): the transaction then
		// locks the plan_quotas row. A signed plan without one is data
		// corruption — integrity failure, nothing written.
		tx, svc := newEnv(lockedContractRow("ct_1", tokencontract.KindPlan, true),
			queuedRow{err: pgx.ErrNoRows})
		_, err := svc.CreateSession(ctx, in)
		if !errors.Is(err, endpointkeys.ErrPoolContractInvalid) {
			t.Fatalf("err = %v, want ErrPoolContractInvalid", err)
		}
		noInsert(t, tx)
		if len(tx.sqls) != 2 || !strings.Contains(tx.sqls[1], "FROM plan_quotas") {
			t.Fatalf("statements = %v, want the contract lock then the plan_quotas lock", tx.sqls)
		}
	})

	t.Run("contract unsigned under lock is an integrity failure", func(t *testing.T) {
		tx, svc := newEnv(lockedContractRow("ct_1", tokencontract.KindFlow, false),
			lockedKeyRow("ek_1", "ct_1", false, false, now))
		_, err := svc.CreateSession(ctx, in)
		if !errors.Is(err, endpointkeys.ErrPoolContractInvalid) {
			t.Fatalf("err = %v, want ErrPoolContractInvalid (500)", err)
		}
		noInsert(t, tx)
	})
}

// TestCreateSessionPlanAdmission pins the plan session admission (B2-04,
// DESIGN.md §4.1): inside the session transaction the plan_quotas row is
// locked BETWEEN the contracts row lock and the endpoint_keys row lock, an
// expired (valid_until <= now) or refunded plan rejects new sessions, and
// at/over the signed max_concurrency the session is rejected with
// ErrPlanConcurrentLimitExceeded (409 NO_CAPACITY on the endpoint). Nothing
// is written or committed on any rejection.
func TestCreateSessionPlanAdmission(t *testing.T) {
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	ctx := context.Background()
	lookup := planSessionLookup(t, "ek_1", "ct_1", "ag_1", "w_1", "cn-gd")
	dep := tokenflow.PoolDeploymentRef{ID: "pd_1", NodeID: "nd_1", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"}
	in := tokenflow.SessionInput{AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc"}

	newEnv := func(pq pgx.Row, active int64) (*recordingTx, *tokenflow.Service) {
		// The admission-context row + calendar read are only consumed by the
		// subtest that admits; the rejecting subtests stop before the gate.
		tx := &recordingTx{rows: []pgx.Row{
			lockedContractRow("ct_1", tokencontract.KindPlan, true),
			pq,
			queuedRow{cols: []any{active}},
			planLockedKeyRow("ek_1", "ct_1"),
			queuedRow{err: pgx.ErrNoRows},
			queuedRow{err: pgx.ErrNoRows},
			queuedRow{err: pgx.ErrNoRows},
			admissionContextRow("nd_1", "cn-gd"),
			queuedRow{cols: []any{int64(1)}},
		}, queryRows: []pgx.Rows{emptyCalendarRows()}}
		svc := newSessionUnitService(t, recordingBeginner{tx}, &stubPoolKeys{lookup: lookup},
			&stubDeployments{refs: []tokenflow.PoolDeploymentRef{dep}}, defaultUnitRouter(t), now)
		return tx, svc
	}
	noInsert := func(t *testing.T, tx *recordingTx) {
		t.Helper()
		for i, s := range tx.sqls {
			if strings.Contains(s, "INSERT INTO token_sessions") {
				t.Fatalf("statement %d wrote a session row: %q", i, s)
			}
		}
		if tx.commit {
			t.Fatal("transaction committed")
		}
	}

	t.Run("expired plan rejects new sessions", func(t *testing.T) {
		tx, svc := newEnv(planQuotasRow("ct_1", pgtype.Timestamptz{Time: now, Valid: true}, 2, false, false, now), 0)
		_, err := svc.CreateSession(ctx, in)
		if !errors.Is(err, tokenflow.ErrPlanNotServiceable) {
			t.Fatalf("err = %v, want ErrPlanNotServiceable", err)
		}
		noInsert(t, tx)
		if len(tx.sqls) != 2 || !strings.Contains(tx.sqls[1], "FROM plan_quotas") {
			t.Fatalf("statements = %v, want the contract lock then the plan_quotas lock", tx.sqls)
		}
	})

	t.Run("refunded plan rejects new sessions", func(t *testing.T) {
		tx, svc := newEnv(planQuotasRow("ct_1", pgtype.Timestamptz{Time: now.AddDate(0, 0, 30), Valid: true}, 2, true, false, now), 0)
		_, err := svc.CreateSession(ctx, in)
		if !errors.Is(err, tokenflow.ErrPlanNotServiceable) {
			t.Fatalf("err = %v, want ErrPlanNotServiceable", err)
		}
		noInsert(t, tx)
	})

	// B4-02 (deliberate behaviour change over B2): a THROTTLED plan (hard_stop
	// exhausted) rejects new sessions at creation with the same
	// INVALID_STATE_TRANSITION error — B2 admitted and 429'd per request
	// instead. The rejection happens under the plan_quotas lock, before the
	// endpoint_keys lock, so nothing else is read or written.
	t.Run("throttled plan rejects new sessions (B4-02)", func(t *testing.T) {
		tx, svc := newEnv(planQuotasRow("ct_1", pgtype.Timestamptz{Time: now.AddDate(0, 0, 30), Valid: true}, 2, false, true, now), 0)
		_, err := svc.CreateSession(ctx, in)
		if !errors.Is(err, tokenflow.ErrPlanNotServiceable) {
			t.Fatalf("err = %v, want ErrPlanNotServiceable", err)
		}
		noInsert(t, tx)
		if len(tx.sqls) != 2 || !strings.Contains(tx.sqls[1], "FROM plan_quotas") {
			t.Fatalf("statements = %v, want the contract lock then the plan_quotas lock", tx.sqls)
		}
	})

	t.Run("at max_concurrency rejects with ErrPlanConcurrentLimitExceeded", func(t *testing.T) {
		tx, svc := newEnv(planQuotasRow("ct_1", pgtype.Timestamptz{Time: now.AddDate(0, 0, 30), Valid: true}, 2, false, false, now), 2)
		_, err := svc.CreateSession(ctx, in)
		if !errors.Is(err, tokenflow.ErrPlanConcurrentLimitExceeded) {
			t.Fatalf("err = %v, want ErrPlanConcurrentLimitExceeded", err)
		}
		noInsert(t, tx)
		// The active-session count was read under the plan_quotas lock with
		// the admission time as the expiry boundary.
		if len(tx.sqls) != 3 || !strings.Contains(tx.sqls[2], "FROM token_sessions") {
			t.Fatalf("statements = %v, want contract lock, plan_quotas lock, active count", tx.sqls)
		}
		if tx.args[2][0] != "ct_1" || tx.args[2][1] != (pgtype.Timestamptz{Time: now, Valid: true}) {
			t.Fatalf("count args = %v, want ct_1/now", tx.args[2])
		}
	})

	t.Run("under max_concurrency admits in plan lock order", func(t *testing.T) {
		tx, svc := newEnv(planQuotasRow("ct_1", pgtype.Timestamptz{Time: now.AddDate(0, 0, 30), Valid: true}, 2, false, false, now), 1)
		ttl := time.Hour
		res, err := svc.CreateSession(ctx, tokenflow.SessionInput{
			AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc", TTL: &ttl,
		})
		if err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		if res.ContractID != "ct_1" || res.PoolKeyID != "ek_1" || res.DeploymentID != "pd_1" {
			t.Fatalf("result ids = %+v", res)
		}
		// One transaction: contracts lock -> plan_quotas lock -> active
		// count -> endpoint_keys lock -> node admission (row lock + calendar
		// read) -> session row (with the B4-02 routing snapshot) -> created
		// event -> route.selected event -> audit.
		if len(tx.sqls) != 15 || len(tx.args) != 15 || !tx.commit {
			t.Fatalf("transaction = %d statements committed=%v, want 15 committed", len(tx.sqls), tx.commit)
		}
		if !strings.Contains(tx.sqls[0], "FROM contracts") || !strings.Contains(tx.sqls[0], "FOR UPDATE") {
			t.Fatalf("statement 0 = %q, want the contracts row lock", tx.sqls[0])
		}
		if !strings.Contains(tx.sqls[1], "FROM plan_quotas") || !strings.Contains(tx.sqls[1], "FOR UPDATE") {
			t.Fatalf("statement 1 = %q, want the plan_quotas row lock", tx.sqls[1])
		}
		if !strings.Contains(tx.sqls[2], "FROM token_sessions") {
			t.Fatalf("statement 2 = %q, want the active session count", tx.sqls[2])
		}
		if !strings.Contains(tx.sqls[3], "FROM endpoint_keys") || !strings.Contains(tx.sqls[3], "FOR UPDATE") {
			t.Fatalf("statement 3 = %q, want the endpoint_keys row lock", tx.sqls[3])
		}
		if !strings.Contains(tx.sqls[4], "FROM route_preferences") || !strings.Contains(tx.sqls[5], "FROM board_snapshots") ||
			!strings.Contains(tx.sqls[6], "FROM token_sessions") {
			t.Fatalf("statements 4-6 = %q, want preference, snapshot and previous offer reads", tx.sqls[4:7])
		}
		if !strings.Contains(tx.sqls[7], "FROM nodes n") || !strings.Contains(tx.sqls[7], "FOR UPDATE OF n") {
			t.Fatalf("statement 7 = %q, want the node admission row lock", tx.sqls[7])
		}
		if !strings.Contains(tx.sqls[8], "FROM node_availability") {
			t.Fatalf("statement 8 = %q, want the node calendar read", tx.sqls[8])
		}
		if !strings.Contains(tx.sqls[9], "INSERT INTO token_sessions") ||
			!strings.Contains(tx.sqls[10], "INSERT INTO events") ||
			!strings.Contains(tx.sqls[11], "INSERT INTO events") ||
			!strings.Contains(tx.sqls[12], "INSERT INTO audit_log") ||
			!strings.Contains(tx.sqls[13], "INSERT INTO route_changes") ||
			!strings.Contains(tx.sqls[14], "INSERT INTO audit_log") {
			t.Fatalf("statement order = %q", tx.sqls)
		}
		if tx.args[1][0] != "ct_1" {
			t.Fatalf("plan_quotas lock target = %v, want ct_1", tx.args[1])
		}
		if tx.args[7][1] != "nd_1" || tx.args[8][0] != "nd_1" {
			t.Fatalf("admission targets = %v / %v, want nd_1 (the deployment's node)", tx.args[7], tx.args[8])
		}
		row := tx.args[9]
		if row[9] != "cheapest" {
			t.Fatalf("session row strategy = %v, want cheapest (the default)", row[9])
		}
		if sc, ok := row[10].([]byte); !ok || !strings.Contains(string(sc), `"deployment_id":"pd_1"`) {
			t.Fatalf("session row score_components = %q, want the pd_1 snapshot", row[10])
		}
		if txt, ok := row[12].(pgtype.Text); !ok || txt.String == "" {
			t.Fatalf("session row offer_id = %v, want the selected offer id", row[12])
		}
		routeEvent := tx.args[11]
		if routeEvent[0] != "w_1" || routeEvent[1] != tokenflow.EventRouteSelected {
			t.Fatalf("route.selected owner/type = %v / %v", routeEvent[0], routeEvent[1])
		}
		routePayload, ok := routeEvent[2].([]byte)
		if !ok || strings.Contains(string(routePayload), res.SessionKey) {
			t.Fatalf("route.selected payload leaked the session key: %s", routePayload)
		}
		for _, want := range []string{`"session_id":"` + res.SessionID + `"`, `"contract_id":"ct_1"`,
			`"deployment_id":"pd_1"`, `"strategy":"cheapest"`} {
			if !strings.Contains(string(routePayload), want) {
				t.Fatalf("route.selected payload missing %s: %s", want, routePayload)
			}
		}
	})
}

// selfUseWindowRows is a ListNodeCalendarWindows result with one declared
// ad-hoc self_use window covering [start, end) (the §6.15 owner-use gate:
// admission outcome self_use, never allowed).
func selfUseWindowRows(nodeID string, start, end time.Time) *queuedRows {
	return &queuedRows{rows: []queuedRow{{cols: []any{
		"av_1", nodeID, "u_1", "self_use", "", "", "",
		pgtype.Timestamptz{Time: start, Valid: true},
		pgtype.Timestamptz{Time: end, Valid: true},
		"declared", int32(0),
		pgtype.Timestamptz{}, pgtype.Timestamptz{},
	}}}}
}

// TestCreateSessionRouterAdmission pins the B4-02 router wiring inside the
// session transaction: ALL candidate node rows are locked before selection
// (deterministic deployment-id order), a calendar-rejected candidate is
// simply not selected, none-admitted and all-vanished are
// ErrCalendarNoCapacity (409) — never the 503 of the empty pool — and the
// client strategy rides the session row and the route.selected event.
func TestCreateSessionRouterAdmission(t *testing.T) {
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	ctx := context.Background()
	lookup := flowSessionLookup(t, "ek_1", "ct_1", "ag_1", "w_1", "cn-gd")
	in := tokenflow.SessionInput{AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc"}
	noInsert := func(t *testing.T, tx *recordingTx) {
		t.Helper()
		for i, s := range tx.sqls {
			if strings.Contains(s, "INSERT INTO token_sessions") {
				t.Fatalf("statement %d wrote a session row: %q", i, s)
			}
		}
		if tx.commit {
			t.Fatal("transaction committed")
		}
	}

	t.Run("calendar-rejected candidate is not selected, the other admits", func(t *testing.T) {
		// pd_a's node is in owner use (a declared self_use window covering
		// the session window); pd_b's platform node admits. BOTH node rows
		// are locked before the selection (B4-02: lock all candidates).
		tx := &recordingTx{rows: []pgx.Row{
			lockedContractRow("ct_1", tokencontract.KindFlow, true),
			lockedKeyRow("ek_1", "ct_1", false, false, now),
			queuedRow{err: pgx.ErrNoRows},
			queuedRow{err: pgx.ErrNoRows},
			queuedRow{err: pgx.ErrNoRows},
			admissionContextRowFull("nd_a", "cn-gd", "active", "u_a", "community", false),
			admissionContextRowFull("nd_b", "cn-gd", "active", "", "platform", false),
			queuedRow{cols: []any{int64(1)}},
		}, queryRows: []pgx.Rows{
			selfUseWindowRows("nd_a", now.Add(-time.Minute), now.Add(30*time.Minute)),
			emptyCalendarRows(),
		}}
		svc := newSessionUnitService(t, recordingBeginner{tx}, &stubPoolKeys{lookup: lookup},
			&stubDeployments{refs: []tokenflow.PoolDeploymentRef{
				{ID: "pd_b", NodeID: "nd_b", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
				{ID: "pd_a", NodeID: "nd_a", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
			}}, defaultUnitRouter(t), now)
		res, err := svc.CreateSession(ctx, in)
		if err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		if res.DeploymentID != "pd_b" {
			t.Fatalf("deployment = %q, want pd_b (pd_a's node is in owner use)", res.DeploymentID)
		}
		// Both candidate node rows were locked in deployment-id order
		// (pd_a before pd_b) before the selection.
		if len(tx.sqls) != 15 || !tx.commit {
			t.Fatalf("transaction = %d statements committed=%v, want 15 committed", len(tx.sqls), tx.commit)
		}
		if tx.args[5][1] != "nd_a" || tx.args[6][0] != "nd_a" {
			t.Fatalf("first candidate targets = %v / %v, want nd_a (deployment-id order)", tx.args[5][1], tx.args[6][0])
		}
		if tx.args[7][1] != "nd_b" || tx.args[8][0] != "nd_b" {
			t.Fatalf("second candidate targets = %v / %v, want nd_b (locked too, though it wins)", tx.args[7][1], tx.args[8][0])
		}
		if tx.args[9][3] != "pd_b" {
			t.Fatalf("session row deployment = %v, want pd_b", tx.args[9][3])
		}
	})

	t.Run("none admitted -> ErrCalendarNoCapacity, nothing written", func(t *testing.T) {
		tx := &recordingTx{rows: []pgx.Row{
			lockedContractRow("ct_1", tokencontract.KindFlow, true),
			lockedKeyRow("ek_1", "ct_1", false, false, now),
			queuedRow{err: pgx.ErrNoRows},
			queuedRow{err: pgx.ErrNoRows},
			queuedRow{err: pgx.ErrNoRows},
			admissionContextRowFull("nd_a", "cn-gd", "active", "u_a", "community", false),
		}, queryRows: []pgx.Rows{
			selfUseWindowRows("nd_a", now.Add(-time.Minute), now.Add(30*time.Minute)),
		}}
		svc := newSessionUnitService(t, recordingBeginner{tx}, &stubPoolKeys{lookup: lookup},
			&stubDeployments{refs: []tokenflow.PoolDeploymentRef{
				{ID: "pd_a", NodeID: "nd_a", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
			}}, defaultUnitRouter(t), now)
		_, err := svc.CreateSession(ctx, in)
		if !errors.Is(err, tokenflow.ErrCalendarNoCapacity) {
			t.Fatalf("err = %v, want ErrCalendarNoCapacity (409, never the 503 of the empty pool)", err)
		}
		noInsert(t, tx)
	})

	t.Run("all node rows vanished under lock -> ErrCalendarNoCapacity", func(t *testing.T) {
		// The lister saw a deployment pre-transaction; its node row vanished
		// before the lock. A vanished candidate is simply not admitted —
		// with none left, this is the 409 none-admitted case, not the 503
		// empty-pool case (the deployment DID exist when listed).
		tx := &recordingTx{rows: []pgx.Row{
			lockedContractRow("ct_1", tokencontract.KindFlow, true),
			lockedKeyRow("ek_1", "ct_1", false, false, now),
			queuedRow{err: pgx.ErrNoRows},
			queuedRow{err: pgx.ErrNoRows},
			queuedRow{err: pgx.ErrNoRows},
			queuedRow{err: pgx.ErrNoRows},
		}}
		svc := newSessionUnitService(t, recordingBeginner{tx}, &stubPoolKeys{lookup: lookup},
			&stubDeployments{refs: []tokenflow.PoolDeploymentRef{
				{ID: "pd_a", NodeID: "nd_a", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
			}}, defaultUnitRouter(t), now)
		_, err := svc.CreateSession(ctx, in)
		if !errors.Is(err, tokenflow.ErrCalendarNoCapacity) {
			t.Fatalf("err = %v, want ErrCalendarNoCapacity", err)
		}
		noInsert(t, tx)
		if len(tx.sqls) != 6 {
			t.Fatalf("statements = %d, want contract, key, preference, snapshot, previous offer, the vanished node lock", len(tx.sqls))
		}
	})

	t.Run("client strategy rides the session row and the event", func(t *testing.T) {
		tx := &recordingTx{rows: []pgx.Row{
			lockedContractRow("ct_1", tokencontract.KindFlow, true),
			lockedKeyRow("ek_1", "ct_1", false, false, now),
			queuedRow{err: pgx.ErrNoRows},
			queuedRow{err: pgx.ErrNoRows},
			queuedRow{err: pgx.ErrNoRows},
			admissionContextRow("nd_1", "cn-gd"),
			queuedRow{cols: []any{int64(1)}},
		}, queryRows: []pgx.Rows{emptyCalendarRows()}}
		svc := newSessionUnitService(t, recordingBeginner{tx}, &stubPoolKeys{lookup: lookup},
			&stubDeployments{refs: []tokenflow.PoolDeploymentRef{
				{ID: "pd_1", NodeID: "nd_1", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
			}}, defaultUnitRouter(t), now)
		res, err := svc.CreateSession(ctx, tokenflow.SessionInput{
			AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc", Strategy: "strongest",
		})
		if err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		if res.Strategy != "strongest" {
			t.Fatalf("result strategy = %q, want strongest (the client choice)", res.Strategy)
		}
		if tx.args[7][9] != "strongest" {
			t.Fatalf("session row strategy = %v, want strongest", tx.args[7][9])
		}
		routePayload, ok := tx.args[9][2].([]byte)
		if !ok || !strings.Contains(string(routePayload), `"strategy":"strongest"`) {
			t.Fatalf("route.selected payload = %q, want strategy strongest", tx.args[9][2])
		}
	})
}

func TestCreateSessionHappyPathUnit(t *testing.T) {
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	ctx := context.Background()
	lookup := flowSessionLookup(t, "ek_1", "ct_1", "ag_1", "w_1", "cn-gd")
	dep := tokenflow.PoolDeploymentRef{ID: "pd_1", NodeID: "nd_1", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"}
	keys := &stubPoolKeys{lookup: lookup}
	deps := &stubDeployments{refs: []tokenflow.PoolDeploymentRef{dep}}
	tx := &recordingTx{rows: []pgx.Row{
		lockedContractRow("ct_1", tokencontract.KindFlow, true),
		lockedKeyRow("ek_1", "ct_1", false, false, now),
		queuedRow{err: pgx.ErrNoRows},
		queuedRow{err: pgx.ErrNoRows},
		queuedRow{err: pgx.ErrNoRows},
		admissionContextRow("nd_1", "cn-gd"),
		queuedRow{cols: []any{int64(1)}},
	}, queryRows: []pgx.Rows{emptyCalendarRows()}}
	svc := newSessionUnitService(t, recordingBeginner{tx}, keys, deps, defaultUnitRouter(t), now)

	ttl := 2 * time.Hour
	res, err := svc.CreateSession(ctx, tokenflow.SessionInput{
		AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc", TTL: &ttl,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// Result shape.
	if res.SessionID == "" || !strings.HasPrefix(res.SessionID, "ts_") {
		t.Fatalf("session id = %q, want ts_...", res.SessionID)
	}
	if res.ContractID != "ct_1" || res.PoolKeyID != "ek_1" || res.DeploymentID != "pd_1" {
		t.Fatalf("result ids = %+v", res)
	}
	if res.SessionKey == "" || !strings.HasPrefix(res.SessionKey, "qls_cn-gd_") {
		t.Fatalf("session key = %q, want qls_cn-gd_ prefix", res.SessionKey)
	}
	if res.Last4 != res.SessionKey[len(res.SessionKey)-4:] {
		t.Fatalf("last4 = %q, want suffix of the key", res.Last4)
	}
	if res.Model != "DeepSeek-V4.1-Flash" || res.Region != "cn-gd" {
		t.Fatalf("model/region = %q/%q", res.Model, res.Region)
	}
	// Node URL: <deployment id>.<region>.ep.ql.example, underscores become
	// DNS-safe hyphens (tunnel.LeaseLabel).
	if res.NodeURL != "https://pd-1.cn-gd.ep.ql.example" {
		t.Fatalf("node url = %q", res.NodeURL)
	}
	if !res.ExpiresAt.Equal(now.Add(2*time.Hour)) || res.TTLSeconds != 7200 {
		t.Fatalf("expires = %v ttl = %d, want now+2h/7200", res.ExpiresAt, res.TTLSeconds)
	}
	// B4-02: the result carries the routing outcome. The default strategy
	// resolves to "cheapest"; the single candidate is priced at the
	// contract's pinned usage price (1000.000000 per 1M out, no TOU
	// schedule -> per-1k 1.000000, rounded 6 places) with no degradation.
	if res.Strategy != "cheapest" {
		t.Fatalf("strategy = %q, want cheapest (the default)", res.Strategy)
	}
	if len(res.ScoreComponents) != 1 || res.ScoreComponents[0].DeploymentID != "pd_1" ||
		res.ScoreComponents[0].Score != "1.000000" {
		t.Fatalf("score components = %+v, want the priced pd_1 snapshot", res.ScoreComponents)
	}
	if len(res.ScoreComponents[0].Terms) != 0 {
		t.Fatalf("cheapest terms = %v, want none (the score IS the per-1k price)", res.ScoreComponents[0].Terms)
	}
	if len(res.Reasons) != 0 {
		t.Fatalf("reasons = %+v, want none (a fully-scored selection)", res.Reasons)
	}

	// The lookup ran with the SHA-256 of the presented pool key.
	if len(keys.queries) != 1 {
		t.Fatalf("lookup calls = %d, want 1", len(keys.queries))
	}
	sum := sha256.Sum256([]byte("qlk_cn-gd_abc"))
	if !bytes.Equal(keys.queries[0].keyHash, sum[:]) {
		t.Fatalf("lookup hash = %x, want sha256(pool key)", keys.queries[0].keyHash)
	}

	// Admission queried the contract's region + signed workload.
	if len(deps.calls) != 1 || deps.calls[0].regionID != "cn-gd" ||
		deps.calls[0].recipeID != "rc-12" || deps.calls[0].model != "DeepSeek-V4.1-Flash" {
		t.Fatalf("admission calls = %+v", deps.calls)
	}

	// One transaction: contract lock, key lock, node admission (row lock +
	// calendar read — the B3-04 calendar gate, B4-02: ALL candidates
	// locked), session row (with the routing snapshot), created event,
	// route.selected event, audit — then commit (the FOR UPDATE reads
	// serialize the insert against a concurrent RevokePoolKey, which takes
	// the same locks in the same order).
	if len(tx.sqls) != 13 || len(tx.args) != 13 || !tx.commit {
		t.Fatalf("transaction = %d statements committed=%v, want 13 committed", len(tx.sqls), tx.commit)
	}
	if !strings.Contains(tx.sqls[0], "FROM contracts") || !strings.Contains(tx.sqls[0], "FOR UPDATE") {
		t.Fatalf("first statement = %q, want the contracts row lock", tx.sqls[0])
	}
	if !strings.Contains(tx.sqls[1], "FROM endpoint_keys") || !strings.Contains(tx.sqls[1], "FOR UPDATE") {
		t.Fatalf("second statement = %q, want the endpoint_keys row lock", tx.sqls[1])
	}
	if !strings.Contains(tx.sqls[2], "FROM route_preferences") || !strings.Contains(tx.sqls[3], "FROM board_snapshots") ||
		!strings.Contains(tx.sqls[4], "FROM token_sessions") {
		t.Fatalf("statements 2-4 = %q, want preference, snapshot and previous offer reads", tx.sqls[2:5])
	}
	if !strings.Contains(tx.sqls[5], "FROM nodes n") || !strings.Contains(tx.sqls[5], "FOR UPDATE OF n") {
		t.Fatalf("statement 5 = %q, want the node admission row lock", tx.sqls[5])
	}
	if !strings.Contains(tx.sqls[6], "FROM node_availability") {
		t.Fatalf("statement 6 = %q, want the node calendar read", tx.sqls[6])
	}
	if !strings.Contains(tx.sqls[7], "INSERT INTO token_sessions") ||
		!strings.Contains(tx.sqls[8], "INSERT INTO events") ||
		!strings.Contains(tx.sqls[9], "INSERT INTO events") ||
		!strings.Contains(tx.sqls[10], "INSERT INTO audit_log") ||
		!strings.Contains(tx.sqls[11], "INSERT INTO route_changes") ||
		!strings.Contains(tx.sqls[12], "INSERT INTO audit_log") {
		t.Fatalf("statement order = %q", tx.sqls)
	}
	if tx.args[5][1] != "nd_1" {
		t.Fatalf("admission target = %v, want nd_1 (the deployment's node)", tx.args[5])
	}
	if tx.args[6][0] != "nd_1" {
		t.Fatalf("calendar read target = %v, want nd_1", tx.args[6])
	}
	row := tx.args[7]
	keySum := sha256.Sum256([]byte(res.SessionKey))
	if row[0] != res.SessionID || row[1] != "ct_1" || row[2] != "ek_1" || row[3] != "pd_1" {
		t.Fatalf("session row ids = %v", row[:4])
	}
	if h, ok := row[4].([]byte); !ok || !bytes.Equal(h, keySum[:]) {
		t.Fatalf("session row hash = %v, want sha256(session key)", row[4])
	}
	if row[5] != res.Last4 || row[6] != "cn-gd" {
		t.Fatalf("session row last4/region = %v / %v", row[5], row[6])
	}
	// The B4-02 routing snapshot (migration 0029): the resolved strategy and
	// the exact-decimal top-3 score snapshot + reasons as JSONB.
	if row[9] != "cheapest" {
		t.Fatalf("session row strategy = %v, want cheapest (the default)", row[9])
	}
	scoreSnapshot, ok := row[10].([]byte)
	if !ok {
		t.Fatalf("session row score_components type = %T, want []byte (JSONB)", row[10])
	}
	if !strings.Contains(string(scoreSnapshot), `"deployment_id":"pd_1"`) ||
		!strings.Contains(string(scoreSnapshot), `"score":"1.000000"`) {
		t.Fatalf("session row score_components = %s, want the pd_1 snapshot with the per-1k price", scoreSnapshot)
	}
	reasonsSnapshot, ok := row[11].([]byte)
	if !ok || string(reasonsSnapshot) != "[]" {
		t.Fatalf("session row reasons = %q, want [] (a fully-scored selection)", row[11])
	}

	// The created event: documented payload fields, no key material.
	// (InsertEvent Exec args: wallet, type, payload, created_at, agent.)
	event := tx.args[8]
	if event[0] != "w_1" || event[1] != tokenflow.EventSessionCreated {
		t.Fatalf("event owner/type = %v / %v", event[0], event[1])
	}
	agent, ok := event[4].(pgtype.Text)
	if !ok || !agent.Valid || agent.String != "ag_1" {
		t.Fatalf("event agent = %v, want ag_1", event[4])
	}
	payload, ok := event[2].([]byte)
	if !ok || strings.Contains(string(payload), res.SessionKey) {
		t.Fatalf("event payload leaked the session key: %s", payload)
	}
	for _, want := range []string{`"contract_id":"ct_1"`, `"session_id":"` + res.SessionID + `"`,
		`"pool_key_id":"ek_1"`, `"deployment_id":"pd_1"`, `"region":"cn-gd"`} {
		if !strings.Contains(string(payload), want) {
			t.Fatalf("event payload missing %s: %s", want, payload)
		}
	}

	// The route.selected event (B4-02): the routing evidence, wallet-scoped,
	// no key material.
	routeEvent := tx.args[9]
	if routeEvent[0] != "w_1" || routeEvent[1] != tokenflow.EventRouteSelected {
		t.Fatalf("route.selected owner/type = %v / %v", routeEvent[0], routeEvent[1])
	}
	routePayload, ok := routeEvent[2].([]byte)
	if !ok || strings.Contains(string(routePayload), res.SessionKey) {
		t.Fatalf("route.selected payload leaked the session key: %s", routePayload)
	}
	for _, want := range []string{`"session_id":"` + res.SessionID + `"`, `"contract_id":"ct_1"`,
		`"deployment_id":"pd_1"`, `"strategy":"cheapest"`} {
		if !strings.Contains(string(routePayload), want) {
			t.Fatalf("route.selected payload missing %s: %s", want, routePayload)
		}
	}

	// The audit: action + hash digest, never the plaintext.
	// (InsertAuditLog Exec args: agent, user, action, digest, result, ledger_seq, created_at.)
	audit := tx.args[10]
	agentCol, ok := audit[0].(pgtype.Text)
	if !ok || !agentCol.Valid || agentCol.String != "ag_1" {
		t.Fatalf("audit agent = %v, want ag_1", audit[0])
	}
	if audit[2] != tokenflow.EventSessionCreated {
		t.Fatalf("audit action = %v, want %s", audit[2], tokenflow.EventSessionCreated)
	}
	resultCol, ok := audit[4].(pgtype.Text)
	if !ok || !resultCol.Valid || resultCol.String != res.SessionID {
		t.Fatalf("audit result = %v, want %s", audit[4], res.SessionID)
	}
	if d, ok := audit[3].([]byte); !ok || !bytes.Equal(d, keySum[:]) {
		t.Fatalf("audit digest = %v, want sha256(session key)", audit[3])
	}

	// Nowhere in the transaction may the plaintext appear.
	for _, a := range tx.args {
		for _, v := range a {
			if s, ok := v.(string); ok && strings.Contains(s, res.SessionKey) {
				t.Fatalf("plaintext session key in a string arg: %q", s)
			}
			if b, ok := v.([]byte); ok && bytes.Contains(b, []byte(res.SessionKey)) {
				t.Fatal("plaintext session key in a byte arg")
			}
		}
	}
}

func TestRedactSessionResponse(t *testing.T) {
	const key = "qls_cn-gd_UNIT_TEST_SHOW_ONCE_SECRET_0123456789"
	body := []byte(`{"session_id":"ts_1","session_key":"` + key + `","model":"DeepSeek-V4.1-Flash"}`)

	// Session create path: session_key replaced, other fields kept.
	req := httptest.NewRequest(http.MethodPost, "/v1/token/sessions", nil)
	out := tokenflow.RedactSessionResponse(req, http.StatusCreated, body)
	if out == nil || strings.Contains(string(out), key) {
		t.Fatalf("redaction failed: %s", out)
	}
	if !strings.Contains(string(out), `"[REDACTED]"`) || !strings.Contains(string(out), `"ts_1"`) {
		t.Fatalf("redacted body = %s, want [REDACTED] and the other fields", out)
	}

	// Unparseable body on the session path is dropped (fail-closed).
	if got := tokenflow.RedactSessionResponse(req, http.StatusCreated, []byte(`{nope`)); got != nil {
		t.Fatalf("unparseable body must be dropped, got %s", got)
	}

	// Other paths and methods are untouched.
	other := httptest.NewRequest(http.MethodPost, "/v1/token-contracts", nil)
	if got := tokenflow.RedactSessionResponse(other, http.StatusCreated, body); string(got) != string(body) {
		t.Fatalf("other path must be untouched: %s", got)
	}
	get := httptest.NewRequest(http.MethodGet, "/v1/token/sessions", nil)
	if got := tokenflow.RedactSessionResponse(get, http.StatusOK, body); string(got) != string(body) {
		t.Fatalf("GET must be untouched: %s", got)
	}

	// A body without session_key is untouched.
	if got := tokenflow.RedactSessionResponse(req, http.StatusCreated, []byte(`{"session_id":"ts_1"}`)); string(got) != `{"session_id":"ts_1"}` {
		t.Fatalf("no-key body must be untouched: %s", got)
	}
}
