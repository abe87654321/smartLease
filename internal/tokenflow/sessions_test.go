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
	"github.com/ql/compute-lease/internal/pricing"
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
// queries (and Commit/Rollback) are overridden.
type recordingTx struct {
	pgx.Tx // embedded: unoverridden methods must not be called
	sqls   []string
	args   [][]any
	commit bool
}

func (r *recordingTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	r.sqls = append(r.sqls, sql)
	r.args = append(r.args, args)
	return pgconn.CommandTag{}, nil
}
func (r *recordingTx) Commit(context.Context) error   { r.commit = true; return nil }
func (r *recordingTx) Rollback(context.Context) error { return nil }

type recordingBeginner struct{ tx *recordingTx }

func (b recordingBeginner) Begin(context.Context) (pgx.Tx, error) { return b.tx, nil }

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

func newSessionUnitService(t *testing.T, begin tokenflow.TxBeginner, keys tokenflow.PoolKeyLookup, deps tokenflow.DeploymentLister, now time.Time) *tokenflow.Service {
	t.Helper()
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := tokenflow.NewService(begin, pricing.DefaultCatalog(), platform, tokenflow.Config{
		Now:      func() time.Time { return now },
		PoolKeys: keys, Deployments: deps,
	})
	if err != nil {
		t.Fatalf("tokenflow.NewService: %v", err)
	}
	return svc
}

// flowSessionLookup builds a verified pool key view as the endpoint key
// service would return it for a signed flow contract.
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
	svc := newSessionUnitService(t, stubTxBeginner{}, &stubPoolKeys{}, &stubDeployments{}, now)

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

	// A malformed pool key is indistinguishable from an unknown key (no
	// oracle) and never reaches the lookup.
	keys := &stubPoolKeys{}
	svc = newSessionUnitService(t, stubTxBeginner{}, keys, &stubDeployments{}, now)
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
		svc := newSessionUnitService(t, stubTxBeginner{}, &stubPoolKeys{}, &stubDeployments{}, now)
		if _, err := svc.CreateSession(ctx, tokenflow.SessionInput{
			AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc", TTL: ttl(secs),
		}); !errors.Is(err, tokenflow.ErrInvalidInput) {
			t.Fatalf("ttl %ds err = %v, want ErrInvalidInput", secs, err)
		}
	}
	for _, secs := range []int64{60, 86400} {
		boundary := &stubPoolKeys{err: endpointkeys.ErrPoolKeyNotFound}
		svc := newSessionUnitService(t, stubTxBeginner{}, boundary, &stubDeployments{}, now)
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
	svc := newSessionUnitService(t, recordingBeginner{tx}, &stubPoolKeys{lookup: lookup}, &stubDeployments{}, now)
	if _, err := svc.CreateSession(ctx, in); !errors.Is(err, tokenflow.ErrNoCapacity) {
		t.Fatalf("no-capacity err = %v, want ErrNoCapacity", err)
	}
	if len(tx.sqls) != 0 || tx.commit {
		t.Fatalf("no-capacity must not write or commit: sqls=%d commit=%v", len(tx.sqls), tx.commit)
	}

	// A deployment reported from another region is rejected fail-closed
	// (the lister is trusted, but the admission stays region-pinned).
	other := &stubDeployments{refs: []tokenflow.PoolDeploymentRef{
		{ID: "pd_x", RegionID: "us-east", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
	}}
	tx = &recordingTx{}
	svc = newSessionUnitService(t, recordingBeginner{tx}, &stubPoolKeys{lookup: lookup}, other, now)
	if _, err := svc.CreateSession(ctx, in); !errors.Is(err, tokenflow.ErrNoCapacity) {
		t.Fatalf("cross-region deployment err = %v, want ErrNoCapacity", err)
	}
	if len(tx.sqls) != 0 || tx.commit {
		t.Fatalf("cross-region admission must not write: sqls=%d commit=%v", len(tx.sqls), tx.commit)
	}

	// A service without the lookup or the lister fails closed.
	plain := newSessionUnitService(t, stubTxBeginner{}, nil, nil, now)
	if _, err := plain.CreateSession(ctx, in); !errors.Is(err, tokenflow.ErrSessionNotConfigured) {
		t.Fatalf("unconfigured err = %v, want ErrSessionNotConfigured", err)
	}

	// A foreign (cross-agent/cross-wallet) key is the generic not-found error.
	foreign := &stubPoolKeys{lookup: flowSessionLookup(t, "ek_1", "ct_1", "ag_other", "w_other", "cn-gd")}
	if _, err := newSessionUnitService(t, stubTxBeginner{}, foreign, &stubDeployments{}, now).CreateSession(ctx, in); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
		t.Fatalf("foreign key err = %v, want ErrPoolKeyNotFound", err)
	}

	// A non-flow contract kind is rejected (plan lands in B2).
	plan := &stubPoolKeys{lookup: flowSessionLookup(t, "ek_1", "ct_1", "ag_1", "w_1", "cn-gd")}
	plan.lookup.Kind = tokencontract.KindPlan
	if _, err := newSessionUnitService(t, stubTxBeginner{}, plan, &stubDeployments{}, now).CreateSession(ctx, in); !errors.Is(err, tokenflow.ErrSessionContractKind) {
		t.Fatalf("plan kind err = %v, want ErrSessionContractKind", err)
	}
}

func TestCreateSessionHappyPathUnit(t *testing.T) {
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	ctx := context.Background()
	lookup := flowSessionLookup(t, "ek_1", "ct_1", "ag_1", "w_1", "cn-gd")
	dep := tokenflow.PoolDeploymentRef{ID: "pd_1", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"}
	keys := &stubPoolKeys{lookup: lookup}
	deps := &stubDeployments{refs: []tokenflow.PoolDeploymentRef{dep}}
	tx := &recordingTx{}
	svc := newSessionUnitService(t, recordingBeginner{tx}, keys, deps, now)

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

	// One transaction: session row, event, audit — then commit.
	if len(tx.sqls) != 3 || len(tx.args) != 3 || !tx.commit {
		t.Fatalf("transaction = %d statements committed=%v, want 3 committed", len(tx.sqls), tx.commit)
	}
	if !strings.Contains(tx.sqls[0], "INSERT INTO token_sessions") ||
		!strings.Contains(tx.sqls[1], "INSERT INTO events") ||
		!strings.Contains(tx.sqls[2], "INSERT INTO audit_log") {
		t.Fatalf("statement order = %q", tx.sqls)
	}
	row := tx.args[0]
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

	// The event: documented payload fields, no key material.
	// (InsertEvent Exec args: wallet, type, payload, created_at, agent.)
	event := tx.args[1]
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

	// The audit: action + hash digest, never the plaintext.
	// (InsertAuditLog Exec args: agent, user, action, digest, result, ledger_seq, created_at.)
	audit := tx.args[2]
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
