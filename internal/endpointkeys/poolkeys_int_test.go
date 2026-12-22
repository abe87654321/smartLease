package endpointkeys_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/endpointkeys"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

// signedFlowFixture is a region/wallet/agent/policy chain with one fully
// signed flow token contract, created and signed through the real
// tokenflow service so the contract row is exactly what B1-04 writes.
type signedFlowFixture struct {
	agentID      string
	walletID     string
	contractID   string
	lesseePriv   ed25519.PrivateKey
	contract     tokencontract.TokenContract
	contractHash string
}

// poolTestPolicy is an approved policy body for a wallet currency.
func poolTestPolicy(agentID, currency string) policy.Policy {
	return policy.Policy{
		Agent:    agentID,
		Version:  1,
		Currency: currency,
		Caps: policy.Caps{
			SpendPerLeaseMax:       "200.00",
			SpendPerMonthMax:       "3000.00",
			UsagePerLeasePerDayMax: "50.00",
			MaxConcurrentLeases:    2,
		},
		Renewal: policy.Renewal{
			Mode:                           "auto",
			RenewPeriodDays:                1,
			MaxCostPerRenewal:              "80.00",
			IfLastPeriodActualCostPerDayLe: "69.00",
			IfSLARolling7dGe:               "0.99",
			StopAfter:                      "2027-01-31",
		},
	}
}

// seedSignedFlowContract seeds the full owner chain for suffix in regionID
// and creates + signs one flow token contract through tokenflow.
func seedSignedFlowContract(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix, regionID, currency string, now time.Time) signedFlowFixture {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, $2, 'UTC', 'CN', true) ON CONFLICT DO NOTHING`, regionID, currency); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	userID := "u_" + suffix
	walletID := "w_" + suffix
	agentID := "ag_" + suffix
	policyID := "pol_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, created_at) VALUES ($1, $2)`, userID, now); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO wallets (id, user_id, region_id, currency, balance, held)
		VALUES ($1, $2, $3, $4, 1000, 0)`, walletID, userID, regionID, currency); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'pool key test agent', $3, $4, 'active', $5)`,
		agentID, walletID, []byte(pub), auth.KeyFingerprint(pub), now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	pol := poolTestPolicy(agentID, currency)
	body, hash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatalf("canonical policy: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6)`, policyID, pol.Version, agentID, string(body), hash[:], now); err != nil {
		t.Fatalf("seed policy: %v", err)
	}

	clockNow := now
	flowSvc, err := tokenflow.NewService(pool, pricing.DefaultCatalog(), poolPlatformSigner(t), tokenflow.Config{
		Now: func() time.Time { return clockNow },
	})
	if err != nil {
		t.Fatalf("tokenflow.NewService: %v", err)
	}
	res, err := flowSvc.CreateFlow(ctx, tokenflow.CreateInput{
		AgentID: agentID, WalletID: walletID, Region: regionID, RecipeID: "rc-12",
	})
	if err != nil {
		t.Fatalf("CreateFlow: %v", err)
	}
	signed := res.Contract
	if err := tokencontract.SignAsLessee(&signed, priv, now); err != nil {
		t.Fatalf("SignAsLessee: %v", err)
	}
	if _, err := flowSvc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: agentID, WalletID: walletID, LesseeSig: signed.Signatures.LesseeAgent.Sig,
	}); err != nil {
		t.Fatalf("Sign flow contract: %v", err)
	}
	return signedFlowFixture{
		agentID: agentID, walletID: walletID, contractID: res.ContractID,
		lesseePriv: priv, contract: signed, contractHash: res.ContractHash,
	}
}

func poolPlatformSigner(t *testing.T) contract.Signer {
	t.Helper()
	signer, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// newPoolIntService builds the endpoint key service bound to a mutable clock.
func newPoolIntService(t *testing.T, pool *pgxpool.Pool, now *time.Time) *endpointkeys.Service {
	t.Helper()
	svc, err := endpointkeys.NewService(pool, endpointkeys.Config{
		Now:            func() time.Time { return *now },
		EndpointDomain: "ep.ql.example",
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

// seedPoolDeploymentAndSessions inserts a dedicated pool node deployment and
// the given token sessions (expiresAt relative to now) bound to poolKeyID.
func seedPoolDeploymentAndSessions(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix, contractID, poolKeyID string, now time.Time, sessionExpires ...time.Time) {
	t.Helper()
	nodeID := "node_pool_" + suffix
	depID := "pd_" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, last_heartbeat)
		VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'cloud', 'platform', 'ed25519:poolnode', 'active', $2)`,
		nodeID, now); err != nil {
		t.Fatalf("seed node: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO pool_deployments (id, node_id, region_id, node_class, recipe_id, model, status, created_at, updated_at)
		VALUES ($1, $2, 'cn-gd', 'dgx-spark-128g', 'rc-12', 'DeepSeek-V4.1-Flash', 'active', $3, $3)`,
		depID, nodeID, now); err != nil {
		t.Fatalf("seed pool deployment: %v", err)
	}
	for i, exp := range sessionExpires {
		id := fmt.Sprintf("ts_%s_%d", suffix, i)
		keyHash := sha256.Sum256([]byte(id))
		if _, err := pool.Exec(ctx, `INSERT INTO token_sessions (id, contract_id, pool_key_id, deployment_id, session_key_hash, last4, region_id, created_at, expires_at, revoked_at)
			VALUES ($1, $2, $3, $4, $5, 'aaaa', 'cn-gd', $6, $7, NULL)`,
			id, contractID, poolKeyID, depID, keyHash[:], now, exp); err != nil {
			t.Fatalf("seed token session: %v", err)
		}
	}
}

// seedPlanContract inserts a raw kind-plan contract row (lessee/lessor
// signatures and ledger_seq set when signed) plus — unless omitQuotas — a
// plan_quotas row with the given lifetime (validUntil / refundedAt nil =
// not set). The pool key paths check the contract row and the plan_quotas
// row (not the contract body), so a minimal valid body JSON suffices. A
// plan_quotas row exists only for a SIGNED plan (the sign tx creates it
// atomically with the signatures — 0023 makes valid_until NOT NULL, so an
// unsigned seed must pass omitQuotas=true).
func seedPlanContract(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id, walletID, agentID string, signed bool, validUntil, refundedAt *time.Time, now time.Time, omitQuotas bool) {
	t.Helper()
	if !signed && !omitQuotas {
		t.Fatal("seedPlanContract: an unsigned plan has no plan_quotas row (omitQuotas must be true)")
	}
	var sigBytes []byte
	var ledgerSeq any
	if signed {
		sigBytes = []byte{1, 2, 3}
		ledgerSeq = int64(1)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash, lessee_sig, lessor_sig, ledger_seq)
		VALUES ($1, NULL, 'plan', $2, $3, 'cn-gd', $4::jsonb, $5, $6, $6, $7)`,
		id, walletID, agentID, `{"contract_id":"`+id+`"}`, make([]byte, 32), sigBytes, ledgerSeq); err != nil {
		t.Fatalf("seed plan contract: %v", err)
	}
	if omitQuotas {
		return
	}
	var refundAmount any
	if refundedAt != nil {
		refundAmount = "500.00"
	}
	if _, err := pool.Exec(ctx, `INSERT INTO plan_quotas (contract_id, tokens_in_total, tokens_out_total, tokens_cache_total,
		tokens_in_remaining, tokens_out_remaining, tokens_cache_remaining, valid_until, max_concurrency, max_context,
		overflow_policy, price, currency, purchased_at, refunded_at, refund_amount)
		VALUES ($1, 200000000, 10000000, 40000000, 200000000, 10000000, 40000000, $2, 2, 300000,
		'flow', 500.00, 'CNY', $3, $4, $5)`,
		id, validUntil, now, refundedAt, refundAmount); err != nil {
		t.Fatalf("seed plan_quotas: %v", err)
	}
}

// assertNoPlaintext verifies that none of the rows written by the pool key
// lifecycle contain the plaintext key (SI-9 style, pool scope).
func assertNoPoolPlaintext(t *testing.T, ctx context.Context, pool *pgxpool.Pool, plaintext, walletID, agentID string) {
	t.Helper()
	for _, query := range []string{
		`SELECT count(*) FROM endpoint_keys WHERE row_to_json(endpoint_keys)::text LIKE '%' || $1 || '%'`,
		`SELECT count(*) FROM events WHERE wallet_id = $2 AND payload::text LIKE '%' || $1 || '%'`,
		`SELECT count(*) FROM audit_log WHERE agent_id = $2 AND (coalesce(result,'') LIKE '%' || $1 || '%' OR coalesce(encode(params_digest,'hex'),'') LIKE '%' || $1 || '%')`,
	} {
		var leaks int
		args := []any{plaintext}
		switch {
		case strings.Contains(query, "wallet_id = $2"):
			args = append(args, walletID)
		case strings.Contains(query, "agent_id = $2"):
			args = append(args, agentID)
		}
		if err := pool.QueryRow(ctx, query, args...).Scan(&leaks); err != nil {
			t.Fatalf("scan leak query: %v", err)
		}
		if leaks != 0 {
			t.Fatalf("plaintext pool key leaked into DB: %s", query)
		}
	}
}

// TestInt_PoolKeysCreateRotateListRevoke covers the full pool key lifecycle
// on a signed flow contract: show-once create with hash-only storage,
// rotation with overlap, metadata-only listing, and immediate idempotent
// revocation — with lease keys staying fully isolated.
func TestInt_PoolKeysCreateRotateListRevoke(t *testing.T) {
	ctx := context.Background()
	pool := openEndpointTestPool(t)
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("pk_%d", time.Now().UnixNano())
	f := seedSignedFlowContract(t, ctx, pool, suffix, "cn-gd", "CNY", now)
	other := seedSignedFlowContract(t, ctx, pool, suffix+"_other", "cn-gd", "CNY", now)
	svc := newPoolIntService(t, pool, &now)

	create := func(overlap *time.Duration) endpointkeys.PoolKeyCreateResult {
		t.Helper()
		res, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
			ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID, Overlap: overlap,
		})
		if err != nil {
			t.Fatalf("CreatePoolKey: %v", err)
		}
		return res
	}

	// Create: plaintext returned once; the DB row is hash + last4 with the
	// pool scope pinned (scope_kind flow, contract_id set, lease_id NULL).
	first := create(nil)
	if !strings.HasPrefix(first.APIKey, "qlk_cn-gd_") || !strings.HasPrefix(first.KeyID, "ek_") ||
		first.Last4 != first.APIKey[len(first.APIKey)-4:] || first.ScopeKind != "flow" ||
		first.ContractID != f.contractID || first.Region != "cn-gd" || !first.CreatedAt.Equal(now) ||
		first.ExpiresAt != nil || first.OverlapSeconds != int64(endpointkeys.DefaultOverlap/time.Second) ||
		len(first.RotatedKeyIDs) != 0 {
		t.Fatalf("first create = %+v", first)
	}
	sum := sha256.Sum256([]byte(first.APIKey))
	var rowText string
	var scopeKind, dbContractID string
	var leaseID sql.NullString
	if err := pool.QueryRow(ctx, `SELECT row_to_json(endpoint_keys)::text, scope_kind, contract_id, lease_id
		FROM endpoint_keys WHERE id = $1`, first.KeyID).Scan(&rowText, &scopeKind, &dbContractID, &leaseID); err != nil {
		t.Fatalf("query pool key row: %v", err)
	}
	if scopeKind != "flow" || dbContractID != f.contractID || leaseID.Valid {
		t.Fatalf("pool key row scope=%q contract=%q lease=%v, want flow scope on the contract with no lease", scopeKind, dbContractID, leaseID)
	}
	if strings.Contains(rowText, first.APIKey) {
		t.Fatal("endpoint_keys row contains the plaintext pool key")
	}
	var storedHash []byte
	var storedLast4 string
	if err := pool.QueryRow(ctx, `SELECT key_hash, last4 FROM endpoint_keys WHERE id = $1`, first.KeyID).
		Scan(&storedHash, &storedLast4); err != nil {
		t.Fatalf("query stored hash: %v", err)
	}
	if !bytes.Equal(storedHash, sum[:]) || storedLast4 != first.Last4 {
		t.Fatal("stored key material is not sha256 + last4")
	}
	assertNoPoolPlaintext(t, ctx, pool, first.APIKey, f.walletID, f.agentID)

	// Events/audit carry the additive contract_id + scope_kind and no secret.
	var issuedEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.issued'
		AND payload->>'key_id' = $1 AND payload->>'contract_id' = $2 AND payload->>'scope_kind' = 'flow'`,
		first.KeyID, f.contractID).Scan(&issuedEvents); err != nil || issuedEvents != 1 {
		t.Fatalf("endpoint.issued pool events = %d err=%v", issuedEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE payload->>'key_id' = $1 AND payload ? 'api_key'`, first.KeyID).
		Scan(&issuedEvents); err != nil || issuedEvents != 0 {
		t.Fatalf("endpoint event payload carries api_key: %d", issuedEvents)
	}
	var issuedAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'endpoint.issued' AND result = $2`,
		f.agentID, first.KeyID).Scan(&issuedAudits); err != nil || issuedAudits != 1 {
		t.Fatalf("endpoint.issued audits = %d err=%v", issuedAudits, err)
	}

	// Rotation: default overlap shortens the old key; the event carries the
	// contract scope and the rotated id.
	now = now.Add(10 * time.Minute)
	second := create(nil)
	if len(second.RotatedKeyIDs) != 1 || second.RotatedKeyIDs[0] != first.KeyID {
		t.Fatalf("rotation result = %+v", second)
	}
	var oldExpires time.Time
	if err := pool.QueryRow(ctx, `SELECT expires_at FROM endpoint_keys WHERE id = $1`, first.KeyID).Scan(&oldExpires); err != nil {
		t.Fatal(err)
	}
	wantExpiry := now.Add(endpointkeys.DefaultOverlap)
	if !oldExpires.UTC().Equal(wantExpiry) {
		t.Fatalf("old pool key expires_at = %v, want %v", oldExpires.UTC(), wantExpiry)
	}
	var rotatedEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.key_rotated'
		AND payload->>'key_id' = $1 AND payload->>'contract_id' = $2 AND payload->>'scope_kind' = 'flow'
		AND payload->'rotated_key_ids' @> to_jsonb($3::text) AND payload->>'overlap_seconds' = '3600'`,
		second.KeyID, f.contractID, first.KeyID).Scan(&rotatedEvents); err != nil || rotatedEvents != 1 {
		t.Fatalf("endpoint.key_rotated pool events = %d err=%v", rotatedEvents, err)
	}
	var rotatedAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'endpoint.key_rotated' AND result = $2`,
		f.agentID, second.KeyID).Scan(&rotatedAudits); err != nil || rotatedAudits != 1 {
		t.Fatalf("endpoint.key_rotated audits = %d err=%v", rotatedAudits, err)
	}

	// Zero overlap expires every other active pool key immediately, including
	// the one shortened by the previous rotation.
	now = now.Add(time.Minute)
	zero := time.Duration(0)
	third := create(&zero)
	wantRotated := []string{first.KeyID, second.KeyID}
	sort.Strings(wantRotated) // rotated ids are returned sorted, not in creation order
	if len(third.RotatedKeyIDs) != 2 || third.RotatedKeyIDs[0] != wantRotated[0] || third.RotatedKeyIDs[1] != wantRotated[1] {
		t.Fatalf("zero-overlap rotation = %+v", third)
	}

	// List: metadata only (no plaintext, no hash), ordered, status computed.
	list, err := svc.ListPoolKeys(ctx, endpointkeys.ListPoolKeysInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("ListPoolKeys: %v", err)
	}
	if list.ContractID != f.contractID || list.ScopeKind != "flow" || list.Region != "cn-gd" || len(list.Keys) != 3 {
		t.Fatalf("pool key list = %+v", list)
	}
	if list.Keys[0].ID != first.KeyID || list.Keys[0].Status != "expired" ||
		list.Keys[1].ID != second.KeyID || list.Keys[1].Status != "expired" ||
		list.Keys[2].ID != third.KeyID || list.Keys[2].Status != "active" {
		t.Fatalf("pool key list statuses = %+v", list.Keys)
	}
	rawList, _ := json.Marshal(list)
	if bytes.Contains(rawList, []byte(first.APIKey)) || bytes.Contains(rawList, []byte("key_hash")) {
		t.Fatalf("pool key list leaked secret material: %s", rawList)
	}

	// Cross-agent / unknown contract: identical 404-class error (no oracle).
	if _, err := svc.ListPoolKeys(ctx, endpointkeys.ListPoolKeysInput{
		ContractID: f.contractID, AgentID: other.agentID, WalletID: other.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractNotFound) {
		t.Fatalf("foreign ListPoolKeys err = %v, want ErrPoolContractNotFound", err)
	}
	if _, err := svc.ListPoolKeys(ctx, endpointkeys.ListPoolKeysInput{
		ContractID: "ct_missing", AgentID: f.agentID, WalletID: f.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractNotFound) {
		t.Fatalf("unknown ListPoolKeys err = %v, want ErrPoolContractNotFound", err)
	}
	if _, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: f.contractID, AgentID: other.agentID, WalletID: other.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractNotFound) {
		t.Fatalf("foreign CreatePoolKey err = %v, want ErrPoolContractNotFound", err)
	}
	if _, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: f.contractID, KeyID: third.KeyID, AgentID: other.agentID, WalletID: other.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractNotFound) {
		t.Fatalf("foreign RevokePoolKey err = %v, want ErrPoolContractNotFound", err)
	}

	// Frozen agent: create and list reject with ErrAgentNotActive.
	if _, err := pool.Exec(ctx, `UPDATE agents SET status = 'frozen' WHERE id = $1`, f.agentID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID,
	}); !errors.Is(err, endpointkeys.ErrAgentNotActive) {
		t.Fatalf("frozen CreatePoolKey err = %v, want ErrAgentNotActive", err)
	}
	if _, err := svc.ListPoolKeys(ctx, endpointkeys.ListPoolKeysInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID,
	}); !errors.Is(err, endpointkeys.ErrAgentNotActive) {
		t.Fatalf("frozen ListPoolKeys err = %v, want ErrAgentNotActive", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE agents SET status = 'active' WHERE id = $1`, f.agentID); err != nil {
		t.Fatal(err)
	}

	// Revoke: immediate, single event with the pool scope, idempotent replay.
	revoked, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: f.contractID, KeyID: third.KeyID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("RevokePoolKey: %v", err)
	}
	if revoked.Key.Status != "revoked" || revoked.Key.RevokedAt == nil || revoked.Idempotent {
		t.Fatalf("revoke result = %+v", revoked)
	}
	again, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: f.contractID, KeyID: third.KeyID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil || !again.Idempotent || !again.Key.RevokedAt.Equal(*revoked.Key.RevokedAt) {
		t.Fatalf("idempotent revoke = %+v err=%v", again, err)
	}
	var revokedEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.key_revoked'
		AND payload->>'key_id' = $1 AND payload->>'contract_id' = $2 AND payload->>'scope_kind' = 'flow' AND payload->>'reason' = 'revoked'`,
		third.KeyID, f.contractID).Scan(&revokedEvents); err != nil || revokedEvents != 1 {
		t.Fatalf("endpoint.key_revoked pool events = %d err=%v", revokedEvents, err)
	}
	var revokedAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'endpoint.key_revoked' AND result = $2`,
		f.agentID, third.KeyID).Scan(&revokedAudits); err != nil || revokedAudits != 1 {
		t.Fatalf("endpoint.key_revoked audits = %d err=%v", revokedAudits, err)
	}
	if _, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: f.contractID, KeyID: "ek_missing", AgentID: f.agentID, WalletID: f.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
		t.Fatalf("unknown key revoke err = %v, want ErrPoolKeyNotFound", err)
	}
	// A key of another contract is not visible under this contract (no oracle).
	if _, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: other.contractID, KeyID: third.KeyID, AgentID: other.agentID, WalletID: other.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
		t.Fatalf("cross-contract key revoke err = %v, want ErrPoolKeyNotFound", err)
	}

	// Lease isolation: lease keys are invisible to pool listing and lookup,
	// and pool keys are invisible to the lease endpoint.
	lease := seedEndpointLease(t, ctx, pool, suffix+"_lease", now, "active")
	leaseKey, err := svc.CreateKey(ctx, endpointkeys.CreateInput{
		LeaseID: lease.leaseID, AgentID: lease.agentID, WalletID: lease.walletID,
	})
	if err != nil {
		t.Fatalf("CreateKey lease: %v", err)
	}
	list, err = svc.ListPoolKeys(ctx, endpointkeys.ListPoolKeysInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range list.Keys {
		if k.ID == leaseKey.Key.ID {
			t.Fatalf("lease key %s leaked into the pool key list", leaseKey.Key.ID)
		}
	}
	endpoint, err := svc.GetEndpoint(ctx, endpointkeys.GetInput{
		LeaseID: lease.leaseID, AgentID: lease.agentID, WalletID: lease.walletID,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range endpoint.Keys {
		if k.ID == first.KeyID || k.ID == third.KeyID {
			t.Fatalf("pool key %s leaked into the lease endpoint", k.ID)
		}
	}
	leaseHash := sha256.Sum256([]byte(leaseKey.APIKey))
	if _, err := svc.LookupActivePoolKeyByHash(ctx, leaseHash[:], now); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
		t.Fatalf("lease key hash lookup err = %v, want ErrPoolKeyNotFound (lease scope excluded)", err)
	}
	assertNoPoolPlaintext(t, ctx, pool, leaseKey.APIKey, lease.walletID, lease.agentID)
}

// TestInt_PoolKeyRevokeCascadeRevokesActiveSessions pins the B1-01 rule: in
// the same transaction that revokes a pool key, every non-revoked, unexpired
// token session of the key is revoked with a token_session.revoked event;
// already-expired sessions are left untouched and emit no event.
func TestInt_PoolKeyRevokeCascadeRevokesActiveSessions(t *testing.T) {
	ctx := context.Background()
	pool := openEndpointTestPool(t)
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("pkcasc_%d", time.Now().UnixNano())
	f := seedSignedFlowContract(t, ctx, pool, suffix, "cn-gd", "CNY", now)
	svc := newPoolIntService(t, pool, &now)

	key, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey: %v", err)
	}
	activeSess := "ts_" + suffix + "_0"
	expiredSess := "ts_" + suffix + "_1"
	seedPoolDeploymentAndSessions(t, ctx, pool, suffix, f.contractID, key.KeyID, now,
		now.Add(30*time.Minute), now.Add(-time.Minute))

	revoked, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: f.contractID, KeyID: key.KeyID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("RevokePoolKey: %v", err)
	}
	if len(revoked.RevokedSessionIDs) != 1 || revoked.RevokedSessionIDs[0] != activeSess {
		t.Fatalf("cascade sessions = %v, want [%s]", revoked.RevokedSessionIDs, activeSess)
	}
	var activeRevoked sql.NullTime
	var expiredRevoked sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM token_sessions WHERE id = $1`, activeSess).Scan(&activeRevoked); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT revoked_at FROM token_sessions WHERE id = $1`, expiredSess).Scan(&expiredRevoked); err != nil {
		t.Fatal(err)
	}
	if !activeRevoked.Valid || !activeRevoked.Time.UTC().Equal(now) {
		t.Fatalf("active session revoked_at = %v valid=%v, want %v", activeRevoked.Time, activeRevoked.Valid, now)
	}
	if expiredRevoked.Valid {
		t.Fatalf("expired session was revoked: %v", expiredRevoked.Time)
	}
	var sessionEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'token_session.revoked'
		AND payload->>'contract_id' = $1 AND payload->>'session_id' = $2
		AND payload->>'pool_key_id' = $3 AND payload->>'reason' = 'pool_key_revoked'`,
		f.contractID, activeSess, key.KeyID).Scan(&sessionEvents); err != nil || sessionEvents != 1 {
		t.Fatalf("token_session.revoked events = %d err=%v", sessionEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'token_session.revoked'
		AND payload->>'session_id' = $1`, expiredSess).Scan(&sessionEvents); err != nil || sessionEvents != 0 {
		t.Fatalf("expired session emitted %d token_session.revoked events", sessionEvents)
	}
	var sessionAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'token_session.revoked' AND result = $2`,
		f.agentID, activeSess).Scan(&sessionAudits); err != nil || sessionAudits != 1 {
		t.Fatalf("token_session.revoked audits = %d err=%v", sessionAudits, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.key_revoked' AND payload->>'key_id' = $1`,
		key.KeyID).Scan(&sessionEvents); err != nil || sessionEvents != 1 {
		t.Fatalf("endpoint.key_revoked events = %d err=%v", sessionEvents, err)
	}

	// Replay: idempotent, no cascade on the second pass, no duplicate events.
	again, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: f.contractID, KeyID: key.KeyID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil || !again.Idempotent || len(again.RevokedSessionIDs) != 0 {
		t.Fatalf("idempotent cascade revoke = %+v err=%v", again, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'token_session.revoked'
		AND payload->>'session_id' = $1`, activeSess).Scan(&sessionEvents); err != nil || sessionEvents != 1 {
		t.Fatalf("duplicate token_session.revoked events = %d", sessionEvents)
	}
}

// TestInt_PoolKeyLookupActiveByHash pins the session-service lookup: an
// active flow key resolves to the signed contract metadata; unknown,
// revoked and expired keys all fail with the same generic not-found error
// (no existence oracle); a frozen agent is the only distinct rejection.
func TestInt_PoolKeyLookupActiveByHash(t *testing.T) {
	ctx := context.Background()
	pool := openEndpointTestPool(t)
	now := time.Date(2026, 12, 20, 6, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("pklookup_%d", time.Now().UnixNano())
	f := seedSignedFlowContract(t, ctx, pool, suffix, "cn-gd", "CNY", now)
	svc := newPoolIntService(t, pool, &now)

	key, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey: %v", err)
	}
	sum := sha256.Sum256([]byte(key.APIKey))
	lk, err := svc.LookupActivePoolKeyByHash(ctx, sum[:], now)
	if err != nil {
		t.Fatalf("LookupActivePoolKeyByHash: %v", err)
	}
	// BodyHash equality is checked separately below against a recomputation.
	if lk.KeyID != key.KeyID || lk.ContractID != f.contractID || lk.Kind != "flow" ||
		lk.ScopeKind != "flow" || lk.WalletID != f.walletID || lk.AgentID != f.agentID ||
		lk.RegionID != "cn-gd" || lk.Currency != "CNY" || lk.ExpiresAt != nil ||
		lk.Contract.Workload.Model != f.contract.Workload.Model || lk.Contract.Workload.RecipeID != "rc-12" ||
		lk.Contract.Pricing.Usage.PriceRef != f.contract.Pricing.Usage.PriceRef {
		t.Fatalf("lookup result = %+v", lk)
	}
	bodyHash, err := tokencontract.Hash(lk.Contract)
	if err != nil {
		t.Fatalf("Hash looked-up contract: %v", err)
	}
	if lk.BodyHash != bodyHash {
		t.Fatal("looked-up body hash mismatch")
	}
	if lk.Contract.ContractID != f.contractID || lk.Contract.Parties.Wallet != f.walletID ||
		lk.Contract.Parties.Agent != f.agentID {
		t.Fatalf("looked-up contract = %+v", lk.Contract)
	}

	// Unknown hash: generic not found.
	var unknown [32]byte
	if _, err := svc.LookupActivePoolKeyByHash(ctx, unknown[:], now); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
		t.Fatalf("unknown hash lookup err = %v, want ErrPoolKeyNotFound", err)
	}
	// Revoked key: same generic error (no oracle against unknown).
	if _, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: f.contractID, KeyID: key.KeyID, AgentID: f.agentID, WalletID: f.walletID,
	}); err != nil {
		t.Fatalf("RevokePoolKey: %v", err)
	}
	if _, err := svc.LookupActivePoolKeyByHash(ctx, sum[:], now); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
		t.Fatalf("revoked key lookup err = %v, want ErrPoolKeyNotFound", err)
	}
	// Expired key: same generic error.
	expires := now.Add(time.Minute)
	short, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID, ExpiresAt: &expires,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey short: %v", err)
	}
	shortHash := sha256.Sum256([]byte(short.APIKey))
	now = expires.Add(time.Millisecond)
	if _, err := svc.LookupActivePoolKeyByHash(ctx, shortHash[:], now); !errors.Is(err, endpointkeys.ErrPoolKeyNotFound) {
		t.Fatalf("expired key lookup err = %v, want ErrPoolKeyNotFound", err)
	}
	// Frozen agent: the one distinct rejection (403-class upstream). The key
	// is created while the agent is still active, then the agent is frozen.
	short2, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey: %v", err)
	}
	short2Hash := sha256.Sum256([]byte(short2.APIKey))
	if _, err := pool.Exec(ctx, `UPDATE agents SET status = 'frozen' WHERE id = $1`, f.agentID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.LookupActivePoolKeyByHash(ctx, short2Hash[:], now); !errors.Is(err, endpointkeys.ErrAgentNotActive) {
		t.Fatalf("frozen agent lookup err = %v, want ErrAgentNotActive", err)
	}
}

// TestInt_PoolKeysErrorBranches pins the remaining create/list rejections:
// unsigned (draft) contracts, plan serviceability rejections (B2-04: a
// signed plan admits pool keys, an expired/refunded plan does not),
// cross-agent invisibility, lease-kind invisibility, and the defensive
// region/currency consistency checks.
func TestInt_PoolKeysErrorBranches(t *testing.T) {
	ctx := context.Background()
	pool := openEndpointTestPool(t)
	now := time.Date(2026, 12, 20, 7, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("pkerr_%d", time.Now().UnixNano())
	f := seedSignedFlowContract(t, ctx, pool, suffix, "cn-gd", "CNY", now)
	other := seedSignedFlowContract(t, ctx, pool, suffix+"_other", "cn-gd", "CNY", now)
	svc := newPoolIntService(t, pool, &now)

	// Draft contract: create rejected (not signed), list still readable.
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
		VALUES ($1, NULL, 'flow', $2, $3, 'cn-gd', $4::jsonb, $5)`,
		"ct_draft_"+suffix, f.walletID, f.agentID, `{"contract_id":"ct_draft_`+suffix+`"}`, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	draftID := "ct_draft_" + suffix
	if _, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: draftID, AgentID: f.agentID, WalletID: f.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractUnsigned) {
		t.Fatalf("draft CreatePoolKey err = %v, want ErrPoolContractUnsigned", err)
	}
	list, err := svc.ListPoolKeys(ctx, endpointkeys.ListPoolKeysInput{
		ContractID: draftID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil || len(list.Keys) != 0 {
		t.Fatalf("draft ListPoolKeys = %+v err=%v, want empty list", list, err)
	}

	// Plan-kind contract (B2-04 admits signed plans): create succeeds with
	// the scope pinned to the contract kind and a NULL lease_id, and list
	// returns the key. The plan must be serviceable (not expired, not
	// refunded) — the plan_quotas row is checked under lock in the create
	// transaction.
	planID := "ct_plan_" + suffix
	planValid := now.AddDate(0, 0, 30)
	seedPlanContract(t, ctx, pool, planID, f.walletID, f.agentID, true, &planValid, nil, now, false)
	planKey, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: planID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("plan CreatePoolKey: %v", err)
	}
	if planKey.ScopeKind != "plan" || planKey.ContractID != planID || planKey.Region != "cn-gd" {
		t.Fatalf("plan pool key = %+v, want scope plan on %s in cn-gd", planKey, planID)
	}
	var planLeaseID sql.NullString
	if err := pool.QueryRow(ctx, `SELECT lease_id FROM endpoint_keys WHERE id = $1`, planKey.KeyID).Scan(&planLeaseID); err != nil {
		t.Fatalf("query plan pool key: %v", err)
	}
	if planLeaseID.Valid {
		t.Fatalf("plan pool key lease_id = %v, want NULL", planLeaseID)
	}
	planList, err := svc.ListPoolKeys(ctx, endpointkeys.ListPoolKeysInput{
		ContractID: planID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil || planList.ScopeKind != "plan" || len(planList.Keys) != 1 || planList.Keys[0].ID != planKey.KeyID {
		t.Fatalf("plan ListPoolKeys = %+v err=%v, want the one key with scope plan", planList, err)
	}

	// Cross-agent on the signed plan: identical generic not-found as an
	// unknown contract (no existence oracle) — create, list and revoke alike.
	if _, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: planID, AgentID: other.agentID, WalletID: other.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractNotFound) {
		t.Fatalf("foreign plan CreatePoolKey err = %v, want ErrPoolContractNotFound", err)
	}
	if _, err := svc.ListPoolKeys(ctx, endpointkeys.ListPoolKeysInput{
		ContractID: planID, AgentID: other.agentID, WalletID: other.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractNotFound) {
		t.Fatalf("foreign plan ListPoolKeys err = %v, want ErrPoolContractNotFound", err)
	}
	if _, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: planID, KeyID: planKey.KeyID, AgentID: other.agentID, WalletID: other.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractNotFound) {
		t.Fatalf("foreign plan RevokePoolKey err = %v, want ErrPoolContractNotFound", err)
	}

	// Unsigned plan (draft): create rejected as not signed; list stays
	// readable (empty) — the same semantics as a draft flow contract. No
	// plan_quotas row: the sign tx creates it atomically with the
	// signatures, so a draft never has one.
	planDraftID := "ct_plandraft_" + suffix
	seedPlanContract(t, ctx, pool, planDraftID, f.walletID, f.agentID, false, nil, nil, now, true)
	if _, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: planDraftID, AgentID: f.agentID, WalletID: f.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractUnsigned) {
		t.Fatalf("unsigned plan CreatePoolKey err = %v, want ErrPoolContractUnsigned", err)
	}
	if list, err := svc.ListPoolKeys(ctx, endpointkeys.ListPoolKeysInput{
		ContractID: planDraftID, AgentID: f.agentID, WalletID: f.walletID,
	}); err != nil || len(list.Keys) != 0 {
		t.Fatalf("unsigned plan ListPoolKeys = %+v err=%v, want empty list", list, err)
	}

	// Expired plan (valid_until <= now): new keys and rotations are rejected
	// fail closed (ErrPoolContractNotServiceable), while listing and
	// revocation stay available so the plan can be cleaned up. The boundary
	// is strict: valid_until exactly now counts as expired.
	expID := "ct_planexp_" + suffix
	seedPlanContract(t, ctx, pool, expID, f.walletID, f.agentID, true, &planValid, nil, now, false)
	expKey, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: expID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("pre-expiry CreatePoolKey: %v", err)
	}
	expiredUntil := now.Add(-time.Hour)
	if _, err := pool.Exec(ctx, `UPDATE plan_quotas SET valid_until = $1 WHERE contract_id = $2`,
		expiredUntil, expID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: expID, AgentID: f.agentID, WalletID: f.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractNotServiceable) {
		t.Fatalf("expired plan CreatePoolKey err = %v, want ErrPoolContractNotServiceable", err)
	}
	// Cross-agent on the EXPIRED plan: the generic not-found is identical to
	// an unknown contract — the ownership check runs before the
	// serviceability guard, so a foreign caller cannot distinguish "expired"
	// from "does not exist" (no serviceability oracle).
	for name, attempt := range map[string]func() error{
		"create": func() error {
			_, e := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
				ContractID: expID, AgentID: other.agentID, WalletID: other.walletID,
			})
			return e
		},
		"list": func() error {
			_, e := svc.ListPoolKeys(ctx, endpointkeys.ListPoolKeysInput{
				ContractID: expID, AgentID: other.agentID, WalletID: other.walletID,
			})
			return e
		},
		"revoke": func() error {
			_, e := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
				ContractID: expID, KeyID: expKey.KeyID, AgentID: other.agentID, WalletID: other.walletID,
			})
			return e
		},
	} {
		if err := attempt(); !errors.Is(err, endpointkeys.ErrPoolContractNotFound) {
			t.Fatalf("foreign expired plan %s err = %v, want ErrPoolContractNotFound (no serviceability oracle)", name, err)
		}
	}
	// Revoke and list keep working after expiry.
	if _, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: expID, KeyID: expKey.KeyID, AgentID: f.agentID, WalletID: f.walletID,
	}); err != nil {
		t.Fatalf("post-expiry RevokePoolKey: %v", err)
	}
	if list, err := svc.ListPoolKeys(ctx, endpointkeys.ListPoolKeysInput{
		ContractID: expID, AgentID: f.agentID, WalletID: f.walletID,
	}); err != nil || len(list.Keys) != 1 || list.Keys[0].Status != "revoked" {
		t.Fatalf("post-expiry ListPoolKeys = %+v err=%v, want the revoked key", list, err)
	}

	// Refunded plan: the same fail-closed rejection for new keys.
	refID := "ct_planref_" + suffix
	refundedAt := now
	seedPlanContract(t, ctx, pool, refID, f.walletID, f.agentID, true, &planValid, &refundedAt, now, false)
	if _, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: refID, AgentID: f.agentID, WalletID: f.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractNotServiceable) {
		t.Fatalf("refunded plan CreatePoolKey err = %v, want ErrPoolContractNotServiceable", err)
	}

	// Boundary: valid_until exactly now is expired (strictly after required).
	bndID := "ct_planbnd_" + suffix
	seedPlanContract(t, ctx, pool, bndID, f.walletID, f.agentID, true, &now, nil, now, false)
	if _, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: bndID, AgentID: f.agentID, WalletID: f.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractNotServiceable) {
		t.Fatalf("boundary (valid_until = now) CreatePoolKey err = %v, want ErrPoolContractNotServiceable", err)
	}

	// Signed plan without a plan_quotas row: data corruption (the sign tx
	// creates the row atomically) — fail closed as invalid contract data,
	// never as a serviceability or not-found error.
	noQID := "ct_plannoq_" + suffix
	seedPlanContract(t, ctx, pool, noQID, f.walletID, f.agentID, true, &planValid, nil, now, true)
	if _, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: noQID, AgentID: f.agentID, WalletID: f.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractInvalid) {
		t.Fatalf("no-quotas plan CreatePoolKey err = %v, want ErrPoolContractInvalid", err)
	}

	// Lease-kind contract id: invisible to the pool routes (kind pinning).
	lease := seedEndpointLease(t, ctx, pool, suffix+"_lease", now, "active")
	leaseContractID := "ct_" + suffix + "_lease"
	if _, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: leaseContractID, AgentID: lease.agentID, WalletID: lease.walletID,
	}); !errors.Is(err, endpointkeys.ErrPoolContractNotFound) {
		t.Fatalf("lease-kind CreatePoolKey err = %v, want ErrPoolContractNotFound", err)
	}

	// Region inconsistency (defensive, fail closed): the signed contract row
	// must agree with the wallet's region.
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('us-east', 'USD', 'America/New_York', 'US', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash, lessee_sig, lessor_sig, ledger_seq)
		VALUES ($1, NULL, 'flow', $2, $3, 'us-east', $4::jsonb, $5, $6, $6, 1)`,
		"ct_reg_"+suffix, f.walletID, f.agentID, `{"contract_id":"ct_reg_`+suffix+`"}`, make([]byte, 32), []byte{9, 9, 9}); err != nil {
		t.Fatal(err)
	}
	var regionErr error
	if _, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: "ct_reg_" + suffix, AgentID: f.agentID, WalletID: f.walletID,
	}); err == nil {
		t.Fatal("region-mismatched contract accepted")
	} else {
		regionErr = err
	}
	var mismatch *region.RegionMismatchError
	if !errors.As(regionErr, &mismatch) || mismatch.Expected != "cn-gd" || mismatch.Got != "us-east" {
		t.Fatalf("region mismatch err = %v, want RegionMismatchError cn-gd -> us-east", regionErr)
	}

	// Currency inconsistency (defensive, fail closed): the wallet currency
	// must agree with its region's registered currency.
	if _, err := pool.Exec(ctx, `UPDATE wallets SET currency = 'USD' WHERE id = $1`, f.walletID); err != nil {
		t.Fatal(err)
	}
	var currencyErr error
	if _, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID,
	}); err == nil {
		t.Fatal("currency-mismatched wallet accepted")
	} else {
		currencyErr = err
	}
	var curMismatch *money.CurrencyMismatchError
	if !errors.As(currencyErr, &curMismatch) {
		t.Fatalf("currency mismatch err = %v, want CurrencyMismatchError", currencyErr)
	}
}

// TestInt_PoolKeysConcurrentCreateRotate hammers one signed contract with
// concurrent creates and revocations; the row lock serializes them and every
// key lands with exactly one issued event and a unique hash.
func TestInt_PoolKeysConcurrentCreateRotate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool := openEndpointTestPool(t)
	now := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("pkrace_%d", time.Now().UnixNano())
	f := seedSignedFlowContract(t, ctx, pool, suffix, "cn-gd", "CNY", now)
	svc := newPoolIntService(t, pool, &now)

	seed, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("seed pool key: %v", err)
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	start := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 3; j++ {
				res, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
					ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID,
				})
				if err != nil {
					errCh <- fmt.Errorf("create: %w", err)
					return
				}
				if _, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
					ContractID: f.contractID, KeyID: res.KeyID, AgentID: f.agentID, WalletID: f.walletID,
				}); err != nil {
					errCh <- fmt.Errorf("revoke: %w", err)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		time.Sleep(2 * time.Millisecond)
		if _, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
			ContractID: f.contractID, KeyID: seed.KeyID, AgentID: f.agentID, WalletID: f.walletID,
		}); err != nil {
			errCh <- fmt.Errorf("revoke seed: %w", err)
		}
	}()
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent pool key operation failed: %v", err)
	}
	var totalKeys, issuedEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM endpoint_keys WHERE contract_id = $1 AND scope_kind = 'flow'`, f.contractID).Scan(&totalKeys); err != nil {
		t.Fatal(err)
	}
	if totalKeys != 13 {
		t.Fatalf("pool keys = %d, want 13 (1 seed + 12 concurrent)", totalKeys)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.issued' AND payload->>'contract_id' = $1`, f.contractID).Scan(&issuedEvents); err != nil {
		t.Fatal(err)
	}
	if issuedEvents != totalKeys {
		t.Fatalf("endpoint.issued events = %d, want one per key (%d)", issuedEvents, totalKeys)
	}
	var dupHashes int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM (SELECT key_hash FROM endpoint_keys WHERE contract_id = $1 GROUP BY key_hash HAVING count(*) > 1) d`, f.contractID).Scan(&dupHashes); err != nil {
		t.Fatal(err)
	}
	if dupHashes != 0 {
		t.Fatal("duplicate pool key hashes found")
	}
}

// TestInt_PoolKeysExplicitExpiry pins that a pool key with a past or missing
// expiry behaves like its lease counterpart for status computation.
func TestInt_PoolKeysExplicitExpiry(t *testing.T) {
	ctx := context.Background()
	pool := openEndpointTestPool(t)
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("pkexp_%d", time.Now().UnixNano())
	f := seedSignedFlowContract(t, ctx, pool, suffix, "cn-gd", "CNY", now)
	svc := newPoolIntService(t, pool, &now)

	expires := now.Add(30 * time.Minute)
	created, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID, ExpiresAt: &expires,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey with expiry: %v", err)
	}
	if created.ExpiresAt == nil || !created.ExpiresAt.Equal(expires) {
		t.Fatalf("created expiry = %+v", created.ExpiresAt)
	}
	var stored time.Time
	if err := pool.QueryRow(ctx, `SELECT expires_at FROM endpoint_keys WHERE id = $1`, created.KeyID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !stored.UTC().Equal(expires) {
		t.Fatalf("stored expires_at = %v, want %v", stored.UTC(), expires)
	}
	now = expires.Add(time.Millisecond)
	list, err := svc.ListPoolKeys(ctx, endpointkeys.ListPoolKeysInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil || len(list.Keys) != 1 || list.Keys[0].Status != "expired" {
		t.Fatalf("expired pool key list = %+v err=%v", list, err)
	}
	// An expired pool key can still be revoked (single event, idempotent).
	revoked, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: f.contractID, KeyID: created.KeyID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil || revoked.Key.Status != "revoked" || revoked.Idempotent {
		t.Fatalf("revoke expired = %+v err=%v", revoked, err)
	}
	again, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: f.contractID, KeyID: created.KeyID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil || !again.Idempotent {
		t.Fatalf("revoke expired replay = %+v err=%v", again, err)
	}
	var events int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'endpoint.key_revoked' AND payload->>'key_id' = $1 AND payload->>'reason' = 'revoked'`,
		created.KeyID).Scan(&events); err != nil || events != 1 {
		t.Fatalf("revoked events = %d err=%v", events, err)
	}
}

// TestInt_PoolKeyEventsHaveNoSecretAndHexMaterial double-checks that the
// issued/rotated/revoked event payloads for pool keys carry only ids,
// contract scope and last4 — no api_key field, no key hash, no plaintext.
func TestInt_PoolKeyEventsHaveNoSecretAndHexMaterial(t *testing.T) {
	ctx := context.Background()
	pool := openEndpointTestPool(t)
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("pksec_%d", time.Now().UnixNano())
	f := seedSignedFlowContract(t, ctx, pool, suffix, "cn-gd", "CNY", now)
	svc := newPoolIntService(t, pool, &now)

	key, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey: %v", err)
	}
	second, err := svc.CreatePoolKey(ctx, endpointkeys.PoolKeyCreateInput{
		ContractID: f.contractID, AgentID: f.agentID, WalletID: f.walletID,
	})
	if err != nil {
		t.Fatalf("CreatePoolKey second: %v", err)
	}
	if _, err := svc.RevokePoolKey(ctx, endpointkeys.RevokePoolKeyInput{
		ContractID: f.contractID, KeyID: second.KeyID, AgentID: f.agentID, WalletID: f.walletID,
	}); err != nil {
		t.Fatalf("RevokePoolKey: %v", err)
	}
	sum := sha256.Sum256([]byte(key.APIKey))
	hashHex := hex.EncodeToString(sum[:])
	for _, query := range []string{
		`SELECT count(*) FROM events WHERE wallet_id = $1 AND type IN ('endpoint.issued','endpoint.key_rotated','endpoint.key_revoked')
			AND (payload ? 'api_key' OR payload::text LIKE '%' || $2 || '%' OR payload::text LIKE '%' || $3 || '%')`,
	} {
		var leaks int
		if err := pool.QueryRow(ctx, query, f.walletID, key.APIKey, hashHex).Scan(&leaks); err != nil {
			t.Fatal(err)
		}
		if leaks != 0 {
			t.Fatalf("pool key event payload leaked secret material: %s", query)
		}
	}
	// The key hash itself must never appear in events or audit rows.
	for _, query := range []string{
		`SELECT count(*) FROM events WHERE payload::text LIKE '%' || $1 || '%'`,
		`SELECT count(*) FROM audit_log WHERE encode(coalesce(params_digest, '\x'::bytea), 'hex') LIKE '%' || $1 || '%' AND result LIKE 'ek_%'`,
	} {
		var leaks int
		if err := pool.QueryRow(ctx, query, hashHex).Scan(&leaks); err != nil {
			t.Fatal(err)
		}
		if leaks != 0 {
			t.Fatalf("key hash leaked: %s", query)
		}
	}
}
