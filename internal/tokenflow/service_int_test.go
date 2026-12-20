package tokenflow_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

type flowFixture struct {
	agentID    string
	walletID   string
	userID     string
	policyID   string
	lesseePub  ed25519.PublicKey
	lesseePriv ed25519.PrivateKey
	regionID   string
	currency   string
}

func flowTestPolicy(currency string) policy.Policy {
	return policy.Policy{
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

// seedFlowFixture seeds a region, user, wallet, active agent and one approved
// policy. regionID/currency must be a registered region pair.
func seedFlowFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix, regionID, currency, balance string, now time.Time) flowFixture {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ($1, $2, $3, $4, true) ON CONFLICT DO NOTHING`,
		regionID, currency, regionTimezone(regionID), regionJurisdiction(regionID)); err != nil {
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
		VALUES ($1, $2, $3, $4, $5::numeric, 0)`, walletID, userID, regionID, currency, balance); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'token flow test agent', $3, $4, 'active', $5)`,
		agentID, walletID, []byte(pub), auth.KeyFingerprint(pub), now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	if err := seedPolicy(t, ctx, pool, policyID, agentID, currency, now); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	return flowFixture{
		agentID: agentID, walletID: walletID, userID: userID, policyID: policyID,
		lesseePub: pub, lesseePriv: priv, regionID: regionID, currency: currency,
	}
}

// seedPolicy inserts one approved policy with the given currency.
func seedPolicy(t *testing.T, ctx context.Context, pool *pgxpool.Pool, policyID, agentID, currency string, now time.Time) error {
	t.Helper()
	pol := flowTestPolicy(currency)
	pol.Agent = agentID
	body, hash, err := policy.CanonicalBody(pol)
	if err != nil {
		return fmt.Errorf("canonical policy: %w", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6)`, policyID, pol.Version, agentID, string(body), hash[:], now); err != nil {
		return err
	}
	return nil
}

func regionTimezone(id string) string {
	switch id {
	case "cn-gd", "cn-bj":
		return "Asia/Shanghai"
	case "us-east":
		return "America/New_York"
	case "us-west":
		return "America/Los_Angeles"
	default:
		return "UTC"
	}
}

func regionJurisdiction(id string) string {
	if strings.HasPrefix(id, "cn-") {
		return "CN"
	}
	return "US"
}

func newFlowService(t *testing.T, pool *pgxpool.Pool, now func() time.Time) (*tokenflow.Service, contract.Signer) {
	t.Helper()
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := tokenflow.NewService(pool, pricing.DefaultCatalog(), platform, tokenflow.Config{Now: now})
	if err != nil {
		t.Fatalf("tokenflow.NewService: %v", err)
	}
	return svc, platform
}

// flowLesseeSignature signs the contract body as the lessee agent and returns
// the base64url signature (the value an agent submits to /sign).
func flowLesseeSignature(t *testing.T, c tokencontract.TokenContract, priv ed25519.PrivateKey, now time.Time) string {
	t.Helper()
	signed := c
	if err := tokencontract.SignAsLessee(&signed, priv, now); err != nil {
		t.Fatalf("SignAsLessee: %v", err)
	}
	return signed.Signatures.LesseeAgent.Sig
}

func flowCreateInput(f flowFixture) tokenflow.CreateInput {
	return tokenflow.CreateInput{
		AgentID:  f.agentID,
		WalletID: f.walletID,
		Region:   f.regionID,
		RecipeID: "rc-12",
	}
}

func assertFlowWallet(t *testing.T, ctx context.Context, pool *pgxpool.Pool, walletID, wantBalance, wantHeld string) {
	t.Helper()
	var balance, held string
	if err := pool.QueryRow(ctx, `SELECT balance::text, held::text FROM wallets WHERE id = $1`, walletID).Scan(&balance, &held); err != nil {
		t.Fatalf("query wallet: %v", err)
	}
	if balance != wantBalance || held != wantHeld {
		t.Fatalf("wallet %s balance=%s held=%s, want %s / %s", walletID, balance, held, wantBalance, wantHeld)
	}
}

func openFlowTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		pg, err := postgres.Run(ctx, "postgres:16",
			postgres.WithDatabase("compute_lease"),
			postgres.WithUsername("lease"),
			postgres.WithPassword("lease"),
			postgres.BasicWaitStrategies(),
		)
		if err != nil {
			t.Fatalf("start postgres container: %v", err)
		}
		testcontainers.CleanupContainer(t, pg)
		dsn, err = pg.ConnectionString(ctx, "sslmode=disable")
		if err != nil {
			t.Fatalf("postgres connection string: %v", err)
		}
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping postgres: %v", err)
	}
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("goose.SetDialect: %v", err)
	}
	if err := goose.UpContext(ctx, db, filepath.Join("..", "..", "db", "migrations")); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestInt_TokenFlowCreateSignGetLifecycle(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("lifecycle_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	clockNow := now
	svc, platform := newFlowService(t, pool, func() time.Time { return clockNow })
	platformPub, err := platform.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}

	res, err := svc.CreateFlow(ctx, flowCreateInput(f))
	if err != nil {
		t.Fatalf("CreateFlow: %v", err)
	}
	if res.State != tokenflow.StateDraft || !strings.HasPrefix(res.ContractID, "ct_") {
		t.Fatalf("create result = %+v", res)
	}
	c := res.Contract
	if c.SpecVersion != tokencontract.SpecVersion || c.Kind != tokencontract.KindFlow ||
		c.ContractID != res.ContractID || c.Region != "cn-gd" || c.Currency != "CNY" {
		t.Fatalf("contract header = %+v", c)
	}
	if c.Parties.Wallet != f.walletID || c.Parties.Agent != f.agentID ||
		c.Parties.AgentKeyFP != auth.KeyFingerprint(f.lesseePub) || c.Parties.Platform != contract.Platform {
		t.Fatalf("parties = %+v", c.Parties)
	}
	if c.Authorization.PolicyRef != f.policyID || c.Authorization.PolicyVersion != 1 ||
		!strings.HasPrefix(c.Authorization.PolicyHash, "sha256:") ||
		c.Authorization.ApprovedBy != "human_token (passkey) 2026-12-18T10:00:00+08:00" {
		t.Fatalf("authorization = %+v", c.Authorization)
	}
	if c.Workload.Model != "DeepSeek-V4.1-Flash" || c.Workload.Quant != "fp8" || c.Workload.Engine != "vllm" ||
		c.Workload.RecipeID != "rc-12" || c.Workload.EngineImage != "vllm/vllm-openai" ||
		c.Workload.EngineVersion != "0.11.0" || c.Workload.CtxIn != 300000 || c.Workload.CtxOut != 32768 ||
		c.Workload.BenchmarkID != "bm-2026-12-dgxspark-dsv41f-fp8" {
		t.Fatalf("workload = %+v", c.Workload)
	}
	if !c.Pricing.Usage.Enabled || c.Pricing.Usage.PriceRef != "usage-cn-gd-dsv41f-2026-12" || c.Pricing.Usage.Unit != "per_1M_tokens" {
		t.Fatalf("pricing = %+v", c.Pricing)
	}
	if c.Signatures != nil {
		t.Fatalf("draft must carry no signatures, got %+v", c.Signatures)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("contract Validate: %v", err)
	}
	hash, err := tokencontract.Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	if res.ContractHash != "sha256:"+hex.EncodeToString(hash[:]) {
		t.Fatalf("contract hash = %q, want sha256:%x", res.ContractHash, hash)
	}

	// Draft DB rows: kind flow, no lease, no signatures, no ledger, wallet untouched.
	var kind string
	var leaseID sql.NullString
	var bodyHash, contractBody []byte
	var lesseeSig, lessorSig []byte
	var ledgerSeq sql.NullInt64
	if err := pool.QueryRow(ctx, `SELECT kind, lease_id, body, body_hash, lessee_sig, lessor_sig, ledger_seq
		FROM contracts WHERE id = $1`, res.ContractID).Scan(
		&kind, &leaseID, &contractBody, &bodyHash, &lesseeSig, &lessorSig, &ledgerSeq); err != nil {
		t.Fatalf("query contract: %v", err)
	}
	if kind != "flow" || leaseID.Valid || string(bodyHash) != string(hash[:]) ||
		lesseeSig != nil || lessorSig != nil || ledgerSeq.Valid {
		t.Fatalf("draft contract row kind=%q lease=%v hash=%x sigs=%v/%v ledger=%v",
			kind, leaseID, bodyHash, lesseeSig, lessorSig, ledgerSeq)
	}
	var stored tokencontract.TokenContract
	if err := json.Unmarshal(contractBody, &stored); err != nil {
		t.Fatalf("decode stored contract body: %v", err)
	}
	storedHash, err := tokencontract.Hash(stored)
	if err != nil || storedHash != hash {
		t.Fatalf("stored contract body hash mismatch err=%v", err)
	}
	var ledgerCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, res.ContractID).Scan(&ledgerCount); err != nil || ledgerCount != 0 {
		t.Fatalf("draft ledger entries = %d err=%v", ledgerCount, err)
	}
	var holds int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE wallet_id = $1`, f.walletID).Scan(&holds); err != nil || holds != 0 {
		t.Fatalf("holds after create = %d err=%v", holds, err)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
	var createdPayload string
	if err := pool.QueryRow(ctx, `SELECT payload::text FROM events WHERE wallet_id = $1 AND agent_id = $2 AND type = 'token_contract.created'
		ORDER BY id DESC LIMIT 1`, f.walletID, f.agentID).Scan(&createdPayload); err != nil {
		t.Fatalf("query token_contract.created event: %v", err)
	}
	if !strings.Contains(createdPayload, res.ContractID) || !strings.Contains(createdPayload, res.ContractHash) {
		t.Fatalf("token_contract.created payload = %s", createdPayload)
	}
	var auditResult string
	if err := pool.QueryRow(ctx, `SELECT result FROM audit_log WHERE agent_id = $1 AND action = 'token_contract.created'
		ORDER BY id DESC LIMIT 1`, f.agentID).Scan(&auditResult); err != nil {
		t.Fatalf("query token_contract.created audit: %v", err)
	}
	if auditResult != tokenflow.StateDraft {
		t.Fatalf("audit result = %q, want %q", auditResult, tokenflow.StateDraft)
	}

	// Sign: agent lessee signature, platform lessor signature, ledger anchor.
	sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, clockNow)
	signed, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if signed.State != tokenflow.StateSigned || signed.ContractHash != res.ContractHash || signed.LedgerSeq < 1 {
		t.Fatalf("sign result = %+v", signed)
	}
	if signed.Contract.Signatures == nil || signed.Contract.Signatures.LesseeAgent.Sig != sig ||
		signed.Contract.Signatures.Lessor.Alg != "ed25519" ||
		signed.Contract.Signatures.Ledger == nil || signed.Contract.Signatures.Ledger.Seq != signed.LedgerSeq {
		t.Fatalf("signatures = %+v", signed.Contract.Signatures)
	}
	if err := tokencontract.VerifyContract(signed.Contract, f.lesseePub, platformPub); err != nil {
		t.Fatalf("VerifyContract: %v", err)
	}
	signedHash, err := tokencontract.Hash(signed.Contract)
	if err != nil || signedHash != hash {
		t.Fatalf("signed contract hash changed: %x err=%v", signedHash, err)
	}

	var storedLessee, storedLessor []byte
	var storedLedgerSeq int64
	if err := pool.QueryRow(ctx, `SELECT lessee_sig, lessor_sig, ledger_seq FROM contracts WHERE id = $1`, res.ContractID).
		Scan(&storedLessee, &storedLessor, &storedLedgerSeq); err != nil {
		t.Fatal(err)
	}
	wantLesseeRaw, _ := base64.RawURLEncoding.DecodeString(sig)
	wantLessorRaw, _ := base64.RawURLEncoding.DecodeString(signed.Contract.Signatures.Lessor.Sig)
	if !bytes.Equal(storedLessee, wantLesseeRaw) || !bytes.Equal(storedLessor, wantLessorRaw) ||
		len(storedLessor) != ed25519.SignatureSize || storedLedgerSeq != signed.LedgerSeq {
		t.Fatalf("stored contract signatures mismatch ledger=%d want %d", storedLedgerSeq, signed.LedgerSeq)
	}
	var ledgerKind, ledgerRef, ledgerBody string
	if err := pool.QueryRow(ctx, `SELECT kind, ref_id, body::text FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`,
		signed.LedgerSeq).Scan(&ledgerKind, &ledgerRef, &ledgerBody); err != nil {
		t.Fatalf("query ledger entry: %v", err)
	}
	if ledgerKind != "token_contract.signed" || ledgerRef != res.ContractID || !strings.Contains(ledgerBody, res.ContractHash) {
		t.Fatalf("ledger entry = %q %q %s", ledgerKind, ledgerRef, ledgerBody)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", signed.LedgerSeq, signed.LedgerSeq); err != nil {
		t.Fatalf("VerifyRegion signed entry: %v", err)
	}
	var signedEventPayload string
	if err := pool.QueryRow(ctx, `SELECT payload::text FROM events WHERE wallet_id = $1 AND agent_id = $2 AND type = 'token_contract.signed'
		ORDER BY id DESC LIMIT 1`, f.walletID, f.agentID).Scan(&signedEventPayload); err != nil {
		t.Fatalf("query token_contract.signed event: %v", err)
	}
	if !strings.Contains(signedEventPayload, res.ContractID) || !strings.Contains(signedEventPayload, res.ContractHash) {
		t.Fatalf("token_contract.signed payload = %s", signedEventPayload)
	}
	var auditLedgerSeq sql.NullInt64
	if err := pool.QueryRow(ctx, `SELECT ledger_seq FROM audit_log WHERE agent_id = $1 AND action = 'token_contract.signed'
		ORDER BY id DESC LIMIT 1`, f.agentID).Scan(&auditLedgerSeq); err != nil {
		t.Fatalf("query token_contract.signed audit: %v", err)
	}
	if !auditLedgerSeq.Valid || auditLedgerSeq.Int64 != signed.LedgerSeq {
		t.Fatalf("audit ledger_seq = %v, want %d", auditLedgerSeq, signed.LedgerSeq)
	}

	// Get returns the signed contract with reconstructed signatures.
	detail, err := svc.Get(ctx, tokenflow.GetInput{ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if detail.State != tokenflow.StateSigned || detail.Kind != "flow" ||
		detail.ContractID != res.ContractID || detail.ContractHash != res.ContractHash ||
		detail.LedgerSeq != signed.LedgerSeq || detail.Contract.Pricing.Usage.PriceRef != "usage-cn-gd-dsv41f-2026-12" {
		t.Fatalf("detail = %+v", detail)
	}
	if err := tokencontract.VerifyContract(detail.Contract, f.lesseePub, platformPub); err != nil {
		t.Fatalf("VerifyContract on Get result: %v", err)
	}

	// Signing again is an invalid transition; no second ledger entry, no hold.
	if _, err := svc.Sign(ctx, tokenflow.SignInput{
		ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
	}); !errors.Is(err, tokenflow.ErrInvalidStateTransition) {
		t.Fatalf("second Sign err = %v, want ErrInvalidStateTransition", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, res.ContractID).Scan(&ledgerCount); err != nil || ledgerCount != 1 {
		t.Fatalf("ledger entries after second sign = %d err=%v", ledgerCount, err)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
}

func TestInt_TokenFlowIsolationAndErrorBranches(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)

	t.Run("cross-agent get and sign are invisible", func(t *testing.T) {
		suffix := fmt.Sprintf("iso_%d", time.Now().UnixNano())
		f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
		other := seedFlowFixture(t, ctx, pool, suffix+"_other", "cn-gd", "CNY", "1000.00", now)
		clockNow := now
		svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })
		res, err := svc.CreateFlow(ctx, flowCreateInput(f))
		if err != nil {
			t.Fatal(err)
		}
		// Another agent of another wallet cannot read or sign it.
		if _, err := svc.Get(ctx, tokenflow.GetInput{ContractID: res.ContractID, AgentID: other.agentID, WalletID: other.walletID}); !errors.Is(err, tokenflow.ErrContractNotFound) {
			t.Fatalf("cross-agent Get err = %v, want ErrContractNotFound", err)
		}
		sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, clockNow)
		if _, err := svc.Sign(ctx, tokenflow.SignInput{
			ContractID: res.ContractID, AgentID: other.agentID, WalletID: other.walletID, LesseeSig: sig,
		}); !errors.Is(err, tokenflow.ErrContractNotFound) {
			t.Fatalf("cross-agent Sign err = %v, want ErrContractNotFound", err)
		}
		// A same-wallet but different agent is just as invisible.
		thirdAgent := "ag_" + suffix + "_third"
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
			VALUES ($1, $2, 'third', $3, $4, 'active', $5)`, thirdAgent, f.walletID, []byte(pub), auth.KeyFingerprint(pub), now); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Get(ctx, tokenflow.GetInput{ContractID: res.ContractID, AgentID: thirdAgent, WalletID: f.walletID}); !errors.Is(err, tokenflow.ErrContractNotFound) {
			t.Fatalf("same-wallet other-agent Get err = %v, want ErrContractNotFound", err)
		}
		// Unknown ids look exactly the same as other agents' ids (no oracle).
		if _, err := svc.Get(ctx, tokenflow.GetInput{ContractID: "ct_unknown_" + suffix, AgentID: f.agentID, WalletID: f.walletID}); !errors.Is(err, tokenflow.ErrContractNotFound) {
			t.Fatalf("unknown id Get err = %v, want ErrContractNotFound", err)
		}
		var ledgerCount, sigCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, res.ContractID).Scan(&ledgerCount); err != nil || ledgerCount != 0 {
			t.Fatalf("ledger entries after failed sign = %d err=%v", ledgerCount, err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM contracts WHERE id = $1 AND lessee_sig IS NOT NULL`, res.ContractID).Scan(&sigCount); err != nil || sigCount != 0 {
			t.Fatalf("stored signatures after failed sign = %d err=%v", sigCount, err)
		}
	})

	t.Run("wrong lessee signature rejected without side effects", func(t *testing.T) {
		suffix := fmt.Sprintf("badsig_%d", time.Now().UnixNano())
		f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
		otherPub, otherPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		_ = otherPub
		clockNow := now
		svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })
		res, err := svc.CreateFlow(ctx, flowCreateInput(f))
		if err != nil {
			t.Fatal(err)
		}
		other := res.Contract
		if err := tokencontract.SignAsLessee(&other, otherPriv, clockNow); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Sign(ctx, tokenflow.SignInput{
			ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: other.Signatures.LesseeAgent.Sig,
		}); !errors.Is(err, tokenflow.ErrInvalidSignature) {
			t.Fatalf("wrong-key Sign err = %v, want ErrInvalidSignature", err)
		}
		// Tampered valid signature is rejected too.
		goodSig := flowLesseeSignature(t, res.Contract, f.lesseePriv, clockNow)
		raw, err := base64.RawURLEncoding.DecodeString(goodSig)
		if err != nil {
			t.Fatal(err)
		}
		raw[0] ^= 0xff
		if _, err := svc.Sign(ctx, tokenflow.SignInput{
			ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID,
			LesseeSig: base64.RawURLEncoding.EncodeToString(raw),
		}); !errors.Is(err, tokenflow.ErrInvalidSignature) {
			t.Fatalf("tampered Sign err = %v, want ErrInvalidSignature", err)
		}
		// Malformed signature is rejected too.
		if _, err := svc.Sign(ctx, tokenflow.SignInput{
			ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: "!!!not-base64!!!",
		}); !errors.Is(err, tokenflow.ErrInvalidSignature) {
			t.Fatalf("malformed Sign err = %v, want ErrInvalidSignature", err)
		}
		assertFlowWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
	})

	t.Run("inactive agent rejected at create and sign", func(t *testing.T) {
		suffix := fmt.Sprintf("frozen_%d", time.Now().UnixNano())
		f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
		clockNow := now
		svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })
		// A draft created while the agent is active...
		res, err := svc.CreateFlow(ctx, flowCreateInput(f))
		if err != nil {
			t.Fatal(err)
		}
		// ...is frozen before signing: sign must reject it.
		if _, err := pool.Exec(ctx, `UPDATE agents SET status = 'frozen' WHERE id = $1`, f.agentID); err != nil {
			t.Fatal(err)
		}
		sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, clockNow)
		if _, err := svc.Sign(ctx, tokenflow.SignInput{
			ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
		}); !errors.Is(err, tokenflow.ErrAgentNotActive) {
			t.Fatalf("frozen Sign err = %v, want ErrAgentNotActive", err)
		}
		// A frozen agent cannot create drafts either.
		if _, err := svc.CreateFlow(ctx, flowCreateInput(f)); !errors.Is(err, tokenflow.ErrAgentNotActive) {
			t.Fatalf("frozen CreateFlow err = %v, want ErrAgentNotActive", err)
		}
		var ledgerCount, sigCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, res.ContractID).Scan(&ledgerCount); err != nil || ledgerCount != 0 {
			t.Fatalf("ledger entries after failed sign = %d err=%v", ledgerCount, err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM contracts WHERE id = $1 AND lessee_sig IS NOT NULL`, res.ContractID).Scan(&sigCount); err != nil || sigCount != 0 {
			t.Fatalf("stored signatures after failed sign = %d err=%v", sigCount, err)
		}
	})

	t.Run("wallet region mismatch rejected", func(t *testing.T) {
		suffix := fmt.Sprintf("region_%d", time.Now().UnixNano())
		f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
		clockNow := now
		svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })
		in := flowCreateInput(f)
		in.Region = "us-east"
		if _, err := svc.CreateFlow(ctx, in); !errors.Is(err, region.ErrRegionMismatch) {
			t.Fatalf("region-mismatch CreateFlow err = %v, want ErrRegionMismatch", err)
		}
		assertFlowWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
	})

	t.Run("policy currency mismatch rejected", func(t *testing.T) {
		suffix := fmt.Sprintf("currmix_%d", time.Now().UnixNano())
		f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
		if _, err := pool.Exec(ctx, `DELETE FROM policies WHERE id = $1`, f.policyID); err != nil {
			t.Fatal(err)
		}
		if err := seedPolicy(t, ctx, pool, f.policyID, f.agentID, "USD", now); err != nil {
			t.Fatal(err)
		}
		clockNow := now
		svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })
		if _, err := svc.CreateFlow(ctx, flowCreateInput(f)); !errors.Is(err, money.ErrCurrencyMismatch) {
			t.Fatalf("currency-mismatch CreateFlow err = %v, want ErrCurrencyMismatch", err)
		}
	})

	t.Run("agent not in wallet rejected", func(t *testing.T) {
		suffix := fmt.Sprintf("otherwallet_%d", time.Now().UnixNano())
		f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
		other := seedFlowFixture(t, ctx, pool, suffix+"_ow", "cn-gd", "CNY", "1000.00", now)
		clockNow := now
		svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })
		in := flowCreateInput(f)
		in.WalletID = other.walletID
		if _, err := svc.CreateFlow(ctx, in); !errors.Is(err, tokenflow.ErrInvalidInput) {
			t.Fatalf("foreign wallet CreateFlow err = %v, want ErrInvalidInput", err)
		}
	})

	t.Run("no approved policy rejected", func(t *testing.T) {
		suffix := fmt.Sprintf("nopol_%d", time.Now().UnixNano())
		f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
		if _, err := pool.Exec(ctx, `DELETE FROM policies WHERE agent_id = $1`, f.agentID); err != nil {
			t.Fatal(err)
		}
		clockNow := now
		svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })
		if _, err := svc.CreateFlow(ctx, flowCreateInput(f)); !errors.Is(err, tokenflow.ErrInvalidInput) {
			t.Fatalf("no-policy CreateFlow err = %v, want ErrInvalidInput", err)
		}
	})

	t.Run("unknown recipe and model mismatch rejected", func(t *testing.T) {
		suffix := fmt.Sprintf("recipe_%d", time.Now().UnixNano())
		f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
		clockNow := now
		svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })
		in := flowCreateInput(f)
		in.RecipeID = "rc-nope"
		if _, err := svc.CreateFlow(ctx, in); !errors.Is(err, pricing.ErrInvalidQuote) {
			t.Fatalf("unknown recipe err = %v, want ErrInvalidQuote", err)
		}
		in = flowCreateInput(f)
		in.Model = "Qwen3-32B"
		if _, err := svc.CreateFlow(ctx, in); !errors.Is(err, pricing.ErrInvalidQuote) {
			t.Fatalf("model mismatch err = %v, want ErrInvalidQuote", err)
		}
	})

	t.Run("no benchmark in region rejected", func(t *testing.T) {
		// us-west offers l40s-48g only, which has no rc-12 benchmark.
		suffix := fmt.Sprintf("nobench_%d", time.Now().UnixNano())
		f := seedFlowFixture(t, ctx, pool, suffix, "us-west", "USD", "1000.00", now)
		clockNow := now
		svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })
		if _, err := svc.CreateFlow(ctx, flowCreateInput(f)); !errors.Is(err, pricing.ErrNoBenchmark) {
			t.Fatalf("no-benchmark err = %v, want ErrNoBenchmark", err)
		}
		var contracts int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM contracts WHERE agent_id = $1`, f.agentID).Scan(&contracts); err != nil || contracts != 0 {
			t.Fatalf("contracts after no-benchmark = %d err=%v", contracts, err)
		}
	})

	t.Run("lease kind rows are invisible to token contract routes", func(t *testing.T) {
		suffix := fmt.Sprintf("kindiso_%d", time.Now().UnixNano())
		f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
		clockNow := now
		svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })
		// A live lease-kind contract row (kind='lease', lease_id set) owned by
		// the same agent/wallet must be invisible to the token contract
		// routes: the queries are kind-pinned (flow/plan), so a lease contract
		// id is indistinguishable from an unknown id (no oracle).
		leaseID := "ls_" + suffix
		if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state)
			VALUES ($1, $2, $3, $4, 'signed')`, leaseID, f.walletID, f.agentID, f.regionID); err != nil {
			t.Fatal(err)
		}
		leaseContractID := "ct_kindiso_" + suffix
		if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
			VALUES ($1, $2, 'lease', $3, $4, $5, $6::jsonb, $7)`,
			leaseContractID, leaseID, f.walletID, f.agentID, f.regionID,
			`{"contract_id":"`+leaseContractID+`"}`, bytes.Repeat([]byte{0x0c}, 32)); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Get(ctx, tokenflow.GetInput{ContractID: leaseContractID, AgentID: f.agentID, WalletID: f.walletID}); !errors.Is(err, tokenflow.ErrContractNotFound) {
			t.Fatalf("lease-kind Get err = %v, want ErrContractNotFound", err)
		}
		if _, err := svc.Sign(ctx, tokenflow.SignInput{
			ContractID: leaseContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: "c2ln",
		}); !errors.Is(err, tokenflow.ErrContractNotFound) {
			t.Fatalf("lease-kind Sign err = %v, want ErrContractNotFound", err)
		}
		var ledgerCount int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, leaseContractID).Scan(&ledgerCount); err != nil || ledgerCount != 0 {
			t.Fatalf("ledger entries for lease-kind contract = %d err=%v", ledgerCount, err)
		}
	})

	t.Run("corrupt contract rows fail closed on Get", func(t *testing.T) {
		suffix := fmt.Sprintf("corrupt_%d", time.Now().UnixNano())
		f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
		clockNow := now
		svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })

		// Contract 1: partial signatures (lessor cleared) must fail closed.
		res1, err := svc.CreateFlow(ctx, flowCreateInput(f))
		if err != nil {
			t.Fatal(err)
		}
		sig1 := flowLesseeSignature(t, res1.Contract, f.lesseePriv, clockNow)
		if _, err := svc.Sign(ctx, tokenflow.SignInput{
			ContractID: res1.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig1,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE contracts SET lessor_sig = NULL WHERE id = $1`, res1.ContractID); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Get(ctx, tokenflow.GetInput{ContractID: res1.ContractID, AgentID: f.agentID, WalletID: f.walletID}); !errors.Is(err, tokenflow.ErrContractInvalid) {
			t.Fatalf("partial-signature Get err = %v, want ErrContractInvalid", err)
		}

		// Contract 2: signatures intact but the ledger anchor points at a
		// missing entry — also fail closed.
		res2, err := svc.CreateFlow(ctx, flowCreateInput(f))
		if err != nil {
			t.Fatal(err)
		}
		sig2 := flowLesseeSignature(t, res2.Contract, f.lesseePriv, clockNow)
		if _, err := svc.Sign(ctx, tokenflow.SignInput{
			ContractID: res2.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig2,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE contracts SET ledger_seq = 999999999 WHERE id = $1`, res2.ContractID); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Get(ctx, tokenflow.GetInput{ContractID: res2.ContractID, AgentID: f.agentID, WalletID: f.walletID}); !errors.Is(err, tokenflow.ErrContractInvalid) {
			t.Fatalf("missing-ledger-entry Get err = %v, want ErrContractInvalid", err)
		}
	})
}

func TestInt_TokenFlowConcurrentSignOneWinner(t *testing.T) {
	ctx := context.Background()
	pool := openFlowTestPool(t)
	suffix := fmt.Sprintf("racesign_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	f := seedFlowFixture(t, ctx, pool, suffix, "cn-gd", "CNY", "1000.00", now)
	clockNow := now
	svc, _ := newFlowService(t, pool, func() time.Time { return clockNow })

	res, err := svc.CreateFlow(ctx, flowCreateInput(f))
	if err != nil {
		t.Fatal(err)
	}
	sig := flowLesseeSignature(t, res.Contract, f.lesseePriv, clockNow)

	const workers = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes, conflicts := 0, 0
	var otherErrs []error
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			out, err := svc.Sign(ctx, tokenflow.SignInput{
				ContractID: res.ContractID, AgentID: f.agentID, WalletID: f.walletID, LesseeSig: sig,
			})
			mu.Lock()
			defer mu.Unlock()
			if err == nil && out.State == tokenflow.StateSigned {
				successes++
				return
			}
			if errors.Is(err, tokenflow.ErrInvalidStateTransition) {
				conflicts++
				return
			}
			otherErrs = append(otherErrs, err)
		}()
	}
	close(start)
	wg.Wait()
	for _, err := range otherErrs {
		t.Errorf("concurrent sign unexpected error: %v", err)
	}
	if successes != 1 || conflicts != workers-1 {
		t.Fatalf("concurrent sign successes=%d conflicts=%d, want 1/%d", successes, conflicts, workers-1)
	}
	var ledgerRows, events, audits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, res.ContractID).Scan(&ledgerRows); err != nil || ledgerRows != 1 {
		t.Fatalf("ledger rows = %d err=%v, want 1", ledgerRows, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND agent_id = $2 AND type = 'token_contract.signed'`,
		f.walletID, f.agentID).Scan(&events); err != nil || events != 1 {
		t.Fatalf("token_contract.signed events = %d err=%v, want 1", events, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'token_contract.signed' AND ledger_seq IS NOT NULL`,
		f.agentID).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("token_contract.signed audits = %d err=%v, want 1", audits, err)
	}
	assertFlowWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
}
