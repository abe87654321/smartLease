package lease_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/caps"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
)

type leaseFixture struct {
	agentID    string
	walletID   string
	userID     string
	policyID   string
	lesseePub  ed25519.PublicKey
	lesseePriv ed25519.PrivateKey
	pol        policy.Policy
}

func leaseTestPolicy() policy.Policy {
	return policy.Policy{
		Version:  1,
		Currency: "CNY",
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

func seedLeaseFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix, balance string, pol policy.Policy, now time.Time) leaseFixture {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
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
		VALUES ($1, $2, 'cn-gd', 'CNY', $3::numeric, 0)`, walletID, userID, balance); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'lease test agent', $3, $4, 'active', $5)`,
		agentID, walletID, []byte(pub), auth.KeyFingerprint(pub), now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	pol.Agent = agentID
	if pol.Currency == "" {
		pol.Currency = "CNY"
	}
	if pol.Version == 0 {
		pol.Version = 1
	}
	body, hash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatalf("canonical policy: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, $2, $3, $4::jsonb, $5, $6)`, policyID, pol.Version, agentID, string(body), hash[:], now); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	return leaseFixture{
		agentID: agentID, walletID: walletID, userID: userID, policyID: policyID,
		lesseePub: pub, lesseePriv: priv, pol: pol,
	}
}

func newLeaseService(t *testing.T, pool *pgxpool.Pool, now func() time.Time) (*lease.Service, contract.Signer) {
	t.Helper()
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := lease.NewService(pool, pricing.DefaultCatalog(), platform, lease.Config{
		AppBaseURL:      "https://app.ql.example/",
		Now:             now,
		ConfirmationTTL: 15 * time.Minute,
	})
	if err != nil {
		t.Fatalf("lease.NewService: %v", err)
	}
	return svc, platform
}

func lesseeSignature(t *testing.T, c contract.Contract, priv ed25519.PrivateKey, now time.Time) string {
	t.Helper()
	signed := c
	if err := contract.SignAsLessee(&signed, priv, now); err != nil {
		t.Fatalf("SignAsLessee: %v", err)
	}
	return signed.Signatures.LesseeAgent.Sig
}

func leaseCreateInput(f leaseFixture) lease.CreateInput {
	return lease.CreateInput{
		AgentID:    f.agentID,
		Region:     "cn-gd",
		NodeClass:  "dgx-spark-128g",
		RecipeID:   "rc-12",
		PeriodDays: 1,
		CtxIn:      100000,
		CtxOut:     4096,
	}
}

func TestInt_LeaseCreateDraftAndSignFlow(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("draft_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
	clockNow := now
	svc, platform := newLeaseService(t, pool, func() time.Time { return clockNow })
	platformPub, err := platform.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}

	res, err := svc.Create(ctx, leaseCreateInput(f))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if res.Pending || res.State != lease.StateDraft || !strings.HasPrefix(res.LeaseID, "ls_") {
		t.Fatalf("create result = %+v", res)
	}
	if !strings.HasPrefix(res.Contract.ContractID, "ct_") || res.Contract.SpecVersion != contract.SpecVersion ||
		res.Contract.Region != "cn-gd" || res.Contract.Currency != "CNY" ||
		res.Contract.Parties.Lessee.Agent != f.agentID || res.Contract.Parties.Lessee.Wallet != f.walletID ||
		res.Contract.Parties.Lessee.AgentKeyFP != auth.KeyFingerprint(f.lesseePub) ||
		res.Contract.Parties.Lessor.Platform != contract.Platform ||
		res.Contract.Parties.Lessor.NodeClass != "dgx-spark-128g" ||
		res.Contract.Parties.Lessor.NodeTrust != "platform" {
		t.Fatalf("contract parties = %+v", res.Contract)
	}
	if res.Contract.Authorization.PolicyRef != f.policyID || res.Contract.Authorization.PolicyVersion != 1 ||
		!strings.HasPrefix(res.Contract.Authorization.PolicyHash, "sha256:") ||
		res.Contract.Authorization.ApprovedBy != "human_token (passkey) 2026-12-18T10:00:00+08:00" {
		t.Fatalf("authorization = %+v", res.Contract.Authorization)
	}
	if res.Contract.Node.LocationClass != "same_city" || res.Contract.Node.SLAProfile != "standard" ||
		res.Contract.Node.Tenancy != "whole_node" || res.Contract.Node.Network.Mode != "frp" ||
		res.Contract.Node.Network.TunnelRegion != "cn-gd" || res.Contract.Node.Network.TLS != "passthrough_sni" {
		t.Fatalf("node = %+v", res.Contract.Node)
	}
	if res.Contract.Workload.Model != "DeepSeek-V4.1-Flash" || res.Contract.Workload.Quant != "fp8" ||
		res.Contract.Workload.Engine != "vllm" || res.Contract.Workload.RecipeID != "rc-12" ||
		res.Contract.Workload.CtxIn != 100000 || res.Contract.Workload.CtxOut != 4096 ||
		res.Contract.Workload.BenchmarkID != "bm-2026-12-dgxspark-dsv41f-fp8" {
		t.Fatalf("workload = %+v", res.Contract.Workload)
	}
	if res.Contract.Term.Start != "2026-12-18T10:00:00+08:00" || res.Contract.Term.PeriodDays != 1 ||
		res.Contract.Term.Renewal.Mode != "auto" || res.Contract.Term.Renewal.RenewPeriodDays != 1 ||
		res.Contract.Term.Renewal.MaxCostPerRenewal.String() != "80" ||
		res.Contract.Term.Renewal.IfLastPeriodActualCostPerDayLe == nil ||
		res.Contract.Term.Renewal.IfLastPeriodActualCostPerDayLe.String() != "69" ||
		res.Contract.Term.Renewal.IfSLARolling7dGe == nil || res.Contract.Term.Renewal.IfSLARolling7dGe.String() != "0.99" ||
		res.Contract.Term.Renewal.StopAfter != "2027-01-31" || res.Contract.Term.Renewal.NoticeHoursBeforeExpiry != 24 {
		t.Fatalf("term = %+v", res.Contract.Term)
	}
	if res.Contract.Pricing.Rental.RatePerDayList.String() != "69" ||
		res.Contract.Pricing.Rental.TimeOfUse.ScheduleRef != "tou-cn-gd-2026" ||
		res.Contract.Pricing.Usage.PriceRef != "usage-cn-gd-dsv41f-2026-12" ||
		res.Contract.Pricing.Billing.PrepayHold.String() != "69" ||
		res.Contract.Pricing.Billing.Proration != "per_hour" ||
		res.Contract.Pricing.Billing.MinBillableHours != 1 {
		t.Fatalf("pricing = %+v", res.Contract.Pricing)
	}
	if err := res.Contract.Validate(); err != nil {
		t.Fatalf("contract Validate: %v", err)
	}
	hash, err := contract.Hash(res.Contract)
	if err != nil {
		t.Fatal(err)
	}
	if res.ContractHash != "sha256:"+hex.EncodeToString(hash[:]) {
		t.Fatalf("contract hash = %q, want sha256:%x", res.ContractHash, hash)
	}

	// Draft DB rows and unchanged wallet.
	var leaseState, leaseContractID string
	var leaseVersion int
	var leaseConfirmation sql.NullString
	var periodStart, periodEnd, leaseCreatedAt time.Time
	if err := pool.QueryRow(ctx, `SELECT state, version, contract_id, confirmation_id, period_start, period_end, created_at
		FROM leases WHERE id = $1`, res.LeaseID).Scan(
		&leaseState, &leaseVersion, &leaseContractID, &leaseConfirmation, &periodStart, &periodEnd, &leaseCreatedAt); err != nil {
		t.Fatalf("query lease: %v", err)
	}
	if leaseState != "draft" || leaseVersion != 0 || leaseContractID != res.Contract.ContractID || leaseConfirmation.Valid ||
		!periodStart.Equal(now) || !periodEnd.Equal(now.Add(24*time.Hour)) || !leaseCreatedAt.Equal(now) {
		t.Fatalf("lease row = state %q version %d contract %q confirmation %v period %v..%v created %v",
			leaseState, leaseVersion, leaseContractID, leaseConfirmation, periodStart, periodEnd, leaseCreatedAt)
	}
	var bodyHash, lesseeSig, lessorSig []byte
	var ledgerSeq sql.NullInt64
	var contractBody []byte
	if err := pool.QueryRow(ctx, `SELECT body, body_hash, lessee_sig, lessor_sig, ledger_seq
		FROM contracts WHERE id = $1 AND lease_id = $2`, res.Contract.ContractID, res.LeaseID).Scan(
		&contractBody, &bodyHash, &lesseeSig, &lessorSig, &ledgerSeq); err != nil {
		t.Fatalf("query contract: %v", err)
	}
	if string(bodyHash) != string(hash[:]) || lesseeSig != nil || lessorSig != nil || ledgerSeq.Valid {
		t.Fatalf("draft contract row hash=%x sigs=%v/%v ledger=%v", bodyHash, lesseeSig, lessorSig, ledgerSeq)
	}
	var storedContract contract.Contract
	if err := json.Unmarshal(contractBody, &storedContract); err != nil {
		t.Fatalf("decode stored contract body: %v", err)
	}
	storedHash, err := contract.Hash(storedContract)
	if err != nil || storedHash != hash {
		t.Fatalf("stored contract body hash mismatch err=%v", err)
	}
	var holdCount, ledgerCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, res.LeaseID).Scan(&holdCount); err != nil || holdCount != 0 {
		t.Fatalf("draft holds = %d err=%v", holdCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, res.LeaseID).Scan(&ledgerCount); err != nil || ledgerCount != 0 {
		t.Fatalf("draft ledger entries = %d err=%v", ledgerCount, err)
	}
	assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
	var eventPayload string
	if err := pool.QueryRow(ctx, `SELECT payload::text FROM events WHERE wallet_id = $1 AND agent_id = $2 AND type = 'lease.created'
		ORDER BY id DESC LIMIT 1`, f.walletID, f.agentID).Scan(&eventPayload); err != nil {
		t.Fatalf("query lease.created event: %v", err)
	}
	if !strings.Contains(eventPayload, res.LeaseID) || !strings.Contains(eventPayload, res.ContractHash) {
		t.Fatalf("lease.created payload = %s", eventPayload)
	}

	// Sign the draft: lessee signature, caps re-check, hold reserve, lessor sign, ledger, event.
	sig := lesseeSignature(t, res.Contract, f.lesseePriv, clockNow)
	signed, err := svc.Sign(ctx, lease.SignInput{LeaseID: res.LeaseID, AgentID: f.agentID, LesseeSig: sig})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if signed.State != lease.StateSigned || signed.ContractHash != res.ContractHash ||
		!strings.HasPrefix(signed.HoldID, "hd_") || signed.LedgerSeq < 1 || signed.Contract.Signatures == nil {
		t.Fatalf("sign result = %+v", signed)
	}
	if signed.Contract.Signatures.LesseeAgent.Sig != sig || signed.Contract.Signatures.Lessor.Alg != "ed25519" ||
		signed.Contract.Signatures.Ledger == nil || signed.Contract.Signatures.Ledger.Seq != signed.LedgerSeq {
		t.Fatalf("signatures = %+v", signed.Contract.Signatures)
	}
	if err := contract.VerifyContract(signed.Contract, f.lesseePub, platformPub); err != nil {
		t.Fatalf("VerifyContract: %v", err)
	}
	signedHash, err := contract.Hash(signed.Contract)
	if err != nil || signedHash != hash {
		t.Fatalf("signed contract hash changed: %x err=%v", signedHash, err)
	}

	var signedState string
	var signedVersion int
	if err := pool.QueryRow(ctx, `SELECT state, version FROM leases WHERE id = $1`, res.LeaseID).Scan(&signedState, &signedVersion); err != nil {
		t.Fatal(err)
	}
	if signedState != "signed" || signedVersion != 1 {
		t.Fatalf("signed lease = state %q version %d", signedState, signedVersion)
	}
	var storedLessee, storedLessor []byte
	var storedLedgerSeq int64
	if err := pool.QueryRow(ctx, `SELECT lessee_sig, lessor_sig, ledger_seq FROM contracts WHERE id = $1`, res.Contract.ContractID).
		Scan(&storedLessee, &storedLessor, &storedLedgerSeq); err != nil {
		t.Fatal(err)
	}
	wantLesseeRaw, _ := base64.RawURLEncoding.DecodeString(sig)
	wantLessorRaw, _ := base64.RawURLEncoding.DecodeString(signed.Contract.Signatures.Lessor.Sig)
	if !bytes.Equal(storedLessee, wantLesseeRaw) || !bytes.Equal(storedLessor, wantLessorRaw) ||
		len(storedLessor) != ed25519.SignatureSize || storedLedgerSeq != signed.LedgerSeq {
		t.Fatalf("stored contract signatures mismatch ledger=%d want %d", storedLedgerSeq, signed.LedgerSeq)
	}
	var holdLease, holdWallet, holdCurrency, holdStatus, holdAmount string
	var holdStart, holdEnd time.Time
	if err := pool.QueryRow(ctx, `SELECT lease_id, wallet_id, amount::text, currency, period_start, period_end, status
		FROM holds WHERE id = $1`, signed.HoldID).Scan(
		&holdLease, &holdWallet, &holdAmount, &holdCurrency, &holdStart, &holdEnd, &holdStatus); err != nil {
		t.Fatalf("query hold: %v", err)
	}
	if holdLease != res.LeaseID || holdWallet != f.walletID || holdCurrency != "CNY" || holdStatus != "open" ||
		holdAmount != "69.000000" || !holdStart.Equal(now) || !holdEnd.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("hold row = %q %q %s %q %v..%v %q", holdLease, holdWallet, holdAmount, holdCurrency, holdStart, holdEnd, holdStatus)
	}
	assertWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")

	var ledgerKind, ledgerRef, ledgerBody string
	var ledgerSeqVal int64
	if err := pool.QueryRow(ctx, `SELECT seq, kind, ref_id, body::text FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`,
		signed.LedgerSeq).Scan(&ledgerSeqVal, &ledgerKind, &ledgerRef, &ledgerBody); err != nil {
		t.Fatalf("query ledger entry: %v", err)
	}
	if ledgerKind != "lease.signed" || ledgerRef != res.LeaseID || !strings.Contains(ledgerBody, res.ContractHash) ||
		!strings.Contains(ledgerBody, "69") {
		t.Fatalf("ledger entry = %d %q %q %s", ledgerSeqVal, ledgerKind, ledgerRef, ledgerBody)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", signed.LedgerSeq, signed.LedgerSeq); err != nil {
		t.Fatalf("VerifyRegion signed entry: %v", err)
	}
	var signedEventPayload string
	if err := pool.QueryRow(ctx, `SELECT payload::text FROM events WHERE wallet_id = $1 AND agent_id = $2 AND type = 'lease.signed'
		ORDER BY id DESC LIMIT 1`, f.walletID, f.agentID).Scan(&signedEventPayload); err != nil {
		t.Fatalf("query lease.signed event: %v", err)
	}
	if !strings.Contains(signedEventPayload, res.LeaseID) || !strings.Contains(signedEventPayload, res.ContractHash) {
		t.Fatalf("lease.signed payload = %s", signedEventPayload)
	}
	var auditResult string
	var auditLedgerSeq sql.NullInt64
	if err := pool.QueryRow(ctx, `SELECT result, ledger_seq FROM audit_log
		WHERE agent_id = $1 AND action = 'lease.signed' ORDER BY id DESC LIMIT 1`, f.agentID).Scan(&auditResult, &auditLedgerSeq); err != nil {
		t.Fatalf("query lease.signed audit: %v", err)
	}
	if auditResult != "signed" || !auditLedgerSeq.Valid || auditLedgerSeq.Int64 != signed.LedgerSeq {
		t.Fatalf("audit = result %q ledger %v", auditResult, auditLedgerSeq)
	}

	// Signing again is an invalid transition and must not reserve a second hold.
	if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: res.LeaseID, AgentID: f.agentID, LesseeSig: sig}); !errors.Is(err, lease.ErrInvalidStateTransition) {
		t.Fatalf("second Sign err = %v, want ErrInvalidStateTransition", err)
	}
	var holdsForLease int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, res.LeaseID).Scan(&holdsForLease); err != nil || holdsForLease != 1 {
		t.Fatalf("holds after second sign = %d err=%v", holdsForLease, err)
	}
}

func TestInt_LeaseSignRejectsTamperedSignatureAndExpiredDraft(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("tamper_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
	clockNow := now
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })

	res, err := svc.Create(ctx, leaseCreateInput(f))
	if err != nil {
		t.Fatal(err)
	}
	goodSig := lesseeSignature(t, res.Contract, f.lesseePriv, clockNow)
	rawSig, err := base64.RawURLEncoding.DecodeString(goodSig)
	if err != nil {
		t.Fatal(err)
	}
	rawSig[0] ^= 0xff
	badSig := base64.RawURLEncoding.EncodeToString(rawSig)
	if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: res.LeaseID, AgentID: f.agentID, LesseeSig: badSig}); !errors.Is(err, lease.ErrInvalidSignature) {
		t.Fatalf("tampered sig err = %v, want ErrInvalidSignature", err)
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM leases WHERE id = $1`, res.LeaseID).Scan(&state); err != nil || state != "draft" {
		t.Fatalf("state after bad sig = %q err=%v", state, err)
	}
	assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
	var holds int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, res.LeaseID).Scan(&holds); err != nil || holds != 0 {
		t.Fatalf("holds after bad sig = %d err=%v", holds, err)
	}

	// Wrong agent cannot sign another agent's lease.
	if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: res.LeaseID, AgentID: "ag_other", LesseeSig: goodSig}); !errors.Is(err, lease.ErrLeaseNotFound) {
		t.Fatalf("wrong agent sign err = %v, want ErrLeaseNotFound", err)
	}

	// Drafts expire after 15 minutes; signing an expired draft leaves no holds.
	clockNow = now.Add(lease.DraftTTL)
	if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: res.LeaseID, AgentID: f.agentID, LesseeSig: goodSig}); !errors.Is(err, lease.ErrDraftExpired) {
		t.Fatalf("expired draft sign err = %v, want ErrDraftExpired", err)
	}
	if err := pool.QueryRow(ctx, `SELECT state FROM leases WHERE id = $1`, res.LeaseID).Scan(&state); err != nil || state != "draft" {
		t.Fatalf("state after expired sign = %q err=%v", state, err)
	}
	assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
}

func TestInt_OverCapConfirmationRetrySucceedsOnce(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("overcap_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	pol := leaseTestPolicy()
	pol.Caps.SpendPerLeaseMax = "50.00"
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", pol, now)
	clockNow := now
	svc, platform := newLeaseService(t, pool, func() time.Time { return clockNow })
	platformPub, err := platform.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}

	in := leaseCreateInput(f)
	pending, err := svc.Create(ctx, in)
	if err != nil {
		t.Fatalf("Create over cap: %v", err)
	}
	if !pending.Pending || !strings.HasPrefix(pending.ConfirmationID, "cf_") ||
		pending.ReasonCode != "OVER_PER_LEASE_CAP" || pending.Note == "" ||
		!pending.Deadline.Equal(now.Add(15*time.Minute)) ||
		pending.VerificationURI != "https://app.ql.example/confirm/"+pending.ConfirmationID ||
		!strings.HasPrefix(pending.QR, "data:image/png;base64,") {
		t.Fatalf("pending result = %+v", pending)
	}
	var confStatus, confKind, subjectText string
	var confAgent string
	var subjectHash []byte
	var confDeadline time.Time
	if err := pool.QueryRow(ctx, `SELECT agent_id, kind, status, subject::text, subject_hash, deadline
		FROM confirmations WHERE id = $1`, pending.ConfirmationID).Scan(
		&confAgent, &confKind, &confStatus, &subjectText, &subjectHash, &confDeadline); err != nil {
		t.Fatalf("query confirmation: %v", err)
	}
	if confAgent != f.agentID || confKind != "create_lease" || confStatus != "pending" ||
		!confDeadline.Equal(now.Add(15*time.Minute)) {
		t.Fatalf("confirmation = %s %s %s deadline %v", confAgent, confKind, confStatus, confDeadline)
	}
	canonicalSubject, err := canonjson.Canonicalize([]byte(subjectText))
	if err != nil {
		t.Fatal(err)
	}
	wantSubjectHash := sha256.Sum256(canonicalSubject)
	if string(subjectHash) != string(wantSubjectHash[:]) {
		t.Fatalf("confirmation subject_hash mismatch")
	}
	var subject struct {
		Action             string   `json:"action"`
		AgentID            string   `json:"agent_id"`
		WalletID           string   `json:"wallet_id"`
		Region             string   `json:"region"`
		Currency           string   `json:"currency"`
		NodeClass          string   `json:"node_class"`
		Model              string   `json:"model"`
		RecipeID           string   `json:"recipe_id"`
		PeriodDays         string   `json:"period_days"`
		Amount             string   `json:"amount"`
		MonthToDateAfter   string   `json:"month_to_date_after"`
		ContractID         string   `json:"contract_id"`
		ContractHash       string   `json:"contract_hash"`
		ContractHashPrefix string   `json:"contract_hash_prefix"`
		PolicyID           string   `json:"policy_id"`
		PolicyVersion      int      `json:"policy_version"`
		PolicyHash         string   `json:"policy_hash"`
		TermStart          string   `json:"term_start"`
		CapReasons         []string `json:"cap_reasons"`
	}
	if err := json.Unmarshal(canonicalSubject, &subject); err != nil {
		t.Fatalf("decode subject: %v", err)
	}
	if subject.Action != "create_lease" || subject.AgentID != f.agentID || subject.WalletID != f.walletID ||
		subject.Region != "cn-gd" || subject.Currency != "CNY" || subject.NodeClass != "dgx-spark-128g" ||
		subject.Model != "DeepSeek-V4.1-Flash" || subject.RecipeID != "rc-12" || subject.PeriodDays != "1" ||
		subject.Amount != "69.00" || subject.MonthToDateAfter != "69.00" || !strings.HasPrefix(subject.ContractID, "ct_") ||
		!strings.HasPrefix(subject.ContractHash, "sha256:") || !strings.HasPrefix(subject.ContractHashPrefix, "sha256:") ||
		subject.PolicyID != f.policyID || subject.PolicyVersion != 1 ||
		!strings.HasPrefix(subject.PolicyHash, "sha256:") || subject.TermStart != "2026-12-18T10:00:00+08:00" ||
		len(subject.CapReasons) != 1 || subject.CapReasons[0] != "OVER_PER_LEASE_CAP" {
		t.Fatalf("subject = %+v", subject)
	}
	var confEventPayload string
	if err := pool.QueryRow(ctx, `SELECT payload::text FROM events
		WHERE wallet_id = $1 AND agent_id = $2 AND type = 'confirmation.created' ORDER BY id DESC LIMIT 1`,
		f.walletID, f.agentID).Scan(&confEventPayload); err != nil {
		t.Fatalf("query confirmation.created event: %v", err)
	}
	if !strings.Contains(confEventPayload, pending.ConfirmationID) || !strings.Contains(confEventPayload, subject.ContractHash) ||
		!strings.Contains(confEventPayload, "OVER_PER_LEASE_CAP") {
		t.Fatalf("confirmation.created payload = %s", confEventPayload)
	}
	var leaseCount, contractCount, holdCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE agent_id = $1`, f.agentID).Scan(&leaseCount); err != nil || leaseCount != 0 {
		t.Fatalf("leases after pending = %d err=%v", leaseCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM contracts c JOIN leases l ON l.id = c.lease_id WHERE l.agent_id = $1`, f.agentID).Scan(&contractCount); err != nil || contractCount != 0 {
		t.Fatalf("contracts after pending = %d err=%v", contractCount, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE wallet_id = $1`, f.walletID).Scan(&holdCount); err != nil || holdCount != 0 {
		t.Fatalf("holds after pending = %d err=%v", holdCount, err)
	}
	assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")

	// Retry before approval is rejected.
	in.ConfirmationID = pending.ConfirmationID
	if _, err := svc.Create(ctx, in); !errors.Is(err, lease.ErrConfirmationNotApproved) {
		t.Fatalf("retry pending err = %v, want ErrConfirmationNotApproved", err)
	}

	// Simulate the passkey /confirm approval (A1-04).
	if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, pending.ConfirmationID, now); err != nil {
		t.Fatal(err)
	}
	draft, err := svc.Create(ctx, in)
	if err != nil {
		t.Fatalf("retry approved confirmation: %v", err)
	}
	if draft.Pending || draft.State != lease.StateDraft || draft.Contract.ContractID != subject.ContractID ||
		draft.ContractHash != subject.ContractHash || draft.Contract.Term.Start != subject.TermStart {
		t.Fatalf("confirmed draft = %+v subject=%+v", draft, subject)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, pending.ConfirmationID).Scan(&confStatus); err != nil || confStatus != "consumed" {
		t.Fatalf("confirmation status after retry = %q err=%v", confStatus, err)
	}
	var leaseConfirmation string
	if err := pool.QueryRow(ctx, `SELECT confirmation_id FROM leases WHERE id = $1`, draft.LeaseID).Scan(&leaseConfirmation); err != nil || leaseConfirmation != pending.ConfirmationID {
		t.Fatalf("lease confirmation_id = %q err=%v", leaseConfirmation, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE agent_id = $1`, f.agentID).Scan(&leaseCount); err != nil || leaseCount != 1 {
		t.Fatalf("leases after confirmed retry = %d err=%v", leaseCount, err)
	}

	// Retry again with the same confirmation must fail: consumed exactly once.
	if _, err := svc.Create(ctx, in); !errors.Is(err, lease.ErrConfirmationNotApproved) {
		t.Fatalf("second confirmed retry err = %v, want ErrConfirmationNotApproved", err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE agent_id = $1`, f.agentID).Scan(&leaseCount); err != nil || leaseCount != 1 {
		t.Fatalf("leases after second retry = %d err=%v", leaseCount, err)
	}

	// Signing the confirmed over-cap draft bypasses the cap failure (human
	// approval was for this exact contract) but still reserves the hold.
	sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
	signed, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig})
	if err != nil {
		t.Fatalf("sign confirmed draft: %v", err)
	}
	if signed.State != lease.StateSigned || signed.ContractHash != draft.ContractHash {
		t.Fatalf("signed confirmed draft = %+v", signed)
	}
	if err := contract.VerifyContract(signed.Contract, f.lesseePub, platformPub); err != nil {
		t.Fatalf("VerifyContract confirmed: %v", err)
	}
	assertWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")
}

func TestInt_ConfirmationMismatchExpiryHumanTokenAndInsufficientBalance(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)

	t.Run("request mismatch", func(t *testing.T) {
		suffix := fmt.Sprintf("mismatch_%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Caps.SpendPerLeaseMax = "50.00"
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", pol, now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		in := leaseCreateInput(f)
		pending, err := svc.Create(ctx, in)
		if err != nil || !pending.Pending {
			t.Fatalf("Create pending = %+v err=%v", pending, err)
		}
		if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, pending.ConfirmationID, now); err != nil {
			t.Fatal(err)
		}
		in.ConfirmationID = pending.ConfirmationID
		in.PeriodDays = 2
		if _, err := svc.Create(ctx, in); !errors.Is(err, lease.ErrConfirmationMismatch) {
			t.Fatalf("mismatched retry err = %v, want ErrConfirmationMismatch", err)
		}
		var status string
		if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, pending.ConfirmationID).Scan(&status); err != nil || status != "approved" {
			t.Fatalf("confirmation after mismatch = %q err=%v", status, err)
		}
		var leases int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE agent_id = $1`, f.agentID).Scan(&leases); err != nil || leases != 0 {
			t.Fatalf("leases after mismatch = %d err=%v", leases, err)
		}
	})

	t.Run("expired confirmation", func(t *testing.T) {
		suffix := fmt.Sprintf("expired_%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Caps.SpendPerLeaseMax = "50.00"
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", pol, now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		in := leaseCreateInput(f)
		pending, err := svc.Create(ctx, in)
		if err != nil || !pending.Pending {
			t.Fatalf("Create pending = %+v err=%v", pending, err)
		}
		if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, pending.ConfirmationID, now); err != nil {
			t.Fatal(err)
		}
		clockNow = now.Add(16 * time.Minute)
		in.ConfirmationID = pending.ConfirmationID
		if _, err := svc.Create(ctx, in); !errors.Is(err, lease.ErrConfirmationExpired) {
			t.Fatalf("expired confirmation retry err = %v, want ErrConfirmationExpired", err)
		}
	})

	t.Run("human token validated when supplied", func(t *testing.T) {
		suffix := fmt.Sprintf("htoken_%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Caps.SpendPerLeaseMax = "50.00"
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", pol, now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		in := leaseCreateInput(f)
		pending, err := svc.Create(ctx, in)
		if err != nil || !pending.Pending {
			t.Fatalf("Create pending = %+v err=%v", pending, err)
		}
		if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, pending.ConfirmationID, now); err != nil {
			t.Fatal(err)
		}
		const token = "qht_valid_lease_human_token_123456"
		tokenHash := sha256.Sum256([]byte(token))
		if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
			VALUES ($1, $2, $3, $4)`, tokenHash[:], pending.ConfirmationID, f.userID, now.Add(15*time.Minute)); err != nil {
			t.Fatal(err)
		}
		in.ConfirmationID = pending.ConfirmationID
		in.HumanToken = "qht_wrong_token"
		if _, err := svc.Create(ctx, in); !errors.Is(err, lease.ErrHumanTokenInvalid) {
			t.Fatalf("wrong human token err = %v, want ErrHumanTokenInvalid", err)
		}
		in.HumanToken = token
		if draft, err := svc.Create(ctx, in); err != nil || draft.Pending {
			t.Fatalf("valid human token draft = %+v err=%v", draft, err)
		}
		var usedAt sql.NullTime
		if err := pool.QueryRow(ctx, `SELECT used_at FROM human_tokens WHERE token_hash = $1`, tokenHash[:]).Scan(&usedAt); err != nil || !usedAt.Valid {
			t.Fatalf("human token used_at = %v err=%v", usedAt, err)
		}
	})

	t.Run("insufficient balance cannot be confirmed", func(t *testing.T) {
		suffix := fmt.Sprintf("insuff_%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Caps.SpendPerLeaseMax = "50.00"
		f := seedLeaseFixture(t, ctx, pool, suffix, "10.00", pol, now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		in := leaseCreateInput(f)
		// Over per-lease cap is checked before available balance, so the first
		// call returns pending_confirmation.
		pending, err := svc.Create(ctx, in)
		if err != nil || !pending.Pending {
			t.Fatalf("Create pending = %+v err=%v", pending, err)
		}
		if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, pending.ConfirmationID, now); err != nil {
			t.Fatal(err)
		}
		in.ConfirmationID = pending.ConfirmationID
		draft, err := svc.Create(ctx, in)
		if err != nil || draft.Pending {
			t.Fatalf("confirmed draft = %+v err=%v", draft, err)
		}
		sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
		if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); !errors.Is(err, lease.ErrInsufficientBalance) {
			t.Fatalf("sign insufficient balance err = %v, want ErrInsufficientBalance", err)
		}
		assertWallet(t, ctx, pool, f.walletID, "10.000000", "0.000000")
		var state string
		if err := pool.QueryRow(ctx, `SELECT state FROM leases WHERE id = $1`, draft.LeaseID).Scan(&state); err != nil || state != "draft" {
			t.Fatalf("state after insufficient sign = %q err=%v", state, err)
		}
	})

	t.Run("insufficient balance is not pending_confirmation", func(t *testing.T) {
		suffix := fmt.Sprintf("notpending_%d", time.Now().UnixNano())
		f := seedLeaseFixture(t, ctx, pool, suffix, "10.00", leaseTestPolicy(), now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		if _, err := svc.Create(ctx, leaseCreateInput(f)); !errors.Is(err, caps.ErrInsufficientBalance) {
			t.Fatalf("Create low balance err = %v, want caps.ErrInsufficientBalance", err)
		}
		var confirmations, leases int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM confirmations WHERE agent_id = $1`, f.agentID).Scan(&confirmations); err != nil || confirmations != 0 {
			t.Fatalf("confirmations after low balance = %d err=%v", confirmations, err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE agent_id = $1`, f.agentID).Scan(&leases); err != nil || leases != 0 {
			t.Fatalf("leases after low balance = %d err=%v", leases, err)
		}
	})
}

func TestInt_LeasePendingReasonCodesAndConcurrentRetry(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)

	t.Run("over monthly cap", func(t *testing.T) {
		suffix := fmt.Sprintf("monthly_%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Caps.SpendPerMonthMax = "100.00"
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", pol, now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		first, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || first.Pending {
			t.Fatalf("first Create = %+v err=%v", first, err)
		}
		sig := lesseeSignature(t, first.Contract, f.lesseePriv, clockNow)
		if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: first.LeaseID, AgentID: f.agentID, LesseeSig: sig}); err != nil {
			t.Fatalf("sign first: %v", err)
		}
		second, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || !second.Pending || second.ReasonCode != "OVER_MONTHLY_CAP" {
			t.Fatalf("second Create = %+v err=%v", second, err)
		}
	})

	t.Run("max concurrent leases", func(t *testing.T) {
		suffix := fmt.Sprintf("concurrent_%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Caps.MaxConcurrentLeases = 1
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", pol, now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		first, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || first.Pending {
			t.Fatalf("first Create = %+v err=%v", first, err)
		}
		sig := lesseeSignature(t, first.Contract, f.lesseePriv, clockNow)
		if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: first.LeaseID, AgentID: f.agentID, LesseeSig: sig}); err != nil {
			t.Fatalf("sign first: %v", err)
		}
		second, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || !second.Pending || second.ReasonCode != "MAX_CONCURRENT_LEASES" {
			t.Fatalf("second Create = %+v err=%v", second, err)
		}
	})

	t.Run("concurrent confirmed retry creates one lease", func(t *testing.T) {
		suffix := fmt.Sprintf("race_%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Caps.SpendPerLeaseMax = "50.00"
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", pol, now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		in := leaseCreateInput(f)
		pending, err := svc.Create(ctx, in)
		if err != nil || !pending.Pending {
			t.Fatalf("Create pending = %+v err=%v", pending, err)
		}
		if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, pending.ConfirmationID, now); err != nil {
			t.Fatal(err)
		}
		in.ConfirmationID = pending.ConfirmationID
		const workers = 8
		var wg sync.WaitGroup
		var mu sync.Mutex
		successes := 0
		var otherErrs []error
		start := make(chan struct{})
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				res, err := svc.Create(ctx, in)
				mu.Lock()
				defer mu.Unlock()
				if err == nil && !res.Pending {
					successes++
					return
				}
				if err != nil && !errors.Is(err, lease.ErrConfirmationNotApproved) && !errors.Is(err, lease.ErrConfirmationMismatch) {
					otherErrs = append(otherErrs, err)
				}
			}()
		}
		close(start)
		wg.Wait()
		for _, err := range otherErrs {
			t.Errorf("concurrent retry unexpected error: %v", err)
		}
		if successes != 1 {
			t.Fatalf("concurrent confirmed retries succeeded = %d, want 1", successes)
		}
		var leases int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE agent_id = $1`, f.agentID).Scan(&leases); err != nil || leases != 1 {
			t.Fatalf("leases after concurrent retry = %d err=%v", leases, err)
		}
	})
}

func TestInt_LeaseAgentStatusRegionAndHumanTokenBranches(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)

	t.Run("frozen and revoked agent rejected at create and sign", func(t *testing.T) {
		suffix := fmt.Sprintf("frozen_%d", time.Now().UnixNano())
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		in := leaseCreateInput(f)
		draft, err := svc.Create(ctx, in)
		if err != nil || draft.Pending {
			t.Fatalf("draft Create = %+v err=%v", draft, err)
		}
		sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
		for _, status := range []string{"frozen", "revoked"} {
			if _, err := pool.Exec(ctx, `UPDATE agents SET status = $2 WHERE id = $1`, f.agentID, status); err != nil {
				t.Fatalf("set agent %s: %v", status, err)
			}
			if _, err := svc.Create(ctx, in); !errors.Is(err, lease.ErrAgentNotActive) {
				t.Fatalf("%s Create err = %v, want ErrAgentNotActive", status, err)
			}
			if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); !errors.Is(err, lease.ErrAgentNotActive) {
				t.Fatalf("%s Sign err = %v, want ErrAgentNotActive", status, err)
			}
		}
		assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
		var state string
		if err := pool.QueryRow(ctx, `SELECT state FROM leases WHERE id = $1`, draft.LeaseID).Scan(&state); err != nil || state != "draft" {
			t.Fatalf("lease state after inactive sign = %q err=%v", state, err)
		}
		var holds, leases int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE wallet_id = $1`, f.walletID).Scan(&holds); err != nil || holds != 0 {
			t.Fatalf("holds after inactive = %d err=%v", holds, err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE agent_id = $1`, f.agentID).Scan(&leases); err != nil || leases != 1 {
			t.Fatalf("leases after inactive = %d err=%v", leases, err)
		}
	})

	t.Run("wallet region mismatch at create and sign", func(t *testing.T) {
		suffix := fmt.Sprintf("region_%d", time.Now().UnixNano())
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		in := leaseCreateInput(f)
		in.Region = "us-east"
		if _, err := svc.Create(ctx, in); !errors.Is(err, region.ErrRegionMismatch) {
			t.Fatalf("region-mismatch Create err = %v, want ErrRegionMismatch", err)
		}
		in.Region = "cn-gd"
		draft, err := svc.Create(ctx, in)
		if err != nil || draft.Pending {
			t.Fatalf("draft Create = %+v err=%v", draft, err)
		}
		sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
		if _, err := pool.Exec(ctx, `UPDATE leases SET region_id = 'us-east' WHERE id = $1`, draft.LeaseID); err != nil {
			t.Fatalf("tamper lease region: %v", err)
		}
		if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); !errors.Is(err, region.ErrRegionMismatch) {
			t.Fatalf("region-mismatch Sign err = %v, want ErrRegionMismatch", err)
		}
		assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
	})

	t.Run("human token bound to another confirmation", func(t *testing.T) {
		suffix := fmt.Sprintf("tokenbind_%d", time.Now().UnixNano())
		pol := leaseTestPolicy()
		pol.Caps.SpendPerLeaseMax = "50.00"
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", pol, now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		in := leaseCreateInput(f)
		p1, err := svc.Create(ctx, in)
		if err != nil || !p1.Pending {
			t.Fatalf("Create pending 1 = %+v err=%v", p1, err)
		}
		p2, err := svc.Create(ctx, in)
		if err != nil || !p2.Pending || p2.ConfirmationID == p1.ConfirmationID {
			t.Fatalf("Create pending 2 = %+v err=%v", p2, err)
		}
		if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id IN ($1, $3)`,
			p1.ConfirmationID, now, p2.ConfirmationID); err != nil {
			t.Fatal(err)
		}
		const token = "qht_bound_to_first_confirmation_123456"
		tokenHash := sha256.Sum256([]byte(token))
		if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, expires_at)
			VALUES ($1, $2, $3, $4)`, tokenHash[:], p1.ConfirmationID, f.userID, now.Add(15*time.Minute)); err != nil {
			t.Fatal(err)
		}
		in.ConfirmationID = p2.ConfirmationID
		in.HumanToken = token
		if _, err := svc.Create(ctx, in); !errors.Is(err, lease.ErrConfirmationMismatch) {
			t.Fatalf("wrong-bound token err = %v, want ErrConfirmationMismatch", err)
		}
		var status string
		if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, p2.ConfirmationID).Scan(&status); err != nil || status != "approved" {
			t.Fatalf("p2 status after wrong-bound token = %q err=%v", status, err)
		}
		var leases int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE agent_id = $1`, f.agentID).Scan(&leases); err != nil || leases != 0 {
			t.Fatalf("leases after wrong-bound token = %d err=%v", leases, err)
		}
	})

	for _, tc := range []struct {
		name    string
		used    bool
		expires time.Time
		wantErr error
	}{
		{"human token already used", true, now.Add(15 * time.Minute), lease.ErrHumanTokenUsed},
		{"human token expired", false, now.Add(-time.Minute), lease.ErrHumanTokenExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suffix := fmt.Sprintf("token_%d", time.Now().UnixNano())
			pol := leaseTestPolicy()
			pol.Caps.SpendPerLeaseMax = "50.00"
			f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", pol, now)
			clockNow := now
			svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
			in := leaseCreateInput(f)
			pending, err := svc.Create(ctx, in)
			if err != nil || !pending.Pending {
				t.Fatalf("Create pending = %+v err=%v", pending, err)
			}
			if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, pending.ConfirmationID, now); err != nil {
				t.Fatal(err)
			}
			token := "qht_state_branch_" + suffix // token_hash is the primary key
			tokenHash := sha256.Sum256([]byte(token))
			usedAt := pgtype.Timestamptz{}
			if tc.used {
				usedAt = pgtype.Timestamptz{Time: now, Valid: true}
			}
			if _, err := pool.Exec(ctx, `INSERT INTO human_tokens (token_hash, confirmation_id, user_id, used_at, expires_at)
				VALUES ($1, $2, $3, $4, $5)`, tokenHash[:], pending.ConfirmationID, f.userID, usedAt, tc.expires); err != nil {
				t.Fatal(err)
			}
			in.ConfirmationID = pending.ConfirmationID
			in.HumanToken = token
			if _, err := svc.Create(ctx, in); !errors.Is(err, tc.wantErr) {
				t.Fatalf("Create with token err = %v, want %v", err, tc.wantErr)
			}
			var status string
			if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, pending.ConfirmationID).Scan(&status); err != nil || status != "approved" {
				t.Fatalf("confirmation status after token error = %q err=%v", status, err)
			}
			var leases int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE agent_id = $1`, f.agentID).Scan(&leases); err != nil || leases != 0 {
				t.Fatalf("leases after token error = %d err=%v", leases, err)
			}
		})
	}
}

func TestInt_SI02_ConcurrentSignHoldWrite(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("si02sign_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	pol := leaseTestPolicy()
	pol.Caps.SpendPerLeaseMax = "200.00"
	pol.Caps.SpendPerMonthMax = "200.00"
	pol.Caps.MaxConcurrentLeases = 100
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", pol, now)
	clockNow := now
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })

	const drafts = 5
	created := make([]leaseSignDraft, 0, drafts)
	for i := 0; i < drafts; i++ {
		res, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || res.Pending {
			t.Fatalf("Create draft %d = %+v err=%v", i, res, err)
		}
		created = append(created, leaseSignDraft{
			leaseID: res.LeaseID,
			sig:     lesseeSignature(t, res.Contract, f.lesseePriv, clockNow),
		})
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	capErrors := 0
	var otherErrs []error
	start := make(chan struct{})
	for _, d := range created {
		d := d
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res, err := svc.Sign(ctx, lease.SignInput{LeaseID: d.leaseID, AgentID: f.agentID, LesseeSig: d.sig})
			mu.Lock()
			defer mu.Unlock()
			if err == nil && res.State == lease.StateSigned {
				successes++
				return
			}
			if errors.Is(err, caps.ErrOverMonthlyCap) {
				capErrors++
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
	if successes != 2 || capErrors != drafts-2 {
		t.Fatalf("concurrent sign successes=%d capErrors=%d, want 2/%d", successes, capErrors, drafts-2)
	}
	var openTotal, heldTotal, balance string
	if err := pool.QueryRow(ctx, `SELECT COALESCE(SUM(amount), 0)::text FROM holds WHERE wallet_id = $1 AND status = 'open'`, f.walletID).Scan(&openTotal); err != nil {
		t.Fatalf("query open holds total: %v", err)
	}
	if openTotal != "138.000000" {
		t.Fatalf("open holds total = %s, want 138.000000", openTotal)
	}
	if err := pool.QueryRow(ctx, `SELECT held::text, balance::text FROM wallets WHERE id = $1`, f.walletID).Scan(&heldTotal, &balance); err != nil {
		t.Fatal(err)
	}
	if heldTotal != "138.000000" || balance != "862.000000" {
		t.Fatalf("wallet held=%s balance=%s, want 138.000000 / 862.000000", heldTotal, balance)
	}
	var signedLeases, signedEvents, signedAudits, ledgerRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE agent_id = $1 AND state = 'signed'`, f.agentID).Scan(&signedLeases); err != nil || signedLeases != 2 {
		t.Fatalf("signed leases = %d err=%v, want 2", signedLeases, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND agent_id = $2 AND type = 'lease.signed'`, f.walletID, f.agentID).Scan(&signedEvents); err != nil || signedEvents != 2 {
		t.Fatalf("lease.signed events = %d err=%v, want 2", signedEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'lease.signed' AND ledger_seq IS NOT NULL`, f.agentID).Scan(&signedAudits); err != nil || signedAudits != 2 {
		t.Fatalf("lease.signed audits = %d err=%v, want 2", signedAudits, err)
	}
	leaseIDs := make([]string, 0, len(created))
	for _, d := range created {
		leaseIDs = append(leaseIDs, d.leaseID)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE region_id = 'cn-gd' AND kind = 'lease.signed' AND ref_id = ANY($1)`, leaseIDs).Scan(&ledgerRows); err != nil || ledgerRows != 2 {
		t.Fatalf("lease.signed ledger rows = %d err=%v, want 2", ledgerRows, err)
	}
}

type leaseSignDraft struct {
	leaseID string
	sig     string
}

func TestInt_StateMachineOptimisticConcurrencyAndTransitions(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)

	leaseStateVersion := func(t *testing.T, leaseID string) (string, int) {
		t.Helper()
		var state string
		var version int
		if err := pool.QueryRow(ctx, `SELECT state, version FROM leases WHERE id = $1`, leaseID).Scan(&state, &version); err != nil {
			t.Fatalf("query lease state/version: %v", err)
		}
		return state, version
	}

	t.Run("full transition sequence", func(t *testing.T) {
		suffix := fmt.Sprintf("stateflow_%d", time.Now().UnixNano())
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		draft, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || draft.Pending {
			t.Fatalf("Create = %+v err=%v", draft, err)
		}
		sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
		if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); err != nil {
			t.Fatalf("Sign: %v", err)
		}
		state, version := leaseStateVersion(t, draft.LeaseID)
		if state != lease.StateSigned || version != 1 {
			t.Fatalf("after sign state=%s version=%d", state, version)
		}

		type step struct {
			trigger     lease.Trigger
			from        lease.State
			to          lease.State
			wantVersion int
			event       string
		}
		steps := []step{
			{lease.TriggerSchedulingOK, lease.StateSigned, lease.StateProvisioning, 2, "lease.provisioning"},
			{lease.TriggerHealthcheckPass, lease.StateProvisioning, lease.StateActive, 3, "lease.ready"},
			{lease.TriggerRenewalAllowed, lease.StateActive, lease.StateActive, 4, "lease.renewed"},
			{lease.TriggerMigrationOffered, lease.StateActive, lease.StateActive, 5, "lease.migration_offered"},
			{lease.TriggerRenewalNeedsApproval, lease.StateActive, lease.StateExpiring, 6, "lease.expiring"},
			{lease.TriggerRenewalApproved, lease.StateExpiring, lease.StateActive, 7, "lease.renewed"},
			{lease.TriggerRenewalOffOrDenied, lease.StateActive, lease.StateExpiring, 8, "lease.expiring"},
			{lease.TriggerGraceExpired, lease.StateExpiring, lease.StateTerminated, 9, "lease.terminated"},
		}
		prevVersion := 1
		for _, st := range steps {
			res, err := svc.Transition(ctx, lease.TransitionInput{
				LeaseID:         draft.LeaseID,
				ExpectedVersion: prevVersion,
				Trigger:         st.trigger,
			})
			if err != nil {
				t.Fatalf("Transition %s: %v", st.trigger, err)
			}
			if res.From != st.from || res.To != st.to || res.Version != st.wantVersion ||
				res.EventType != st.event || res.LedgerSeq < 1 {
				t.Fatalf("Transition %s result = %+v, want %+v", st.trigger, res, st)
			}
			state, version = leaseStateVersion(t, draft.LeaseID)
			if state != string(st.to) || version != st.wantVersion {
				t.Fatalf("after %s state=%s version=%d, want %s/%d", st.trigger, state, version, st.to, st.wantVersion)
			}
			var ledgerKind, ledgerBody string
			if err := pool.QueryRow(ctx, `SELECT kind, body::text FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`,
				res.LedgerSeq).Scan(&ledgerKind, &ledgerBody); err != nil {
				t.Fatalf("query ledger entry %d: %v", res.LedgerSeq, err)
			}
			if ledgerKind != st.event || !strings.Contains(ledgerBody, draft.LeaseID) ||
				!strings.Contains(ledgerBody, string(st.from)) || !strings.Contains(ledgerBody, string(st.to)) {
				t.Fatalf("ledger entry %s = kind %q body %s", st.trigger, ledgerKind, ledgerBody)
			}
			if err := ledger.VerifyRegion(ctx, pool, "cn-gd", res.LedgerSeq, res.LedgerSeq); err != nil {
				t.Fatalf("VerifyRegion %d: %v", res.LedgerSeq, err)
			}
			var eventCount int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND agent_id = $2 AND type = $3
				AND payload->>'lease_id' = $4`, f.walletID, f.agentID, st.event, draft.LeaseID).Scan(&eventCount); err != nil || eventCount == 0 {
				t.Fatalf("event %s count = %d err=%v", st.event, eventCount, err)
			}
			var auditCount int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = $2
				AND ledger_seq = $3`, f.agentID, st.event, res.LedgerSeq).Scan(&auditCount); err != nil || auditCount != 1 {
				t.Fatalf("audit %s count = %d err=%v", st.event, auditCount, err)
			}
			prevVersion = st.wantVersion
		}

		// Terminal states reject every trigger and leave the row untouched.
		if _, err := svc.Transition(ctx, lease.TransitionInput{
			LeaseID: draft.LeaseID, ExpectedVersion: 9, Trigger: lease.TriggerLesseeCancel,
		}); !errors.Is(err, lease.ErrInvalidStateTransition) {
			t.Fatalf("transition from terminated err = %v, want ErrInvalidStateTransition", err)
		}
		state, version = leaseStateVersion(t, draft.LeaseID)
		if state != lease.StateTerminated || version != 9 {
			t.Fatalf("terminal transition mutated state=%s version=%d", state, version)
		}
	})

	t.Run("invalid transition rejected without side effects", func(t *testing.T) {
		suffix := fmt.Sprintf("invalid_%d", time.Now().UnixNano())
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		draft, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || draft.Pending {
			t.Fatalf("Create = %+v err=%v", draft, err)
		}
		sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
		if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); err != nil {
			t.Fatal(err)
		}
		var ledgerBefore, eventsBefore int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, draft.LeaseID).Scan(&ledgerBefore); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND agent_id = $2`, f.walletID, f.agentID).Scan(&eventsBefore); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Transition(ctx, lease.TransitionInput{
			LeaseID: draft.LeaseID, ExpectedVersion: 1, Trigger: lease.TriggerHealthcheckPass,
		}); !errors.Is(err, lease.ErrInvalidStateTransition) {
			t.Fatalf("invalid transition err = %v, want ErrInvalidStateTransition", err)
		}
		// Expected version too high is also an optimistic concurrency conflict.
		if _, err := svc.Transition(ctx, lease.TransitionInput{
			LeaseID: draft.LeaseID, ExpectedVersion: 2, Trigger: lease.TriggerSchedulingOK,
		}); !errors.Is(err, lease.ErrVersionConflict) {
			t.Fatalf("future version transition err = %v, want ErrVersionConflict", err)
		}
		// Failure details are rejected on non-failed transitions.
		if _, err := svc.Transition(ctx, lease.TransitionInput{
			LeaseID: draft.LeaseID, ExpectedVersion: 1, Trigger: lease.TriggerSchedulingOK,
			Reason: "DRAFT_EXPIRED", Remediation: []string{"create a new lease"},
		}); !errors.Is(err, lease.ErrInvalidInput) {
			t.Fatalf("non-failed failure details err = %v, want ErrInvalidInput", err)
		}
		state, version := leaseStateVersion(t, draft.LeaseID)
		if state != lease.StateSigned || version != 1 {
			t.Fatalf("invalid transition mutated state=%s version=%d", state, version)
		}
		var ledgerAfter, eventsAfter int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, draft.LeaseID).Scan(&ledgerAfter); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND agent_id = $2`, f.walletID, f.agentID).Scan(&eventsAfter); err != nil {
			t.Fatal(err)
		}
		if ledgerAfter != ledgerBefore || eventsAfter != eventsBefore {
			t.Fatalf("invalid transition wrote ledger/events: ledger %d->%d events %d->%d", ledgerBefore, ledgerAfter, eventsBefore, eventsAfter)
		}
	})

	t.Run("concurrent transitions one winner", func(t *testing.T) {
		suffix := fmt.Sprintf("state_race_%d", time.Now().UnixNano())
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		draft, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || draft.Pending {
			t.Fatalf("Create = %+v err=%v", draft, err)
		}
		sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
		if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); err != nil {
			t.Fatal(err)
		}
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
				res, err := svc.Transition(ctx, lease.TransitionInput{
					LeaseID: draft.LeaseID, ExpectedVersion: 1, Trigger: lease.TriggerSchedulingOK,
				})
				mu.Lock()
				defer mu.Unlock()
				if err == nil && res.To == lease.StateProvisioning && res.Version == 2 {
					successes++
					return
				}
				if errors.Is(err, lease.ErrVersionConflict) {
					conflicts++
					return
				}
				otherErrs = append(otherErrs, err)
			}()
		}
		close(start)
		wg.Wait()
		for _, err := range otherErrs {
			t.Errorf("concurrent transition unexpected error: %v", err)
		}
		if successes != 1 || conflicts != workers-1 {
			t.Fatalf("concurrent transitions successes=%d conflicts=%d, want 1/%d", successes, conflicts, workers-1)
		}
		state, version := leaseStateVersion(t, draft.LeaseID)
		if state != lease.StateProvisioning || version != 2 {
			t.Fatalf("after concurrent transitions state=%s version=%d", state, version)
		}
		var ledgerRows, eventRows, auditRows int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.provisioning'`, draft.LeaseID).Scan(&ledgerRows); err != nil || ledgerRows != 1 {
			t.Fatalf("lease.provisioning ledger rows = %d err=%v, want 1", ledgerRows, err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND agent_id = $2 AND type = 'lease.provisioning'`, f.walletID, f.agentID).Scan(&eventRows); err != nil || eventRows != 1 {
			t.Fatalf("lease.provisioning events = %d err=%v, want 1", eventRows, err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'lease.provisioning' AND ledger_seq IS NOT NULL`, f.agentID).Scan(&auditRows); err != nil || auditRows != 1 {
			t.Fatalf("lease.provisioning audits = %d err=%v, want 1", auditRows, err)
		}
	})

	t.Run("failed transitions carry reason and remediation", func(t *testing.T) {
		suffix := fmt.Sprintf("state_fail_%d", time.Now().UnixNano())
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		draft, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || draft.Pending {
			t.Fatalf("Create = %+v err=%v", draft, err)
		}
		res, err := svc.Transition(ctx, lease.TransitionInput{
			LeaseID: draft.LeaseID, ExpectedVersion: 0, Trigger: lease.TriggerDraftExpired,
			Reason: "DRAFT_EXPIRED", Remediation: []string{"create a new lease"},
		})
		if err != nil {
			t.Fatalf("draft failed transition: %v", err)
		}
		if res.To != lease.StateFailed || res.Version != 1 || res.EventType != "lease.failed" {
			t.Fatalf("failed transition result = %+v", res)
		}
		var ledgerBody string
		if err := pool.QueryRow(ctx, `SELECT body::text FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`, res.LedgerSeq).Scan(&ledgerBody); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(ledgerBody, "DRAFT_EXPIRED") || !strings.Contains(ledgerBody, "create a new lease") {
			t.Fatalf("failed ledger body = %s", ledgerBody)
		}
		state, version := leaseStateVersion(t, draft.LeaseID)
		if state != lease.StateFailed || version != 1 {
			t.Fatalf("failed state=%s version=%d", state, version)
		}
	})

	t.Run("generic transition rejects sign trigger", func(t *testing.T) {
		suffix := fmt.Sprintf("state_sign_%d", time.Now().UnixNano())
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		draft, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || draft.Pending {
			t.Fatalf("Create = %+v err=%v", draft, err)
		}
		if _, err := svc.Transition(ctx, lease.TransitionInput{
			LeaseID: draft.LeaseID, ExpectedVersion: 0, Trigger: lease.TriggerSign,
		}); !errors.Is(err, lease.ErrInvalidStateTransition) {
			t.Fatalf("Transition(sign) err = %v, want ErrInvalidStateTransition", err)
		}
		state, version := leaseStateVersion(t, draft.LeaseID)
		if state != lease.StateDraft || version != 0 {
			t.Fatalf("Transition(sign) mutated state=%s version=%d", state, version)
		}
		var ledgerRows, holds int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, draft.LeaseID).Scan(&ledgerRows); err != nil || ledgerRows != 0 {
			t.Fatalf("Transition(sign) ledger rows = %d err=%v", ledgerRows, err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, draft.LeaseID).Scan(&holds); err != nil || holds != 0 {
			t.Fatalf("Transition(sign) holds = %d err=%v", holds, err)
		}
		assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
	})

	t.Run("sign vs transition race leaves one outcome", func(t *testing.T) {
		suffix := fmt.Sprintf("sign_race_%d", time.Now().UnixNano())
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		draft, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || draft.Pending {
			t.Fatalf("Create = %+v err=%v", draft, err)
		}
		sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
		start := make(chan struct{})
		var wg sync.WaitGroup
		var mu sync.Mutex
		successes := 0
		var errs []error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig})
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				successes++
			} else {
				errs = append(errs, err)
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			_, err := svc.Transition(ctx, lease.TransitionInput{
				LeaseID: draft.LeaseID, ExpectedVersion: 0, Trigger: lease.TriggerDraftExpired,
				Reason: "DRAFT_EXPIRED", Remediation: []string{"create a new lease"},
			})
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				successes++
			} else {
				errs = append(errs, err)
			}
		}()
		close(start)
		wg.Wait()
		if successes != 1 {
			t.Fatalf("sign/transition race successes = %d errs=%v, want exactly 1", successes, errs)
		}
		for _, err := range errs {
			if !errors.Is(err, lease.ErrInvalidStateTransition) && !errors.Is(err, lease.ErrVersionConflict) {
				t.Fatalf("sign/transition race unexpected error: %v", err)
			}
		}
		state, version := leaseStateVersion(t, draft.LeaseID)
		if version != 1 || (state != lease.StateSigned && state != lease.StateFailed) {
			t.Fatalf("race final state=%s version=%d, want signed or failed at version 1", state, version)
		}
		var ledgerRows int
		var ledgerKind string
		if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(MAX(kind), '') FROM ledger_entries WHERE ref_id = $1`, draft.LeaseID).Scan(&ledgerRows, &ledgerKind); err != nil || ledgerRows != 1 {
			t.Fatalf("race ledger rows=%d kind=%s err=%v, want 1", ledgerRows, ledgerKind, err)
		}
		var holds int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, draft.LeaseID).Scan(&holds); err != nil {
			t.Fatal(err)
		}
		if state == lease.StateSigned {
			if ledgerKind != "lease.signed" || holds != 1 {
				t.Fatalf("signed race outcome ledgerKind=%s holds=%d", ledgerKind, holds)
			}
			assertWallet(t, ctx, pool, f.walletID, "931.000000", "69.000000")
		} else {
			if ledgerKind != "lease.failed" || holds != 0 {
				t.Fatalf("failed race outcome ledgerKind=%s holds=%d", ledgerKind, holds)
			}
			assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")
		}
	})
}

func assertWallet(t *testing.T, ctx context.Context, pool *pgxpool.Pool, walletID, wantBalance, wantHeld string) {
	t.Helper()
	var balance, held string
	if err := pool.QueryRow(ctx, `SELECT balance::text, held::text FROM wallets WHERE id = $1`, walletID).Scan(&balance, &held); err != nil {
		t.Fatalf("query wallet: %v", err)
	}
	if balance != wantBalance || held != wantHeld {
		t.Fatalf("wallet %s balance=%s held=%s, want %s / %s", walletID, balance, held, wantBalance, wantHeld)
	}
}

func openLeaseTestPool(t *testing.T) *pgxpool.Pool {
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

func TestInt_ConfirmedLeaseCapBypassIsNarrowAndMonthToDateCeiling(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)

	setupPending := func(t *testing.T, suffix string) (leaseFixture, *lease.Service, lease.CreateInput) {
		t.Helper()
		pol := leaseTestPolicy()
		pol.Caps.SpendPerMonthMax = "100.00"
		f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", pol, now)
		clockNow := now
		svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
		dummyLease := "ls_dummy_" + suffix
		if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end)
			VALUES ($1, $2, $3, 'cn-gd', 'terminated', $4, $5)`, dummyLease, f.walletID, f.agentID, now, now.Add(time.Hour)); err != nil {
			t.Fatalf("seed dummy lease: %v", err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq)
			VALUES ($1, $2, 'rental_hour', 40, 'CNY', $3, $4, 0)`, "ch_prior_"+suffix, dummyLease, now, now.Add(time.Hour)); err != nil {
			t.Fatalf("seed prior charge: %v", err)
		}
		in := leaseCreateInput(f)
		pending, err := svc.Create(ctx, in)
		if err != nil || !pending.Pending || pending.ReasonCode != lease.ReasonOverMonthlyCap {
			t.Fatalf("Create pending = %+v err=%v", pending, err)
		}
		if _, err := pool.Exec(ctx, `UPDATE confirmations SET status = 'approved', approved_at = $2 WHERE id = $1`, pending.ConfirmationID, now); err != nil {
			t.Fatal(err)
		}
		in.ConfirmationID = pending.ConfirmationID
		return f, svc, in
	}

	t.Run("unapproved cap reason still blocks signing", func(t *testing.T) {
		suffix := fmt.Sprintf("capnarrow_%d", time.Now().UnixNano())
		f, svc, in := setupPending(t, suffix)
		dummyLease := "ls_dummy_" + suffix
		draft, err := svc.Create(ctx, in)
		if err != nil || draft.Pending {
			t.Fatalf("confirmed draft = %+v err=%v", draft, err)
		}
		// Remove the charge so the monthly cap passes, then add two active
		// leases so signing hits MAX_CONCURRENT_LEASES (not the approved
		// OVER_MONTHLY_CAP reason).
		if _, err := pool.Exec(ctx, `DELETE FROM charges WHERE lease_id = $1`, dummyLease); err != nil {
			t.Fatalf("delete prior charge: %v", err)
		}
		for i := 0; i < 2; i++ {
			id := fmt.Sprintf("ls_active_%s_%d", suffix, i)
			if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end)
				VALUES ($1, $2, $3, 'cn-gd', 'signed', $4, $5)`, id, f.walletID, f.agentID, now, now.Add(24*time.Hour)); err != nil {
				t.Fatalf("seed active lease: %v", err)
			}
		}
		sig := lesseeSignature(t, draft.Contract, f.lesseePriv, now)
		if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); !errors.Is(err, caps.ErrMaxConcurrentLeases) {
			t.Fatalf("sign with unapproved cap reason err = %v, want ErrMaxConcurrentLeases", err)
		}
		var state string
		if err := pool.QueryRow(ctx, `SELECT state FROM leases WHERE id = $1`, draft.LeaseID).Scan(&state); err != nil || state != "draft" {
			t.Fatalf("state after rejected sign = %q err=%v", state, err)
		}
		var holds int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, draft.LeaseID).Scan(&holds); err != nil || holds != 0 {
			t.Fatalf("holds after rejected sign = %d err=%v", holds, err)
		}
	})

	t.Run("month-to-date above approved ceiling rejected on create retry", func(t *testing.T) {
		suffix := fmt.Sprintf("capmtdcreate_%d", time.Now().UnixNano())
		_, svc, in := setupPending(t, suffix)
		dummyLease := "ls_dummy_" + suffix
		if _, err := pool.Exec(ctx, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq)
			VALUES ($1, $2, 'rental_hour', 10, 'CNY', $3, $4, 0)`, "ch_later_"+suffix, dummyLease, now.Add(time.Hour), now.Add(2*time.Hour)); err != nil {
			t.Fatalf("seed later charge: %v", err)
		}
		if _, err := svc.Create(ctx, in); !errors.Is(err, lease.ErrConfirmationMismatch) {
			t.Fatalf("create retry with higher MTD err = %v, want ErrConfirmationMismatch", err)
		}
		var status string
		if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, in.ConfirmationID).Scan(&status); err != nil || status != "approved" {
			t.Fatalf("confirmation status = %q err=%v, want approved (not consumed)", status, err)
		}
	})

	t.Run("month-to-date above approved ceiling rejected on sign", func(t *testing.T) {
		suffix := fmt.Sprintf("capmtdsign_%d", time.Now().UnixNano())
		f, svc, in := setupPending(t, suffix)
		dummyLease := "ls_dummy_" + suffix
		draft, err := svc.Create(ctx, in)
		if err != nil || draft.Pending {
			t.Fatalf("confirmed draft = %+v err=%v", draft, err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO charges (id, lease_id, kind, amount, currency, window_start, window_end, ledger_seq)
			VALUES ($1, $2, 'rental_hour', 15, 'CNY', $3, $4, 0)`, "ch_later_"+suffix, dummyLease, now.Add(time.Hour), now.Add(2*time.Hour)); err != nil {
			t.Fatalf("seed later charge: %v", err)
		}
		sig := lesseeSignature(t, draft.Contract, f.lesseePriv, now)
		if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); !errors.Is(err, lease.ErrConfirmationMismatch) {
			t.Fatalf("sign with higher MTD err = %v, want ErrConfirmationMismatch", err)
		}
		var state string
		if err := pool.QueryRow(ctx, `SELECT state FROM leases WHERE id = $1`, draft.LeaseID).Scan(&state); err != nil || state != "draft" {
			t.Fatalf("state after rejected sign = %q err=%v", state, err)
		}
		var holds int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE lease_id = $1`, draft.LeaseID).Scan(&holds); err != nil || holds != 0 {
			t.Fatalf("holds after rejected sign = %d err=%v", holds, err)
		}
	})
}
