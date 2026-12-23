package nodes_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/billing"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
	"github.com/ql/compute-lease/internal/region"
	"github.com/ql/compute-lease/nodeagent/supervisor"
)

type nodeLeaseFixture struct {
	agentID    string
	walletID   string
	userID     string
	lesseePriv ed25519.PrivateKey
	now        time.Time
}

func seedNodeLeaseFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix string, now time.Time) nodeLeaseFixture {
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
		VALUES ($1, $2, 'cn-gd', 'CNY', 1000, 0)`, walletID, userID); err != nil {
		t.Fatalf("seed wallet: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, wallet_id, display_name, pubkey, key_fp, status, created_at)
		VALUES ($1, $2, 'node test agent', $3, $4, 'active', $5)`,
		agentID, walletID, []byte(pub), auth.KeyFingerprint(pub), now); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	pol := policy.Policy{
		Agent:    agentID,
		Version:  1,
		Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax:       "200.00",
			SpendPerMonthMax:       "3000.00",
			UsagePerLeasePerDayMax: "50.00",
			MaxConcurrentLeases:    4,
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
	body, hash, err := policy.CanonicalBody(pol)
	if err != nil {
		t.Fatalf("canonical policy: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policies (id, version, agent_id, body, body_hash, approved_at)
		VALUES ($1, 1, $2, $3::jsonb, $4, $5)`, policyID, agentID, string(body), hash[:], now); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	return nodeLeaseFixture{agentID: agentID, walletID: walletID, userID: userID, lesseePriv: priv, now: now}
}

// nodesSettleProvisioningFail wires the production hold-release settlement
// into a nodes test service (same mapping as cmd/api).
func nodesSettleProvisioningFail(t *testing.T) func(context.Context, pgx.Tx, string, time.Time) error {
	t.Helper()
	cat := pricing.DefaultCatalog()
	return func(ctx context.Context, tx pgx.Tx, leaseID string, now time.Time) error {
		_, err := billing.SettleProvisioningFailInTx(ctx, tx, cat, leaseID, now, 0)
		if errors.Is(err, billing.ErrNoOpenHold) {
			return nil
		}
		if errors.Is(err, billing.ErrLeaseNotActive) || errors.Is(err, billing.ErrLeaseNotFound) {
			return nodes.ErrInvalidStateTransition
		}
		return err
	}
}

func createSignedLease(t *testing.T, ctx context.Context, pool *pgxpool.Pool, f nodeLeaseFixture) (leaseID string, leaseContract contract.Contract) {
	t.Helper()
	platform, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := lease.NewService(pool, pricing.DefaultCatalog(), platform, lease.Config{
		AppBaseURL: "https://app.ql.example",
		Now:        func() time.Time { return f.now },
	})
	if err != nil {
		t.Fatalf("lease.NewService: %v", err)
	}
	draft, err := svc.Create(ctx, lease.CreateInput{
		AgentID: f.agentID, Region: "cn-gd", NodeClass: "dgx-spark-128g",
		RecipeID: "rc-12", PeriodDays: 1, CtxIn: 100000, CtxOut: 4096,
	})
	if err != nil || draft.Pending {
		t.Fatalf("Create lease = %+v err=%v", draft, err)
	}
	signed := draft.Contract
	if err := contract.SignAsLessee(&signed, f.lesseePriv, f.now); err != nil {
		t.Fatalf("SignAsLessee: %v", err)
	}
	if _, err := svc.Sign(ctx, lease.SignInput{
		LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: signed.Signatures.LesseeAgent.Sig,
	}); err != nil {
		t.Fatalf("Sign lease: %v", err)
	}
	return draft.LeaseID, draft.Contract
}

var _ = contract.SpecVersion

func openNodesTestPool(t *testing.T) *pgxpool.Pool {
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
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer sqlDB.Close()
	if err := sqlDB.PingContext(ctx); err != nil {
		t.Fatalf("ping postgres: %v", err)
	}
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.UpContext(ctx, sqlDB, filepath.Join("..", "..", "db", "migrations")); err != nil {
		t.Fatalf("goose up: %v", err)
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestInt_NodeRegistryAuthAndFreeCounts(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
		VALUES ('cn-gd', 'CNY', 'Asia/Shanghai', 'CN', true) ON CONFLICT DO NOTHING`); err != nil {
		t.Fatalf("seed region: %v", err)
	}
	svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}
	ca := newTestCA(t)
	certA := ca.issue(t, "node-a", true)
	certB := ca.issue(t, "node-b", true)
	fpA, fpB := nodes.CertFingerprint(certA), nodes.CertFingerprint(certB)

	inA := nodes.RegisterInput{
		ID: "nd_a", RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: fpA,
	}
	if _, err := svc.Register(ctx, inA); err != nil {
		t.Fatalf("Register A: %v", err)
	}
	if _, err := svc.Register(ctx, inA); !errors.Is(err, nodes.ErrNodeConflict) {
		t.Fatalf("duplicate id err = %v, want ErrNodeConflict", err)
	}
	dupCert := inA
	dupCert.ID = "nd_dup_cert"
	if _, err := svc.Register(ctx, dupCert); !errors.Is(err, nodes.ErrNodeConflict) {
		t.Fatalf("duplicate cert fp err = %v, want ErrNodeConflict", err)
	}
	inB := nodes.RegisterInput{
		ID: "nd_b", RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: fpB,
	}
	if _, err := svc.Register(ctx, inB); err != nil {
		t.Fatalf("Register B: %v", err)
	}

	got, err := svc.Authenticate(ctx, fpA)
	if err != nil || got.ID != "nd_a" || got.Status != nodes.NodeStatusAvailable {
		t.Fatalf("Authenticate A = %+v err=%v", got, err)
	}
	if _, err := svc.Authenticate(ctx, "sha256:"+strings.Repeat("00", 32)); !errors.Is(err, nodes.ErrNodeNotFound) {
		t.Fatalf("Authenticate unknown err = %v, want ErrNodeNotFound", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE nodes SET status = 'disabled' WHERE id = 'nd_b'`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Authenticate(ctx, fpB); !errors.Is(err, nodes.ErrNodeDisabled) {
		t.Fatalf("Authenticate disabled err = %v, want ErrNodeDisabled", err)
	}

	state, err := svc.Heartbeat(ctx, "nd_a", 0)
	if err != nil {
		t.Fatalf("Heartbeat A: %v", err)
	}
	if state.NodeID != "nd_a" || state.Status != nodes.NodeStatusAvailable || state.Assignment != nil {
		t.Fatalf("Heartbeat A state = %+v", state)
	}
	var hb sql.NullTime
	if err := pool.QueryRow(ctx, `SELECT last_heartbeat FROM nodes WHERE id = 'nd_a'`).Scan(&hb); err != nil || !hb.Valid {
		t.Fatalf("last_heartbeat = %+v err=%v", hb, err)
	}
	counts, err := svc.FreeCounts(ctx)
	if err != nil {
		t.Fatalf("FreeCounts: %v", err)
	}
	if got := counts[nodes.FreeCountKey("cn-gd", "dgx-spark-128g")]; got != 1 {
		t.Fatalf("free count = %d, want 1 (disabled node excluded): %+v", got, counts)
	}
}

func TestInt_FakeNodeGoesProvisioningToActive(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("node_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)

	ca := newTestCA(t)
	_, serverPair := ca.issueKeyPair(t, "api", false)
	clientCert, clientPair := ca.issueKeyPair(t, "fake-node", true)
	clientFP := nodes.CertFingerprint(clientCert)

	svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: "nd_fake_" + suffix, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: clientFP,
	}); err != nil {
		t.Fatalf("Register node: %v", err)
	}

	handler, err := nodes.NewControlHandler(svc)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(handler)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = nodes.ServerTLSConfig(serverPair, ca.pool)
	ts.StartTLS()
	defer ts.Close()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: nodes.ClientTLSConfig(clientPair, ca.pool, "localhost")}}
	fake, err := nodes.NewFakeNode(nodes.FakeNodeConfig{BaseURL: ts.URL, Client: client})
	if err != nil {
		t.Fatal(err)
	}

	step, err := fake.Step(ctx)
	if err != nil {
		t.Fatalf("fake node Step 1: %v", err)
	}
	if !step.ReportedHealthcheck || step.State.Assignment == nil || step.State.Assignment.LeaseID != leaseID {
		t.Fatalf("step 1 = %+v", step)
	}
	// Step both picks the lease up and reports its healthcheck, so the
	// provisioning phase is only visible in the rows it wrote.
	var nodeStatus string
	var provLedger, provEvents, provAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.provisioning'`, leaseID).Scan(&provLedger); err != nil || provLedger != 1 {
		t.Fatalf("lease.provisioning ledger rows = %d err=%v", provLedger, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE agent_id = $1 AND type = 'lease.provisioning' AND payload->>'lease_id' = $2`, f.agentID, leaseID).Scan(&provEvents); err != nil || provEvents != 1 {
		t.Fatalf("lease.provisioning events = %d err=%v", provEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'lease.provisioning' AND ledger_seq IS NOT NULL`, f.agentID).Scan(&provAudits); err != nil || provAudits != 1 {
		t.Fatalf("lease.provisioning audits = %d err=%v", provAudits, err)
	}

	if step.State.Assignment.State != lease.StateActive || step.Healthcheck == nil || step.Healthcheck.State != lease.StateActive {
		t.Fatalf("step 1 final state = %+v health=%+v", step.State, step.Healthcheck)
	}
	assertLeaseNodeState(t, ctx, pool, leaseID, lease.StateActive, 3, "nd_fake_"+suffix)
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, "nd_fake_"+suffix).Scan(&nodeStatus); err != nil || nodeStatus != nodes.NodeStatusActive {
		t.Fatalf("node status after healthcheck = %q err=%v, want active", nodeStatus, err)
	}
	var readyLedger, readyEvents, readyAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.ready'`, leaseID).Scan(&readyLedger); err != nil || readyLedger != 1 {
		t.Fatalf("lease.ready ledger rows = %d err=%v", readyLedger, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE agent_id = $1 AND type = 'lease.ready' AND payload->>'lease_id' = $2`, f.agentID, leaseID).Scan(&readyEvents); err != nil || readyEvents != 1 {
		t.Fatalf("lease.ready events = %d err=%v", readyEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'lease.ready' AND ledger_seq IS NOT NULL`, f.agentID).Scan(&readyAudits); err != nil || readyAudits != 1 {
		t.Fatalf("lease.ready audits = %d err=%v", readyAudits, err)
	}
	if step.Healthcheck == nil || step.Healthcheck.LedgerSeq < 1 {
		t.Fatalf("missing lease.ready ledger seq: %+v", step.Healthcheck)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, step.Healthcheck.LedgerSeq); err != nil {
		t.Fatalf("ledger.VerifyRegion: %v", err)
	}
	counts, err := svc.FreeCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if counts[nodes.FreeCountKey("cn-gd", "dgx-spark-128g")] != 0 {
		t.Fatalf("free count after active = %+v, want 0", counts)
	}

	// Repeating the fake node step is idempotent: no duplicate ledger/events.
	step2, err := fake.Step(ctx)
	if err != nil {
		t.Fatalf("fake node Step 2: %v", err)
	}
	if step2.ReportedHealthcheck {
		t.Fatalf("second step unexpectedly reported healthcheck: %+v", step2)
	}
	var ledgerRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.ready'`, leaseID).Scan(&ledgerRows); err != nil || ledgerRows != 1 {
		t.Fatalf("lease.ready ledger rows after replay = %d err=%v, want 1", ledgerRows, err)
	}

	// A second node cannot complete this lease's healthcheck.
	otherCert, otherPair := ca.issueKeyPair(t, "other-node", true)
	otherID := "nd_other_" + suffix
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: otherID, RegionID: "cn-gd", NodeClass: "l40s-48g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(otherCert),
	}); err != nil {
		t.Fatalf("register other node: %v", err)
	}
	otherClient := &http.Client{Transport: &http.Transport{TLSClientConfig: nodes.ClientTLSConfig(otherPair, ca.pool, "localhost")}}
	resp, err := otherClient.Post(ts.URL+"/node/v1/healthcheck", "application/json",
		strings.NewReader(fmt.Sprintf(`{"lease_id":%q,"passed":true}`, leaseID)))
	if err != nil {
		t.Fatalf("other node healthcheck request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("other node healthcheck status = %d, want 404", resp.StatusCode)
	}
	assertLeaseNodeState(t, ctx, pool, leaseID, lease.StateActive, 3, "nd_fake_"+suffix)

	// A certificate signed by the CA but not registered as a node is rejected.
	unregisteredCert, unregisteredPair := ca.issueKeyPair(t, "unregistered", true)
	_ = unregisteredCert
	unregisteredClient := &http.Client{Transport: &http.Transport{TLSClientConfig: nodes.ClientTLSConfig(unregisteredPair, ca.pool, "localhost")}}
	resp, err = unregisteredClient.Get(ts.URL + "/node/v1/desired-state")
	if err != nil {
		t.Fatalf("unregistered node request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unregistered node status = %d, want 401", resp.StatusCode)
	}
}

func TestInt_NodeHeartbeatConcurrentSchedulesOnce(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("node_race_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)

	ca := newTestCA(t)
	cert := ca.issue(t, "race-node", true)
	nodeID := "nd_race_" + suffix
	svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(cert),
	}); err != nil {
		t.Fatal(err)
	}

	const workers = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	assigned := 0
	var errs []error
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			state, err := svc.Heartbeat(ctx, nodeID, 0)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			if state.Assignment != nil && state.Assignment.LeaseID == leaseID && state.Assignment.State == lease.StateProvisioning {
				assigned++
			}
		}()
	}
	close(start)
	wg.Wait()
	if len(errs) != 0 {
		t.Fatalf("concurrent heartbeats errors: %v", errs)
	}
	if assigned != workers {
		t.Fatalf("assigned responses = %d, want %d", assigned, workers)
	}
	assertLeaseNodeState(t, ctx, pool, leaseID, lease.StateProvisioning, 2, nodeID)
	var ledgerRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.provisioning'`, leaseID).Scan(&ledgerRows); err != nil || ledgerRows != 1 {
		t.Fatalf("lease.provisioning ledger rows = %d err=%v, want 1", ledgerRows, err)
	}
}

func TestInt_NodeHealthcheckFailureFailsLeaseAndReleasesNode(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("node_fail_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)
	ca := newTestCA(t)
	cert := ca.issue(t, "fail-node", true)
	nodeID := "nd_fail_" + suffix
	svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{
		Now:                    func() time.Time { return now },
		SettleProvisioningFail: nodesSettleProvisioningFail(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(cert),
	}); err != nil {
		t.Fatal(err)
	}
	state, err := svc.Heartbeat(ctx, nodeID, 0)
	if err != nil || state.Assignment == nil || state.Assignment.LeaseID != leaseID {
		t.Fatalf("Heartbeat = %+v err=%v", state, err)
	}
	res, err := svc.ReportHealthcheck(ctx, nodeID, leaseID, false)
	if err != nil {
		t.Fatalf("ReportHealthcheck fail: %v", err)
	}
	if res.State != lease.StateFailed || res.Version != 3 || res.LedgerSeq < 1 {
		t.Fatalf("healthcheck failure result = %+v", res)
	}
	assertLeaseNodeState(t, ctx, pool, leaseID, lease.StateFailed, 3, nodeID)
	var nodeStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&nodeStatus); err != nil || nodeStatus != nodes.NodeStatusAvailable {
		t.Fatalf("node status after failure = %q err=%v, want available", nodeStatus, err)
	}
	var body string
	if err := pool.QueryRow(ctx, `SELECT body::text FROM ledger_entries WHERE region_id = 'cn-gd' AND seq = $1`, res.LedgerSeq).Scan(&body); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "HEALTHCHECK_FAILED") || !strings.Contains(body, "failed") {
		t.Fatalf("lease.failed ledger body = %s", body)
	}
	// The failed provisioning lease never became active: its full prepay hold
	// is released with no charge (wallet restored, held cleared).
	var holdStatus string
	var holdCaptured string
	if err := pool.QueryRow(ctx, `SELECT status, captured::text FROM holds WHERE lease_id = $1`, leaseID).Scan(&holdStatus, &holdCaptured); err != nil {
		t.Fatalf("query hold: %v", err)
	}
	if holdStatus != "released" || holdCaptured != "0.000000" {
		t.Fatalf("hold after healthcheck failure = %q captured=%s, want released/0", holdStatus, holdCaptured)
	}
	var balance, held string
	if err := pool.QueryRow(ctx, `SELECT balance::text, held::text FROM wallets WHERE id = $1`, f.walletID).Scan(&balance, &held); err != nil {
		t.Fatalf("query wallet: %v", err)
	}
	if balance != "1000.000000" || held != "0.000000" {
		t.Fatalf("wallet after healthcheck failure = balance %s held %s, want 1000/0", balance, held)
	}
	var charges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1`, leaseID).Scan(&charges); err != nil || charges != 0 {
		t.Fatalf("charges after healthcheck failure = %d err=%v, want 0", charges, err)
	}
	var releasedBody string
	if err := pool.QueryRow(ctx, `SELECT body::text FROM ledger_entries WHERE ref_id = $1 AND kind = 'billing.released'`, leaseID).Scan(&releasedBody); err != nil {
		t.Fatalf("billing.released ledger: %v", err)
	}
	if !strings.Contains(releasedBody, "provisioning_failed") {
		t.Fatalf("billing.released body = %s, want reason provisioning_failed", releasedBody)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, res.LedgerSeq); err != nil {
		t.Fatalf("VerifyRegion: %v", err)
	}
	counts, err := svc.FreeCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if counts[nodes.FreeCountKey("cn-gd", "dgx-spark-128g")] != 1 {
		t.Fatalf("free count after failed healthcheck = %+v, want 1", counts)
	}
}

// TestInt_NodeHealthcheckFailWithoutSettlementCallbackFailsClosed pins the
// nil-callback fail-closed rule: a node service built without
// SettleProvisioningFail must NOT transition the lease or move money.
func TestInt_NodeHealthcheckFailWithoutSettlementCallbackFailsClosed(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("node_nocb_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)
	ca := newTestCA(t)
	cert := ca.issue(t, "nocb-node", true)
	nodeID := "nd_nocb_" + suffix
	svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(cert),
	}); err != nil {
		t.Fatal(err)
	}
	if state, err := svc.Heartbeat(ctx, nodeID, 0); err != nil || state.Assignment == nil || state.Assignment.LeaseID != leaseID {
		t.Fatalf("Heartbeat = %+v err=%v", state, err)
	}
	if _, err := svc.ReportHealthcheck(ctx, nodeID, leaseID, false); err == nil {
		t.Fatal("ReportHealthcheck(false) without settlement callback succeeded, want fail-closed error")
	}
	assertLeaseNodeState(t, ctx, pool, leaseID, lease.StateProvisioning, 2, nodeID)
	var nodeStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&nodeStatus); err != nil || nodeStatus != nodes.NodeStatusAssigned {
		t.Fatalf("node status = %q err=%v, want assigned", nodeStatus, err)
	}
	assertSettleLikeHoldWallet(t, ctx, pool, leaseID, f.walletID, "open", "0.000000", "931.000000", "69.000000")
	var releasedLedger, charges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'billing.released'`, leaseID).Scan(&releasedLedger); err != nil || releasedLedger != 0 {
		t.Fatalf("billing.released rows = %d err=%v, want 0", releasedLedger, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1`, leaseID).Scan(&charges); err != nil || charges != 0 {
		t.Fatalf("charges = %d err=%v, want 0", charges, err)
	}
}

// TestInt_NodeLateHealthcheckFailOnActiveLeaseRejected pins the state guard on
// a sequential late fail report after a pass committed: active lease stays
// active and its hold is untouched (no release/charge).
func TestInt_NodeLateHealthcheckFailOnActiveLeaseRejected(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("node_latefail_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)
	ca := newTestCA(t)
	cert := ca.issue(t, "latefail-node", true)
	nodeID := "nd_latefail_" + suffix
	svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{
		Now:                    func() time.Time { return now },
		SettleProvisioningFail: nodesSettleProvisioningFail(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(cert),
	}); err != nil {
		t.Fatal(err)
	}
	if state, err := svc.Heartbeat(ctx, nodeID, 0); err != nil || state.Assignment == nil || state.Assignment.LeaseID != leaseID {
		t.Fatalf("Heartbeat = %+v err=%v", state, err)
	}
	passRes, err := svc.ReportHealthcheck(ctx, nodeID, leaseID, true)
	if err != nil || passRes.State != lease.StateActive {
		t.Fatalf("ReportHealthcheck(true) = %+v err=%v", passRes, err)
	}
	if _, err := svc.ReportHealthcheck(ctx, nodeID, leaseID, false); !errors.Is(err, nodes.ErrInvalidStateTransition) {
		t.Fatalf("late ReportHealthcheck(false) err = %v, want ErrInvalidStateTransition", err)
	}
	assertLeaseNodeState(t, ctx, pool, leaseID, lease.StateActive, 3, nodeID)
	var nodeStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&nodeStatus); err != nil || nodeStatus != nodes.NodeStatusActive {
		t.Fatalf("node status = %q err=%v, want active", nodeStatus, err)
	}
	assertSettleLikeHoldWallet(t, ctx, pool, leaseID, f.walletID, "open", "0.000000", "931.000000", "69.000000")
	var releasedLedger, charges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'billing.released'`, leaseID).Scan(&releasedLedger); err != nil || releasedLedger != 0 {
		t.Fatalf("billing.released rows = %d err=%v, want 0", releasedLedger, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1`, leaseID).Scan(&charges); err != nil || charges != 0 {
		t.Fatalf("charges = %d err=%v, want 0", charges, err)
	}
}

// TestInt_NodeHealthcheckFailureOfflineNodeStillReleasesHold pins the
// offline-node liveness fix: if the outage sweeper marked the node offline
// while the lease was provisioning, healthcheck fail still commits the lease
// failure + full hold release and leaves the node offline for heartbeat
// recovery.
func TestInt_NodeHealthcheckFailureOfflineNodeStillReleasesHold(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("node_offfail_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)
	ca := newTestCA(t)
	cert := ca.issue(t, "offfail-node", true)
	nodeID := "nd_offfail_" + suffix
	svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{
		Now:                    func() time.Time { return now },
		SettleProvisioningFail: nodesSettleProvisioningFail(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(cert),
	}); err != nil {
		t.Fatal(err)
	}
	if state, err := svc.Heartbeat(ctx, nodeID, 0); err != nil || state.Assignment == nil || state.Assignment.LeaseID != leaseID {
		t.Fatalf("Heartbeat = %+v err=%v", state, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE nodes SET status = 'offline' WHERE id = $1`, nodeID); err != nil {
		t.Fatalf("mark node offline: %v", err)
	}
	res, err := svc.ReportHealthcheck(ctx, nodeID, leaseID, false)
	if err != nil || res.State != lease.StateFailed {
		t.Fatalf("ReportHealthcheck(false) on offline node = %+v err=%v, want failed", res, err)
	}
	assertLeaseNodeState(t, ctx, pool, leaseID, lease.StateFailed, 3, nodeID)
	assertSettleLikeHoldWallet(t, ctx, pool, leaseID, f.walletID, "released", "0.000000", "1000.000000", "0.000000")
	var nodeStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&nodeStatus); err != nil || nodeStatus != nodes.NodeStatusOffline {
		t.Fatalf("offline node status = %q err=%v, want offline (left to heartbeat recovery)", nodeStatus, err)
	}
}

// assertSettleLikeHoldWallet checks the lease's single hold status/captured
// and the wallet balance/held strings for the healthcheck-fail tests.
func assertSettleLikeHoldWallet(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID, walletID, wantHold, wantCaptured, wantBalance, wantHeld string) {
	t.Helper()
	var holdStatus, captured string
	if err := pool.QueryRow(ctx, `SELECT status, captured::text FROM holds WHERE lease_id = $1`, leaseID).Scan(&holdStatus, &captured); err != nil {
		t.Fatalf("query hold: %v", err)
	}
	if holdStatus != wantHold || captured != wantCaptured {
		t.Fatalf("hold = %q captured %s, want %s/%s", holdStatus, captured, wantHold, wantCaptured)
	}
	var balance, held string
	if err := pool.QueryRow(ctx, `SELECT balance::text, held::text FROM wallets WHERE id = $1`, walletID).Scan(&balance, &held); err != nil {
		t.Fatalf("query wallet: %v", err)
	}
	if balance != wantBalance || held != wantHeld {
		t.Fatalf("wallet = balance %s held %s, want %s/%s", balance, held, wantBalance, wantHeld)
	}
}

type testStageReporter struct {
	fake *nodes.FakeNode
}

func (r testStageReporter) ReportStage(ctx context.Context, leaseID string, stage supervisor.Stage) error {
	return r.fake.ReportDeployStage(ctx, leaseID, string(stage))
}

func TestInt_SupervisorDeployReportsStagesAndActivatesLease(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("node_sup_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)

	ca := newTestCA(t)
	_, serverPair := ca.issueKeyPair(t, "api", false)
	clientCert, clientPair := ca.issueKeyPair(t, "supervisor-node", true)
	nodeID := "nd_sup_" + suffix
	svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(clientCert),
	}); err != nil {
		t.Fatal(err)
	}
	handler, err := nodes.NewControlHandler(svc)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(handler)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = nodes.ServerTLSConfig(serverPair, ca.pool)
	ts.StartTLS()
	defer ts.Close()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: nodes.ClientTLSConfig(clientPair, ca.pool, "localhost")}}
	fake, err := nodes.NewFakeNode(nodes.FakeNodeConfig{BaseURL: ts.URL, Client: client})
	if err != nil {
		t.Fatal(err)
	}
	state, err := svc.Heartbeat(ctx, nodeID, 0)
	if err != nil || state.Assignment == nil || state.Assignment.LeaseID != leaseID {
		t.Fatalf("Heartbeat = %+v err=%v", state, err)
	}
	assignment := state.Assignment
	runtime := supervisor.NewDevCPURuntime()
	sup, err := supervisor.New(runtime, testStageReporter{fake: fake})
	if err != nil {
		t.Fatal(err)
	}
	inst, err := sup.Deploy(ctx, supervisor.Spec{
		LeaseID: assignment.LeaseID, ContractID: assignment.ContractID, ContractHash: assignment.ContractHash,
		NodeID: nodeID, Region: assignment.Region, RecipeID: assignment.RecipeID, Model: assignment.Model,
		Quant: assignment.Quant, Engine: assignment.Engine, CtxIn: assignment.CtxIn, CtxOut: assignment.CtxOut,
	})
	if err != nil {
		t.Fatalf("Supervisor.Deploy: %v", err)
	}
	defer func() { _ = runtime.Stop(ctx, inst) }()
	if !strings.HasPrefix(inst.Endpoint, "http://127.0.0.1:") {
		t.Fatalf("instance endpoint = %q, want loopback", inst.Endpoint)
	}
	if err := runtime.Healthcheck(ctx, inst); err != nil {
		t.Fatalf("dev CPU healthcheck: %v", err)
	}

	rows, err := pool.Query(ctx, `SELECT payload->>'stage' FROM events
		WHERE type = 'deploy.stage' AND payload->>'lease_id' = $1 ORDER BY id ASC`, leaseID)
	if err != nil {
		t.Fatalf("query deploy.stage events: %v", err)
	}
	var stages []string
	for rows.Next() {
		var stage string
		if err := rows.Scan(&stage); err != nil {
			t.Fatal(err)
		}
		stages = append(stages, stage)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	wantStages := []string{"scheduling", "pulling", "healthcheck", "ready"}
	if len(stages) != len(wantStages) {
		t.Fatalf("deploy.stage events = %v, want %v", stages, wantStages)
	}
	for i := range wantStages {
		if stages[i] != wantStages[i] {
			t.Fatalf("deploy.stage[%d] = %q, want %q (all=%v)", i, stages[i], wantStages[i], stages)
		}
	}
	assertLeaseNodeState(t, ctx, pool, leaseID, lease.StateActive, 3, nodeID)
	var nodeStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&nodeStatus); err != nil || nodeStatus != nodes.NodeStatusActive {
		t.Fatalf("node status = %q err=%v, want active", nodeStatus, err)
	}
	var readyLedger int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.ready'`, leaseID).Scan(&readyLedger); err != nil || readyLedger != 1 {
		t.Fatalf("lease.ready ledger rows = %d err=%v, want 1", readyLedger, err)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, 3); err != nil {
		t.Fatalf("VerifyRegion: %v", err)
	}

	// Replaying the ready stage is idempotent and does not duplicate stage or
	// lease.ready ledger/event rows.
	replay, err := svc.ReportDeployStage(ctx, nodeID, leaseID, "ready")
	if err != nil {
		t.Fatalf("ReportDeployStage replay: %v", err)
	}
	if !replay.Idempotent || replay.State != lease.StateActive || replay.Version != 3 {
		t.Fatalf("replay result = %+v", replay)
	}
	var readyEvents, readyStageEvents int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'lease.ready' AND payload->>'lease_id' = $1`, leaseID).Scan(&readyEvents); err != nil || readyEvents != 1 {
		t.Fatalf("lease.ready events = %d err=%v, want 1", readyEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'deploy.stage' AND payload->>'lease_id' = $1 AND payload->>'stage' = 'ready'`, leaseID).Scan(&readyStageEvents); err != nil || readyStageEvents != 1 {
		t.Fatalf("deploy.stage ready events = %d err=%v, want 1", readyStageEvents, err)
	}
	if _, err := svc.ReportDeployStage(ctx, nodeID, leaseID, "bogus"); !errors.Is(err, nodes.ErrInvalidNode) {
		t.Fatalf("invalid stage err = %v, want ErrInvalidNode", err)
	}
}

func TestInt_NodeDeployFailureFailsLeaseAndReleasesNode(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	suffix := fmt.Sprintf("node_deploy_fail_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
	leaseID, _ := createSignedLease(t, ctx, pool, f)
	ca := newTestCA(t)
	_, serverPair := ca.issueKeyPair(t, "api", false)
	clientCert, clientPair := ca.issueKeyPair(t, "deploy-fail-node", true)
	nodeID := "nd_dfail_" + suffix
	svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{
		Now:                    func() time.Time { return now },
		SettleProvisioningFail: nodesSettleProvisioningFail(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Register(ctx, nodes.RegisterInput{
		ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(clientCert),
	}); err != nil {
		t.Fatal(err)
	}
	handler, err := nodes.NewControlHandler(svc)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(handler)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = nodes.ServerTLSConfig(serverPair, ca.pool)
	ts.StartTLS()
	defer ts.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: nodes.ClientTLSConfig(clientPair, ca.pool, "localhost")}}
	fake, err := nodes.NewFakeNode(nodes.FakeNodeConfig{
		BaseURL: ts.URL, Client: client,
		Deploy: func(context.Context, nodes.Assignment) error {
			return errors.New("weights pull failed")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fake.Step(ctx); err == nil {
		t.Fatal("fake node Step succeeded despite deploy failure")
	}
	assertLeaseNodeState(t, ctx, pool, leaseID, lease.StateFailed, 3, nodeID)
	var nodeStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&nodeStatus); err != nil || nodeStatus != nodes.NodeStatusAvailable {
		t.Fatalf("node status after deploy failure = %q err=%v, want available", nodeStatus, err)
	}
	var failedLedger, failedEvents, failedAudits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.failed'`, leaseID).Scan(&failedLedger); err != nil || failedLedger != 1 {
		t.Fatalf("lease.failed ledger rows = %d err=%v, want 1", failedLedger, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE agent_id = $1 AND type = 'lease.failed' AND payload->>'lease_id' = $2`, f.agentID, leaseID).Scan(&failedEvents); err != nil || failedEvents != 1 {
		t.Fatalf("lease.failed events = %d err=%v, want 1", failedEvents, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE agent_id = $1 AND action = 'lease.failed' AND ledger_seq IS NOT NULL`, f.agentID).Scan(&failedAudits); err != nil || failedAudits != 1 {
		t.Fatalf("lease.failed audits = %d err=%v, want 1", failedAudits, err)
	}
	if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, 3); err != nil {
		t.Fatalf("VerifyRegion: %v", err)
	}
	counts, err := svc.FreeCounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if counts[nodes.FreeCountKey("cn-gd", "dgx-spark-128g")] != 1 {
		t.Fatalf("free count after deploy failure = %+v, want 1", counts)
	}
}

func TestInt_DeployStageAuthorizationAndRace(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)

	newScheduled := func(t *testing.T, prefix string) (*nodes.Service, string, string, string) {
		t.Helper()
		suffix := fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano())
		f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
		leaseID, _ := createSignedLease(t, ctx, pool, f)
		ca := newTestCA(t)
		certA := ca.issue(t, "node-a", true)
		nodeA := "nd_a_" + suffix
		svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Register(ctx, nodes.RegisterInput{
			ID: nodeA, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
			LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(certA),
		}); err != nil {
			t.Fatal(err)
		}
		state, err := svc.Heartbeat(ctx, nodeA, 0)
		if err != nil || state.Assignment == nil || state.Assignment.LeaseID != leaseID {
			t.Fatalf("Heartbeat = %+v err=%v", state, err)
		}
		return svc, leaseID, nodeA, suffix
	}

	t.Run("cross-node rejected, replay idempotent, invalid stage rejected", func(t *testing.T) {
		svc, leaseID, nodeA, suffix := newScheduled(t, "ds_auth")
		ca := newTestCA(t)
		certB := ca.issue(t, "node-b", true)
		nodeB := "nd_b_" + suffix
		if _, err := svc.Register(ctx, nodes.RegisterInput{
			ID: nodeB, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
			LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(certB),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ReportDeployStage(ctx, nodeB, leaseID, "pulling"); !errors.Is(err, nodes.ErrNodeNotAssigned) {
			t.Fatalf("cross-node deploy stage err = %v, want ErrNodeNotAssigned", err)
		}
		if _, err := svc.ReportDeployStage(ctx, nodeA, leaseID, "bogus"); !errors.Is(err, nodes.ErrInvalidNode) {
			t.Fatalf("invalid deploy stage err = %v, want ErrInvalidNode", err)
		}
		first, err := svc.ReportDeployStage(ctx, nodeA, leaseID, "pulling")
		if err != nil || first.Idempotent || first.State != lease.StateProvisioning || first.Version != 2 {
			t.Fatalf("first pulling = %+v err=%v", first, err)
		}
		again, err := svc.ReportDeployStage(ctx, nodeA, leaseID, "pulling")
		if err != nil || !again.Idempotent {
			t.Fatalf("replayed pulling = %+v err=%v, want idempotent", again, err)
		}
		if _, err := svc.ReportDeployStage(ctx, nodeA, leaseID, "ready"); err != nil {
			t.Fatalf("ready: %v", err)
		}
		// Re-reporting an early stage after activation is idempotent, not 409.
		late, err := svc.ReportDeployStage(ctx, nodeA, leaseID, "pulling")
		if err != nil || !late.Idempotent || late.State != lease.StateActive || late.Version != 3 {
			t.Fatalf("late pulling = %+v err=%v, want idempotent active v3", late, err)
		}
		var pullingEvents, readyLedger int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'deploy.stage' AND payload->>'lease_id' = $1 AND payload->>'stage' = 'pulling'`, leaseID).Scan(&pullingEvents); err != nil || pullingEvents != 1 {
			t.Fatalf("pulling events = %d err=%v, want 1", pullingEvents, err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.ready'`, leaseID).Scan(&readyLedger); err != nil || readyLedger != 1 {
			t.Fatalf("lease.ready ledger = %d err=%v, want 1", readyLedger, err)
		}
	})

	t.Run("region mismatch and non-provisioning rejected", func(t *testing.T) {
		svc, leaseID, nodeA, _ := newScheduled(t, "ds_region")
		if _, err := pool.Exec(ctx, `INSERT INTO regions (id, currency, timezone, jurisdiction, enabled)
			VALUES ('us-east', 'USD', 'America/New_York', 'US', true) ON CONFLICT DO NOTHING`); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE nodes SET region_id = 'us-east' WHERE id = $1`, nodeA); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ReportDeployStage(ctx, nodeA, leaseID, "healthcheck"); !errors.Is(err, region.ErrRegionMismatch) {
			t.Fatalf("region mismatch deploy stage err = %v, want ErrRegionMismatch", err)
		}
		// Back in the lease's region: only the lease state is wrong now.
		if _, err := pool.Exec(ctx, `UPDATE nodes SET region_id = 'cn-gd' WHERE id = $1`, nodeA); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'failed' WHERE id = $1`, leaseID); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ReportDeployStage(ctx, nodeA, leaseID, "ready"); !errors.Is(err, nodes.ErrInvalidStateTransition) {
			t.Fatalf("ready on failed lease err = %v, want ErrInvalidStateTransition", err)
		}
	})

	t.Run("ready vs healthcheck pass race one lease.ready ledger", func(t *testing.T) {
		svc, leaseID, nodeA, _ := newScheduled(t, "ds_race")
		var wg sync.WaitGroup
		var mu sync.Mutex
		var errs []error
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, err := svc.ReportDeployStage(ctx, nodeA, leaseID, "ready")
			if err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			_, err := svc.ReportHealthcheck(ctx, nodeA, leaseID, true)
			if err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		}()
		close(start)
		wg.Wait()
		if len(errs) != 0 {
			t.Fatalf("race errors: %v", errs)
		}
		assertLeaseNodeState(t, ctx, pool, leaseID, lease.StateActive, 3, nodeA)
		var readyLedger, readyStage int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.ready'`, leaseID).Scan(&readyLedger); err != nil || readyLedger != 1 {
			t.Fatalf("lease.ready ledger = %d err=%v, want 1", readyLedger, err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'deploy.stage' AND payload->>'lease_id' = $1 AND payload->>'stage' = 'ready'`, leaseID).Scan(&readyStage); err != nil || readyStage != 1 {
			t.Fatalf("deploy.stage ready events = %d err=%v, want 1", readyStage, err)
		}
		if err := ledger.VerifyRegion(ctx, pool, "cn-gd", 1, 3); err != nil {
			t.Fatalf("VerifyRegion: %v", err)
		}
	})
}

func TestInt_NodeHealthcheckConcurrentOneWinner(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)

	t.Run("two passes produce one lease.ready", func(t *testing.T) {
		suffix := fmt.Sprintf("node_hc_race_%d", time.Now().UnixNano())
		f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
		leaseID, _ := createSignedLease(t, ctx, pool, f)
		ca := newTestCA(t)
		cert := ca.issue(t, "hc-node", true)
		nodeID := "nd_hc_" + suffix
		svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Register(ctx, nodes.RegisterInput{
			ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
			LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(cert),
		}); err != nil {
			t.Fatal(err)
		}
		if state, err := svc.Heartbeat(ctx, nodeID, 0); err != nil || state.Assignment == nil {
			t.Fatalf("Heartbeat = %+v err=%v", state, err)
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		idempotent, applied := 0, 0
		var errs []error
		start := make(chan struct{})
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				res, err := svc.ReportHealthcheck(ctx, nodeID, leaseID, true)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					errs = append(errs, err)
					return
				}
				if res.Idempotent {
					idempotent++
				} else {
					applied++
				}
			}()
		}
		close(start)
		wg.Wait()
		if len(errs) != 0 || applied != 1 || idempotent != 1 {
			t.Fatalf("concurrent passes errs=%v applied=%d idempotent=%d, want 1/1", errs, applied, idempotent)
		}
		assertLeaseNodeState(t, ctx, pool, leaseID, lease.StateActive, 3, nodeID)
		var readyRows int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.ready'`, leaseID).Scan(&readyRows); err != nil || readyRows != 1 {
			t.Fatalf("lease.ready ledger rows = %d err=%v, want 1", readyRows, err)
		}
	})

	t.Run("pass vs fail race leaves one outcome", func(t *testing.T) {
		suffix := fmt.Sprintf("node_hc_pf_%d", time.Now().UnixNano())
		f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)
		leaseID, _ := createSignedLease(t, ctx, pool, f)
		ca := newTestCA(t)
		cert := ca.issue(t, "hc-pf-node", true)
		nodeID := "nd_hcpf_" + suffix
		svc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{
			Now:                    func() time.Time { return now },
			SettleProvisioningFail: nodesSettleProvisioningFail(t),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Register(ctx, nodes.RegisterInput{
			ID: nodeID, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
			LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform, CertFp: nodes.CertFingerprint(cert),
		}); err != nil {
			t.Fatal(err)
		}
		if state, err := svc.Heartbeat(ctx, nodeID, 0); err != nil || state.Assignment == nil {
			t.Fatalf("Heartbeat = %+v err=%v", state, err)
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		winners := 0
		var errs []error
		start := make(chan struct{})
		for _, passed := range []bool{true, false} {
			passed := passed
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := svc.ReportHealthcheck(ctx, nodeID, leaseID, passed)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					winners++
					return
				}
				if !errors.Is(err, nodes.ErrInvalidStateTransition) {
					errs = append(errs, err)
				}
			}()
		}
		close(start)
		wg.Wait()
		if len(errs) != 0 || winners != 1 {
			t.Fatalf("pass/fail race errs=%v winners=%d, want 1", errs, winners)
		}
		var state string
		var version int
		if err := pool.QueryRow(ctx, `SELECT state, version FROM leases WHERE id = $1`, leaseID).Scan(&state, &version); err != nil {
			t.Fatal(err)
		}
		if version != 3 || (state != lease.StateActive && state != lease.StateFailed) {
			t.Fatalf("race final state=%s version=%d, want active or failed at v3", state, version)
		}
		var ledgerRows int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1 AND kind IN ('lease.ready','lease.failed')`, leaseID).Scan(&ledgerRows); err != nil || ledgerRows != 1 {
			t.Fatalf("healthcheck race ledger rows = %d err=%v, want 1", ledgerRows, err)
		}
		var nodeStatus string
		if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&nodeStatus); err != nil {
			t.Fatal(err)
		}
		if state == lease.StateActive && nodeStatus != nodes.NodeStatusActive {
			t.Fatalf("active winner node status = %q", nodeStatus)
		}
		if state == lease.StateFailed && nodeStatus != nodes.NodeStatusAvailable {
			t.Fatalf("failed winner node status = %q", nodeStatus)
		}
		// Money invariant under contention: fail winner => full hold released
		// with zero capture, wallet restored, no charges; pass winner => hold
		// still open and untouched. Either way no charges exist.
		if state == lease.StateFailed {
			assertSettleLikeHoldWallet(t, ctx, pool, leaseID, f.walletID, "released", "0.000000", "1000.000000", "0.000000")
		} else {
			assertSettleLikeHoldWallet(t, ctx, pool, leaseID, f.walletID, "open", "0.000000", "931.000000", "69.000000")
		}
		var raceCharges int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1`, leaseID).Scan(&raceCharges); err != nil || raceCharges != 0 {
			t.Fatalf("healthcheck race charges = %d err=%v, want 0", raceCharges, err)
		}
	})
}

func assertLeaseNodeState(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID, wantState string, wantVersion int, wantNodeID string) {
	t.Helper()
	var state string
	var version int
	var nodeID sql.NullString
	if err := pool.QueryRow(ctx, `SELECT state, version, node_id FROM leases WHERE id = $1`, leaseID).Scan(&state, &version, &nodeID); err != nil {
		t.Fatalf("query lease: %v", err)
	}
	if state != wantState || version != wantVersion || !nodeID.Valid || nodeID.String != wantNodeID {
		t.Fatalf("lease state=%s version=%d node=%v, want %s/%d/%s", state, version, nodeID, wantState, wantVersion, wantNodeID)
	}
}

// TestInt_HeartbeatCalendarSkipLoopPicksAdmittedAndStaysBounded pins the
// B3-04 §6.15 heartbeat lease pickup (DECISIONS B3-04(7)): on an owned node
// a signed lease whose period the node's calendar rejects stays 'signed'
// and is skipped (its id joins the deterministic exclusion set), the NEXT
// admitted lease is picked; and the skip loop is bounded — a tick flooded
// with more calendar-blocked candidates than maxCalendarSkipLeases (64)
// terminates without an assignment instead of looping, leaving every
// candidate signed for the next tick. It is never a client error.
func TestInt_HeartbeatCalendarSkipLoopPicksAdmittedAndStaysBounded(t *testing.T) {
	ctx := context.Background()
	pool := openNodesTestPool(t)
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("hbskip_%d", time.Now().UnixNano())
	f := seedNodeLeaseFixture(t, ctx, pool, suffix, now)

	nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	ownerID := f.userID
	registerOwnedNode := func(id, certFp string) {
		t.Helper()
		if _, err := nodesSvc.Register(ctx, nodes.RegisterInput{
			ID: id, RegionID: "cn-gd", NodeClass: "dgx-spark-128g",
			LocationClass: nodes.LocationSameCity, Trust: nodes.TrustPlatform,
			CertFp: "sha256:" + certFp,
		}); err != nil {
			t.Fatalf("Register %s: %v", id, err)
		}
		if _, err := pool.Exec(ctx, `UPDATE nodes SET owner_id = $2 WHERE id = $1`, id, ownerID); err != nil {
			t.Fatalf("set owner on %s: %v", id, err)
		}
	}
	declareWindow := func(id, nodeID, kind string, ws, we time.Time) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, starts_at, ends_at, status, min_lead_hours, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, 'declared', 0, $7, $7)`,
			id, nodeID, ownerID, kind, ws, we, now); err != nil {
			t.Fatalf("declare %s window: %v", kind, err)
		}
	}
	seedRawSignedLease := func(id string, ws, we, createdAt time.Time) {
		t.Helper()
		body := `{"parties":{"lessor":{"node_class":"dgx-spark-128g","node_trust":"platform"}},"node":{"location_class":"same_city"}}`
		if _, err := pool.Exec(ctx, `INSERT INTO leases (id, wallet_id, agent_id, region_id, state, period_start, period_end, created_at)
			VALUES ($1, $2, $3, 'cn-gd', 'signed', $4, $5, $6)`,
			id, f.walletID, f.agentID, ws, we, createdAt); err != nil {
			t.Fatalf("seed lease %s: %v", id, err)
		}
		hash := make([]byte, 32)
		copy(hash, []byte(id))
		if _, err := pool.Exec(ctx, `INSERT INTO contracts (id, lease_id, kind, wallet_id, agent_id, region_id, body, body_hash)
			VALUES ($1, $2, 'lease', $3, $4, 'cn-gd', $5::jsonb, $6)`, "ct_"+id, id, f.walletID, f.agentID, body, hash); err != nil {
			t.Fatalf("seed contract for %s: %v", id, err)
		}
	}

	// --- Node A: one blocked + one admitted lease --------------------------
	nodeA := "nd_hbskip_a_" + suffix
	// B3-05 fix round 1: the registry validates cert fingerprints against
	// ^sha256:[0-9a-f]{64}$ (the B3-04 cert-identity tightening) — the
	// original "aa"/"ab" fingerprints failed Register and broke this test.
	registerOwnedNode(nodeA, strings.Repeat("a", 64))
	// The self_use window blocks the lease's default period [now, now+24h);
	// the sold window admits the second lease's moved period.
	declareWindow("na_hbskip_self_"+suffix, nodeA, "self_use", now.Add(time.Hour), now.Add(2*time.Hour))
	declareWindow("na_hbskip_sold_"+suffix, nodeA, "sold", now.Add(3*time.Hour), now.Add(5*time.Hour))

	// Both leases are signed on this node's class with the default period
	// [now, now+24h); the blocked one keeps it (it overlaps the self_use
	// window), the admitted one is moved inside the sold window. created_at
	// orders the deterministic pickup: blocked first.
	leaseBlocked, _ := createSignedLease(t, ctx, pool, f)
	leaseAdmitted, _ := createSignedLease(t, ctx, pool, f)
	if _, err := pool.Exec(ctx, `UPDATE leases SET period_start = $2, period_end = $3, created_at = $4 WHERE id = $1`,
		leaseAdmitted, now.Add(3*time.Hour+30*time.Minute), now.Add(4*time.Hour+30*time.Minute), now.Add(time.Microsecond)); err != nil {
		t.Fatalf("move admitted lease period: %v", err)
	}

	state, err := nodesSvc.Heartbeat(ctx, nodeA, 0)
	if err != nil {
		t.Fatalf("Heartbeat nodeA: %v", err)
	}
	if state.Assignment == nil || state.Assignment.LeaseID != leaseAdmitted {
		t.Fatalf("nodeA assignment = %+v, want the ADMITTED lease %s (the calendar-blocked lease %s must be skipped, not returned as an error)",
			state.Assignment, leaseAdmitted, leaseBlocked)
	}
	leaseState := func(id string) string {
		t.Helper()
		var st string
		if err := pool.QueryRow(ctx, `SELECT state FROM leases WHERE id = $1`, id).Scan(&st); err != nil {
			t.Fatalf("query lease %s: %v", id, err)
		}
		return st
	}
	if st := leaseState(leaseBlocked); st != "signed" {
		t.Fatalf("calendar-blocked lease state = %q, want signed (stays signed, skipped deterministically)", st)
	}
	if st := leaseState(leaseAdmitted); st != "provisioning" {
		t.Fatalf("admitted lease state = %q, want provisioning (picked up)", st)
	}

	// --- Node B: 65 calendar-blocked candidates -> bounded, no assignment -
	nodeB := "nd_hbskip_b_" + suffix
	registerOwnedNode(nodeB, strings.Repeat("b", 64))
	declareWindow("na_hbskip_b_self_"+suffix, nodeB, "self_use", now, now.Add(2*time.Hour))
	// 65 > maxCalendarSkipLeases (64): the tick must terminate (no
	// assignment, no error) with every candidate still signed.
	for i := 0; i < 65; i++ {
		id := fmt.Sprintf("ls_hbskipb%02d_%s", i, suffix)
		seedRawSignedLease(id, now.Add(30*time.Minute), now.Add(60*time.Minute), now.Add(time.Duration(i+1)*time.Microsecond))
	}
	stateB, err := nodesSvc.Heartbeat(ctx, nodeB, 0)
	if err != nil {
		t.Fatalf("Heartbeat nodeB: %v (a flooded tick must terminate, not loop or error)", err)
	}
	if stateB.Assignment != nil {
		t.Fatalf("nodeB assignment = %+v, want none (all candidates calendar-blocked)", stateB.Assignment)
	}
	var signedCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE region_id = 'cn-gd' AND state = 'signed' AND node_id IS NULL
		AND id LIKE 'ls_hbskipb%%' || $1`, suffix).Scan(&signedCount); err != nil {
		t.Fatal(err)
	}
	if signedCount != 65 {
		t.Fatalf("nodeB signed candidates = %d, want 65 (none consumed or mutated by the bounded tick)", signedCount)
	}
	var nodeBStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeB).Scan(&nodeBStatus); err != nil {
		t.Fatal(err)
	}
	if nodeBStatus != "available" {
		t.Fatalf("nodeB status = %q, want available (a bounded tick never assigns)", nodeBStatus)
	}
}
