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

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/ql/compute-lease/internal/auth"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/ledger"
	"github.com/ql/compute-lease/internal/nodes"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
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
	assertLeaseNodeState(t, ctx, pool, leaseID, lease.StateProvisioning, 2, "nd_fake_"+suffix)
	var nodeStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, "nd_fake_"+suffix).Scan(&nodeStatus); err != nil || nodeStatus != nodes.NodeStatusAssigned {
		t.Fatalf("node status after scheduling = %q err=%v, want assigned", nodeStatus, err)
	}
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
