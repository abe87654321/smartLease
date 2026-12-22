package lease_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/pricing"
)

func TestInt_A117LeaseReadContractCancelDeployAndMigrate(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("a117_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
	clockNow := now
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })

	created, err := svc.Create(ctx, leaseCreateInput(f))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	draftDetail, err := svc.Get(ctx, lease.LeaseInput{LeaseID: created.LeaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil || draftDetail.State != lease.StateDraft || draftDetail.Contract.Signatures != nil ||
		draftDetail.ContractHash != created.ContractHash {
		t.Fatalf("draft Get = %+v err=%v", draftDetail, err)
	}
	draftContract, err := svc.GetContract(ctx, lease.LeaseInput{LeaseID: created.LeaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil || draftContract.Contract.Signatures != nil || draftContract.ContractHash != created.ContractHash {
		t.Fatalf("draft GetContract = %+v err=%v", draftContract, err)
	}
	if _, err := svc.GetContract(ctx, lease.LeaseInput{LeaseID: created.LeaseID, AgentID: "ag_other", WalletID: f.walletID}); !errors.Is(err, lease.ErrLeaseNotFound) {
		t.Fatalf("foreign GetContract err = %v", err)
	}
	signed, err := svc.Sign(ctx, lease.SignInput{
		LeaseID: created.LeaseID, AgentID: f.agentID,
		LesseeSig: lesseeSignature(t, created.Contract, f.lesseePriv, now),
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	list, err := svc.List(ctx, lease.ListInput{AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 || list[0].LeaseID != created.LeaseID || list[0].State != lease.StateSigned ||
		list[0].NodeClass != "dgx-spark-128g" || list[0].Model != "DeepSeek-V4.1-Flash" ||
		list[0].RecipeID != "rc-12" || list[0].ContractHash != signed.ContractHash || list[0].Version != 1 {
		t.Fatalf("list = %+v", list)
	}
	if other, err := svc.List(ctx, lease.ListInput{AgentID: "ag_other", WalletID: f.walletID}); err != nil || len(other) != 0 {
		t.Fatalf("foreign list = %+v err=%v", other, err)
	}

	detail, err := svc.Get(ctx, lease.LeaseInput{LeaseID: created.LeaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if detail.State != lease.StateSigned || detail.ContractHash != signed.ContractHash ||
		detail.Contract.Signatures == nil || detail.Contract.Signatures.Ledger == nil ||
		detail.Contract.Signatures.Ledger.Seq != signed.LedgerSeq ||
		detail.Contract.Signatures.LesseeAgent.Sig == "" || detail.Contract.Signatures.Lessor.Sig == "" {
		t.Fatalf("detail = %+v", detail)
	}
	if _, err := svc.Get(ctx, lease.LeaseInput{LeaseID: created.LeaseID, AgentID: "ag_other", WalletID: f.walletID}); !errors.Is(err, lease.ErrLeaseNotFound) {
		t.Fatalf("foreign Get err = %v", err)
	}
	contractRes, err := svc.GetContract(ctx, lease.LeaseInput{LeaseID: created.LeaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil || contractRes.ContractID != created.Contract.ContractID || contractRes.Contract.Signatures == nil {
		t.Fatalf("GetContract = %+v err=%v", contractRes, err)
	}

	deployIn := lease.DeployInput{LeaseID: created.LeaseID, AgentID: f.agentID, WalletID: f.walletID}
	st, err := svc.DeployStatus(ctx, deployIn)
	if err != nil || st.Status != "pending" || st.LeaseState != lease.StateSigned {
		t.Fatalf("DeployStatus signed = %+v err=%v", st, err)
	}
	if _, err := svc.TriggerDeploy(ctx, deployIn); err != nil {
		t.Fatalf("TriggerDeploy signed: %v", err)
	}

	tr1, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: created.LeaseID, ExpectedVersion: detail.Version, Trigger: lease.TriggerSchedulingOK,
	})
	if err != nil {
		t.Fatalf("Transition scheduling: %v", err)
	}
	tr2, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: created.LeaseID, ExpectedVersion: tr1.Version, Trigger: lease.TriggerHealthcheckPass,
	})
	if err != nil {
		t.Fatalf("Transition healthcheck: %v", err)
	}
	mig, err := svc.RequestMigration(ctx, created.LeaseID, f.agentID)
	if err != nil {
		t.Fatalf("RequestMigration: %v", err)
	}
	if mig.From != lease.StateActive || mig.To != lease.StateActive || mig.EventType != "lease.migration_offered" {
		t.Fatalf("migration = %+v", mig)
	}
	st, err = svc.DeployStatus(ctx, deployIn)
	if err != nil || st.Status != "ready" || st.LeaseState != lease.StateActive {
		t.Fatalf("DeployStatus active = %+v err=%v", st, err)
	}

	cancel, err := svc.Cancel(ctx, lease.CancelInput{LeaseID: created.LeaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	if cancel.State != lease.StateTerminated || !cancel.Captured.IsPositive() || !cancel.Released.IsPositive() ||
		cancel.Version != mig.Version+2 || // active -> terminating -> terminated
		cancel.LedgerSeq == 0 {
		t.Fatalf("cancel = %+v", cancel)
	}
	var balance, held string
	if err := pool.QueryRow(ctx, `SELECT balance::text, held::text FROM wallets WHERE id = $1`, f.walletID).Scan(&balance, &held); err != nil {
		t.Fatal(err)
	}
	if held != "0.000000" && held != "0" {
		t.Fatalf("held after cancel = %q", held)
	}
	if _, err := svc.Cancel(ctx, lease.CancelInput{LeaseID: created.LeaseID, AgentID: f.agentID, WalletID: f.walletID}); !errors.Is(err, lease.ErrInvalidStateTransition) {
		t.Fatalf("second Cancel err = %v", err)
	}
	if _, err := svc.Cancel(ctx, lease.CancelInput{LeaseID: created.LeaseID, AgentID: "ag_other", WalletID: f.walletID}); !errors.Is(err, lease.ErrLeaseNotFound) {
		t.Fatalf("foreign Cancel err = %v", err)
	}
	st, err = svc.DeployStatus(ctx, deployIn)
	if err != nil || st.Status != "terminated" {
		t.Fatalf("DeployStatus terminated = %+v err=%v", st, err)
	}
	if _, err := svc.TriggerDeploy(ctx, deployIn); !errors.Is(err, lease.ErrInvalidStateTransition) {
		t.Fatalf("TriggerDeploy terminated err = %v", err)
	}
	if _, err := svc.RequestRenewal(ctx, created.LeaseID, f.agentID); !errors.Is(err, lease.ErrInvalidStateTransition) {
		t.Fatalf("RequestRenewal terminated err = %v", err)
	}
	_ = tr2
}

func TestInt_A117RequestRenewalNotDueAndForeignAgent(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("a117n_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
	svc, _ := newLeaseService(t, pool, func() time.Time { return now })

	in := leaseCreateInput(f)
	in.PeriodDays = 2 // period_end = start + 48h; 24h notice window opens at start + 24h
	created, err := svc.Create(ctx, in)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.Sign(ctx, lease.SignInput{
		LeaseID: created.LeaseID, AgentID: f.agentID,
		LesseeSig: lesseeSignature(t, created.Contract, f.lesseePriv, now),
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	detail, err := svc.Get(ctx, lease.LeaseInput{LeaseID: created.LeaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	tr1, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: created.LeaseID, ExpectedVersion: detail.Version, Trigger: lease.TriggerSchedulingOK,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: created.LeaseID, ExpectedVersion: tr1.Version, Trigger: lease.TriggerHealthcheckPass,
	}); err != nil {
		t.Fatal(err)
	}

	// Not due yet: no confirmation, zero hold in wallet currency, no state change.
	res, err := svc.RequestRenewal(ctx, created.LeaseID, f.agentID)
	if err != nil {
		t.Fatalf("RequestRenewal not_due: %v", err)
	}
	if res.Action != "not_due" || !res.Hold.IsZero() || string(res.Hold.Currency()) != "CNY" ||
		res.PeriodEnd.IsZero() {
		t.Fatalf("not_due result = %+v", res)
	}
	if _, err := svc.RequestRenewal(ctx, created.LeaseID, "ag_other"); !errors.Is(err, lease.ErrLeaseNotFound) {
		t.Fatalf("foreign RequestRenewal err = %v", err)
	}
}

// stageReadHookPool runs hook once, just before the deploy stage query, so a
// test can commit a concurrent change between the two DeployStatus reads.
type stageReadHookPool struct {
	*pgxpool.Pool
	hook func()
}

func (p *stageReadHookPool) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &stageReadHookTx{Tx: tx, pool: p}, nil
}

type stageReadHookTx struct {
	pgx.Tx
	pool *stageReadHookPool
}

func (tx *stageReadHookTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if hook := tx.pool.hook; hook != nil && strings.Contains(sql, "ListDeployStagesForLease") {
		tx.pool.hook = nil
		hook()
	}
	return tx.Tx.Query(ctx, sql, args...)
}

func TestInt_DeployStatusReadsLeaseAndStagesFromOneSnapshot(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	suffix := fmt.Sprintf("deploysnap_%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now)
	svc, platform := newLeaseService(t, pool, func() time.Time { return now })

	created, err := svc.Create(ctx, leaseCreateInput(f))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.Sign(ctx, lease.SignInput{
		LeaseID: created.LeaseID, AgentID: f.agentID,
		LesseeSig: lesseeSignature(t, created.Contract, f.lesseePriv, now),
	}); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE leases SET state = 'provisioning' WHERE id = $1`, created.LeaseID); err != nil {
		t.Fatal(err)
	}

	fired := false
	hooked := &stageReadHookPool{Pool: pool, hook: func() {
		fired = true
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, `UPDATE leases SET state = 'active' WHERE id = $1`, created.LeaseID); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO events (wallet_id, agent_id, type, payload, created_at)
			VALUES ($1, $2, 'deploy.stage', jsonb_build_object('lease_id', $3::text, 'stage', 'ready'), $4)`,
			f.walletID, f.agentID, created.LeaseID, now); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}}
	hookedSvc, err := lease.NewService(hooked, pricing.DefaultCatalog(), platform, lease.Config{
		AppBaseURL: "https://app.ql.example/",
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("lease.NewService: %v", err)
	}

	in := lease.DeployInput{LeaseID: created.LeaseID, AgentID: f.agentID, WalletID: f.walletID}
	st, err := hookedSvc.DeployStatus(ctx, in)
	if err != nil || !fired {
		t.Fatalf("DeployStatus during activation = %+v fired=%v err=%v", st, fired, err)
	}
	if st.LeaseState != lease.StateProvisioning || st.Status != "scheduling" || len(st.Stages) != 0 {
		t.Fatalf("DeployStatus mixed two snapshots: %+v", st)
	}
	st, err = hookedSvc.DeployStatus(ctx, in)
	if err != nil || st.LeaseState != lease.StateActive || st.Status != "ready" || len(st.Stages) != 1 {
		t.Fatalf("DeployStatus after activation = %+v err=%v", st, err)
	}
}
