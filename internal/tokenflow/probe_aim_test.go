package tokenflow_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ql/compute-lease/internal/tokencontract"
	"github.com/ql/compute-lease/internal/tokenflow"
)

func TestCreateSessionAimedDeployment(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	ctx := context.Background()
	lookup := flowSessionLookup(t, "ek_1", "ct_1", "ag_1", "w_1", "cn-gd")
	noInsert := func(t *testing.T, tx *recordingTx) {
		t.Helper()
		for _, s := range tx.sqls {
			if contains(s, "INSERT INTO token_sessions") {
				t.Fatalf("aimed session wrote a session row on rejection")
			}
		}
	}

	t.Run("only target deployment is admitted and selected", func(t *testing.T) {
		tx := &recordingTx{rows: []pgx.Row{
			lockedContractRow("ct_1", tokencontract.KindFlow, true),
			lockedKeyRow("ek_1", "ct_1", false, false, now),
			queuedRow{err: pgx.ErrNoRows}, // no route preference
			queuedRow{err: pgx.ErrNoRows}, // no board snapshot
			queuedRow{err: pgx.ErrNoRows}, // no previous session offer
			admissionContextRow("nd_b", "cn-gd"),
		}, queryRows: []pgx.Rows{emptyCalendarRows()}}
		svc := newSessionUnitService(t, recordingBeginner{tx}, &stubPoolKeys{lookup: lookup},
			&stubDeployments{refs: []tokenflow.PoolDeploymentRef{
				{ID: "pd_a", NodeID: "nd_a", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
				{ID: "pd_b", NodeID: "nd_b", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
			}}, defaultUnitRouter(t), now)
		res, err := svc.CreateSession(ctx, tokenflow.SessionInput{
			AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc", DeploymentID: "pd_b",
		})
		if err != nil {
			t.Fatalf("CreateSession aimed: %v", err)
		}
		if res.DeploymentID != "pd_b" {
			t.Fatalf("deployment = %q, want pd_b (aimed)", res.DeploymentID)
		}
		for _, sql := range tx.sqls {
			if contains(sql, "INSERT INTO route_changes") {
				t.Fatal("aimed probe session wrote a route trail row")
			}
		}
		for _, args := range tx.args {
			for _, arg := range args {
				if arg == "nd_a" {
					t.Fatal("aimed session locked the non-target node nd_a")
				}
			}
		}
	})

	t.Run("target not in active workload candidates -> no capacity", func(t *testing.T) {
		tx := &recordingTx{}
		svc := newSessionUnitService(t, recordingBeginner{tx}, &stubPoolKeys{lookup: lookup},
			&stubDeployments{refs: []tokenflow.PoolDeploymentRef{
				{ID: "pd_a", NodeID: "nd_a", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
			}}, defaultUnitRouter(t), now)
		_, err := svc.CreateSession(ctx, tokenflow.SessionInput{
			AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc", DeploymentID: "pd_missing",
		})
		if !errors.Is(err, tokenflow.ErrNoCapacity) {
			t.Fatalf("err = %v, want ErrNoCapacity", err)
		}
		noInsert(t, tx)
	})

	t.Run("admission still applies to aimed deployment", func(t *testing.T) {
		tx := &recordingTx{rows: []pgx.Row{
			lockedContractRow("ct_1", tokencontract.KindFlow, true),
			lockedKeyRow("ek_1", "ct_1", false, false, now),
			queuedRow{err: pgx.ErrNoRows},
			queuedRow{err: pgx.ErrNoRows},
			queuedRow{err: pgx.ErrNoRows},
			admissionContextRowFull("nd_b", "cn-gd", "active", "u_b", "community", false),
		}, queryRows: []pgx.Rows{
			selfUseWindowRows("nd_b", now.Add(-time.Minute), now.Add(30*time.Minute)),
		}}
		svc := newSessionUnitService(t, recordingBeginner{tx}, &stubPoolKeys{lookup: lookup},
			&stubDeployments{refs: []tokenflow.PoolDeploymentRef{
				{ID: "pd_b", NodeID: "nd_b", RegionID: "cn-gd", RecipeID: "rc-12", Model: "DeepSeek-V4.1-Flash"},
			}}, defaultUnitRouter(t), now)
		_, err := svc.CreateSession(ctx, tokenflow.SessionInput{
			AgentID: "ag_1", WalletID: "w_1", PoolKey: "qlk_cn-gd_abc", DeploymentID: "pd_b",
		})
		if !errors.Is(err, tokenflow.ErrCalendarNoCapacity) {
			t.Fatalf("err = %v, want ErrCalendarNoCapacity", err)
		}
		noInsert(t, tx)
	})
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
