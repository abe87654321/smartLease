package lease

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ql/compute-lease/internal/db"
)

func TestDeployStatusFromRow(t *testing.T) {
	at := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	ts := func() pgtype.Timestamptz { return pgtype.Timestamptz{Time: at, Valid: true} }
	stages := []db.ListDeployStagesForLeaseRow{
		{Stage: "scheduling", CreatedAt: ts()},
		{Stage: "pulling", CreatedAt: ts()},
	}
	cases := []struct {
		name   string
		state  string
		stages []db.ListDeployStagesForLeaseRow
		want   string
	}{
		{name: "draft", state: StateDraft, want: "draft"},
		{name: "signed pending", state: StateSigned, want: "pending"},
		{name: "provisioning default scheduling", state: StateProvisioning, want: "scheduling"},
		{name: "provisioning latest stage", state: StateProvisioning, stages: stages, want: "pulling"},
		{name: "provisioning ready stage", state: StateProvisioning, stages: []db.ListDeployStagesForLeaseRow{{Stage: "ready", CreatedAt: ts()}}, want: "ready"},
		{name: "active ready", state: StateActive, want: "ready"},
		{name: "expiring ready", state: StateExpiring, want: "ready"},
		{name: "failed", state: StateFailed, want: "failed"},
		{name: "terminated", state: StateTerminated, want: "terminated"},
		{name: "terminating", state: StateTerminating, want: "terminating"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			row := db.Lease{ID: "ls_1", State: tc.state, NodeID: pgtype.Text{String: "nd_1", Valid: true}}
			got := deployStatusFromRow(row, tc.stages)
			if got.Status != tc.want {
				t.Fatalf("status = %q want %q", got.Status, tc.want)
			}
			if got.LeaseID != "ls_1" || got.LeaseState != tc.state || got.NodeID != "nd_1" {
				t.Fatalf("status = %+v", got)
			}
			if len(got.Stages) != len(tc.stages) {
				t.Fatalf("stages = %+v", got.Stages)
			}
		})
	}
}
