package main

// B3-10: unit pins for the console composition-root adapter (B3-09 left the
// adapter itself untested — the approval handler and the lessor service are
// covered elsewhere; these tests pin the mapping layer between them).

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/approval"
	"github.com/ql/compute-lease/internal/lessor"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/sla"
)

// TestMapConsoleError pins the full sentinel-to-console-error matrix (the web
// layer never names a domain sentinel) and that unknown errors pass through
// untouched (a 500 at the handler — never swallowed into a client-facing
// console error).
type fakeMaintenanceScheduler struct {
	calls []sla.MaintenanceInput
	err   error
}

func (f *fakeMaintenanceScheduler) ScheduleMaintenance(_ context.Context, in sla.MaintenanceInput) (sla.MaintenanceWindowResult, error) {
	f.calls = append(f.calls, in)
	if f.err != nil {
		return sla.MaintenanceWindowResult{}, f.err
	}
	return sla.MaintenanceWindowResult{ID: "mw_1", RegionID: in.RegionID, StartsAt: in.StartsAt, EndsAt: in.EndsAt}, nil
}

// TestConsoleAdminScheduleMaintenance pins the admin maintenance route adapter:
// role re-check, admin principal forwarded for audit, SLA validation errors
// mapped to ErrConsoleInvalid, and unknown errors passed through untouched.
func TestConsoleAdminScheduleMaintenance(t *testing.T) {
	ctx := context.Background()
	starts := time.Date(2026, 12, 27, 18, 0, 0, 0, time.UTC)
	ends := starts.Add(2 * time.Hour)

	t.Run("non-admin refused before scheduling", func(t *testing.T) {
		sched := &fakeMaintenanceScheduler{}
		ad := consoleData{svc: &fakeLessorService{}, sla: sched}
		if err := ad.AdminScheduleMaintenance(ctx, "u_admin", "cn-gd", starts, ends); !errors.Is(err, approval.ErrConsoleNotAdmin) {
			t.Fatalf("err = %v, want ErrConsoleNotAdmin", err)
		}
		if len(sched.calls) != 0 {
			t.Fatalf("scheduler called for non-admin: %+v", sched.calls)
		}
	})

	t.Run("admin schedules with admin principal", func(t *testing.T) {
		sched := &fakeMaintenanceScheduler{}
		ad := consoleData{svc: &fakeLessorService{adminRole: true}, sla: sched}
		if err := ad.AdminScheduleMaintenance(ctx, "u_admin", "cn-gd", starts, ends); err != nil {
			t.Fatalf("AdminScheduleMaintenance: %v", err)
		}
		if len(sched.calls) != 1 {
			t.Fatalf("scheduler calls = %d, want 1", len(sched.calls))
		}
		got := sched.calls[0]
		if got.AdminID != "u_admin" || got.RegionID != "cn-gd" || !got.StartsAt.Equal(starts) || !got.EndsAt.Equal(ends) {
			t.Fatalf("scheduler input = %+v", got)
		}
	})

	for _, sentinel := range []error{sla.ErrInvalidInput, sla.ErrMaintenanceConstraint, sla.ErrMaintenanceNoticeTooShort} {
		t.Run("constraint_"+sentinel.Error(), func(t *testing.T) {
			ad := consoleData{svc: &fakeLessorService{adminRole: true}, sla: &fakeMaintenanceScheduler{err: sentinel}}
			if err := ad.AdminScheduleMaintenance(ctx, "u_admin", "cn-gd", starts, ends); !errors.Is(err, approval.ErrConsoleInvalid) {
				t.Fatalf("%v mapped to %v, want ErrConsoleInvalid", sentinel, err)
			}
		})
	}
	t.Run("unknown error passes through", func(t *testing.T) {
		boom := errors.New("boom")
		ad := consoleData{svc: &fakeLessorService{adminRole: true}, sla: &fakeMaintenanceScheduler{err: boom}}
		if err := ad.AdminScheduleMaintenance(ctx, "u_admin", "cn-gd", starts, ends); !errors.Is(err, boom) {
			t.Fatalf("err = %v, want boom", err)
		}
	})
	t.Run("role-check error fails closed before scheduling", func(t *testing.T) {
		sched := &fakeMaintenanceScheduler{}
		ad := consoleData{svc: &fakeLessorService{adminErr: lessor.ErrNotAdmin}, sla: sched}
		if err := ad.AdminScheduleMaintenance(ctx, "u_admin", "cn-gd", starts, ends); !errors.Is(err, approval.ErrConsoleNotAdmin) {
			t.Fatalf("role-check error = %v, want ErrConsoleNotAdmin", err)
		}
		if len(sched.calls) != 0 {
			t.Fatalf("scheduler called after role-check error: %+v", sched.calls)
		}
	})
	t.Run("nil scheduler fails closed", func(t *testing.T) {
		ad := consoleData{svc: &fakeLessorService{adminRole: true}}
		if err := ad.AdminScheduleMaintenance(ctx, "u_admin", "cn-gd", starts, ends); err == nil {
			t.Fatal("AdminScheduleMaintenance with nil scheduler succeeded")
		}
	})
}

func TestMapConsoleError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want error
	}{
		// no-oracle family -> not found
		{"profile not found", lessor.ErrProfileNotFound, approval.ErrConsoleNotFound},
		{"node not found", lessor.ErrNodeNotFound, approval.ErrConsoleNotFound},
		{"retirement not found", lessor.ErrRetirementNotFound, approval.ErrConsoleNotFound},
		{"calendar window not found", lessor.ErrCalendarWindowNotFound, approval.ErrConsoleNotFound},
		{"onboarding not found", lessor.ErrOnboardingNotFound, approval.ErrConsoleNotFound},
		{"agent not found", lessor.ErrAgentNotFound, approval.ErrConsoleNotFound},
		// conflict family
		{"already lessor", lessor.ErrAlreadyLessor, approval.ErrConsoleConflict},
		{"onboarding not pending", lessor.ErrOnboardingNotPending, approval.ErrConsoleConflict},
		{"onboarding expired", lessor.ErrOnboardingExpired, approval.ErrConsoleConflict},
		{"already retiring", lessor.ErrAlreadyRetiring, approval.ErrConsoleConflict},
		{"not suspendable", lessor.ErrLessorNotSuspendable, approval.ErrConsoleConflict},
		{"not shortenable", lessor.ErrRetirementNotShortenable, approval.ErrConsoleConflict},
		{"calendar overlap", lessor.ErrCalendarOverlap, approval.ErrConsoleConflict},
		{"calendar lead", lessor.ErrCalendarLead, approval.ErrConsoleConflict},
		{"calendar locked", lessor.ErrCalendarLocked, approval.ErrConsoleConflict},
		// invalid family
		{"invalid profile", lessor.ErrInvalidProfile, approval.ErrConsoleInvalid},
		{"calendar invalid", lessor.ErrCalendarInvalid, approval.ErrConsoleInvalid},
		{"invalid dispute", lessor.ErrInvalidDispute, approval.ErrConsoleInvalid},
		{"payout invalid", lessor.ErrPayoutInvalid, approval.ErrConsoleInvalid},
		// admin gate + region binding
		{"not admin", lessor.ErrNotAdmin, approval.ErrConsoleNotAdmin},
		{"payout region mismatch", lessor.ErrPayoutRegionMismatch, approval.ErrConsoleMismatch},
		// wrapped sentinels keep mapping through errors.Is
		{"wrapped mismatch", fmt.Errorf("db: %w", lessor.ErrPayoutRegionMismatch), approval.ErrConsoleMismatch},
		{"wrapped not found", fmt.Errorf("lookup: %w", lessor.ErrNodeNotFound), approval.ErrConsoleNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mapConsoleError(tt.err)
			if got != tt.want {
				t.Fatalf("mapConsoleError(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}

	unknown := errors.New("db: connection refused")
	if got := mapConsoleError(unknown); got != unknown {
		t.Fatalf("mapConsoleError(unknown) = %v, want the same error", got)
	}
}

// consolePayoutFake overrides only the methods the payout adapter path
// touches; everything else fails loudly via the base fakeLessorService
// sentinels.
type consolePayoutFake struct {
	*fakeLessorService
	profile      lessor.PublicProfile
	profileErr   error
	regionCur    string
	regionCurErr error
	payoutRec    lessor.PayoutRecord
	payoutErr    error
	payoutCalls  []lessor.PayoutRequest
}

func (f *consolePayoutFake) ConsoleProfile(context.Context, string) (lessor.PublicProfile, error) {
	return f.profile, f.profileErr
}

func (f *consolePayoutFake) RegionCurrency(context.Context, string) (string, error) {
	return f.regionCur, f.regionCurErr
}

func (f *consolePayoutFake) ConsoleRequestPayout(_ context.Context, _ string, in lessor.PayoutRequest) (lessor.PayoutRecord, error) {
	f.payoutCalls = append(f.payoutCalls, in)
	return f.payoutRec, f.payoutErr
}

// TestConsoleDataRequestPayout pins the payout currency binding at the
// adapter: an absent form currency is derived from the profile region (never
// a client choice — hard rule 10), an unresolvable region fails closed with
// no rail call, a non-lessor stays no-oracle, and an unparseable amount is
// console-invalid before the rail.
func TestConsoleDataRequestPayout(t *testing.T) {
	ctx := context.Background()

	t.Run("absent form currency derives from the profile region", func(t *testing.T) {
		f := &consolePayoutFake{
			profile:   lessor.PublicProfile{Region: "cn-gd"},
			regionCur: "CNY",
		}
		amt, err := money.Parse("10.50", "CNY")
		if err != nil {
			t.Fatal(err)
		}
		f.payoutRec = lessor.PayoutRecord{
			ID: "po_1", RegionID: "cn-gd", Currency: "CNY",
			Amount: amt, Status: lessor.PayoutStatusPending,
			CreatedAt: time.Unix(0, 0).UTC(),
		}
		ad := consoleData{svc: f}
		out, err := ad.ConsoleRequestPayout(ctx, "u_1", approval.ConsolePayoutInput{
			Amount: "10.50", IdempotencyKey: "co_abc",
		})
		if err != nil {
			t.Fatalf("ConsoleRequestPayout: %v", err)
		}
		if len(f.payoutCalls) != 1 {
			t.Fatalf("service calls = %d, want 1", len(f.payoutCalls))
		}
		if got := f.payoutCalls[0]; got.Currency != "CNY" || got.IdempotencyKey != "co_abc" {
			t.Errorf("service got currency/key = %q/%q, want CNY/co_abc", got.Currency, got.IdempotencyKey)
		}
		if out.ID != "po_1" || out.RegionID != "cn-gd" || out.Currency != "CNY" ||
			out.Amount != "10.50" || out.Status != lessor.PayoutStatusPending {
			t.Errorf("out = %+v", out)
		}
	})

	t.Run("disagreeing form currency is refused by the service and mapped", func(t *testing.T) {
		// The service re-binds the currency to the profile region (B3-09 fix
		// round 1); the adapter maps the refusal onto the console mismatch
		// error (422 REGION_MISMATCH at the web layer).
		f := &consolePayoutFake{payoutErr: lessor.ErrPayoutRegionMismatch}
		ad := consoleData{svc: f}
		_, err := ad.ConsoleRequestPayout(ctx, "u_1", approval.ConsolePayoutInput{
			Currency: "USD", Amount: "10.50", IdempotencyKey: "co_abc",
		})
		if !errors.Is(err, approval.ErrConsoleMismatch) {
			t.Fatalf("err = %v, want ErrConsoleMismatch", err)
		}
		if len(f.payoutCalls) != 1 {
			t.Fatalf("service calls = %d, want 1 (the service receives the request and refuses it)", len(f.payoutCalls))
		}
		if got := f.payoutCalls[0]; got.Currency != "USD" {
			t.Errorf("service got currency %q, want the form value passed through", got.Currency)
		}
	})

	t.Run("unresolvable region currency fails closed with no service call", func(t *testing.T) {
		f := &consolePayoutFake{
			profile:      lessor.PublicProfile{Region: "cn-gd"},
			regionCurErr: lessor.ErrPayoutRegionMismatch,
		}
		ad := consoleData{svc: f}
		_, err := ad.ConsoleRequestPayout(ctx, "u_1", approval.ConsolePayoutInput{Amount: "10.50"})
		if !errors.Is(err, approval.ErrConsoleMismatch) {
			t.Fatalf("err = %v, want ErrConsoleMismatch", err)
		}
		if len(f.payoutCalls) != 0 {
			t.Fatalf("service calls = %d, want 0", len(f.payoutCalls))
		}
	})

	t.Run("non-lessor stays no-oracle not-found", func(t *testing.T) {
		f := &consolePayoutFake{profileErr: lessor.ErrProfileNotFound}
		ad := consoleData{svc: f}
		_, err := ad.ConsoleRequestPayout(ctx, "u_missing", approval.ConsolePayoutInput{Amount: "10.50"})
		if !errors.Is(err, approval.ErrConsoleNotFound) {
			t.Fatalf("err = %v, want ErrConsoleNotFound", err)
		}
		if len(f.payoutCalls) != 0 {
			t.Fatalf("service calls = %d, want 0", len(f.payoutCalls))
		}
	})

	t.Run("unparseable amount is console-invalid before the service", func(t *testing.T) {
		f := &consolePayoutFake{regionCur: "CNY"}
		ad := consoleData{svc: f}
		_, err := ad.ConsoleRequestPayout(ctx, "u_1", approval.ConsolePayoutInput{
			Currency: "CNY", Amount: "10.50.01",
		})
		if !errors.Is(err, approval.ErrConsoleInvalid) {
			t.Fatalf("err = %v, want ErrConsoleInvalid", err)
		}
		if len(f.payoutCalls) != 0 {
			t.Fatalf("service calls = %d, want 0", len(f.payoutCalls))
		}
	})
}
