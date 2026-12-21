package lessor

// B3-09 owner console + audited admin actions: service-level pins.
//
// Console* methods are the user-scoped counterparts of the agent-gated
// methods: same store transactions, same no-oracle sentinels, but the actor
// is a human session user (never an agent signature — hard rule 3) and the
// event scope is the owner's OWN region wallet (events are wallet-scoped,
// wallet_id NOT NULL; a human session has no agent wallet).
//
// Admin* methods fail closed on the admin role BEFORE any store mutation
// (SI-40), carry the acting admin in the params (the audit rows' principal),
// and never accept a client-supplied actor.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/money"
)

var consoleNow = time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)

func mustAmount(value, currency string) money.Amount {
	a, err := money.Parse(value, currency)
	if err != nil {
		panic(err)
	}
	return a
}

func consoleTestService(t *testing.T, store *fakeLessorStore) *Service {
	t.Helper()
	svc, err := NewService(store, Config{
		Catalog:          &fakeLessorCatalog{},
		Now:              func() time.Time { return consoleNow },
		RetirementNotice: 30 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func consoleActiveProfileStore() *fakeLessorStore {
	return &fakeLessorStore{
		profile:        Profile{UserID: "u_1", RegionID: "cn-gd", Status: ProfileActive},
		ownerWalletID:  "w_u1_gd",
		regionCurrency: "CNY", // cn-gd settles in CNY (hard rule 10)
	}
}

// TestConsoleProfileIsOwnerScoped pins the no-oracle read: a non-lessor (or
// a blank session user) is the same ErrProfileNotFound as the agent path.
func TestConsoleProfileIsOwnerScoped(t *testing.T) {
	ctx := context.Background()
	t.Run("non-lessor", func(t *testing.T) {
		store := &fakeLessorStore{profileErr: ErrProfileNotFound}
		svc := consoleTestService(t, store)
		if _, err := svc.ConsoleProfile(ctx, "u_nolease"); !errors.Is(err, ErrProfileNotFound) {
			t.Fatalf("err = %v, want ErrProfileNotFound", err)
		}
	})
	t.Run("blank user", func(t *testing.T) {
		store := consoleActiveProfileStore()
		svc := consoleTestService(t, store)
		if _, err := svc.ConsoleProfile(ctx, "  "); !errors.Is(err, ErrProfileNotFound) {
			t.Fatalf("err = %v, want ErrProfileNotFound", err)
		}
	})
	t.Run("healthy", func(t *testing.T) {
		store := consoleActiveProfileStore()
		svc := consoleTestService(t, store)
		p, err := svc.ConsoleProfile(ctx, "u_1")
		if err != nil || p.LessorID != "u_1" || p.Region != "cn-gd" {
			t.Fatalf("profile = %+v err = %v", p, err)
		}
	})
}

// TestConsoleReadsAreOwnerScoped pins that the console reads gate on the
// profile first (a non-lessor never reaches the listing store).
func TestConsoleReadsAreOwnerScoped(t *testing.T) {
	ctx := context.Background()
	store := &fakeLessorStore{profileErr: ErrProfileNotFound}
	svc := consoleTestService(t, store)
	if _, err := svc.ConsoleNodes(ctx, "u_nolease"); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("ConsoleNodes err = %v, want ErrProfileNotFound", err)
	}
	if _, err := svc.ConsoleCalendar(ctx, "u_nolease"); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("ConsoleCalendar err = %v, want ErrProfileNotFound", err)
	}
	if _, err := svc.ConsoleRevenue(ctx, "u_nolease"); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("ConsoleRevenue err = %v, want ErrProfileNotFound", err)
	}
}

// TestConsoleWritesScopeEventToOwnerWallet pins the human-session event
// scoping: every console write resolves the owner's region wallet (the
// profile region, never a form field) and passes AgentID "" (a human is
// not an agent — the event and audit are owner-scoped).
func TestConsoleWritesScopeEventToOwnerWallet(t *testing.T) {
	ctx := context.Background()
	t.Run("declare", func(t *testing.T) {
		store := consoleActiveProfileStore()
		store.calendarWindows = []CalendarWindow{{ID: "na_1", NodeID: "nd_1", Kind: CalendarKindSelfUse, Status: "declared"}}
		svc := consoleTestService(t, store)
		wd := 3
		_, err := svc.ConsoleDeclareWindow(ctx, "u_1", DeclareParams{
			NodeID: "nd_1", Kind: CalendarKindWeekly, Weekday: &wd,
			StartLocal: "09:00", EndLocal: "17:00",
		})
		if err != nil {
			t.Fatalf("err = %v", err)
		}
		if !store.declareCalled || store.declareParams.OwnerID != "u_1" ||
			store.declareParams.WalletID != "w_u1_gd" || store.declareParams.AgentID != "" ||
			store.declareParams.ProfileRegion != "cn-gd" {
			t.Fatalf("declare params = %+v, want owner-scoped with the region wallet and no agent", store.declareParams)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		store := consoleActiveProfileStore()
		store.calendarWindows = []CalendarWindow{{ID: "na_1", NodeID: "nd_1", Kind: CalendarKindSelfUse, Status: CalendarStatusDeclared}}
		svc := consoleTestService(t, store)
		if _, err := svc.ConsoleCancelWindow(ctx, "u_1", "na_1"); err != nil {
			t.Fatalf("err = %v", err)
		}
		if !store.cancelCalled || store.cancelParams.OwnerID != "u_1" ||
			store.cancelParams.WalletID != "w_u1_gd" || store.cancelParams.AgentID != "" {
			t.Fatalf("cancel params = %+v", store.cancelParams)
		}
	})
	t.Run("retire", func(t *testing.T) {
		store := consoleActiveProfileStore()
		svc := consoleTestService(t, store)
		if _, err := svc.ConsoleRetireNode(ctx, "u_1", "nd_1"); err != nil {
			t.Fatalf("err = %v", err)
		}
		if !store.retireCalled || store.retireParams.OwnerID != "u_1" ||
			store.retireParams.WalletID != "w_u1_gd" || store.retireParams.AgentID != "" ||
			store.retireParams.ExpectedRegion != "cn-gd" {
			t.Fatalf("retire params = %+v", store.retireParams)
		}
		// Effective time is server-computed (now + the notice period) — the
		// owner never sets it (§6.17).
		want := consoleNow.Add(30 * 24 * time.Hour)
		if !store.retireParams.EffectiveAt.Equal(want) {
			t.Fatalf("effective = %v, want %v", store.retireParams.EffectiveAt, want)
		}
	})
	t.Run("missing wallet fails the write", func(t *testing.T) {
		store := consoleActiveProfileStore()
		store.ownerWalletErr = ErrOwnerWalletNotFound
		svc := consoleTestService(t, store)
		if _, err := svc.ConsoleRetireNode(ctx, "u_1", "nd_1"); !errors.Is(err, ErrOwnerWalletNotFound) {
			t.Fatalf("err = %v, want ErrOwnerWalletNotFound", err)
		}
		if store.retireCalled {
			t.Fatal("retire reached the store without a resolvable wallet")
		}
	})
}

// recordingPayoutRail captures the rail-bound request (the service-level
// shaping pin; the rail-level dedupe is pinned by the db/integration tests).
type recordingPayoutRail struct {
	in PayoutRequest
}

func (r *recordingPayoutRail) RequestPayout(_ context.Context, in PayoutRequest) (PayoutRecord, error) {
	r.in = in
	return PayoutRecord{
		ID: "po_1", OwnerID: in.OwnerID, RegionID: in.RegionID,
		Currency: in.Currency, Amount: in.Amount,
		Status: PayoutStatusPending, CreatedAt: in.Now,
	}, nil
}

// TestConsolePayoutIsOwnerOnlyAndActiveOnly pins the owner console money
// action: only an ACTIVE lessor may request (pending/suspended/rejected are
// the no-oracle ErrProfileNotFound), the owner + region are the session
// user + profile region (never client-supplied), the event is platform-
// scoped (AgentID ""), and the owner's region wallet scopes it.
func TestConsolePayoutIsOwnerOnlyAndActiveOnly(t *testing.T) {
	ctx := context.Background()
	for _, status := range []string{ProfilePending, ProfileSuspended, ProfileRejected} {
		store := consoleActiveProfileStore()
		store.profile.Status = status
		svc := consoleTestService(t, store)
		_, err := svc.ConsoleRequestPayout(ctx, "u_1", PayoutRequest{
			Currency: "CNY", Amount: mustAmount("5.00", "CNY"), IdempotencyKey: "co_1",
		})
		if !errors.Is(err, ErrProfileNotFound) {
			t.Fatalf("status=%s err=%v, want ErrProfileNotFound", status, err)
		}
	}
	// Active: the client-supplied owner/region are overwritten with the
	// session user + profile region; the agent is empty (human session);
	// the owner's region wallet scopes the event.
	rail := &recordingPayoutRail{}
	store := consoleActiveProfileStore()
	svc, err := NewService(store, Config{
		Catalog:          &fakeLessorCatalog{},
		Now:              func() time.Time { return consoleNow },
		RetirementNotice: 30 * 24 * time.Hour,
		PayoutRail:       rail,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConsoleRequestPayout(ctx, "u_1", PayoutRequest{
		OwnerID: "u_OTHER", RegionID: "us-west", AgentID: "ag_OTHER", Currency: "CNY",
		Amount: mustAmount("5.00", "CNY"), IdempotencyKey: "co_1",
	}); err != nil {
		t.Fatalf("err = %v", err)
	}
	if rail.in.OwnerID != "u_1" || rail.in.RegionID != "cn-gd" ||
		rail.in.AgentID != "" || rail.in.WalletID != "w_u1_gd" || rail.in.IdempotencyKey != "co_1" {
		t.Fatalf("rail saw %+v, want the session owner + profile region + no agent + region wallet", rail.in)
	}
	// The currency is the PROFILE REGION's currency (server-derived — the
	// form value is display convenience only, B3-09 fix round 1).
	if rail.in.Currency != "CNY" {
		t.Fatalf("rail currency = %q, want the region currency CNY", rail.in.Currency)
	}
}

// newConsolePayoutService builds an active-profile service wired with a
// recording rail (the payout money-path test helper).
func newConsolePayoutService(t *testing.T, store *fakeLessorStore) (*Service, *recordingPayoutRail) {
	t.Helper()
	rail := &recordingPayoutRail{}
	svc, err := NewService(store, Config{
		Catalog:          &fakeLessorCatalog{},
		Now:              func() time.Time { return consoleNow },
		RetirementNotice: 30 * 24 * time.Hour,
		PayoutRail:       rail,
	})
	if err != nil {
		t.Fatal(err)
	}
	return svc, rail
}

// TestConsolePayoutCurrencyBoundToRegion pins hard rule 10 (B3-09 fix
// round 1): the payout currency is the PROFILE REGION's currency —
// server-derived, never client-chosen. A form value that disagrees is
// rejected (no row, no rail call); a lookup failure fails closed the same
// way.
func TestConsolePayoutCurrencyBoundToRegion(t *testing.T) {
	ctx := context.Background()
	t.Run("form currency mismatch is rejected", func(t *testing.T) {
		store := consoleActiveProfileStore() // cn-gd -> CNY
		svc, rail := newConsolePayoutService(t, store)
		_, err := svc.ConsoleRequestPayout(ctx, "u_1", PayoutRequest{
			Currency: "USD", Amount: mustAmount("5.00", "USD"), IdempotencyKey: "co_1",
		})
		if !errors.Is(err, ErrPayoutRegionMismatch) {
			t.Fatalf("err = %v, want ErrPayoutRegionMismatch", err)
		}
		if rail.in.IdempotencyKey != "" {
			t.Fatalf("the rail saw a request %+v — a mismatch must not write a row", rail.in)
		}
	})
	t.Run("lookup failure fails closed", func(t *testing.T) {
		store := consoleActiveProfileStore()
		store.regionCurrencyErr = ErrPayoutRegionMismatch // the db layer's no-region answer
		svc, rail := newConsolePayoutService(t, store)
		_, err := svc.ConsoleRequestPayout(ctx, "u_1", PayoutRequest{
			Currency: "CNY", Amount: mustAmount("5.00", "CNY"), IdempotencyKey: "co_1",
		})
		if err == nil {
			t.Fatal("a region lookup failure must reject the payout")
		}
		if rail.in.IdempotencyKey != "" {
			t.Fatalf("the rail saw a request %+v — a lookup failure must not write a row", rail.in)
		}
	})
	t.Run("absent form currency is derived", func(t *testing.T) {
		store := consoleActiveProfileStore()
		svc, rail := newConsolePayoutService(t, store)
		if _, err := svc.ConsoleRequestPayout(ctx, "u_1", PayoutRequest{
			Amount: mustAmount("5.00", "CNY"), IdempotencyKey: "co_1",
		}); err != nil {
			t.Fatalf("err = %v (an absent currency is derived, not rejected)", err)
		}
		if rail.in.Currency != "CNY" {
			t.Fatalf("rail currency = %q, want the derived region currency CNY", rail.in.Currency)
		}
	})
}

// TestRequestPayoutBindsRegionCurrency pins the service-layer check (B3-09
// fix round 1): EVERY RequestPayout caller is bound to the region's
// currency — a mismatch or an unknown region fails closed (no row, no rail
// call), a matching currency passes to the rail.
func TestRequestPayoutBindsRegionCurrency(t *testing.T) {
	ctx := context.Background()
	base := func() PayoutRequest {
		return PayoutRequest{
			OwnerID: "u_1", RegionID: "cn-gd", Currency: "CNY",
			Amount: mustAmount("5.00", "CNY"), IdempotencyKey: "co_1",
		}
	}
	t.Run("wrong currency rejected", func(t *testing.T) {
		store := consoleActiveProfileStore()
		svc, rail := newConsolePayoutService(t, store)
		in := base()
		in.Currency = "USD"
		in.Amount = mustAmount("5.00", "USD")
		_, err := svc.RequestPayout(ctx, in)
		if !errors.Is(err, ErrPayoutRegionMismatch) {
			t.Fatalf("err = %v, want ErrPayoutRegionMismatch", err)
		}
		if rail.in.IdempotencyKey != "" {
			t.Fatalf("the rail saw a request %+v — a mismatch must not write a row", rail.in)
		}
	})
	t.Run("unknown region rejected", func(t *testing.T) {
		store := consoleActiveProfileStore()
		store.regionCurrencyErr = ErrPayoutRegionMismatch
		svc, rail := newConsolePayoutService(t, store)
		_, err := svc.RequestPayout(ctx, base())
		if err == nil {
			t.Fatal("an unknown region must reject the payout")
		}
		if rail.in.IdempotencyKey != "" {
			t.Fatalf("the rail saw a request %+v — an unknown region must not write a row", rail.in)
		}
	})
	t.Run("matching currency passes", func(t *testing.T) {
		store := consoleActiveProfileStore()
		svc, rail := newConsolePayoutService(t, store)
		if _, err := svc.RequestPayout(ctx, base()); err != nil {
			t.Fatalf("err = %v", err)
		}
		if rail.in.IdempotencyKey != "co_1" || rail.in.Currency != "CNY" {
			t.Fatalf("rail saw %+v, want the region currency", rail.in)
		}
	})
}

// TestAdminActionsFailClosedWithoutRole pins SI-40: every Admin* write and
// read checks the admin role BEFORE any store call — a non-admin (or a
// blank admin id) never reaches a mutation, and the error is ErrNotAdmin.
func TestAdminActionsFailClosedWithoutRole(t *testing.T) {
	ctx := context.Background()
	store := consoleActiveProfileStore()
	svc := consoleTestService(t, store)
	// hasAdminRole defaults to false.
	if err := svc.AdminDenyOnboarding(ctx, "u_noadmin", "cf_1"); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("deny err = %v, want ErrNotAdmin", err)
	}
	if err := svc.AdminSuspendLessor(ctx, "u_noadmin", "u_1"); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("suspend err = %v, want ErrNotAdmin", err)
	}
	if _, err := svc.AdminShortenRetirement(ctx, "u_noadmin", "nd_1", 1); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("shorten err = %v, want ErrNotAdmin", err)
	}
	if _, err := svc.AdminRecordDispute(ctx, "u_noadmin", DisputeParams{OwnerID: "u_1", RefID: "d_1"}); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("dispute err = %v, want ErrNotAdmin", err)
	}
	if _, err := svc.AdminListOnboardings(ctx, "u_noadmin"); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("list onboardings err = %v, want ErrNotAdmin", err)
	}
	if _, err := svc.AdminListLessors(ctx, "u_noadmin"); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("list lessors err = %v, want ErrNotAdmin", err)
	}
	if _, err := svc.AdminListRetirements(ctx, "u_noadmin"); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("list retirements err = %v, want ErrNotAdmin", err)
	}
	if has, _ := svc.AdminHasRole(ctx, "u_noadmin"); has {
		t.Fatal("non-admin reported as admin")
	}
	// Blank admin id fails closed the same way.
	if err := svc.AdminDenyOnboarding(ctx, "  ", "cf_1"); !errors.Is(err, ErrNotAdmin) {
		t.Fatalf("blank admin err = %v, want ErrNotAdmin", err)
	}
	if store.denyCalled || store.suspendCalled || store.shortenCalled || len(store.disputes) != 0 {
		t.Fatal("a store mutation ran for a non-admin")
	}
}

// TestAdminActionsCarryActingAdminAndBounds pins the admin param shaping:
// the acting admin is forwarded verbatim (the audit principal), the shorten
// days are bounded (0..365; the new effective time is server-computed from
// whole days — never a client timestamp), and the dispute binds the admin.
func TestAdminActionsCarryActingAdminAndBounds(t *testing.T) {
	ctx := context.Background()
	store := consoleActiveProfileStore()
	store.hasAdminRole = true
	svc := consoleTestService(t, store)

	if err := svc.AdminDenyOnboarding(ctx, "a_1", "cf_1"); err != nil {
		t.Fatalf("deny err = %v", err)
	}
	if !store.denyCalled || store.denyParams.AdminID != "a_1" || store.denyParams.ConfirmationID != "cf_1" {
		t.Fatalf("deny params = %+v, want the acting admin bound", store.denyParams)
	}

	if err := svc.AdminSuspendLessor(ctx, "a_1", "u_1"); err != nil {
		t.Fatalf("suspend err = %v", err)
	}
	if !store.suspendCalled || store.suspendParams.AdminID != "a_1" || store.suspendParams.LessorUserID != "u_1" {
		t.Fatalf("suspend params = %+v", store.suspendParams)
	}

	if _, err := svc.AdminShortenRetirement(ctx, "a_1", "nd_1", 7); err != nil {
		t.Fatalf("shorten err = %v", err)
	}
	if !store.shortenCalled || store.shortenParams.AdminID != "a_1" ||
		!store.shortenParams.NewEffectiveAt.Equal(consoleNow.Add(7*24*time.Hour)) {
		t.Fatalf("shorten params = %+v, want now+7d server-computed", store.shortenParams)
	}
	for _, days := range []int{-1, 366} {
		if _, err := svc.AdminShortenRetirement(ctx, "a_1", "nd_1", days); !errors.Is(err, ErrRetirementNotShortenable) {
			t.Fatalf("shorten days=%d err = %v, want ErrRetirementNotShortenable", days, err)
		}
	}

	if _, err := svc.AdminRecordDispute(ctx, "a_1", DisputeParams{OwnerID: "u_1", RefID: "d_1"}); err != nil {
		t.Fatalf("dispute err = %v", err)
	}
	if len(store.disputes) != 1 || store.disputes[0].AdminID != "a_1" {
		t.Fatalf("disputes = %+v, want the acting admin bound", store.disputes)
	}

	if err := svc.AdminDenyOnboarding(ctx, "a_1", "  "); !errors.Is(err, ErrOnboardingNotFound) {
		t.Fatalf("blank confirmation err = %v, want ErrOnboardingNotFound", err)
	}
	if err := svc.AdminSuspendLessor(ctx, "a_1", "  "); !errors.Is(err, ErrProfileNotFound) {
		t.Fatalf("blank lessor err = %v, want ErrProfileNotFound", err)
	}
	if _, err := svc.AdminShortenRetirement(ctx, "a_1", "  ", 1); !errors.Is(err, ErrRetirementNotFound) {
		t.Fatalf("blank node err = %v, want ErrRetirementNotFound", err)
	}
}

// TestAdminListingsPassThrough pins the admin reads (role-gated, then a
// straight store pass-through with deterministic rows).
func TestAdminListingsPassThrough(t *testing.T) {
	ctx := context.Background()
	store := consoleActiveProfileStore()
	store.hasAdminRole = true
	store.pendingOnboards = []PendingOnboarding{{ConfirmationID: "cf_1", UserID: "u_9"}}
	store.adminLessors = []AdminLessor{{UserID: "u_1", Status: ProfileActive}}
	store.adminRetirements = []AdminRetirement{{NodeID: "nd_1", Status: RetirementStatusNotice}}
	svc := consoleTestService(t, store)
	if rows, err := svc.AdminListOnboardings(ctx, "a_1"); err != nil || len(rows) != 1 || rows[0].ConfirmationID != "cf_1" {
		t.Fatalf("onboardings = %+v err = %v", rows, err)
	}
	if rows, err := svc.AdminListLessors(ctx, "a_1"); err != nil || len(rows) != 1 || rows[0].UserID != "u_1" {
		t.Fatalf("lessors = %+v err = %v", rows, err)
	}
	if rows, err := svc.AdminListRetirements(ctx, "a_1"); err != nil || len(rows) != 1 || rows[0].NodeID != "nd_1" {
		t.Fatalf("retirements = %+v err = %v", rows, err)
	}
}
