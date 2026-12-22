package lease_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ql/compute-lease/internal/lease"
	"github.com/ql/compute-lease/internal/nodes"
)

// registerOwnedSlotNode registers a node on the real nodes service (cn-gd,
// dgx-spark-128g, platform trust, same_city — matching the lease contract's
// lessor terms from the default catalog) and assigns it to ownerID. The
// cert fingerprint is a real sha256:<64 lowercase hex> digest (the registry
// validates the format, and cert_fp is unique).
func registerOwnedSlotNode(t *testing.T, ctx context.Context, pool *pgxpool.Pool, nodesSvc *nodes.Service, nodeID, ownerID string) {
	t.Helper()
	sum := sha256.Sum256([]byte("slot-node:" + nodeID))
	if _, err := nodesSvc.Register(ctx, nodes.RegisterInput{
		ID:            nodeID,
		RegionID:      "cn-gd",
		NodeClass:     "dgx-spark-128g",
		LocationClass: nodes.LocationSameCity,
		Trust:         nodes.TrustPlatform,
		CertFp:        "sha256:" + hex.EncodeToString(sum[:]),
	}); err != nil {
		t.Fatalf("Register %s: %v", nodeID, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE nodes SET owner_id = $2 WHERE id = $1`, nodeID, ownerID); err != nil {
		t.Fatalf("set owner on %s: %v", nodeID, err)
	}
}

// declareRawSlotWindow inserts a calendar window directly (the lessor
// service's declare path is covered by the B3-04 calendar tests; these
// fixtures only need stored windows for admission).
func declareRawSlotWindow(t *testing.T, ctx context.Context, pool *pgxpool.Pool, id, nodeID, ownerID, kind, status string, ws, we, now time.Time, minLeadHours int) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO node_availability (id, node_id, owner_id, kind, starts_at, ends_at, status, min_lead_hours, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)`,
		id, nodeID, ownerID, kind, ws, we, status, minLeadHours, now); err != nil {
		t.Fatalf("declare %s/%s window %s: %v", kind, status, id, err)
	}
}

func assertLeaseSlotRow(t *testing.T, ctx context.Context, pool *pgxpool.Pool, leaseID, wantState string, wantVersion, wantPeriodHours int, wantNodeID string) {
	t.Helper()
	var state, nodeID string
	var version, periodHours int
	if err := pool.QueryRow(ctx, `SELECT state, version, COALESCE(period_hours, 0), COALESCE(node_id, '') FROM leases WHERE id = $1`, leaseID).
		Scan(&state, &version, &periodHours, &nodeID); err != nil {
		t.Fatalf("query lease %s: %v", leaseID, err)
	}
	if state != wantState || version != wantVersion || periodHours != wantPeriodHours || nodeID != wantNodeID {
		t.Fatalf("lease %s = state %s version %d period_hours %d node %q, want %s/%d/%d/%q",
			leaseID, state, version, periodHours, nodeID, wantState, wantVersion, wantPeriodHours, wantNodeID)
	}
}

// TestInt_ShortSlotLifecycleAndCancelProration pins the B3-05 happy path on
// a real owned node: a 4 h slot at a pro-rated list-rate hold (11.50 CNY,
// not 2 x 69.00), stored as period_hours 4 / period_days 1 (ceil) on
// lease-contract/1.3, picked up by the heartbeat under the node row lock,
// and a cancel after 30 min settling the contract's min-billable-hour: one
// flat-TOU hour at 69.00 x 0.95 / 24 = 2.73 captured, 8.77 released.
func TestInt_ShortSlotLifecycleAndCancelProration(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	slotStart := now0.Add(2 * time.Hour) // 04:00 UTC = 12:00 local (flat TOU 0.95)
	suffix := fmt.Sprintf("slotlc%d", time.Now().UnixNano())
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now0)

	clockNow := now0
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
	nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatalf("nodes.NewService: %v", err)
	}
	nodeID := "nd_slotlc_" + suffix
	registerOwnedSlotNode(t, ctx, pool, nodesSvc, nodeID, f.userID)
	// One sold window covering the slot (and a margin around it).
	declareRawSlotWindow(t, ctx, pool, "na_slotlc_"+suffix, nodeID, f.userID, "sold", "declared",
		now0.Add(-time.Hour), now0.Add(9*time.Hour), now0, 0)

	in := leaseCreateInput(f)
	in.PeriodDays = 0
	in.PeriodHours = 4
	in.Start = slotStart
	draft, err := svc.Create(ctx, in)
	if err != nil || draft.Pending {
		t.Fatalf("Create slot = %+v err=%v, want draft (the node's sold window admits the slot)", draft, err)
	}
	if draft.State != lease.StateDraft {
		t.Fatalf("draft state = %q, want draft", draft.State)
	}
	if draft.Contract.SpecVersion != "lease-contract/1.3" {
		t.Fatalf("slot contract spec_version = %q, want lease-contract/1.3", draft.Contract.SpecVersion)
	}
	if draft.Contract.Term.PeriodHours != 4 || draft.Contract.Term.PeriodDays != 1 {
		t.Fatalf("slot contract term = %dh/%dd, want 4h/1d (ceil)", draft.Contract.Term.PeriodHours, draft.Contract.Term.PeriodDays)
	}

	sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
	signed, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig})
	if err != nil {
		t.Fatalf("Sign slot: %v", err)
	}

	// The slot is stored exactly: period_hours 4, period_days ceil = 1, the
	// contract body carries the 1.3 slot term, and the hold is the pro-rated
	// list rate — never two days.
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateSigned, 1, 4, "")
	var specVersion, periodHours, holdStatus, holdAmount, holdCaptured string
	if err := pool.QueryRow(ctx, `SELECT body->>'spec_version', body->'term'->>'period_hours'
		FROM contracts WHERE lease_id = $1`, draft.LeaseID).Scan(&specVersion, &periodHours); err != nil {
		t.Fatalf("query contract: %v", err)
	}
	if specVersion != "lease-contract/1.3" || periodHours != "4" {
		t.Fatalf("stored contract spec_version=%q period_hours=%q, want the 1.3 slot term", specVersion, periodHours)
	}
	if err := pool.QueryRow(ctx, `SELECT status, amount::text, captured::text FROM holds WHERE id = $1`, signed.HoldID).
		Scan(&holdStatus, &holdAmount, &holdCaptured); err != nil {
		t.Fatalf("query hold: %v", err)
	}
	if holdStatus != "open" || holdAmount != "11.500000" || holdCaptured != "0.000000" {
		t.Fatalf("slot hold = %s %s/%s, want open 11.500000/0.000000 (69.00 x 4/24)", holdStatus, holdAmount, holdCaptured)
	}
	assertWallet(t, ctx, pool, f.walletID, "988.500000", "11.500000")

	// The heartbeat picks the slot up under the node row lock: the slot
	// window is in the future and the calendar admits it.
	state, err := nodesSvc.Heartbeat(ctx, nodeID, 0)
	if err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if state.Assignment == nil || state.Assignment.LeaseID != draft.LeaseID {
		t.Fatalf("heartbeat assignment = %+v, want slot %s", state.Assignment, draft.LeaseID)
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateProvisioning, 2, 4, nodeID)
	var nodeStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&nodeStatus); err != nil {
		t.Fatal(err)
	}
	if nodeStatus != "assigned" {
		t.Fatalf("node status after pickup = %q, want assigned", nodeStatus)
	}

	// Healthcheck pass: provisioning -> active.
	tr, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: draft.LeaseID, ExpectedVersion: 2, Trigger: lease.TriggerHealthcheckPass,
	})
	if err != nil || tr.From != lease.StateProvisioning || tr.To != lease.StateActive || tr.Version != 3 {
		t.Fatalf("healthcheck transition = %+v err=%v, want provisioning->active v3", tr, err)
	}

	// Cancel 30 min into the slot: the min-billable-hour (contract: 1) bills
	// the first whole hour 04:00-05:00 UTC at the flat TOU 0.95:
	// 69.00 x 0.95 / 24 = 2.73125 -> 2.73 captured, 11.50 - 2.73 = 8.77
	// released, balance 988.50 + 8.77 = 997.27.
	clockNow = slotStart.Add(30 * time.Minute)
	cancel, err := svc.Cancel(ctx, lease.CancelInput{LeaseID: draft.LeaseID, AgentID: f.agentID, WalletID: f.walletID})
	if err != nil {
		t.Fatalf("Cancel slot: %v", err)
	}
	if cancel.State != lease.StateTerminated {
		t.Fatalf("cancel state = %q, want terminated", cancel.State)
	}
	if cancel.Captured.ValueString() != "2.73" || cancel.Released.ValueString() != "8.77" {
		t.Fatalf("cancel settlement = captured %s released %s, want 2.73 / 8.77 CNY", cancel.Captured, cancel.Released)
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateTerminated, 5, 4, nodeID)
	var chargeCount int
	var chargeSum, chargeKind string
	var windowStart, windowEnd time.Time
	if err := pool.QueryRow(ctx, `SELECT count(*), COALESCE(SUM(amount), 0)::text, COALESCE(MAX(kind), ''),
		COALESCE(MAX(window_start), now()), COALESCE(MAX(window_end), now())
		FROM charges WHERE lease_id = $1`, draft.LeaseID).
		Scan(&chargeCount, &chargeSum, &chargeKind, &windowStart, &windowEnd); err != nil {
		t.Fatal(err)
	}
	if chargeCount != 1 || chargeSum != "2.730000" || chargeKind != "rental_hour" ||
		!windowStart.Equal(slotStart) || !windowEnd.Equal(slotStart.Add(time.Hour)) {
		t.Fatalf("slot cancel charges = %d rows sum %s kind %q window [%v, %v), want 1 row 2.730000 rental_hour [04:00, 05:00) UTC",
			chargeCount, chargeSum, chargeKind, windowStart, windowEnd)
	}
	assertRenewalHold(t, ctx, pool, signed.HoldID, "released", "11.500000", "2.730000")
	assertWallet(t, ctx, pool, f.walletID, "997.270000", "0.000000")
}

// TestInt_ShortSlotBoundaryAndCalendarRejects pins the B3-05 boundary
// taxonomy: mis-shaped slots (below the configured minimum, not
// hour-aligned) are 400 INVALID_INPUT at the service boundary — the
// calendar is never consulted; a well-shaped slot that no owned node
// admits (no coverage, self_use, drain, lead) is a HARD 409
// ErrSlotNoCapacity with nothing written; and day-based creates are
// unaffected by the absence of sellable capacity.
func TestInt_ShortSlotBoundaryAndCalendarRejects(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	slotStart := now0.Add(2 * time.Hour)

	newFixture := func(t *testing.T, tag string) leaseFixture {
		t.Helper()
		return seedLeaseFixture(t, ctx, pool, fmt.Sprintf("slotbr%s%d", tag, time.Now().UnixNano()), "1000.00", leaseTestPolicy(), now0)
	}
	slotInput := func(f leaseFixture, start time.Time, hours int) lease.CreateInput {
		in := leaseCreateInput(f)
		in.PeriodDays = 0
		in.PeriodHours = hours
		in.Start = start
		return in
	}
	assertNothingWritten := func(t *testing.T, walletID string) {
		t.Helper()
		assertWallet(t, ctx, pool, walletID, "1000.000000", "0.000000")
	}

	t.Run("below the default 4h minimum is a 400 boundary error", func(t *testing.T) {
		f := newFixture(t, "min")
		svc, _ := newLeaseService(t, pool, func() time.Time { return now0 })
		if _, err := svc.Create(ctx, slotInput(f, slotStart, 3)); !errors.Is(err, lease.ErrInvalidInput) {
			t.Fatalf("3h slot err = %v, want ErrInvalidInput (boundary, never NO_CAPACITY)", err)
		}
		assertNothingWritten(t, f.walletID)
	})

	t.Run("non-hour-aligned start is a 400 boundary error", func(t *testing.T) {
		f := newFixture(t, "align")
		svc, _ := newLeaseService(t, pool, func() time.Time { return now0 })
		if _, err := svc.Create(ctx, slotInput(f, slotStart.Add(30*time.Minute), 4)); !errors.Is(err, lease.ErrInvalidInput) {
			t.Fatalf("04:30 slot err = %v, want ErrInvalidInput (hour-aligned UTC starts only)", err)
		}
		assertNothingWritten(t, f.walletID)
	})

	// Each calendar refusal needs its own owned node with a different window
	// state; the well-shaped slot request is identical in every case.
	calendarRefusals := []struct {
		name        string
		kind        string
		status      string
		minLead     int
		startOffset time.Duration // window starts_at offset from now0
	}{
		{"no sellable coverage", "", "", 0, -time.Hour},
		{"self_use window over the slot", "self_use", "declared", 0, -time.Hour},
		{"draining window over the slot", "self_use", "draining", 0, -time.Hour},
		// B3-05 fix round 1: the window must START in the future (1 h) for
		// the 24 h lead boundary to fire — a window that already started
		// admits normally (the lead step never sees it), so the original
		// past-started fixture was admitted and the test could not pin the
		// lead refusal.
		{"lead boundary (24h lead, window starts in 1h)", "sold", "declared", 24, time.Hour},
	}
	for i, tc := range calendarRefusals {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, fmt.Sprintf("cal%02d", i))
			svc, _ := newLeaseService(t, pool, func() time.Time { return now0 })
			nodeID := "nd_slotbr_" + f.agentID
			if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
				VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'available', $3)`,
				nodeID, "certfp_"+nodeID, f.userID); err != nil {
				t.Fatal(err)
			}
			if tc.kind != "" {
				declareRawSlotWindow(t, ctx, pool, "na_"+f.agentID, nodeID, f.userID, tc.kind, tc.status,
					now0.Add(tc.startOffset), now0.Add(9*time.Hour), now0, tc.minLead)
			}
			if _, err := svc.Create(ctx, slotInput(f, slotStart, 4)); !errors.Is(err, lease.ErrSlotNoCapacity) {
				t.Fatalf("slot over %s err = %v, want ErrSlotNoCapacity (HARD 409, never pending)", tc.name, err)
			}
			assertNothingWritten(t, f.walletID)
			var leases, holds int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE agent_id = $1`, f.agentID).Scan(&leases); err != nil {
				t.Fatal(err)
			}
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM holds WHERE wallet_id = $1`, f.walletID).Scan(&holds); err != nil {
				t.Fatal(err)
			}
			if leases != 0 || holds != 0 {
				t.Fatalf("no-capacity slot wrote leases=%d holds=%d, want 0/0", leases, holds)
			}
		})
	}

	t.Run("slot without owned capacity vs day-based create on the same class", func(t *testing.T) {
		f := newFixture(t, "day")
		svc, _ := newLeaseService(t, pool, func() time.Time { return now0 })
		// No owned node for the class at all: the slot is refused...
		if _, err := svc.Create(ctx, slotInput(f, slotStart, 4)); !errors.Is(err, lease.ErrSlotNoCapacity) {
			t.Fatalf("slot without owned node err = %v, want ErrSlotNoCapacity", err)
		}
		// ...while the day-based path (no calendar at create) is unaffected.
		day, err := svc.Create(ctx, leaseCreateInput(f))
		if err != nil || day.Pending || day.State != lease.StateDraft {
			t.Fatalf("day-based Create = %+v err=%v, want draft (day-based path unchanged)", day, err)
		}
		assertNothingWritten(t, f.walletID)
	})

	// B3-05 fix round 1: the sign-time pre-check re-runs the admission over
	// the stored calendar. A window declared after create makes the Sign a
	// HARD 409 ErrSlotNoCapacity: no hold, no state change — the draft
	// survives for a retry once the window is sellable again.
	t.Run("calendar refusal at sign time keeps the draft and writes nothing", func(t *testing.T) {
		f := newFixture(t, "sign")
		svc, _ := newLeaseService(t, pool, func() time.Time { return now0 })
		nodeID := "nd_slotbr_sign_" + f.agentID
		if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
			VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'available', $3)`,
			nodeID, "certfp_"+nodeID, f.userID); err != nil {
			t.Fatal(err)
		}
		declareRawSlotWindow(t, ctx, pool, "na_sign_"+f.agentID, nodeID, f.userID, "sold", "declared",
			now0.Add(-time.Hour), now0.Add(9*time.Hour), now0, 0)
		draft, err := svc.Create(ctx, slotInput(f, slotStart, 4))
		if err != nil || draft.Pending {
			t.Fatalf("Create = %+v err=%v, want draft (the sold window admits the slot)", draft, err)
		}
		// Before the agent signs, the lessor declares self_use over the slot
		// window (step 2 outranks the sold coverage, step 5).
		declareRawSlotWindow(t, ctx, pool, "na_sign_self_"+f.agentID, nodeID, f.userID, "self_use", "declared",
			slotStart, slotStart.Add(4*time.Hour), now0, 0)
		sig := lesseeSignature(t, draft.Contract, f.lesseePriv, now0)
		if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); !errors.Is(err, lease.ErrSlotNoCapacity) {
			t.Fatalf("Sign err = %v, want ErrSlotNoCapacity (the calendar changed since create — HARD 409, never pending)", err)
		}
		assertNothingWritten(t, f.walletID)
		var state string
		var version int
		if err := pool.QueryRow(ctx, `SELECT state, version FROM leases WHERE id = $1`, draft.LeaseID).Scan(&state, &version); err != nil {
			t.Fatal(err)
		}
		if state != "draft" || version != 0 {
			t.Fatalf("lease after refused Sign = %s v%d, want draft v0 (the draft survives for a retry)", state, version)
		}
	})

	// B3-05 fix round 1: a slot whose window has already started at sign
	// time can never be scheduled (the pickup skips elapsed windows), so
	// signing it is a 400 INVALID_INPUT boundary error — never a lease that
	// sits signed with an open hold. The draft survives (the agent creates a
	// slot at a later window). The sign time sits inside the 15-min DraftTTL
	// so the TTL check (which runs first) does not shadow the slot check.
	t.Run("signing a slot whose window has started is a 400 boundary error", func(t *testing.T) {
		f := newFixture(t, "late")
		createNow := slotStart.Add(-10 * time.Minute) // 03:50 UTC
		signNow := slotStart.Add(2 * time.Minute)     // 04:02 UTC: after start, inside DraftTTL
		nodeID := "nd_slotbr_late_" + f.agentID
		if _, err := pool.Exec(ctx, `INSERT INTO nodes (id, region_id, node_class, location_class, trust, cert_fp, status, owner_id)
			VALUES ($1, 'cn-gd', 'dgx-spark-128g', 'same_city', 'platform', $2, 'available', $3)`,
			nodeID, "certfp_"+nodeID, f.userID); err != nil {
			t.Fatal(err)
		}
		declareRawSlotWindow(t, ctx, pool, "na_late_"+f.agentID, nodeID, f.userID, "sold", "declared",
			now0.Add(-time.Hour), now0.Add(9*time.Hour), createNow, 0)
		svcCreate, _ := newLeaseService(t, pool, func() time.Time { return createNow })
		draft, err := svcCreate.Create(ctx, slotInput(f, slotStart, 4))
		if err != nil || draft.Pending {
			t.Fatalf("Create = %+v err=%v, want draft (the slot is still in the future at create)", draft, err)
		}
		svcSign, _ := newLeaseService(t, pool, func() time.Time { return signNow })
		sig := lesseeSignature(t, draft.Contract, f.lesseePriv, signNow)
		if _, err := svcSign.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); !errors.Is(err, lease.ErrInvalidInput) {
			t.Fatalf("late Sign err = %v, want ErrInvalidInput (400 — the slot window already started)", err)
		}
		assertNothingWritten(t, f.walletID)
		var state string
		var version int
		if err := pool.QueryRow(ctx, `SELECT state, version FROM leases WHERE id = $1`, draft.LeaseID).Scan(&state, &version); err != nil {
			t.Fatal(err)
		}
		if state != "draft" || version != 0 {
			t.Fatalf("lease after refused Sign = %s v%d, want draft v0", state, version)
		}
	})
}

// TestInt_ShortSlotNoDoubleBooking pins the layered no-double-booking rule:
// while a live slot occupies a node's window, an overlapping slot for the
// same node cannot even be created (ErrSlotNoCapacity — the create/sign
// pre-check sees the occupying lease via NodeHasOverlappingLease), while a
// non-overlapping window on the same node is still sellable.
func TestInt_ShortSlotNoDoubleBooking(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	suffix := fmt.Sprintf("slotdb%d", time.Now().UnixNano())
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now0)

	clockNow := now0
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
	nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "nd_slotdb_" + suffix
	registerOwnedSlotNode(t, ctx, pool, nodesSvc, nodeID, f.userID)
	declareRawSlotWindow(t, ctx, pool, "na_slotdb_"+suffix, nodeID, f.userID, "sold", "declared",
		now0.Add(-time.Hour), now0.Add(13*time.Hour), now0, 0)

	mkSlot := func(start time.Time, hours int) lease.CreateInput {
		in := leaseCreateInput(f)
		in.PeriodDays = 0
		in.PeriodHours = hours
		in.Start = start
		return in
	}

	// Slot A [04:00, 08:00): created, signed, picked up, active.
	slotAStart := now0.Add(2 * time.Hour)
	draftA, err := svc.Create(ctx, mkSlot(slotAStart, 4))
	if err != nil || draftA.Pending {
		t.Fatalf("Create A = %+v err=%v", draftA, err)
	}
	sigA := lesseeSignature(t, draftA.Contract, f.lesseePriv, clockNow)
	if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draftA.LeaseID, AgentID: f.agentID, LesseeSig: sigA}); err != nil {
		t.Fatalf("Sign A: %v", err)
	}
	if st, err := nodesSvc.Heartbeat(ctx, nodeID, 0); err != nil || st.Assignment == nil || st.Assignment.LeaseID != draftA.LeaseID {
		t.Fatalf("Heartbeat A = %+v err=%v, want slot A picked up", st, err)
	}
	if _, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: draftA.LeaseID, ExpectedVersion: 2, Trigger: lease.TriggerHealthcheckPass,
	}); err != nil {
		t.Fatalf("healthcheck A: %v", err)
	}

	// 05:00 UTC: slot A is live on the node.
	clockNow = now0.Add(3 * time.Hour)

	t.Run("overlapping slot create is refused while the window is occupied", func(t *testing.T) {
		// B [06:00, 10:00) overlaps A [04:00, 08:00) on the only node.
		if _, err := svc.Create(ctx, mkSlot(now0.Add(4*time.Hour), 4)); !errors.Is(err, lease.ErrSlotNoCapacity) {
			t.Fatalf("overlapping slot B err = %v, want ErrSlotNoCapacity (no double-booking)", err)
		}
		assertWallet(t, ctx, pool, f.walletID, "988.500000", "11.500000") // A's hold only
		var bLeases int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM leases WHERE agent_id = $1 AND state = 'draft'
			AND period_start = $2`, f.agentID, now0.Add(4*time.Hour)).Scan(&bLeases); err != nil {
			t.Fatal(err)
		}
		if bLeases != 0 {
			t.Fatalf("refused slot B wrote %d leases, want 0", bLeases)
		}
	})

	t.Run("non-overlapping window on the same node is still sellable", func(t *testing.T) {
		// C [09:00, 13:00): after A's window ends, the node is free again.
		draftC, err := svc.Create(ctx, mkSlot(now0.Add(7*time.Hour), 4))
		if err != nil || draftC.Pending {
			t.Fatalf("Create C = %+v err=%v, want draft (the node is free in [09:00, 13:00))", draftC, err)
		}
		sigC := lesseeSignature(t, draftC.Contract, f.lesseePriv, clockNow)
		signedC, err := svc.Sign(ctx, lease.SignInput{LeaseID: draftC.LeaseID, AgentID: f.agentID, LesseeSig: sigC})
		if err != nil {
			t.Fatalf("Sign C: %v", err)
		}
		assertRenewalHold(t, ctx, pool, signedC.HoldID, "open", "11.500000", "0.000000")
		assertWallet(t, ctx, pool, f.walletID, "977.000000", "23.000000")
	})
}

// TestInt_ShortSlotElapsedWindowIsSkippedByHeartbeat pins the pickup gate's
// elapsed-window skip: a signed slot whose start has already passed on a
// free owned node is never deployed — it stays 'signed' (deterministic
// skip, B3-04 semantics) and the node stays available.
func TestInt_ShortSlotElapsedWindowIsSkippedByHeartbeat(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	slotStart := now0.Add(2 * time.Hour)
	suffix := fmt.Sprintf("slotel%d", time.Now().UnixNano())
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now0)

	clockNow := now0
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
	nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "nd_slotel_" + suffix
	registerOwnedSlotNode(t, ctx, pool, nodesSvc, nodeID, f.userID)
	declareRawSlotWindow(t, ctx, pool, "na_slotel_"+suffix, nodeID, f.userID, "sold", "declared",
		now0.Add(-time.Hour), now0.Add(9*time.Hour), now0, 0)

	in := leaseCreateInput(f)
	in.PeriodDays = 0
	in.PeriodHours = 4
	in.Start = slotStart
	draft, err := svc.Create(ctx, in)
	if err != nil || draft.Pending {
		t.Fatalf("Create = %+v err=%v", draft, err)
	}
	sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
	if _, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig}); err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// The heartbeat runs at 05:00 UTC — the slot started at 04:00 UTC.
	clockNow = slotStart.Add(time.Hour)
	state, err := nodesSvc.Heartbeat(ctx, nodeID, 0)
	if err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if state.Assignment != nil {
		t.Fatalf("heartbeat assignment = %+v, want none (the slot window has partly elapsed)", state.Assignment)
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateSigned, 1, 4, "")
	var nodeStatus string
	if err := pool.QueryRow(ctx, `SELECT status FROM nodes WHERE id = $1`, nodeID).Scan(&nodeStatus); err != nil {
		t.Fatal(err)
	}
	if nodeStatus != "available" {
		t.Fatalf("node status = %q, want available (an elapsed slot is skipped, not assigned)", nodeStatus)
	}
}

// TestInt_ShortSlotExpiredSignedSweepResolvesHold pins the B3-05 fix
// round 1 liveness rule: a signed short slot whose window started before
// pickup is skipped by the heartbeat forever — the lease timer then
// RESOLVES it (signed -> failed, reason SCHEDULING_FAILED) with the prepay
// hold released in full (NO charge — the lease never activated): the wallet
// balance/held is restored, the ledger/event/audit rows are written once,
// and a rerun is a no-op.
func TestInt_ShortSlotExpiredSignedSweepResolvesHold(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	slotStart := now0.Add(2 * time.Hour) // [04:00, 08:00) UTC
	suffix := fmt.Sprintf("slotsweep%d", time.Now().UnixNano())
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", leaseTestPolicy(), now0)

	clockNow := now0
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
	nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "nd_slotsweep_" + suffix
	registerOwnedSlotNode(t, ctx, pool, nodesSvc, nodeID, f.userID)
	declareRawSlotWindow(t, ctx, pool, "na_slotsweep_"+suffix, nodeID, f.userID, "sold", "declared",
		now0.Add(-time.Hour), now0.Add(11*time.Hour), now0, 0)

	in := leaseCreateInput(f)
	in.PeriodDays = 0
	in.PeriodHours = 4
	in.Start = slotStart
	draft, err := svc.Create(ctx, in)
	if err != nil || draft.Pending {
		t.Fatalf("Create = %+v err=%v", draft, err)
	}
	sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
	signed, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	assertRenewalHold(t, ctx, pool, signed.HoldID, "open", "11.500000", "0.000000")
	assertWallet(t, ctx, pool, f.walletID, "988.500000", "11.500000")

	// The window starts while the lease is still signed (the node is never
	// scheduled): the heartbeat pickup skips the elapsed slot
	// deterministically — no assignment, the lease stays signed.
	clockNow = slotStart.Add(30 * time.Minute) // 04:30 UTC
	if st, err := nodesSvc.Heartbeat(ctx, nodeID, 0); err != nil || st.Assignment != nil {
		t.Fatalf("Heartbeat = %+v err=%v, want the elapsed slot skipped (no assignment)", st, err)
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateSigned, 1, 4, "")

	// The lease timer RESOLVES it: signed -> failed (scheduling_fail) with
	// the hold released in full — no charge, wallet restored.
	timerSvc := newRenewalService(t, pool, func() time.Time { return clockNow })
	results, err := timerSvc.RunLeaseTimers(ctx)
	if err != nil {
		t.Fatalf("RunLeaseTimers: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("RunLeaseTimers = %+v, want exactly 1 (the expired signed slot)", results)
	}
	res := results[0]
	if res.From != lease.StateSigned || res.To != lease.StateFailed || res.Version != 2 || res.EventType != "lease.failed" {
		t.Fatalf("sweep result = %+v, want signed->failed v2 lease.failed", res)
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateFailed, 2, 4, "")
	assertRenewalHold(t, ctx, pool, signed.HoldID, "released", "11.500000", "0.000000")
	assertWallet(t, ctx, pool, f.walletID, "1000.000000", "0.000000")

	// No charge was billed for the unscheduled slot...
	var charges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM charges WHERE lease_id = $1`, draft.LeaseID).Scan(&charges); err != nil {
		t.Fatal(err)
	}
	if charges != 0 {
		t.Fatalf("charges for the failed slot = %d, want 0 (the lease never activated)", charges)
	}
	// ...and the ledger carries the sign, the failed transition (with the
	// allow-listed reason + remediation) and the hold release — each once.
	var failedBody, releasedBody string
	if err := pool.QueryRow(ctx, `SELECT body::text FROM ledger_entries WHERE ref_id = $1 AND kind = 'lease.failed'`, draft.LeaseID).Scan(&failedBody); err != nil {
		t.Fatalf("lease.failed ledger: %v", err)
	}
	if !strings.Contains(failedBody, "SCHEDULING_FAILED") || !strings.Contains(failedBody, "create a new lease") {
		t.Fatalf("lease.failed body = %s, want the SCHEDULING_FAILED reason + remediation", failedBody)
	}
	if err := pool.QueryRow(ctx, `SELECT body::text FROM ledger_entries WHERE ref_id = $1 AND kind = 'billing.released'`, draft.LeaseID).Scan(&releasedBody); err != nil {
		t.Fatalf("billing.released ledger: %v", err)
	}
	if !strings.Contains(releasedBody, "scheduling_failed") {
		t.Fatalf("billing.released body = %s, want reason scheduling_failed", releasedBody)
	}
	var ledgerRows, events, audits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM ledger_entries WHERE ref_id = $1`, draft.LeaseID).Scan(&ledgerRows); err != nil {
		t.Fatal(err)
	}
	if ledgerRows != 3 {
		t.Fatalf("ledger rows for the lease = %d, want 3 (lease.signed + lease.failed + billing.released — each once)", ledgerRows)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM events WHERE wallet_id = $1 AND type IN ('lease.signed', 'lease.failed', 'invoice.issued')`, f.walletID).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 3 {
		t.Fatalf("events for the wallet = %d, want 3 (lease.signed + lease.failed + invoice.issued — each once)", events)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE ledger_seq IN (SELECT seq FROM ledger_entries WHERE ref_id = $1)`, draft.LeaseID).Scan(&audits); err != nil {
		t.Fatal(err)
	}
	if audits != 3 {
		t.Fatalf("audit rows for the lease = %d, want 3 (one per ledger entry — each once)", audits)
	}

	// Rerun is a no-op: the resolution is idempotent by the state guard.
	again, err := timerSvc.RunLeaseTimers(ctx)
	if err != nil || len(again) != 0 {
		t.Fatalf("rerun RunLeaseTimers = %+v err=%v, want none (idempotent)", again, err)
	}
}

// TestInt_ShortSlotRenewalExtendsBySlotLengthAndCalendarBlocks pins the
// B3-05 renewal semantics: a slot lease renews by the SAME slot length
// (new period = period_end + 4h, hold = the pro-rated 11.50, period_days =
// ceil = 1 — never policy days), and the node's sale calendar gates the new
// window: a self_use window declared after the confirmation makes the
// explicit Renew a HARD 409 ErrRenewalCalendarBlocked with the confirmation
// surviving approved; cancelling the window lets the retry renew.
func TestInt_ShortSlotRenewalExtendsBySlotLengthAndCalendarBlocks(t *testing.T) {
	ctx := context.Background()
	pool := openLeaseTestPool(t)
	now0 := time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)
	slotStart := now0.Add(2 * time.Hour) // [04:00, 08:00) UTC
	suffix := fmt.Sprintf("slotrn%d", time.Now().UnixNano())
	pol := leaseTestPolicy()
	pol.Renewal.Mode = "ask"
	f := seedLeaseFixture(t, ctx, pool, suffix, "1000.00", pol, now0)

	clockNow := now0
	svc, _ := newLeaseService(t, pool, func() time.Time { return clockNow })
	nodesSvc, err := nodes.NewService(pool, nodes.DefaultCatalog(), nodes.Config{Now: func() time.Time { return clockNow }})
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "nd_slotrn_" + suffix
	registerOwnedSlotNode(t, ctx, pool, nodesSvc, nodeID, f.userID)
	// Sold coverage spans the CURRENT and the RENEWAL period
	// ([04:00, 08:00) + [08:00, 12:00)).
	declareRawSlotWindow(t, ctx, pool, "na_slotrn_"+suffix, nodeID, f.userID, "sold", "declared",
		now0.Add(-time.Hour), now0.Add(11*time.Hour), now0, 0)

	in := leaseCreateInput(f)
	in.PeriodDays = 0
	in.PeriodHours = 4
	in.Start = slotStart
	draft, err := svc.Create(ctx, in)
	if err != nil || draft.Pending {
		t.Fatalf("Create = %+v err=%v", draft, err)
	}
	sig := lesseeSignature(t, draft.Contract, f.lesseePriv, clockNow)
	signed, err := svc.Sign(ctx, lease.SignInput{LeaseID: draft.LeaseID, AgentID: f.agentID, LesseeSig: sig})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if st, err := nodesSvc.Heartbeat(ctx, nodeID, 0); err != nil || st.Assignment == nil || st.Assignment.LeaseID != draft.LeaseID {
		t.Fatalf("Heartbeat = %+v err=%v, want the slot picked up", st, err)
	}
	if _, err := svc.Transition(ctx, lease.TransitionInput{
		LeaseID: draft.LeaseID, ExpectedVersion: 2, Trigger: lease.TriggerHealthcheckPass,
	}); err != nil {
		t.Fatalf("healthcheck: %v", err)
	}
	holdEnd := slotStart.Add(4 * time.Hour) // 08:00 UTC
	renewEnd := holdEnd.Add(4 * time.Hour)  // 12:00 UTC

	// At 04:30 UTC the lease is active and (a 4 h slot is always inside its
	// 24 h notice window) due: ask mode -> pending_confirmation, the lease
	// moves to expiring, and the proposed renewal spans EXACTLY +4 h at the
	// pro-rated hold.
	clockNow = slotStart.Add(30 * time.Minute)
	evalSvc := newRenewalService(t, pool, func() time.Time { return clockNow })
	results, err := evalSvc.RunRenewalEvaluation(ctx)
	if err != nil || len(results) != 1 {
		t.Fatalf("RunRenewalEvaluation = %+v err=%v, want 1 result", results, err)
	}
	res := results[0]
	if res.Action != "pending_confirmation" || res.Mode != "ask" || res.ReasonCode != lease.ReasonRenewalAsk ||
		res.RenewPeriodDays != 1 || res.Hold.ValueString() != "11.50" ||
		!res.PeriodStart.Equal(holdEnd) || !res.PeriodEnd.Equal(renewEnd) || res.ConfirmationID == "" {
		t.Fatalf("slot renewal eval = %+v, want pending_confirmation/ask/RENEWAL_ASK 1d 11.50 [08:00, 12:00)", res)
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateExpiring, 4, 4, nodeID)
	var confStatus, confKind string
	if err := pool.QueryRow(ctx, `SELECT status, kind FROM confirmations WHERE id = $1`, res.ConfirmationID).
		Scan(&confStatus, &confKind); err != nil {
		t.Fatal(err)
	}
	if confStatus != "pending" || confKind != "renew" {
		t.Fatalf("confirmation = %q/%q, want pending/renew", confStatus, confKind)
	}

	// The lessor declares a self_use window over the RENEWAL window only:
	// step 2 (self_use) outranks the sold coverage (step 5), so the calendar
	// now blocks the new period.
	declareRawSlotWindow(t, ctx, pool, "na_slotrn_self_"+suffix, nodeID, f.userID, "self_use", "declared",
		holdEnd, renewEnd, clockNow, 0)

	// The human approves at the renewal instant (token TTL 15 min).
	renewNow := clockNow.Add(30 * time.Minute) // 05:00 UTC
	token := "qht_slotrn_" + suffix
	approveRenewalConfirmation(t, ctx, pool, res.ConfirmationID, f.userID, token, renewNow)
	renewSvc := newRenewalService(t, pool, func() time.Time { return renewNow })
	_, err = renewSvc.Renew(ctx, lease.RenewInput{
		LeaseID: draft.LeaseID, AgentID: f.agentID, ConfirmationID: res.ConfirmationID, HumanToken: token,
	})
	if !errors.Is(err, lease.ErrRenewalCalendarBlocked) {
		t.Fatalf("Renew err = %v, want ErrRenewalCalendarBlocked (HARD 409, never a silent pending)", err)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM confirmations WHERE id = $1`, res.ConfirmationID).Scan(&confStatus); err != nil {
		t.Fatal(err)
	}
	if confStatus != "approved" {
		t.Fatalf("confirmation after blocked Renew = %q, want approved (un-consumed, survives)", confStatus)
	}
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateExpiring, 4, 4, nodeID)
	assertRenewalHold(t, ctx, pool, signed.HoldID, "open", "11.500000", "0.000000")

	// The lessor cancels the window: the surviving confirmation completes
	// the renewal on retry (same still-unused token).
	if _, err := pool.Exec(ctx, `UPDATE node_availability SET status = 'cancelled' WHERE id = $1`, "na_slotrn_self_"+suffix); err != nil {
		t.Fatal(err)
	}
	res, err = renewSvc.Renew(ctx, lease.RenewInput{
		LeaseID: draft.LeaseID, AgentID: f.agentID, ConfirmationID: res.ConfirmationID, HumanToken: token,
	})
	if err != nil || res.Action != "renewed" {
		t.Fatalf("retry Renew = %+v err=%v, want renewed after the window is cancelled", res, err)
	}
	if res.ReasonCode != lease.ReasonRenewalApproved || res.RenewPeriodDays != 1 ||
		res.Hold.ValueString() != "11.50" || !res.PeriodStart.Equal(holdEnd) || !res.PeriodEnd.Equal(renewEnd) {
		t.Fatalf("slot renewal = %+v, want renewed/RENEWAL_APPROVED 1d 11.50 [08:00, 12:00)", res)
	}
	// The lease is extended by EXACTLY the slot length — not by policy days.
	assertLeaseSlotRow(t, ctx, pool, draft.LeaseID, lease.StateActive, 5, 4, nodeID)
	var periodEnd time.Time
	var periodDays int
	if err := pool.QueryRow(ctx, `SELECT period_end, period_days FROM leases WHERE id = $1`, draft.LeaseID).
		Scan(&periodEnd, &periodDays); err != nil {
		t.Fatal(err)
	}
	if !periodEnd.Equal(renewEnd) || periodDays != 1 {
		t.Fatalf("renewed lease period = [%v end] %d days, want [04:00 -> 12:00) 1 day (ceil(4/24))", periodEnd, periodDays)
	}
	// The new hold is the pro-rated slot hold; the old period's hold stays
	// open until its own period end settles (DESIGN §4.3: holds settle at
	// period end, not at renewal).
	assertRenewalHold(t, ctx, pool, res.HoldID, "open", "11.500000", "0.000000")
	assertRenewalHold(t, ctx, pool, signed.HoldID, "open", "11.500000", "0.000000")
	assertWallet(t, ctx, pool, f.walletID, "977.000000", "23.000000")
}
