package lessor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/internal/money"
)

var testNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

// fakeLessorStore is an in-memory lessor.Store for unit tests.
type fakeLessorStore struct {
	actor      ActorContext
	actorErr   error
	profile    Profile
	profileErr error
	hasRole    bool

	applyCalled bool
	applyParams ApplyParams
	applyErr    error

	approveCalled bool
	approveParams ApproveParams
	approveErr    error
	approveResult ApproveResult

	updateCalled bool
	updateParams UpdateProfileParams
	updateErr    error

	getNodeCalled bool
	node          OwnerNode
	nodeErr       error

	// Read counters pin the no-post-commit-read property of the approve
	// path (fix F5): after store.ApproveOnboarding returns, the service must
	// not read the profile or the node classes again.
	getProfileCalls    int
	activeClassesCalls int

	assignCalled bool
	assignParams AssignNodeParams
	assignErr    error

	ownerNodes    []OwnerNode
	activeClasses []string
	accounts      []OwnerAccount
	revenueMonths []OwnerRevenueMonth

	// Calendar (B3-04) fakes.
	declareCalled   bool
	declareParams   CalendarWriteParams
	declareErr      error
	cancelCalled    bool
	cancelParams    CalendarCancelParams
	cancelErr       error
	calendarWindows []CalendarWindow
	listCalledOwner string
	listCalendarErr error
	admission       AdmissionInput
	admissionErr    error
	drainDue        []CalendarWindow
	lastDrainLead   time.Duration
	markDrainingOK  bool
	markActiveOK    bool
	markCancelledOK bool
	markErr         error
	reportDrainOK   bool
	reportDrainErr  error

	// Reputation (B3-06) fakes.
	reputationOwners []string
	reputationErr    error
	recomputed       []string
	recomputeResult  ReputationState
	recomputeErr     error
	disputes         []DisputeParams
	disputeOK        bool
	disputeErr       error

	// Retirement (B3-07) fakes.
	retireCalled     bool
	retireParams     RetireParams
	retirement       Retirement
	retireErr        error
	dueRetirements   []Retirement
	dueErr           error
	lastDueNow       time.Time
	retiredNodes     []string
	lastRetireNow    time.Time
	retireNodeResult RetiredNodeResult
	retireNodeOK     bool
	retireNodeErr    error

	// Console + admin (B3-09) fakes.
	hasAdminRole      bool
	hasAdminRoleErr   error
	ownerWalletID     string
	ownerWalletErr    error
	regionCurrency    string
	regionCurrencyErr error
	denyCalled        bool
	denyParams        DenyParams
	denyErr           error
	suspendCalled     bool
	suspendParams     SuspendLessorParams
	suspendErr        error
	shortenCalled     bool
	shortenParams     ShortenRetirementParams
	shortenRow        Retirement
	shortenErr        error
	pendingOnboards   []PendingOnboarding
	adminLessors      []AdminLessor
	adminRetirements  []AdminRetirement
}

func (f *fakeLessorStore) GetLessorActorContext(context.Context, string) (ActorContext, error) {
	return f.actor, f.actorErr
}
func (f *fakeLessorStore) ApplyOnboarding(_ context.Context, p ApplyParams) error {
	f.applyCalled = true
	f.applyParams = p
	return f.applyErr
}
func (f *fakeLessorStore) ApproveOnboarding(_ context.Context, p ApproveParams) (ApproveResult, error) {
	f.approveCalled = true
	f.approveParams = p
	if f.approveErr != nil {
		return ApproveResult{}, f.approveErr
	}
	return f.approveResult, nil
}
func (f *fakeLessorStore) GetProfile(context.Context, string) (Profile, error) {
	f.getProfileCalls++
	return f.profile, f.profileErr
}
func (f *fakeLessorStore) HasLessorRole(context.Context, string) (bool, error) {
	return f.hasRole, nil
}
func (f *fakeLessorStore) UpdateProfile(_ context.Context, p UpdateProfileParams) (Profile, error) {
	f.updateCalled = true
	f.updateParams = p
	if f.updateErr != nil {
		return Profile{}, f.updateErr
	}
	return f.profile, nil
}
func (f *fakeLessorStore) GetNode(context.Context, string, time.Time) (OwnerNode, error) {
	f.getNodeCalled = true
	return f.node, f.nodeErr
}
func (f *fakeLessorStore) AssignNode(_ context.Context, p AssignNodeParams) (OwnerNode, error) {
	f.assignCalled = true
	f.assignParams = p
	if f.assignErr != nil {
		return OwnerNode{}, f.assignErr
	}
	if !p.ClassOffered {
		return OwnerNode{}, ErrNodeNotCommunityEligible
	}
	// Emulate the store: the claim UPDATE flips ownership and trust.
	claimed := f.node
	claimed.OwnerID = p.OwnerID
	claimed.Trust = TrustCommunity
	return claimed, nil
}
func (f *fakeLessorStore) ListOwnerNodes(context.Context, string, time.Time) ([]OwnerNode, error) {
	return f.ownerNodes, nil
}
func (f *fakeLessorStore) ListOwnerAccounts(context.Context, string) ([]OwnerAccount, error) {
	return f.accounts, nil
}
func (f *fakeLessorStore) ListOwnerRevenueByMonth(context.Context, string) ([]OwnerRevenueMonth, error) {
	return f.revenueMonths, nil
}
func (f *fakeLessorStore) ListOwnerActiveNodeClasses(context.Context, string, string, time.Time) ([]string, error) {
	f.activeClassesCalls++
	return f.activeClasses, nil
}
func (f *fakeLessorStore) DeclareCalendarWindow(_ context.Context, p CalendarWriteParams) (CalendarWindow, error) {
	f.declareCalled = true
	f.declareParams = p
	if f.declareErr != nil {
		return CalendarWindow{}, f.declareErr
	}
	f.calendarWindows = append(f.calendarWindows, p.Window)
	return p.Window, nil
}
func (f *fakeLessorStore) CancelCalendarWindow(_ context.Context, p CalendarCancelParams) (CalendarWindow, error) {
	f.cancelCalled = true
	f.cancelParams = p
	if f.cancelErr != nil {
		return CalendarWindow{}, f.cancelErr
	}
	for i := range f.calendarWindows {
		if f.calendarWindows[i].ID == p.WindowID {
			f.calendarWindows[i].Status = CalendarStatusCancelled
			f.calendarWindows[i].UpdatedAt = p.Now
			return f.calendarWindows[i], nil
		}
	}
	return CalendarWindow{}, ErrCalendarWindowNotFound
}
func (f *fakeLessorStore) ListCalendarWindows(_ context.Context, ownerID string) ([]CalendarWindow, error) {
	f.listCalledOwner = ownerID
	if f.listCalendarErr != nil {
		return nil, f.listCalendarErr
	}
	return f.calendarWindows, nil
}
func (f *fakeLessorStore) AdmissionContext(_ context.Context, _ string, _ time.Time) (AdmissionInput, error) {
	return f.admission, f.admissionErr
}
func (f *fakeLessorStore) ListDueDrainWindows(_ context.Context, _ time.Time, drainLead time.Duration) ([]CalendarWindow, error) {
	f.lastDrainLead = drainLead
	return f.drainDue, nil
}
func (f *fakeLessorStore) MarkWindowDraining(_ context.Context, _ string, _ time.Time) (bool, error) {
	return f.markDrainingOK, f.markErr
}
func (f *fakeLessorStore) ListSelfUseStarting(context.Context, time.Time) ([]CalendarWindow, error) {
	return nil, nil
}
func (f *fakeLessorStore) MarkSelfUseActive(_ context.Context, _ string, _ time.Time) (bool, error) {
	return f.markActiveOK, f.markErr
}
func (f *fakeLessorStore) ListSelfUseEnding(context.Context, time.Time) ([]CalendarWindow, error) {
	return nil, nil
}
func (f *fakeLessorStore) MarkSelfUseCancelled(_ context.Context, _ string, _ time.Time) (bool, error) {
	return f.markCancelledOK, f.markErr
}
func (f *fakeLessorStore) ReportDrainComplete(_ context.Context, _ string, _ time.Time) (bool, error) {
	return f.reportDrainOK, f.reportDrainErr
}
func (f *fakeLessorStore) ListLessorProfileOwners(context.Context) ([]string, error) {
	return f.reputationOwners, f.reputationErr
}
func (f *fakeLessorStore) RecomputeLessorReputation(_ context.Context, ownerID string, _ time.Time) (ReputationState, error) {
	f.recomputed = append(f.recomputed, ownerID)
	return f.recomputeResult, f.recomputeErr
}
func (f *fakeLessorStore) RecordDispute(_ context.Context, p DisputeParams) (bool, error) {
	f.disputes = append(f.disputes, p)
	return f.disputeOK, f.disputeErr
}
func (f *fakeLessorStore) RequestRetirement(_ context.Context, p RetireParams) (Retirement, error) {
	f.retireCalled = true
	f.retireParams = p
	res := f.retirement
	if res.NodeID == "" {
		// The real store returns the stored row: echo the params when the
		// test has not overridden the result.
		res = Retirement{
			NodeID: p.NodeID, OwnerID: p.OwnerID, RegionID: p.ExpectedRegion,
			AnnouncedAt: p.Now, EffectiveAt: p.EffectiveAt,
			Status: RetirementStatusNotice, CreatedAt: p.Now, UpdatedAt: p.Now,
		}
	}
	return res, f.retireErr
}
func (f *fakeLessorStore) ListDueRetirements(_ context.Context, now time.Time) ([]Retirement, error) {
	f.lastDueNow = now
	return f.dueRetirements, f.dueErr
}
func (f *fakeLessorStore) RetireNode(_ context.Context, nodeID string, now time.Time) (RetiredNodeResult, bool, error) {
	f.retiredNodes = append(f.retiredNodes, nodeID)
	f.lastRetireNow = now
	res := f.retireNodeResult
	res.NodeID = nodeID
	return res, f.retireNodeOK, f.retireNodeErr
}

func (f *fakeLessorStore) HasAdminRole(context.Context, string) (bool, error) {
	return f.hasAdminRole, f.hasAdminRoleErr
}
func (f *fakeLessorStore) GetOwnerWalletByRegion(context.Context, string, string) (string, error) {
	return f.ownerWalletID, f.ownerWalletErr
}
func (f *fakeLessorStore) GetRegionCurrency(context.Context, string) (string, error) {
	return f.regionCurrency, f.regionCurrencyErr
}
func (f *fakeLessorStore) DenyOnboarding(_ context.Context, p DenyParams) error {
	f.denyCalled = true
	f.denyParams = p
	return f.denyErr
}
func (f *fakeLessorStore) SuspendLessor(_ context.Context, p SuspendLessorParams) error {
	f.suspendCalled = true
	f.suspendParams = p
	return f.suspendErr
}
func (f *fakeLessorStore) ShortenRetirement(_ context.Context, p ShortenRetirementParams) (Retirement, error) {
	f.shortenCalled = true
	f.shortenParams = p
	row := f.shortenRow
	row.NodeID = p.NodeID
	row.EffectiveAt = p.NewEffectiveAt
	return row, f.shortenErr
}
func (f *fakeLessorStore) ListPendingOnboardings(context.Context) ([]PendingOnboarding, error) {
	return f.pendingOnboards, nil
}
func (f *fakeLessorStore) ListAdminLessorProfiles(context.Context) ([]AdminLessor, error) {
	return f.adminLessors, nil
}
func (f *fakeLessorStore) ListAdminRetirements(context.Context) ([]AdminRetirement, error) {
	return f.adminRetirements, nil
}

// fakeLessorCatalog is an in-memory lessor.Catalog for unit tests.
type fakeLessorCatalog struct {
	// recipes by region (already the "runnable on at least one class" union —
	// the real catalog does the filtering; the service passes classes through).
	recipes     map[string][]RecipeRef
	lastRegion  string
	lastClasses []string

	rates map[string]struct {
		amount money.Amount
		from   time.Time
		err    error
	}
	touRef   string
	touOK    bool
	touCalls int
	offers   map[string]bool
}

func classKey(region, class string) string { return region + "\x00" + class }

func (c *fakeLessorCatalog) RunnableRecipes(regionID string, nodeClasses []string) ([]RecipeRef, error) {
	c.lastRegion = regionID
	c.lastClasses = nodeClasses
	r := c.recipes[regionID]
	if r == nil {
		return []RecipeRef{}, nil
	}
	return r, nil
}
func (c *fakeLessorCatalog) ListRate(regionID, nodeClass string) (money.Amount, time.Time, error) {
	r, ok := c.rates[classKey(regionID, nodeClass)]
	if !ok {
		return money.Amount{}, time.Time{}, errors.New("no list rate for class")
	}
	if r.err != nil {
		return money.Amount{}, time.Time{}, r.err
	}
	return r.amount, r.from, nil
}
func (c *fakeLessorCatalog) TOUScheduleRef(regionID string, at time.Time) (string, bool) {
	c.touCalls++
	return c.touRef, c.touOK
}
func (c *fakeLessorCatalog) OffersClass(regionID, nodeClass string) bool {
	return c.offers[classKey(regionID, nodeClass)]
}

func newTestService(t *testing.T, store *fakeLessorStore, cat *fakeLessorCatalog) *Service {
	t.Helper()
	svc, err := NewService(store, Config{
		Now:        func() time.Time { return testNow },
		AppBaseURL: "https://app.example.com",
		Catalog:    cat,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func TestNewServiceValidation(t *testing.T) {
	if _, err := NewService(nil, Config{Catalog: &fakeLessorCatalog{}}); err == nil {
		t.Fatal("NewService(nil store) must fail")
	}
	if _, err := NewService(&fakeLessorStore{}, Config{}); err == nil {
		t.Fatal("NewService(nil catalog) must fail")
	}
}

func TestValidateProfileFields(t *testing.T) {
	for _, tc := range []struct {
		name            string
		displayName     string
		hardwareSummary string
		wantName        string
		wantSummary     string
		wantErr         bool
	}{
		{name: "trims whitespace", displayName: "  GPU farm  ", hardwareSummary: "  4x RTX  ", wantName: "GPU farm", wantSummary: "4x RTX"},
		{name: "empty name rejected", displayName: "   ", wantErr: true},
		{name: "name over limit rejected", displayName: strings.Repeat("a", MaxDisplayNameLength+1), wantErr: true},
		{name: "name at limit ok", displayName: strings.Repeat("a", MaxDisplayNameLength), wantName: strings.Repeat("a", MaxDisplayNameLength)},
		{name: "summary over limit rejected", displayName: "ok", hardwareSummary: strings.Repeat("b", MaxHardwareSummaryLen+1), wantErr: true},
		{name: "summary at limit ok", displayName: "ok", hardwareSummary: strings.Repeat("b", MaxHardwareSummaryLen), wantName: "ok", wantSummary: strings.Repeat("b", MaxHardwareSummaryLen)},
		{name: "empty summary ok", displayName: "ok", wantName: "ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name, summary, err := ValidateProfileFields(tc.displayName, tc.hardwareSummary)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidProfile) {
					t.Fatalf("err = %v, want ErrInvalidProfile", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if name != tc.wantName || summary != tc.wantSummary {
				t.Fatalf("got (%q, %q), want (%q, %q)", name, summary, tc.wantName, tc.wantSummary)
			}
		})
	}
}

func TestReputationTier(t *testing.T) {
	for _, tc := range []struct {
		score *float64
		want  *string
	}{
		{score: nil, want: nil},
		{score: f64p(100), want: strp("A")},
		{score: f64p(90), want: strp("A")},
		{score: f64p(89.9), want: strp("B")},
		{score: f64p(70), want: strp("B")},
		{score: f64p(69.9), want: strp("C")},
		{score: f64p(50), want: strp("C")},
		{score: f64p(49.9), want: strp("D")},
		{score: f64p(30), want: strp("D")},
		{score: f64p(29.9), want: strp("E")},
		{score: f64p(0), want: strp("E")},
	} {
		got := ReputationTier(tc.score)
		if tc.want == nil {
			if got != nil {
				t.Fatalf("ReputationTier(%v) = %v, want nil", *tc.score, *got)
			}
			continue
		}
		if got == nil || *got != *tc.want {
			t.Fatalf("ReputationTier(%v) = %v, want %v", *tc.score, got, *tc.want)
		}
	}
}

func f64p(v float64) *float64 { return &v }
func strp(v string) *string   { return &v }

func TestBuildOnboardingSubject(t *testing.T) {
	raw, hash, err := BuildOnboardingSubject("lo_1", "ag_1", "u_1", "cn-gd")
	if err != nil {
		t.Fatalf("BuildOnboardingSubject: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("subject is not JSON: %v", err)
	}
	wantKeys := []string{"action", "agent_id", "application_id", "region", "user_id", "verification_path"}
	if len(m) != len(wantKeys) {
		t.Fatalf("subject has %d fields, want exactly %d: %v", len(m), len(wantKeys), m)
	}
	for _, k := range wantKeys {
		if _, ok := m[k]; !ok {
			t.Fatalf("subject missing field %q: %v", k, m)
		}
	}
	if m["action"] != "lessor_onboarding" || m["application_id"] != "lo_1" ||
		m["agent_id"] != "ag_1" || m["user_id"] != "u_1" || m["region"] != "cn-gd" ||
		m["verification_path"] != "/confirm/lo_1" {
		t.Fatalf("subject values wrong: %v", m)
	}
	// Hard rule 8: the agent-supplied profile text is NOT part of the subject
	// (the struct has no such fields — pin the exact key set above).
	// JCS: keys appear in lexicographic order.
	var last int
	for _, k := range wantKeys {
		idx := bytes.Index(raw, []byte(`"`+k+`"`))
		if idx < 0 || idx < last {
			t.Fatalf("JCS key order violated for %q in %s", k, raw)
		}
		last = idx
	}
	if want := sha256.Sum256(raw); want != hash {
		t.Fatalf("hash mismatch: %x, want %x", hash, want)
	}
}

func TestApply(t *testing.T) {
	actor := ActorContext{AgentID: "ag_1", WalletID: "w_1", UserID: "u_1", RegionID: "cn-gd", Currency: "CNY", AgentStatus: "active"}
	dbDown := errors.New("db down")

	t.Run("success", func(t *testing.T) {
		store := &fakeLessorStore{actor: actor, profileErr: ErrProfileNotFound}
		cat := &fakeLessorCatalog{}
		svc := newTestService(t, store, cat)

		res, err := svc.Apply(context.Background(), "ag_1", "  GPU farm  ", " 4x RTX ")
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if !store.applyCalled {
			t.Fatal("store.ApplyOnboarding not called")
		}
		if res.ApplicationID != store.applyParams.ApplicationID || !strings.HasPrefix(res.ApplicationID, "lo_") {
			t.Fatalf("application id = %q, want lo_ prefix consistency", res.ApplicationID)
		}
		if res.ConfirmationID != res.ApplicationID {
			t.Fatalf("confirmation id %q must equal application id %q", res.ConfirmationID, res.ApplicationID)
		}
		p := store.applyParams
		if p.AgentID != "ag_1" || p.WalletID != "w_1" || p.UserID != "u_1" || p.RegionID != "cn-gd" {
			t.Fatalf("actor context in params wrong: %+v", p)
		}
		if p.DisplayName != "GPU farm" || p.HardwareSummary != "4x RTX" {
			t.Fatalf("fields not trimmed: name=%q summary=%q", p.DisplayName, p.HardwareSummary)
		}
		if !p.Deadline.Equal(p.CreatedAt.Add(DefaultOnboardingTTL)) {
			t.Fatalf("deadline %v = created %v + TTL %v", p.Deadline, p.CreatedAt, DefaultOnboardingTTL)
		}
		wantSubject, wantHash, err := BuildOnboardingSubject(p.ApplicationID, "ag_1", "u_1", "cn-gd")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(p.Subject, wantSubject) || p.SubjectHash != wantHash {
			t.Fatalf("subject/hash mismatch: got %s %x, want %s %x", p.Subject, p.SubjectHash, wantSubject, wantHash)
		}
		if res.VerificationURI != "https://app.example.com/confirm/"+p.ApplicationID {
			t.Fatalf("verification uri = %q", res.VerificationURI)
		}
		if res.ExpiresAt != p.Deadline {
			t.Fatalf("result expires_at %v != deadline %v", res.ExpiresAt, p.Deadline)
		}
	})

	for _, tc := range []struct {
		name      string
		store     *fakeLessorStore
		display   string
		summary   string
		wantErr   error
		wantApply bool // true when the failure happens inside the store call
	}{
		{
			name:    "agent context missing",
			store:   &fakeLessorStore{actorErr: ErrAgentNotFound},
			wantErr: ErrAgentNotFound,
		},
		{
			name:    "agent not active",
			store:   &fakeLessorStore{actor: ActorContext{AgentID: "ag_1", AgentStatus: "frozen"}, profileErr: ErrProfileNotFound},
			wantErr: ErrAgentNotActive,
		},
		{
			name:    "empty display name",
			store:   &fakeLessorStore{actor: actor, profileErr: ErrProfileNotFound},
			display: "   ",
			wantErr: ErrInvalidProfile,
		},
		{
			name:    "display name too long",
			store:   &fakeLessorStore{actor: actor, profileErr: ErrProfileNotFound},
			display: strings.Repeat("a", MaxDisplayNameLength+1),
			wantErr: ErrInvalidProfile,
		},
		{
			name:    "hardware summary too long",
			store:   &fakeLessorStore{actor: actor, profileErr: ErrProfileNotFound},
			summary: strings.Repeat("b", MaxHardwareSummaryLen+1),
			wantErr: ErrInvalidProfile,
		},
		{
			name:    "already a lessor",
			store:   &fakeLessorStore{actor: actor, profile: Profile{UserID: "u_1", Status: ProfilePending}},
			display: "GPU farm",
			wantErr: ErrAlreadyLessor,
		},
		{
			name:      "store apply error passes through",
			store:     &fakeLessorStore{actor: actor, profileErr: ErrProfileNotFound, applyErr: dbDown},
			display:   "GPU farm",
			wantErr:   dbDown,
			wantApply: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := newTestService(t, tc.store, &fakeLessorCatalog{})
			_, err := svc.Apply(context.Background(), "ag_1", tc.display, tc.summary)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Apply err = %v, want %v", err, tc.wantErr)
			}
			if tc.store.applyCalled != tc.wantApply {
				t.Fatalf("store.ApplyOnboarding called = %v, want %v", tc.store.applyCalled, tc.wantApply)
			}
		})
	}
}

func TestApproveOnboarding(t *testing.T) {
	t.Run("missing human token rejected before store (hard rule 3)", func(t *testing.T) {
		store := &fakeLessorStore{}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		_, err := svc.ApproveOnboarding(context.Background(), "lo_1", "ag_1", "")
		if !errors.Is(err, ErrHumanApprovalRequired) {
			t.Fatalf("err = %v, want ErrHumanApprovalRequired", err)
		}
		if _, err := svc.ApproveOnboarding(context.Background(), "lo_1", "ag_1", "   "); !errors.Is(err, ErrHumanApprovalRequired) {
			t.Fatalf("blank token err = %v, want ErrHumanApprovalRequired", err)
		}
		if store.approveCalled {
			t.Fatal("store.ApproveOnboarding called without a human token")
		}
	})

	t.Run("empty ids rejected before store", func(t *testing.T) {
		store := &fakeLessorStore{}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.ApproveOnboarding(context.Background(), "", "ag_1", "qht_1"); !errors.Is(err, ErrOnboardingNotFound) {
			t.Fatalf("empty application id err = %v, want ErrOnboardingNotFound", err)
		}
		if _, err := svc.ApproveOnboarding(context.Background(), "lo_1", "", "qht_1"); !errors.Is(err, ErrOnboardingNotFound) {
			t.Fatalf("empty agent id err = %v, want ErrOnboardingNotFound", err)
		}
		if store.approveCalled {
			t.Fatal("store.ApproveOnboarding called with empty ids")
		}
	})

	t.Run("token hashed, not stored in params", func(t *testing.T) {
		store := &fakeLessorStore{}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.ApproveOnboarding(context.Background(), "lo_1", "ag_1", "qht_secret"); err != nil {
			t.Fatalf("ApproveOnboarding: %v", err)
		}
		if !store.approveCalled {
			t.Fatal("store.ApproveOnboarding not called")
		}
		p := store.approveParams
		if p.ConfirmationID != "lo_1" || p.AgentID != "ag_1" {
			t.Fatalf("params = %+v", p)
		}
		want := sha256.Sum256([]byte("qht_secret"))
		if !bytes.Equal(p.TokenHash, want[:]) {
			t.Fatalf("token hash = %x, want sha256 %x", p.TokenHash, want)
		}
		if !p.Now.Equal(testNow) {
			t.Fatalf("now = %v, want %v", p.Now, testNow)
		}
		if strings.Contains(string(p.TokenHash), "qht_secret") {
			t.Fatal("plaintext token leaked into store params")
		}
	})

	t.Run("committed result carries the derived public view, no post-commit read (F5)", func(t *testing.T) {
		store := &fakeLessorStore{
			approveResult: ApproveResult{
				Profile: Profile{
					UserID: "u_1", DisplayName: "New farm", RegionID: "cn-gd",
					Status: ProfileActive, HardwareSummary: "2x GPU",
					CreatedAt: testNow.Add(-time.Hour), UpdatedAt: testNow,
				},
				ActiveNodeClasses: []string{"dgx-spark-128g"},
			},
		}
		cat := &fakeLessorCatalog{
			recipes: map[string][]RecipeRef{
				"cn-gd": {{RecipeID: "r_f5", Model: "m1", Quant: "q", Engine: "vllm"}},
			},
			rates: map[string]struct {
				amount money.Amount
				from   time.Time
				err    error
			}{
				classKey("cn-gd", "dgx-spark-128g"): {amount: money.MustParse("69.00", "CNY"), from: testNow},
			},
			touRef: "tou_f5",
			touOK:  true,
		}
		svc := newTestService(t, store, cat)
		pub, err := svc.ApproveOnboarding(context.Background(), "lo_f5", "ag_1", "qht_f5")
		if err != nil {
			t.Fatalf("ApproveOnboarding: %v", err)
		}
		// The public view is derived from the committed tx result alone.
		if pub.LessorID != "u_1" || pub.UserID != "u_1" || pub.Status != ProfileActive ||
			pub.DisplayName != "New farm" || pub.HardwareSummary != "2x GPU" {
			t.Fatalf("profile = %+v", pub)
		}
		if len(pub.Recipes) != 1 || pub.Recipes[0].RecipeID != "r_f5" {
			t.Fatalf("recipes = %+v, want the catalog recipe derived from the tx classes", pub.Recipes)
		}
		if len(pub.Price) != 1 || pub.Price[0].NodeClass != "dgx-spark-128g" ||
			pub.Price[0].RatePerDay.ValueString() != "69.00" || pub.Price[0].RatePerDay.Currency() != "CNY" {
			t.Fatalf("price = %+v, want one 69.00 CNY entry", pub.Price)
		}
		if pub.TOUScheduleRef != "tou_f5" {
			t.Fatalf("tou ref = %q, want tou_f5", pub.TOUScheduleRef)
		}
		// The approval result supplied everything: the service performed no
		// post-commit read (fix F5).
		if store.getProfileCalls != 0 || store.activeClassesCalls != 0 {
			t.Fatalf("post-commit reads after approval: GetProfile=%d ListOwnerActiveNodeClasses=%d, want 0/0",
				store.getProfileCalls, store.activeClassesCalls)
		}
	})
}

func TestPublicProfileDerivation(t *testing.T) {
	baseProfile := Profile{
		UserID: "u_1", DisplayName: "GPU farm", RegionID: "cn-gd",
		Status: ProfileActive, HardwareSummary: "4x RTX",
		CreatedAt: testNow, UpdatedAt: testNow,
	}
	cat := &fakeLessorCatalog{
		recipes: map[string][]RecipeRef{
			"cn-gd": {
				{RecipeID: "r_1", Model: "m1", Quant: "q", Engine: "vllm", MemRequiredGB: 64},
				{RecipeID: "r_2", Model: "m2", Quant: "q", Engine: "vllm", MemRequiredGB: 32},
			},
		},
		rates: map[string]struct {
			amount money.Amount
			from   time.Time
			err    error
		}{
			classKey("cn-gd", "dgx-spark-128g"): {amount: money.MustParse("12.50", "CNY"), from: testNow.AddDate(0, -1, 0)},
			// "rtx-4090-48g" deliberately missing: catalog gap.
		},
		touRef: "tou_cn_gd_v1",
		touOK:  true,
		offers: map[string]bool{classKey("cn-gd", "dgx-spark-128g"): true},
	}

	t.Run("owner with active nodes gets derived fields", func(t *testing.T) {
		store := &fakeLessorStore{
			profile:       baseProfile,
			activeClasses: []string{"dgx-spark-128g"},
		}
		svc := newTestService(t, store, cat)
		profile, err := svc.GetPublicProfile(context.Background(), "u_1")
		if err != nil {
			t.Fatalf("GetPublicProfile: %v", err)
		}
		if len(profile.Recipes) != 2 || profile.Recipes[0].RecipeID != "r_1" {
			t.Fatalf("recipes = %+v, want 2 entries", profile.Recipes)
		}
		if len(profile.Price) != 1 || profile.Price[0].NodeClass != "dgx-spark-128g" ||
			profile.Price[0].RatePerDay.ValueString() != "12.50" {
			t.Fatalf("price = %+v, want one 12.50 CNY entry", profile.Price)
		}
		if profile.TOUScheduleRef != "tou_cn_gd_v1" {
			t.Fatalf("tou ref = %q", profile.TOUScheduleRef)
		}
		if profile.ReputationScore != nil || profile.ReputationTier != nil {
			t.Fatalf("score unset: score=%v tier=%v, want nil/nil", *profile.ReputationScore, *profile.ReputationTier)
		}
	})

	t.Run("catalog rate gap skips the class but keeps the rest", func(t *testing.T) {
		store := &fakeLessorStore{
			profile:       baseProfile,
			activeClasses: []string{"dgx-spark-128g", "rtx-4090-48g"},
		}
		svc := newTestService(t, store, cat)
		profile, err := svc.GetPublicProfile(context.Background(), "u_1")
		if err != nil {
			t.Fatalf("GetPublicProfile: %v", err)
		}
		if len(profile.Price) != 1 || profile.Price[0].NodeClass != "dgx-spark-128g" {
			t.Fatalf("price = %+v, want only the class with a rate", profile.Price)
		}
	})

	t.Run("no rate anywhere gives nil price", func(t *testing.T) {
		gapCat := &fakeLessorCatalog{
			recipes: map[string][]RecipeRef{"cn-gd": {{RecipeID: "r_1", Engine: "vllm"}}},
			rates: map[string]struct {
				amount money.Amount
				from   time.Time
				err    error
			}{},
		}
		store := &fakeLessorStore{profile: baseProfile, activeClasses: []string{"dgx-spark-128g"}}
		svc := newTestService(t, store, gapCat)
		profile, err := svc.GetPublicProfile(context.Background(), "u_1")
		if err != nil {
			t.Fatalf("GetPublicProfile: %v", err)
		}
		if profile.Price != nil {
			t.Fatalf("price = %+v, want nil", profile.Price)
		}
		if len(profile.Recipes) != 1 {
			t.Fatalf("recipes = %+v, want the catalog recipes", profile.Recipes)
		}
	})

	t.Run("owner without active nodes: empty recipes, nil price, no TOU lookup", func(t *testing.T) {
		quietCat := &fakeLessorCatalog{} // no TOU, no recipes, no rates
		store := &fakeLessorStore{profile: baseProfile}
		svc := newTestService(t, store, quietCat)
		profile, err := svc.GetPublicProfile(context.Background(), "u_1")
		if err != nil {
			t.Fatalf("GetPublicProfile: %v", err)
		}
		if profile.Recipes == nil || len(profile.Recipes) != 0 {
			t.Fatalf("recipes = %v, want empty non-nil slice", profile.Recipes)
		}
		if profile.Price != nil {
			t.Fatalf("price = %+v, want nil", profile.Price)
		}
		if profile.TOUScheduleRef != "" {
			t.Fatalf("tou ref = %q, want empty", profile.TOUScheduleRef)
		}
		if quietCat.touCalls != 0 {
			t.Fatalf("TOUScheduleRef called %d times for a nodeless owner", quietCat.touCalls)
		}
	})

	t.Run("region with no active TOU schedule omits the ref", func(t *testing.T) {
		noTou := &fakeLessorCatalog{
			rates: map[string]struct {
				amount money.Amount
				from   time.Time
				err    error
			}{classKey("cn-gd", "dgx-spark-128g"): {amount: money.MustParse("1.00", "CNY"), from: testNow}},
			touOK:  false,
			offers: map[string]bool{},
		}
		store := &fakeLessorStore{profile: baseProfile, activeClasses: []string{"dgx-spark-128g"}}
		svc := newTestService(t, store, noTou)
		profile, err := svc.GetPublicProfile(context.Background(), "u_1")
		if err != nil {
			t.Fatalf("GetPublicProfile: %v", err)
		}
		if profile.TOUScheduleRef != "" {
			t.Fatalf("tou ref = %q, want empty", profile.TOUScheduleRef)
		}
	})

	t.Run("tier derived from score", func(t *testing.T) {
		withScore := baseProfile
		withScore.ReputationScore = f64p(95)
		store := &fakeLessorStore{profile: withScore}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		profile, err := svc.GetPublicProfile(context.Background(), "u_1")
		if err != nil {
			t.Fatalf("GetPublicProfile: %v", err)
		}
		if profile.ReputationTier == nil || *profile.ReputationTier != "A" {
			t.Fatalf("tier = %v, want A", profile.ReputationTier)
		}
	})

	t.Run("unknown lessor id: no-oracle 404", func(t *testing.T) {
		store := &fakeLessorStore{profileErr: ErrProfileNotFound}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.GetPublicProfile(context.Background(), "u_unknown"); !errors.Is(err, ErrProfileNotFound) {
			t.Fatalf("err = %v, want ErrProfileNotFound", err)
		}
		if _, err := svc.GetPublicProfile(context.Background(), ""); !errors.Is(err, ErrProfileNotFound) {
			t.Fatalf("empty id err = %v, want ErrProfileNotFound", err)
		}
	})
}

func TestGetMyProfile(t *testing.T) {
	t.Run("non-lessor agent gets no-oracle 404", func(t *testing.T) {
		actor := ActorContext{AgentID: "ag_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"}
		store := &fakeLessorStore{actor: actor, profileErr: ErrProfileNotFound}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.GetMyProfile(context.Background(), "ag_1"); !errors.Is(err, ErrProfileNotFound) {
			t.Fatalf("err = %v, want ErrProfileNotFound", err)
		}
	})
	t.Run("actor errors pass through", func(t *testing.T) {
		store := &fakeLessorStore{actorErr: ErrAgentNotActive}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.GetMyProfile(context.Background(), "ag_1"); !errors.Is(err, ErrAgentNotActive) {
			t.Fatalf("err = %v, want ErrAgentNotActive", err)
		}
	})
	t.Run("returns the derived public view", func(t *testing.T) {
		actor := ActorContext{AgentID: "ag_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"}
		store := &fakeLessorStore{actor: actor, profile: Profile{UserID: "u_1", DisplayName: "Me", RegionID: "cn-gd", Status: ProfileActive}}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		profile, err := svc.GetMyProfile(context.Background(), "ag_1")
		if err != nil {
			t.Fatalf("GetMyProfile: %v", err)
		}
		if profile.LessorID != "u_1" || profile.UserID != "u_1" || profile.DisplayName != "Me" {
			t.Fatalf("profile = %+v", profile)
		}
	})
}

func TestUpdateProfile(t *testing.T) {
	actor := ActorContext{AgentID: "ag_1", WalletID: "w_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"}

	t.Run("validation failure before store", func(t *testing.T) {
		store := &fakeLessorStore{actor: actor, profile: Profile{UserID: "u_1", Status: ProfileActive}}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.UpdateProfile(context.Background(), "ag_1", "", "x"); !errors.Is(err, ErrInvalidProfile) {
			t.Fatalf("err = %v, want ErrInvalidProfile", err)
		}
		if store.updateCalled {
			t.Fatal("store.UpdateProfile called on invalid fields")
		}
	})

	t.Run("success passes trimmed fields and returns derived view", func(t *testing.T) {
		store := &fakeLessorStore{
			actor:   actor,
			profile: Profile{UserID: "u_1", DisplayName: "new name", HardwareSummary: "hw", RegionID: "cn-gd", Status: ProfileActive},
		}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		profile, err := svc.UpdateProfile(context.Background(), "ag_1", "  new name  ", "  hw  ")
		if err != nil {
			t.Fatalf("UpdateProfile: %v", err)
		}
		p := store.updateParams
		if p.UserID != "u_1" || p.WalletID != "w_1" || p.AgentID != "ag_1" {
			t.Fatalf("actor scoping in params wrong: %+v", p)
		}
		if p.DisplayName != "new name" || p.HardwareSummary != "hw" {
			t.Fatalf("fields not trimmed: %+v", p)
		}
		if profile.DisplayName != "new name" {
			t.Fatalf("returned profile = %+v", profile)
		}
	})

	t.Run("store errors pass through (non-updatable state)", func(t *testing.T) {
		store := &fakeLessorStore{actor: actor, updateErr: ErrProfileNotFound}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.UpdateProfile(context.Background(), "ag_1", "n", "s"); !errors.Is(err, ErrProfileNotFound) {
			t.Fatalf("err = %v, want ErrProfileNotFound", err)
		}
	})
}

func TestListNodesForOwner(t *testing.T) {
	actor := ActorContext{AgentID: "ag_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"}

	t.Run("non-lessor gets no-oracle 404", func(t *testing.T) {
		store := &fakeLessorStore{actor: actor, profileErr: ErrProfileNotFound}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.ListNodesForOwner(context.Background(), "ag_1"); !errors.Is(err, ErrProfileNotFound) {
			t.Fatalf("err = %v, want ErrProfileNotFound", err)
		}
	})

	t.Run("owner-scoped list", func(t *testing.T) {
		store := &fakeLessorStore{
			actor:      actor,
			profile:    Profile{UserID: "u_1", Status: ProfileActive},
			ownerNodes: []OwnerNode{{ID: "nd_1", OwnerID: "u_1", RegionID: "cn-gd", Trust: TrustCommunity, Status: "active"}},
		}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		nodes, err := svc.ListNodesForOwner(context.Background(), "ag_1")
		if err != nil {
			t.Fatalf("ListNodesForOwner: %v", err)
		}
		if len(nodes) != 1 || nodes[0].ID != "nd_1" {
			t.Fatalf("nodes = %+v", nodes)
		}
	})
}

func TestAssignNode(t *testing.T) {
	activeLessor := func() *fakeLessorStore {
		return &fakeLessorStore{
			actor:   ActorContext{AgentID: "ag_1", WalletID: "w_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"},
			profile: Profile{UserID: "u_1", RegionID: "cn-gd", Status: ProfileActive},
			hasRole: true,
		}
	}
	claimableNode := OwnerNode{ID: "nd_9", OwnerID: "", RegionID: "cn-gd", NodeClass: "dgx-spark-128g", LocationClass: "same_city", Trust: TrustPlatform, Status: "available"}

	for _, tc := range []struct {
		name    string
		store   *fakeLessorStore
		nodeID  string
		wantErr error
	}{
		{
			name: "non-lessor gets no-oracle 404",
			store: &fakeLessorStore{
				actor:      ActorContext{AgentID: "ag_1", UserID: "u_9", AgentStatus: "active"},
				profileErr: ErrProfileNotFound,
			},
			nodeID:  "nd_9",
			wantErr: ErrNodeNotFound,
		},
		{
			name: "pending profile gets no-oracle 404",
			store: func() *fakeLessorStore {
				s := activeLessor()
				s.profile.Status = ProfilePending
				return s
			}(),
			nodeID:  "nd_9",
			wantErr: ErrNodeNotFound,
		},
		{
			name: "profile without lessor role gets no-oracle 404",
			store: func() *fakeLessorStore {
				s := activeLessor()
				s.hasRole = false
				return s
			}(),
			nodeID:  "nd_9",
			wantErr: ErrNodeNotFound,
		},
		{
			name: "inactive agent rejected",
			store: func() *fakeLessorStore {
				s := activeLessor()
				s.actor.AgentStatus = "frozen"
				return s
			}(),
			nodeID:  "nd_9",
			wantErr: ErrAgentNotActive,
		},
		{
			name:    "empty node id",
			store:   activeLessor(),
			nodeID:  "  ",
			wantErr: ErrNodeNotFound,
		},
		{
			name: "unknown node",
			store: func() *fakeLessorStore {
				s := activeLessor()
				s.nodeErr = ErrNodeNotFound
				return s
			}(),
			nodeID:  "nd_missing",
			wantErr: ErrNodeNotFound,
		},
		{
			name: "cross-owner claim is the same 404 (no steal, no oracle)",
			store: func() *fakeLessorStore {
				s := activeLessor()
				n := claimableNode
				n.OwnerID = "u_other"
				s.node = n
				return s
			}(),
			nodeID:  "nd_9",
			wantErr: ErrNodeNotFound,
		},
		{
			name: "disabled node",
			store: func() *fakeLessorStore {
				s := activeLessor()
				n := claimableNode
				n.Status = "disabled"
				s.node = n
				return s
			}(),
			nodeID:  "nd_9",
			wantErr: ErrNodeNotFound,
		},
		{
			// F4: a node under an active lease is 'assigned' in the node
			// state machine and must never have its trust flipped by a claim.
			name: "node under an active lease (assigned) is not claimable (F4)",
			store: func() *fakeLessorStore {
				s := activeLessor()
				n := claimableNode
				n.Status = "assigned"
				s.node = n
				return s
			}(),
			nodeID:  "nd_9",
			wantErr: ErrNodeNotFound,
		},
		{
			// F4: an active (leased or pool-deployed) node is not claimable.
			name: "node with an active deployment (active) is not claimable (F4)",
			store: func() *fakeLessorStore {
				s := activeLessor()
				n := claimableNode
				n.Status = "active"
				s.node = n
				return s
			}(),
			nodeID:  "nd_9",
			wantErr: ErrNodeNotFound,
		},
		{
			// F4: an offline node (heartbeat lost, possibly still holding an
			// assignment) is not claimable either.
			name: "offline node is not claimable (F4)",
			store: func() *fakeLessorStore {
				s := activeLessor()
				n := claimableNode
				n.Status = "offline"
				s.node = n
				return s
			}(),
			nodeID:  "nd_9",
			wantErr: ErrNodeNotFound,
		},
		{
			name: "retiring node (B3-07 predicate)",
			store: func() *fakeLessorStore {
				s := activeLessor()
				n := claimableNode
				n.Retiring = true
				s.node = n
				return s
			}(),
			nodeID:  "nd_9",
			wantErr: ErrNodeNotFound,
		},
		{
			name: "region mismatch",
			store: func() *fakeLessorStore {
				s := activeLessor()
				n := claimableNode
				n.RegionID = "us-east"
				s.node = n
				return s
			}(),
			nodeID:  "nd_9",
			wantErr: ErrNodeNotFound,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cat := &fakeLessorCatalog{offers: map[string]bool{classKey("cn-gd", "dgx-spark-128g"): true}}
			svc := newTestService(t, tc.store, cat)
			_, err := svc.AssignNode(context.Background(), "ag_1", tc.nodeID, "qnc_code")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("AssignNode err = %v, want %v", err, tc.wantErr)
			}
			if tc.store.assignCalled {
				t.Fatal("store.AssignNode called on a rejected claim")
			}
		})
	}

	t.Run("missing claim code is the same 404 without a node read", func(t *testing.T) {
		for _, code := range []string{"", "  "} {
			store := activeLessor()
			store.node = claimableNode
			svc := newTestService(t, store, &fakeLessorCatalog{})
			if _, err := svc.AssignNode(context.Background(), "ag_1", "nd_9", code); !errors.Is(err, ErrNodeNotFound) {
				t.Fatalf("AssignNode(code=%q) err = %v, want ErrNodeNotFound", code, err)
			}
			if store.getNodeCalled || store.assignCalled {
				t.Fatalf("AssignNode(code=%q) reached the store", code)
			}
		}
	})

	// The store decides this one, after it checked the claim code: a caller
	// without a valid code must not learn that the node exists.
	t.Run("class not offered in region is a typed 409 from the store", func(t *testing.T) {
		store := activeLessor()
		store.node = claimableNode
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.AssignNode(context.Background(), "ag_1", "nd_9", "qnc_code"); !errors.Is(err, ErrNodeNotCommunityEligible) {
			t.Fatalf("AssignNode err = %v, want ErrNodeNotCommunityEligible", err)
		}
		if !store.assignCalled || store.assignParams.ClassOffered {
			t.Fatalf("store called = %v, params = %+v, want ClassOffered false", store.assignCalled, store.assignParams)
		}
	})

	t.Run("successful claim", func(t *testing.T) {
		store := activeLessor()
		store.node = claimableNode // pre-read: unowned, available, same region
		cat := &fakeLessorCatalog{offers: map[string]bool{classKey("cn-gd", "dgx-spark-128g"): true}}
		svc := newTestService(t, store, cat)
		node, err := svc.AssignNode(context.Background(), "ag_1", "nd_9", " qnc_code\n")
		if err != nil {
			t.Fatalf("AssignNode: %v", err)
		}
		if !store.assignCalled {
			t.Fatal("store.AssignNode not called")
		}
		p := store.assignParams
		if p.NodeID != "nd_9" || p.OwnerID != "u_1" || p.WalletID != "w_1" || p.AgentID != "ag_1" || p.ExpectedRegion != "cn-gd" {
			t.Fatalf("assign params = %+v", p)
		}
		if !bytes.Equal(p.ClaimCodeHash, HashClaimCode("qnc_code")) || !p.ClassOffered {
			t.Fatalf("assign params = %+v, want the hash of the trimmed code", p)
		}
		if node.OwnerID != "u_1" || node.Trust != TrustCommunity {
			t.Fatalf("claimed node = %+v", node)
		}
	})
}

func TestGetOwnerRevenue(t *testing.T) {
	actor := ActorContext{AgentID: "ag_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"}

	t.Run("non-lessor gets no-oracle 404", func(t *testing.T) {
		store := &fakeLessorStore{actor: actor, profileErr: ErrProfileNotFound}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.GetOwnerRevenue(context.Background(), "ag_1"); !errors.Is(err, ErrProfileNotFound) {
			t.Fatalf("err = %v, want ErrProfileNotFound", err)
		}
	})

	t.Run("owner-scoped read", func(t *testing.T) {
		store := &fakeLessorStore{
			actor:   actor,
			profile: Profile{UserID: "u_1", Status: ProfileActive},
			accounts: []OwnerAccount{
				{OwnerID: "u_1", RegionID: "cn-gd", Currency: "CNY", Balance: "-5.123456"},
			},
			revenueMonths: []OwnerRevenueMonth{
				{RegionID: "cn-gd", Currency: "CNY", Month: "2026-11", Accrued: "10.00", Reversed: "1.50"},
			},
		}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		rev, err := svc.GetOwnerRevenue(context.Background(), "ag_1")
		if err != nil {
			t.Fatalf("GetOwnerRevenue: %v", err)
		}
		if rev.LessorID != "u_1" {
			t.Fatalf("lessor id = %q", rev.LessorID)
		}
		if len(rev.Accounts) != 1 || rev.Accounts[0].Balance != "-5.123456" {
			t.Fatalf("accounts = %+v (balance must stay an exact decimal string)", rev.Accounts)
		}
		if len(rev.Months) != 1 || rev.Months[0].Accrued != "10.00" || rev.Months[0].Reversed != "1.50" {
			t.Fatalf("months = %+v", rev.Months)
		}
	})
}

// TestProfileDerivationDeterministic pins the deterministic ordering
// guarantees (sorted classes for price; catalog order for recipes) that the
// SI-35 "no instructions / stable output" pins rely on.
func TestProfileDerivationDeterministic(t *testing.T) {
	rate := money.MustParse("1.00", "CNY")
	cat := &fakeLessorCatalog{
		recipes: map[string][]RecipeRef{"cn-gd": {{RecipeID: "r_b"}, {RecipeID: "r_a"}}},
		rates: map[string]struct {
			amount money.Amount
			from   time.Time
			err    error
		}{
			classKey("cn-gd", "z-class"): {amount: rate, from: testNow},
			classKey("cn-gd", "a-class"): {amount: rate, from: testNow},
		},
	}
	store := &fakeLessorStore{
		profile:       Profile{UserID: "u_1", RegionID: "cn-gd", Status: ProfileActive},
		activeClasses: []string{"z-class", "a-class"},
	}
	svc := newTestService(t, store, cat)
	profile, err := svc.GetPublicProfile(context.Background(), "u_1")
	if err != nil {
		t.Fatalf("GetPublicProfile: %v", err)
	}
	if len(profile.Price) != 2 || profile.Price[0].NodeClass != "a-class" || profile.Price[1].NodeClass != "z-class" {
		t.Fatalf("price order not deterministic: %+v", profile.Price)
	}
	if got := []string{profile.Recipes[0].RecipeID, profile.Recipes[1].RecipeID}; !reflect.DeepEqual(got, []string{"r_b", "r_a"}) {
		t.Fatalf("recipes order = %v, want catalog order", got)
	}
	if !sort.StringsAreSorted([]string{profile.Price[0].NodeClass, profile.Price[1].NodeClass}) {
		t.Fatalf("price classes not sorted: %+v", profile.Price)
	}
}

// TestProfilePublicReadVisibility pins the public visibility rule (B3-10 fix
// round 1): the public catalog read exposes ACTIVE profiles only — pending,
// suspended and rejected are the SAME no-oracle ErrProfileNotFound as a
// never-onboarded user — while the owner's own read returns the real status
// (including rejected), so an applicant can see why the application was
// denied.
func TestProfilePublicReadVisibility(t *testing.T) {
	ctx := context.Background()
	for _, status := range []string{ProfilePending, ProfileSuspended, ProfileRejected, ProfileActive} {
		t.Run(status, func(t *testing.T) {
			store := &fakeLessorStore{
				actor:   ActorContext{AgentID: "ag_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"},
				profile: Profile{UserID: "u_1", RegionID: "cn-gd", Status: status, DisplayName: "d"},
			}
			svc := newTestService(t, store, &fakeLessorCatalog{})
			pub, err := svc.GetPublicProfile(ctx, "u_1")
			if status != ProfileActive {
				if !errors.Is(err, ErrProfileNotFound) {
					t.Fatalf("GetPublicProfile(%s) err = %v, want ErrProfileNotFound (no oracle)", status, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("GetPublicProfile(active) err = %v", err)
			}
			if pub.Status != ProfileActive || pub.LessorID != "u_1" {
				t.Fatalf("active public profile = %+v", pub)
			}
		})
	}

	// The owner's own read is NOT visibility-gated: a rejected owner sees
	// the rejected status (the denial is visible to the applicant).
	store := &fakeLessorStore{
		actor:   ActorContext{AgentID: "ag_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"},
		profile: Profile{UserID: "u_1", RegionID: "cn-gd", Status: ProfileRejected, DisplayName: "d"},
	}
	svc := newTestService(t, store, &fakeLessorCatalog{})
	own, err := svc.GetMyProfile(ctx, "ag_1")
	if err != nil {
		t.Fatalf("GetMyProfile(rejected) err = %v, want the own profile", err)
	}
	if own.Status != ProfileRejected {
		t.Fatalf("GetMyProfile status = %q, want rejected", own.Status)
	}
}
