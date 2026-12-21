package lessor

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestRequestRetirementServerComputedEffectiveAt pins DESIGN section 9.3:
// the server computes effective_at = now + notice (default 30 days,
// configurable server-side) — the service never accepts a client-supplied
// effective time (the API route has no body).
func TestRequestRetirementServerComputedEffectiveAt(t *testing.T) {
	store := &fakeLessorStore{
		actor: ActorContext{
			AgentID: "ag_1", WalletID: "w_1", UserID: "u_1",
			RegionID: "cn-gd", Currency: "CNY", AgentStatus: "active",
		},
		profile: Profile{UserID: "u_1", Status: ProfileActive},
		hasRole: true,
	}
	svc := newTestService(t, store, &fakeLessorCatalog{})

	res, err := svc.RequestRetirement(context.Background(), "ag_1", "  nd_1 ")
	if err != nil {
		t.Fatalf("RequestRetirement: %v", err)
	}
	if !store.retireCalled {
		t.Fatal("store.RequestRetirement was not called")
	}
	p := store.retireParams
	if p.NodeID != "nd_1" || p.OwnerID != "u_1" || p.WalletID != "w_1" ||
		p.AgentID != "ag_1" || p.ExpectedRegion != "cn-gd" {
		t.Fatalf("params = %+v", p)
	}
	if !p.Now.Equal(testNow) || p.Now.Location() != time.UTC {
		t.Fatalf("params.Now = %v, want the tick clock in UTC", p.Now)
	}
	if want := testNow.Add(DefaultRetirementNotice); !p.EffectiveAt.Equal(want) {
		t.Fatalf("params.EffectiveAt = %v, want now + 30d = %v", p.EffectiveAt, want)
	}
	if res.EffectiveAt != p.EffectiveAt {
		t.Fatalf("result.EffectiveAt = %v, want the stored value %v", res.EffectiveAt, p.EffectiveAt)
	}

	// The configured notice period wins over the default.
	store2 := &fakeLessorStore{actor: store.actor, profile: store.profile, hasRole: true}
	svc2, err := NewService(store2, Config{
		Now:              func() time.Time { return testNow },
		Catalog:          &fakeLessorCatalog{},
		RetirementNotice: 7 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc2.RequestRetirement(context.Background(), "ag_1", "nd_2"); err != nil {
		t.Fatal(err)
	}
	if want := testNow.Add(7 * 24 * time.Hour); !store2.retireParams.EffectiveAt.Equal(want) {
		t.Fatalf("EffectiveAt = %v, want now + 7d = %v", store2.retireParams.EffectiveAt, want)
	}
}

// TestRequestRetirementActorGate pins the no-oracle fast paths: an
// unresolvable or frozen actor and an empty node id never reach the store.
func TestRequestRetirementActorGate(t *testing.T) {
	store := &fakeLessorStore{actorErr: ErrAgentNotFound}
	svc := newTestService(t, store, &fakeLessorCatalog{})
	if _, err := svc.RequestRetirement(context.Background(), "ag_x", "nd_1"); !errors.Is(err, ErrAgentNotFound) {
		t.Fatalf("err = %v, want ErrAgentNotFound", err)
	}
	if store.retireCalled {
		t.Fatal("the store must not be called for an actor error")
	}

	store = &fakeLessorStore{actor: ActorContext{
		AgentID: "ag_1", WalletID: "w_1", UserID: "u_1",
		RegionID: "cn-gd", AgentStatus: "active",
	}}
	svc = newTestService(t, store, &fakeLessorCatalog{})
	for _, id := range []string{"", "   "} {
		if _, err := svc.RequestRetirement(context.Background(), "ag_1", id); !errors.Is(err, ErrRetirementNotFound) {
			t.Fatalf("empty node id %q: err = %v, want ErrRetirementNotFound", id, err)
		}
	}
	if store.retireCalled {
		t.Fatal("the store must not be called for an empty node id")
	}

	// A non-active lessor (no profile / no role) never reaches the store:
	// the same no-oracle error as an unknown node.
	for _, noLessor := range []struct {
		profileErr error
		profile    Profile
		hasRole    bool
	}{
		{profileErr: ErrProfileNotFound},
		{hasRole: false},
		{profile: Profile{Status: "pending"}, hasRole: true},
	} {
		store := &fakeLessorStore{
			actor:      ActorContext{AgentID: "ag_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"},
			profileErr: noLessor.profileErr,
			profile:    noLessor.profile,
			hasRole:    noLessor.hasRole,
		}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.RequestRetirement(context.Background(), "ag_1", "nd_1"); !errors.Is(err, ErrRetirementNotFound) {
			t.Fatalf("non-lessor err = %v, want ErrRetirementNotFound", err)
		}
		if store.retireCalled {
			t.Fatal("the store must not be called for a non-lessor")
		}
	}
}

// TestRequestRetirementSentinelPropagation pins that the store's
// no-oracle / already-in-progress sentinels surface unchanged to the API
// mapping (404 no-oracle family / 409 INVALID_STATE_TRANSITION).
func TestRequestRetirementSentinelPropagation(t *testing.T) {
	for _, want := range []error{ErrRetirementNotFound, ErrAlreadyRetiring} {
		store := &fakeLessorStore{
			actor:     ActorContext{AgentID: "ag_1", UserID: "u_1", RegionID: "cn-gd", AgentStatus: "active"},
			profile:   Profile{UserID: "u_1", Status: ProfileActive},
			hasRole:   true,
			retireErr: want,
		}
		svc := newTestService(t, store, &fakeLessorCatalog{})
		if _, err := svc.RequestRetirement(context.Background(), "ag_1", "nd_1"); !errors.Is(err, want) {
			t.Fatalf("err = %v, want %v", err, want)
		}
	}
}

// TestRunNodeRetireTick pins the worker loop: due rows are retired on the
// tick clock, no-op reruns are not counted, and a per-node failure reports
// an error without blocking the healthy nodes (IMPLEMENTATION section 6.17).
func TestRunNodeRetireTick(t *testing.T) {
	store := &fakeLessorStore{
		dueRetirements: []Retirement{{NodeID: "nd_a"}, {NodeID: "nd_b"}},
		retireNodeOK:   true,
		retireNodeResult: RetiredNodeResult{
			MigrationOffers: 2, RevokedEndpointKeys: 1,
			RevokedSessions: 3, PoolDeploymentDisabled: 1,
		},
	}
	svc := newTestService(t, store, &fakeLessorCatalog{})
	res, err := svc.RunNodeRetire(context.Background())
	if err != nil {
		t.Fatalf("RunNodeRetire: %v", err)
	}
	if res.Retired != 2 || res.MigrationOffers != 4 || res.RevokedEndpointKeys != 2 ||
		res.RevokedSessions != 6 || res.PoolDeploymentDisabled != 2 {
		t.Fatalf("result = %+v", res)
	}
	if len(store.retiredNodes) != 2 || store.retiredNodes[0] != "nd_a" || store.retiredNodes[1] != "nd_b" {
		t.Fatalf("retired nodes = %v", store.retiredNodes)
	}
	if !store.lastDueNow.Equal(testNow) || !store.lastRetireNow.Equal(testNow) {
		t.Fatalf("tick clock = due %v retire %v, want %v", store.lastDueNow, store.lastRetireNow, testNow)
	}

	// Idempotent rerun: a node already retired reports ok=false and is not
	// counted.
	store = &fakeLessorStore{
		dueRetirements: []Retirement{{NodeID: "nd_a"}},
		retireNodeOK:   false,
	}
	svc = newTestService(t, store, &fakeLessorCatalog{})
	res, err = svc.RunNodeRetire(context.Background())
	if err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if res.Retired != 0 {
		t.Fatalf("rerun result = %+v, want zero", res)
	}

	// A per-node failure is joined (reported) without blocking the next
	// node.
	store = &fakeLessorStore{
		dueRetirements: []Retirement{{NodeID: "nd_a"}, {NodeID: "nd_b"}},
		retireNodeOK:   true,
	}
	svc = newTestService(t, store, &fakeLessorCatalog{})
	boom := errors.New("boom")
	store.retireNodeErr = boom
	_, err = svc.RunNodeRetire(context.Background())
	if err == nil || !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the per-node error", err)
	}
	if len(store.retiredNodes) != 2 {
		t.Fatalf("both due nodes must be attempted despite the error: %v", store.retiredNodes)
	}

	// The scan error propagates.
	store = &fakeLessorStore{dueErr: errors.New("scan failed")}
	svc = newTestService(t, store, &fakeLessorCatalog{})
	if _, err := svc.RunNodeRetire(context.Background()); err == nil || err.Error() != "scan failed" {
		t.Fatalf("err = %v, want the scan error", err)
	}
}
