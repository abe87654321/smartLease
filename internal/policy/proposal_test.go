package policy

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeStore struct {
	agent       AgentContext
	current     PolicyRecord
	created     *CreateProposalParams
	approveCall *ApproveProposalParams
	approved    PolicyRecord
	approveErr  error
	ownerCall   *SetPolicyAsOwnerParams
	ownerRec    PolicyRecord
	ownerErr    error
}

func (f *fakeStore) GetPolicyAgentContext(context.Context, string) (AgentContext, error) {
	return f.agent, nil
}
func (f *fakeStore) GetLatestPolicy(context.Context, string) (PolicyRecord, error) {
	return f.current, nil
}
func (f *fakeStore) CreateProposal(_ context.Context, p CreateProposalParams) error {
	cp := p
	f.created = &cp
	return nil
}
func (f *fakeStore) ApproveProposal(_ context.Context, p ApproveProposalParams) (PolicyRecord, error) {
	cp := p
	f.approveCall = &cp
	return f.approved, f.approveErr
}
func (f *fakeStore) SetPolicyAsOwner(_ context.Context, p SetPolicyAsOwnerParams) (PolicyRecord, error) {
	cp := p
	f.ownerCall = &cp
	return f.ownerRec, f.ownerErr
}

func validCurrentPolicy() Policy {
	return Policy{
		Agent: "ag_1", Version: 2, Currency: "CNY",
		Caps: Caps{
			SpendPerLeaseMax: "200.00", SpendPerMonthMax: "3000.00",
			UsagePerLeasePerDayMax: "50.00", MaxConcurrentLeases: 2,
		},
		Renewal: Renewal{Mode: "ask", RenewPeriodDays: 1, MaxCostPerRenewal: "80.00"},
	}
}

func TestPolicyOptionalFieldsValidate(t *testing.T) {
	p := validCurrentPolicy()
	p.Renewal.IfLastPeriodActualCostPerDayLe = "69.00"
	p.Renewal.IfSLARolling7dGe = "0.99"
	p.Renewal.StopAfter = "2027-01-31"
	p.Topup = &Topup{Enabled: false, IfBalanceBelow: "100.00", MaxTopup: "500.00"}
	p.ConfirmRequired = []string{"create_lease_over_cap", "policy_change", "cap_raise"}
	p.Notify = &Notify{ChannelRef: "homebot:feishu-xxx", Events: []string{"lease.*", "sla_breach"}}
	if err := p.Validate(); err != nil {
		t.Fatalf("valid full policy rejected: %v", err)
	}

	bad := []struct {
		name   string
		mutate func(*Policy)
	}{
		{"bad last cost", func(p *Policy) { p.Renewal.IfLastPeriodActualCostPerDayLe = "-1" }},
		{"bad sla", func(p *Policy) { p.Renewal.IfSLARolling7dGe = "1.5" }},
		{"bad stop_after", func(p *Policy) { p.Renewal.StopAfter = "2027/01/31" }},
		{"bad topup", func(p *Policy) { p.Topup.MaxTopup = "x" }},
		{"bad confirm", func(p *Policy) { p.ConfirmRequired = []string{"everything"} }},
		{"empty notify channel", func(p *Policy) { p.Notify.ChannelRef = "" }},
		{"empty notify events", func(p *Policy) { p.Notify.Events = nil }},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			q := validCurrentPolicy()
			q.Renewal = p.Renewal
			q.Topup = p.Topup
			q.ConfirmRequired = p.ConfirmRequired
			q.Notify = p.Notify
			tc.mutate(&q)
			if err := q.Validate(); !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("Validate() = %v, want ErrInvalidPolicy", err)
			}
		})
	}
}

func TestApplyProposalOwnsIdentityAndVersion(t *testing.T) {
	current := validCurrentPolicy()
	proposed := current
	proposed.Agent = "ag_attacker"
	proposed.Version = 99
	proposed.Currency = ""
	proposed.Caps.SpendPerLeaseMax = "250.00"
	next, err := ApplyProposal(current, proposed)
	if err != nil {
		t.Fatalf("ApplyProposal: %v", err)
	}
	if next.Agent != current.Agent || next.Version != current.Version+1 || next.Currency != current.Currency {
		t.Fatalf("server-owned fields not enforced: %+v", next)
	}
	if next.Caps.SpendPerLeaseMax != "250.00" {
		t.Fatalf("proposed cap not applied: %+v", next.Caps)
	}

	otherCurrency := proposed
	otherCurrency.Currency = "USD"
	if _, err := ApplyProposal(current, otherCurrency); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("currency mismatch err = %v, want ErrInvalidPolicy", err)
	}
}

func TestDiffAndSubjectHash(t *testing.T) {
	current := validCurrentPolicy()
	next, err := ApplyProposal(current, func() Policy {
		p := current
		p.Caps.SpendPerLeaseMax = "300.00"
		p.Renewal.Mode = "auto"
		return p
	}())
	if err != nil {
		t.Fatal(err)
	}
	changes := Diff(current, next)
	if len(changes) != 2 {
		t.Fatalf("changes = %+v, want 2", changes)
	}
	if changes[0].Field != "caps.spend_per_lease_max" || changes[0].Current != "200.00" || changes[0].Proposed != "300.00" {
		t.Fatalf("change[0] = %+v", changes[0])
	}
	if changes[1].Field != "renewal.mode" || changes[1].Proposed != "auto" {
		t.Fatalf("change[1] = %+v", changes[1])
	}
	if err := json.Unmarshal(mustJSON(t, changes), &[]Change{}); err != nil {
		t.Fatal(err)
	}

	bodyHash := sha256.Sum256([]byte(`{"body":"next"}`))
	s1, h1, ch1, err := BuildProposalSubject("pp_1", "pp_1", current, next, bodyHash)
	if err != nil {
		t.Fatal(err)
	}
	s2, h2, _, err := BuildProposalSubject("pp_1", "pp_1", current, next, bodyHash)
	if err != nil {
		t.Fatal(err)
	}
	if string(s1) != string(s2) || h1 != h2 {
		t.Fatal("subject not deterministic")
	}
	if len(ch1) != 2 || !strings.Contains(string(s1), `"action":"policy_change"`) || !strings.Contains(string(s1), `"verification_path":"/confirm/pp_1"`) {
		t.Fatalf("subject = %s", s1)
	}
	if !strings.Contains(string(s1), `"policy_body_hash":"sha256:`) {
		t.Fatalf("subject missing policy hash: %s", s1)
	}

	next2 := next
	next2.Caps.SpendPerMonthMax = "4000.00"
	s3, h3, _, err := BuildProposalSubject("pp_1", "pp_1", current, next2, bodyHash)
	if err != nil {
		t.Fatal(err)
	}
	if string(s3) == string(s1) || h3 == h1 {
		t.Fatal("subject hash did not change when policy change changed")
	}
}

func TestServiceProposeAndApproveRequireHumanToken(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	current := validCurrentPolicy()
	body, hash, err := CanonicalBody(current)
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeStore{
		agent:   AgentContext{AgentID: current.Agent, WalletID: "w_1", UserID: "u_1", Currency: "CNY", AgentStatus: "active"},
		current: PolicyRecord{ID: "pol_1", Version: current.Version, AgentID: current.Agent, Body: body, BodyHash: hash, ApprovedAt: now},
	}
	svc, err := NewService(store, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	proposed := current
	proposed.Version = 1
	proposed.Caps.SpendPerMonthMax = "3500.00"
	res, err := svc.Propose(context.Background(), current.Agent, proposed)
	if err != nil {
		t.Fatalf("Propose: %v", err)
	}
	if !strings.HasPrefix(res.ProposalID, "pp_") || res.ConfirmationID != res.ProposalID {
		t.Fatalf("ids = %q %q", res.ProposalID, res.ConfirmationID)
	}
	if res.Policy.Version != current.Version+1 || res.Policy.Caps.SpendPerMonthMax != "3500.00" {
		t.Fatalf("proposed policy = %+v", res.Policy)
	}
	if store.created == nil || store.created.ExpectedPolicyVersion != current.Version || store.created.ExpiresAt != now.Add(DefaultProposalTTL) {
		t.Fatalf("store created params = %+v", store.created)
	}
	if store.created.WalletID != "w_1" || store.created.UserID != "u_1" || store.created.AgentID != current.Agent {
		t.Fatalf("store context = %+v", store.created)
	}
	var subject ProposalSubject
	if err := json.Unmarshal(store.created.Subject, &subject); err != nil {
		t.Fatal(err)
	}
	if subject.ProposalID != res.ProposalID || len(subject.Changes) != 1 || subject.Changes[0].Field != "caps.spend_per_month_max" {
		t.Fatalf("subject = %+v", subject)
	}

	// Missing human token is rejected before touching the store.
	if _, err := svc.Approve(context.Background(), res.ProposalID, current.Agent, "   "); !errors.Is(err, ErrHumanApprovalRequired) {
		t.Fatalf("Approve blank token err = %v, want ErrHumanApprovalRequired", err)
	}
	if store.approveCall != nil {
		t.Fatal("store ApproveProposal called without human token")
	}

	// A non-blank token is hashed and forwarded to the store for binding
	// verification; the store decides whether it is valid/current.
	store.approved = PolicyRecord{ID: "pol_1", Version: current.Version + 1, AgentID: current.Agent, Body: body, BodyHash: hash, ApprovedAt: now}
	const token = "hut_secret_token_value"
	if _, err := svc.Approve(context.Background(), res.ProposalID, current.Agent, token); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	wantHash := sha256.Sum256([]byte(token))
	if store.approveCall == nil || string(store.approveCall.TokenHash) != string(wantHash[:]) || store.approveCall.ProposalID != res.ProposalID {
		t.Fatalf("approve call = %+v", store.approveCall)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
