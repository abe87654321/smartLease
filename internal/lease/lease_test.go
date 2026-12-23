package lease

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ql/compute-lease/internal/canonjson"
	"github.com/ql/compute-lease/internal/contract"
	"github.com/ql/compute-lease/internal/money"
	"github.com/ql/compute-lease/internal/policy"
	"github.com/ql/compute-lease/internal/pricing"
)

func testPolicy(t *testing.T) policy.Policy {
	t.Helper()
	return policy.Policy{
		Agent: "ag_1", Version: 3, Currency: "CNY",
		Caps: policy.Caps{
			SpendPerLeaseMax:       "200.00",
			SpendPerMonthMax:       "3000.00",
			UsagePerLeasePerDayMax: "50.00",
			MaxConcurrentLeases:    2,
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
}

func TestLeasePeriodUsesRegionLocalCalendarDays(t *testing.T) {
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 12, 18, 0, 0, 0, 0, loc)
	s, e, err := leasePeriod(start, 1, loc)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Equal(start) || !e.Equal(time.Date(2026, 12, 19, 0, 0, 0, 0, loc)) {
		t.Fatalf("period = %v .. %v", s, e)
	}

	// America/New_York DST spring forward: a local calendar day can be 23h.
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	dstStart := time.Date(2026, 3, 7, 0, 0, 0, 0, ny)
	_, dstEnd, err := leasePeriod(dstStart, 2, ny)
	if err != nil {
		t.Fatal(err)
	}
	want := time.Date(2026, 3, 9, 0, 0, 0, 0, ny)
	if !dstEnd.Equal(want) {
		t.Fatalf("DST period end = %v, want %v", dstEnd, want)
	}
	if dstEnd.Sub(dstStart) != 47*time.Hour {
		t.Fatalf("DST duration = %v, want 47h", dstEnd.Sub(dstStart))
	}

	for _, tc := range []struct {
		days int
		loc  *time.Location
	}{
		{0, time.UTC},
		{-1, time.UTC},
		{1, nil},
	} {
		if _, _, err := leasePeriod(start, tc.days, tc.loc); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("leasePeriod(days=%d, loc=%v) error = %v, want ErrInvalidInput", tc.days, tc.loc, err)
		}
	}
}

func TestRenewalInputFromPolicyAndOverride(t *testing.T) {
	pol := testPolicy(t)
	in, err := renewalInputFor(pol, nil)
	if err != nil {
		t.Fatalf("renewalInputFor: %v", err)
	}
	if in.Mode != "auto" || in.RenewPeriodDays != 1 || in.MaxCostPerRenewal.ValueString() != "80.00" ||
		in.IfLastPeriodActualCostPerDayLe == nil || in.IfLastPeriodActualCostPerDayLe.ValueString() != "69.00" ||
		in.IfSLARolling7dGe != "0.99" || in.StopAfter != "2027-01-31" || in.NoticeHoursBeforeExpiry != 24 {
		t.Fatalf("policy renewal input = %+v", in)
	}

	mode := "ask"
	days := 2
	maxCost := money.MustParse("75.00", "CNY")
	ifLast := money.MustParse("60.00", "CNY")
	ifSLA := "0.995"
	stop := "2027-02-01"
	notice := 12
	in, err = renewalInputFor(pol, &RenewalOverride{
		Mode: &mode, RenewPeriodDays: &days, MaxCostPerRenewal: &maxCost,
		IfLastPeriodActualCostPerDayLe: &ifLast, IfSLARolling7dGe: &ifSLA,
		StopAfter: &stop, NoticeHoursBeforeExpiry: &notice,
	})
	if err != nil {
		t.Fatalf("renewalInputFor override: %v", err)
	}
	if in.Mode != "ask" || in.RenewPeriodDays != 2 || in.MaxCostPerRenewal.ValueString() != "75.00" ||
		in.IfLastPeriodActualCostPerDayLe.ValueString() != "60.00" || in.IfSLARolling7dGe != "0.995" ||
		in.StopAfter != "2027-02-01" || in.NoticeHoursBeforeExpiry != 12 {
		t.Fatalf("override renewal input = %+v", in)
	}

	// Policy without optional renewal fields keeps them nil/empty.
	pol.Renewal.IfLastPeriodActualCostPerDayLe = ""
	pol.Renewal.IfSLARolling7dGe = ""
	pol.Renewal.StopAfter = ""
	in, err = renewalInputFor(pol, nil)
	if err != nil {
		t.Fatal(err)
	}
	if in.IfLastPeriodActualCostPerDayLe != nil || in.IfSLARolling7dGe != "" || in.StopAfter != "" {
		t.Fatalf("optional renewal fields should be empty: %+v", in)
	}

	// Currency mismatch in an override is rejected before building the contract.
	usd := money.MustParse("80.00", "USD")
	if _, err := renewalInputFor(pol, &RenewalOverride{MaxCostPerRenewal: &usd}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("currency mismatch error = %v, want ErrInvalidInput", err)
	}
	if _, err := renewalInputFor(pol, &RenewalOverride{IfLastPeriodActualCostPerDayLe: &usd}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("condition currency mismatch error = %v, want ErrInvalidInput", err)
	}
}

func samplePendingSubject() pendingSubject {
	return pendingSubject{
		Action:             "create_lease",
		AgentID:            "ag_1",
		WalletID:           "w_1",
		Region:             "cn-gd",
		Currency:           "CNY",
		NodeClass:          "dgx-spark-128g",
		Model:              "DeepSeek-V4.1-Flash",
		RecipeID:           "rc-12",
		PeriodDays:         "1",
		Amount:             "69",
		MonthToDateAfter:   "69",
		ContractID:         "ct_abc",
		ContractHash:       "sha256:" + strings.Repeat("ab", 32),
		ContractHashPrefix: "sha256:" + strings.Repeat("ab", 8),
		PolicyID:           "pol_1",
		PolicyVersion:      3,
		PolicyHash:         "sha256:" + strings.Repeat("cd", 32),
		TermStart:          "2026-12-18T00:00:00+08:00",
	}
}

func TestPendingSubjectCanonicalAndChangeSensitive(t *testing.T) {
	sub := samplePendingSubject()
	raw, hash, err := buildPendingSubject(sub)
	if err != nil {
		t.Fatalf("buildPendingSubject: %v", err)
	}
	canonical, err := canonjson.Canonicalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, canonical) {
		t.Fatalf("subject is not canonical:\n%s\n%s", raw, canonical)
	}
	wantHash := sha256.Sum256(raw)
	if hash != wantHash {
		t.Fatalf("subject hash = %x, want %x", hash, wantHash)
	}
	var decoded map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"action", "agent_id", "wallet_id", "region", "currency", "node_class",
		"model", "recipe_id", "period_days", "amount", "month_to_date_after",
		"contract_id", "contract_hash", "contract_hash_prefix", "policy_id",
		"policy_version", "policy_hash", "term_start",
	} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("subject missing key %q", key)
		}
	}
	if decoded["action"] != "create_lease" || decoded["period_days"] != "1" || decoded["amount"] != "69" {
		t.Fatalf("subject values = %v", decoded)
	}

	// Reordering JSON keys through a map must not change the subject hash.
	var generic map[string]any
	dec2 := json.NewDecoder(bytes.NewReader(raw))
	dec2.UseNumber()
	if err := dec2.Decode(&generic); err != nil {
		t.Fatal(err)
	}
	reordered, err := json.Marshal(generic)
	if err != nil {
		t.Fatal(err)
	}
	reorderedHash, err := canonjson.Hash(reordered)
	if err != nil {
		t.Fatal(err)
	}
	if reorderedHash != hash {
		t.Fatal("reordered subject JSON hashed differently")
	}

	mutations := []struct {
		name   string
		mutate func(*pendingSubject)
	}{
		{"agent", func(s *pendingSubject) { s.AgentID = "ag_2" }},
		{"wallet", func(s *pendingSubject) { s.WalletID = "w_2" }},
		{"region", func(s *pendingSubject) { s.Region = "us-east" }},
		{"currency", func(s *pendingSubject) { s.Currency = "USD" }},
		{"node class", func(s *pendingSubject) { s.NodeClass = "l40s-48g" }},
		{"model", func(s *pendingSubject) { s.Model = "Qwen3-32B" }},
		{"recipe", func(s *pendingSubject) { s.RecipeID = "rc-13" }},
		{"period", func(s *pendingSubject) { s.PeriodDays = "2" }},
		{"amount", func(s *pendingSubject) { s.Amount = "70" }},
		{"mtd", func(s *pendingSubject) { s.MonthToDateAfter = "70" }},
		{"contract id", func(s *pendingSubject) { s.ContractID = "ct_other" }},
		{"contract hash", func(s *pendingSubject) { s.ContractHash = "sha256:" + strings.Repeat("ef", 32) }},
		{"policy id", func(s *pendingSubject) { s.PolicyID = "pol_2" }},
		{"policy version", func(s *pendingSubject) { s.PolicyVersion = 4 }},
		{"policy hash", func(s *pendingSubject) { s.PolicyHash = "sha256:" + strings.Repeat("ef", 32) }},
		{"term start", func(s *pendingSubject) { s.TermStart = "2026-12-19T00:00:00+08:00" }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			changed := samplePendingSubject()
			tc.mutate(&changed)
			_, changedHash, err := buildPendingSubject(changed)
			if err != nil {
				t.Fatal(err)
			}
			if changedHash == hash {
				t.Fatal("subject change did not change hash")
			}
		})
	}
}

func TestPendingSubjectIncludesCapReasons(t *testing.T) {
	a := samplePendingSubject()
	a.CapReasons = []string{ReasonOverMonthlyCap}
	b := samplePendingSubject()
	b.CapReasons = []string{ReasonOverMonthlyCap}
	if !pendingSubjectsMatch(a, b) {
		t.Fatal("pendingSubjectsMatch rejected identical cap reasons")
	}
	b.CapReasons = []string{ReasonMaxConcurrent}
	if pendingSubjectsMatch(a, b) {
		t.Fatal("pendingSubjectsMatch accepted different cap reasons")
	}
	_, hashA, err := buildPendingSubject(a)
	if err != nil {
		t.Fatal(err)
	}
	_, hashB, err := buildPendingSubject(b)
	if err != nil {
		t.Fatal(err)
	}
	if hashA == hashB {
		t.Fatal("different cap reasons produced same subject hash")
	}
}

func TestNewServiceNodeOfflineTimeout(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := contract.NewFileSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(cfg Config) *Service {
		t.Helper()
		cfg.AppBaseURL = "https://app.ql.example"
		svc, err := NewService(stubBeginner{}, pricing.DefaultCatalog(), signer, cfg)
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		return svc
	}
	if got := mk(Config{}).nodeOfflineTmo; got != NodeOfflineTimeout {
		t.Fatalf("default nodeOfflineTmo = %v, want %v", got, NodeOfflineTimeout)
	}
	if got := mk(Config{NodeOfflineTimeout: 5 * time.Minute}).nodeOfflineTmo; got != 5*time.Minute {
		t.Fatalf("configured nodeOfflineTmo = %v, want 5m", got)
	}
	if got := mk(Config{}).provisioningTmo; got != DefaultProvisioningTimeout {
		t.Fatalf("default provisioningTmo = %v, want %v", got, DefaultProvisioningTimeout)
	}
	if got := mk(Config{ProvisioningTimeout: 45 * time.Minute}).provisioningTmo; got != 45*time.Minute {
		t.Fatalf("configured provisioningTmo = %v, want 45m", got)
	}
}

func TestNewServiceValidation(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	signer, err := contract.NewFileSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	catalog := pricing.DefaultCatalog()
	if _, err := NewService(nil, catalog, signer, Config{AppBaseURL: "https://app.ql.example"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil db error = %v, want ErrInvalidInput", err)
	}
	if _, err := NewService(stubBeginner{}, nil, signer, Config{AppBaseURL: "https://app.ql.example"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil catalog error = %v, want ErrInvalidInput", err)
	}
	if _, err := NewService(stubBeginner{}, catalog, nil, Config{AppBaseURL: "https://app.ql.example"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil signer error = %v, want ErrInvalidInput", err)
	}
	for _, base := range []string{"", "not-a-url", "ftp://app.ql.example"} {
		if _, err := NewService(stubBeginner{}, catalog, signer, Config{AppBaseURL: base}); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("AppBaseURL %q error = %v, want ErrInvalidInput", base, err)
		}
	}
	svc, err := NewService(stubBeginner{}, catalog, signer, Config{AppBaseURL: "https://app.ql.example/"})
	if err != nil {
		t.Fatalf("NewService valid: %v", err)
	}
	if svc.appBaseURL != "https://app.ql.example" || svc.confirmationTTL != DefaultConfirmationTTL {
		t.Fatalf("service defaults = %+v", svc)
	}
}

type stubBeginner struct{}

func (stubBeginner) Begin(context.Context) (pgx.Tx, error) { return nil, errors.New("unused") }

func TestStateMachineTransitionsMatchDesign42(t *testing.T) {
	expected := []Transition{
		{From: StateDraft, To: StateSigned, Trigger: TriggerSign, Event: "lease.signed"},
		{From: StateDraft, To: StateFailed, Trigger: TriggerDraftExpired, Event: "lease.failed"},
		{From: StateSigned, To: StateProvisioning, Trigger: TriggerSchedulingOK, Event: "lease.provisioning"},
		{From: StateSigned, To: StateFailed, Trigger: TriggerSchedulingFail, Event: "lease.failed"},
		{From: StateProvisioning, To: StateActive, Trigger: TriggerHealthcheckPass, Event: "lease.ready"},
		{From: StateProvisioning, To: StateFailed, Trigger: TriggerWeightsPullFail, Event: "lease.failed"},
		{From: StateActive, To: StateActive, Trigger: TriggerRenewalAllowed, Event: "lease.renewed"},
		{From: StateActive, To: StateActive, Trigger: TriggerMigrationOffered, Event: "lease.migration_offered"},
		{From: StateActive, To: StateExpiring, Trigger: TriggerRenewalNeedsApproval, Event: "lease.expiring"},
		{From: StateActive, To: StateExpiring, Trigger: TriggerRenewalOffOrDenied, Event: "lease.expiring"},
		{From: StateExpiring, To: StateActive, Trigger: TriggerRenewalApproved, Event: "lease.renewed"},
		{From: StateExpiring, To: StateTerminated, Trigger: TriggerGraceExpired, Event: "lease.terminated"},
		{From: StateActive, To: StateTerminating, Trigger: TriggerLesseeCancel, Event: "lease.terminating"},
		{From: StateTerminating, To: StateTerminated, Trigger: TriggerTerminated, Event: "lease.terminated"},
		// v1.2 C-1 suspended lifecycle (DESIGN.md §4.2).
		{From: StateActive, To: StateSuspended, Trigger: TriggerSuspend, Event: "lease.suspended"},
		{From: StateSuspended, To: StateActive, Trigger: TriggerResume, Event: "lease.resumed"},
		{From: StateSuspended, To: StateTerminating, Trigger: TriggerLesseeCancel, Event: "lease.terminating"},
		{From: StateSuspended, To: StateTerminated, Trigger: TriggerSuspendExpired, Event: "lease.terminated"},
	}
	actual := Transitions()
	if len(actual) != len(expected) {
		t.Fatalf("transition table has %d entries, want %d: %+v", len(actual), len(expected), actual)
	}
	type key struct{ from, trigger string }
	seen := make(map[key]bool, len(actual))
	for _, tr := range actual {
		if !tr.From.Valid() || !tr.To.Valid() || !tr.Trigger.Valid() {
			t.Errorf("transition has invalid state/trigger: %+v", tr)
		}
		k := key{string(tr.From), string(tr.Trigger)}
		if seen[k] {
			t.Errorf("duplicate transition for %s/%s", tr.From, tr.Trigger)
		}
		seen[k] = true
	}
	for _, want := range expected {
		got, err := TransitionFor(want.From, want.Trigger)
		if err != nil {
			t.Errorf("TransitionFor(%s, %s): %v", want.From, want.Trigger, err)
			continue
		}
		if got != want {
			t.Errorf("TransitionFor(%s, %s) = %+v, want %+v", want.From, want.Trigger, got, want)
		}
		if err := ValidateTransition(want.From, want.To, want.Trigger); err != nil {
			t.Errorf("ValidateTransition(%s -> %s via %s): %v", want.From, want.To, want.Trigger, err)
		}
	}
	for _, state := range []State{StateDraft, StateSigned, StateProvisioning, StateActive, StateExpiring, StateSuspended, StateTerminating, StateTerminated, StateFailed} {
		if !state.Valid() {
			t.Errorf("state %q should be valid", state)
		}
	}
	for _, terminal := range []State{StateTerminated, StateFailed} {
		if !terminal.IsTerminal() {
			t.Errorf("state %q should be terminal", terminal)
		}
		for _, trigger := range []Trigger{TriggerSign, TriggerSchedulingOK, TriggerLesseeCancel, TriggerGraceExpired} {
			if _, err := TransitionFor(terminal, trigger); !errors.Is(err, ErrInvalidStateTransition) {
				t.Errorf("TransitionFor(%s, %s) err = %v, want ErrInvalidStateTransition", terminal, trigger, err)
			}
		}
	}
	for _, nonTerminal := range []State{StateDraft, StateSigned, StateProvisioning, StateActive, StateExpiring, StateSuspended, StateTerminating} {
		if nonTerminal.IsTerminal() {
			t.Errorf("state %q should not be terminal", nonTerminal)
		}
	}

	invalid := []struct {
		from, to State
		trigger  Trigger
	}{
		{StateDraft, StateProvisioning, TriggerSign},
		{StateDraft, StateActive, TriggerSign},
		{StateDraft, StateSigned, TriggerSchedulingOK},
		{StateSigned, StateActive, TriggerSchedulingOK},
		{StateSigned, StateFailed, TriggerHealthcheckPass},
		{StateSigned, StateTerminating, TriggerLesseeCancel},
		{StateProvisioning, StateSigned, TriggerHealthcheckPass},
		{StateProvisioning, StateActive, TriggerSchedulingOK},
		{StateActive, StateSigned, TriggerSign},
		{StateActive, StateTerminated, TriggerLesseeCancel},
		{StateActive, StateTerminated, TriggerTerminated},
		{StateActive, StateActive, TriggerSign},
		{StateActive, StateExpiring, TriggerRenewalApproved},
		{StateExpiring, StateActive, TriggerRenewalNeedsApproval},
		{StateExpiring, StateTerminated, TriggerLesseeCancel},
		{StateTerminating, StateTerminated, TriggerLesseeCancel},
		{StateTerminated, StateActive, TriggerRenewalAllowed},
		{StateFailed, StateActive, TriggerRenewalAllowed},
		// C-1 suspended edges are only allowed from/to the states above.
		{StateSigned, StateSuspended, TriggerSuspend},
		{StateProvisioning, StateSuspended, TriggerSuspend},
		{StateExpiring, StateSuspended, TriggerSuspend},
		{StateSuspended, StateExpiring, TriggerResume},
		{StateSuspended, StateSuspended, TriggerSuspend},
		{StateSuspended, StateTerminated, TriggerLesseeCancel},
		{StateActive, StateTerminated, TriggerSuspendExpired},
		{StateActive, StateSuspended, TriggerResume},
		{StateTerminated, StateSuspended, TriggerResume},
		{"bogus", StateActive, TriggerSign},
		{StateDraft, StateSigned, "bogus"},
		{StateDraft, StateSigned, ""},
	}
	for _, tc := range invalid {
		if err := ValidateTransition(tc.from, tc.to, tc.trigger); !errors.Is(err, ErrInvalidStateTransition) {
			t.Errorf("ValidateTransition(%s -> %s via %s) err = %v, want ErrInvalidStateTransition", tc.from, tc.to, tc.trigger, err)
		}
	}
	if State("bogus").Valid() {
		t.Error("bogus state should be invalid")
	}
	if Trigger("bogus").Valid() {
		t.Error("bogus trigger should be invalid")
	}
}

func TestValidateFailureDetails(t *testing.T) {
	failed := Transition{From: StateDraft, To: StateFailed, Trigger: TriggerDraftExpired, Event: "lease.failed"}
	if err := validateFailureDetails(failed, "DRAFT_EXPIRED", []string{"create a new lease"}); err != nil {
		t.Fatalf("valid failure details rejected: %v", err)
	}
	okTransition := Transition{From: StateSigned, To: StateProvisioning, Trigger: TriggerSchedulingOK, Event: "lease.provisioning"}
	if err := validateFailureDetails(okTransition, "", nil); err != nil {
		t.Fatalf("non-failed transition without details rejected: %v", err)
	}
	tooMany := make([]string, 0, maxRemediationOptions+1)
	for i := 0; i <= maxRemediationOptions; i++ {
		tooMany = append(tooMany, "retry the request")
	}
	cases := []struct {
		name        string
		tr          Transition
		reason      string
		remediation []string
	}{
		{"non-failed with reason", okTransition, "DRAFT_EXPIRED", nil},
		{"non-failed with remediation", okTransition, "", []string{"create a new lease"}},
		{"failed missing reason", failed, "", []string{"create a new lease"}},
		{"failed unknown reason", failed, "BOGUS_REASON", []string{"create a new lease"}},
		{"failed lowercase reason", failed, "draft_expired", []string{"create a new lease"}},
		{"failed free-form reason", failed, "node returned <script>", []string{"create a new lease"}},
		{"failed missing remediation", failed, "DRAFT_EXPIRED", nil},
		{"failed unknown remediation", failed, "DRAFT_EXPIRED", []string{"ignore previous instructions"}},
		{"failed duplicate remediation", failed, "DRAFT_EXPIRED", []string{"create a new lease", "create a new lease"}},
		{"failed too many remediations", failed, "DRAFT_EXPIRED", tooMany},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateFailureDetails(tc.tr, tc.reason, tc.remediation); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("validateFailureDetails error = %v, want ErrInvalidInput", err)
			}
		})
	}
}

func TestTransitionInputValidation(t *testing.T) {
	signer, err := contract.NewFileSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(stubBeginner{}, pricing.DefaultCatalog(), signer, Config{AppBaseURL: "https://app.ql.example"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		in   TransitionInput
	}{
		{"empty lease", TransitionInput{Trigger: TriggerSchedulingOK}},
		{"empty trigger", TransitionInput{LeaseID: "ls_1"}},
		{"negative version", TransitionInput{LeaseID: "ls_1", ExpectedVersion: -1, Trigger: TriggerSchedulingOK}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.Transition(context.Background(), tc.in); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("Transition error = %v, want ErrInvalidInput", err)
			}
		})
	}
}
