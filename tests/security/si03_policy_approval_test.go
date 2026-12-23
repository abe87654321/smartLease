package security

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/policy"
)

type si03PolicyStore struct {
	approveCalled bool
}

func (s *si03PolicyStore) GetPolicyAgentContext(context.Context, string) (policy.AgentContext, error) {
	return policy.AgentContext{}, policy.ErrNotFound
}
func (s *si03PolicyStore) GetLatestPolicy(context.Context, string) (policy.PolicyRecord, error) {
	return policy.PolicyRecord{}, policy.ErrNotFound
}
func (s *si03PolicyStore) CreateProposal(context.Context, policy.CreateProposalParams) error {
	return errors.New("not implemented")
}
func (s *si03PolicyStore) ApproveProposal(context.Context, policy.ApproveProposalParams) (policy.PolicyRecord, error) {
	s.approveCalled = true
	return policy.PolicyRecord{}, policy.ErrHumanApprovalRequired
}
func (s *si03PolicyStore) SetPolicyAsOwner(context.Context, policy.SetPolicyAsOwnerParams) (policy.PolicyRecord, error) {
	return policy.PolicyRecord{}, policy.ErrHumanApprovalRequired
}

// SI-3: agent credentials can never approve policy proposals. Every policy
// approval route is protected by agent auth (so the handler can reject the
// agent) and the handler/service require a human_token bound to the proposal
// confirmation; an agent-authenticated call without one is a 403.
func TestSec_SI03_PolicyApprovalRequiresHumanToken(t *testing.T) {
	swagger, err := api.GetSpec()
	if err != nil {
		t.Fatalf("api.GetSpec: %v", err)
	}
	const approvePath = "/v1/policy/proposals/{id}/approve"
	item := swagger.Paths.Find(approvePath)
	if item == nil || item.Post == nil {
		t.Fatalf("OpenAPI is missing POST %s", approvePath)
	}
	sec := item.Post.Security
	if sec == nil {
		sec = &swagger.Security
	}
	if sec == nil || len(*sec) == 0 {
		t.Fatalf("POST %s must not be public", approvePath)
	}
	hasBearer, hasSig := false, false
	for _, req := range *sec {
		if _, ok := req["bearerAuth"]; ok {
			hasBearer = true
		}
		if _, ok := req["agentSignature"]; ok {
			hasSig = true
		}
	}
	if !hasBearer || !hasSig {
		t.Fatalf("POST %s security = %+v, want bearerAuth+agentSignature", approvePath, sec)
	}
	if item.Get != nil {
		t.Fatalf("unexpected GET on %s", approvePath)
	}

	// The HTTP handler must reject agent credentials without a human_token
	// with 403 HUMAN_APPROVAL_REQUIRED before invoking the service approve.
	src, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "policy.go"))
	if err != nil {
		t.Fatalf("read cmd/api/policy.go: %v", err)
	}
	text := string(src)
	for _, want := range []string{
		"func (s *apiServer) ApprovePolicyProposal(",
		"humanApprovalRequired(",
		"CodeHumanApprovalRequired",
		"s.policies.Approve(",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("cmd/api/policy.go missing SI-3 guard %q", want)
		}
	}

	// The policy service rejects missing human tokens before touching the
	// store (defense in depth for any non-HTTP caller).
	store := &si03PolicyStore{}
	svc, err := policy.NewService(store, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Approve(context.Background(), "pp_123", "ag_123", ""); !errors.Is(err, policy.ErrHumanApprovalRequired) {
		t.Fatalf("Approve without human token err = %v, want ErrHumanApprovalRequired", err)
	}
	if store.approveCalled {
		t.Fatal("store approval called without human token")
	}

	// Every policy write route carries a method+security entry so the auth
	// middleware protects it (GET /v1/policy is a protected read too).
	for _, path := range []string{"/v1/policy", "/v1/policy/proposals"} {
		p := swagger.Paths.Find(path)
		if p == nil {
			t.Fatalf("OpenAPI missing %s", path)
		}
		if path == "/v1/policy" && (p.Get == nil || p.Get.Security != nil && len(*p.Get.Security) == 0) {
			t.Fatalf("GET %s must be protected", path)
		}
		if path == "/v1/policy/proposals" && (p.Post == nil || p.Post.Security != nil && len(*p.Post.Security) == 0) {
			t.Fatalf("POST %s must be protected", path)
		}
	}
}
