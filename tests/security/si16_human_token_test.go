package security

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/approval"
)

// SI-16: a human_token is bound to exactly one confirmation, single-use and
// short-lived. The API route requires agent auth plus a human_token (403 for
// agent credentials alone/invalid/reused/wrong-confirmation tokens), and the
// passkey /confirm page mints the token in the approval service.
func TestSec_SI16_HumanTokenBoundToOneConfirmation(t *testing.T) {
	swagger, err := api.GetSpec()
	if err != nil {
		t.Fatalf("api.GetSpec: %v", err)
	}
	const path = "/v1/confirmations/{id}/approve"
	item := swagger.Paths.Find(path)
	if item == nil || item.Post == nil {
		t.Fatalf("OpenAPI missing POST %s", path)
	}
	sec := item.Post.Security
	if sec == nil {
		sec = &swagger.Security
	}
	if sec == nil || len(*sec) == 0 {
		t.Fatalf("POST %s must not be public", path)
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
		t.Fatalf("POST %s security = %+v, want bearerAuth+agentSignature", path, sec)
	}
	if item.Post.RequestBody == nil || item.Post.RequestBody.Value == nil {
		t.Fatal("approve confirmation request body missing")
	}
	required := item.Post.RequestBody.Value.Content.Get("application/json").Schema.Value.Required
	foundToken := false
	for _, field := range required {
		if field == "human_token" {
			foundToken = true
		}
	}
	if !foundToken {
		t.Fatalf("human_token must be required in ConfirmationApproveRequest (required=%v)", required)
	}
	if item.Post.Responses == nil || item.Post.Responses.Value("403") == nil {
		t.Fatal("403 response missing for wrong/reused human token")
	}

	src, err := os.ReadFile(filepath.Join("..", "..", "cmd", "api", "confirmations.go"))
	if err != nil {
		t.Fatalf("read cmd/api/confirmations.go: %v", err)
	}
	text := string(src)
	for _, want := range []string{
		"func (s *apiServer) ApproveConfirmation(",
		"humanApprovalRequired(",
		"s.approvals.ConsumeHumanToken(",
		"ErrHumanTokenUsed",
		"ErrConfirmationMismatch",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("cmd/api/confirmations.go missing SI-16 guard %q", want)
		}
	}

	// Handler page source must render the subject only via the allow-listed
	// ConfirmationViewFor model and escape agent-proposed values in template.
	tmpl, err := os.ReadFile(filepath.Join("..", "..", "internal", "approval", "templates", "confirm.html"))
	if err != nil {
		t.Fatalf("read confirm.html: %v", err)
	}
	tmplText := string(tmpl)
	for _, want := range []string{"name chosen by the agent", "Proposed by the agent", "untrusted data"} {
		if !strings.Contains(tmplText, want) {
			t.Errorf("confirm.html missing SI-15 labelling %q", want)
		}
	}

	// Service rejects blank human_token without touching the store.
	svc, err := approval.NewService(&si15Store{}, approval.Config{
		RPID: "app.ql.example", RPOrigins: []string{"https://app.ql.example"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConsumeHumanToken(context.Background(), "cf_1", "ag_1", "   "); !errors.Is(err, approval.ErrHumanTokenInvalid) {
		t.Fatalf("blank human token err = %v, want ErrHumanTokenInvalid", err)
	}
}
