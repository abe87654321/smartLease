package tests

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A0-05 acceptance: the v1 OpenAPI skeleton covers the read/auth surface and
// carries typed Money and Error schemas.
func TestA005OpenAPISkeleton(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read api/openapi.yaml: %v", err)
	}
	spec := string(body)
	for _, want := range []string{
		"openapi: 3.1.0",
		"/v1/oauth/device:",
		"/v1/oauth/token:",
		"/v1/oauth/refresh:",
		"/v1/auth/agents:",
		"/v1/auth/agents/{id}:",
		"/v1/catalog/models:",
		"/v1/catalog/machines:",
		"/v1/catalog/recipes:",
		"/v1/catalog/benchmarks:",
		"/v1/token-market/catalog:",
		"/v1/quotes/deploy:",
		"/v1/quotes/lease:",
		"/v1/wallet:",
		"/v1/wallet/transactions:",
		"/v1/reports/ask:",
		"/v1/reports/summary:",
		"/v1/reports/usage:",
		"/v1/reports/cost:",
		"/v1/reports/performance:",
		"/v1/reports/sla:",
		"/v1/reports/anomalies:",
		"X-QL-Agent-Sig",
		"Money:",
		"ErrorResponse:",
		"spec_version:",
		"bearerAuth:",
		"agentSignature:",
	} {
		if !strings.Contains(spec, want) {
			t.Errorf("api/openapi.yaml missing %q", want)
		}
	}
	if _, err := os.Stat(filepath.Join("..", "api", "api.gen.go")); err != nil {
		t.Fatalf("generated api/api.gen.go missing (run make gen): %v", err)
	}
}
