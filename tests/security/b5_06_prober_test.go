package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SI-43 (B5-06 follow-up): the prober fails closed on non-https node URLs
// (hard rule 11: session keys are only presented to the node gateway over
// TLS), requires a >=32-byte prompt seed, and only probes recipes configured
// with pool keys for every identity. The OpenAPI additive aiming field is
// pinned on the request schema and generated type.
func TestSec_B506_ProberHTTPSStrongSeedAndTargetFilter(t *testing.T) {
	read := func(parts ...string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(append([]string{"..", ".."}, parts...)...))
		if err != nil {
			t.Fatalf("read %v: %v", parts, err)
		}
		return string(raw)
	}
	client := read("internal", "prober", "client.go")
	if !strings.Contains(client, `parsedURL.Scheme != "https"`) {
		t.Error("prober Check must reject a non-https NodeURL before any request")
	}
	config := read("internal", "prober", "config.go")
	if !strings.Contains(config, "len(seed) < 32") {
		t.Error("prober config must require a >=32-byte prompt seed")
	}
	main := read("cmd", "prober", "main.go")
	if !strings.Contains(main, "allowedRecipes[row.RecipeID]") {
		t.Error("prober listTargets must filter deployments to recipes with configured pool keys")
	}
	openapi := read("api", "openapi.yaml")
	start := strings.Index(openapi, "    TokenSessionCreateRequest:")
	if start < 0 {
		t.Fatal("openapi.yaml: TokenSessionCreateRequest missing")
	}
	end := strings.Index(openapi[start:], "\n    TokenSessionResponse:")
	if end < 0 {
		t.Fatal("openapi.yaml: TokenSessionCreateRequest boundary unreadable")
	}
	section := openapi[start : start+end]
	if !strings.Contains(section, "deployment_id:") || !strings.Contains(section, "required: [pool_key]") {
		t.Error("openapi.yaml: TokenSessionCreateRequest must keep deployment_id optional (required remains pool_key)")
	}
	gen := read("api", "api.gen.go")
	i := strings.Index(gen, "type TokenSessionCreateRequest struct")
	if i < 0 {
		t.Fatal("api.gen.go: TokenSessionCreateRequest missing")
	}
	reqClose := strings.Index(gen[i:], "\n}")
	if reqClose < 0 {
		t.Fatal("api.gen.go: TokenSessionCreateRequest struct unreadable")
	}
	if !strings.Contains(gen[i:i+reqClose], "DeploymentId *string") &&
		!strings.Contains(gen[i:i+reqClose], "DeploymentId openapi_types.UUID") &&
		!strings.Contains(gen[i:i+reqClose], "DeploymentId string") {
		t.Errorf("api.gen.go: TokenSessionCreateRequest lacks the generated DeploymentId field: %s", gen[i:i+reqClose])
	}
}
