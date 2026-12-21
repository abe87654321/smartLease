package apierr

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestCodesMatchSpecAndOpenAPI(t *testing.T) {
	want := []string{
		"UNAUTHENTICATED",
		"INVALID_SIGNATURE",
		"REPLAYED_REQUEST",
		"CLOCK_SKEW",
		"TOKEN_EXPIRED",
		"AGENT_FROZEN",
		"AGENT_REVOKED",
		"FORBIDDEN_SCOPE",
		"HUMAN_APPROVAL_REQUIRED",
		"CONFIRMATION_EXPIRED",
		"CONFIRMATION_MISMATCH",
		"IDEMPOTENCY_KEY_REQUIRED",
		"IDEMPOTENCY_KEY_REUSED",
		"INSUFFICIENT_BALANCE",
		"OVER_PER_LEASE_CAP",
		"OVER_MONTHLY_CAP",
		"MAX_CONCURRENT_LEASES",
		"CAP_REACHED",
		"LEASE_SUSPENDED",
		"REGION_MISMATCH",
		"REGION_DISABLED",
		"WORKLOAD_DOES_NOT_FIT",
		"NO_CAPACITY",
		"INVALID_STATE_TRANSITION",
		"CONTRACT_SIGNATURE_INVALID",
		"DRAFT_EXPIRED",
		"WEBHOOK_URL_REJECTED",
		"RATE_LIMITED",
		"NODE_DRAINING",
		"INTERNAL",
	}

	got := AllCodes()
	if len(got) != len(want) {
		t.Fatalf("AllCodes() returned %d codes, want %d: %v", len(got), len(want), got)
	}
	seen := make(map[Code]bool, len(got))
	for i, code := range got {
		if string(code) != want[i] {
			t.Errorf("AllCodes()[%d] = %q, want %q", i, code, want[i])
		}
		if seen[code] {
			t.Errorf("duplicate code %q", code)
		}
		seen[code] = true
		if !Known(code) {
			t.Errorf("Known(%q) = false", code)
		}
		status := DefaultHTTP(code)
		if status < 400 || status > 599 {
			t.Errorf("DefaultHTTP(%q) = %d, want 4xx/5xx", code, status)
		}
	}
	if Known("NOT_A_REAL_CODE") {
		t.Error("Known returned true for an unknown code")
	}
	if status := DefaultHTTP(Code("NOT_A_REAL_CODE")); status != 0 {
		t.Errorf("DefaultHTTP(unknown) = %d, want 0", status)
	}

	body, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read api/openapi.yaml: %v", err)
	}
	// Parse the ApiError.code enum block explicitly and require a two-way
	// match, so a code missing from codes.go is caught too. Normalise
	// line endings first: the working tree may carry CRLF (autocrlf).
	spec := strings.ReplaceAll(string(body), "\r\n", "\n")
	start := strings.Index(spec, "\n    ApiError:\n")
	if start < 0 {
		t.Fatal("api/openapi.yaml missing ApiError schema")
	}
	rest := spec[start+1:]
	end := strings.Index(rest, "\n    ErrorResponse:\n")
	if end < 0 {
		t.Fatal("api/openapi.yaml missing ErrorResponse schema after ApiError")
	}
	enumBlock := rest[:end]
	enumMatches := regexp.MustCompile(`(?m)^\s+- ([A-Z][A-Z0-9_]+)\s*$`).FindAllStringSubmatch(enumBlock, -1)
	specCodes := make(map[string]bool, len(enumMatches))
	for _, m := range enumMatches {
		specCodes[m[1]] = true
	}
	if len(specCodes) != len(want) {
		t.Errorf("api/openapi.yaml ApiError.code enum has %d unique codes, want %d", len(specCodes), len(want))
	}
	for _, code := range want {
		if !specCodes[code] {
			t.Errorf("api/openapi.yaml ApiError.code enum missing %q", code)
		}
	}
	for code := range specCodes {
		if !Known(Code(code)) {
			t.Errorf("api/openapi.yaml ApiError.code has %q but codes.go does not", code)
		}
	}
}
