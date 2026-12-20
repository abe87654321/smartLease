package nodes

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestPoolDeploymentIDPattern pins the caller-supplied id shape and the
// length cap: the id is used verbatim in the supervisor's Docker container
// name ("ql-"+id, Docker's 128-char limit) and the per-deployment SNI label,
// so it must stay short (generated ids are 29 chars).
func TestPoolDeploymentIDPattern(t *testing.T) {
	ok := []string{
		"pd_CUSTOM1",
		"pd_a",
		"pd_2tail-OK_9",
		"pd_" + strings.Repeat("a", 61), // 64 total: the cap
		"pd_" + strings.Repeat("2", 26), // generated-id shape (29 total)
		"pd_Ab3-_9",
	}
	bad := []string{
		"ls_notapoolid",                  // wrong prefix
		"pd_",                            // empty body
		"pd_-leadinghyphen",              // first char must be alphanumeric
		"pd_" + strings.Repeat("a", 62),  // 65 total: exceeds the cap
		"pd_" + strings.Repeat("a", 127), // the old 131-char limit: "ql-"+id would exceed Docker's 128
		"pd space in id",
		"pd/slash",
	}
	for _, id := range ok {
		if !poolDeploymentIDPattern.MatchString(id) {
			t.Errorf("pattern rejects valid id %q (len %d)", id, len(id))
		}
	}
	for _, id := range bad {
		if poolDeploymentIDPattern.MatchString(id) {
			t.Errorf("pattern accepts invalid id %q (len %d)", id, len(id))
		}
	}
	// Boundary: 64 accepted, 65 rejected, and the longest allowed id keeps
	// the supervisor container name inside Docker's 128-char limit.
	id64 := "pd_" + strings.Repeat("a", 61)
	if len(id64) != 64 || !poolDeploymentIDPattern.MatchString(id64) {
		t.Error("64-char id should be accepted")
	}
	id65 := "pd_" + strings.Repeat("a", 62)
	if len(id65) != 65 || poolDeploymentIDPattern.MatchString(id65) {
		t.Error("65-char id should be rejected")
	}
	const dockerNameLimit = 128
	if n := len("ql-" + id64); n > dockerNameLimit {
		t.Errorf("longest allowed id yields container name of %d chars, want <= %d", n, dockerNameLimit)
	}
}

// TestNewPoolDeploymentID pins the generated id scheme: 'pd_' + 26 unpadded
// base32 chars (29 total), so it is always within the caller-id cap.
func TestNewPoolDeploymentID(t *testing.T) {
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	id, err := newPoolDeploymentID(now)
	if err != nil {
		t.Fatalf("newPoolDeploymentID: %v", err)
	}
	if !strings.HasPrefix(id, PoolDeploymentIDPrefix) || len(id) != 29 {
		t.Fatalf("generated id = %q, want pd_ + 26 chars", id)
	}
	if !regexp.MustCompile(`^pd_[A-Z2-7]{26}$`).MatchString(id) {
		t.Fatalf("generated id body is not unpadded base32: %q", id)
	}
	if !poolDeploymentIDPattern.MatchString(id) {
		t.Fatalf("generated id fails the id pattern: %q", id)
	}
	// Two draws differ (random suffix).
	again, err := newPoolDeploymentID(now)
	if err != nil {
		t.Fatal(err)
	}
	if id == again {
		t.Fatalf("two generated ids are identical: %q", id)
	}
}
