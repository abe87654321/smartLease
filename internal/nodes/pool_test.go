package nodes

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ql/compute-lease/nodeagent/tunnel"
)

// TestPoolDeploymentIDPattern pins the caller-supplied id shape and the
// length cap. The id is mapped to the per-deployment SNI label by the
// tunnel (lowercase, `_` -> `-`, label capped at 63 chars) and reused in
// the supervisor's Docker container name ("ql-"+id, Docker's 128-char
// limit), so it must be a DNS-label-safe id of at most 63 chars total:
// `pd_` + lowercase/digit/hyphen body with an alphanumeric first and last
// char (generated ids are 29 chars).
func TestPoolDeploymentIDPattern(t *testing.T) {
	ok := []string{
		"pd_custom1",
		"pd_a", // 4 total: the minimum
		"pd_2tail-ok9",
		"pd_ab3-9",
		"pd_" + strings.Repeat("a", 60),     // 63 total: the cap
		"pd_" + strings.Repeat("2", 26),     // generated-id shape (29 total)
		"pd_0123456789abcdefghijklmnopqrst", // digits ok
	}
	bad := []string{
		"ls_notapoolid",                  // wrong prefix
		"PD_custom1",                     // prefix must be lowercase
		"pd_UPPER1",                      // uppercase body char
		"pd_",                            // empty body
		"pd_-leadinghyphen",              // first body char must be alphanumeric
		"pd_trailing-",                   // last body char must be alphanumeric
		"pd_a_b",                         // underscore not allowed in the body
		"pd_" + strings.Repeat("a", 61),  // 64 total: exceeds the DNS label cap
		"pd_" + strings.Repeat("a", 127), // the pre-B1-06 131-char limit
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
	// Boundary: 63 accepted, 64 rejected, and the longest allowed id keeps
	// the supervisor container name inside Docker's 128-char limit.
	id63 := "pd_" + strings.Repeat("a", 60)
	if len(id63) != 63 || !poolDeploymentIDPattern.MatchString(id63) {
		t.Error("63-char id should be accepted")
	}
	id64 := "pd_" + strings.Repeat("a", 61)
	if len(id64) != 64 || poolDeploymentIDPattern.MatchString(id64) {
		t.Error("64-char id should be rejected")
	}
	const dockerNameLimit = 128
	if n := len("ql-" + id63); n > dockerNameLimit {
		t.Errorf("longest allowed id yields container name of %d chars, want <= %d", n, dockerNameLimit)
	}
}

// TestPoolDeploymentIDDNSLabelSafe is the cross-layer pin: every id the
// nodes pattern accepts — including the 63-char boundary and the generated
// scheme — must survive the tunnel's LeaseLabel/LeaseDomain mapping, which
// builds the SNI label the frpc proxy and the node gateway use and caps
// labels at 63 chars.
func TestPoolDeploymentIDDNSLabelSafe(t *testing.T) {
	ids := []string{
		"pd_a",
		"pd_custom1",
		"pd_" + strings.Repeat("a", 60), // 63 total: the boundary
	}
	for i := 0; i < 5; i++ {
		id, err := newPoolDeploymentID(time.Now())
		if err != nil {
			t.Fatalf("newPoolDeploymentID: %v", err)
		}
		ids = append(ids, id)
	}
	for _, id := range ids {
		if !poolDeploymentIDPattern.MatchString(id) {
			t.Fatalf("precondition: pattern rejects %q", id)
		}
		label, err := tunnel.LeaseLabel(id)
		if err != nil {
			t.Fatalf("tunnel.LeaseLabel(%q): %v", id, err)
		}
		if len(label) > 63 {
			t.Fatalf("label %q is %d chars, want <= 63", label, len(label))
		}
		if want := "pd-" + strings.TrimPrefix(id, "pd_"); label != want {
			t.Fatalf("label for %q = %q, want %q", id, label, want)
		}
		domain, err := tunnel.LeaseDomain(id, "cn-gd", "")
		if err != nil {
			t.Fatalf("tunnel.LeaseDomain(%q, cn-gd): %v", id, err)
		}
		if want := label + ".cn-gd." + tunnel.DefaultEndpointDomain; domain != want {
			t.Fatalf("domain for %q = %q, want %q", id, domain, want)
		}
	}
}

// TestNewPoolDeploymentID pins the generated id scheme: 'pd_' + 26 unpadded
// lowercase base32 chars (29 total), so it is always within the caller-id
// cap and DNS-label safe.
func TestNewPoolDeploymentID(t *testing.T) {
	now := time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC)
	id, err := newPoolDeploymentID(now)
	if err != nil {
		t.Fatalf("newPoolDeploymentID: %v", err)
	}
	if !strings.HasPrefix(id, PoolDeploymentIDPrefix) || len(id) != 29 {
		t.Fatalf("generated id = %q, want pd_ + 26 chars", id)
	}
	if !regexp.MustCompile(`^pd_[a-z2-7]{26}$`).MatchString(id) {
		t.Fatalf("generated id body is not unpadded lowercase base32: %q", id)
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
