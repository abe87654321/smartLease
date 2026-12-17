package tests

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A0-01 acceptance: the repository skeleton has the required build entry
// points, the dev Postgres compose file, and CI wired to `make check`.
func TestA001RepoScaffold(t *testing.T) {
	root := filepath.Join("..")

	t.Run("makefile targets", func(t *testing.T) {
		body, err := os.ReadFile(filepath.Join(root, "Makefile"))
		if err != nil {
			t.Fatalf("read Makefile: %v", err)
		}
		text := string(body)
		for _, target := range []string{"gen", "lint", "test", "test-int", "test-sec", "check", "dev"} {
			if !strings.Contains(text, "\n"+target+":") && !strings.HasPrefix(text, target+":") {
				t.Errorf("Makefile missing target %q", target)
			}
		}
		for _, tool := range []string{"gofmt", "vet ./...", "staticcheck", "govulncheck"} {
			if !strings.Contains(text, tool) {
				t.Errorf("Makefile lint target missing %q", tool)
			}
		}
	})

	t.Run("docker compose postgres", func(t *testing.T) {
		body, err := os.ReadFile(filepath.Join(root, "docker-compose.yml"))
		if err != nil {
			t.Fatalf("read docker-compose.yml: %v", err)
		}
		text := string(body)
		if !strings.Contains(text, "postgres:") {
			t.Error("docker-compose.yml missing postgres service")
		}
		if !strings.Contains(text, "postgres:16") {
			t.Error("docker-compose.yml must pin PostgreSQL 16")
		}
	})

	t.Run("ci runs make check", func(t *testing.T) {
		body, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "ci.yml"))
		if err != nil {
			t.Fatalf("read ci.yml: %v", err)
		}
		if !strings.Contains(string(body), "make check") {
			t.Error("CI workflow must run `make check`")
		}
	})
}
