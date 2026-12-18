package tests

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A1-14 acceptance: docker-compose defines the pinned dev frps container with
// SNI passthrough (vhostHTTPSPort), forced TLS on the frpc link, and a
// credential supplied from the environment rather than committed in the repo.
func TestA114DevComposeHasFRPS(t *testing.T) {
	root := filepath.Join("..")
	compose, err := os.ReadFile(filepath.Join(root, "docker-compose.yml"))
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	text := string(compose)
	for _, needle := range []string{
		"frps:",
		"ghcr.io/fatedier/frps:v0.72.1",
		"deploy/dev/frps/frps.toml",
		"8443:8443",
	} {
		if !strings.Contains(text, needle) {
			t.Errorf("docker-compose.yml missing %q", needle)
		}
	}

	frpsCfg, err := os.ReadFile(filepath.Join(root, "deploy", "dev", "frps", "frps.toml"))
	if err != nil {
		t.Fatalf("read dev frps config: %v", err)
	}
	cfgText := string(frpsCfg)
	for _, needle := range []string{
		"bindPort = 7000",
		"vhostHTTPSPort = 8443",
		"transport.tls.force = true",
		"auth.method = \"token\"",
		".Envs.FRP_DEV_TOKEN",
	} {
		if !strings.Contains(cfgText, needle) {
			t.Errorf("dev frps config missing %q", needle)
		}
	}
	for _, line := range strings.Split(cfgText, "\n") {
		active := strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if strings.HasPrefix(active, "vhostHTTPPort") {
			t.Error("dev frps config must not enable plaintext HTTP vhost routing")
		}
	}
}
