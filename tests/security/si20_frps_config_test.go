package security

import (
	"regexp"
	"strings"
	"testing"
)

var si20PlaintextVhostHTTPPort = regexp.MustCompile(`(?im)^\s*vhostHTTPPort\s*=`)

// TestSec_SI20_FrpsConfigNoPlaintextVhost pins hard rule 11 / SI-20 at the
// deployment-config layer: frps must never expose the plaintext HTTP vhost
// listener, must keep TLS forced on the frpc link, and the production example
// must keep mTLS client-cert verification + the Login/NewProxy/Ping plugin
// with no shared auth token (audit M4).
func TestSec_SI20_FrpsConfigNoPlaintextVhost(t *testing.T) {
	files := map[string]string{
		"dev":  si42Read(t, "deploy/dev/frps/frps.toml"),
		"prod": si42Read(t, "deploy/prod/frps/frps.example.toml"),
	}
	for name, txt := range files {
		if si20PlaintextVhostHTTPPort.MatchString(txt) {
			t.Errorf("%s frps config enables plaintext vhostHTTPPort (hard rule 11)", name)
		}
		if !strings.Contains(txt, "vhostHTTPSPort") {
			t.Errorf("%s frps config missing vhostHTTPSPort (SNI passthrough listener)", name)
		}
		if !strings.Contains(txt, "transport.tls.force = true") {
			t.Errorf("%s frps config must force TLS on the frpc link", name)
		}
	}
	prod := files["prod"]
	for _, want := range []string{
		`auth.token = ""`,
		"transport.tls.certFile",
		"transport.tls.keyFile",
		"transport.tls.trustedCaFile",
		"[[httpPlugins]]",
		`ops = ["Login", "NewProxy", "Ping"]`,
	} {
		if !strings.Contains(prod, want) {
			t.Errorf("prod frps example missing %q", want)
		}
	}
	// Never ship the dev shared token as the production auth token.
	if strings.Contains(prod, "FRP_DEV_TOKEN") {
		t.Error("prod frps example must not reference the dev shared token")
	}
	compose := si42Read(t, "docker-compose.yml")
	if !strings.Contains(compose, "ghcr.io/fatedier/frps:v0.72.1") {
		t.Error("docker-compose frps image must stay pinned to v0.72.1")
	}
	if si20PlaintextVhostHTTPPort.MatchString(compose) {
		t.Error("docker-compose enables a plaintext frps vhostHTTPPort")
	}
}
