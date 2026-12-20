package tunnel_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ql/compute-lease/nodeagent/tunnel"
)

func validClientConfig(t *testing.T) tunnel.ClientConfig {
	t.Helper()
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "node.token")
	if err := tunnel.WriteTokenFile(tokenFile, "dev-node-token-0123456789"); err != nil {
		t.Fatalf("WriteTokenFile: %v", err)
	}
	caFile := filepath.Join(dir, "frps-ca.pem")
	if err := os.WriteFile(caFile, []byte("test-ca"), 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	return tunnel.ClientConfig{
		ServerAddr:    "127.0.0.1",
		ServerPort:    7000,
		TokenFile:     tokenFile,
		TrustedCAFile: caFile,
		ServerName:    "frps.dev.test",
		Leases: []tunnel.LeaseProxy{
			{LeaseID: "ls_AB12", Region: "cn-gd", LocalPort: 8443},
		},
	}
}

func TestLeaseDomainValidation(t *testing.T) {
	got, err := tunnel.LeaseDomain("ls_AB12", "cn-gd", "")
	if err != nil {
		t.Fatalf("LeaseDomain: %v", err)
	}
	if want := "ls-ab12.cn-gd.ep.ql.example"; got != want {
		t.Fatalf("LeaseDomain = %q, want %q", got, want)
	}
	got, err = tunnel.LeaseDomain("ls_AB12", "us-east", "dev.example.test")
	if err != nil || got != "ls-ab12.us-east.dev.example.test" {
		t.Fatalf("custom endpoint domain = %q, err=%v", got, err)
	}

	// v1.2 B1-06: pool deployment ids (pd_…) derive their endpoint domain the
	// same way — the tunnel operator still routes by SNI only and the label
	// mapping (lowercase, _ → -) is shared.
	got, err = tunnel.LeaseDomain("pd_ABCDEF123456GHIJ7890KLMNOP12", "cn-gd", "")
	if err != nil {
		t.Fatalf("LeaseDomain(pool deployment): %v", err)
	}
	if want := "pd-abcdef123456ghij7890klmnop12.cn-gd.ep.ql.example"; got != want {
		t.Fatalf("LeaseDomain(pool deployment) = %q, want %q", got, want)
	}

	bad := []struct {
		name          string
		lease, region string
		endpoint      string
	}{
		{"empty lease", "", "cn-gd", ""},
		{"lease slash", "ls/escape", "cn-gd", ""},
		{"lease trailing hyphen", "ls-", "cn-gd", ""},
		{"lease space", "ls abc", "cn-gd", ""},
		{"unknown region", "ls_ok", "zz-nowhere", ""},
		{"empty region", "ls_ok", "", ""},
		{"bad endpoint domain", "ls_ok", "cn-gd", "bad domain"},
		{"empty endpoint label", "ls_ok", "cn-gd", "ep..example"},
		{"too long", "ls_" + strings.Repeat("A", 60), "cn-gd", "ep." + strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + ".example"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tunnel.LeaseDomain(tc.lease, tc.region, tc.endpoint); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestBuildClientConfigEnforcesPassthroughSNI(t *testing.T) {
	cfg := validClientConfig(t)
	raw, err := tunnel.BuildClientConfig(cfg)
	if err != nil {
		t.Fatalf("BuildClientConfig: %v", err)
	}
	if strings.Contains(string(raw), "dev-node-token-0123456789") {
		t.Fatal("generated frpc config contains the per-node credential value")
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if doc["serverAddr"] != "127.0.0.1" || doc["serverPort"] != float64(7000) {
		t.Fatalf("server = %v:%v", doc["serverAddr"], doc["serverPort"])
	}
	auth, _ := doc["auth"].(map[string]any)
	if auth["method"] != "token" || auth["token"] != nil {
		t.Fatalf("auth must use token source and never inline token: %v", auth)
	}
	ts, _ := auth["tokenSource"].(map[string]any)
	file, _ := ts["file"].(map[string]any)
	if ts["type"] != "file" || file["path"] != cfg.TokenFile {
		t.Fatalf("tokenSource = %v", ts)
	}
	transport, _ := doc["transport"].(map[string]any)
	tlsDoc, _ := transport["tls"].(map[string]any)
	if tlsDoc["enable"] != true || tlsDoc["trustedCaFile"] != cfg.TrustedCAFile || tlsDoc["serverName"] != cfg.ServerName {
		t.Fatalf("transport.tls = %v", tlsDoc)
	}

	proxies, _ := doc["proxies"].([]any)
	if len(proxies) != 1 {
		t.Fatalf("proxies = %v", proxies)
	}
	proxy, _ := proxies[0].(map[string]any)
	if proxy["name"] != "ql-ls-ab12" || proxy["type"] != "https" || proxy["localIP"] != "127.0.0.1" ||
		proxy["localPort"] != float64(8443) {
		t.Fatalf("proxy = %v", proxy)
	}
	domains, _ := proxy["customDomains"].([]any)
	if len(domains) != 1 || domains[0] != "ls-ab12.cn-gd.ep.ql.example" {
		t.Fatalf("customDomains = %v", proxy["customDomains"])
	}
	for _, forbidden := range []string{"plugin", "remotePort", "subdomain", "httpUser", "httpPassword", "hostHeaderRewrite"} {
		if _, ok := proxy[forbidden]; ok {
			t.Errorf("proxy unexpectedly contains %q", forbidden)
		}
	}
	for _, forbidden := range []string{"vhostHTTPPort", "vhostHTTPSPort"} {
		if _, ok := doc[forbidden]; ok {
			t.Errorf("client config unexpectedly contains %q", forbidden)
		}
	}

	// System CA verification is also accepted, without trustedCaFile.
	cfg2 := cfg
	cfg2.TrustedCAFile = ""
	cfg2.UseSystemCA = true
	raw2, err := tunnel.BuildClientConfig(cfg2)
	if err != nil {
		t.Fatalf("BuildClientConfig system CA: %v", err)
	}
	var doc2 map[string]any
	if err := json.Unmarshal(raw2, &doc2); err != nil {
		t.Fatal(err)
	}
	tls2 := doc2["transport"].(map[string]any)["tls"].(map[string]any)
	if tls2["useSystemCa"] != true || tls2["trustedCaFile"] != nil {
		t.Fatalf("system CA config = %v", tls2)
	}
}

func TestBuildClientConfigRejectsInvalidInputs(t *testing.T) {
	base := validClientConfig(t)
	tests := []struct {
		name   string
		mutate func(*tunnel.ClientConfig)
	}{
		{"empty server addr", func(c *tunnel.ClientConfig) { c.ServerAddr = "" }},
		{"server addr scheme", func(c *tunnel.ClientConfig) { c.ServerAddr = "https://frps.example" }},
		{"server addr space", func(c *tunnel.ClientConfig) { c.ServerAddr = "frps example" }},
		{"server port zero", func(c *tunnel.ClientConfig) { c.ServerPort = 0 }},
		{"server port high", func(c *tunnel.ClientConfig) { c.ServerPort = 70000 }},
		{"empty token file", func(c *tunnel.ClientConfig) { c.TokenFile = "" }},
		{"relative token file", func(c *tunnel.ClientConfig) { c.TokenFile = "token" }},
		{"no tls trust", func(c *tunnel.ClientConfig) { c.TrustedCAFile = ""; c.UseSystemCA = false }},
		{"relative ca file", func(c *tunnel.ClientConfig) { c.TrustedCAFile = "ca.pem" }},
		{"bad server name", func(c *tunnel.ClientConfig) { c.ServerName = "bad name" }},
		{"bad endpoint domain", func(c *tunnel.ClientConfig) { c.EndpointDomain = "bad domain" }},
		{"lease no id", func(c *tunnel.ClientConfig) { c.Leases[0].LeaseID = "" }},
		{"lease unknown region", func(c *tunnel.ClientConfig) { c.Leases[0].Region = "zz-nowhere" }},
		{"lease port zero", func(c *tunnel.ClientConfig) { c.Leases[0].LocalPort = 0 }},
		{"lease port high", func(c *tunnel.ClientConfig) { c.Leases[0].LocalPort = 70000 }},
		{"lease non-loopback local ip", func(c *tunnel.ClientConfig) { c.Leases[0].LocalIP = "10.0.0.5" }},
		{"duplicate lease", func(c *tunnel.ClientConfig) { c.Leases = append(c.Leases, c.Leases[0]) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.Leases = append([]tunnel.LeaseProxy(nil), base.Leases...)
			tc.mutate(&cfg)
			if _, err := tunnel.BuildClientConfig(cfg); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestWriteClientConfigAtomicAndSecure(t *testing.T) {
	cfg := validClientConfig(t)
	path := filepath.Join(t.TempDir(), "frpc.json")
	if err := tunnel.WriteClientConfig(path, cfg); err != nil {
		t.Fatalf("WriteClientConfig: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("config permissions = %o, want 0600", info.Mode().Perm())
	}
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want, err := tunnel.BuildClientConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(want) {
		t.Fatal("written config does not match BuildClientConfig")
	}

	// Updating overwrites atomically and keeps 0600 permissions.
	cfg.Leases[0].LocalPort = 9443
	if err := tunnel.WriteClientConfig(path, cfg); err != nil {
		t.Fatalf("WriteClientConfig update: %v", err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updated), `"localPort": 9443`) {
		t.Fatalf("updated config missing new port: %s", updated)
	}
	info, _ = os.Stat(path)
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("updated config permissions = %o, want 0600", info.Mode().Perm())
	}

	// Invalid config must leave the existing file untouched.
	bad := cfg
	bad.ServerAddr = ""
	if err := tunnel.WriteClientConfig(path, bad); err == nil {
		t.Fatal("WriteClientConfig accepted invalid config")
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(updated) {
		t.Fatal("failed write modified existing config")
	}

	if err := tunnel.WriteClientConfig("", cfg); err == nil || !errors.Is(err, tunnel.ErrInvalidConfig) {
		t.Fatalf("empty path error = %v", err)
	}
	if err := tunnel.WriteClientConfig(filepath.Join(t.TempDir(), "missing", "frpc.json"), cfg); err == nil {
		t.Fatal("WriteClientConfig succeeded with missing parent directory")
	}
}

func TestWriteTokenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.token")
	if err := tunnel.WriteTokenFile(path, "node-credential-0123456789"); err != nil {
		t.Fatalf("WriteTokenFile: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("token file permissions = %o, want 0600", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(path)
	if string(raw) != "node-credential-0123456789" {
		t.Fatalf("token content = %q", raw)
	}
	if err := tunnel.WriteTokenFile(path, "node-credential-0123456789"); err == nil {
		t.Fatal("WriteTokenFile overwrote an existing credential file")
	}
	for _, bad := range []string{"", "short", "has space inside", "has\nnewline", strings.Repeat("a", 4096)} {
		if err := tunnel.WriteTokenFile(filepath.Join(t.TempDir(), "bad.token"), bad); err == nil {
			t.Errorf("WriteTokenFile accepted invalid token %q", bad)
		}
	}
}
