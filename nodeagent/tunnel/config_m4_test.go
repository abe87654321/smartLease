package tunnel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func brokerClientConfig(t *testing.T) ClientConfig {
	t.Helper()
	dir := t.TempDir()
	return ClientConfig{
		ServerAddr: "frps.example.test", ServerPort: 7000,
		TrustedCAFile: filepath.Join(dir, "ca.pem"),
		NodeID:        "nd_test", NodeToken: "qft_node_token_0123456789",
		ClientCertFile: filepath.Join(dir, "node.crt"),
		ClientKeyFile:  filepath.Join(dir, "node.key"),
		Leases:         []LeaseProxy{{LeaseID: "ls_abc", Region: "cn-gd", LocalPort: 4443}},
	}
}

func TestBuildClientConfigBrokerModeMetadataAndMTLS(t *testing.T) {
	cfg := brokerClientConfig(t)
	raw, err := BuildClientConfig(cfg)
	if err != nil {
		t.Fatalf("BuildClientConfig: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	metas, ok := doc["metadatas"].(map[string]any)
	if !ok || metas["ql_node_id"] != "nd_test" || metas["ql_node_token"] != "qft_node_token_0123456789" {
		t.Fatalf("metadatas = %v", doc["metadatas"])
	}
	auth := doc["auth"].(map[string]any)
	if auth["method"] != "token" {
		t.Fatalf("auth = %v", auth)
	}
	if _, ok := auth["token"]; ok {
		t.Fatalf("broker auth unexpectedly inlines a token: %v", auth)
	}
	if _, ok := auth["tokenSource"]; ok {
		t.Fatalf("broker auth unexpectedly uses a shared tokenSource: %v", auth)
	}
	transport := doc["transport"].(map[string]any)
	if transport["heartbeatInterval"] != float64(15) || transport["heartbeatTimeout"] != float64(45) {
		t.Fatalf("broker heartbeat settings = %v", transport)
	}
	tlsDoc := transport["tls"].(map[string]any)
	if tlsDoc["certFile"] != cfg.ClientCertFile || tlsDoc["keyFile"] != cfg.ClientKeyFile ||
		tlsDoc["trustedCaFile"] != cfg.TrustedCAFile || tlsDoc["enable"] != true {
		t.Fatalf("broker transport.tls = %v", tlsDoc)
	}
}

func TestBuildClientConfigDevModeUnchanged(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "node.token")
	cfg := ClientConfig{
		ServerAddr: "frps.example.test", ServerPort: 7000,
		TokenFile: tokenFile, TrustedCAFile: filepath.Join(dir, "ca.pem"),
		Leases: []LeaseProxy{{LeaseID: "ls_abc", Region: "cn-gd", LocalPort: 4443}},
	}
	raw, err := BuildClientConfig(cfg)
	if err != nil {
		t.Fatalf("BuildClientConfig: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if _, ok := doc["metadatas"]; ok {
		t.Fatalf("dev config unexpectedly carries metadatas: %s", raw)
	}
	auth := doc["auth"].(map[string]any)
	ts, ok := auth["tokenSource"].(map[string]any)
	if !ok || ts["type"] != "file" {
		t.Fatalf("dev auth = %v", auth)
	}
	if transport := doc["transport"].(map[string]any); transport["heartbeatInterval"] != nil {
		t.Fatalf("dev transport unexpectedly carries heartbeat settings: %v", transport)
	}
}

func TestBuildClientConfigBrokerModeRejectsPartialOrUnsafeConfig(t *testing.T) {
	base := brokerClientConfig(t)
	cases := map[string]func(*ClientConfig){
		"token without node":   func(c *ClientConfig) { c.NodeID = "" },
		"node without token":   func(c *ClientConfig) { c.NodeToken = "" },
		"bad node id":          func(c *ClientConfig) { c.NodeID = "BAD NODE" },
		"short token":          func(c *ClientConfig) { c.NodeToken = "qft_short" },
		"token bad chars":      func(c *ClientConfig) { c.NodeToken = "qft_token with spaces 0123456789" },
		"missing prefix":       func(c *ClientConfig) { c.NodeToken = "node_token_0123456789" },
		"missing client cert":  func(c *ClientConfig) { c.ClientCertFile = "" },
		"missing client key":   func(c *ClientConfig) { c.ClientKeyFile = "" },
		"relative client cert": func(c *ClientConfig) { c.ClientCertFile = "node.crt" },
		"relative client key":  func(c *ClientConfig) { c.ClientKeyFile = "node.key" },
		"token file in broker": func(c *ClientConfig) { c.TokenFile = filepath.Join(t.TempDir(), "token") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := base
			mutate(&c)
			if _, err := BuildClientConfig(c); err == nil {
				t.Fatalf("BuildClientConfig accepted %+v", c)
			}
		})
	}
	// Client certificate files without broker metadata are also rejected.
	dev := ClientConfig{
		ServerAddr: "frps.example.test", ServerPort: 7000,
		TokenFile: filepath.Join(t.TempDir(), "token"), TrustedCAFile: filepath.Join(t.TempDir(), "ca.pem"),
		ClientCertFile: base.ClientCertFile, ClientKeyFile: base.ClientKeyFile,
	}
	if _, err := BuildClientConfig(dev); err == nil {
		t.Fatal("BuildClientConfig accepted mTLS cert files without broker metadata")
	}
}

func TestWriteTokenFileReplacingRotatesCredential(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.token")
	if err := WriteTokenFile(path, "node-credential-old-0123456789"); err != nil {
		t.Fatalf("WriteTokenFile: %v", err)
	}
	if err := WriteTokenFileReplacing(path, "qft_node_credential_new_0123456789"); err != nil {
		t.Fatalf("WriteTokenFileReplacing: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "qft_node_credential_new_0123456789" {
		t.Fatalf("token file = %q", raw)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("token file mode = %o, want 0600", info.Mode().Perm())
		}
	}
	if err := WriteTokenFileReplacing(path, "short"); err == nil {
		t.Fatal("WriteTokenFileReplacing accepted a short token")
	}
}
