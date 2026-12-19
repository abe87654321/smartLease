package butler

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestFileStoreRoundTripAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "butler", "credentials.json")
	store := NewFileStore(path)

	if _, err := store.Get("current"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("missing Get error = %v", err)
	}
	if err := store.Set("current", "ag_1"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if err := store.Set("agent:ag_1", `{"secret":"value"}`); err != nil {
		t.Fatalf("Set second: %v", err)
	}
	reopened := NewFileStore(path)
	if got, err := reopened.Get("current"); err != nil || got != "ag_1" {
		t.Fatalf("Get current = %q err=%v", got, err)
	}
	if got, err := reopened.Get("agent:ag_1"); err != nil || got != `{"secret":"value"}` {
		t.Fatalf("Get agent = %q err=%v", got, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("credentials file mode = %o, want 0600", info.Mode().Perm())
		}
		dirInfo, err := os.Stat(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		if dirInfo.Mode().Perm() != 0o700 {
			t.Errorf("config dir mode = %o, want 0700", dirInfo.Mode().Perm())
		}
	}
	if err := reopened.Delete("current"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := reopened.Get("current"); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("deleted Get error = %v", err)
	}
	if err := reopened.Delete("missing"); err != nil {
		t.Fatalf("Delete missing: %v", err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get("current"); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("corrupt file error = %v", err)
	}
}

func TestOpenSecretStoreFileEnv(t *testing.T) {
	xdg := t.TempDir()
	env := map[string]string{
		"XDG_CONFIG_HOME": xdg,
		"BUTLER_KEYCHAIN": "file",
	}
	getenv := func(k string) string { return env[k] }
	store, err := OpenSecretStore(getenv)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Set("current", "ag_env"); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if _, err := os.Stat(filepath.Join(xdg, "butler", "credentials.json")); err != nil {
		t.Fatalf("expected fallback file: %v", err)
	}

	// A persisted store-mode=file keeps choosing the file store even without
	// the env override, so concurrent processes never use different locks.
	if err := os.WriteFile(filepath.Join(xdg, "butler", "store-mode"), []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err = OpenSecretStore(func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return xdg
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.(*FileStore); !ok {
		t.Fatalf("store mode marker not honored, got %T", store)
	}
}

func TestDefaultConfigDirNeverFallsBackToWorkingDirectory(t *testing.T) {
	if _, err := defaultConfigDir(func(string) string { return "" }); err == nil {
		// On hosts with a real user config dir this is valid only if it is
		// absolute; it must never be "." or relative.
		dir, _ := defaultConfigDir(func(string) string { return "" })
		if !filepath.IsAbs(dir) {
			t.Fatalf("defaultConfigDir returned non-absolute path %q", dir)
		}
	}
	if _, err := defaultConfigDir(func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return "relative/config"
		}
		return ""
	}); err == nil {
		t.Fatal("defaultConfigDir accepted relative XDG_CONFIG_HOME")
	}
	// OpenSecretStore must reject a relative config dir instead of writing
	// credentials into the working directory.
	if _, err := OpenSecretStore(func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return ".butler-parent"
		}
		return ""
	}); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("OpenSecretStore relative XDG error = %v", err)
	}
}

func TestLoadOrCreateConfigTokenGeneratesPersistsAndReuses(t *testing.T) {
	xdg := t.TempDir()
	getenv := func(k string) string {
		if k == "XDG_CONFIG_HOME" {
			return xdg
		}
		return ""
	}
	token, err := LoadOrCreateConfigToken(getenv, "mcp-http-token")
	if err != nil || len(token) < 32 {
		t.Fatalf("first token = %q err=%v", token, err)
	}
	again, err := LoadOrCreateConfigToken(getenv, "mcp-http-token")
	if err != nil || again != token {
		t.Fatalf("reused token = %q err=%v, want same", again, err)
	}
	path := filepath.Join(xdg, "butler", "mcp-http-token")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("token file stat = %v err=%v, want 0600", info, err)
		}
	}
	if _, err := LoadOrCreateConfigToken(func(string) string { return "relative" }, "mcp-http-token"); err == nil {
		t.Fatal("LoadOrCreateConfigToken accepted relative config dir")
	}
}

func TestCredentialsStoreRejectsMissingAndCorrupt(t *testing.T) {
	store := NewFileStore(filepath.Join(t.TempDir(), "credentials.json"))
	if _, err := loadCurrentCredentials(store); err == nil || !strings.Contains(err.Error(), "not logged in") {
		t.Fatalf("missing creds error = %v", err)
	}
	if err := store.Set("current", "ag_bad"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCurrentCredentials(store); err == nil || !strings.Contains(err.Error(), "not logged in") {
		t.Fatalf("missing agent creds error = %v", err)
	}
	if err := store.Set("agent:ag_bad", "corrupt"); err != nil {
		t.Fatal(err)
	}
	if err := store.Set("current", "ag_bad"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCurrentCredentials(store); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("corrupt creds error = %v", err)
	}
}
