package butler

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LoadOrCreateConfigToken loads a local bearer token from the butler config
// directory (same directory as credentials), generating a random 32-byte token
// on first run with 0600 permissions/user-only ACL. It is used for local
// transports such as MCP HTTP that must authenticate local callers (audit M7).
func LoadOrCreateConfigToken(getenv func(string) string, name string) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	name = strings.TrimSpace(name)
	if name == "" || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return "", errors.New("butler: invalid local token name")
	}
	dir, err := defaultConfigDir(getenv)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("butler: create config directory: %w", err)
	}
	if err := securePath(dir, true); err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	if token, err := readConfigToken(path); err == nil {
		return token, nil
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("butler: generate local token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		// Another process may have created it concurrently; re-read if valid.
		if errors.Is(err, os.ErrExist) {
			return readConfigToken(path)
		}
		return "", fmt.Errorf("butler: create local token: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()
	if _, err := f.WriteString(token); err != nil {
		return "", fmt.Errorf("butler: write local token: %w", err)
	}
	if err := f.Sync(); err != nil {
		return "", fmt.Errorf("butler: sync local token: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("butler: close local token: %w", err)
	}
	cleanup = false
	_ = os.Chmod(path, 0o600)
	if err := securePath(path, false); err != nil {
		return "", err
	}
	return token, nil
}

func readConfigToken(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < 32 || len(token) > 512 {
		return "", errors.New("butler: stored local token is invalid")
	}
	for _, r := range token {
		if r < 0x21 || r > 0x7e {
			return "", errors.New("butler: stored local token is invalid")
		}
	}
	return token, nil
}
