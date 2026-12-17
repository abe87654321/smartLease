package butler

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/zalando/go-keyring"
)

// ErrSecretNotFound is returned when a credential entry does not exist.
var ErrSecretNotFound = errors.New("secret not found")

// SecretStore is the credential persistence contract. Values may contain
// private keys and refresh tokens and must never be logged.
type SecretStore interface {
	Get(account string) (string, error)
	Set(account, value string) error
	Delete(account string) error
}

const keyringService = "compute-lease-butler"

// KeyringStore stores secrets in the OS keychain via zalando/go-keyring.
type KeyringStore struct {
	Service       string
	LockPathValue string
}

// LockPath returns the inter-process refresh lock location.
func (k KeyringStore) LockPath() string { return k.LockPathValue }

func (k KeyringStore) Get(account string) (string, error) {
	service := k.Service
	if service == "" {
		service = keyringService
	}
	v, err := keyring.Get(service, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrSecretNotFound
	}
	return v, err
}

func (k KeyringStore) Set(account, value string) error {
	service := k.Service
	if service == "" {
		service = keyringService
	}
	return keyring.Set(service, account, value)
}

func (k KeyringStore) Delete(account string) error {
	service := k.Service
	if service == "" {
		service = keyringService
	}
	err := keyring.Delete(service, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return err
}

// FileStore is the fallback 0600 credentials file under the butler config dir.
type FileStore struct {
	path string
	mu   sync.Mutex
}

// NewFileStore opens (lazily creating) the credentials file at path.
func NewFileStore(path string) *FileStore {
	return &FileStore{path: path}
}

// LockPath returns the inter-process refresh lock location next to the file.
func (s *FileStore) LockPath() string { return s.path + ".lock" }

func (s *FileStore) load() (map[string]string, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	out := map[string]string{}
	if len(data) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, errors.New("butler: credentials file is corrupt")
	}
	return out, nil
}

func (s *FileStore) save(values map[string]string) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)
	data, err := json.Marshal(values)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".credentials-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return err
	}
	cleanup = false
	_ = os.Chmod(s.path, 0o600)
	return nil
}

func (s *FileStore) Get(account string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	values, err := s.load()
	if err != nil {
		return "", err
	}
	v, ok := values[account]
	if !ok {
		return "", ErrSecretNotFound
	}
	return v, nil
}

func (s *FileStore) Set(account, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	values, err := s.load()
	if err != nil {
		return err
	}
	values[account] = value
	return s.save(values)
}

func (s *FileStore) Delete(account string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	values, err := s.load()
	if err != nil {
		return err
	}
	if _, ok := values[account]; !ok {
		return nil
	}
	delete(values, account)
	return s.save(values)
}

func defaultConfigDir(getenv func(string) string) string {
	if xdg := strings.TrimSpace(getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "butler")
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "butler")
	}
	return filepath.Join(".", ".butler")
}

// OpenSecretStore selects the OS keychain unless unavailable or
// BUTLER_KEYCHAIN=file is set, in which case the 0600 fallback file is used.
func OpenSecretStore(getenv func(string) string) (SecretStore, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	dir := defaultConfigDir(getenv)
	path := filepath.Join(dir, "credentials.json")
	if strings.EqualFold(strings.TrimSpace(getenv("BUTLER_KEYCHAIN")), "file") {
		return NewFileStore(path), nil
	}
	kr := KeyringStore{Service: keyringService, LockPathValue: filepath.Join(dir, "refresh.lock")}
	if _, err := kr.Get("current"); err == nil || errors.Is(err, ErrSecretNotFound) {
		return kr, nil
	}
	return NewFileStore(path), nil
}

// acquireRefreshLock serializes token refresh across concurrent CLI processes
// using an atomic lock directory (portable across OSes). Stale locks older
// than two minutes are reclaimed.
func acquireRefreshLock(ctx context.Context, path string) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		err := os.Mkdir(path, 0o700)
		if err == nil {
			return func() { _ = os.Remove(path) }, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		if info, statErr := os.Stat(path); statErr == nil && time.Since(info.ModTime()) > 2*time.Minute {
			_ = os.Remove(path)
			continue
		}
		if time.Now().After(deadline) {
			return nil, errors.New("timed out waiting for credential refresh lock")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}
