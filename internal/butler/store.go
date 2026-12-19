package butler

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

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
	if err := securePath(dir, true); err != nil {
		return err
	}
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
	if err := securePath(s.path, false); err != nil {
		return err
	}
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

func defaultConfigDir(getenv func(string) string) (string, error) {
	if xdg := strings.TrimSpace(getenv("XDG_CONFIG_HOME")); xdg != "" {
		if !filepath.IsAbs(xdg) {
			return "", errors.New("butler: XDG_CONFIG_HOME must be an absolute path (refusing relative config directory)")
		}
		return filepath.Join(xdg, "butler"), nil
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		if !filepath.IsAbs(dir) {
			return "", errors.New("butler: user config directory must be absolute")
		}
		return filepath.Join(dir, "butler"), nil
	}
	// Never fall back to the current working directory: a .butler folder in a
	// repository could be committed or shared (audit L2).
	return "", errors.New("butler: cannot determine user config directory; set XDG_CONFIG_HOME to an absolute path")
}

func warnPlaintextStore(path, reason string) {
	_, _ = fmt.Fprintf(os.Stderr,
		"butler: WARNING: credentials are stored unencrypted in %s (%s). Run `butler auth login` again with a working OS keychain to upgrade.\n",
		path, reason)
}

// OpenSecretStore selects the OS keychain unless unavailable or
// BUTLER_KEYCHAIN=file is set, in which case the 0600 fallback file is used.
// The chosen backend is persisted in store-mode so a flaky/unavailable
// keychain cannot make two concurrent processes use different stores (and
// therefore different refresh locks). Plaintext file fallback always warns on
// stderr, refuses relative/working-directory config paths and applies
// user-only ACLs on Windows (audit L2).
func OpenSecretStore(getenv func(string) string) (SecretStore, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	dir, err := defaultConfigDir(getenv)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("butler: create config directory: %w", err)
	}
	if err := securePath(dir, true); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "credentials.json")
	markerPath := filepath.Join(dir, "store-mode")
	if strings.EqualFold(strings.TrimSpace(getenv("BUTLER_KEYCHAIN")), "file") {
		warnPlaintextStore(path, "BUTLER_KEYCHAIN=file")
		return NewFileStore(path), nil
	}
	if marker, err := os.ReadFile(markerPath); err == nil && strings.TrimSpace(string(marker)) == "file" {
		warnPlaintextStore(path, "previous keychain probe failed; sticky file store-mode")
		return NewFileStore(path), nil
	}
	kr := KeyringStore{Service: keyringService, LockPathValue: filepath.Join(dir, "refresh.lock")}
	if _, err := kr.Get("current"); err == nil || errors.Is(err, ErrSecretNotFound) {
		_ = os.WriteFile(markerPath, []byte("keyring"), 0o600)
		return kr, nil
	} else {
		warnPlaintextStore(path, "OS keychain unavailable: "+err.Error())
	}
	if err := os.WriteFile(markerPath, []byte("file"), 0o600); err == nil {
		_ = securePath(markerPath, false)
	}
	return NewFileStore(path), nil
}
