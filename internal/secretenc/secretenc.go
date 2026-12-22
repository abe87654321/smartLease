// Package secretenc provides envelope encryption for secrets that must be
// retrievable by the platform (currently webhook signing secrets).
//
// Production deployments must use a KMS/HSM-backed provider whose decrypt
// permission is restricted to the worker role (docs/AUDIT-M4-M5-INFRA.md
// M5, IMPLEMENTATION §12.2). This package ships an explicit DEV-ONLY local
// key-file provider: the key file must declare dev_only=true and be mode
// 0600 (on Unix). The interface is the seam a production KMS provider plugs
// into without changing callers.
package secretenc

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

const (
	// KeySize is the KEK and DEK length (AES-256).
	KeySize = 32
	// NonceSize is the AES-GCM nonce length.
	NonceSize = 12
	// TagSize is the AES-GCM authentication tag length.
	TagSize = 16
	// MaxPlaintextBytes bounds one encrypted secret.
	MaxPlaintextBytes = 4096
	// MaxKeyFileBytes bounds the dev key-ring file.
	MaxKeyFileBytes = 64 << 10
	// MaxKeys bounds the key-ring entries.
	MaxKeys = 16
)

var (
	// ErrInvalidKey is returned for malformed key material or key files.
	ErrInvalidKey = errors.New("secretenc: invalid key")
	// ErrUnknownKey is returned when ciphertext references a key the local
	// provider does not hold.
	ErrUnknownKey = errors.New("secretenc: unknown key")
	// ErrDecryptFailed is returned when ciphertext cannot be authenticated
	// or decrypted. It deliberately carries no ciphertext/key material.
	ErrDecryptFailed = errors.New("secretenc: decrypt failed")
	// ErrInvalidPlaintext is returned for empty or oversized secrets.
	ErrInvalidPlaintext = errors.New("secretenc: invalid plaintext")
)

var keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// KeyID identifies one key-encryption-key version in a key ring.
type KeyID struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
}

// String returns a log-safe key identifier (never key bytes).
func (k KeyID) String() string {
	return k.ID + "/v" + strconv.Itoa(k.Version)
}

func (k KeyID) validate() error {
	if !keyIDPattern.MatchString(k.ID) {
		return fmt.Errorf("%w: key id must match %s", ErrInvalidKey, keyIDPattern.String())
	}
	if k.Version < 1 {
		return fmt.Errorf("%w: key version must be >= 1", ErrInvalidKey)
	}
	return nil
}

// Encrypted is the envelope-encrypted secret persisted in the database:
// Ciphertext is the secret sealed with a per-record random DEK, WrappedKey is
// that DEK sealed with the named KEK, and KeyID/KeyVersion identify the KEK
// version (never a key value).
type Encrypted struct {
	Ciphertext []byte
	WrappedKey []byte
	KeyID      string
	KeyVersion int
}

// IsZero reports whether no encrypted envelope is present.
func (e Encrypted) IsZero() bool {
	return len(e.Ciphertext) == 0 && len(e.WrappedKey) == 0 && e.KeyID == "" && e.KeyVersion == 0
}

// Encrypter seals plaintext under the current key. Create paths need only
// this half of the interface (the API role does not need decrypt access).
type Encrypter interface {
	Encrypt(ctx context.Context, plaintext []byte) (Encrypted, error)
	CurrentKey() KeyID
}

// Decrypter opens an encrypted envelope. Worker delivery paths hold this
// half and decrypt only immediately before HMAC computation.
type Decrypter interface {
	Decrypt(ctx context.Context, enc Encrypted) ([]byte, error)
}

// Cipher combines both halves; *LocalKeyCipher implements it for dev.
type Cipher interface {
	Encrypter
	Decrypter
}

// LocalKeyCipher is the DEV-ONLY local file key provider. It is an envelope
// cipher: each secret gets a fresh 32-byte DEK, the secret is AES-256-GCM
// encrypted under the DEK, and the DEK is AES-256-GCM wrapped under the
// active KEK from the key ring.
type LocalKeyCipher struct {
	active KeyID
	keys   map[KeyID][]byte
}

// CurrentKey returns the active KEK identifier used for new encryptions.
func (c *LocalKeyCipher) CurrentKey() KeyID {
	if c == nil {
		return KeyID{}
	}
	return c.active
}

// NewLocalKeyCipherFromRing builds an in-memory dev cipher from validated KEKs.
// It is primarily for tests; production/dev processes load a key file with
// NewLocalFileCipher.
func NewLocalKeyCipherFromRing(active KeyID, keys map[KeyID][]byte) (*LocalKeyCipher, error) {
	if len(keys) == 0 || len(keys) > MaxKeys {
		return nil, fmt.Errorf("%w: key ring must contain 1..%d keys", ErrInvalidKey, MaxKeys)
	}
	if err := active.validate(); err != nil {
		return nil, err
	}
	out := make(map[KeyID][]byte, len(keys))
	for id, key := range keys {
		if err := id.validate(); err != nil {
			return nil, err
		}
		if len(key) != KeySize {
			return nil, fmt.Errorf("%w: key %s must be %d bytes", ErrInvalidKey, id, KeySize)
		}
		out[id] = append([]byte(nil), key...)
	}
	if _, ok := out[active]; !ok {
		return nil, fmt.Errorf("%w: active key %s is not in the key ring", ErrInvalidKey, active)
	}
	return &LocalKeyCipher{active: active, keys: out}, nil
}

type keyFileDocument struct {
	DevOnly          bool           `json:"dev_only"`
	ActiveKeyID      string         `json:"active_key_id"`
	ActiveKeyVersion int            `json:"active_key_version"`
	Keys             []keyFileEntry `json:"keys"`
}

type keyFileEntry struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Key     string `json:"key"` // base64 standard encoding of 32 raw bytes
}

// NewLocalFileCipher loads the explicit dev-only key-ring file.
func NewLocalFileCipher(path string) (*LocalKeyCipher, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("%w: key file path is required", ErrInvalidKey)
	}
	f, err := openKeyFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: open key file: %v", ErrInvalidKey, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat key file: %v", ErrInvalidKey, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: key file must be a regular file", ErrInvalidKey)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		return nil, fmt.Errorf("%w: key file permissions %o are too open (want 0600)", ErrInvalidKey, info.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxKeyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read key file: %v", ErrInvalidKey, err)
	}
	defer clear(raw)
	if len(raw) > MaxKeyFileBytes {
		return nil, fmt.Errorf("%w: key file is too large", ErrInvalidKey)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var doc keyFileDocument
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: parse key file: %v", ErrInvalidKey, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("%w: key file has trailing data", ErrInvalidKey)
	}
	if !doc.DevOnly {
		return nil, fmt.Errorf("%w: local key file must declare dev_only=true; production must configure a KMS provider", ErrInvalidKey)
	}
	keys := make(map[KeyID][]byte, len(doc.Keys))
	for i, entry := range doc.Keys {
		id := KeyID{ID: strings.TrimSpace(entry.ID), Version: entry.Version}
		if err := id.validate(); err != nil {
			return nil, fmt.Errorf("%w: keys[%d]: %v", ErrInvalidKey, i, err)
		}
		if _, dup := keys[id]; dup {
			return nil, fmt.Errorf("%w: duplicate key %s", ErrInvalidKey, id)
		}
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(entry.Key))
		if err != nil {
			return nil, fmt.Errorf("%w: keys[%d] key is not valid base64", ErrInvalidKey, i)
		}
		if len(key) != KeySize {
			clear(key)
			return nil, fmt.Errorf("%w: keys[%d] must decode to %d bytes", ErrInvalidKey, i, KeySize)
		}
		keys[id] = key
	}
	active := KeyID{ID: strings.TrimSpace(doc.ActiveKeyID), Version: doc.ActiveKeyVersion}
	cipher, err := NewLocalKeyCipherFromRing(active, keys)
	for _, key := range keys {
		clear(key)
	}
	if err != nil {
		return nil, err
	}
	return cipher, nil
}

// WriteLocalKeyFile writes an explicit dev-only key-ring file with 0600
// permissions and refuses to overwrite an existing file. It is a helper for
// development/test setup; never commit a generated key file.
func WriteLocalKeyFile(path string, active KeyID, keys map[KeyID][]byte) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("%w: key file path is required", ErrInvalidKey)
	}
	if err := active.validate(); err != nil {
		return err
	}
	if len(keys) == 0 || len(keys) > MaxKeys {
		return fmt.Errorf("%w: key ring must contain 1..%d keys", ErrInvalidKey, MaxKeys)
	}
	ids := make([]KeyID, 0, len(keys))
	for id, key := range keys {
		if err := id.validate(); err != nil {
			return err
		}
		if len(key) != KeySize {
			return fmt.Errorf("%w: key %s must be %d bytes", ErrInvalidKey, id, KeySize)
		}
		ids = append(ids, id)
	}
	if _, ok := keys[active]; !ok {
		return fmt.Errorf("%w: active key %s is not in the key ring", ErrInvalidKey, active)
	}
	sort.Slice(ids, func(i, j int) bool {
		if ids[i].ID != ids[j].ID {
			return ids[i].ID < ids[j].ID
		}
		return ids[i].Version < ids[j].Version
	})
	doc := keyFileDocument{
		DevOnly:          true,
		ActiveKeyID:      active.ID,
		ActiveKeyVersion: active.Version,
		Keys:             make([]keyFileEntry, 0, len(ids)),
	}
	for _, id := range ids {
		doc.Keys = append(doc.Keys, keyFileEntry{
			ID: id.ID, Version: id.Version,
			Key: base64.StdEncoding.EncodeToString(keys[id]),
		})
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("%w: marshal key file: %v", ErrInvalidKey, err)
	}
	defer clear(raw)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("%w: create key file: %v", ErrInvalidKey, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			return fmt.Errorf("%w: chmod key file: %v", ErrInvalidKey, err)
		}
		info, err := f.Stat()
		if err != nil {
			return fmt.Errorf("%w: stat key file: %v", ErrInvalidKey, err)
		}
		if info.Mode().Perm() != 0o600 {
			return fmt.Errorf("%w: key file permissions %o, want 0600", ErrInvalidKey, info.Mode().Perm())
		}
	}
	if _, err := f.Write(raw); err != nil {
		return fmt.Errorf("%w: write key file: %v", ErrInvalidKey, err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("%w: sync key file: %v", ErrInvalidKey, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("%w: close key file: %v", ErrInvalidKey, err)
	}
	cleanup = false
	return nil
}

// GenerateLocalKeyFile creates a fresh 32-byte dev KEK and writes it with
// WriteLocalKeyFile.
func GenerateLocalKeyFile(path, id string, version int) (KeyID, error) {
	active := KeyID{ID: strings.TrimSpace(id), Version: version}
	if err := active.validate(); err != nil {
		return KeyID{}, err
	}
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		return KeyID{}, fmt.Errorf("secretenc: generate key: %w", err)
	}
	defer clear(key)
	if err := WriteLocalKeyFile(path, active, map[KeyID][]byte{active: key}); err != nil {
		return KeyID{}, err
	}
	return active, nil
}

func keyAAD(purpose string, id KeyID) []byte {
	return []byte(purpose + "\x00" + id.ID + "\x00" + strconv.Itoa(id.Version))
}

func sealGCM(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("secretenc: nonce: %w", err)
	}
	out := make([]byte, 0, NonceSize+len(plaintext)+TagSize)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plaintext, aad)
	return out, nil
}

func openGCM(key, sealed, aad []byte) ([]byte, error) {
	if len(sealed) < NonceSize+TagSize {
		return nil, ErrDecryptFailed
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	nonce := sealed[:NonceSize]
	ct := sealed[NonceSize:]
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plain, nil
}

// Encrypt seals plaintext under a fresh DEK and wraps the DEK under the
// active KEK. Temporary key material is cleared before returning.
func (c *LocalKeyCipher) Encrypt(ctx context.Context, plaintext []byte) (Encrypted, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return Encrypted{}, err
		}
	}
	if c == nil {
		return Encrypted{}, fmt.Errorf("%w: cipher is not initialized", ErrInvalidKey)
	}
	if len(plaintext) == 0 || len(plaintext) > MaxPlaintextBytes {
		return Encrypted{}, fmt.Errorf("%w: plaintext must be 1..%d bytes", ErrInvalidPlaintext, MaxPlaintextBytes)
	}
	kek, ok := c.keys[c.active]
	if !ok || len(kek) != KeySize {
		return Encrypted{}, fmt.Errorf("%w: active key unavailable", ErrInvalidKey)
	}
	dek := make([]byte, KeySize)
	if _, err := rand.Read(dek); err != nil {
		return Encrypted{}, fmt.Errorf("secretenc: data key: %w", err)
	}
	defer clear(dek)
	ciphertext, err := sealGCM(dek, plaintext, keyAAD("ql-webhook-secret/v1", c.active))
	if err != nil {
		return Encrypted{}, err
	}
	wrapped, err := sealGCM(kek, dek, keyAAD("ql-webhook-dek/v1", c.active))
	if err != nil {
		return Encrypted{}, err
	}
	return Encrypted{
		Ciphertext: ciphertext, WrappedKey: wrapped,
		KeyID: c.active.ID, KeyVersion: c.active.Version,
	}, nil
}

// Decrypt unwraps the DEK with the named KEK and authenticates/decrypts the
// secret. Errors never include ciphertext, key bytes, or plaintext.
func (c *LocalKeyCipher) Decrypt(ctx context.Context, enc Encrypted) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if c == nil {
		return nil, fmt.Errorf("%w: cipher is not initialized", ErrInvalidKey)
	}
	id := KeyID{ID: enc.KeyID, Version: enc.KeyVersion}
	if err := id.validate(); err != nil || len(enc.Ciphertext) == 0 || len(enc.WrappedKey) == 0 {
		return nil, ErrDecryptFailed
	}
	kek, ok := c.keys[id]
	if !ok {
		return nil, ErrUnknownKey
	}
	dek, err := openGCM(kek, enc.WrappedKey, keyAAD("ql-webhook-dek/v1", id))
	if err != nil {
		return nil, ErrDecryptFailed
	}
	defer clear(dek)
	if len(dek) != KeySize {
		return nil, ErrDecryptFailed
	}
	return openGCM(dek, enc.Ciphertext, keyAAD("ql-webhook-secret/v1", id))
}
