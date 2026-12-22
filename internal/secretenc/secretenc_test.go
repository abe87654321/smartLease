package secretenc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func testKeys(t *testing.T) (KeyID, map[KeyID][]byte) {
	t.Helper()
	active := KeyID{ID: "dev-key", Version: 2}
	old := KeyID{ID: "dev-key", Version: 1}
	keys := make(map[KeyID][]byte)
	for _, id := range []KeyID{old, active} {
		k := make([]byte, KeySize)
		if _, err := rand.Read(k); err != nil {
			t.Fatal(err)
		}
		keys[id] = k
	}
	return active, keys
}

func TestLocalCipherEnvelopeRoundTripAndFreshDEK(t *testing.T) {
	active, keys := testKeys(t)
	c, err := NewLocalKeyCipherFromRing(active, keys)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("whsec_secret_value_0123456789")
	enc1, err := c.Encrypt(context.Background(), plaintext)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	enc2, err := c.Encrypt(context.Background(), plaintext)
	if err != nil {
		t.Fatalf("Encrypt 2: %v", err)
	}
	if enc1.KeyID != active.ID || enc1.KeyVersion != active.Version {
		t.Fatalf("key metadata = %s/%d", enc1.KeyID, enc1.KeyVersion)
	}
	if bytes.Contains(enc1.Ciphertext, plaintext) || bytes.Contains(enc1.WrappedKey, plaintext) {
		t.Fatal("ciphertext contains plaintext")
	}
	if bytes.Equal(enc1.Ciphertext, enc2.Ciphertext) || bytes.Equal(enc1.WrappedKey, enc2.WrappedKey) {
		t.Fatal("two encryptions reused nonce/ciphertext")
	}
	got, err := c.Decrypt(context.Background(), enc1)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt = %q err=%v", got, err)
	}
	clear(got)
	if c.CurrentKey() != active {
		t.Fatalf("CurrentKey = %v, want %v", c.CurrentKey(), active)
	}
}

func TestLocalCipherFailsClosedOnTamperAndUnknownKey(t *testing.T) {
	active, keys := testKeys(t)
	c, err := NewLocalKeyCipherFromRing(active, keys)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := c.Encrypt(context.Background(), []byte("whsec_secret_value_0123456789"))
	if err != nil {
		t.Fatal(err)
	}
	tampered := enc
	tampered.Ciphertext = append([]byte(nil), enc.Ciphertext...)
	tampered.Ciphertext[len(tampered.Ciphertext)-1] ^= 0x01
	if _, err := c.Decrypt(context.Background(), tampered); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tampered ciphertext err = %v, want ErrDecryptFailed", err)
	}
	tamperedWrap := enc
	tamperedWrap.WrappedKey = append([]byte(nil), enc.WrappedKey...)
	tamperedWrap.WrappedKey[len(tamperedWrap.WrappedKey)-1] ^= 0x01
	if _, err := c.Decrypt(context.Background(), tamperedWrap); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("tampered wrapped key err = %v, want ErrDecryptFailed", err)
	}
	enc.KeyID = "other-key"
	if _, err := c.Decrypt(context.Background(), enc); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key err = %v, want ErrUnknownKey", err)
	}
	enc.KeyID = active.ID
	enc.KeyVersion = 99
	if _, err := c.Decrypt(context.Background(), enc); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key version err = %v, want ErrUnknownKey", err)
	}
	// Truncated/short ciphertext fails closed without panic.
	if _, err := c.Decrypt(context.Background(), Encrypted{Ciphertext: []byte{1}, WrappedKey: enc.WrappedKey, KeyID: active.ID, KeyVersion: active.Version}); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("short ciphertext err = %v, want ErrDecryptFailed", err)
	}
	if _, err := c.Encrypt(context.Background(), nil); !errors.Is(err, ErrInvalidPlaintext) {
		t.Fatalf("empty plaintext err = %v, want ErrInvalidPlaintext", err)
	}
	if _, err := c.Encrypt(context.Background(), make([]byte, MaxPlaintextBytes+1)); !errors.Is(err, ErrInvalidPlaintext) {
		t.Fatalf("oversized plaintext err = %v, want ErrInvalidPlaintext", err)
	}
}

func TestLocalKeyFileRoundTripRotationAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "webhook-keys.json")
	var key1 [KeySize]byte
	if _, err := rand.Read(key1[:]); err != nil {
		t.Fatal(err)
	}
	var key2 [KeySize]byte
	if _, err := rand.Read(key2[:]); err != nil {
		t.Fatal(err)
	}
	id1 := KeyID{ID: "whk", Version: 1}
	id2 := KeyID{ID: "whk", Version: 2}
	if err := WriteLocalKeyFile(path, id1, map[KeyID][]byte{id1: key1[:]}); err != nil {
		t.Fatalf("WriteLocalKeyFile: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("key file mode = %o, want 0600", info.Mode().Perm())
		}
	}
	if err := WriteLocalKeyFile(path, id1, map[KeyID][]byte{id1: key1[:]}); err == nil {
		t.Fatal("WriteLocalKeyFile overwrote an existing key file")
	}
	c1, err := NewLocalFileCipher(path)
	if err != nil {
		t.Fatalf("NewLocalFileCipher: %v", err)
	}
	oldEnc, err := c1.Encrypt(context.Background(), []byte("whsec_old"))
	if err != nil {
		t.Fatal(err)
	}
	// Rotate: keep old key in the ring, mark v2 active, decrypt old + encrypt new.
	path2 := filepath.Join(dir, "webhook-keys-2.json")
	if err := WriteLocalKeyFile(path2, id2, map[KeyID][]byte{id1: key1[:], id2: key2[:]}); err != nil {
		t.Fatal(err)
	}
	c2, err := NewLocalFileCipher(path2)
	if err != nil {
		t.Fatal(err)
	}
	if c2.CurrentKey() != id2 {
		t.Fatalf("CurrentKey = %v, want %v", c2.CurrentKey(), id2)
	}
	got, err := c2.Decrypt(context.Background(), oldEnc)
	if err != nil || string(got) != "whsec_old" {
		t.Fatalf("decrypt old key = %q err=%v", got, err)
	}
	clear(got)
	// Dropping v1 from the ring makes old ciphertext unreadable.
	path3 := filepath.Join(dir, "webhook-keys-3.json")
	if err := WriteLocalKeyFile(path3, id2, map[KeyID][]byte{id2: key2[:]}); err != nil {
		t.Fatal(err)
	}
	c3, err := NewLocalFileCipher(path3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c3.Decrypt(context.Background(), oldEnc); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("decrypt with dropped key err = %v, want ErrUnknownKey", err)
	}

	// Validation failures.
	writeDoc := func(name string, doc any) string {
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	badKey := base64.StdEncoding.EncodeToString([]byte("short"))
	for name, doc := range map[string]any{
		"not dev only":   map[string]any{"dev_only": false, "active_key_id": "whk", "active_key_version": 1, "keys": []any{map[string]any{"id": "whk", "version": 1, "key": base64.StdEncoding.EncodeToString(key1[:])}}},
		"bad key len":    map[string]any{"dev_only": true, "active_key_id": "whk", "active_key_version": 1, "keys": []any{map[string]any{"id": "whk", "version": 1, "key": badKey}}},
		"missing active": map[string]any{"dev_only": true, "active_key_id": "whk", "active_key_version": 2, "keys": []any{map[string]any{"id": "whk", "version": 1, "key": base64.StdEncoding.EncodeToString(key1[:])}}},
		"unknown field":  map[string]any{"dev_only": true, "active_key_id": "whk", "active_key_version": 1, "extra": true, "keys": []any{map[string]any{"id": "whk", "version": 1, "key": base64.StdEncoding.EncodeToString(key1[:])}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewLocalFileCipher(writeDoc(strings.ReplaceAll(name, " ", "_")+".json", doc)); err == nil {
				t.Fatal("NewLocalFileCipher accepted invalid key file")
			}
		})
	}
	if _, err := NewLocalFileCipher(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("NewLocalFileCipher accepted missing file")
	}
	if _, err := GenerateLocalKeyFile(filepath.Join(dir, "generated.json"), "whk", 1); err != nil {
		t.Fatalf("GenerateLocalKeyFile: %v", err)
	}
}
