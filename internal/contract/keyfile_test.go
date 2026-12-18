package contract

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

var _ Signer = (*FileSigner)(nil)

func TestGenerateAndLoadFileSigner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "platform-key.pem")
	signer, err := GenerateKeyFile(path)
	if err != nil {
		t.Fatalf("GenerateKeyFile: %v", err)
	}
	if signer == nil {
		t.Fatal("nil signer")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %o, want 600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("key file is not a PKCS#8 PRIVATE KEY PEM: %q", raw)
	}
	if len(rest) != 0 {
		t.Fatalf("key file has trailing data: %q", rest)
	}
	if _, err := x509.ParsePKCS8PrivateKey(block.Bytes); err != nil {
		t.Fatalf("PKCS#8 parse: %v", err)
	}

	pub, err := signer.PublicKey(context.Background())
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key length = %d", len(pub))
	}
	msg := []byte("contract-hash")
	sig, err := signer.Sign(context.Background(), msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, msg, sig) {
		t.Fatal("signature does not verify with signer public key")
	}

	loaded, err := NewFileSigner(path)
	if err != nil {
		t.Fatalf("NewFileSigner: %v", err)
	}
	loadedPub, err := loaded.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(loadedPub) != string(pub) {
		t.Fatal("loaded public key differs")
	}
	loadedSig, err := loaded.Sign(context.Background(), msg)
	if err != nil {
		t.Fatal(err)
	}
	if string(loadedSig) != string(sig) {
		t.Fatal("loaded signer produced a different Ed25519 signature")
	}

	// Mutating a returned public key copy must not affect the signer.
	pub[0] ^= 0xff
	pubAgain, err := signer.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pubAgain, msg, sig) {
		t.Fatal("public key copy mutation affected signer")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := signer.Sign(ctx, msg); err == nil {
		t.Fatal("Sign with canceled context succeeded")
	}
	if _, err := signer.PublicKey(ctx); err == nil {
		t.Fatal("PublicKey with canceled context succeeded")
	}

	// Refuse to clobber an existing key file.
	if _, err := GenerateKeyFile(path); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("GenerateKeyFile existing = %v, want ErrInvalidKey", err)
	}
}

func TestFileSignerRejectsBadKeys(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewFileSigner(filepath.Join(dir, "missing.pem")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("missing file error = %v, want ErrInvalidKey", err)
	}
	if _, err := NewFileSignerFromKey(ed25519.PrivateKey([]byte("short"))); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short key error = %v, want ErrInvalidKey", err)
	}
	if err := WriteKeyFile(filepath.Join(dir, "short.pem"), ed25519.PrivateKey([]byte("short"))); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("WriteKeyFile short key error = %v, want ErrInvalidKey", err)
	}

	badPEM := filepath.Join(dir, "bad.pem")
	if err := os.WriteFile(badPEM, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileSigner(badPEM); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("bad PEM error = %v, want ErrInvalidKey", err)
	}

	// A valid PKCS#8 key that is not Ed25519 must be rejected.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPath := filepath.Join(dir, "ec.pem")
	if err := os.WriteFile(ecPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileSigner(ecPath); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("non-ed25519 key error = %v, want ErrInvalidKey", err)
	}

	// Trailing data after the PEM block is rejected.
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustEd25519PKCS8(t)})
	trailing := filepath.Join(dir, "trailing.pem")
	if err := os.WriteFile(trailing, append(pemBytes, []byte("extra")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileSigner(trailing); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("trailing data error = %v, want ErrInvalidKey", err)
	}

	// Wrong PEM block type is rejected.
	wrongType := filepath.Join(dir, "wrong-type.pem")
	wrongBlock := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: mustEd25519PKCS8(t)})
	if err := os.WriteFile(wrongType, wrongBlock, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFileSigner(wrongType); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("wrong PEM type error = %v, want ErrInvalidKey", err)
	}

	// A directory is not a key file.
	if _, err := NewFileSigner(dir); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("directory error = %v, want ErrInvalidKey", err)
	}

	// Missing parent directory fails without leaving a key file behind.
	missingParent := filepath.Join(dir, "nope", "key.pem")
	if err := WriteKeyFile(missingParent, ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("WriteKeyFile missing parent = %v, want ErrInvalidKey", err)
	}
	if _, err := os.Stat(missingParent); !os.IsNotExist(err) {
		t.Fatalf("missing-parent write left a file behind: %v", err)
	}
}

func mustEd25519PKCS8(t *testing.T) []byte {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
