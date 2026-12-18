package contract

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

// Signer is the platform signing key abstraction: file-based in development
// and a cloud KMS/HSM in production (IMPLEMENTATION.md §12.2).
type Signer interface {
	PublicKey(ctx context.Context) (ed25519.PublicKey, error)
	Sign(ctx context.Context, message []byte) ([]byte, error)
}

// FileSigner is a development-only Signer backed by an Ed25519 PKCS#8 PEM key
// file with 0600 permissions.
type FileSigner struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// NewFileSignerFromKey wraps an Ed25519 private key in memory. The key bytes
// are copied so later mutation of the input slice cannot affect the signer.
func NewFileSignerFromKey(priv ed25519.PrivateKey) (*FileSigner, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: ed25519 private key required", ErrInvalidKey)
	}
	privCopy := append(ed25519.PrivateKey(nil), priv...)
	pub, ok := privCopy.Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%w: key does not expose an ed25519 public key", ErrInvalidKey)
	}
	return &FileSigner{
		priv: privCopy,
		pub:  append(ed25519.PublicKey(nil), pub...),
	}, nil
}

// NewFileSigner loads an Ed25519 PKCS#8 PEM private key from path.
func NewFileSigner(path string) (*FileSigner, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: key file path is required", ErrInvalidKey)
	}
	// Open once and fstat/read the same descriptor to avoid a stat/read race.
	// On Unix openKeyFile uses O_NOFOLLOW so symlinks are rejected.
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
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("%w: read key file: %v", ErrInvalidKey, err)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%w: key file must contain a PKCS#8 PRIVATE KEY PEM block", ErrInvalidKey)
	}
	if len(strings.TrimSpace(string(rest))) != 0 {
		return nil, fmt.Errorf("%w: key file has trailing data", ErrInvalidKey)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: parse PKCS#8 key: %v", ErrInvalidKey, err)
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: PKCS#8 key is not ed25519", ErrInvalidKey)
	}
	return NewFileSignerFromKey(priv)
}

// WriteKeyFile writes an Ed25519 private key as a PKCS#8 PEM file with 0600
// permissions. It refuses to overwrite an existing file.
func WriteKeyFile(path string, priv ed25519.PrivateKey) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("%w: key file path is required", ErrInvalidKey)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: ed25519 private key required", ErrInvalidKey)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("%w: marshal PKCS#8 key: %v", ErrInvalidKey, err)
	}
	defer clear(der)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(pemBytes)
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
	// O_CREATE's mode is masked by the process umask; force 0600 before writing
	// any key material so the private key is never group/world-readable.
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
	if _, err := f.Write(pemBytes); err != nil {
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

// GenerateKeyFile generates a fresh Ed25519 platform key, writes it to path
// with WriteKeyFile and returns the loaded signer.
func GenerateKeyFile(path string) (*FileSigner, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("%w: generate ed25519 key: %v", ErrInvalidKey, err)
	}
	defer clear(priv)
	if err := WriteKeyFile(path, priv); err != nil {
		return nil, err
	}
	return NewFileSignerFromKey(priv)
}

// PublicKey returns a copy of the signer's Ed25519 public key.
func (s *FileSigner) PublicKey(ctx context.Context) (ed25519.PublicKey, error) {
	if s == nil || len(s.pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: signer is not initialized", ErrInvalidKey)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return append(ed25519.PublicKey(nil), s.pub...), nil
}

// Sign signs message with the signer's Ed25519 private key.
func (s *FileSigner) Sign(ctx context.Context, message []byte) ([]byte, error) {
	if s == nil || len(s.priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: signer is not initialized", ErrInvalidKey)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return ed25519.Sign(s.priv, message), nil
}
