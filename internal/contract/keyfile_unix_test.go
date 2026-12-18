//go:build unix

package contract

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A restrictive O_CREATE mode is masked by umask; WriteKeyFile must chmod the
// descriptor to 0600 before writing key material so a generated key is never
// group/world-readable and reloadable after a restart.
func TestGenerateKeyFileIgnoresUmask(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)

	path := filepath.Join(t.TempDir(), "platform-key.pem")
	signer, err := GenerateKeyFile(path)
	if err != nil {
		t.Fatalf("GenerateKeyFile under umask 022: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %o, want 600", info.Mode().Perm())
	}
	loaded, err := NewFileSigner(path)
	if err != nil {
		t.Fatalf("NewFileSigner after umask-restricted create: %v", err)
	}
	wantPub, err := signer.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	gotPub, err := loaded.PublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(wantPub) != string(gotPub) {
		t.Fatal("reloaded signer public key differs")
	}

	// NewFileSigner must not follow a symlink to an otherwise valid key file.
	link := filepath.Join(t.TempDir(), "link.pem")
	if err := os.Symlink(path, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := NewFileSigner(link); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewFileSigner(symlink) error = %v, want ErrInvalidKey", err)
	}
}
