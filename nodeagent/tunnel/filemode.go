package tunnel

import (
	"fmt"
	"os"
	"runtime"
)

// secureOpenFile forces 0600 permissions on an already-created file before any
// secret material is written, so the process umask cannot widen access.
func secureOpenFile(f *os.File) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		if err := f.Chmod(0o600); err != nil {
			return fmt.Errorf("chmod 0600: %v", err)
		}
	}
	info, err = f.Stat()
	if err != nil {
		return fmt.Errorf("stat file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		return fmt.Errorf("file permissions %o, want 0600", info.Mode().Perm())
	}
	return nil
}
