//go:build unix

package secretenc

import (
	"os"
	"syscall"
)

// openKeyFile opens path read-only without following a final symlink.
func openKeyFile(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
