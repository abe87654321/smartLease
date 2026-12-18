//go:build unix

package tunnel

import (
	"os"
	"syscall"
)

func terminateProcess(p *os.Process) error {
	if p == nil {
		return errProcessNotRunning
	}
	return p.Signal(syscall.SIGTERM)
}
