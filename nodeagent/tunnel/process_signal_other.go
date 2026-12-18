//go:build !unix

package tunnel

import "os"

func terminateProcess(p *os.Process) error {
	if p == nil {
		return errProcessNotRunning
	}
	return p.Kill()
}
