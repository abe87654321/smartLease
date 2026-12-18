//go:build !unix

package contract

import "os"

func openKeyFile(path string) (*os.File, error) {
	return os.Open(path)
}
