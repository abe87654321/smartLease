//go:build !unix

package secretenc

import "os"

func openKeyFile(path string) (*os.File, error) {
	return os.Open(path)
}
