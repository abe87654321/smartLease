//go:build !unix

package tunnel

import "os"

func openNoFollow(path string) (*os.File, error) {
	return os.Open(path)
}
