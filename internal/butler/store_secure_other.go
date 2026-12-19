//go:build !windows

package butler

// securePath is a no-op on non-Windows platforms where Unix mode bits are used.
func securePath(path string, isDir bool) error { return nil }
