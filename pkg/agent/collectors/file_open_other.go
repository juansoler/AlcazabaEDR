//go:build !windows

package collectors

import "os"

func openReadShared(path string) (*os.File, error) {
	return os.Open(path)
}
