//go:build !windows && !linux

package collectors

import "os"

func openFileSharedRead(path string) (*os.File, error) {
	return os.Open(path)
}

func discoverBrowserHistoryDBs() []browserDBTarget {
	return nil
}
