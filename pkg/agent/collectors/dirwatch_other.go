//go:build !windows && !linux

package collectors

import "context"

func startRansomwareDirWatch(context.Context, []string, chan<- DirChangeEvent) bool {
	return false
}
