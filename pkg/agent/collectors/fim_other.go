//go:build !windows && !linux

package collectors

import "context"

func startFIMRealtimeWatch(context.Context, []string, chan<- struct{}) bool {
	return false
}
