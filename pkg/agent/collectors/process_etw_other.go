//go:build !windows && !linux

package collectors

import "context"

func (c *ProcessCollector) startRealtimeProcessMonitor(context.Context, chan<- interface{}) bool {
	return false
}
