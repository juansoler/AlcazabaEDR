//go:build !windows && !linux

package collectors

import "context"

func (c *ProcessCollector) startRealtimeProcessMonitor(context.Context, chan<- interface{}) (bool, func() bool) {
	return false, nil
}

func (c *ProcessCollector) getProcessesLight() ([]ProcessEntry, error) {
	return nil, nil
}
