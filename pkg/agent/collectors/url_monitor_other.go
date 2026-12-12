//go:build !windows && !linux

package collectors

import "context"

func (m *URLMonitor) pollOnce(context.Context, chan<- interface{}) {}
