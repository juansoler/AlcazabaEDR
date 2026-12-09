//go:build !windows

package collectors

import "context"

// WinlogCollector is a no-op on non-Windows platforms.
type WinlogCollector struct{}

// NewWinlogCollector creates a no-op WinlogCollector on non-Windows platforms.
func NewWinlogCollector(string) *WinlogCollector {
	return &WinlogCollector{}
}

// Start is a no-op on non-Windows platforms.
func (w *WinlogCollector) Start(context.Context, chan<- interface{}) {}
