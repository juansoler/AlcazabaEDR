//go:build !windows && !linux

package posture

import (
	"runtime"
	"time"
)

// RunScan returns a minimal posture report on unsupported platforms.
func RunScan(hostID string) PostureReport {
	return PostureReport{
		HostID:    hostID,
		OS:        runtime.GOOS,
		Score:     100,
		Checks:    []CheckResult{},
		ScannedAt: time.Now().Unix(),
	}
}
