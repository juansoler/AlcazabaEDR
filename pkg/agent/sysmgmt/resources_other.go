//go:build !windows && !linux

package sysmgmt

import (
	"context"
	"runtime"
	"time"
)

func CollectQuickMetrics() QuickMetrics {
	return QuickMetrics{
		OSVersion: runtime.GOOS,
		CPUCores:  runtime.NumCPU(),
	}
}

func CollectResources(_ context.Context, hostID string) SystemResources {
	return SystemResources{
		HostID:      hostID,
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		OSVersion:   runtime.GOOS,
		CPUCores:    runtime.NumCPU(),
		CollectedAt: time.Now().Unix(),
	}
}
