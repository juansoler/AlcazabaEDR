//go:build !windows && !linux

package sysmgmt

import (
	"context"
	"fmt"
	"runtime"
	"time"
)

func CheckOSUpdates(_ context.Context, hostID string) OSUpdatesReport {
	return OSUpdatesReport{
		HostID:    hostID,
		OS:        runtime.GOOS,
		CheckedAt: time.Now().Unix(),
		Error:     "OS update check not supported on " + runtime.GOOS,
	}
}

func ApplyOSUpdates(_ context.Context, _ []string) (string, error) {
	return "", fmt.Errorf("OS updates not supported on %s", runtime.GOOS)
}
