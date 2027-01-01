//go:build linux

package tamper

import (
	"os"

	"golang.org/x/sys/unix"
)

func detectDebugger() bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	return ParseLinuxTracerPID(string(data)) > 0
}

func applyPlatformHardening() bool {
	// Disable ptrace and core dumps for non-privileged processes.
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) == nil
}
