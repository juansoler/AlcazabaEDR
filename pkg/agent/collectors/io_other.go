//go:build !windows && !linux

package collectors

// ReadProcessWriteBytes returns cumulative bytes written by pid, or false if unavailable.
func ReadProcessWriteBytes(uint32) (uint64, bool) {
	return 0, false
}

// ReadProcessCPUTimeNS returns cumulative CPU time in nanoseconds for pid.
func ReadProcessCPUTimeNS(uint32) (uint64, bool) {
	return 0, false
}

// ReadProcessNetOutBytes returns cumulative outbound bytes sent by pid.
func ReadProcessNetOutBytes(uint32) (uint64, bool) {
	return 0, false
}
