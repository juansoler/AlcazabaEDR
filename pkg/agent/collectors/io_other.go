//go:build !windows && !linux

package collectors

// ReadProcessIOBytes returns cumulative read and write bytes for pid, or false if unavailable.
func ReadProcessIOBytes(uint32) (uint64, uint64, bool) {
	return 0, 0, false
}

// ReadProcessWriteBytes returns cumulative bytes written by pid, or false if unavailable.
func ReadProcessWriteBytes(uint32) (uint64, bool) {
	return 0, false
}

// ReadProcessReadBytes returns cumulative bytes read by pid, or false if unavailable.
func ReadProcessReadBytes(uint32) (uint64, bool) {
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
