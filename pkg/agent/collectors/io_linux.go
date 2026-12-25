//go:build linux

package collectors

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ReadProcessIOBytes returns cumulative read_bytes and write_bytes from /proc/<pid>/io.
func ReadProcessIOBytes(pid uint32) (readBytes, writeBytes uint64, ok bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/io", pid))
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "read_bytes:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "read_bytes:"))
			if n, err := strconv.ParseUint(val, 10, 64); err == nil {
				readBytes = n
				ok = true
			}
		} else if strings.HasPrefix(line, "write_bytes:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "write_bytes:"))
			if n, err := strconv.ParseUint(val, 10, 64); err == nil {
				writeBytes = n
				ok = true
			}
		}
	}
	return readBytes, writeBytes, ok
}

// ReadProcessWriteBytes returns cumulative write_bytes from /proc/<pid>/io.
func ReadProcessWriteBytes(pid uint32) (uint64, bool) {
	_, written, ok := ReadProcessIOBytes(pid)
	return written, ok
}

// ReadProcessReadBytes returns cumulative read_bytes from /proc/<pid>/io.
func ReadProcessReadBytes(pid uint32) (uint64, bool) {
	read, _, ok := ReadProcessIOBytes(pid)
	return read, ok
}

// ReadProcessCPUTimeNS returns cumulative utime+stime in nanoseconds from /proc/<pid>/stat.
func ReadProcessCPUTimeNS(pid uint32) (uint64, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	raw := string(data)
	closeParen := strings.LastIndex(raw, ")")
	if closeParen == -1 || closeParen+2 >= len(raw) {
		return 0, false
	}
	fields := strings.Fields(raw[closeParen+2:])
	// After "(comm) ", fields[0] is state (field 3), so utime (field 14) is index 11, stime (field 15) is index 12.
	if len(fields) < 13 {
		return 0, false
	}
	utime, err1 := strconv.ParseUint(fields[11], 10, 64)
	stime, err2 := strconv.ParseUint(fields[12], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	// Standard Linux USER_HZ is 100 ticks/sec => 10_000_000 ns per tick.
	return (utime + stime) * 10_000_000, true
}

// ReadProcessNetOutBytes returns per-process outbound bytes when available.
func ReadProcessNetOutBytes(uint32) (uint64, bool) {
	return 0, false
}
