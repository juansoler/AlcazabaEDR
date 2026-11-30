//go:build linux

package collectors

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ReadProcessWriteBytes returns cumulative write_bytes from /proc/<pid>/io.
func ReadProcessWriteBytes(pid uint32) (uint64, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/io", pid))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "write_bytes:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "write_bytes:"))
			n, err := strconv.ParseUint(val, 10, 64)
			if err != nil {
				return 0, false
			}
			return n, true
		}
	}
	return 0, false
}
