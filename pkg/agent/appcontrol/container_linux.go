//go:build linux

package appcontrol

import (
	"fmt"
	"os"
)

// IsContainerProcess inspects /proc/<pid>/cgroup to detect whether pid runs
// inside a Docker, containerd, Podman, Kubernetes, CRI-O, or LXC container.
func IsContainerProcess(pid uint32) bool {
	if pid == 0 {
		return false
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return false
	}
	return ParseLinuxCgroupIsContainer(string(data))
}
