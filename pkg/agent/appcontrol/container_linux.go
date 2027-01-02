//go:build linux

package appcontrol

import (
	"fmt"
	"os"
	"sync"
)

var (
	selfPidNSOnce sync.Once
	selfPidNS     string
)

func getSelfPidNS() string {
	selfPidNSOnce.Do(func() {
		selfPidNS, _ = os.Readlink("/proc/self/ns/pid")
	})
	return selfPidNS
}

// IsContainerProcess inspects PID namespace divergence and /proc/<pid>/cgroup
// to detect whether pid runs inside a Docker, containerd, Podman, Kubernetes,
// CRI-O, or LXC container.
func IsContainerProcess(pid uint32) bool {
	if pid == 0 {
		return false
	}
	if hostNS := getSelfPidNS(); hostNS != "" {
		if pidNS, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/pid", pid)); err == nil && pidNS != "" && pidNS != hostNS {
			return true
		}
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return false
	}
	return ParseLinuxCgroupIsContainer(string(data))
}
