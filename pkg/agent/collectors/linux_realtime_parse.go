package collectors

import (
	"encoding/binary"
	"strings"
)

const (
	cnIdxProc     uint32 = 1
	cnValProc     uint32 = 1
	procEventExec uint32 = 0x00000002

	// nlmsghdr (16) + cn_msg (20) + proc_event header (16: what, cpu, timestamp_ns) + exec_proc_event (8: pid, tgid)
	minProcExecMsgLen = 16 + 20 + 16 + 8
)

// ParseProcConnectorExec decodes a Linux NETLINK_CONNECTOR CN_IDX_PROC message
// and extracts (pid, tgid, true) when it represents a PROC_EVENT_EXEC event.
func ParseProcConnectorExec(msg []byte) (pid, tgid uint32, ok bool) {
	if len(msg) < minProcExecMsgLen {
		return 0, 0, false
	}
	// cn_msg starts at offset 16 (after struct nlmsghdr).
	idx := binary.LittleEndian.Uint32(msg[16:20])
	val := binary.LittleEndian.Uint32(msg[20:24])
	if idx != cnIdxProc || val != cnValProc {
		return 0, 0, false
	}

	// proc_event starts at offset 36 (16 + 20).
	what := binary.LittleEndian.Uint32(msg[36:40])
	if what != procEventExec {
		return 0, 0, false
	}

	// exec_proc_event starts at offset 52 (what:4 + cpu:4 + timestamp_ns:8).
	pid = binary.LittleEndian.Uint32(msg[52:56])
	tgid = binary.LittleEndian.Uint32(msg[56:60])
	if pid == 0 {
		return 0, 0, false
	}
	return pid, tgid, true
}

// ParseCgroupContainer extracts container runtime name and short 12-char
// container ID from /proc/<pid>/cgroup content (v1 or v2).
func ParseCgroupContainer(cgroupContent string) (runtimeName, containerID string) {
	for _, line := range strings.Split(cgroupContent, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 3)
		path := line
		if len(parts) == 3 {
			path = parts[2]
		}
		segments := strings.Split(path, "/")
		for i, seg := range segments {
			switch {
			case seg == "docker" && i+1 < len(segments):
				if id := cleanContainerID(segments[i+1]); id != "" {
					return "docker", id
				}
			case strings.HasPrefix(seg, "docker-") && strings.HasSuffix(seg, ".scope"):
				raw := strings.TrimSuffix(strings.TrimPrefix(seg, "docker-"), ".scope")
				if id := cleanContainerID(raw); id != "" {
					return "docker", id
				}
			case strings.HasPrefix(seg, "cri-containerd-") && strings.HasSuffix(seg, ".scope"):
				raw := strings.TrimSuffix(strings.TrimPrefix(seg, "cri-containerd-"), ".scope")
				if id := cleanContainerID(raw); id != "" {
					return "containerd", id
				}
			case strings.HasPrefix(seg, "crio-") && strings.HasSuffix(seg, ".scope"):
				raw := strings.TrimSuffix(strings.TrimPrefix(seg, "crio-"), ".scope")
				if id := cleanContainerID(raw); id != "" {
					return "crio", id
				}
			case strings.HasPrefix(seg, "libpod-") && strings.HasSuffix(seg, ".scope"):
				raw := strings.TrimSuffix(strings.TrimPrefix(seg, "libpod-"), ".scope")
				if id := cleanContainerID(raw); id != "" {
					return "podman", id
				}
			}
		}
	}
	return "", ""
}

func cleanContainerID(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if len(raw) < 12 {
		return ""
	}
	for i := 0; i < 12; i++ {
		c := raw[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ""
		}
	}
	return raw[:12]
}

// IsContainerCgroup reports whether /proc/<pid>/cgroup content belongs to a
// Docker, containerd, Podman, Kubernetes, CRI-O, LXC, or Proxmox container.
func IsContainerCgroup(cgroupContent string) bool {
	lower := strings.ToLower(cgroupContent)
	for _, marker := range []string{
		"docker", "containerd", "kubepods", "libpod", "podman",
		"lxc", "crio", "cri-containerd", "pve-container",
		"machine.slice", "lxc.payload",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
