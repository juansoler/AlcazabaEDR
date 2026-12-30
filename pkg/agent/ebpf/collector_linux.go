//go:build linux

package ebpf

import (
	"os"
	"strings"
)

// Capabilities reports real runtime support for CO-RE eBPF and BPF LSM on Linux.
type Capabilities struct {
	Platform        string `json:"platform"`
	BTFAvailable    bool   `json:"btf_available"`
	BPFEnabled      bool   `json:"bpf_enabled"`
	LSMAvailable    bool   `json:"lsm_available"`
	RecommendedMode string `json:"recommended_mode"` // ebpf_core | proc_connector_fallback
}

// ProbeCapabilities checks kernel BTF and LSM availability without requiring root
// and chooses a safe fallback to proc_connector when eBPF CO-RE cannot load.
func ProbeCapabilities() Capabilities {
	_, btfErr := os.Stat("/sys/kernel/btf/vmlinux")
	btfOK := btfErr == nil
	lsmRaw, _ := os.ReadFile("/sys/kernel/security/lsm")
	lsmOK := strings.Contains(string(lsmRaw), "bpf")
	mode := "proc_connector_fallback"
	if btfOK {
		mode = "ebpf_core"
	}
	return Capabilities{
		Platform:        "linux",
		BTFAvailable:    btfOK,
		BPFEnabled:      btfOK,
		LSMAvailable:    lsmOK,
		RecommendedMode: mode,
	}
}
