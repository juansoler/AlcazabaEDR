//go:build !linux

package ebpf

import "runtime"

// Capabilities reports eBPF support status on non-Linux platforms.
type Capabilities struct {
	Platform        string `json:"platform"`
	BTFAvailable    bool   `json:"btf_available"`
	BPFEnabled      bool   `json:"bpf_enabled"`
	LSMAvailable    bool   `json:"lsm_available"`
	RecommendedMode string `json:"recommended_mode"`
}

// ProbeCapabilities returns unsupported on non-Linux operating systems.
func ProbeCapabilities() Capabilities {
	mode := "etw_native"
	if runtime.GOOS == "darwin" {
		mode = "endpoint_security_planned"
	}
	return Capabilities{
		Platform:        runtime.GOOS,
		BTFAvailable:    false,
		BPFEnabled:      false,
		LSMAvailable:    false,
		RecommendedMode: mode,
	}
}
