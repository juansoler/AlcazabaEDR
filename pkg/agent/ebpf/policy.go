package ebpf

import (
	"os"
	"strings"
	"sync"
)

const (
	ModeEnforcing = "ebpf_lsm_enforcing"
	ModeObserve   = "ebpf_core_observe"
	ModeFallback  = "proc_connector_fallback"
)

// ProtectedTarget represents a file/directory protected from unauthorized writes by BPF LSM.
type ProtectedTarget struct {
	Path  string `json:"path"`
	Inode uint64 `json:"inode,omitempty"`
}

// EnforcementPolicy configures CO-RE eBPF and BPF LSM runtime protection.
type EnforcementPolicy struct {
	EnforceMode       bool              `json:"enforce_mode"`
	AntiTamperEnabled bool              `json:"anti_tamper_enabled"`
	ProtectedPID      uint32            `json:"protected_pid"`
	ProtectedPaths    []ProtectedTarget `json:"protected_paths,omitempty"`
	BlockedExecPaths  []string          `json:"blocked_exec_paths,omitempty"`
	ObjectPath        string            `json:"object_path,omitempty"`
}

// RuntimeStatus summarizes active kernel visibility and enforcement state.
type RuntimeStatus struct {
	Mode              string `json:"mode"`
	BTFAvailable      bool   `json:"btf_available"`
	LSMAvailable      bool   `json:"lsm_available"`
	ObjectFound       bool   `json:"object_found"`
	ObjectPath        string `json:"object_path,omitempty"`
	EnforceMode       bool   `json:"enforce_mode"`
	AntiTamperEnabled bool   `json:"anti_tamper_enabled"`
	ProtectedPID      uint32 `json:"protected_pid"`
	BlockedExecCount  int    `json:"blocked_exec_count"`
	ProtectedCount    int    `json:"protected_count"`
}

// Controller manages eBPF CO-RE / BPF LSM policy and selects the safest runtime mode.
type Controller struct {
	mu     sync.RWMutex
	caps   Capabilities
	policy EnforcementPolicy
}

// NewController constructs a Controller seeded with runtime kernel capabilities.
func NewController(policy EnforcementPolicy) *Controller {
	if policy.ObjectPath == "" {
		if envPath := strings.TrimSpace(os.Getenv("SENTINEL_BPF_OBJECT")); envPath != "" {
			policy.ObjectPath = envPath
		} else {
			policy.ObjectPath = "/opt/sentinel/bpf/sentinel_lsm.bpf.o"
		}
	}
	return &Controller{
		caps:   ProbeCapabilities(),
		policy: policy,
	}
}

// UpdatePolicy atomically replaces the active enforcement policy.
func (c *Controller) UpdatePolicy(next EnforcementPolicy) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if next.ObjectPath == "" {
		next.ObjectPath = c.policy.ObjectPath
	}
	c.policy = next
}

// BlockExecPath adds an executable path to the BPF LSM block list.
func (c *Controller) BlockExecPath(path string) {
	path = strings.TrimSpace(path)
	if path == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, existing := range c.policy.BlockedExecPaths {
		if existing == path {
			return
		}
	}
	c.policy.BlockedExecPaths = append(c.policy.BlockedExecPaths, path)
}

// Status reports the effective eBPF/LSM mode and policy counts.
func (c *Controller) Status() RuntimeStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()

	objFound := false
	if c.policy.ObjectPath != "" {
		if info, err := os.Stat(c.policy.ObjectPath); err == nil && !info.IsDir() {
			objFound = true
		}
	}

	mode := ModeFallback
	if c.caps.BTFAvailable {
		mode = ModeObserve
		if c.caps.LSMAvailable && objFound && c.policy.EnforceMode {
			mode = ModeEnforcing
		}
	}

	return RuntimeStatus{
		Mode:              mode,
		BTFAvailable:      c.caps.BTFAvailable,
		LSMAvailable:      c.caps.LSMAvailable,
		ObjectFound:       objFound,
		ObjectPath:        c.policy.ObjectPath,
		EnforceMode:       c.policy.EnforceMode,
		AntiTamperEnabled: c.policy.AntiTamperEnabled,
		ProtectedPID:      c.policy.ProtectedPID,
		BlockedExecCount:  len(c.policy.BlockedExecPaths),
		ProtectedCount:    len(c.policy.ProtectedPaths),
	}
}
