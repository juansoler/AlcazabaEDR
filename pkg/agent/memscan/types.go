package memscan

import "time"

// FindingKind classifies an in-memory anomaly.
type FindingKind string

const (
	KindUnbackedRWX        FindingKind = "unbacked_rwx"
	KindReflectivePE       FindingKind = "reflective_pe"
	KindMemfdExec          FindingKind = "memfd_exec"
	KindDeletedExecMapping FindingKind = "deleted_exec_mapping"
	KindHollowedImage      FindingKind = "hollowed_image"
	KindLSASSAccess        FindingKind = "lsass_access"
)

// Finding describes a single suspicious memory region discovered in a process.
type Finding struct {
	PID         uint32      `json:"pid"`
	ProcessName string      `json:"process_name"`
	ProcessPath string      `json:"process_path,omitempty"`
	Kind        FindingKind `json:"kind"`
	BaseAddress uint64      `json:"base_address"`
	RegionSize  uint64      `json:"region_size"`
	Entropy     float64     `json:"entropy,omitempty"`
	Severity    string      `json:"severity"` // low | medium | high | critical
	Description string      `json:"description"`
	MITRE       string      `json:"mitre"`
	Timestamp   int64       `json:"timestamp"`
}

// Config controls in-memory scanning sensitivity and false-positive suppression.
type Config struct {
	SkipJITProcesses  bool     `json:"skip_jit_processes"`
	JITAllowlist      []string `json:"jit_allowlist,omitempty"`
	MaxRegionsPerProc int      `json:"max_regions_per_proc"`
	MinRWXSizeBytes   uint64   `json:"min_rwx_size_bytes"`
	MinBeaconEntropy  float64  `json:"min_beacon_entropy"`
	ScanInterval      time.Duration
}

// DefaultConfig returns balanced production defaults with JIT allowlisting.
func DefaultConfig() Config {
	return Config{
		SkipJITProcesses: true,
		JITAllowlist: []string{
			"chrome", "chrome.exe",
			"msedge", "msedge.exe",
			"firefox", "firefox.exe",
			"electron", "electron.exe",
			"code", "code.exe",
			"node", "node.exe",
			"java", "java.exe", "javaw", "javaw.exe",
			"dotnet", "dotnet.exe",
			"pwsh", "pwsh.exe",
			"go", "go.exe",
			"webview2", "msedgewebview2.exe",
			"brave", "brave.exe",
			"discord", "discord.exe",
			"slack", "slack.exe",
			"teams", "teams.exe",
		},
		MaxRegionsPerProc: 256,
		MinRWXSizeBytes:   4096,
		MinBeaconEntropy:  6.2,
		ScanInterval:      45 * time.Second,
	}
}

// Scanner scans live process address spaces for reflective injection and beacons.
type Scanner interface {
	ScanProcess(pid uint32, procName, procPath string) ([]Finding, error)
}

// DefaultScanner returns the platform-native memory scanner.
func DefaultScanner() Scanner {
	return newPlatformScanner(DefaultConfig())
}

// NewScanner returns a platform-native memory scanner with custom config.
func NewScanner(cfg Config) Scanner {
	if cfg.MaxRegionsPerProc <= 0 {
		cfg.MaxRegionsPerProc = 256
	}
	if cfg.MinRWXSizeBytes == 0 {
		cfg.MinRWXSizeBytes = 4096
	}
	if cfg.MinBeaconEntropy <= 0 {
		cfg.MinBeaconEntropy = 6.2
	}
	return newPlatformScanner(cfg)
}
