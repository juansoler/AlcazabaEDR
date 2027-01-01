//go:build !linux && !windows

package collectors

import (
	"fmt"
	"strconv"
	"strings"
)

// ParentProcessEntry describes one ancestor in a process lineage chain.
type ParentProcessEntry struct {
	PID         int    `json:"pid"`
	Name        string `json:"name"`
	Exe         string `json:"exe,omitempty"`
	CommandLine string `json:"command_line,omitempty"`
}

// ProcessInspection is a read-only forensic snapshot returned by inspect_pid.
type ProcessInspection struct {
	PID            int                  `json:"pid"`
	Alive          bool                 `json:"alive"`
	Name           string               `json:"name,omitempty"`
	Exe            string               `json:"exe,omitempty"`
	DeletedExe     bool                 `json:"deleted_exe,omitempty"`
	CommandLine    string               `json:"command_line,omitempty"`
	CWD            string               `json:"cwd,omitempty"`
	User           string               `json:"user,omitempty"`
	ParentPID      int                  `json:"parent_pid,omitempty"`
	ParentChain    []ParentProcessEntry `json:"parent_chain,omitempty"`
	FDTargets      map[string]string    `json:"fd_targets,omitempty"`
	StdinSocket    bool                 `json:"stdin_socket,omitempty"`
	StdoutSocket   bool                 `json:"stdout_socket,omitempty"`
	StderrSocket   bool                 `json:"stderr_socket,omitempty"`
	StdioSocket    bool                 `json:"stdio_socket,omitempty"`
	SHA256         string               `json:"sha256,omitempty"`
	SignedChecked  bool                 `json:"signed_checked,omitempty"`
	SignedValid    bool                 `json:"signed_valid,omitempty"`
	CatalogSigned  bool                 `json:"catalog_signed,omitempty"`
	Signer         string               `json:"signer,omitempty"`
	ProductName    string               `json:"product_name,omitempty"`
	FileVersion    string               `json:"file_version,omitempty"`
	SignatureError string               `json:"signature_error,omitempty"`
}

func readStdioSockets(_ int) (bool, bool, bool) {
	return false, false, false
}

func processUserForEntry(_ ProcessEntry) string {
	return ""
}

// InspectPID returns a minimal response on non-Linux platforms where /proc is unavailable.
func InspectPID(pid int) (*ProcessInspection, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("invalid pid: %d", pid)
	}
	return &ProcessInspection{
		PID:   pid,
		Alive: false,
	}, nil
}

// ParsePIDString safely parses a decimal PID string.
func ParsePIDString(raw string) (int, error) {
	pid, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("invalid pid %q", raw)
	}
	return pid, nil
}
