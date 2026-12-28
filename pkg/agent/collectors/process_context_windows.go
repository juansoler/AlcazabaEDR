//go:build windows

package collectors

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"sentinel/pkg/agent/trust"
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

func processUserForEntry(p ProcessEntry) string {
	if p.ProcessID == 0 {
		return ""
	}
	user, _ := queryOwner(p.ProcessID)
	return user
}

// InspectPID gathers read-only forensic context and Authenticode/Catalog
// signature verification for a running Windows process.
func InspectPID(pid int) (*ProcessInspection, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("invalid pid: %d", pid)
	}
	procs, err := SnapshotProcessesLight()
	if err != nil {
		return nil, fmt.Errorf("snapshot processes: %w", err)
	}
	byPID := make(map[uint32]ProcessEntry, len(procs))
	for _, p := range procs {
		byPID[p.ProcessID] = p
	}
	entry, ok := byPID[uint32(pid)]
	if !ok {
		return &ProcessInspection{PID: pid, Alive: false}, nil
	}

	exe, cmdline, _ := queryProcess(uint32(pid))
	if exe == "" {
		exe = entry.ExePath
	}
	user, _ := queryOwner(uint32(pid))
	name := entry.Name
	if exe != "" {
		name = filepath.Base(exe)
	}

	// Walk up to 6 ancestors safely without looping.
	var chain []ParentProcessEntry
	seen := map[uint32]bool{uint32(pid): true}
	curPPID := entry.ParentProcessID
	for i := 0; i < 6 && curPPID > 0 && !seen[curPPID]; i++ {
		seen[curPPID] = true
		pEntry, exists := byPID[curPPID]
		if !exists {
			break
		}
		pExe, pCmd, _ := queryProcess(curPPID)
		if pExe == "" {
			pExe = pEntry.ExePath
		}
		pName := pEntry.Name
		if pExe != "" {
			pName = filepath.Base(pExe)
		}
		chain = append(chain, ParentProcessEntry{
			PID:         int(curPPID),
			Name:        pName,
			Exe:         pExe,
			CommandLine: pCmd,
		})
		curPPID = pEntry.ParentProcessID
	}

	insp := &ProcessInspection{
		PID:         pid,
		Alive:       true,
		Name:        name,
		Exe:         exe,
		CommandLine: cmdline,
		User:        user,
		ParentPID:   int(entry.ParentProcessID),
		ParentChain: chain,
	}

	if exe != "" {
		insp.SHA256 = hashFileLimitedWindows(exe, 64<<20)
		sig := trust.VerifyFileSignature(exe)
		insp.SignedChecked = true
		insp.SignedValid = sig.Valid
		insp.CatalogSigned = sig.CatalogSigned
		insp.Signer = sig.Publisher
		insp.ProductName = sig.ProductName
		insp.FileVersion = sig.FileVersion
		insp.SignatureError = sig.Error
	}

	return insp, nil
}

func hashFileLimitedWindows(path string, maxBytes int64) string {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxBytes)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ParsePIDString safely parses a decimal PID string.
func ParsePIDString(raw string) (int, error) {
	pid, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("invalid pid %q", raw)
	}
	return pid, nil
}
