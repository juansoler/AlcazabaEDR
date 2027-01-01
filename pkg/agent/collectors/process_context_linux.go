//go:build linux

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
)

// ParentProcessEntry describes one ancestor in a process lineage chain.
type ParentProcessEntry struct {
	PID         int    `json:"pid"`
	Name        string `json:"name"`
	Exe         string `json:"exe,omitempty"`
	CommandLine string `json:"command_line,omitempty"`
}

// ProcessInspection is a read-only forensic snapshot captured from /proc for a
// live PID when an alert triggers automated triage.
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

func readStdioSockets(pid int) (stdinSock, stdoutSock, stderrSock bool) {
	if pid <= 0 {
		return false, false, false
	}
	isSocket := func(fd int) bool {
		target, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
		if err != nil {
			return false
		}
		return strings.HasPrefix(target, "socket:[")
	}
	return isSocket(0), isSocket(1), isSocket(2)
}

func processUserForEntry(p ProcessEntry) string {
	if p.ProcessID == 0 {
		return ""
	}
	return readProcUser(int(p.ProcessID))
}

// InspectPID gathers read-only forensic context for a running Linux process.
func InspectPID(pid int) (*ProcessInspection, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("invalid pid: %d", pid)
	}
	procDir := fmt.Sprintf("/proc/%d", pid)
	if _, err := os.Stat(procDir); err != nil {
		return &ProcessInspection{PID: pid, Alive: false}, nil
	}

	comm, ppid, _, _ := readProcStat(pid)
	rawExe, _ := os.Readlink(filepath.Join(procDir, "exe"))
	deleted := strings.HasSuffix(rawExe, " (deleted)")
	cleanExe := strings.TrimSuffix(rawExe, " (deleted)")
	cwd, _ := os.Readlink(filepath.Join(procDir, "cwd"))
	cmdline := readProcCmdline(pid)
	userName := readProcUser(pid)
	if cleanExe != "" {
		comm = filepath.Base(cleanExe)
	}

	fds := make(map[string]string)
	entries, err := os.ReadDir(filepath.Join(procDir, "fd"))
	if err == nil {
		limit := 32
		if len(entries) < limit {
			limit = len(entries)
		}
		for _, entry := range entries[:limit] {
			target, err := os.Readlink(filepath.Join(procDir, "fd", entry.Name()))
			if err == nil {
				fds[entry.Name()] = target
			}
		}
	}

	stdinSock, stdoutSock, stderrSock := readStdioSockets(pid)

	// Walk up to 6 ancestors safely without looping.
	var chain []ParentProcessEntry
	seen := map[int]bool{pid: true}
	curPPID := int(ppid)
	for i := 0; i < 6 && curPPID > 0 && !seen[curPPID]; i++ {
		seen[curPPID] = true
		pComm, nextPPID, _, _ := readProcStat(curPPID)
		if pComm == "" {
			break
		}
		pExe := readProcExePath(curPPID)
		if pExe != "" {
			pComm = filepath.Base(strings.TrimSuffix(pExe, " (deleted)"))
		}
		chain = append(chain, ParentProcessEntry{
			PID:         curPPID,
			Name:        pComm,
			Exe:         strings.TrimSuffix(pExe, " (deleted)"),
			CommandLine: readProcCmdline(curPPID),
		})
		curPPID = int(nextPPID)
	}

	hashHex := ""
	if cleanExe != "" && !deleted {
		hashHex = hashFileLimited(cleanExe, 64<<20)
	}

	return &ProcessInspection{
		PID:          pid,
		Alive:        true,
		Name:         comm,
		Exe:          cleanExe,
		DeletedExe:   deleted,
		CommandLine:  cmdline,
		CWD:          cwd,
		User:         userName,
		ParentPID:    int(ppid),
		ParentChain:  chain,
		FDTargets:    fds,
		StdinSocket:  stdinSock,
		StdoutSocket: stdoutSock,
		StderrSocket: stderrSock,
		StdioSocket:  stdinSock || stdoutSock || stderrSock,
		SHA256:       hashHex,
	}, nil
}

func hashFileLimited(path string, maxBytes int64) string {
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

// parsePIDString safely parses a decimal PID string.
func ParsePIDString(raw string) (int, error) {
	pid, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("invalid pid %q", raw)
	}
	return pid, nil
}
