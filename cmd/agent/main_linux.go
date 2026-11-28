//go:build linux

package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func main() {
	log.Printf("Sentinel EDR Agent v%s (Linux, headless)", version)
	runAgent(agentHooks{})
}

// defaultStateDirectory is the agent's state directory.
func defaultStateDirectory() string {
	return "/var/lib/sentinel"
}

// protectedLinuxProcesses are never terminated on request: the system cannot
// run (or be reached) without them.
var protectedLinuxProcesses = map[string]bool{
	"systemd": true, "init": true, "sshd": true,
}

func terminateProcess(target string) actionResult {
	pid, err := strconv.Atoi(target)
	if err != nil || pid <= 2 {
		return actionFail("%q is not a valid PID of a user process", target)
	}
	if pid == os.Getpid() {
		return actionFail("refusing to terminate the Sentinel agent itself (PID %d)", pid)
	}
	if comm := processComm(pid); protectedLinuxProcesses[comm] {
		return actionFail("refusing to terminate the protected system process %s (PID %d)", comm, pid)
	}

	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		return actionFail("cannot kill PID %d: %v", pid, err)
	}
	return actionOK("process %d terminated", pid)
}

func processComm(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// protectedQuarantinePath refuses the files the system needs to boot or to
// manage itself (and the agent's own files): moving them by mistake would
// take the host down.
func protectedQuarantinePath(filePath string) string {
	agentDir, _ := filepath.EvalSymlinks(defaultStateDirectory())
	for _, prefix := range []string{
		"/boot", "/proc", "/sys", "/dev", "/lib", "/lib64", "/bin", "/sbin",
		"/usr/lib", "/usr/bin", "/usr/sbin", "/usr/local/lib", agentDir,
	} {
		if prefix != "" && isWithin(filePath, prefix) {
			return "it is inside the system path " + prefix
		}
	}
	return ""
}

// neutralizeQuarantined makes a quarantined file unusable until it is
// restored: it cannot be executed or read by anyone.
func neutralizeQuarantined(path string) {
	if err := os.Chmod(path, 0); err != nil {
		log.Printf("warning: cannot restrict the permissions of the quarantined file %s: %v", path, err)
	}
}

// blockNetworkTarget is not available on Linux yet; the refusal is reported
// instead of a success that did not happen.
func blockNetworkTarget(target string) actionResult {
	return actionFail("network blocking is not implemented by the Linux agent yet")
}
