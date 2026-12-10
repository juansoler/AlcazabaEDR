package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"sentinel/pkg/agent/collectors"
)

// snapshotProcesses is the process list source; tests replace it.
var snapshotProcesses = collectors.SnapshotProcesses

// Platform hooks for process containment; each OS provides them and tests
// replace them.
var (
	suspendPID = platformSuspendPID
	resumePID  = platformResumePID
	killPID    = platformKillPID
)

// minUserPID is the lowest PID that may ever be terminated (0-4 on Windows
// and 1-2 on Linux are the kernel and init).
const minUserPID = 5

// terminateProcess kills a process and its descendants without identity
// checks beyond the PID. It is kept for callers that only know a PID.
func terminateProcess(target string) actionResult {
	return terminateTree(ActionParameters{TargetID: target})
}

// terminateTree contains a process tree: it verifies that the PID still
// belongs to the process the alert was about, suspends the whole tree so
// that nothing can respawn while it is being torn down, kills it
// children-first and optionally quarantines the root image.
func terminateTree(params ActionParameters) actionResult {
	pid64, err := strconv.ParseInt(params.TargetID, 10, 32)
	if err != nil || pid64 < minUserPID {
		return actionFail("%q is not a valid PID of a user process", params.TargetID)
	}
	pid := uint32(pid64)
	if pid == uint32(os.Getpid()) {
		return actionFail("refusing to terminate the Sentinel agent itself (PID %d)", pid)
	}

	procs, err := snapshotProcesses()
	if err != nil {
		return actionFail("cannot list processes: %v", err)
	}
	byPID := make(map[uint32]collectors.ProcessEntry, len(procs))
	for _, p := range procs {
		byPID[p.ProcessID] = p
	}
	root, ok := byPID[pid]
	if !ok {
		return actionFail("process %d is not running", pid)
	}
	if reason := identityMismatch(root, params); reason != "" {
		return actionFail("refusing to terminate PID %d: %s", pid, reason)
	}
	if isProtectedProcess(root) {
		return actionFail("refusing to terminate the protected system process %s (PID %d)", processLabel(root), pid)
	}

	tree := processTree(root, procs)
	var targets []collectors.ProcessEntry
	var skipped []string
	for _, p := range tree {
		if p.ProcessID == uint32(os.Getpid()) || isProtectedProcess(p) {
			skipped = append(skipped, fmt.Sprintf("%s(%d)", processLabel(p), p.ProcessID))
			continue
		}
		targets = append(targets, p)
	}

	// Freeze first: a parent that is still running could relaunch a child
	// killed a moment before.
	for _, p := range targets {
		_ = suspendPID(p.ProcessID)
	}
	var killed, failed []string
	for i := len(targets) - 1; i >= 0; i-- { // children first
		p := targets[i]
		label := fmt.Sprintf("%s(%d)", processLabel(p), p.ProcessID)
		if err := killPID(p.ProcessID); err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", label, err))
			continue
		}
		killed = append(killed, label)
	}

	if len(failed) > 0 && !containsPID(killed, root.ProcessID) {
		return actionFail("cannot terminate process %d: %s", pid, strings.Join(failed, "; "))
	}

	message := fmt.Sprintf("terminated %d process(es): %s", len(killed), strings.Join(killed, ", "))
	if len(failed) > 0 {
		message += "; failed: " + strings.Join(failed, "; ")
	}
	if len(skipped) > 0 {
		message += "; protected, left running: " + strings.Join(skipped, ", ")
	}
	if params.QuarantineImage {
		if root.ExePath == "" {
			message += "; image not quarantined: path unknown"
		} else {
			qRes := quarantineFileWithMeta(root.ExePath, "Cuarentena tras terminar proceso", params.AlertID)
			if qRes.Success {
				var qMeta map[string]interface{}
				if json.Unmarshal([]byte(qRes.Message), &qMeta) == nil {
					if qMsg, ok := qMeta["message"].(string); ok && qMsg != "" {
						qMeta["message"] = message + "; " + qMsg
					} else {
						qMeta["message"] = message
					}
					if combined, err := json.Marshal(qMeta); err == nil {
						return actionResult{Success: true, Message: string(combined)}
					}
				}
			}
			message += "; " + qRes.Message
		}
	}
	return actionOK("%s", message)
}

// suspendTree freezes a process and all its non-protected descendants.
func suspendTree(params ActionParameters) actionResult {
	return freezeOrResumeTree(params, true)
}

// resumeTree resumes a previously suspended process and its descendants.
func resumeTree(params ActionParameters) actionResult {
	return freezeOrResumeTree(params, false)
}

func freezeOrResumeTree(params ActionParameters, suspend bool) actionResult {
	verb := "suspend"
	if !suspend {
		verb = "resume"
	}
	pid64, err := strconv.ParseInt(params.TargetID, 10, 32)
	if err != nil || pid64 < minUserPID {
		return actionFail("%q is not a valid PID of a user process", params.TargetID)
	}
	pid := uint32(pid64)
	if pid == uint32(os.Getpid()) {
		return actionFail("refusing to %s the Sentinel agent itself (PID %d)", verb, pid)
	}

	procs, err := snapshotProcesses()
	if err != nil {
		return actionFail("cannot list processes: %v", err)
	}
	byPID := make(map[uint32]collectors.ProcessEntry, len(procs))
	for _, p := range procs {
		byPID[p.ProcessID] = p
	}
	root, ok := byPID[pid]
	if !ok {
		return actionFail("process %d is not running", pid)
	}
	if reason := identityMismatch(root, params); reason != "" {
		return actionFail("refusing to %s PID %d: %s", verb, pid, reason)
	}
	if isProtectedProcess(root) {
		return actionFail("refusing to %s the protected system process %s (PID %d)", verb, processLabel(root), pid)
	}

	tree := processTree(root, procs)
	var acted, failed []string
	for _, p := range tree {
		if p.ProcessID == uint32(os.Getpid()) || isProtectedProcess(p) {
			continue
		}
		label := fmt.Sprintf("%s(%d)", processLabel(p), p.ProcessID)
		var opErr error
		if suspend {
			opErr = suspendPID(p.ProcessID)
		} else {
			opErr = resumePID(p.ProcessID)
		}
		if opErr != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", label, opErr))
			continue
		}
		globalState.MarkPIDSuspended(p.ProcessID, suspend)
		acted = append(acted, label)
	}

	if len(acted) == 0 && len(failed) > 0 {
		return actionFail("cannot %s process %d: %s", verb, pid, strings.Join(failed, "; "))
	}
	past := "suspended"
	if !suspend {
		past = "resumed"
	}
	msg := fmt.Sprintf("%s %d process(es): %s", past, len(acted), strings.Join(acted, ", "))
	if len(failed) > 0 {
		msg += "; failed: " + strings.Join(failed, "; ")
	}
	return actionOK("%s", msg)
}

// identityMismatch reports why the running process is not the one the action
// was issued for (the PID was recycled), or "" when it is (or cannot be told).
func identityMismatch(p collectors.ProcessEntry, params ActionParameters) string {
	if p.CreateTime == 0 {
		return ""
	}
	if params.CreateTime != 0 && params.CreateTime != p.CreateTime {
		return fmt.Sprintf("the PID now belongs to a process created at %d, not %d (PID reused)", p.CreateTime, params.CreateTime)
	}
	if params.NotAfter != 0 && p.CreateTime > params.NotAfter {
		return fmt.Sprintf("the PID now belongs to a process created after the detection (%d > %d, PID reused)", p.CreateTime, params.NotAfter)
	}
	return ""
}

// processTree returns root followed by all its descendants in breadth-first
// order. A child is only attributed to a parent that is not younger than it,
// so a recycled PID never pulls an unrelated process into the tree.
func processTree(root collectors.ProcessEntry, procs []collectors.ProcessEntry) []collectors.ProcessEntry {
	children := make(map[uint32][]collectors.ProcessEntry)
	for _, p := range procs {
		if p.ProcessID != p.ParentProcessID {
			children[p.ParentProcessID] = append(children[p.ParentProcessID], p)
		}
	}
	tree := []collectors.ProcessEntry{root}
	seen := map[uint32]bool{root.ProcessID: true}
	for i := 0; i < len(tree); i++ {
		parent := tree[i]
		for _, child := range children[parent.ProcessID] {
			if seen[child.ProcessID] {
				continue
			}
			if parent.CreateTime != 0 && child.CreateTime != 0 && child.CreateTime < parent.CreateTime {
				continue
			}
			seen[child.ProcessID] = true
			tree = append(tree, child)
		}
	}
	return tree
}

func isProtectedProcess(p collectors.ProcessEntry) bool {
	if p.ProcessID < minUserPID {
		return true
	}
	return protectedProcessNames[strings.ToLower(processLabel(p))]
}

func processLabel(p collectors.ProcessEntry) string {
	if p.ExePath != "" {
		return filepath.Base(p.ExePath)
	}
	return p.Name
}

func containsPID(labels []string, pid uint32) bool {
	suffix := fmt.Sprintf("(%d)", pid)
	for _, label := range labels {
		if strings.HasSuffix(label, suffix) {
			return true
		}
	}
	return false
}
