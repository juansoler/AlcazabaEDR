package sysmgmt

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const controlledCommandTTL = 15 * time.Second

type controlledEntry struct {
	id        uint64
	exeBase   string
	normArgs  []string
	expiresAt time.Time // zero while command is still running
}

var (
	controlledMu      sync.Mutex
	controlledSeq     uint64
	controlledEntries []controlledEntry
)

func normalizeCmdText(s string) string {
	s = strings.ReplaceAll(s, `\"`, " ")
	s = strings.ReplaceAll(s, `"`, " ")
	s = strings.ReplaceAll(s, `'`, " ")
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func normalizeExeBase(exe string) string {
	b := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(exe), `\`, "/")))
	return strings.TrimSuffix(b, ".exe")
}

// trackControlledCommand registers an agent-initiated subprocess before it starts
// and keeps its signature for controlledCommandTTL after it exits so both real-time
// ETW and periodic polling collectors recognize it as legitimate.
func trackControlledCommand(exe string, args []string) func() {
	exeBase := normalizeExeBase(exe)
	normArgs := make([]string, 0, len(args))
	for _, a := range args {
		n := normalizeCmdText(a)
		if n != "" {
			normArgs = append(normArgs, n)
		}
	}

	controlledMu.Lock()
	controlledSeq++
	id := controlledSeq
	now := time.Now()
	pruneControlledLocked(now)
	controlledEntries = append(controlledEntries, controlledEntry{
		id:       id,
		exeBase:  exeBase,
		normArgs: normArgs,
	})
	controlledMu.Unlock()

	return func() {
		controlledMu.Lock()
		exp := time.Now().Add(controlledCommandTTL)
		for i := range controlledEntries {
			if controlledEntries[i].id == id {
				controlledEntries[i].expiresAt = exp
				break
			}
		}
		controlledMu.Unlock()
	}
}

func pruneControlledLocked(now time.Time) {
	kept := controlledEntries[:0]
	for _, e := range controlledEntries {
		if e.expiresAt.IsZero() || now.Before(e.expiresAt) {
			kept = append(kept, e)
		}
	}
	controlledEntries = kept
}

// IsControlledProcess reports whether a process with the given path/name and
// command line matches an active or recently completed sysmgmt command.
func IsControlledProcess(procPath, procName, commandLine string) bool {
	if strings.TrimSpace(commandLine) == "" {
		return false
	}
	procBase := normalizeExeBase(procPath)
	if procBase == "" || procBase == "." {
		procBase = normalizeExeBase(procName)
	}
	if procBase == "" {
		return false
	}
	normCmd := normalizeCmdText(commandLine)

	controlledMu.Lock()
	defer controlledMu.Unlock()
	now := time.Now()
	pruneControlledLocked(now)

	for _, e := range controlledEntries {
		if e.exeBase != procBase {
			continue
		}
		matched := true
		for _, arg := range e.normArgs {
			if !strings.Contains(normCmd, arg) {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func runControlledCombinedOutput(ctx context.Context, exe string, args []string, extraEnv ...string) ([]byte, error) {
	done := trackControlledCommand(exe, args)
	defer done()
	cmd := exec.CommandContext(ctx, exe, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	return cmd.CombinedOutput()
}

func runControlledOutput(ctx context.Context, exe string, args []string, extraEnv ...string) ([]byte, error) {
	done := trackControlledCommand(exe, args)
	defer done()
	cmd := exec.CommandContext(ctx, exe, args...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	return cmd.Output()
}
