package tamper

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TamperEvent describes a detected attempt to modify or inspect the agent.
type TamperEvent struct {
	Kind        string `json:"kind"` // binary_modified | config_modified | debugger_attached | dacl_weak
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Path        string `json:"path,omitempty"`
	Timestamp   int64  `json:"timestamp"`
}

// HealthStatus summarizes the agent's self-defense posture.
type HealthStatus struct {
	BinaryIntact      bool   `json:"binary_intact"`
	DACLHardened      bool   `json:"dacl_hardened"`
	DebuggerDetected  bool   `json:"debugger_detected"`
	BPFAntiKillActive bool   `json:"bpf_anti_kill_active"`
	ConfigProtected   bool   `json:"config_protected"`
	ExpectedBinarySHA string `json:"expected_binary_sha,omitempty"`
	LastChecked       int64  `json:"last_checked"`
}

// Guard monitors binary integrity, config file tampering, and debugger attachment.
type Guard struct {
	mu            sync.RWMutex
	exePath       string
	expectedSHA   string
	configHashes  map[string]string
	status        HealthStatus
	onTamperEvent func(TamperEvent)
}

// NewGuard creates an anti-tamper Guard anchored to the running executable.
func NewGuard(configPaths []string, onEvent func(TamperEvent)) *Guard {
	exe, _ := os.Executable()
	expected, _ := fileSHA256(exe)
	cfgHashes := make(map[string]string, len(configPaths))
	for _, p := range configPaths {
		if h, err := fileSHA256(p); err == nil {
			cfgHashes[p] = h
		}
	}
	return &Guard{
		exePath:      exe,
		expectedSHA:  expected,
		configHashes: cfgHashes,
		status: HealthStatus{
			BinaryIntact:      true,
			ConfigProtected:   true,
			ExpectedBinarySHA: expected,
			LastChecked:       time.Now().Unix(),
		},
		onTamperEvent: onEvent,
	}
}

// Harden applies OS-specific self-defense protections (best-effort).
func (g *Guard) Harden() {
	hardened := applyPlatformHardening()
	g.mu.Lock()
	g.status.DACLHardened = hardened
	g.mu.Unlock()
}

// SetBPFAntiKill records whether Linux BPF LSM anti-kill is active.
func (g *Guard) SetBPFAntiKill(active bool) {
	g.mu.Lock()
	g.status.BPFAntiKillActive = active
	g.mu.Unlock()
}

// Check executes a full integrity and anti-debugging sweep.
func (g *Guard) Check() (HealthStatus, []TamperEvent) {
	var events []TamperEvent
	now := time.Now().Unix()

	binaryIntact := true
	g.mu.RLock()
	exe := g.exePath
	expected := g.expectedSHA
	cfgCopy := make(map[string]string, len(g.configHashes))
	for k, v := range g.configHashes {
		cfgCopy[k] = v
	}
	cb := g.onTamperEvent
	g.mu.RUnlock()

	if exe != "" && expected != "" {
		if cur, err := fileSHA256(exe); err == nil && !strings.EqualFold(cur, expected) {
			binaryIntact = false
			events = append(events, TamperEvent{
				Kind:        "binary_modified",
				Severity:    "critical",
				Description: "Agent executable SHA-256 changed on disk",
				Path:        exe,
				Timestamp:   now,
			})
		}
	}

	configOK := true
	for p, want := range cfgCopy {
		if cur, err := fileSHA256(p); err != nil || !strings.EqualFold(cur, want) {
			configOK = false
			events = append(events, TamperEvent{
				Kind:        "config_modified",
				Severity:    "high",
				Description: "Protected agent configuration file was modified or removed",
				Path:        p,
				Timestamp:   now,
			})
		}
	}

	dbg := detectDebugger()
	if dbg {
		events = append(events, TamperEvent{
			Kind:        "debugger_attached",
			Severity:    "critical",
			Description: "Active debugger detected attached to Sentinel agent process",
			Timestamp:   now,
		})
	}

	g.mu.Lock()
	g.status.BinaryIntact = binaryIntact
	g.status.ConfigProtected = configOK
	g.status.DebuggerDetected = dbg
	g.status.LastChecked = now
	snap := g.status
	g.mu.Unlock()

	if cb != nil {
		for _, ev := range events {
			cb(ev)
		}
	}
	return snap, events
}

// Status returns the latest anti-tamper health snapshot.
func (g *Guard) Status() HealthStatus {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.status
}

// ParseLinuxTracerPID parses the TracerPid field from /proc/self/status.
// Kept cross-platform so unit tests execute on all OSes.
func ParseLinuxTracerPID(procStatus string) int {
	for _, line := range strings.Split(procStatus, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "TracerPid:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "TracerPid:"))
			if pid, err := strconv.Atoi(val); err == nil {
				return pid
			}
		}
	}
	return 0
}

func fileSHA256(path string) (string, error) {
	if path == "" {
		return "", os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
