package common

import (
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// DrillContainmentObserveOnly suppresses automatic server/agent containment
	// during a drill so real endpoints are never disrupted or isolated.
	DrillContainmentObserveOnly = "observe_only"

	// DrillContainmentSandbox allows real containment actions (quarantine/terminate)
	// strictly scoped to synthetic artifacts created inside the drill sandbox directory.
	DrillContainmentSandbox = "sandbox_containment"

	// DrillSandboxPrefix is the directory prefix used under os.TempDir() for all
	// real-agent drill sandboxes.
	DrillSandboxPrefix = "sentinel-drill-"
)

// DrillProbeRequest instructs a connected endpoint agent to execute one safe,
// reversible probe step inside an isolated temporary sandbox directory.
type DrillProbeRequest struct {
	SessionID       string `json:"session_id"`
	ScenarioID      string `json:"scenario_id"`
	StepIndex       int    `json:"step_index"`
	EventIDPrefix   string `json:"event_id_prefix"`
	ContainmentMode string `json:"containment_mode"`
}

// DrillProbeResult reports what the real endpoint agent actually created,
// scanned, emitted and cleaned up for a single drill step.
type DrillProbeResult struct {
	SessionID           string   `json:"session_id"`
	ScenarioID          string   `json:"scenario_id"`
	StepIndex           int      `json:"step_index"`
	HostID              string   `json:"host_id"`
	Hostname            string   `json:"hostname"`
	OS                  string   `json:"os"`
	Arch                string   `json:"arch"`
	SandboxDir          string   `json:"sandbox_dir"`
	SandboxFilePath     string   `json:"sandbox_file_path,omitempty"`
	SandboxPID          int      `json:"sandbox_pid,omitempty"`
	EventsEmitted       int      `json:"events_emitted"`
	LocalYARAMatches    []string `json:"local_yara_matches,omitempty"`
	ActionsPerformed    []string `json:"actions_performed,omitempty"`
	SafeEquivalenceNote string   `json:"safe_equivalence_note,omitempty"`
	DurationMs          int64    `json:"duration_ms"`
}

var drillSessionIDSanitizerRe = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// SanitizeDrillSessionID restricts a drill session ID to safe filename characters
// so it can never escape os.TempDir().
func SanitizeDrillSessionID(raw string) string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "default"
	}
	cleaned = drillSessionIDSanitizerRe.ReplaceAllString(cleaned, "-")
	cleaned = strings.Trim(cleaned, "-")
	if cleaned == "" {
		return "default"
	}
	if len(cleaned) > 64 {
		cleaned = cleaned[:64]
	}
	return cleaned
}

// IsDrillSandboxPath reports whether filePath resides inside a drill sandbox
// directory and contains no parent-directory traversal segments.
func IsDrillSandboxPath(filePath string) bool {
	p := strings.TrimSpace(filePath)
	if p == "" {
		return false
	}
	slash := filepath.ToSlash(p)
	if strings.Contains(slash, "/../") || strings.HasSuffix(slash, "/..") || strings.HasPrefix(slash, "../") {
		return false
	}
	return strings.Contains(strings.ToLower(slash), DrillSandboxPrefix)
}
