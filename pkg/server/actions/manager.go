package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	pb "sentinel/pkg/common"
)

type ActionManager struct {
	enabled         bool
	requireApproval bool
	dryRunMode      bool
	safeProcesses   map[string]bool
	auditLog        []AuditEntry
	safetyConfig    SafetyConfig
}

type SafetyConfig struct {
	ProtectedProcesses []string `json:"protected_processes"`
	ProtectedPaths     []string `json:"protected_paths"`
	MaxKillRate        int      `json:"max_kill_rate_per_minute"`
	RequireReason      bool     `json:"require_reason"`
}

type AuditEntry struct {
	Timestamp  time.Time `json:"timestamp"`
	ActionType string    `json:"action_type"`
	Target     string    `json:"target"`
	HostID     string    `json:"host_id"`
	User       string    `json:"user"`
	Success    bool      `json:"success"`
	Error      string    `json:"error"`
	DryRun     bool      `json:"dry_run"`
	Reason     string    `json:"reason"`
	ApprovedBy string    `json:"approved_by,omitempty"`
}

type ActionResult struct {
	Success    bool                   `json:"success"`
	Message    string                 `json:"message"`
	Details    map[string]interface{} `json:"details"`
	AuditEntry AuditEntry             `json:"audit"`
}

func NewActionManager() *ActionManager {
	safetyConfig := SafetyConfig{
		ProtectedProcesses: []string{
			"winlogon.exe",
			"csrss.exe",
			"smss.exe",
			"lsass.exe",
			"services.exe",
			"svchost.exe",
		},
		ProtectedPaths: []string{
			"C:\\Windows\\System32",
			"C:\\Windows\\SysWOW64",
			"C:\\Program Files",
			"C:\\Program Files (x86)",
		},
		MaxKillRate:   5, // Max 5 kills per minute
		RequireReason: true,
	}

	return &ActionManager{
		enabled:         true,
		requireApproval: false, // Can be configured via UI
		dryRunMode:      true,  // Safety first - default to dry run
		safeProcesses:   make(map[string]bool),
		auditLog:        make([]AuditEntry, 0),
		safetyConfig:    safetyConfig,
	}
}

func (am *ActionManager) ExecuteAction(ctx context.Context, action *pb.Action, hostID string) (*ActionResult, error) {
	if !am.enabled {
		return &ActionResult{
			Success: false,
			Message: "Action manager disabled",
		}, nil
	}

	// Create audit entry
	auditEntry := AuditEntry{
		Timestamp:  time.Now(),
		ActionType: action.ActionType,
		Target:     string(action.Parameters),
		HostID:     hostID,
		User:       getCurrentUser(),
		DryRun:     action.DryRun || am.dryRunMode,
		Reason:     action.Reason,
		Success:    false,
	}

	// Parse action parameters
	var params map[string]interface{}
	if len(action.Parameters) > 0 {
		if err := json.Unmarshal(action.Parameters, &params); err != nil {
			auditEntry.Error = fmt.Sprintf("Failed to parse parameters: %v", err)
			am.addAuditEntry(auditEntry)
			return &ActionResult{
				Success:    false,
				Message:    "Invalid parameters",
				AuditEntry: auditEntry,
			}, nil
		}
	}

	// Normalize the parameters coming from the wire: the agent and the UI
	// address a target by "target_id", while the local execution paths use
	// "pid". Accept both so checks run against the real target.
	if _, hasPID := params["pid"]; !hasPID {
		if targetID, ok := params["target_id"].(string); ok {
			if pid, err := strconv.Atoi(strings.TrimSpace(targetID)); err == nil {
				params["pid"] = float64(pid)
			}
		}
	}

	// Execute action based on type
	var result *ActionResult
	var err error

	switch strings.ToLower(action.ActionType) {
	case "kill", "terminate":
		result, err = am.executeKillProcess(ctx, params, auditEntry)
	case "quarantine":
		result, err = am.executeQuarantineFile(ctx, params, auditEntry)
	case "isolate":
		result, err = am.executeIsolateHost(ctx, params, auditEntry)
	case "collect":
		result, err = am.executeCollectArtifact(ctx, params, auditEntry)
	default:
		auditEntry.Error = fmt.Sprintf("Unknown action type: %s", action.ActionType)
		am.addAuditEntry(auditEntry)
		return &ActionResult{
			Success:    false,
			Message:    "Unknown action type",
			AuditEntry: auditEntry,
		}, nil
	}

	if err != nil {
		return nil, err
	}

	return result, nil
}

func (am *ActionManager) executeKillProcess(ctx context.Context, params map[string]interface{}, auditEntry AuditEntry) (*ActionResult, error) {
	pid, ok := params["pid"].(float64)
	if !ok {
		auditEntry.Error = "Missing or invalid PID parameter"
		am.addAuditEntry(auditEntry)
		return &ActionResult{
			Success:    false,
			Message:    "Missing PID parameter",
			AuditEntry: auditEntry,
		}, nil
	}

	pidInt := int(pid)
	auditEntry.Target = fmt.Sprintf("PID %d", pidInt)

	// Safety checks
	if !am.safetyKillProcess(pidInt, auditEntry) {
		auditEntry.Success = false
		am.addAuditEntry(auditEntry)
		return &ActionResult{
			Success:    false,
			Message:    "Safety check failed",
			AuditEntry: auditEntry,
		}, nil
	}

	// Check if already in dry run mode or action specifies dry run
	if auditEntry.DryRun {
		auditEntry.Success = true
		auditEntry.Error = "DRY RUN - Process would be killed"
		am.addAuditEntry(auditEntry)
		return &ActionResult{
			Success: true,
			Message: "DRY RUN - Process would be killed",
			Details: map[string]interface{}{
				"pid":     pidInt,
				"dry_run": true,
			},
			AuditEntry: auditEntry,
		}, nil
	}

	// Execute kill based on OS
	var success bool
	var err error

	if runtime.GOOS == "windows" {
		success, err = am.killProcessWindows(pidInt)
	} else {
		success, err = am.killProcessUnix(pidInt)
	}

	auditEntry.Success = success
	if err != nil {
		auditEntry.Error = err.Error()
	}

	am.addAuditEntry(auditEntry)

	return &ActionResult{
		Success: success,
		Message: fmt.Sprintf("Process kill %s", map[bool]string{true: "successful", false: "failed"}[success]),
		Details: map[string]interface{}{
			"pid":    pidInt,
			"method": runtime.GOOS,
		},
		AuditEntry: auditEntry,
	}, nil
}

func (am *ActionManager) killProcessWindows(pid int) (bool, error) {
	// Use taskkill command for Windows
	cmd := exec.Command("taskkill", "/F", "/PID", strconv.Itoa(pid))
	output, err := cmd.CombinedOutput()

	if err != nil {
		return false, fmt.Errorf("taskkill failed: %v, output: %s", err, string(output))
	}

	// Check if process was actually killed
	return strings.Contains(string(output), "successfully terminated"), nil
}

func (am *ActionManager) killProcessUnix(pid int) (bool, error) {
	// Use kill command for Unix-like systems
	process, err := os.FindProcess(pid)
	if err != nil {
		return false, err
	}

	err = process.Kill()
	return err == nil, err
}

func (am *ActionManager) safetyKillProcess(pid int, auditEntry AuditEntry) bool {
	// Check rate limiting
	if !am.checkKillRate() {
		auditEntry.Error = "Rate limit exceeded - too many kills"
		return false
	}

	// Check protected processes
	if am.isProtectedProcess(pid) {
		auditEntry.Error = "Cannot kill protected system process"
		return false
	}

	// Check if process exists
	if !am.processExists(pid) {
		auditEntry.Error = "Process does not exist"
		return false
	}

	return true
}

func (am *ActionManager) isProtectedProcess(pid int) bool {
	// Get process name to check against protected list
	processName, err := am.getProcessName(pid)
	if err != nil {
		return true // Err on side of caution
	}

	processName = strings.ToLower(processName)
	for _, protected := range am.safetyConfig.ProtectedProcesses {
		if strings.Contains(processName, strings.ToLower(protected)) {
			return true
		}
	}

	return false
}

func (am *ActionManager) getProcessName(pid int) (string, error) {
	if runtime.GOOS == "windows" {
		// Use wmic to get process name
		cmd := exec.Command("wmic", "process", "where", fmt.Sprintf("ProcessId=%d", pid), "get", "Name", "/value")
		output, err := cmd.Output()
		if err != nil {
			return "", err
		}

		lines := strings.Split(string(output), "\n")
		for _, line := range lines {
			if strings.HasPrefix(line, "Name=") {
				return strings.TrimSpace(strings.TrimPrefix(line, "Name=")), nil
			}
		}
		return "", fmt.Errorf("process name not found")
	} else {
		// Use ps command for Unix
		cmd := exec.Command("ps", "-p", strconv.Itoa(pid), "-o", "comm=")
		output, err := cmd.Output()
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(output)), nil
	}
}

func (am *ActionManager) processExists(pid int) bool {
	if runtime.GOOS == "windows" {
		cmd := exec.Command("tasklist", "/FI", fmt.Sprintf("PID eq %d", pid), "/FO", "CSV")
		output, err := cmd.Output()
		if err != nil {
			return false
		}
		return strings.Contains(string(output), strconv.Itoa(pid))
	} else {
		process, err := os.FindProcess(pid)
		if err != nil {
			return false
		}

		err = process.Signal(syscall.Signal(0)) // Don't actually send signal, just check
		return err == nil
	}
}

func (am *ActionManager) checkKillRate() bool {
	// Count kills in the last minute
	now := time.Now()
	recentKills := 0

	for _, entry := range am.auditLog {
		if entry.ActionType == "kill" &&
			entry.Success &&
			!entry.DryRun &&
			now.Sub(entry.Timestamp) < time.Minute {
			recentKills++
		}
	}

	return recentKills < am.safetyConfig.MaxKillRate
}

func (am *ActionManager) executeQuarantineFile(ctx context.Context, params map[string]interface{}, auditEntry AuditEntry) (*ActionResult, error) {
	filePath, ok := params["path"].(string)
	if !ok {
		auditEntry.Error = "Missing file path parameter"
		am.addAuditEntry(auditEntry)
		return &ActionResult{
			Success:    false,
			Message:    "Missing file path",
			AuditEntry: auditEntry,
		}, nil
	}

	auditEntry.Target = filePath

	// Safety check
	if !am.safetyQuarantineFile(filePath, auditEntry) {
		auditEntry.Success = false
		am.addAuditEntry(auditEntry)
		return &ActionResult{
			Success:    false,
			Message:    "Safety check failed",
			AuditEntry: auditEntry,
		}, nil
	}

	if auditEntry.DryRun {
		auditEntry.Success = true
		auditEntry.Error = "DRY RUN - File would be quarantined"
		am.addAuditEntry(auditEntry)
		return &ActionResult{
			Success: true,
			Message: "DRY RUN - File would be quarantined",
			Details: map[string]interface{}{
				"file_path": filePath,
				"dry_run":   true,
			},
			AuditEntry: auditEntry,
		}, nil
	}

	// Create quarantine directory
	quarantineDir := filepath.Join(os.TempDir(), "sentinel_quarantine")
	if err := os.MkdirAll(quarantineDir, 0700); err != nil {
		auditEntry.Error = fmt.Sprintf("Failed to create quarantine dir: %v", err)
		am.addAuditEntry(auditEntry)
		return &ActionResult{
			Success:    false,
			Message:    "Failed to create quarantine directory",
			AuditEntry: auditEntry,
		}, nil
	}

	// Move file to quarantine
	quarantinePath := filepath.Join(quarantineDir, fmt.Sprintf("%d_%s", time.Now().Unix(), filepath.Base(filePath)))
	err := os.Rename(filePath, quarantinePath)

	auditEntry.Success = err == nil
	if err != nil {
		auditEntry.Error = err.Error()
	}

	am.addAuditEntry(auditEntry)

	return &ActionResult{
		Success: err == nil,
		Message: fmt.Sprintf("File quarantine %s", map[bool]string{true: "successful", false: "failed"}[err == nil]),
		Details: map[string]interface{}{
			"original_path":   filePath,
			"quarantine_path": quarantinePath,
		},
		AuditEntry: auditEntry,
	}, nil
}

func (am *ActionManager) safetyQuarantineFile(filePath string, auditEntry AuditEntry) bool {
	// Check protected paths
	for _, protected := range am.safetyConfig.ProtectedPaths {
		if strings.HasPrefix(strings.ToLower(filePath), strings.ToLower(protected)) {
			auditEntry.Error = "Cannot quarantine protected system file"
			return false
		}
	}

	// Check if file exists
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		auditEntry.Error = "File does not exist"
		return false
	}

	return true
}

func (am *ActionManager) executeIsolateHost(ctx context.Context, params map[string]interface{}, auditEntry AuditEntry) (*ActionResult, error) {
	auditEntry.Target = "host_isolation"

	if auditEntry.DryRun {
		auditEntry.Success = true
		auditEntry.Error = "DRY RUN - Host would be isolated"
		am.addAuditEntry(auditEntry)
		return &ActionResult{
			Success: true,
			Message: "DRY RUN - Host would be isolated from network",
			Details: map[string]interface{}{
				"action":  "network_isolation",
				"dry_run": true,
			},
			AuditEntry: auditEntry,
		}, nil
	}

	// For isolation, we would typically:
	// 1. Block network interfaces
	// 2. Stop certain services
	// 3. Restrict user access

	// This is a placeholder for actual isolation logic
	auditEntry.Success = true
	auditEntry.Error = "Host isolation not implemented - placeholder"
	am.addAuditEntry(auditEntry)

	return &ActionResult{
		Success: true,
		Message: "Host isolation placeholder",
		Details: map[string]interface{}{
			"action": "network_isolation",
			"status": "placeholder",
		},
		AuditEntry: auditEntry,
	}, nil
}

func (am *ActionManager) executeCollectArtifact(ctx context.Context, params map[string]interface{}, auditEntry AuditEntry) (*ActionResult, error) {
	artifactType, ok := params["type"].(string)
	if !ok {
		artifactType = "memory_dump" // Default
	}

	pid, hasPID := params["pid"].(float64)
	auditEntry.Target = fmt.Sprintf("artifact_%s", artifactType)

	if auditEntry.DryRun {
		auditEntry.Success = true
		auditEntry.Error = fmt.Sprintf("DRY RUN - %s would be collected", artifactType)
		am.addAuditEntry(auditEntry)
		return &ActionResult{
			Success: true,
			Message: fmt.Sprintf("DRY RUN - %s would be collected", artifactType),
			Details: map[string]interface{}{
				"artifact_type": artifactType,
				"dry_run":       true,
			},
			AuditEntry: auditEntry,
		}, nil
	}

	var success bool
	var err error

	switch artifactType {
	case "memory_dump":
		if hasPID {
			success, err = am.collectMemoryDump(int(pid))
		} else {
			err = fmt.Errorf("PID required for memory dump")
		}
	case "file":
		filePath, ok := params["path"].(string)
		if ok {
			success, err = am.collectFile(filePath)
		} else {
			err = fmt.Errorf("Path required for file collection")
		}
	default:
		err = fmt.Errorf("Unknown artifact type: %s", artifactType)
	}

	auditEntry.Success = success
	if err != nil {
		auditEntry.Error = err.Error()
	}

	am.addAuditEntry(auditEntry)

	return &ActionResult{
		Success: success,
		Message: fmt.Sprintf("Artifact collection %s", map[bool]string{true: "successful", false: "failed"}[success]),
		Details: map[string]interface{}{
			"artifact_type": artifactType,
		},
		AuditEntry: auditEntry,
	}, nil
}

func (am *ActionManager) collectMemoryDump(pid int) (bool, error) {
	// Placeholder for memory dump collection
	// In real implementation, would use tools like:
	// - Windows: MiniDumpWriteDump
	// - Linux: gcore, /proc/pid/mem
	collectDir := filepath.Join(os.TempDir(), "sentinel_artifacts")
	os.MkdirAll(collectDir, 0700)

	dumpPath := filepath.Join(collectDir, fmt.Sprintf("memory_dump_%d_%d.dmp", pid, time.Now().Unix()))

	// Create empty file as placeholder
	file, err := os.Create(dumpPath)
	if err != nil {
		return false, err
	}
	file.Close()

	log.Printf("Memory dump placeholder created: %s", dumpPath)
	return true, nil
}

func (am *ActionManager) collectFile(filePath string) (bool, error) {
	// Copy file to artifacts directory
	collectDir := filepath.Join(os.TempDir(), "sentinel_artifacts")
	os.MkdirAll(collectDir, 0700)

	collectPath := filepath.Join(collectDir, fmt.Sprintf("collected_%d_%s", time.Now().Unix(), filepath.Base(filePath)))

	err := copyFile(filePath, collectPath)
	return err == nil, err
}

func copyFile(src, dst string) error {
	source, err := os.Open(src)
	if err != nil {
		return err
	}
	defer source.Close()

	destination, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer destination.Close()

	_, err = destination.ReadFrom(source)
	return err
}

func (am *ActionManager) addAuditEntry(entry AuditEntry) {
	am.auditLog = append(am.auditLog, entry)

	// Keep only last 1000 entries
	if len(am.auditLog) > 1000 {
		am.auditLog = am.auditLog[1:]
	}

	log.Printf("AUDIT: %s - %s - %s - Success: %t - DryRun: %t",
		entry.Timestamp.Format(time.RFC3339),
		entry.ActionType,
		entry.Target,
		entry.Success,
		entry.DryRun)
}

func (am *ActionManager) GetAuditLog(limit int) []AuditEntry {
	if limit > len(am.auditLog) {
		limit = len(am.auditLog)
	}

	return am.auditLog[len(am.auditLog)-limit:]
}

func (am *ActionManager) Enable() {
	am.enabled = true
	log.Println("Action manager enabled")
}

func (am *ActionManager) Disable() {
	am.enabled = false
	log.Println("Action manager disabled")
}

func (am *ActionManager) SetDryRun(dryRun bool) {
	am.dryRunMode = dryRun
	log.Printf("Action manager dry run mode: %t", dryRun)
}

func (am *ActionManager) SetRequireApproval(require bool) {
	am.requireApproval = require
	log.Printf("Action manager require approval: %t", require)
}

// Enabled reports whether response actions can be executed at all.
func (am *ActionManager) Enabled() bool {
	return am.enabled
}

// RequiresApproval reports whether sensitive actions need an operator
// approval before they are executed.
func (am *ActionManager) RequiresApproval() bool {
	return am.requireApproval
}

// DryRun reports whether the manager runs in dry-run mode by default.
func (am *ActionManager) DryRun() bool {
	return am.dryRunMode
}

func getCurrentUser() string {
	if runtime.GOOS == "windows" {
		cmd := exec.Command("whoami")
		output, err := cmd.Output()
		if err != nil {
			return "unknown"
		}
		return strings.TrimSpace(string(output))
	} else {
		cmd := exec.Command("id", "-un")
		output, err := cmd.Output()
		if err != nil {
			return "unknown"
		}
		return strings.TrimSpace(string(output))
	}
}
