package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	pb "sentinel/pkg/common"
)

// ActionParameters holds the JSON parameters sent from the server.
type ActionParameters struct {
	TargetID   string `json:"target_id"`
	TargetType string `json:"target_type"`
	AlertID    string `json:"alert_id"`
	// CreateTime is the creation time (Unix seconds) of the target process
	// when it was detected; a kill is refused if the live PID differs.
	CreateTime int64 `json:"create_time,omitempty"`
	// NotAfter is the detection time (Unix seconds): a process with the
	// target PID created after it is a recycled PID and is not killed.
	NotAfter int64 `json:"not_after,omitempty"`
	// QuarantineImage quarantines the executable after a kill.
	QuarantineImage bool `json:"quarantine_image,omitempty"`
	// Notification fields for endpoint user alerts.
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	Severity    string `json:"severity,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	PID         string `json:"pid,omitempty"`
}

// actionResult is the outcome of an action executed on the endpoint.
type actionResult struct {
	Success bool
	Message string
}

func actionOK(format string, args ...interface{}) actionResult {
	return actionResult{Success: true, Message: fmt.Sprintf(format, args...)}
}

func actionFail(format string, args ...interface{}) actionResult {
	return actionResult{Message: fmt.Sprintf(format, args...)}
}

// supportedActions are the action types the agent implements. Anything else
// (including "isolate", which no agent implements yet) is refused rather than
// acknowledged.
var supportedActions = map[string]bool{
	"kill":       true,
	"terminate":  true,
	"quarantine": true,
	"block":      true,
	"allow":      true,
	"isolate":    true,
	"unisolate":  true,
	"notify":     true,
}

// parseAction validates an action and decodes its parameters.
func parseAction(action *pb.Action) (ActionParameters, error) {
	var params ActionParameters
	if action == nil {
		return params, errors.New("empty action")
	}
	if !supportedActions[strings.ToLower(action.ActionType)] {
		return params, fmt.Errorf("unsupported action type %q", action.ActionType)
	}
	if len(action.Parameters) > 0 {
		if err := json.Unmarshal(action.Parameters, &params); err != nil {
			return params, fmt.Errorf("invalid parameters: %w", err)
		}
	}
	params.TargetID = strings.TrimSpace(params.TargetID)
	if params.TargetID == "" {
		return params, errors.New("missing target_id in the action parameters")
	}
	return params, nil
}

// executeAction validates the action and runs it with the platform
// implementation. Safety checks are applied on the endpoint as well as on
// the server: the endpoint is the last line of defense for its own integrity.
func executeAction(action *pb.Action) actionResult {
	params, err := parseAction(action)
	if err != nil {
		return actionFail("%s", err)
	}

	if action.DryRun {
		return actionOK("dry run: would %s %s", strings.ToLower(action.ActionType), params.TargetID)
	}

	switch strings.ToLower(action.ActionType) {
	case "kill", "terminate":
		return terminateTree(params)
	case "quarantine":
		return quarantineFile(params.TargetID)
	case "block":
		return blockNetworkTarget(params.TargetID)
	case "allow":
		return addToAllowlist(params.TargetID)
	case "isolate":
		return isolateHost(params.TargetID)
	case "unisolate":
		return unisolateHost()
	case "notify":
		return notifyThreatUser(params)
	}
	return actionFail("unsupported action type %q", action.ActionType)
}

// stateDirectory holds the agent's own state: identity, quarantine and
// allowlist. Each platform provides defaultStateDirectory; tests redirect it.
var stateDirectory = defaultStateDirectory

// quarantineFile moves a file out of reach on the endpoint. It only succeeds
// if the file really ended up in the quarantine directory.
func quarantineFile(filePath string) actionResult {
	filePath = filepath.Clean(strings.TrimSpace(filePath))
	if filePath == "" || !filepath.IsAbs(filePath) || strings.HasPrefix(filePath, `\\`) {
		return actionFail("quarantine needs an absolute local path, got %q", filePath)
	}
	if reason := protectedQuarantinePath(filePath); reason != "" {
		return actionFail("refusing to quarantine %s: %s", filePath, reason)
	}

	dest, err := moveFileToQuarantine(filePath, filepath.Join(stateDirectory(), "quarantine"))
	if err != nil {
		return actionFail("quarantine failed: %v", err)
	}
	neutralizeQuarantined(dest)
	return actionOK("file %s quarantined to %s", filePath, dest)
}

// maxQuarantineCopy bounds the size of a file that is copied into quarantine
// because it could not be moved, so the agent never loads a huge file into
// memory.
const maxQuarantineCopy = 256 << 20

// moveFileToQuarantine moves a file into the quarantine directory. Moving is
// preferred; when the file is in use or on another volume it is copied and
// the original removed, and the copy is removed again if the original could
// not be deleted.
func moveFileToQuarantine(filePath, quarantineDir string) (string, error) {
	if err := os.MkdirAll(quarantineDir, 0o700); err != nil {
		return "", fmt.Errorf("cannot create the quarantine directory: %w", err)
	}

	dest := filepath.Join(quarantineDir, time.Now().Format("20060102_150405")+"_"+filepath.Base(filePath)+".quarantine")

	info, err := os.Stat(filePath)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", filePath)
	}

	if err := os.Rename(filePath, dest); err == nil {
		return dest, nil
	}

	if info.Size() > maxQuarantineCopy {
		return "", fmt.Errorf("%s cannot be moved and is larger than %d MB", filePath, maxQuarantineCopy>>20)
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return "", fmt.Errorf("%s cannot be moved or read: %w", filePath, err)
	}
	if err := os.WriteFile(dest, data, 0o600); err != nil {
		return "", fmt.Errorf("cannot write the quarantined copy: %w", err)
	}
	if err := os.Remove(filePath); err != nil {
		os.Remove(dest)
		return "", fmt.Errorf("%s was copied but the original could not be removed: %w", filePath, err)
	}
	return dest, nil
}

// addToAllowlist adds a value to the endpoint's allowlist.
func addToAllowlist(target string) actionResult {
	added, err := appendAllowlist(filepath.Join(stateDirectory(), "allowlist"), target)
	if err != nil {
		return actionFail("cannot update the allowlist: %v", err)
	}
	if !added {
		return actionOK("%s is already in the allowlist", target)
	}
	return actionOK("%s added to the allowlist", target)
}

// appendAllowlist adds a value to the allowlist file unless it is already
// there.
func appendAllowlist(allowlistDir, value string) (bool, error) {
	if err := os.MkdirAll(allowlistDir, 0o700); err != nil {
		return false, err
	}
	allowlistFile := filepath.Join(allowlistDir, "allowlist.txt")

	if data, err := os.ReadFile(allowlistFile); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) == value {
				return false, nil
			}
		}
	} else if !os.IsNotExist(err) {
		return false, err
	}

	f, err := os.OpenFile(allowlistFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return false, err
	}
	defer f.Close()
	_, err = f.WriteString(value + "\n")
	return true, err
}

// notifyThreatUser displays a native alert prompt on the endpoint so the user
// can react immediately (e.g. terminate the offending process).
func notifyThreatUser(params ActionParameters) actionResult {
	pid := strings.TrimSpace(params.PID)
	if pid == "" && params.TargetType == "process" {
		pid = params.TargetID
	}
	go platformNotifyThreat(params.Title, params.Description, params.Severity, params.ProcessName, pid)
	return actionOK("notification displayed on endpoint")
}

// isWithin reports whether path is located inside dir.
func isWithin(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
