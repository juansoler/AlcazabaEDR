package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"sentinel/pkg/agent/collectors"
	"sentinel/pkg/agent/livequery"
	"sentinel/pkg/agent/posture"
	"sentinel/pkg/agent/sysmgmt"
	"sentinel/pkg/common"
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
	FilePath    string `json:"file_path,omitempty"`
	// Remote management & quarantine fields.
	Force            bool                            `json:"force,omitempty"`
	ServerURL        string                          `json:"server_url,omitempty"`
	APIKey           string                          `json:"api_key,omitempty"`
	QuarantineID     string                          `json:"quarantine_id,omitempty"`
	QuarantinePath   string                          `json:"quarantine_path,omitempty"`
	TargetPath       string                          `json:"target_path,omitempty"`
	Mode             string                          `json:"mode,omitempty"`
	Query            string                          `json:"query,omitempty"`
	Engine           string                          `json:"engine,omitempty"`
	Software         *sysmgmt.SoftwareRequest        `json:"software,omitempty"`
	ServiceName      string                          `json:"service_name,omitempty"`
	ServiceAction    string                          `json:"service_action,omitempty"`
	PowerAction      string                          `json:"power_action,omitempty"`
	DelaySeconds     int                             `json:"delay_seconds,omitempty"`
	Message          string                          `json:"message,omitempty"`
	Packages         []string                        `json:"packages,omitempty"`
	MaintenanceSync  *common.MaintenanceSyncPayload  `json:"maintenance_sync,omitempty"`
	URLBlocklistSync *common.URLBlocklistSyncPayload `json:"url_blocklist_sync,omitempty"`
	VPatchSync       *common.VirtualPatchSyncPayload `json:"vpatch_sync,omitempty"`
	AppControlSync   *common.AppControlSyncPayload   `json:"appcontrol_sync,omitempty"`
	EndpointAuthSync *common.EndpointAuthSyncPayload `json:"endpoint_auth_sync,omitempty"`
	DrillProbe       *common.DrillProbeRequest       `json:"drill_probe,omitempty"`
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
	"kill":                     true,
	"terminate":                true,
	"suspend":                  true,
	"resume":                   true,
	"quarantine":               true,
	"block":                    true,
	"unblock":                  true,
	"block_domain":             true,
	"unblock_domain":           true,
	"block_url":                true,
	"unblock_url":              true,
	"sync_url_blocklist":       true,
	"allow":                    true,
	"isolate":                  true,
	"unisolate":                true,
	"notify":                   true,
	"update":                   true,
	"update_rules":             true,
	"restore_quarantine":       true,
	"delete_quarantine":        true,
	"set_policy":               true,
	"sync_maintenance_windows": true,
	"sync_vpatch_rules":        true,
	"sync_appcontrol_policy":   true,
	"baseline_appcontrol":      true,
	"vpatch_status":            true,
	"sync_endpoint_auth":       true,
	"live_query":               true,
	"inspect_pid":              true,
	"posture_scan":             true,
	"software_inventory":       true,
	"system_resources":         true,
	"software_install":         true,
	"software_update":          true,
	"software_uninstall":       true,
	"list_services":            true,
	"service_control":          true,
	"check_os_updates":         true,
	"apply_os_updates":         true,
	"power_control":            true,
	"run_drill_probe":          true,
	"cleanup_drill_sandbox":    true,
	"apex_status":              true,
	"memory_scan":              true,
	"rollback_ransomware":      true,
}

// parseAction validates an action and decodes its parameters.
func parseAction(action *pb.Action) (ActionParameters, error) {
	var params ActionParameters
	if action == nil {
		return params, errors.New("empty action")
	}
	kind := strings.ToLower(action.ActionType)
	if !supportedActions[kind] {
		return params, fmt.Errorf("unsupported action type %q", action.ActionType)
	}
	if len(action.Parameters) > 0 {
		if err := json.Unmarshal(action.Parameters, &params); err != nil {
			return params, fmt.Errorf("invalid parameters: %w", err)
		}
	}
	params.TargetID = strings.TrimSpace(params.TargetID)
	if params.TargetID == "" {
		switch kind {
		case "update", "update_rules", "unisolate", "isolate", "set_policy", "sync_maintenance_windows", "sync_url_blocklist", "sync_vpatch_rules", "sync_appcontrol_policy", "baseline_appcontrol", "vpatch_status", "sync_endpoint_auth", "live_query", "posture_scan", "software_inventory",
			"system_resources", "software_install", "software_update", "software_uninstall",
			"list_services", "service_control", "check_os_updates", "apply_os_updates", "power_control",
			"run_drill_probe", "cleanup_drill_sandbox",
			"apex_status", "memory_scan", "rollback_ransomware":
			params.TargetID = globalState.HostID()
		case "restore_quarantine", "delete_quarantine":
			if params.QuarantineID != "" {
				params.TargetID = params.QuarantineID
			} else if params.QuarantinePath != "" {
				params.TargetID = params.QuarantinePath
			}
		}
	}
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
	case "suspend":
		return suspendTree(params)
	case "resume":
		return resumeTree(params)
	case "sync_maintenance_windows":
		return applyMaintenanceSync(params.MaintenanceSync)
	case "quarantine":
		return quarantineFileWithMeta(params.TargetID, action.Reason, params.AlertID)
	case "block":
		return blockNetworkTarget(params.TargetID)
	case "unblock":
		return unblockNetworkTarget(params.TargetID)
	case "block_domain", "block_url":
		return blockDomainOrURL(params.TargetID)
	case "unblock_domain", "unblock_url":
		return unblockDomainOrURL(params.TargetID)
	case "sync_url_blocklist":
		return syncURLBlocklistAction(params.URLBlocklistSync)
	case "sync_vpatch_rules":
		return applyVPatchSync(params.VPatchSync)
	case "vpatch_status":
		return getVPatchStatus()
	case "sync_endpoint_auth":
		if params.EndpointAuthSync == nil {
			return actionFail("missing endpoint_auth_sync payload")
		}
		globalState.SetAdminAuthPolicy(params.EndpointAuthSync.PasswordHash, params.EndpointAuthSync.MaxPauseMinutes)
		notifyTrayRefresh()
		if params.EndpointAuthSync.PasswordHash == "" {
			return actionOK("endpoint override password cleared")
		}
		return actionOK("endpoint override password policy synced (max_pause=%dm)", params.EndpointAuthSync.MaxPauseMinutes)
	case "allow":
		return addToAllowlist(params.TargetID)
	case "isolate":
		target := params.TargetID
		if target == "" || target == globalState.HostID() {
			target = serverAddress()
		}
		res := isolateHost(target)
		if res.Success {
			globalState.SetIsolated(true)
		}
		return res
	case "unisolate":
		res := unisolateHost()
		if res.Success {
			globalState.SetIsolated(false)
		}
		return res
	case "notify":
		return notifyThreatUser(params)
	case "update":
		return forceUpdateAction(params)
	case "update_rules":
		return syncRulesAction(params)
	case "restore_quarantine":
		return restoreQuarantineLocal(params.QuarantineID, params.QuarantinePath, params.TargetPath)
	case "delete_quarantine":
		return deleteQuarantineLocal(params.QuarantineID, params.QuarantinePath)
	case "set_policy":
		if params.Mode != "" {
			globalState.SetPreventionMode(params.Mode)
			return actionOK("prevention policy set to %s", params.Mode)
		}
		return actionFail("missing mode in set_policy")
	case "live_query":
		qCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		res, err := livequery.Execute(qCtx, params.Query, params.Engine)
		if err != nil {
			return actionFail("live_query failed: %v", err)
		}
		raw, err := json.Marshal(res)
		if err != nil {
			return actionFail("live_query encode failed: %v", err)
		}
		return actionResult{Success: true, Message: string(raw)}
	case "inspect_pid":
		pid, err := collectors.ParsePIDString(params.TargetID)
		if err != nil {
			if params.PID != "" {
				pid, err = collectors.ParsePIDString(params.PID)
			}
		}
		if err != nil {
			return actionFail("inspect_pid invalid pid: %v", err)
		}
		info, err := collectors.InspectPID(pid)
		if err != nil {
			return actionFail("inspect_pid failed: %v", err)
		}
		raw, err := json.Marshal(info)
		if err != nil {
			return actionFail("inspect_pid encode failed: %v", err)
		}
		return actionResult{Success: true, Message: string(raw)}
	case "posture_scan":
		rep := posture.RunScan(globalState.HostID())
		raw, err := json.Marshal(rep)
		if err != nil {
			return actionFail("posture_scan encode failed: %v", err)
		}
		return actionResult{Success: true, Message: string(raw)}
	case "software_inventory":
		pkgs := posture.CollectInventory()
		raw, err := json.Marshal(map[string]interface{}{
			"host_id":      globalState.HostID(),
			"os":           runtime.GOOS,
			"packages":     pkgs,
			"count":        len(pkgs),
			"collected_at": time.Now().Unix(),
		})
		if err != nil {
			return actionFail("software_inventory encode failed: %v", err)
		}
		return actionResult{Success: true, Message: string(raw)}
	case "system_resources":
		rCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res := sysmgmt.CollectResources(rCtx, globalState.HostID())
		raw, err := json.Marshal(res)
		if err != nil {
			return actionFail("system_resources encode failed: %v", err)
		}
		return actionResult{Success: true, Message: string(raw)}
	case "software_install", "software_update", "software_uninstall":
		if params.Software == nil {
			return actionFail("missing software parameters")
		}
		req := *params.Software
		if req.Operation == "" {
			req.Operation = strings.TrimPrefix(strings.ToLower(action.ActionType), "software_")
		}
		opLower := strings.ToLower(strings.TrimSpace(req.Operation))
		captureNew := opLower == "install" || opLower == "update"
		snap := beginAuthorizedAppControlInstall(captureNew)
		defer endAuthorizedAppControlInstall(snap)
		if req.APIKey == "" {
			req.APIKey = params.APIKey
		}
		base := strings.TrimRight(params.ServerURL, "/")
		if base == "" {
			base = strings.TrimRight(resolvedHTTPURL(), "/")
		}
		if req.TrustedServerURL == "" {
			req.TrustedServerURL = base
		}
		if req.DownloadURL != "" && strings.HasPrefix(req.DownloadURL, "/") {
			req.DownloadURL = base + req.DownloadURL
		}
		sCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		res := sysmgmt.ExecuteSoftware(sCtx, req)
		raw, _ := json.Marshal(res)
		return actionResult{Success: res.Success, Message: string(raw)}
	case "list_services":
		sCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		svcs, err := sysmgmt.ListServices(sCtx)
		if err != nil {
			return actionFail("list_services failed: %v", err)
		}
		raw, err := json.Marshal(map[string]interface{}{
			"host_id":  globalState.HostID(),
			"os":       runtime.GOOS,
			"services": svcs,
			"count":    len(svcs),
		})
		if err != nil {
			return actionFail("list_services encode failed: %v", err)
		}
		return actionResult{Success: true, Message: string(raw)}
	case "service_control":
		sCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := sysmgmt.ControlService(sCtx, params.ServiceName, params.ServiceAction); err != nil {
			return actionFail("%v", err)
		}
		return actionOK("service %s %s completed", params.ServiceName, params.ServiceAction)
	case "check_os_updates":
		uCtx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		rep := sysmgmt.CheckOSUpdates(uCtx, globalState.HostID())
		raw, err := json.Marshal(rep)
		if err != nil {
			return actionFail("check_os_updates encode failed: %v", err)
		}
		return actionResult{Success: true, Message: string(raw)}
	case "apply_os_updates":
		snap := beginAuthorizedAppControlInstall(false)
		defer endAuthorizedAppControlInstall(snap)
		uCtx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		msg, err := sysmgmt.ApplyOSUpdates(uCtx, params.Packages)
		if err != nil {
			if msg != "" && !strings.Contains(err.Error(), msg) {
				return actionFail("%v: %s", err, msg)
			}
			return actionFail("%v", err)
		}
		return actionOK("%s", msg)
	case "power_control":
		pCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		msg, err := sysmgmt.ExecutePower(pCtx, sysmgmt.PowerRequest{
			Action:       params.PowerAction,
			DelaySeconds: params.DelaySeconds,
			Message:      params.Message,
		})
		if err != nil {
			return actionFail("%v", err)
		}
		return actionOK("%s", msg)
	case "run_drill_probe":
		return runDrillProbeAction(params.DrillProbe)
	case "cleanup_drill_sandbox":
		return cleanupDrillSandboxAction(params.DrillProbe, params.TargetID)
	case "sync_appcontrol_policy":
		return applyAppControlSync(params.AppControlSync)
	case "baseline_appcontrol":
		return captureAndApplyLocalBaseline(params.Packages)
	case "inspect_app_binaries":
		return inspectInstalledAppBinaries(params.TargetPath, params.Query)
	case "apex_status", "memory_scan", "rollback_ransomware":
		return handleApexAction(strings.ToLower(action.ActionType), params)
	}
	return actionFail("unsupported action type %q", action.ActionType)
}

// stateDirectory holds the agent's own state: identity, quarantine and
// allowlist. Each platform provides defaultStateDirectory; tests redirect it.
var stateDirectory = defaultStateDirectory

// quarantineFile moves a file out of reach on the endpoint.
func quarantineFile(filePath string) actionResult {
	return quarantineFileWithMeta(filePath, "Quarantined on endpoint", "")
}

func quarantineFileWithMeta(filePath, reason, alertID string) actionResult {
	filePath = filepath.Clean(strings.TrimSpace(filePath))
	if filePath == "" || !filepath.IsAbs(filePath) || strings.HasPrefix(filePath, `\\`) {
		return actionFail("quarantine needs an absolute local path, got %q", filePath)
	}
	if reason := protectedQuarantinePath(filePath); reason != "" {
		return actionFail("refusing to quarantine %s: %s", filePath, reason)
	}

	var fileSize int64
	if info, err := os.Stat(filePath); err == nil {
		fileSize = info.Size()
	} else if os.IsNotExist(err) {
		for _, item := range globalState.GetQuarantine() {
			if strings.EqualFold(filepath.Clean(item.OriginalPath), filePath) {
				if _, qErr := os.Stat(item.QuarantinePath); qErr == nil {
					payload, _ := json.Marshal(map[string]interface{}{
						"message":         fmt.Sprintf("file %s already quarantined at %s", filePath, item.QuarantinePath),
						"quarantine_id":   item.ID,
						"original_path":   item.OriginalPath,
						"quarantine_path": item.QuarantinePath,
						"file_name":       item.FileName,
						"sha256":          item.SHA256,
						"file_size":       item.FileSize,
					})
					return actionResult{Success: true, Message: string(payload)}
				}
			}
		}
	}
	sha := computeFileSHA256(filePath)

	dest, err := moveFileToQuarantine(filePath, filepath.Join(stateDirectory(), "quarantine"))
	if err != nil {
		return actionFail("quarantine failed: %v", err)
	}
	neutralizeQuarantined(dest)

	qid := fmt.Sprintf("quar_%d", time.Now().UnixNano())
	globalState.AddQuarantine(LocalQuarantineItem{
		ID:             qid,
		OriginalPath:   filePath,
		QuarantinePath: dest,
		FileName:       filepath.Base(filePath),
		SHA256:         sha,
		FileSize:       fileSize,
		Reason:         reason,
		AlertID:        alertID,
		QuarantinedAt:  time.Now().Unix(),
	})

	payload, _ := json.Marshal(map[string]interface{}{
		"message":         fmt.Sprintf("file %s quarantined to %s", filePath, dest),
		"quarantine_id":   qid,
		"original_path":   filePath,
		"quarantine_path": dest,
		"file_name":       filepath.Base(filePath),
		"sha256":          sha,
		"file_size":       fileSize,
	})
	return actionResult{Success: true, Message: string(payload)}
}

func computeFileSHA256(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxQuarantineCopy)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// isWithinQuarantineDir reports whether candidate resolves strictly inside
// <stateDirectory>/quarantine (after symlink evaluation) so caller-supplied
// quarantine paths can never move or delete arbitrary files on disk.
func isWithinQuarantineDir(candidate string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(candidate))
	if cleaned == "" || !filepath.IsAbs(cleaned) {
		return false
	}
	qDir := filepath.Clean(filepath.Join(stateDirectory(), "quarantine"))
	if resolvedQDir, err := filepath.EvalSymlinks(qDir); err == nil {
		qDir = resolvedQDir
	}
	resolved := cleaned
	if eval, err := filepath.EvalSymlinks(cleaned); err == nil {
		resolved = eval
	} else if parentEval, err := filepath.EvalSymlinks(filepath.Dir(cleaned)); err == nil {
		resolved = filepath.Join(parentEval, filepath.Base(cleaned))
	}
	rel, err := filepath.Rel(qDir, resolved)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func restoreQuarantineLocal(qid, qPath, targetPath string) actionResult {
	item, found := globalState.FindAndRemoveQuarantine(qid, qPath)
	src := qPath
	if found && item.QuarantinePath != "" {
		src = item.QuarantinePath
	}
	if src == "" {
		return actionFail("quarantine item %q not found on endpoint", qid)
	}
	if !isWithinQuarantineDir(src) {
		if found {
			globalState.AddQuarantine(item)
		}
		return actionFail("refusing quarantine operation outside quarantine directory: %q", src)
	}
	if targetPath == "" && found {
		targetPath = item.OriginalPath
	}
	if targetPath == "" {
		return actionFail("missing target_path for restore")
	}
	if !filepath.IsAbs(targetPath) {
		if found {
			globalState.AddQuarantine(item)
		}
		return actionFail("target_path %q must be an absolute path", targetPath)
	}
	if reason := protectedQuarantinePath(targetPath); reason != "" {
		if found {
			globalState.AddQuarantine(item)
		}
		return actionFail("refusing to restore into protected path %s: %s", targetPath, reason)
	}
	if _, err := os.Stat(targetPath); err == nil {
		if found {
			globalState.AddQuarantine(item)
		}
		return actionFail("destination %s already exists", targetPath)
	}
	_ = os.Chmod(src, 0o600)
	if err := os.MkdirAll(filepath.Dir(targetPath), 0o755); err != nil {
		if found {
			globalState.AddQuarantine(item)
		}
		return actionFail("cannot create parent directory: %v", err)
	}
	if err := os.Rename(src, targetPath); err != nil {
		data, rErr := os.ReadFile(src)
		if rErr != nil {
			if found {
				globalState.AddQuarantine(item)
			}
			return actionFail("restore failed: %v", err)
		}
		if wErr := os.WriteFile(targetPath, data, 0o644); wErr != nil {
			if found {
				globalState.AddQuarantine(item)
			}
			return actionFail("restore write failed: %v", wErr)
		}
		_ = os.Remove(src)
	}
	return actionOK("restored %s to %s", filepath.Base(src), targetPath)
}

func deleteQuarantineLocal(qid, qPath string) actionResult {
	item, found := globalState.FindAndRemoveQuarantine(qid, qPath)
	src := qPath
	if found && item.QuarantinePath != "" {
		src = item.QuarantinePath
	}
	if src != "" {
		if !isWithinQuarantineDir(src) {
			if found {
				globalState.AddQuarantine(item)
			}
			return actionFail("refusing quarantine operation outside quarantine directory: %q", src)
		}
		_ = os.Chmod(src, 0o600)
		if err := os.Remove(src); err != nil && !os.IsNotExist(err) {
			return actionFail("failed to delete quarantined file: %v", err)
		}
	}
	return actionOK("quarantined file %s permanently deleted", qid)
}

func forceUpdateAction(params ActionParameters) actionResult {
	baseURL := params.ServerURL
	if baseURL == "" {
		baseURL = resolvedHTTPURL()
	}
	apiKey := params.APIKey
	if apiKey == "" {
		apiKey = os.Getenv("SENTINEL_API_KEY")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, msg, err := checkAndApplyUpdate(ctx, &http.Client{Timeout: 60 * time.Second}, baseURL, apiKey, version, params.Force, true)
	if err != nil {
		return actionFail("update failed: %v", err)
	}
	return actionOK("%s", msg)
}

func syncRulesAction(params ActionParameters) actionResult {
	baseURL := params.ServerURL
	if baseURL == "" {
		baseURL = resolvedHTTPURL()
	}
	apiKey := params.APIKey
	if apiKey == "" {
		apiKey = os.Getenv("SENTINEL_API_KEY")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	count, sha, err := syncSignaturesNow(ctx, baseURL, apiKey)
	if err != nil {
		return actionFail("rules sync failed: %v", err)
	}
	return actionOK("synced %d YARA rules (%s)", count, sha[:min(12, len(sha))])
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
	getBehaviorMonitor().AddAllowlist(target)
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
	globalState.AddDetection(LocalDetection{
		ID:          params.AlertID,
		Timestamp:   time.Now().Unix(),
		Severity:    params.Severity,
		Source:      "server_alert",
		RuleID:      params.AlertID,
		Title:       params.Title,
		Description: params.Description,
		FilePath:    params.FilePath,
		ProcessName: params.ProcessName,
		PID:         pid,
		Status:      "active",
	})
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
