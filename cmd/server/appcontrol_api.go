package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/appcontrol"
	"sentinel/pkg/server/detection"
)

// AppControlServer manages centralized Application Control policies,
// fleet synchronization over gRPC, event recording, and 1-click approvals.
type AppControlServer struct {
	mgr            *appcontrol.Manager
	streamManager  *AgentStreamManager
	responseServer *ResponseServer
	wsHub          *WebSocketHub
}

// NewAppControlServer constructs an AppControlServer backed by dataDir.
func NewAppControlServer(dataDir string, streamManager *AgentStreamManager, responseServer *ResponseServer, wsHub *WebSocketHub) *AppControlServer {
	return &AppControlServer{
		mgr:            appcontrol.NewManager(dataDir),
		streamManager:  streamManager,
		responseServer: responseServer,
		wsHub:          wsHub,
	}
}

// SyncHost pushes the effective Application Control policy to one connected endpoint.
func (a *AppControlServer) SyncHost(hostID string) {
	if a == nil || a.streamManager == nil || hostID == "" {
		return
	}
	policy := a.mgr.EffectivePolicy(hostID)
	payload := common.AppControlSyncPayload{
		Policy:    policy,
		HostID:    hostID,
		UpdatedAt: time.Now().Unix(),
	}
	raw, err := json.Marshal(actionDispatchParams{
		TargetID:       hostID,
		TargetType:     "host",
		AlertID:        "appcontrol",
		AppControlSync: &payload,
	})
	if err != nil {
		return
	}
	_ = a.streamManager.SendAction(hostID, &pb.Action{
		ActionId:   fmt.Sprintf("appctl_sync_%d", time.Now().UnixNano()),
		ActionType: "sync_appcontrol_policy",
		Parameters: raw,
	})
}

// SyncAllConnected pushes the effective policy to every currently connected agent.
func (a *AppControlServer) SyncAllConnected() int {
	if a == nil || a.streamManager == nil {
		return 0
	}
	hosts := a.streamManager.ConnectedHosts()
	for _, hostID := range hosts {
		a.SyncHost(hostID)
	}
	return len(hosts)
}

// PreauthorizeInstaller adds sha256 (when non-empty) to the global and host
// override Application Control policies and syncs either all connected hosts
// (when syncAll is true and the hash was newly added) or the specified targetHosts.
func (a *AppControlServer) PreauthorizeInstaller(sha256 string, targetHosts []string, syncAll bool) (bool, int) {
	if a == nil || a.mgr == nil {
		return false, 0
	}
	added := false
	if strings.TrimSpace(sha256) != "" {
		_, added = a.mgr.PreauthorizeHash(sha256)
	}
	synced := 0
	if syncAll {
		if added {
			synced = a.SyncAllConnected()
		}
		return added, synced
	}
	seen := make(map[string]bool, len(targetHosts))
	for _, hostID := range targetHosts {
		hostID = strings.TrimSpace(hostID)
		if hostID == "" || seen[hostID] {
			continue
		}
		seen[hostID] = true
		a.SyncHost(hostID)
		synced++
	}
	return added, synced
}

// HandleAgentEvent records an endpoint block/audit/hash_updated event, pushes it
// over WebSocket, auto-refreshes policy hashes on verified updates, and publishes
// threat alerts for blocked/audited executions.
func (a *AppControlServer) HandleAgentEvent(ctx context.Context, server *Server, ev common.AppControlEventPayload) {
	if a == nil {
		return
	}
	a.mgr.RecordEvent(ev)
	if ev.Action == "hash_updated" && ev.SHA256 != "" {
		a.mgr.UpsertHashUpdate(ev.HostID, ev.FilePath, ev.ProcessName, ev.OldSHA256, ev.SHA256, ev.Signer, ev.SignedValid, ev.Category)
		if a.wsHub != nil {
			a.wsHub.BroadcastEvent(map[string]interface{}{
				"type":  "appcontrol_event",
				"event": ev,
			})
		}
		return
	}
	if a.wsHub != nil {
		a.wsHub.BroadcastEvent(map[string]interface{}{
			"type":  "appcontrol_event",
			"event": ev,
		})
	}
	if server != nil && server.alertService != nil {
		sev := "medium"
		if ev.Action == "blocked" || ev.Action == "quarantined" {
			sev = "high"
		}
		server.alertService.Publish(ctx, &detection.Alert{
			ID:          fmt.Sprintf("appctl_%s_%d", ev.HostID, time.Now().UnixNano()),
			RuleID:      "appcontrol/" + ev.Category,
			RuleTitle:   fmt.Sprintf("Control de Apps [%s]: %s", ev.Action, ev.ProcessName),
			Severity:    sev,
			Description: ev.Reason,
			HostID:      ev.HostID,
			EventID:     ev.EventID,
			Timestamp:   time.Now().UTC(),
			Source:      "appcontrol",
			EventData: map[string]interface{}{
				"process_name": ev.ProcessName,
				"path":         ev.FilePath,
				"command_line": ev.CommandLine,
				"sha256":       ev.SHA256,
				"signer":       ev.Signer,
				"category":     ev.Category,
				"action":       ev.Action,
			},
		})
	}
}

// SetupRoutes mounts Application Control endpoints under /api/v1.
func (a *AppControlServer) SetupRoutes(api *gin.RouterGroup) {
	api.GET("/appcontrol/policy", func(c *gin.Context) {
		c.JSON(http.StatusOK, a.mgr.GetPolicy())
	})
	api.PUT("/appcontrol/policy", func(c *gin.Context) {
		var p common.AppControlPolicy
		if err := c.ShouldBindJSON(&p); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		saved, err := a.mgr.SetPolicy(p)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		synced := a.SyncAllConnected()
		c.JSON(http.StatusOK, gin.H{"policy": saved, "synced_hosts": synced})
	})
	api.PUT("/appcontrol/hosts/:host_id/policy", func(c *gin.Context) {
		hostID := c.Param("host_id")
		var p common.AppControlPolicy
		if err := c.ShouldBindJSON(&p); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		saved, err := a.mgr.SetHostPolicy(hostID, p)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		a.SyncHost(hostID)
		c.JSON(http.StatusOK, gin.H{"host_id": hostID, "policy": saved})
	})
	api.POST("/appcontrol/sync", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"synced_hosts": a.SyncAllConnected()})
	})
	api.GET("/appcontrol/events", func(c *gin.Context) {
		limit, _ := strconv.Atoi(c.Query("limit"))
		events := a.mgr.ListEvents(c.Query("host_id"), limit)
		c.JSON(http.StatusOK, gin.H{"events": events, "count": len(events)})
	})
	api.POST("/appcontrol/approve", func(c *gin.Context) {
		var req struct {
			Kind  string `json:"kind" binding:"required"`
			Value string `json:"value" binding:"required"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		saved, err := a.mgr.Approve(req.Kind, req.Value)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		synced := a.SyncAllConnected()
		c.JSON(http.StatusOK, gin.H{"policy": saved, "synced_hosts": synced})
	})
	api.POST("/appcontrol/block", func(c *gin.Context) {
		var req struct {
			Kind  string `json:"kind" binding:"required"`
			Value string `json:"value" binding:"required"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		saved, err := a.mgr.Block(req.Kind, req.Value)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		synced := a.SyncAllConnected()
		c.JSON(http.StatusOK, gin.H{"policy": saved, "synced_hosts": synced})
	})

	api.POST("/appcontrol/block-app", func(c *gin.Context) {
		var req struct {
			AppName         string `json:"app_name"`
			ProcessName     string `json:"process_name"`
			InstallLocation string `json:"install_location"`
			SHA256          string `json:"sha256"`
			HostID          string `json:"host_id"`
			PID             uint32 `json:"pid"`
			KillRunning     *bool  `json:"kill_running"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		procNorm := strings.ToLower(strings.TrimSpace(req.ProcessName))
		appNorm := strings.ToLower(strings.TrimSpace(req.AppName))
		if isProtectedBlockAppName(procNorm) || isProtectedBlockAppName(appNorm) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "cannot block protected OS or Sentinel agent process"})
			return
		}

		var names []string
		var hashes []string
		if procNorm != "" {
			names = append(names, procNorm)
		}
		if sha := strings.ToLower(strings.TrimSpace(req.SHA256)); sha != "" {
			hashes = append(hashes, sha)
		}

		// Collect known executables from BaselineEntries under install_location.
		if loc := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(req.InstallLocation), `\`, "/")); loc != "" {
			for _, e := range a.mgr.GetPolicy().BaselineEntries {
				ep := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(e.Path), `\`, "/"))
				if strings.HasPrefix(ep, loc) {
					if base := strings.ToLower(filepath.Base(ep)); base != "" && !isProtectedBlockAppName(base) {
						names = append(names, base)
					}
					if sha := strings.ToLower(strings.TrimSpace(e.SHA256)); sha != "" {
						hashes = append(hashes, sha)
					}
				}
			}
		}

		// Inspect the endpoint's installed directory/inventory when available.
		if strings.TrimSpace(req.HostID) != "" && a.responseServer != nil && (strings.TrimSpace(req.InstallLocation) != "" || (procNorm == "" && appNorm != "")) {
			actionID := fmt.Sprintf("appctl_insp_%d", time.Now().UnixNano())
			status, msg := a.responseServer.dispatchConfirmedAndWait(c.Request.Context(), actionID, strings.TrimSpace(req.HostID), "inspect_app_binaries", actionDispatchParams{
				TargetID:   strings.TrimSpace(req.HostID),
				TargetType: "host",
				AlertID:    "appcontrol",
				TargetPath: strings.TrimSpace(req.InstallLocation),
				Query:      strings.TrimSpace(req.AppName),
			}, "Inspect installed application binaries for blocking", 10*time.Second)
			if status == "completed" {
				var insp struct {
					Names  []string `json:"names"`
					Hashes []string `json:"hashes"`
				}
				if err := json.Unmarshal([]byte(msg), &insp); err == nil {
					for _, n := range insp.Names {
						nl := strings.ToLower(strings.TrimSpace(n))
						if nl != "" && !isProtectedBlockAppName(nl) {
							names = append(names, nl)
						}
					}
					for _, h := range insp.Hashes {
						if hl := strings.ToLower(strings.TrimSpace(h)); hl != "" {
							hashes = append(hashes, hl)
						}
					}
				}
			}
		}

		if len(names) == 0 && len(hashes) == 0 && appNorm != "" {
			names = append(names, appNorm)
		}

		saved, added := a.mgr.BlockApp(names, hashes)
		synced := a.SyncAllConnected()

		killRunning := req.KillRunning == nil || *req.KillRunning
		if killRunning && strings.TrimSpace(req.HostID) != "" && req.PID > 0 && a.responseServer != nil &&
			(saved.Mode == common.AppControlModeOff || saved.Mode == common.AppControlModeAudit) {
			actionID := fmt.Sprintf("appctl_kill_%d", time.Now().UnixNano())
			_, _ = a.responseServer.dispatchConfirmedAndWait(c.Request.Context(), actionID, strings.TrimSpace(req.HostID), "terminate", actionDispatchParams{
				TargetID:   strconv.FormatUint(uint64(req.PID), 10),
				TargetType: "process",
				AlertID:    "appcontrol",
			}, "Terminate blocked application process", 5*time.Second)
		}

		c.JSON(http.StatusOK, gin.H{
			"policy":         saved,
			"blocked_names":  names,
			"blocked_hashes": hashes,
			"added_rules":    added,
			"synced_hosts":   synced,
			"mode":           saved.Mode,
		})
	})

	// Export 24h (or ?hours=N) audit events as portable JSON for learning.
	api.GET("/appcontrol/audit/export", func(c *gin.Context) {
		hours, _ := strconv.Atoi(c.Query("hours"))
		if hours <= 0 {
			hours = 24
		}
		exp := a.mgr.ExportAudit(hours, c.Query("host_id"), time.Now())
		if c.Query("download") == "true" || c.Query("download") == "1" {
			filename := fmt.Sprintf("appcontrol-audit-%dh-%s.json", hours, time.Now().Format("20060102-1504"))
			c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
		}
		c.JSON(http.StatusOK, exp)
	})

	// Learn legitimate apps from recent audit window OR an uploaded JSON export.
	api.POST("/appcontrol/audit/learn", func(c *gin.Context) {
		var req struct {
			Hours             int                           `json:"hours"`
			HostID            string                        `json:"host_id"`
			ApproveHashes     *bool                         `json:"approve_hashes"`
			ApprovePublishers *bool                         `json:"approve_publishers"`
			ApprovePaths      *bool                         `json:"approve_paths"`
			ImportBundle      *common.AppControlAuditExport `json:"import_bundle"`
		}
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		var exp common.AppControlAuditExport
		if req.ImportBundle != nil {
			exp = *req.ImportBundle
		} else {
			hours := req.Hours
			if hours <= 0 {
				hours = 24
			}
			exp = a.mgr.ExportAudit(hours, req.HostID, time.Now())
		}
		apHashes := req.ApproveHashes == nil || *req.ApproveHashes
		apPubs := req.ApprovePublishers == nil || *req.ApprovePublishers
		apPaths := req.ApprovePaths != nil && *req.ApprovePaths
		saved, added := a.mgr.ApplyLearned(exp, apHashes, apPubs, apPaths)
		synced := a.SyncAllConnected()
		c.JSON(http.StatusOK, gin.H{
			"added_rules":  added,
			"unique_apps":  exp.UniqueApps,
			"total_events": exp.TotalEvents,
			"policy":       saved,
			"synced_hosts": synced,
		})
	})

	// Capture golden baseline ("legitimizar") from one connected endpoint.
	api.POST("/appcontrol/hosts/:host_id/baseline", func(c *gin.Context) {
		if a.responseServer == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "response server unavailable"})
			return
		}
		hostID := c.Param("host_id")
		var req struct {
			ExtraDirs []string `json:"extra_dirs"`
		}
		_ = c.ShouldBindJSON(&req)
		report, added, err := a.captureHostBaseline(c.Request.Context(), hostID, req.ExtraDirs)
		if err != nil {
			c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
			return
		}
		synced := a.SyncAllConnected()
		c.JSON(http.StatusOK, gin.H{
			"report":       report,
			"added_hashes": added,
			"synced_hosts": synced,
			"policy":       a.mgr.GetPolicy(),
		})
	})

	// Capture golden baseline across all connected endpoints.
	api.POST("/appcontrol/baseline", func(c *gin.Context) {
		if a.streamManager == nil || a.responseServer == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "fleet stream unavailable"})
			return
		}
		var req struct {
			ExtraDirs []string `json:"extra_dirs"`
		}
		_ = c.ShouldBindJSON(&req)
		hosts := a.streamManager.ConnectedHosts()
		totalAdded := 0
		var reports []common.AppControlBaselineReport
		var errs []string
		for _, hostID := range hosts {
			rep, added, err := a.captureHostBaseline(c.Request.Context(), hostID, req.ExtraDirs)
			if err != nil {
				errs = append(errs, hostID+": "+err.Error())
				continue
			}
			totalAdded += added
			reports = append(reports, rep)
		}
		synced := a.SyncAllConnected()
		c.JSON(http.StatusOK, gin.H{
			"hosts_targeted": len(hosts),
			"reports":        reports,
			"added_hashes":   totalAdded,
			"errors":         errs,
			"synced_hosts":   synced,
			"policy":         a.mgr.GetPolicy(),
		})
	})
}

func (a *AppControlServer) captureHostBaseline(ctx context.Context, hostID string, extraDirs []string) (common.AppControlBaselineReport, int, error) {
	actionID := fmt.Sprintf("appctl_base_%d", time.Now().UnixNano())
	status, msg := a.responseServer.dispatchConfirmedAndWait(ctx, actionID, hostID, "baseline_appcontrol", actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		AlertID:    "appcontrol",
		Packages:   extraDirs,
	}, "Capture golden baseline of installed & running software", 45*time.Second)
	if status != "completed" {
		return common.AppControlBaselineReport{}, 0, fmt.Errorf("baseline status=%s: %s", status, msg)
	}
	var report common.AppControlBaselineReport
	if err := json.Unmarshal([]byte(msg), &report); err != nil {
		return common.AppControlBaselineReport{}, 0, fmt.Errorf("invalid baseline payload: %w", err)
	}
	_, added := a.mgr.MergeBaselineReport(report)
	return report, added, nil
}

func isProtectedBlockAppName(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "sentinel-agent", "sentinel-agent.exe",
		"svchost.exe", "explorer.exe", "lsass.exe", "csrss.exe",
		"wininit.exe", "winlogon.exe", "services.exe", "smss.exe",
		"system", "systemd", "init", "sshd":
		return true
	}
	return false
}
