package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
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

// HandleAgentEvent records an endpoint block/audit event, pushes it over WebSocket,
// and publishes a detection alert when applicable.
func (a *AppControlServer) HandleAgentEvent(ctx context.Context, server *Server, ev common.AppControlEventPayload) {
	if a == nil {
		return
	}
	a.mgr.RecordEvent(ev)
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
}
