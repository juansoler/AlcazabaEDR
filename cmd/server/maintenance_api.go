package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/maintenance"
)

// MaintenanceServer exposes REST endpoints for maintenance windows ("preavisos")
// and pushes signed window updates to connected agents over gRPC.
type MaintenanceServer struct {
	mgr           *maintenance.Manager
	streamManager *AgentStreamManager
	wsHub         *WebSocketHub
}

func NewMaintenanceServer(mgr *maintenance.Manager, streamManager *AgentStreamManager, wsHub *WebSocketHub) *MaintenanceServer {
	return &MaintenanceServer{
		mgr:           mgr,
		streamManager: streamManager,
		wsHub:         wsHub,
	}
}

func (ms *MaintenanceServer) SetupRoutes(router *gin.RouterGroup) {
	if ms == nil || ms.mgr == nil {
		return
	}
	router.GET("/maintenance-windows", ms.ListWindows)
	router.POST("/maintenance-windows", ms.CreateWindow)
	router.DELETE("/maintenance-windows/:id", ms.RevokeWindow)
}

func (ms *MaintenanceServer) ListWindows(c *gin.Context) {
	hostID := strings.TrimSpace(c.Query("host_id"))
	activeOnly := strings.EqualFold(c.Query("active_only"), "true")
	windows := ms.mgr.List(hostID, activeOnly)
	if windows == nil {
		windows = []common.MaintenanceWindow{}
	}
	c.JSON(http.StatusOK, gin.H{"windows": windows})
}

func (ms *MaintenanceServer) CreateWindow(c *gin.Context) {
	var req common.MaintenanceWindow
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	created, err := ms.mgr.Create(c.Request.Context(), req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if ms.wsHub != nil {
		ms.wsHub.BroadcastEvent(map[string]interface{}{
			"kind":   "maintenance_updated",
			"action": "created",
			"window": created,
		})
	}
	ms.syncScope(created.HostID)
	c.JSON(http.StatusCreated, created)
}

func (ms *MaintenanceServer) RevokeWindow(c *gin.Context) {
	id := c.Param("id")
	revoked, err := ms.mgr.Revoke(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}

	if ms.wsHub != nil {
		ms.wsHub.BroadcastEvent(map[string]interface{}{
			"kind":   "maintenance_updated",
			"action": "revoked",
			"window": revoked,
		})
	}
	ms.syncScope(revoked.HostID)
	c.JSON(http.StatusOK, revoked)
}

func (ms *MaintenanceServer) syncScope(hostID string) {
	if ms.streamManager == nil {
		return
	}
	if hostID == "" || hostID == "*" {
		for _, h := range ms.streamManager.ConnectedHosts() {
			ms.SyncHost(h)
		}
		return
	}
	ms.SyncHost(hostID)
}

// SyncHost pushes the currently active maintenance windows for hostID.
func (ms *MaintenanceServer) SyncHost(hostID string) {
	if ms == nil || ms.mgr == nil || ms.streamManager == nil || hostID == "" {
		return
	}
	privKey := strings.TrimSpace(os.Getenv("SENTINEL_SIGNING_KEY"))
	payload, err := ms.mgr.BuildSignedSyncPayload(hostID, privKey)
	if err != nil {
		log.Printf("maintenance: build sync payload for %s failed: %v", hostID, err)
		return
	}
	raw, err := json.Marshal(map[string]interface{}{
		"target_id":        hostID,
		"target_type":      "host",
		"maintenance_sync": payload,
	})
	if err != nil {
		return
	}
	_ = ms.streamManager.SendAction(hostID, &pb.Action{
		ActionId:   fmt.Sprintf("mw_sync_%d", time.Now().UnixNano()),
		ActionType: "sync_maintenance_windows",
		Parameters: raw,
	})
}
