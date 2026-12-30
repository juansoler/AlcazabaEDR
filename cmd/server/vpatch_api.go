package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	agentvp "sentinel/pkg/agent/vpatch"
	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/fleet"
	"sentinel/pkg/server/geoblock"
	"sentinel/pkg/server/vpatch"
)

// VPatchServer exposes HTTP endpoints for managing external virtual patch rules,
// testing exploit payloads, viewing blocked events, and assessing fleet CVE/KEV exposure.
type VPatchServer struct {
	manager       *vpatch.Manager
	geoBlock      *geoblock.Manager
	kev           *vpatch.KEVClient
	fleetMgr      *fleet.Manager
	streamManager *AgentStreamManager
	wsHub         *WebSocketHub
}

// NewVPatchServer constructs a VPatchServer.
func NewVPatchServer(mgr *vpatch.Manager, kev *vpatch.KEVClient, fleetMgr *fleet.Manager, streamManager *AgentStreamManager, wsHub *WebSocketHub) *VPatchServer {
	return &VPatchServer{
		manager:       mgr,
		kev:           kev,
		fleetMgr:      fleetMgr,
		streamManager: streamManager,
		wsHub:         wsHub,
	}
}

// SetupRoutes mounts /api/v1/vpatch/* routes.
func (vs *VPatchServer) SetupRoutes(api *gin.RouterGroup) {
	g := api.Group("/vpatch")
	{
		g.GET("/status", vs.HandleStatus)
		g.GET("/rules", vs.HandleListRules)
		g.POST("/rules", vs.HandleCreateRule)
		g.PUT("/rules/:id", vs.HandleUpdateRule)
		g.DELETE("/rules/:id", vs.HandleDeleteRule)
		g.POST("/rules/:id/sync", vs.HandleSyncRule)
		g.POST("/sync", vs.HandleSyncAll)
		g.POST("/test", vs.HandleTestPayload)
		g.GET("/events", vs.HandleListEvents)
		g.GET("/exposure", vs.HandleExposure)
		g.POST("/auto-shield/:host_id", vs.HandleAutoShieldHost)
		g.GET("/kev", vs.HandleListKEV)
		g.POST("/kev/refresh", vs.HandleRefreshKEV)
	}
}

// SyncHost pushes the active virtual patch rules targeting hostID over gRPC.
func (vs *VPatchServer) SyncHost(hostID string) error {
	if vs == nil || vs.manager == nil || vs.streamManager == nil || hostID == "" {
		return nil
	}
	rules := vs.manager.RulesForHost(hostID)
	if vs.geoBlock != nil {
		rules = append(rules, vs.geoBlock.RulesForHost(hostID)...)
	}
	raw, err := json.Marshal(actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		AlertID:    "vpatch_sync",
		VPatchSync: &common.VirtualPatchSyncPayload{
			Rules:     rules,
			UpdatedAt: time.Now().Unix(),
		},
	})
	if err != nil {
		return err
	}
	return vs.streamManager.SendAction(hostID, &pb.Action{
		ActionId:   fmt.Sprintf("vpsync_%d", time.Now().UnixNano()),
		ActionType: "sync_vpatch_rules",
		Parameters: raw,
		Reason:     "Sync virtual patch CVE shield rules",
	})
}

// SyncAllConnected pushes virtual patch rules to all currently connected agents.
func (vs *VPatchServer) SyncAllConnected() int {
	if vs == nil || vs.streamManager == nil {
		return 0
	}
	pushed := 0
	for _, hostID := range vs.streamManager.ConnectedHosts() {
		if err := vs.SyncHost(hostID); err == nil {
			pushed++
		}
	}
	return pushed
}

// RecordFromAlert captures virtual patching alerts coming through the ingestion path
// into the dedicated VPatch event history and broadcasts a live UI event.
func (vs *VPatchServer) RecordFromAlert(alert detection.Alert) {
	if vs == nil || vs.manager == nil || !strings.HasPrefix(strings.ToLower(alert.RuleID), "vpatch/") {
		return
	}
	ev := vpatch.StoredEvent{
		HostID:    alert.HostID,
		RuleID:    strings.TrimPrefix(alert.RuleID, "vpatch/"),
		Severity:  alert.Severity,
		Timestamp: alert.Timestamp.Unix(),
	}
	if alert.EventData != nil {
		if v, ok := alert.EventData["cve_id"].(string); ok {
			ev.CVEID = v
		}
		if v, ok := alert.EventData["rule_name"].(string); ok {
			ev.RuleName = v
		}
		if v, ok := alert.EventData["layer"].(string); ok {
			ev.Layer = v
		}
		if v, ok := alert.EventData["action_taken"].(string); ok {
			ev.ActionTaken = v
		}
		if v, ok := alert.EventData["client_ip"].(string); ok {
			ev.ClientIP = v
		}
		if v, ok := alert.EventData["method"].(string); ok {
			ev.Method = v
		}
		if v, ok := alert.EventData["path"].(string); ok {
			ev.Path = v
		}
		if v, ok := alert.EventData["pattern_id"].(string); ok {
			ev.PatternID = v
		}
		if v, ok := alert.EventData["matched_snippet"].(string); ok {
			ev.MatchedSnippet = v
		}
		if v, ok := alert.EventData["process_name"].(string); ok {
			ev.ProcessName = v
		}
	}
	stored := vs.manager.RecordEvent(ev)
	if vs.wsHub != nil {
		vs.wsHub.BroadcastEvent(map[string]interface{}{
			"kind":  "vpatch_event",
			"event": stored,
		})
	}
}

func (vs *VPatchServer) broadcastUpdate() {
	if vs.wsHub != nil {
		vs.wsHub.BroadcastEvent(map[string]interface{}{
			"kind": "vpatch_updated",
		})
	}
}

func (vs *VPatchServer) HandleStatus(c *gin.Context) {
	st := vs.manager.Stats()
	kevCount, kevLast := 0, int64(0)
	if vs.kev != nil {
		kevCount, kevLast = vs.kev.Stats()
	}
	connected := 0
	if vs.streamManager != nil {
		connected = vs.streamManager.Count()
	}
	c.JSON(http.StatusOK, gin.H{
		"total_rules":      st.TotalRules,
		"active_rules":     st.ActiveRules,
		"enforce_rules":    st.EnforceRules,
		"detect_rules":     st.DetectRules,
		"total_events":     st.TotalEvents,
		"blocked_events":   st.BlockedEvents,
		"kev_count":        kevCount,
		"kev_last_refresh": kevLast,
		"connected_agents": connected,
	})
}

func (vs *VPatchServer) HandleListRules(c *gin.Context) {
	rules := vs.manager.ListRules()
	c.JSON(http.StatusOK, gin.H{
		"rules": rules,
		"count": len(rules),
	})
}

func (vs *VPatchServer) HandleCreateRule(c *gin.Context) {
	var rule common.VirtualPatchRule
	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	created, err := vs.manager.CreateRule(rule)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	pushed := 0
	if created.Enabled {
		pushed = vs.SyncAllConnected()
	}
	vs.broadcastUpdate()
	c.JSON(http.StatusCreated, gin.H{
		"rule":          created,
		"pushed_agents": pushed,
	})
}

func (vs *VPatchServer) HandleUpdateRule(c *gin.Context) {
	id := c.Param("id")
	var rule common.VirtualPatchRule
	if err := c.ShouldBindJSON(&rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updated, err := vs.manager.UpdateRule(id, rule)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "not found") {
			status = http.StatusNotFound
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	pushed := vs.SyncAllConnected()
	vs.broadcastUpdate()
	c.JSON(http.StatusOK, gin.H{
		"rule":          updated,
		"pushed_agents": pushed,
	})
}

func (vs *VPatchServer) HandleDeleteRule(c *gin.Context) {
	id := c.Param("id")
	if err := vs.manager.DeleteRule(id); err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "not found") {
			status = http.StatusNotFound
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	pushed := vs.SyncAllConnected()
	vs.broadcastUpdate()
	c.JSON(http.StatusOK, gin.H{
		"deleted":       id,
		"pushed_agents": pushed,
	})
}

func (vs *VPatchServer) HandleSyncRule(c *gin.Context) {
	id := c.Param("id")
	if _, ok := vs.manager.GetRule(id); !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "rule not found"})
		return
	}
	pushed := vs.SyncAllConnected()
	c.JSON(http.StatusOK, gin.H{
		"rule_id":       id,
		"pushed_agents": pushed,
	})
}

func (vs *VPatchServer) HandleSyncAll(c *gin.Context) {
	hostID := strings.TrimSpace(c.Query("host_id"))
	if hostID != "" {
		if err := vs.SyncHost(hostID); err != nil {
			c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"pushed_agents": 1, "host_id": hostID})
		return
	}
	pushed := vs.SyncAllConnected()
	c.JSON(http.StatusOK, gin.H{"pushed_agents": pushed})
}

func (vs *VPatchServer) HandleTestPayload(c *gin.Context) {
	var req struct {
		RuleID   string            `json:"rule_id"`
		ClientIP string            `json:"client_ip"`
		Method   string            `json:"method"`
		URI      string            `json:"uri"`
		Query    string            `json:"query"`
		Headers  map[string]string `json:"headers"`
		Body     string            `json:"body"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	if req.ClientIP == "" {
		req.ClientIP = "203.0.113.1"
	}
	res := vs.manager.TestPayload(req.RuleID, agentvp.HTTPInspectionInput{
		ClientIP: req.ClientIP,
		Method:   req.Method,
		URI:      req.URI,
		Query:    req.Query,
		Headers:  req.Headers,
		Body:     req.Body,
	})
	c.JSON(http.StatusOK, res)
}

func (vs *VPatchServer) HandleListEvents(c *gin.Context) {
	limit := 100
	if lStr := c.Query("limit"); lStr != "" {
		if parsed, err := strconv.Atoi(lStr); err == nil && parsed > 0 && parsed <= 500 {
			limit = parsed
		}
	}
	events := vs.manager.ListEvents(limit)
	c.JSON(http.StatusOK, gin.H{
		"events": events,
		"count":  len(events),
	})
}

func (vs *VPatchServer) HandleExposure(c *gin.Context) {
	if vs.kev == nil {
		c.JSON(http.StatusOK, vpatch.ExposureReport{Items: []vpatch.ExposureItem{}})
		return
	}
	var invs []fleet.CachedInventory
	if vs.fleetMgr != nil {
		invs = vs.fleetMgr.ListInventories()
	}
	report := vs.kev.AssessFleetExposure(invs, vs.manager.ListRules())
	c.JSON(http.StatusOK, report)
}

func (vs *VPatchServer) HandleAutoShieldHost(c *gin.Context) {
	hostID := strings.TrimSpace(c.Param("host_id"))
	if hostID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "host_id is required"})
		return
	}
	var req struct {
		Packages             []string                          `json:"packages"`
		Mode                 string                            `json:"mode"`
		IncludeNetworkShield bool                              `json:"include_network_shield"`
		Vulnerabilities      []enrichment.PackageVulnerability `json:"vulnerabilities"`
	}
	_ = c.ShouldBindJSON(&req)

	var inv fleet.CachedInventory
	if vs.fleetMgr != nil {
		if cached, ok := vs.fleetMgr.GetInventory(hostID); ok {
			inv = cached
		}
	}
	if inv.HostID == "" {
		inv.HostID = hostID
	}
	if len(req.Vulnerabilities) > 0 {
		inv.Vulnerabilities = req.Vulnerabilities
	}
	if len(inv.Vulnerabilities) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "no hay vulnerabilidades CVE en caché para este host; activa 'Comprobar CVEs (OSV.dev)' primero",
		})
		return
	}

	res := vs.manager.AutoShieldHost(inv, vpatch.AutoShieldRequest{
		HostID:               hostID,
		Packages:             req.Packages,
		Mode:                 req.Mode,
		IncludeNetworkShield: req.IncludeNetworkShield,
		Vulnerabilities:      inv.Vulnerabilities,
	})

	if res.FleetWideChange {
		res.PushedAgents = vs.SyncAllConnected()
	} else if err := vs.SyncHost(hostID); err == nil {
		res.PushedAgents = 1
	}
	vs.broadcastUpdate()
	c.JSON(http.StatusOK, res)
}

func (vs *VPatchServer) HandleListKEV(c *gin.Context) {
	if vs.kev == nil {
		c.JSON(http.StatusOK, gin.H{
			"entries":      []vpatch.KEVEntry{},
			"total":        0,
			"count":        0,
			"last_refresh": 0,
			"offset":       0,
			"limit":        50,
		})
		return
	}
	query := c.Query("q")
	ransomwareOnly := strings.EqualFold(c.Query("ransomware"), "true") || c.Query("ransomware") == "1"
	limit := 50
	if lStr := c.Query("limit"); lStr != "" {
		if parsed, err := strconv.Atoi(lStr); err == nil && parsed > 0 && parsed <= 500 {
			limit = parsed
		}
	}
	offset := 0
	if oStr := c.Query("offset"); oStr != "" {
		if parsed, err := strconv.Atoi(oStr); err == nil && parsed >= 0 {
			offset = parsed
		}
	}
	entries, total := vs.kev.ListEntries(query, ransomwareOnly, limit, offset)
	_, lastRefresh := vs.kev.Stats()
	c.JSON(http.StatusOK, gin.H{
		"entries":      entries,
		"total":        total,
		"count":        len(entries),
		"last_refresh": lastRefresh,
		"offset":       offset,
		"limit":        limit,
	})
}

func (vs *VPatchServer) HandleRefreshKEV(c *gin.Context) {
	if vs.kev == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "KEV client not initialized"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
	defer cancel()
	cnt, err := vs.kev.Refresh(ctx)
	if err != nil {
		log.Printf("cisa kev refresh failed: %v", err)
		c.JSON(http.StatusBadGateway, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"status": "ok",
		"count":  cnt,
	})
}

// refreshKEVFeed keeps the CISA KEV catalog fresh in the background.
func refreshKEVFeed(ctx context.Context, client *vpatch.KEVClient, interval time.Duration) {
	if client == nil {
		return
	}
	if interval <= 0 {
		interval = 12 * time.Hour
	}
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if cnt, err := client.Refresh(ctx); err != nil {
				log.Printf("cisa-kev: refresh failed (using cached/baseline): %v", err)
			} else {
				log.Printf("cisa-kev: %d known exploited vulnerabilities cached", cnt)
			}
			timer.Reset(interval)
		}
	}
}
