package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/agent/livequery"
	"sentinel/pkg/agent/posture"
	"sentinel/pkg/server/enrichment"
)

// SetupHuntingRoutes registers Live Query, Security Posture (SCA/CIS), and
// Software Inventory + OSV.dev CVE checking endpoints.
func (rs *ResponseServer) SetupHuntingRoutes(router *gin.RouterGroup) {
	router.POST("/agents/:host_id/query", rs.RunAgentLiveQuery)
	router.POST("/agents/:host_id/posture", rs.RunAgentPostureScan)
	router.GET("/agents/:host_id/posture", rs.GetAgentPostureReport)
	router.GET("/agents/:host_id/inventory", rs.GetAgentSoftwareInventory)
}

// RunAgentLiveQuery validates a read-only SQL query and executes it on the
// target endpoint via Osquery or Sentinel's built-in native table engine.
func (rs *ResponseServer) RunAgentLiveQuery(c *gin.Context) {
	hostID := c.Param("host_id")
	var req struct {
		Query  string `json:"query" binding:"required"`
		Engine string `json:"engine"` // "auto" (default), "osquery", "native"
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := livequery.ValidateQuery(req.Query); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	actionID := fmt.Sprintf("query_%d", time.Now().UnixNano())
	params := actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		AlertID:    "hunting",
		Query:      req.Query,
		Engine:     req.Engine,
	}
	status, message := rs.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, "live_query", params, "Live query from hunting API", 20*time.Second)
	if status != "completed" {
		code := http.StatusBadGateway
		if status == "no_agent" {
			code = http.StatusConflict
		}
		c.JSON(code, gin.H{"status": status, "error": message, "action_id": actionID})
		return
	}

	var parsed json.RawMessage
	if json.Valid([]byte(message)) {
		parsed = json.RawMessage(message)
	} else {
		parsed, _ = json.Marshal(gin.H{"raw": message})
	}
	c.JSON(http.StatusOK, gin.H{
		"status":    status,
		"action_id": actionID,
		"host_id":   hostID,
		"result":    parsed,
	})
}

// RunAgentPostureScan triggers a CIS/hardening posture scan on the endpoint and caches the result.
func (rs *ResponseServer) RunAgentPostureScan(c *gin.Context) {
	hostID := c.Param("host_id")
	actionID := fmt.Sprintf("posture_%d", time.Now().UnixNano())
	params := actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		AlertID:    "posture",
	}
	status, message := rs.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, "posture_scan", params, "Security posture scan", 15*time.Second)
	if status != "completed" {
		code := http.StatusBadGateway
		if status == "no_agent" {
			code = http.StatusConflict
		}
		c.JSON(code, gin.H{"status": status, "error": message, "action_id": actionID})
		return
	}

	raw := json.RawMessage(message)
	if !json.Valid(raw) {
		raw, _ = json.Marshal(gin.H{"raw": message})
	} else {
		rs.postureMu.Lock()
		if rs.postureReports == nil {
			rs.postureReports = make(map[string]json.RawMessage)
		}
		rs.postureReports[hostID] = raw
		rs.postureMu.Unlock()
	}

	c.JSON(http.StatusOK, gin.H{
		"status":  status,
		"host_id": hostID,
		"report":  raw,
	})
}

// GetAgentPostureReport returns the last cached security posture report for a host.
func (rs *ResponseServer) GetAgentPostureReport(c *gin.Context) {
	hostID := c.Param("host_id")
	rs.postureMu.RLock()
	raw, ok := rs.postureReports[hostID]
	rs.postureMu.RUnlock()
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "no posture report cached for host; POST /agents/:host_id/posture to scan"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"host_id": hostID,
		"report":  raw,
	})
}

// GetAgentSoftwareInventory fetches installed software from the endpoint and
// optionally checks CVEs against OSV.dev when ?check_cves=true or OSV_CVE_CHECK_ENABLED=true.
func (rs *ResponseServer) GetAgentSoftwareInventory(c *gin.Context) {
	hostID := c.Param("host_id")
	actionID := fmt.Sprintf("inv_%d", time.Now().UnixNano())
	params := actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		AlertID:    "inventory",
	}
	status, message := rs.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, "software_inventory", params, "Software inventory collection", 15*time.Second)
	if status != "completed" {
		code := http.StatusBadGateway
		if status == "no_agent" {
			code = http.StatusConflict
		}
		c.JSON(code, gin.H{"status": status, "error": message, "action_id": actionID})
		return
	}

	var inv struct {
		HostID      string                `json:"host_id"`
		OS          string                `json:"os"`
		Count       int                   `json:"count"`
		CollectedAt int64                 `json:"collected_at"`
		Packages    []posture.PackageInfo `json:"packages"`
	}
	if err := json.Unmarshal([]byte(message), &inv); err != nil {
		c.JSON(http.StatusOK, gin.H{"host_id": hostID, "raw": message})
		return
	}

	checkCVEs := strings.EqualFold(c.Query("check_cves"), "true") || strings.EqualFold(os.Getenv("OSV_CVE_CHECK_ENABLED"), "true")
	var vulns []enrichment.PackageVulnerability
	var cveErr string
	if checkCVEs && len(inv.Packages) > 0 {
		client := rs.osvClient
		if client == nil {
			client = enrichment.NewOSVClient("", nil)
		}
		queries := make([]enrichment.PackageQuery, 0, len(inv.Packages))
		for _, p := range inv.Packages {
			queries = append(queries, enrichment.PackageQuery{
				Name:      p.Name,
				Version:   p.Version,
				Ecosystem: p.Ecosystem,
			})
		}
		var err error
		vulns, err = client.QueryBatch(c.Request.Context(), queries)
		if err != nil {
			cveErr = err.Error()
		}
	}

	if rs.onInventoryCollected != nil {
		rs.onInventoryCollected(hostID, "", inv.OS, inv.CollectedAt, inv.Packages, vulns)
	}

	c.JSON(http.StatusOK, gin.H{
		"host_id":           hostID,
		"os":                inv.OS,
		"count":             inv.Count,
		"collected_at":      inv.CollectedAt,
		"packages":          inv.Packages,
		"cve_check_enabled": checkCVEs,
		"vulnerabilities":   vulns,
		"cve_error":         cveErr,
	})
}
