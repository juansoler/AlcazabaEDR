package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/agent/posture"
	"sentinel/pkg/agent/sysmgmt"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/fleet"
	servertrust "sentinel/pkg/server/trust"
)

type osUpdateActionState struct {
	HostID    string `json:"host_id"`
	ActionID  string `json:"action_id"`
	Status    string `json:"status"`
	Message   string `json:"message"`
	UpdatedAt int64  `json:"updated_at"`
}

// FleetServer exposes host groups, software catalog, fleet inventory, compliance
// policies, deployment jobs, system resources, services, OS updates, and power control.
type FleetServer struct {
	manager        *fleet.Manager
	server         *Server
	responseServer *ResponseServer
	appControl     *AppControlServer
	wsHub          *WebSocketHub
	apiKey         string

	osUpdatesMu      sync.RWMutex
	osUpdatesCache   map[string]json.RawMessage
	osUpdateActions  map[string]osUpdateActionState
	applyWaitTimeout time.Duration

	policyAlertMu   sync.Mutex
	policyAlertSeen map[string]time.Time
}

func NewFleetServer(manager *fleet.Manager, server *Server, responseServer *ResponseServer, wsHub *WebSocketHub, apiKey string) *FleetServer {
	return &FleetServer{
		manager:          manager,
		server:           server,
		responseServer:   responseServer,
		wsHub:            wsHub,
		apiKey:           apiKey,
		osUpdatesCache:   make(map[string]json.RawMessage),
		osUpdateActions:  make(map[string]osUpdateActionState),
		applyWaitTimeout: 20 * time.Second,
		policyAlertSeen:  make(map[string]time.Time),
	}
}

// SetAppControl links the Application Control server so catalog uploads and
// software deployments are automatically pre-authorized before reaching agents.
func (fs *FleetServer) SetAppControl(ac *AppControlServer) {
	if fs == nil {
		return
	}
	fs.appControl = ac
}

// PreauthorizeExistingCatalog ensures every custom installer already stored in
// the software catalog has its SHA-256 pre-authorized in Application Control.
func (fs *FleetServer) PreauthorizeExistingCatalog() int {
	if fs == nil || fs.manager == nil || fs.appControl == nil {
		return 0
	}
	added := 0
	for _, pkg := range fs.manager.ListPackages() {
		if strings.TrimSpace(pkg.SHA256) == "" {
			continue
		}
		if wasAdded, _ := fs.appControl.PreauthorizeInstaller(pkg.SHA256, nil, false); wasAdded {
			added++
		}
	}
	if added > 0 {
		log.Printf("APPCONTROL: pre-authorized %d existing catalog installer(s)", added)
	}
	return added
}

func (fs *FleetServer) SetupRoutes(api *gin.RouterGroup) {
	// Host groups
	api.GET("/fleet/groups", fs.ListGroups)
	api.POST("/fleet/groups", fs.CreateGroup)
	api.PUT("/fleet/groups/:id", fs.UpdateGroup)
	api.DELETE("/fleet/groups/:id", fs.DeleteGroup)
	api.POST("/fleet/groups/:id/hosts", fs.AddHostsToGroup)
	api.DELETE("/fleet/groups/:id/hosts/:host_id", fs.RemoveHostFromGroup)

	// Software catalog
	api.GET("/fleet/packages", fs.ListPackages)
	api.POST("/fleet/packages", requireAdmin(), fs.CreatePackage)
	api.POST("/fleet/packages/upload", requireAdmin(), fs.UploadPackage)
	api.GET("/fleet/packages/:id/download", fs.DownloadPackage)
	api.DELETE("/fleet/packages/:id", requireAdmin(), fs.DeletePackage)

	// Fleet software inventory
	api.GET("/fleet/inventory", fs.GetFleetInventory)
	api.POST("/fleet/inventory/refresh", fs.RefreshFleetInventory)

	// Software policies & compliance
	api.GET("/fleet/policies", fs.ListPolicies)
	api.POST("/fleet/policies", fs.CreatePolicy)
	api.PUT("/fleet/policies/:id", fs.UpdatePolicy)
	api.DELETE("/fleet/policies/:id", fs.DeletePolicy)
	api.GET("/fleet/compliance", fs.GetCompliance)
	api.POST("/fleet/compliance/remediate", requireAdmin(), fs.RemediateCompliance)

	// Deployment jobs (rollouts)
	api.GET("/fleet/jobs", fs.ListJobs)
	api.POST("/fleet/jobs", requireAdmin(), fs.CreateJob)
	api.GET("/fleet/jobs/:id", fs.GetJob)
	api.POST("/fleet/jobs/:id/retry", requireAdmin(), fs.RetryJob)

	// Single-host software management shortcuts
	api.POST("/agents/:host_id/software/install", requireAdmin(), fs.SingleHostSoftwareAction("install"))
	api.POST("/agents/:host_id/software/update", requireAdmin(), fs.SingleHostSoftwareAction("update"))
	api.POST("/agents/:host_id/software/uninstall", requireAdmin(), fs.SingleHostSoftwareAction("uninstall"))

	// System resources, services, OS updates, power control
	api.GET("/agents/:host_id/resources", fs.GetAgentResources)
	api.GET("/fleet/resources", fs.GetFleetResources)
	api.GET("/agents/:host_id/services", fs.ListAgentServices)
	api.POST("/agents/:host_id/services/control", requireAdmin(), fs.ControlAgentService)
	api.GET("/agents/:host_id/updates", fs.CheckAgentOSUpdates)
	api.POST("/agents/:host_id/updates/apply", requireAdmin(), fs.ApplyAgentOSUpdates)
	api.GET("/agents/:host_id/updates/actions/:action_id", fs.GetAgentOSUpdateAction)
	api.POST("/agents/:host_id/power", requireAdmin(), fs.ControlAgentPower)

	// STUI Trust Profiles
	api.GET("/fleet/trust/profiles", func(c *gin.Context) {
		profiles := servertrust.BuiltinProfiles()
		c.JSON(http.StatusOK, gin.H{"profiles": profiles, "count": len(profiles)})
	})
}

// --- Host Groups ------------------------------------------------------------

func (fs *FleetServer) ListGroups(c *gin.Context) {
	groups := fs.manager.ListGroups()
	c.JSON(http.StatusOK, gin.H{"groups": groups, "count": len(groups)})
}

func (fs *FleetServer) CreateGroup(c *gin.Context) {
	var req fleet.HostGroup
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	g, err := fs.manager.CreateGroup(req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"group": g})
}

func (fs *FleetServer) UpdateGroup(c *gin.Context) {
	var req fleet.HostGroup
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	g, err := fs.manager.UpdateGroup(c.Param("id"), req)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"group": g})
}

func (fs *FleetServer) DeleteGroup(c *gin.Context) {
	if err := fs.manager.DeleteGroup(c.Param("id")); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (fs *FleetServer) AddHostsToGroup(c *gin.Context) {
	var req struct {
		HostIDs []string `json:"host_ids" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	g, err := fs.manager.AddHostsToGroup(c.Param("id"), req.HostIDs)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"group": g})
}

func (fs *FleetServer) RemoveHostFromGroup(c *gin.Context) {
	g, err := fs.manager.RemoveHostFromGroup(c.Param("id"), c.Param("host_id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"group": g})
}

// --- Software Catalog -------------------------------------------------------

func (fs *FleetServer) ListPackages(c *gin.Context) {
	pkgs := fs.manager.ListPackages()
	c.JSON(http.StatusOK, gin.H{"packages": pkgs, "count": len(pkgs)})
}

func (fs *FleetServer) CreatePackage(c *gin.Context) {
	var req fleet.SoftwarePackage
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	pkg, err := fs.manager.AddPackage(req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, gin.H{"package": pkg})
}

func (fs *FleetServer) UploadPackage(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, fleet.MaxCatalogUploadBytes+(2<<20))
	file, header, err := c.Request.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("missing installer file: %v", err)})
		return
	}
	defer file.Close()

	meta := fleet.SoftwarePackage{
		Name:        strings.TrimSpace(c.PostForm("name")),
		Version:     strings.TrimSpace(c.PostForm("version")),
		OS:          strings.TrimSpace(c.PostForm("os")),
		SilentArgs:  strings.TrimSpace(c.PostForm("silent_args")),
		Description: strings.TrimSpace(c.PostForm("description")),
	}
	pkg, err := fs.manager.SaveUploadedInstaller(meta, header.Filename, file)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	preauth := false
	if fs.appControl != nil && strings.TrimSpace(pkg.SHA256) != "" {
		_, synced := fs.appControl.PreauthorizeInstaller(pkg.SHA256, nil, true)
		preauth = true
		log.Printf("APPCONTROL: pre-authorized uploaded installer %s (sha256=%s, synced=%d)", pkg.FileName, pkg.SHA256, synced)
	}
	c.JSON(http.StatusCreated, gin.H{"package": pkg, "appcontrol_preauthorized": preauth})
}

func (fs *FleetServer) DownloadPackage(c *gin.Context) {
	id := c.Param("id")
	pkg, ok := fs.manager.GetPackage(id)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "package not found"})
		return
	}
	localPath, fileName, ok := fs.manager.PackageFilePath(id)
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "package has no uploaded file"})
		return
	}
	if _, err := os.Stat(localPath); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "package file missing on disk"})
		return
	}
	if pkg.SHA256 != "" {
		c.Header("X-Package-SHA256", pkg.SHA256)
	}
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filepath.Base(fileName)))
	c.File(localPath)
}

func (fs *FleetServer) DeletePackage(c *gin.Context) {
	if err := fs.manager.DeletePackage(c.Param("id")); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

// --- Inventory & Compliance -------------------------------------------------

func (fs *FleetServer) RecordInventoryAndEvaluate(hostID, hostname, osName string, collectedAt int64, pkgs []posture.PackageInfo, vulns []enrichment.PackageVulnerability) {
	if fs == nil || fs.manager == nil || hostID == "" {
		return
	}
	if hostname == "" && fs.server != nil {
		fs.server.agentsMu.RLock()
		if a, ok := fs.server.agents[hostID]; ok {
			hostname = a.Hostname
			if osName == "" {
				osName = a.OS
			}
		}
		fs.server.agentsMu.RUnlock()
	}
	_ = fs.manager.SetInventory(fleet.CachedInventory{
		HostID:          hostID,
		Hostname:        hostname,
		OS:              osName,
		CollectedAt:     collectedAt,
		Packages:        pkgs,
		Vulnerabilities: vulns,
	})

	violations := fs.manager.EvaluateHostPolicies(hostID)
	for _, v := range violations {
		fs.publishPolicyViolationAlert(v)
	}
}

func (fs *FleetServer) publishPolicyViolationAlert(v fleet.PolicyViolation) {
	if fs.server == nil || fs.server.alertService == nil {
		return
	}
	dedupKey := v.PolicyID + "|" + v.HostID + "|" + strings.ToLower(v.Package.Name) + "|" + v.Package.Version
	fs.policyAlertMu.Lock()
	if last, ok := fs.policyAlertSeen[dedupKey]; ok && time.Since(last) < 6*time.Hour {
		fs.policyAlertMu.Unlock()
		return
	}
	fs.policyAlertSeen[dedupKey] = time.Now()
	fs.policyAlertMu.Unlock()

	desc := fmt.Sprintf("Aplicación %q (v%s) en %s incumple la política %q (%s).",
		v.Package.Name, v.Package.Version, v.Hostname, v.PolicyName, v.PolicyType)
	if v.PolicyType == "min_version" && v.MinVersion != "" {
		desc += fmt.Sprintf(" Versión mínima requerida: %s.", v.MinVersion)
	}

	alert := detection.Alert{
		ID:          fmt.Sprintf("pol_%s_%s_%d", v.PolicyID, v.HostID, time.Now().UnixNano()),
		RuleID:      "policy/software/" + v.PolicyID,
		RuleTitle:   fmt.Sprintf("Política de software: %s", v.PolicyName),
		Severity:    v.Severity,
		Description: desc,
		HostID:      v.HostID,
		Timestamp:   time.Now(),
		EventData: map[string]interface{}{
			"policy_id":   v.PolicyID,
			"policy_type": v.PolicyType,
			"app_name":    v.Package.Name,
			"app_version": v.Package.Version,
			"ecosystem":   v.Package.Ecosystem,
		},
		Category:        "software_policy",
		Tags:            []string{"software_policy", v.PolicyType},
		Status:          "new",
		Score:           75,
		DetectionMethod: "policy",
		DetectionType:   "software_compliance",
		Engine:          "fleet_policy",
		Source:          "software_policy",
	}
	fs.server.publishAlert(context.Background(), &alert)
}

func (fs *FleetServer) GetFleetInventory(c *gin.Context) {
	query := c.Query("q")
	hostID := c.Query("host_id")
	groupID := c.Query("group_id")

	apps := fs.manager.SearchFleetSoftware(query, hostID, groupID)
	invs := fs.manager.ListInventories()
	c.JSON(http.StatusOK, gin.H{
		"apps":        apps,
		"app_count":   len(apps),
		"inventories": invs,
		"host_count":  len(invs),
	})
}

func (fs *FleetServer) RefreshFleetInventory(c *gin.Context) {
	var req struct {
		HostIDs  []string `json:"host_ids"`
		GroupIDs []string `json:"group_ids"`
	}
	_ = c.ShouldBindJSON(&req)

	targets := fs.manager.ResolveTargetHosts(req.GroupIDs, req.HostIDs)
	if len(targets) == 0 && fs.server != nil && fs.server.streamManager != nil {
		targets = fs.server.streamManager.ConnectedHosts()
	}

	refreshed := make([]string, 0, len(targets))
	failed := make(map[string]string)

	for _, hostID := range targets {
		actionID := fmt.Sprintf("inv_%d", time.Now().UnixNano())
		params := actionDispatchParams{
			TargetID:   hostID,
			TargetType: "host",
			AlertID:    "inventory",
		}
		status, msg := fs.responseServer.dispatchConfirmedAndWait(
			c.Request.Context(), actionID, hostID, "software_inventory", params, "Fleet software inventory refresh", 15*time.Second,
		)
		if status != "completed" {
			failed[hostID] = msg
			continue
		}
		var inv struct {
			HostID      string                `json:"host_id"`
			OS          string                `json:"os"`
			CollectedAt int64                 `json:"collected_at"`
			Packages    []posture.PackageInfo `json:"packages"`
		}
		if err := json.Unmarshal([]byte(msg), &inv); err != nil {
			failed[hostID] = err.Error()
			continue
		}
		fs.RecordInventoryAndEvaluate(hostID, "", inv.OS, inv.CollectedAt, inv.Packages, nil)
		refreshed = append(refreshed, hostID)
	}

	c.JSON(http.StatusOK, gin.H{
		"refreshed": refreshed,
		"failed":    failed,
		"count":     len(refreshed),
	})
}

func (fs *FleetServer) ListPolicies(c *gin.Context) {
	policies := fs.manager.ListPolicies()
	c.JSON(http.StatusOK, gin.H{"policies": policies, "count": len(policies)})
}

func (fs *FleetServer) CreatePolicy(c *gin.Context) {
	var req fleet.SoftwarePolicy
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	pol, err := fs.manager.CreatePolicy(req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	violations := fs.manager.EvaluatePolicies()
	for _, v := range violations {
		if v.PolicyID == pol.ID {
			fs.publishPolicyViolationAlert(v)
		}
	}
	c.JSON(http.StatusCreated, gin.H{"policy": pol})
}

func (fs *FleetServer) UpdatePolicy(c *gin.Context) {
	var req fleet.SoftwarePolicy
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	pol, err := fs.manager.UpdatePolicy(c.Param("id"), req)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"policy": pol})
}

func (fs *FleetServer) DeletePolicy(c *gin.Context) {
	if err := fs.manager.DeletePolicy(c.Param("id")); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": true})
}

func (fs *FleetServer) GetCompliance(c *gin.Context) {
	violations := fs.manager.EvaluatePolicies()
	c.JSON(http.StatusOK, gin.H{
		"violations": violations,
		"count":      len(violations),
	})
}

func (fs *FleetServer) RemediateCompliance(c *gin.Context) {
	var req struct {
		PolicyID  string `json:"policy_id"`
		Confirmed bool   `json:"confirmed"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	violations := fs.manager.EvaluatePolicies()
	var matched []fleet.PolicyViolation
	for _, v := range violations {
		if req.PolicyID == "" || v.PolicyID == req.PolicyID {
			matched = append(matched, v)
		}
	}
	if !req.Confirmed {
		c.JSON(http.StatusOK, gin.H{
			"status":  "dry_run",
			"count":   len(matched),
			"preview": matched,
			"message": fmt.Sprintf("DRY RUN: se remediarían %d incumplimiento(s)", len(matched)),
		})
		return
	}

	serverURL := deriveServerURL(c)
	var jobs []fleet.DeploymentJob
	for _, v := range matched {
		op := "uninstall"
		sw := sysmgmt.SoftwareRequest{
			Operation:       "uninstall",
			PackageName:     v.Package.Name,
			PackageID:       v.Package.PackageID,
			ProductCode:     v.Package.ProductCode,
			UninstallString: v.Package.QuietUninstallString,
		}
		if sw.UninstallString == "" {
			sw.UninstallString = v.Package.UninstallString
		}
		if v.PolicyType == "min_version" {
			op = "update"
			sw.Operation = "update"
			if v.PreferredPackageID != "" {
				if pkg, ok := fs.manager.GetPackage(v.PreferredPackageID); ok {
					sw.Provider = pkg.Provider
					sw.PackageID = pkg.PackageID
					sw.Version = pkg.Version
					sw.DownloadURL = pkg.DownloadPath
					sw.SHA256 = pkg.SHA256
					sw.FileName = pkg.FileName
					sw.SilentArgs = pkg.SilentArgs
				}
			}
		}
		job, err := fs.manager.CreateJob(fleet.DeploymentJob{
			Operation:   op,
			PackageName: v.Package.Name,
			Provider:    sw.Provider,
			Version:     sw.Version,
			DownloadURL: sw.DownloadURL,
			SHA256:      sw.SHA256,
			FileName:    sw.FileName,
			SilentArgs:  sw.SilentArgs,
			HostIDs:     []string{v.HostID},
			CreatedBy:   "compliance_remediation",
		})
		if err != nil {
			continue
		}
		fs.dispatchJobTarget(job, v.HostID, sw, serverURL)
		if latest, ok := fs.manager.GetJob(job.ID); ok {
			jobs = append(jobs, latest)
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"status": "dispatched",
		"jobs":   jobs,
		"count":  len(jobs),
	})
}

// --- Deployment Jobs --------------------------------------------------------

type jobCreateRequest struct {
	Operation       string   `json:"operation"`
	PackageID       string   `json:"package_id"`
	PackageName     string   `json:"package_name"`
	Provider        string   `json:"provider"`
	PkgIdentifier   string   `json:"pkg_identifier"` // winget/apt package_id when ad-hoc
	Version         string   `json:"version"`
	DownloadURL     string   `json:"download_url"`
	SHA256          string   `json:"sha256"`
	FileName        string   `json:"file_name"`
	SilentArgs      string   `json:"silent_args"`
	UninstallString string   `json:"uninstall_string"`
	ProductCode     string   `json:"product_code"`
	GroupIDs        []string `json:"group_ids"`
	HostIDs         []string `json:"host_ids"`
	Confirmed       bool     `json:"confirmed"`
	DryRun          bool     `json:"dry_run"`
}

func (fs *FleetServer) ListJobs(c *gin.Context) {
	jobs := fs.manager.ListJobs()
	c.JSON(http.StatusOK, gin.H{"jobs": jobs, "count": len(jobs)})
}

func (fs *FleetServer) GetJob(c *gin.Context) {
	job, ok := fs.manager.GetJob(c.Param("id"))
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "job not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"job": job})
}

func (fs *FleetServer) CreateJob(c *gin.Context) {
	var req jobCreateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if strings.TrimSpace(req.Operation) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "operation is required"})
		return
	}
	fs.executeJobCreation(c, req)
}

func (fs *FleetServer) SingleHostSoftwareAction(op string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req jobCreateRequest
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		req.Operation = op
		req.HostIDs = []string{c.Param("host_id")}
		req.GroupIDs = nil
		fs.executeJobCreation(c, req)
	}
}

func (fs *FleetServer) executeJobCreation(c *gin.Context, req jobCreateRequest) {
	targets := fs.manager.ResolveTargetHosts(req.GroupIDs, req.HostIDs)
	if len(targets) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "at least one target host or non-empty group is required"})
		return
	}

	sw := sysmgmt.SoftwareRequest{
		Operation:       strings.ToLower(strings.TrimSpace(req.Operation)),
		Provider:        req.Provider,
		PackageName:     req.PackageName,
		PackageID:       req.PkgIdentifier,
		Version:         req.Version,
		DownloadURL:     req.DownloadURL,
		SHA256:          req.SHA256,
		FileName:        req.FileName,
		SilentArgs:      req.SilentArgs,
		UninstallString: req.UninstallString,
		ProductCode:     req.ProductCode,
	}

	if req.PackageID != "" {
		if pkg, ok := fs.manager.GetPackage(req.PackageID); ok {
			if sw.PackageName == "" {
				sw.PackageName = pkg.Name
			}
			if sw.Provider == "" {
				sw.Provider = pkg.Provider
			}
			if sw.PackageID == "" {
				sw.PackageID = pkg.PackageID
			}
			if sw.Version == "" {
				sw.Version = pkg.Version
			}
			if sw.DownloadURL == "" {
				sw.DownloadURL = pkg.DownloadPath
			}
			if sw.SHA256 == "" {
				sw.SHA256 = pkg.SHA256
			}
			if sw.FileName == "" {
				sw.FileName = pkg.FileName
			}
			if sw.SilentArgs == "" {
				sw.SilentArgs = pkg.SilentArgs
			}
		}
	}

	if sw.PackageName == "" {
		sw.PackageName = sw.PackageID
	}
	if sw.PackageName == "" {
		sw.PackageName = sw.FileName
	}

	if req.DryRun || !req.Confirmed {
		c.JSON(http.StatusOK, gin.H{
			"status":  "dry_run",
			"targets": targets,
			"count":   len(targets),
			"message": fmt.Sprintf("DRY RUN: %s %q en %d equipo(s)", sw.Operation, sw.PackageName, len(targets)),
		})
		return
	}

	job, err := fs.manager.CreateJob(fleet.DeploymentJob{
		Operation:   sw.Operation,
		PackageID:   req.PackageID,
		PackageName: sw.PackageName,
		Provider:    sw.Provider,
		Version:     sw.Version,
		DownloadURL: sw.DownloadURL,
		SHA256:      sw.SHA256,
		FileName:    sw.FileName,
		SilentArgs:  sw.SilentArgs,
		GroupIDs:    req.GroupIDs,
		HostIDs:     targets,
		CreatedBy:   c.ClientIP(),
	})
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if (sw.Operation == "install" || sw.Operation == "update") && fs.appControl != nil && strings.TrimSpace(sw.SHA256) != "" {
		fs.appControl.PreauthorizeInstaller(sw.SHA256, nil, false)
	}

	serverURL := deriveServerURL(c)
	for _, hostID := range targets {
		fs.dispatchJobTarget(job, hostID, sw, serverURL)
	}

	latest, _ := fs.manager.GetJob(job.ID)
	fs.broadcastJobUpdate(latest)
	c.JSON(http.StatusOK, gin.H{
		"status":                   latest.Status,
		"job":                      latest,
		"appcontrol_preauthorized": fs.appControl != nil && (sw.Operation == "install" || sw.Operation == "update"),
	})
}

func (fs *FleetServer) RetryJob(c *gin.Context) {
	job, hosts, err := fs.manager.ResetFailedTargets(c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": err.Error()})
		return
	}
	sw := fs.softwareRequestFromJob(job)
	serverURL := deriveServerURL(c)
	for _, hostID := range hosts {
		fs.dispatchJobTarget(job, hostID, sw, serverURL)
	}
	latest, _ := fs.manager.GetJob(job.ID)
	fs.broadcastJobUpdate(latest)
	c.JSON(http.StatusOK, gin.H{"job": latest})
}

func (fs *FleetServer) softwareRequestFromJob(job fleet.DeploymentJob) sysmgmt.SoftwareRequest {
	sw := sysmgmt.SoftwareRequest{
		Operation:   job.Operation,
		Provider:    job.Provider,
		PackageName: job.PackageName,
		Version:     job.Version,
		DownloadURL: job.DownloadURL,
		SHA256:      job.SHA256,
		FileName:    job.FileName,
		SilentArgs:  job.SilentArgs,
	}
	if job.PackageID != "" {
		if pkg, ok := fs.manager.GetPackage(job.PackageID); ok {
			sw.PackageID = pkg.PackageID
		}
	}
	if sw.PackageID == "" {
		sw.PackageID = job.PackageName
	}
	return sw
}

func (fs *FleetServer) dispatchJobTarget(job fleet.DeploymentJob, hostID string, sw sysmgmt.SoftwareRequest, serverURL string) {
	if fs.server == nil || fs.server.streamManager == nil {
		return
	}
	if _, online := fs.server.streamManager.GetStream(hostID); !online {
		return // Remains "queued" until agent reconnects
	}

	if (job.Operation == "install" || job.Operation == "update") && fs.appControl != nil {
		fs.appControl.PreauthorizeInstaller(sw.SHA256, []string{hostID}, false)
	}

	actionType := "software_" + job.Operation
	actionID := fmt.Sprintf("sw_%s_%d", hostID, time.Now().UnixNano())
	dlToken := ""
	if sw.DownloadURL != "" {
		pathPart := strings.SplitN(sw.DownloadURL, "?", 2)[0]
		if idx := strings.Index(pathPart, "/api/v1/fleet/packages/"); idx >= 0 {
			if pkgID, ok := extractPackageIDFromDownloadPath(pathPart[idx:]); ok {
				dlToken = mintPackageDownloadToken(fs.apiKey, pkgID, hostID, 15*time.Minute)
			}
		}
	}
	params := actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		AlertID:    "fleet",
		ServerURL:  serverURL,
		APIKey:     dlToken,
		Software:   &sw,
	}
	rawParams, err := json.Marshal(params)
	if err != nil {
		return
	}
	if err := fs.server.streamManager.SendAction(hostID, &pb.Action{
		ActionId:   actionID,
		ActionType: actionType,
		Parameters: rawParams,
		Reason:     fmt.Sprintf("Fleet %s: %s", job.Operation, job.PackageName),
	}); err != nil {
		return
	}
	_ = fs.manager.MarkTargetDispatched(job.ID, hostID, actionID)
}

// DispatchQueuedJobsForHost pushes any queued deployment jobs to a newly connected agent.
func (fs *FleetServer) DispatchQueuedJobsForHost(hostID string) {
	if fs == nil || fs.manager == nil {
		return
	}
	pending := fs.manager.PendingTargetsForHost(hostID)
	for _, job := range pending {
		sw := fs.softwareRequestFromJob(job)
		fs.dispatchJobTarget(job, hostID, sw, "")
	}
	if len(pending) > 0 {
		log.Printf("FLEET: dispatched %d queued software job(s) to reconnected host %s", len(pending), hostID)
	}
}

// HandleActionResult updates deployment jobs and OS update action tracking when an agent reports an ActionResult.
func (fs *FleetServer) HandleActionResult(res *pb.ActionResult) {
	if fs == nil || res == nil || res.ActionId == "" {
		return
	}
	msg := res.ErrorMessage
	if msg == "" && len(res.Result) > 0 {
		msg = string(res.Result)
	}
	if fs.manager != nil {
		if job, ok := fs.manager.RecordActionResult(res.ActionId, res.Success, msg); ok {
			fs.broadcastJobUpdate(job)
		}
	}

	fs.osUpdatesMu.Lock()
	state, tracked := fs.osUpdateActions[res.ActionId]
	if tracked {
		if res.Success {
			state.Status = "completed"
		} else {
			state.Status = "failed"
		}
		state.Message = extractActionResultMessage(res.Result, msg)
		if !res.Success && res.ErrorMessage != "" {
			state.Message = res.ErrorMessage
		}
		state.UpdatedAt = time.Now().Unix()
		fs.osUpdateActions[res.ActionId] = state
		delete(fs.osUpdatesCache, state.HostID)
	}
	fs.osUpdatesMu.Unlock()

	if tracked && fs.wsHub != nil {
		fs.wsHub.BroadcastEvent(map[string]interface{}{
			"kind":      "os_updates_updated",
			"host_id":   state.HostID,
			"action_id": res.ActionId,
			"success":   res.Success,
			"message":   state.Message,
		})
	}
}

func (fs *FleetServer) broadcastJobUpdate(job fleet.DeploymentJob) {
	if fs.wsHub != nil {
		fs.wsHub.BroadcastEvent(map[string]interface{}{
			"kind":   "fleet_job_updated",
			"job_id": job.ID,
			"status": job.Status,
		})
	}
}

// --- System Resources, Services, OS Updates, Power --------------------------

func (fs *FleetServer) GetAgentResources(c *gin.Context) {
	hostID := c.Param("host_id")
	history := fs.manager.GetResourceHistory(hostID)

	actionID := fmt.Sprintf("res_%d", time.Now().UnixNano())
	params := actionDispatchParams{TargetID: hostID, TargetType: "host", AlertID: "resources"}
	status, msg := fs.responseServer.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, "system_resources", params, "System resources snapshot", 10*time.Second)
	if status != "completed" {
		c.JSON(http.StatusOK, gin.H{
			"host_id": hostID,
			"live":    false,
			"status":  status,
			"error":   msg,
			"history": history,
		})
		return
	}
	var res sysmgmt.SystemResources
	if err := json.Unmarshal([]byte(msg), &res); err != nil {
		c.JSON(http.StatusOK, gin.H{"host_id": hostID, "live": false, "raw": msg, "history": history})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"host_id":   hostID,
		"live":      true,
		"resources": res,
		"history":   history,
	})
}

func (fs *FleetServer) GetFleetResources(c *gin.Context) {
	fs.server.agentsMu.RLock()
	items := make([]gin.H, 0, len(fs.server.agents))
	for _, a := range fs.server.agents {
		_, streamConnected := fs.server.streamManager.GetStream(a.HostID)
		meta := a.Metadata
		if meta == nil {
			meta = map[string]string{}
		}
		cpuPct, _ := strconv.ParseFloat(meta["cpu_percent"], 64)
		memPct, _ := strconv.ParseFloat(meta["mem_percent"], 64)
		memUsed, _ := strconv.ParseUint(meta["mem_used_mb"], 10, 64)
		memTotal, _ := strconv.ParseUint(meta["mem_total_mb"], 10, 64)
		diskPct, _ := strconv.ParseFloat(meta["disk_percent"], 64)
		diskUsed, _ := strconv.ParseFloat(meta["disk_used_gb"], 64)
		diskTotal, _ := strconv.ParseFloat(meta["disk_total_gb"], 64)
		diskIOPct, _ := strconv.ParseFloat(meta["disk_io_percent"], 64)
		diskReadMBps, _ := strconv.ParseFloat(meta["disk_read_mbps"], 64)
		diskWriteMBps, _ := strconv.ParseFloat(meta["disk_write_mbps"], 64)
		uptimeSec, _ := strconv.ParseUint(meta["os_uptime_sec"], 10, 64)
		procCount, _ := strconv.Atoi(meta["proc_count"])
		cpuCores, _ := strconv.Atoi(meta["cpu_cores"])

		items = append(items, gin.H{
			"host_id":         a.HostID,
			"hostname":        a.Hostname,
			"os":              a.OS,
			"os_version":      meta["os_version"],
			"status":          effectiveAgentStatus(a, streamConnected, time.Now().Unix()),
			"cpu_percent":     cpuPct,
			"cpu_cores":       cpuCores,
			"mem_percent":     memPct,
			"mem_used_mb":     memUsed,
			"mem_total_mb":    memTotal,
			"disk_percent":    diskPct,
			"disk_used_gb":    diskUsed,
			"disk_total_gb":   diskTotal,
			"disk_io_percent": diskIOPct,
			"disk_read_mbps":  diskReadMBps,
			"disk_write_mbps": diskWriteMBps,
			"os_uptime_sec":   uptimeSec,
			"proc_count":      procCount,
			"groups":          fs.manager.GroupsForHost(a.HostID),
		})
	}
	fs.server.agentsMu.RUnlock()

	sort.Slice(items, func(i, j int) bool {
		hi, _ := items[i]["hostname"].(string)
		hj, _ := items[j]["hostname"].(string)
		li, lj := strings.ToLower(hi), strings.ToLower(hj)
		if li != lj {
			return li < lj
		}
		idi, _ := items[i]["host_id"].(string)
		idj, _ := items[j]["host_id"].(string)
		return idi < idj
	})

	c.JSON(http.StatusOK, gin.H{"endpoints": items, "count": len(items)})
}

func (fs *FleetServer) ListAgentServices(c *gin.Context) {
	hostID := c.Param("host_id")
	actionID := fmt.Sprintf("svcs_%d", time.Now().UnixNano())
	params := actionDispatchParams{TargetID: hostID, TargetType: "host", AlertID: "services"}
	status, msg := fs.responseServer.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, "list_services", params, "List system services", 15*time.Second)
	if status != "completed" {
		code := http.StatusBadGateway
		if status == "no_agent" {
			code = http.StatusConflict
		}
		c.JSON(code, gin.H{"status": status, "error": msg})
		return
	}
	var parsed json.RawMessage
	if json.Valid([]byte(msg)) {
		parsed = json.RawMessage(msg)
	} else {
		parsed, _ = json.Marshal(gin.H{"raw": msg})
	}
	c.JSON(http.StatusOK, gin.H{"host_id": hostID, "status": status, "result": parsed})
}

func (fs *FleetServer) ControlAgentService(c *gin.Context) {
	hostID := c.Param("host_id")
	var req struct {
		ServiceName string `json:"service_name" binding:"required"`
		Action      string `json:"action" binding:"required"` // start, stop, restart
		Confirmed   bool   `json:"confirmed"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !req.Confirmed {
		c.JSON(http.StatusBadRequest, gin.H{"error": "confirmed=true is required for service control"})
		return
	}
	actionID := fmt.Sprintf("svcctl_%d", time.Now().UnixNano())
	params := actionDispatchParams{
		TargetID:      hostID,
		TargetType:    "host",
		AlertID:       "services",
		ServiceName:   req.ServiceName,
		ServiceAction: req.Action,
	}
	status, msg := fs.responseServer.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, "service_control", params, "Service control from dashboard", 30*time.Second)
	code := http.StatusOK
	if status == "no_agent" {
		code = http.StatusConflict
	} else if status == "failed" {
		code = http.StatusBadGateway
	}
	c.JSON(code, gin.H{"status": status, "message": msg, "action_id": actionID})
}

func (fs *FleetServer) CheckAgentOSUpdates(c *gin.Context) {
	hostID := c.Param("host_id")
	if c.Query("refresh") != "true" {
		fs.osUpdatesMu.RLock()
		cached, ok := fs.osUpdatesCache[hostID]
		fs.osUpdatesMu.RUnlock()
		if ok {
			c.JSON(http.StatusOK, gin.H{"host_id": hostID, "cached": true, "report": cached})
			return
		}
	}

	actionID := fmt.Sprintf("updchk_%d", time.Now().UnixNano())
	params := actionDispatchParams{TargetID: hostID, TargetType: "host", AlertID: "updates"}
	status, msg := fs.responseServer.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, "check_os_updates", params, "Check pending OS updates", 90*time.Second)
	if status != "completed" {
		code := http.StatusBadGateway
		if status == "no_agent" {
			code = http.StatusConflict
		}
		c.JSON(code, gin.H{"status": status, "error": msg})
		return
	}
	raw := json.RawMessage(msg)
	if json.Valid(raw) {
		fs.osUpdatesMu.Lock()
		fs.osUpdatesCache[hostID] = raw
		fs.osUpdatesMu.Unlock()
	} else {
		raw, _ = json.Marshal(gin.H{"raw": msg})
	}
	c.JSON(http.StatusOK, gin.H{"host_id": hostID, "cached": false, "report": raw})
}

func (fs *FleetServer) ApplyAgentOSUpdates(c *gin.Context) {
	hostID := c.Param("host_id")
	var req struct {
		Packages  []string `json:"packages"`
		Confirmed bool     `json:"confirmed"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !req.Confirmed {
		c.JSON(http.StatusBadRequest, gin.H{"error": "confirmed=true is required to apply OS updates"})
		return
	}
	actionID := fmt.Sprintf("updapply_%d", time.Now().UnixNano())
	nowUnix := time.Now().Unix()
	cutoff := nowUnix - 3600
	fs.osUpdatesMu.Lock()
	for id, st := range fs.osUpdateActions {
		if st.UpdatedAt < cutoff {
			delete(fs.osUpdateActions, id)
		}
	}
	fs.osUpdateActions[actionID] = osUpdateActionState{
		HostID:    hostID,
		ActionID:  actionID,
		Status:    "sent",
		Message:   "Applying OS updates on endpoint",
		UpdatedAt: nowUnix,
	}
	fs.osUpdatesMu.Unlock()

	params := actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		AlertID:    "updates",
		Packages:   req.Packages,
	}
	waitTimeout := fs.applyWaitTimeout
	if waitTimeout <= 0 {
		waitTimeout = 20 * time.Second
	}
	status, msg := fs.responseServer.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, "apply_os_updates", params, "Apply OS updates from dashboard", waitTimeout)

	fs.osUpdatesMu.Lock()
	fs.osUpdateActions[actionID] = osUpdateActionState{
		HostID:    hostID,
		ActionID:  actionID,
		Status:    status,
		Message:   msg,
		UpdatedAt: time.Now().Unix(),
	}
	if status == "completed" {
		delete(fs.osUpdatesCache, hostID)
	}
	fs.osUpdatesMu.Unlock()

	code := http.StatusOK
	if status == "no_agent" {
		code = http.StatusConflict
	} else if status == "failed" || status == "disabled" {
		code = http.StatusBadGateway
	}
	resp := gin.H{"status": status, "message": msg, "action_id": actionID}
	if code != http.StatusOK {
		resp["error"] = msg
	}
	c.JSON(code, resp)
}

func (fs *FleetServer) GetAgentOSUpdateAction(c *gin.Context) {
	hostID := c.Param("host_id")
	actionID := c.Param("action_id")

	fs.osUpdatesMu.RLock()
	state, ok := fs.osUpdateActions[actionID]
	fs.osUpdatesMu.RUnlock()
	if ok && state.HostID == hostID {
		c.JSON(http.StatusOK, gin.H{
			"action_id": state.ActionID,
			"host_id":   state.HostID,
			"status":    state.Status,
			"message":   state.Message,
		})
		return
	}

	if fs.responseServer != nil && fs.responseServer.responseMgr != nil {
		rec, err := fs.responseServer.responseMgr.GetResponseAction(actionID)
		if err == nil && rec.HostID == hostID {
			msg := rec.ErrorMessage
			if msg == "" {
				msg = rec.Result
			}
			c.JSON(http.StatusOK, gin.H{
				"action_id": rec.ActionID,
				"host_id":   rec.HostID,
				"status":    rec.Status,
				"message":   msg,
			})
			return
		}
	}

	c.JSON(http.StatusNotFound, gin.H{"error": "OS update action not found"})
}

func (fs *FleetServer) ControlAgentPower(c *gin.Context) {
	hostID := c.Param("host_id")
	var req struct {
		Action       string `json:"action" binding:"required"` // reboot, shutdown, cancel
		DelaySeconds int    `json:"delay_seconds"`
		Message      string `json:"message"`
		Confirmed    bool   `json:"confirmed"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if !req.Confirmed {
		c.JSON(http.StatusBadRequest, gin.H{"error": "confirmed=true is required for power control"})
		return
	}
	actionID := fmt.Sprintf("pwr_%d", time.Now().UnixNano())
	params := actionDispatchParams{
		TargetID:     hostID,
		TargetType:   "host",
		AlertID:      "power",
		PowerAction:  req.Action,
		DelaySeconds: req.DelaySeconds,
		Message:      req.Message,
	}
	status, msg := fs.responseServer.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, "power_control", params, "Remote power control", 10*time.Second)
	code := http.StatusOK
	if status == "no_agent" {
		code = http.StatusConflict
	} else if status == "failed" {
		code = http.StatusBadGateway
	}
	c.JSON(code, gin.H{"status": status, "message": msg, "action_id": actionID})
}
