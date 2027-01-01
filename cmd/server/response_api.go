package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"sentinel/pkg/agent/posture"
	"sentinel/pkg/agent/sysmgmt"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/response"
	storage "sentinel/pkg/server/storage"
)

// ResponseServer maneja los endpoints de respuesta a amenazas
type ResponseServer struct {
	responseMgr          *response.ResponseManager
	prevention           *PreventionController
	chClient             *storage.ClickHouseClient
	streamManager        *AgentStreamManager
	actionManager        *actions.ActionManager
	knownHashes          *detection.KnownHashStore
	wsHub                *WebSocketHub
	apiKey               string
	onAgentMeta          func(hostID, key, value string)
	waitersMu            sync.Mutex
	pendingWaiters       map[string]chan *pb.ActionResult
	resultWaitTimeout    time.Duration
	postureMu            sync.RWMutex
	postureReports       map[string]json.RawMessage
	osvClient            *enrichment.OSVClient
	onFleetActionResult  func(*pb.ActionResult)
	onInventoryCollected func(hostID, hostname, osName string, collectedAt int64, pkgs []posture.PackageInfo, vulns []enrichment.PackageVulnerability)
	isDrillSafeSuppress  func(alert detection.Alert) bool
}

// NewResponseServer crea un nuevo servidor de respuesta
func NewResponseServer(chClient *storage.ClickHouseClient, dataDir string, streamManager *AgentStreamManager, actionManager *actions.ActionManager) *ResponseServer {
	return &ResponseServer{
		responseMgr:       response.NewResponseManager(dataDir),
		prevention:        NewPreventionController(dataDir),
		chClient:          chClient,
		streamManager:     streamManager,
		actionManager:     actionManager,
		pendingWaiters:    make(map[string]chan *pb.ActionResult),
		resultWaitTimeout: 5 * time.Second,
	}
}

// SetupRoutes configura las rutas de la API de respuesta
func (rs *ResponseServer) SetupRoutes(router *gin.RouterGroup) {
	// Endpoints de política de prevención automática (auto-cuarentena)
	router.GET("/policy/prevention", rs.GetPreventionPolicy)
	router.PUT("/policy/prevention", requireAdmin(), rs.UpdatePreventionPolicy)

	// Endpoints de cuarentena
	router.GET("/quarantine", rs.GetQuarantineList)
	router.POST("/quarantine/:id/restore", rs.RestoreFromQuarantine)
	router.DELETE("/quarantine/:id", rs.DeleteFromQuarantine)

	// Endpoints de allowlist
	router.GET("/allowlist", rs.GetAllowlist)
	router.POST("/allowlist", rs.AddToAllowlist)
	router.DELETE("/allowlist/:id", rs.RemoveFromAllowlist)

	// Endpoints de acciones de respuesta
	router.GET("/actions", rs.GetResponseActions)
	router.POST("/alerts/:alertId/action", rs.ExecuteAction)
	router.GET("/alerts/:alertId/details", rs.GetAlertDetails)
	router.PATCH("/alerts/:alertId/status", rs.UpdateAlertStatus)
	router.POST("/alerts/bulk-status", rs.BulkUpdateAlertStatus)

	// Endpoints de control remoto de agentes
	router.POST("/agents/:host_id/update", rs.ForceAgentUpdate)
	router.POST("/agents/:host_id/sync-rules", rs.SyncAgentRules)
	router.POST("/agents/:host_id/isolate", rs.IsolateAgent)
	router.POST("/agents/:host_id/unisolate", rs.UnisolateAgent)

	// Threat response endpoints (quarantine, allowlist, actions)
	rs.SetupHuntingRoutes(router)

	// Endpoint de evaluación de archivo
	router.POST("/evaluate/file", rs.EvaluateFile)

	// Endpoint de test directo de acciones (solo si SENTINEL_ENABLE_TEST_API=true)
	if os.Getenv("SENTINEL_ENABLE_TEST_API") == "true" {
		router.POST("/test/action", requireAdmin(), rs.TestAction)
	}
}

// GetQuarantineList devuelve la lista de archivos en cuarentena
func (rs *ResponseServer) GetQuarantineList(c *gin.Context) {
	records, err := rs.responseMgr.LoadQuarantineRecords()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// Filtrar por host_id si se especifica
	hostID := c.Query("host_id")
	if hostID != "" {
		filtered := []response.QuarantineRecord{}
		for _, r := range records {
			if r.HostID == hostID {
				filtered = append(filtered, r)
			}
		}
		records = filtered
	}

	c.JSON(http.StatusOK, gin.H{
		"quarantine": records,
		"count":      len(records),
	})
}

// RestoreFromQuarantine restaura un archivo de cuarentena en el endpoint
func (rs *ResponseServer) RestoreFromQuarantine(c *gin.Context) {
	quarantineID := c.Param("id")
	record, err := rs.responseMgr.GetQuarantineRecord(quarantineID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Quarantine record not found"})
		return
	}

	var body struct {
		TargetPath string `json:"target_path"`
	}
	_ = c.ShouldBindJSON(&body)
	targetPath := strings.TrimSpace(body.TargetPath)
	if targetPath == "" {
		targetPath = strings.TrimSpace(c.PostForm("target_path"))
	}
	if targetPath == "" {
		targetPath = record.OriginalPath
	}
	if targetPath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "target_path is required"})
		return
	}

	if record.HostID != "" && rs.streamManager != nil {
		actionID := fmt.Sprintf("restore_%d", time.Now().UnixNano())
		params := actionDispatchParams{
			TargetID:       record.QuarantineID,
			TargetType:     "file",
			AlertID:        "quarantine",
			QuarantineID:   record.QuarantineID,
			QuarantinePath: record.QuarantinePath,
			TargetPath:     targetPath,
		}
		status, message := rs.dispatchConfirmedAndWait(c.Request.Context(), actionID, record.HostID, "restore_quarantine", params, "Restore quarantined file", 10*time.Second)
		if status != "completed" {
			code := http.StatusBadGateway
			if status == "no_agent" {
				code = http.StatusConflict
			}
			c.JSON(code, gin.H{"error": message, "status": status})
			return
		}
		_ = rs.responseMgr.DeleteQuarantineRecord(quarantineID)
		if rs.wsHub != nil {
			rs.wsHub.BroadcastEvent(map[string]interface{}{
				"kind":    "quarantine_updated",
				"host_id": record.HostID,
			})
		}
		log.Printf("FILE RESTORED ON AGENT %s: %s -> %s", record.HostID, quarantineID, targetPath)
		c.JSON(http.StatusOK, gin.H{
			"message":       message,
			"quarantine_id": quarantineID,
			"restored_to":   targetPath,
		})
		return
	}

	// Verificar si el archivo ya existe en el destino (modo local legado)
	if _, err := os.Stat(targetPath); err == nil {
		c.JSON(http.StatusConflict, gin.H{
			"error":      "File already exists at target path",
			"suggestion": "Provide a different target path or remove the existing file",
		})
		return
	}

	if err := rs.responseMgr.RestoreFile(quarantineID, targetPath); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	log.Printf("FILE RESTORED: %s -> %s by %s", quarantineID, targetPath, c.ClientIP())

	c.JSON(http.StatusOK, gin.H{
		"message":       "File restored successfully",
		"quarantine_id": quarantineID,
		"restored_to":   targetPath,
	})
}

// DeleteFromQuarantine elimina permanentemente un archivo de cuarentena
func (rs *ResponseServer) DeleteFromQuarantine(c *gin.Context) {
	quarantineID := c.Param("id")

	record, err := rs.responseMgr.GetQuarantineRecord(quarantineID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Quarantine record not found"})
		return
	}

	if record.HostID != "" && c.Query("force") != "true" && rs.streamManager != nil {
		actionID := fmt.Sprintf("delquar_%d", time.Now().UnixNano())
		params := actionDispatchParams{
			TargetID:       record.QuarantineID,
			TargetType:     "file",
			AlertID:        "quarantine",
			QuarantineID:   record.QuarantineID,
			QuarantinePath: record.QuarantinePath,
		}
		status, message := rs.dispatchConfirmedAndWait(c.Request.Context(), actionID, record.HostID, "delete_quarantine", params, "Delete quarantined file", 10*time.Second)
		if status != "completed" {
			code := http.StatusBadGateway
			if status == "no_agent" {
				code = http.StatusConflict
			}
			c.JSON(code, gin.H{
				"error":      message,
				"status":     status,
				"suggestion": "El agente no está conectado. Puedes reintentar cuando vuelva o añadir ?force=true para limpiar solo el registro.",
			})
			return
		}
	}

	// Eliminar archivo físico solo si es registro local del servidor
	if record.HostID == "" && record.QuarantinePath != "" {
		os.Remove(record.QuarantinePath)
	}

	// Eliminar registro
	_ = rs.responseMgr.DeleteQuarantineRecord(quarantineID)
	if rs.wsHub != nil {
		rs.wsHub.BroadcastEvent(map[string]interface{}{
			"kind":    "quarantine_updated",
			"host_id": record.HostID,
		})
	}

	log.Printf("QUARANTINE DELETED: %s permanently removed", quarantineID)

	c.JSON(http.StatusOK, gin.H{
		"message":       "File permanently deleted from quarantine",
		"quarantine_id": quarantineID,
	})
}

// GetAllowlist devuelve la lista de permitidos
func (rs *ResponseServer) GetAllowlist(c *gin.Context) {
	entries, err := rs.responseMgr.LoadAllowlist()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// Filtrar por tipo si se especifica
	entryType := c.Query("type")
	if entryType != "" {
		filtered := []response.AllowlistEntry{}
		for _, e := range entries {
			if e.EntryType == entryType {
				filtered = append(filtered, e)
			}
		}
		entries = filtered
	}

	c.JSON(http.StatusOK, gin.H{
		"allowlist": entries,
		"count":     len(entries),
	})
}

// parseFlexibleExpiry accepts either a Unix timestamp (seconds) or an RFC3339 string.
func parseFlexibleExpiry(raw json.RawMessage) (*time.Time, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var unixSec int64
	if err := json.Unmarshal(raw, &unixSec); err == nil {
		if unixSec <= 0 {
			return nil, nil
		}
		t := time.Unix(unixSec, 0).UTC()
		return &t, nil
	}
	var str string
	if err := json.Unmarshal(raw, &str); err != nil {
		return nil, fmt.Errorf("invalid expires_at: %w", err)
	}
	str = strings.TrimSpace(str)
	if str == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339, str); err == nil {
		u := t.UTC()
		return &u, nil
	}
	if t, err := time.Parse(time.RFC3339Nano, str); err == nil {
		u := t.UTC()
		return &u, nil
	}
	return nil, fmt.Errorf("invalid expires_at timestamp: %q", str)
}

// AddToAllowlist añade un elemento a la lista de permitidos
func (rs *ResponseServer) AddToAllowlist(c *gin.Context) {
	var req struct {
		EntryID       string          `json:"entry_id"`
		EntryType     string          `json:"entry_type"`
		Value         string          `json:"value"`
		Description   string          `json:"description"`
		Reason        string          `json:"reason"`
		ExpiresAt     json.RawMessage `json:"expires_at"`
		ProcessName   string          `json:"process_name"`
		ProcessPath   string          `json:"process_path"`
		ParentName    string          `json:"parent_name"`
		ParentPath    string          `json:"parent_path"`
		RemotePort    int             `json:"remote_port"`
		SHA256        string          `json:"sha256"`
		URLPrefix     string          `json:"url_prefix"`
		AccessKey     string          `json:"access_key"`
		HostID        string          `json:"host_id"`
		RuleID        string          `json:"rule_id"`
		CommandPrefix string          `json:"command_prefix"`
		User          string          `json:"user"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	entryType := strings.ToLower(strings.TrimSpace(req.EntryType))
	if entryType == "process" {
		entryType = "process_name"
	}
	value := strings.TrimSpace(req.Value)
	if entryType == "" || value == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "entry_type and value are required",
		})
		return
	}

	expiresAt, err := parseFlexibleExpiry(req.ExpiresAt)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	desc := strings.TrimSpace(req.Description)
	if desc == "" {
		desc = strings.TrimSpace(req.Reason)
	}

	entryID := strings.TrimSpace(req.EntryID)
	if entryID == "" {
		entryID = fmt.Sprintf("allow_%d", time.Now().UnixNano())
	}

	entry := response.AllowlistEntry{
		EntryID:       entryID,
		EntryType:     entryType,
		Value:         value,
		Description:   desc,
		AddedBy:       c.ClientIP(),
		AddedAt:       time.Now(),
		ExpiresAt:     expiresAt,
		Enabled:       true,
		ProcessName:   strings.TrimSpace(req.ProcessName),
		ProcessPath:   strings.TrimSpace(req.ProcessPath),
		ParentName:    strings.TrimSpace(req.ParentName),
		ParentPath:    strings.TrimSpace(req.ParentPath),
		RemotePort:    req.RemotePort,
		SHA256:        strings.ToLower(strings.TrimSpace(req.SHA256)),
		URLPrefix:     strings.TrimSpace(req.URLPrefix),
		AccessKey:     strings.TrimSpace(req.AccessKey),
		HostID:        strings.TrimSpace(req.HostID),
		RuleID:        strings.TrimSpace(req.RuleID),
		CommandPrefix: strings.TrimSpace(req.CommandPrefix),
		User:          strings.TrimSpace(req.User),
	}

	if err := rs.responseMgr.AddToAllowlist(entry); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	if !entry.HasScope() && (entry.EntryType == "domain" || entry.EntryType == "url") && rs.streamManager != nil {
		unblockAction := "unblock_domain"
		if entry.EntryType == "url" {
			unblockAction = "unblock_url"
		}
		for _, hostID := range rs.streamManager.ConnectedHosts() {
			allowRaw, _ := json.Marshal(actionDispatchParams{
				TargetID:   entry.Value,
				TargetType: entry.EntryType,
			})
			_ = rs.streamManager.SendAction(hostID, &pb.Action{
				ActionId:   fmt.Sprintf("allow_%d", time.Now().UnixNano()),
				ActionType: "allow",
				Parameters: allowRaw,
				Reason:     "Added to Sentinel allowlist",
			})
			unblkRaw, _ := json.Marshal(actionDispatchParams{
				TargetID:   entry.Value,
				TargetType: "network",
			})
			actID := fmt.Sprintf("unblk_allow_%d", time.Now().UnixNano())
			if err := rs.streamManager.SendAction(hostID, &pb.Action{
				ActionId:   actID,
				ActionType: unblockAction,
				Parameters: unblkRaw,
				Reason:     "Allowlisted in Sentinel console",
			}); err == nil {
				now := time.Now()
				_ = rs.responseMgr.SaveResponseAction(response.ResponseAction{
					ActionID:   actID,
					AlertID:    "allowlist",
					HostID:     hostID,
					ActionType: response.ResponseActionType(unblockAction),
					TargetID:   entry.Value,
					TargetType: "network",
					Status:     "completed",
					ExecutedAt: &now,
					ExecutedBy: c.ClientIP(),
					Result:     "success",
				})
			}
		}
	}

	log.Printf("ALLOWLIST ADDED: %s = %s (scoped=%v)", entry.EntryType, entry.Value, entry.HasScope())

	c.JSON(http.StatusOK, gin.H{
		"message":  "Entry added to allowlist",
		"entry_id": entry.EntryID,
		"scoped":   entry.HasScope(),
	})
}

// RemoveFromAllowlist elimina un elemento de la lista de permitidos
func (rs *ResponseServer) RemoveFromAllowlist(c *gin.Context) {
	entryID := c.Param("id")

	if err := rs.responseMgr.RemoveFromAllowlist(entryID); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Entry not found"})
		return
	}

	log.Printf("ALLOWLIST REMOVED: %s", entryID)

	c.JSON(http.StatusOK, gin.H{
		"message":  "Entry removed from allowlist",
		"entry_id": entryID,
	})
}

// pidReuseTolerance is added to the moment a target was observed before the
// endpoint uses it as a bound: a process created after that moment is a
// recycled PID and is not terminated. It absorbs minor clock skew.
const pidReuseTolerance = 10 * time.Second

// ExecuteAction procesa una acción de respuesta sobre una alerta: aplica la
// política de seguridad (dry-run por defecto; "confirmed" es la aprobación
// del operador), persiste el registro y, si procede, reenvía la acción al
// agente conectado por el stream gRPC.
func (rs *ResponseServer) ExecuteAction(c *gin.Context) {
	alertID := c.Param("alertId")

	var req struct {
		ActionType      string `json:"action_type"` // "block", "quarantine", "allow", "investigate", "terminate"
		TargetID        string `json:"target_id"`
		TargetType      string `json:"target_type"` // "process", "file", "network"
		Reason          string `json:"reason"`
		QuarantineImage bool   `json:"quarantine_image"`
		Confirmed       bool   `json:"confirmed"`
		DryRun          bool   `json:"dry_run"`
		// NotAfter is when the target was observed (Unix seconds), for a
		// request that is not about an alert.
		NotAfter int64 `json:"not_after"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	actionType := strings.ToLower(strings.TrimSpace(req.ActionType))
	if !response.AgentActionSupported(actionType) {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("unsupported action type %q", req.ActionType)})
		return
	}

	// Obtener host ID y timestamp de la alerta para enviar la acción al agente correcto
	// y evitar matar un PID reciclado tras la detección.
	hostID := c.DefaultQuery("host_id", "")
	var notAfter int64
	if rs.chClient != nil && alertID != "" && alertID != "test" {
		if alert, err := rs.chClient.GetAlertByID(c.Request.Context(), alertID); err == nil && alert != nil {
			if hostID == "" {
				hostID = alert.HostID
			}
			if !alert.Timestamp.IsZero() {
				notAfter = alert.Timestamp.Unix() + int64(pidReuseTolerance/time.Second)
			}
		}
	}
	// A request that is not about an alert (an event seen in the dashboard)
	// carries the moment its target was observed. Without it the endpoint
	// would terminate whoever holds the PID now.
	if notAfter == 0 && req.NotAfter > 0 {
		notAfter = req.NotAfter + int64(pidReuseTolerance/time.Second)
	}

	targetType := req.TargetType
	if targetType == "" {
		targetType = "process"
	}
	params := actionDispatchParams{
		AlertID:         alertID,
		TargetID:        req.TargetID,
		TargetType:      targetType,
		NotAfter:        notAfter,
		QuarantineImage: req.QuarantineImage,
	}

	actionID := fmt.Sprintf("action_%d", time.Now().UnixNano())
	ctx := c.Request.Context()

	var waiterCh chan *pb.ActionResult
	if req.Confirmed && !req.DryRun {
		waiterCh = rs.registerWaiter(actionID)
		defer rs.unregisterWaiter(actionID)
	}

	// Write-ahead audit: persist the initial action record BEFORE sending over
	// gRPC so HandleActionResult never races ahead of SaveResponseAction.
	execNow := time.Now()
	responseAction := response.ResponseAction{
		ActionID:   actionID,
		AlertID:    alertID,
		HostID:     hostID,
		ActionType: response.ResponseActionType(actionType),
		TargetID:   req.TargetID,
		TargetType: targetType,
		Status:     "sent",
		Result:     "pending",
		ExecutedAt: &execNow,
		ExecutedBy: c.ClientIP(),
	}
	if err := rs.responseMgr.SaveResponseAction(responseAction); err != nil {
		log.Printf("Failed to save response action %s: %v", responseAction.ActionID, err)
	}

	status, message := rs.dispatchAction(ctx, actionID, hostID, actionType, params, req.Reason, req.Confirmed, req.DryRun)
	if status != "sent" {
		resState := "pending"
		errMsg := ""
		if status == "failed" || status == "no_agent" || status == "disabled" {
			resState = "error"
			errMsg = message
		} else if status == "dry_run" {
			resState = "dry_run"
		}
		_ = rs.responseMgr.UpdateResponseAction(actionID, status, resState, errMsg)
	}

	// Si se envió al agente con confirmación del operador, esperar brevemente el
	// resultado real del endpoint para devolver feedback verídico a la UI.
	if status == "sent" && waiterCh != nil {
		waitTimeout := rs.resultWaitTimeout
		if waitTimeout <= 0 {
			waitTimeout = 5 * time.Second
		}
		select {
		case res := <-waiterCh:
			if res != nil {
				if res.Success {
					status = "completed"
					message = extractActionResultMessage(res.Result, "Action completed on endpoint")
				} else {
					status = "failed"
					if res.ErrorMessage != "" {
						message = res.ErrorMessage
					} else if len(res.Result) > 0 {
						message = string(res.Result)
					} else {
						message = "Action failed on endpoint"
					}
				}
			}
		case <-time.After(waitTimeout):
			message = "Acción enviada al agente; esperando confirmación del endpoint"
		case <-ctx.Done():
		}
	}

	log.Printf("RESPONSE ACTION: alert=%s type=%s target=%s host=%s status=%s action_id=%s",
		alertID, actionType, req.TargetID, hostID, status, responseAction.ActionID)

	c.JSON(http.StatusOK, gin.H{
		"message":    message,
		"action_id":  responseAction.ActionID,
		"action":     req.ActionType,
		"target":     req.TargetID,
		"status":     status,
		"host_id":    hostID,
		"executedAt": responseAction.ExecutedAt.Format(time.RFC3339),
	})
}

type actionDispatchParams struct {
	TargetID         string                      `json:"target_id"`
	TargetType       string                      `json:"target_type"`
	AlertID          string                      `json:"alert_id"`
	FilePath         string                      `json:"file_path,omitempty"`
	NotAfter         int64                       `json:"not_after,omitempty"`
	QuarantineImage  bool                        `json:"quarantine_image,omitempty"`
	Force            bool                        `json:"force,omitempty"`
	ServerURL        string                      `json:"server_url,omitempty"`
	APIKey           string                      `json:"api_key,omitempty"`
	QuarantineID     string                      `json:"quarantine_id,omitempty"`
	QuarantinePath   string                      `json:"quarantine_path,omitempty"`
	TargetPath       string                      `json:"target_path,omitempty"`
	Query            string                      `json:"query,omitempty"`
	Engine           string                      `json:"engine,omitempty"`
	Software         *sysmgmt.SoftwareRequest    `json:"software,omitempty"`
	ServiceName      string                      `json:"service_name,omitempty"`
	ServiceAction    string                      `json:"service_action,omitempty"`
	PowerAction      string                      `json:"power_action,omitempty"`
	DelaySeconds     int                         `json:"delay_seconds,omitempty"`
	Message          string                      `json:"message,omitempty"`
	Packages         []string                    `json:"packages,omitempty"`
	URLBlocklistSync *pb.URLBlocklistSyncPayload `json:"url_blocklist_sync,omitempty"`
	VPatchSync       *pb.VirtualPatchSyncPayload `json:"vpatch_sync,omitempty"`
	AppControlSync   *pb.AppControlSyncPayload   `json:"appcontrol_sync,omitempty"`
	EndpointAuthSync *pb.EndpointAuthSyncPayload `json:"endpoint_auth_sync,omitempty"`
	DrillProbe       *pb.DrillProbeRequest       `json:"drill_probe,omitempty"`
}

func (rs *ResponseServer) dispatchConfirmedAndWait(ctx context.Context, actionID, hostID, actionType string, params actionDispatchParams, reason string, waitTimeout time.Duration) (string, string) {
	waiterCh := rs.registerWaiter(actionID)
	defer rs.unregisterWaiter(actionID)

	now := time.Now()
	_ = rs.responseMgr.SaveResponseAction(response.ResponseAction{
		ActionID:   actionID,
		AlertID:    params.AlertID,
		HostID:     hostID,
		ActionType: response.ResponseActionType(actionType),
		TargetID:   params.TargetID,
		TargetType: params.TargetType,
		Status:     "sent",
		Result:     "pending",
		ExecutedAt: &now,
		ExecutedBy: "operator",
	})

	status, message := rs.dispatchAction(ctx, actionID, hostID, actionType, params, reason, true, false)
	if status != "sent" {
		_ = rs.responseMgr.UpdateResponseAction(actionID, status, "error", message)
		return status, message
	}
	if waitTimeout <= 0 {
		waitTimeout = 5 * time.Second
	}
	select {
	case res := <-waiterCh:
		if res != nil {
			if res.Success {
				return "completed", extractActionResultMessage(res.Result, "Action completed on endpoint")
			}
			errMsg := res.ErrorMessage
			if errMsg == "" {
				errMsg = extractActionResultMessage(res.Result, "Action failed on endpoint")
			}
			return "failed", errMsg
		}
	case <-time.After(waitTimeout):
		return "sent", "Acción enviada al agente; esperando confirmación del endpoint"
	case <-ctx.Done():
	}
	return status, message
}

func extractActionResultMessage(raw []byte, fallback string) string {
	if len(raw) == 0 {
		return fallback
	}
	var parsed struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &parsed) == nil && strings.TrimSpace(parsed.Message) != "" {
		return parsed.Message
	}
	return string(raw)
}

func deriveServerURL(c *gin.Context) string {
	scheme := "http"
	if c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s", scheme, c.Request.Host)
}

// GetResponseActions returns the recorded response action history.
func (rs *ResponseServer) GetResponseActions(c *gin.Context) {
	items, err := rs.responseMgr.LoadResponseActions()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	hostID := c.Query("host_id")
	if hostID != "" {
		filtered := make([]response.ResponseAction, 0)
		for _, a := range items {
			if a.HostID == hostID {
				filtered = append(filtered, a)
			}
		}
		items = filtered
	}
	c.JSON(http.StatusOK, gin.H{"actions": items, "count": len(items)})
}

// ForceAgentUpdate dispatches an immediate self-update command to a connected agent.
func (rs *ResponseServer) ForceAgentUpdate(c *gin.Context) {
	hostID := c.Param("host_id")
	apiKey := deriveAgentAPIKey(rs.apiKey)
	if apiKey == "" {
		apiKey = c.GetHeader("X-API-Key")
		if apiKey == "" {
			apiKey = c.Query("api_key")
		}
	}
	actionID := fmt.Sprintf("update_%d", time.Now().UnixNano())
	params := actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		AlertID:    "management",
		Force:      true,
		ServerURL:  deriveServerURL(c),
		APIKey:     apiKey,
	}
	status, message := rs.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, "update", params, "Force agent update from dashboard", 20*time.Second)
	c.JSON(http.StatusOK, gin.H{
		"status":    status,
		"message":   message,
		"action_id": actionID,
		"host_id":   hostID,
	})
}

// SyncAgentRules tells an agent to download and reload the latest YARA rule bundle immediately.
func (rs *ResponseServer) SyncAgentRules(c *gin.Context) {
	hostID := c.Param("host_id")
	apiKey := deriveAgentAPIKey(rs.apiKey)
	if apiKey == "" {
		apiKey = c.GetHeader("X-API-Key")
		if apiKey == "" {
			apiKey = c.Query("api_key")
		}
	}
	actionID := fmt.Sprintf("rules_%d", time.Now().UnixNano())
	params := actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		AlertID:    "management",
		ServerURL:  deriveServerURL(c),
		APIKey:     apiKey,
	}
	status, message := rs.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, "update_rules", params, "Sync YARA rules from dashboard", 15*time.Second)
	c.JSON(http.StatusOK, gin.H{
		"status":    status,
		"message":   message,
		"action_id": actionID,
		"host_id":   hostID,
	})
}

// IsolateAgent isolates a host at its local firewall, keeping only Sentinel server communication.
func (rs *ResponseServer) IsolateAgent(c *gin.Context) {
	hostID := c.Param("host_id")
	actionID := fmt.Sprintf("isolate_%d", time.Now().UnixNano())
	params := actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		AlertID:    "management",
	}
	status, message := rs.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, "isolate", params, "Host isolated by operator", 10*time.Second)
	if status == "completed" {
		if rs.onAgentMeta != nil {
			rs.onAgentMeta(hostID, "isolated", "true")
		}
		if rs.wsHub != nil {
			rs.wsHub.BroadcastEvent(map[string]interface{}{"kind": "agent_updated", "host_id": hostID, "isolated": true})
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"status":    status,
		"message":   message,
		"action_id": actionID,
		"host_id":   hostID,
	})
}

// UnisolateAgent removes host isolation firewall rules on the endpoint.
func (rs *ResponseServer) UnisolateAgent(c *gin.Context) {
	hostID := c.Param("host_id")
	actionID := fmt.Sprintf("unisolate_%d", time.Now().UnixNano())
	params := actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		AlertID:    "management",
	}
	status, message := rs.dispatchConfirmedAndWait(c.Request.Context(), actionID, hostID, "unisolate", params, "Host isolation removed by operator", 10*time.Second)
	if status == "completed" {
		if rs.onAgentMeta != nil {
			rs.onAgentMeta(hostID, "isolated", "false")
		}
		if rs.wsHub != nil {
			rs.wsHub.BroadcastEvent(map[string]interface{}{"kind": "agent_updated", "host_id": hostID, "isolated": false})
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"status":    status,
		"message":   message,
		"action_id": actionID,
		"host_id":   hostID,
	})
}

// dispatchAction applies the action safety policy and forwards the action to
// the connected agent. When confirmed is true (explicit operator confirmation)
// and dryRun is false, the action is dispatched directly to the endpoint.
func (rs *ResponseServer) dispatchAction(ctx context.Context, actionID, hostID, actionType string, params actionDispatchParams, reason string, confirmed, dryRun bool) (string, string) {
	if (actionType == "quarantine" || params.TargetType == "file") && params.FilePath == "" {
		params.FilePath = params.TargetID
	}
	rawParams, err := json.Marshal(params)
	if err != nil {
		return "failed", fmt.Sprintf("invalid action parameters: %v", err)
	}
	action := &pb.Action{
		ActionId:   actionID,
		ActionType: actionType,
		Parameters: rawParams,
		DryRun:     dryRun,
		Reason:     reason,
	}

	if rs.actionManager == nil || !rs.actionManager.Enabled() {
		return "disabled", "Action manager disabled"
	}

	effectiveDryRun := dryRun || (!confirmed && rs.actionManager.DryRun())
	if effectiveDryRun {
		streamStatus := "agent not connected"
		if rs.streamManager != nil && hostID != "" {
			if _, ok := rs.streamManager.GetStream(hostID); ok {
				streamStatus = "agent stream connected"
			}
		}
		return "dry_run", fmt.Sprintf("DRY RUN - Would %s %s (%s) on host %s (%s)", actionType, params.TargetID, params.TargetType, hostID, streamStatus)
	}

	if !confirmed && rs.actionManager.RequiresApproval() && response.ActionRequiresApproval(actionType) {
		return "pending_approval", "Action requires operator approval"
	}

	if rs.streamManager == nil {
		return "no_agent", "No agent stream manager available"
	}

	if err := rs.streamManager.SendAction(hostID, action); err != nil {
		return "no_agent", err.Error()
	}
	return "sent", "Action sent to agent"
}

func (rs *ResponseServer) registerWaiter(actionID string) chan *pb.ActionResult {
	ch := make(chan *pb.ActionResult, 1)
	rs.waitersMu.Lock()
	if rs.pendingWaiters == nil {
		rs.pendingWaiters = make(map[string]chan *pb.ActionResult)
	}
	rs.pendingWaiters[actionID] = ch
	rs.waitersMu.Unlock()
	return ch
}

func (rs *ResponseServer) unregisterWaiter(actionID string) {
	rs.waitersMu.Lock()
	delete(rs.pendingWaiters, actionID)
	rs.waitersMu.Unlock()
}

// HandleActionResult processes an execution result reported by an agent,
// wakes up any waiting HTTP request, updates action history and marks the
// associated alert as mitigated when containment succeeded.
func (rs *ResponseServer) HandleActionResult(res *pb.ActionResult) {
	if res == nil || res.ActionId == "" {
		return
	}

	if rs.onFleetActionResult != nil {
		rs.onFleetActionResult(res)
	}

	rs.waitersMu.Lock()
	ch := rs.pendingWaiters[res.ActionId]
	rs.waitersMu.Unlock()
	if ch != nil {
		select {
		case ch <- res:
		default:
		}
	}

	status := "completed"
	resultStr := "success"
	errMsg := ""
	msgText := string(res.Result)
	if !res.Success {
		status = "failed"
		resultStr = "error"
		errMsg = res.ErrorMessage
		if errMsg == "" {
			errMsg = msgText
		}
	}

	if err := rs.responseMgr.UpdateResponseAction(res.ActionId, status, resultStr, errMsg); err != nil {
		log.Printf("Could not update response action %s: %v", res.ActionId, err)
	}

	actionRecord, recErr := rs.responseMgr.GetResponseAction(res.ActionId)
	if res.Success && recErr == nil {
		// Record endpoint quarantine items when the agent returns structured quarantine metadata.
		var qMeta struct {
			Message        string `json:"message"`
			QuarantineID   string `json:"quarantine_id"`
			OriginalPath   string `json:"original_path"`
			QuarantinePath string `json:"quarantine_path"`
			FileName       string `json:"file_name"`
			SHA256         string `json:"sha256"`
			FileSize       int64  `json:"file_size"`
		}
		if len(res.Result) > 0 && json.Unmarshal(res.Result, &qMeta) == nil && qMeta.QuarantinePath != "" {
			if qMeta.QuarantineID == "" {
				qMeta.QuarantineID = fmt.Sprintf("quar_%d", time.Now().UnixNano())
			}
			if qMeta.FileName == "" && qMeta.OriginalPath != "" {
				qMeta.FileName = filepath.Base(qMeta.OriginalPath)
			}
			_ = rs.responseMgr.SaveQuarantineRecord(response.QuarantineRecord{
				QuarantineID:    qMeta.QuarantineID,
				OriginalPath:    qMeta.OriginalPath,
				QuarantinePath:  qMeta.QuarantinePath,
				FileName:        qMeta.FileName,
				FileHash:        qMeta.SHA256,
				FileSize:        qMeta.FileSize,
				HostID:          actionRecord.HostID,
				Severity:        "high",
				DetectionRule:   actionRecord.AlertID,
				QuarantinedAt:   time.Now(),
				QuarantinedBy:   actionRecord.ExecutedBy,
				Reason:          fmt.Sprintf("Acción %s desde alerta %s", actionRecord.ActionType, actionRecord.AlertID),
				OriginalEventID: actionRecord.AlertID,
			})
			if rs.wsHub != nil {
				rs.wsHub.BroadcastEvent(map[string]interface{}{
					"kind":    "quarantine_updated",
					"host_id": actionRecord.HostID,
				})
			}
		}

		if rs.chClient != nil && actionRecord.AlertID != "" && actionRecord.AlertID != "test" && actionRecord.AlertID != "management" {
			resolution := fmt.Sprintf("%s: %s", actionRecord.ActionType, msgText)
			if qMeta.Message != "" {
				resolution = fmt.Sprintf("%s: %s", actionRecord.ActionType, qMeta.Message)
			}
			if err := rs.chClient.UpdateAlertStatus(context.Background(), actionRecord.AlertID, "mitigated", resolution); err != nil {
				log.Printf("Failed to mark alert %s as mitigated: %v", actionRecord.AlertID, err)
			} else if rs.wsHub != nil {
				rs.wsHub.BroadcastEvent(map[string]interface{}{
					"kind":       "alert_updated",
					"alert_id":   actionRecord.AlertID,
					"status":     "mitigated",
					"resolution": resolution,
				})
			}
		}
	}

	if rs.wsHub != nil && recErr == nil {
		rs.wsHub.BroadcastEvent(map[string]interface{}{
			"kind":        "action_result",
			"action_id":   res.ActionId,
			"action_type": actionRecord.ActionType,
			"host_id":     actionRecord.HostID,
			"success":     res.Success,
		})
	}
}

// UpdateAlertStatus updates the status of a single alert (resolved, dismissed, new).
func (rs *ResponseServer) UpdateAlertStatus(c *gin.Context) {
	alertID := c.Param("alertId")
	var req struct {
		Status     string `json:"status" binding:"required"`
		Resolution string `json:"resolution"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	switch status {
	case "new", "mitigated", "resolved", "dismissed":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("invalid alert status %q", req.Status)})
		return
	}
	if rs.chClient == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ClickHouse unavailable"})
		return
	}
	if err := rs.chClient.UpdateAlertStatus(c.Request.Context(), alertID, status, req.Resolution); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if rs.wsHub != nil {
		rs.wsHub.BroadcastEvent(map[string]interface{}{
			"kind":       "alert_updated",
			"alert_id":   alertID,
			"status":     status,
			"resolution": req.Resolution,
		})
	}
	c.JSON(http.StatusOK, gin.H{
		"alert_id":   alertID,
		"status":     status,
		"resolution": req.Resolution,
	})
}

// BulkUpdateAlertStatus updates the status of multiple alerts at once (e.g. dismissing a noisy group).
func (rs *ResponseServer) BulkUpdateAlertStatus(c *gin.Context) {
	var req struct {
		AlertIDs   []string `json:"alert_ids" binding:"required"`
		Status     string   `json:"status" binding:"required"`
		Resolution string   `json:"resolution"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	switch status {
	case "new", "mitigated", "resolved", "dismissed":
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("invalid alert status %q", req.Status)})
		return
	}
	if rs.chClient == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ClickHouse unavailable"})
		return
	}
	updated, err := rs.chClient.BulkUpdateAlertStatus(c.Request.Context(), req.AlertIDs, status, req.Resolution)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error(), "updated": updated})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"updated": updated,
		"status":  status,
	})
}

// GetAlertDetails devuelve detalles extendidos de una alerta
func (rs *ResponseServer) GetAlertDetails(c *gin.Context) {
	alertID := c.Param("alertId")

	// Obtener la alerta directamente de ClickHouse por su ID.
	alert, err := rs.chClient.GetAlertByID(c.Request.Context(), alertID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Alert not found"})
		return
	}

	// Las técnicas MITRE y los indicadores viven en los metadatos acotados
	// de la alerta; una alerta anterior se cubre derivándolos de sus tags.
	_, mitreTechniques, indicators := alertMITREMetadata(alert)

	// Generar detalles extendidos
	details := response.AlertDetails{
		AlertID:         alert.AlertID,
		HostID:          alert.HostID,
		Severity:        alert.Severity,
		Title:           alert.Title,
		Description:     alert.Description,
		DetectionType:   alert.DetectionType,
		DetectionRule:   alert.RuleID,
		DetectionMethod: detectionMethodForDetails(alert.DetectionMethod),
		DetectionScore:  alert.Score,
		ScoreBreakdown:  response.GenerateScoreBreakdown(alert.Score, alert.DetectionType, indicators),
		ThreatCategory:  alert.DetectionType,
		MITREAttack:     mitreTechniques,
		Indicators:      indicators,
		RecommendedActions: response.GetRecommendedActions(response.AlertDetails{
			Severity:       alert.Severity,
			ThreatCategory: alert.DetectionType,
		}),
		Timestamp: alert.Timestamp,
		Status:    alert.Status,
	}

	c.JSON(http.StatusOK, details)
}

// detectionMethodForDetails maps the detection_method recorded with the
// alert to the enum the extended details expect; an unknown method falls
// back to threat_intel, the generic external-source category.
func detectionMethodForDetails(method string) response.DetectionMethod {
	switch response.DetectionMethod(method) {
	case response.MethodSigmaRule, response.MethodYARA, response.MethodHeuristic,
		response.MethodThreatIntel, response.MethodBehavioral:
		return response.DetectionMethod(method)
	default:
		return response.MethodThreatIntel
	}
}

// EvaluateFile evalúa un archivo contra las reglas de detección
func (rs *ResponseServer) EvaluateFile(c *gin.Context) {
	var req struct {
		FilePath string `json:"file_path"`
		Hash     string `json:"hash"`
		HostID   string `json:"host_id"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Verificar en allowlist o en clean-set de hashes conocidos
	if allowed, entry := rs.responseMgr.IsAllowed("file_hash", req.Hash); allowed {
		c.JSON(http.StatusOK, gin.H{
			"status":   "allowed",
			"reason":   "File is in allowlist",
			"entry_id": entry.EntryID,
			"score":    0,
		})
		return
	}
	if rs.knownHashes != nil && rs.knownHashes.IsKnownGood(req.Hash) {
		c.JSON(http.StatusOK, gin.H{
			"status": "allowed",
			"reason": "File hash matches known-good baseline",
			"score":  0,
		})
		return
	}

	result := gin.H{
		"status":    "pending_analysis",
		"score":     0,
		"detection": "Manual review required",
		"actions": []string{
			"Quarantine file",
			"Scan with antivirus",
			"Submit to sandbox",
		},
	}

	c.JSON(http.StatusOK, result)
}

// TestAction es un endpoint de test para enviar acciones directamente a un agente
func (rs *ResponseServer) TestAction(c *gin.Context) {
	var req struct {
		HostID     string `json:"host_id" binding:"required"`
		ActionType string `json:"action_type" binding:"required"` // "terminate", "block", "quarantine", "allow"
		TargetID   string `json:"target_id" binding:"required"`   // PID, IP, o file path
		TargetType string `json:"target_type"`                    // "process", "network", "file"
		Reason     string `json:"reason"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	actionType := strings.ToLower(strings.TrimSpace(req.ActionType))
	if !response.AgentActionSupported(actionType) {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("unsupported action type %q", req.ActionType)})
		return
	}

	actionID := fmt.Sprintf("test_%d", time.Now().UnixNano())
	targetType := req.TargetType
	if targetType == "" {
		targetType = "process"
	}
	params := actionDispatchParams{
		TargetID:   req.TargetID,
		TargetType: targetType,
		AlertID:    "test",
	}
	status, message := rs.dispatchAction(c.Request.Context(), actionID, req.HostID, actionType, params, req.Reason, true, false)

	c.JSON(http.StatusOK, gin.H{
		"status":    status,
		"action_id": actionID,
		"host_id":   req.HostID,
		"action":    actionType,
		"target":    req.TargetID,
		"message":   message,
	})
}

func init() {
	log.Println("Response API Server initialized")
}
