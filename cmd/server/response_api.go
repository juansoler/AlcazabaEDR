package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/actions"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/response"
	storage "sentinel/pkg/server/storage"
)

// ResponseServer maneja los endpoints de respuesta a amenazas
type ResponseServer struct {
	responseMgr   *response.ResponseManager
	chClient      *storage.ClickHouseClient
	streamManager *AgentStreamManager
	actionManager *actions.ActionManager
	yaraEngine    *detection.YaraEngine
	knownHashes   *detection.KnownHashStore
}

// NewResponseServer crea un nuevo servidor de respuesta
func NewResponseServer(chClient *storage.ClickHouseClient, dataDir string, streamManager *AgentStreamManager, actionManager *actions.ActionManager) *ResponseServer {
	return &ResponseServer{
		responseMgr:   response.NewResponseManager(dataDir),
		chClient:      chClient,
		streamManager: streamManager,
		actionManager: actionManager,
	}
}

// SetupRoutes configura las rutas de la API de respuesta
func (rs *ResponseServer) SetupRoutes(router *gin.RouterGroup) {
	// Endpoints de cuarentena
	router.GET("/quarantine", rs.GetQuarantineList)
	router.POST("/quarantine/:id/restore", rs.RestoreFromQuarantine)
	router.DELETE("/quarantine/:id", rs.DeleteFromQuarantine)

	// Endpoints de allowlist
	router.GET("/allowlist", rs.GetAllowlist)
	router.POST("/allowlist", rs.AddToAllowlist)
	router.DELETE("/allowlist/:id", rs.RemoveFromAllowlist)

	// Endpoints de acciones de respuesta
	router.POST("/alerts/:alertId/action", rs.ExecuteAction)
	router.GET("/alerts/:alertId/details", rs.GetAlertDetails)

	// Endpoint de evaluación de archivo
	router.POST("/evaluate/file", rs.EvaluateFile)

	// Endpoint de test directo de acciones (solo si SENTINEL_ENABLE_TEST_API=true)
	if os.Getenv("SENTINEL_ENABLE_TEST_API") == "true" {
		router.POST("/test/action", rs.TestAction)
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

// RestoreFromQuarantine restaura un archivo de cuarentena
func (rs *ResponseServer) RestoreFromQuarantine(c *gin.Context) {
	quarantineID := c.Param("id")
	targetPath := c.DefaultPostForm("target_path", "")

	if targetPath == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "target_path is required"})
		return
	}

	// Verificar si el archivo ya existe en el destino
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

	// Eliminar archivo físico
	if record.QuarantinePath != "" {
		os.Remove(record.QuarantinePath)
	}

	// Eliminar registro
	rs.responseMgr.DeleteQuarantineRecord(quarantineID)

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

// AddToAllowlist añade un elemento a la lista de permitidos
func (rs *ResponseServer) AddToAllowlist(c *gin.Context) {
	var entry response.AllowlistEntry
	if err := c.ShouldBindJSON(&entry); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	if entry.EntryType == "" || entry.Value == "" {
		c.JSON(http.StatusBadRequest, gin.H{
			"error": "entry_type and value are required",
		})
		return
	}

	entry.AddedBy = c.ClientIP()
	entry.Enabled = true

	if err := rs.responseMgr.AddToAllowlist(entry); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	log.Printf("ALLOWLIST ADDED: %s = %s", entry.EntryType, entry.Value)

	c.JSON(http.StatusOK, gin.H{
		"message":  "Entry added to allowlist",
		"entry_id": entry.EntryID,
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

// ExecuteAction procesa una acción de respuesta sobre una alerta: aplica la
// política de seguridad (dry-run por defecto, aprobación para acciones
// sensibles), persiste el registro y, si procede, reenvía la acción al agente
// conectado por el stream gRPC.
func (rs *ResponseServer) ExecuteAction(c *gin.Context) {
	alertID := c.Param("alertId")

	var req struct {
		ActionType      string `json:"action_type"` // "block", "quarantine", "allow", "investigate", "terminate"
		TargetID        string `json:"target_id"`
		TargetType      string `json:"target_type"` // "process", "file", "network"
		Reason          string `json:"reason"`
		QuarantineImage bool   `json:"quarantine_image"`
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
	if rs.chClient != nil && (hostID == "" || alertID != "") {
		alerts, _ := rs.chClient.GetRecentAlerts(c.Request.Context(), "", 100)
		for _, a := range alerts {
			if a.AlertID == alertID {
				if hostID == "" {
					hostID = a.HostID
				}
				if !a.Timestamp.IsZero() {
					notAfter = a.Timestamp.Unix()
				}
				break
			}
		}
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

	ctx := c.Request.Context()
	status, message := rs.dispatchAction(ctx, hostID, actionType, params, req.Reason)

	// Persistir el registro de la acción para la traza.
	responseAction := response.ResponseAction{
		ActionID:   fmt.Sprintf("action_%d", time.Now().UnixNano()),
		AlertID:    alertID,
		ActionType: response.ResponseActionType(actionType),
		TargetID:   req.TargetID,
		TargetType: req.TargetType,
		Status:     status,
		Result:     "pending",
		ExecutedAt: func() *time.Time { t := time.Now(); return &t }(),
		ExecutedBy: c.ClientIP(),
	}
	if status == "failed" || status == "no_agent" || status == "disabled" {
		responseAction.Result = "error"
		responseAction.ErrorMessage = message
	}
	if err := rs.responseMgr.SaveResponseAction(responseAction); err != nil {
		log.Printf("Failed to save response action %s: %v", responseAction.ActionID, err)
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
	TargetID        string `json:"target_id"`
	TargetType      string `json:"target_type"`
	AlertID         string `json:"alert_id"`
	NotAfter        int64  `json:"not_after,omitempty"`
	QuarantineImage bool   `json:"quarantine_image,omitempty"`
}

// dispatchAction applies the action safety policy and forwards the action to
// the connected agent. It returns the resulting status and a human readable
// message. Destructive actions run in dry-run first; sensitive actions beyond
// that wait for operator approval.
func (rs *ResponseServer) dispatchAction(ctx context.Context, hostID, actionType string, params actionDispatchParams, reason string) (string, string) {
	rawParams, err := json.Marshal(params)
	if err != nil {
		return "failed", fmt.Sprintf("invalid action parameters: %v", err)
	}
	action := &pb.Action{
		ActionId:   fmt.Sprintf("action_%d", time.Now().UnixNano()),
		ActionType: actionType,
		Parameters: rawParams,
		Reason:     reason,
	}

	if rs.actionManager == nil || !rs.actionManager.Enabled() {
		return "disabled", "Action manager disabled"
	}

	if action.DryRun || rs.actionManager.DryRun() {
		result, err := rs.actionManager.ExecuteAction(ctx, action, hostID)
		if err != nil {
			return "failed", err.Error()
		}
		return "dry_run", result.Message
	}

	if rs.actionManager.RequiresApproval() && response.ActionRequiresApproval(actionType) {
		return "pending_approval", "Action requires operator approval"
	}

	if rs.streamManager == nil {
		return "no_agent", "No agent stream manager available"
	}

	if err := rs.streamManager.SendAction(hostID, action); err != nil {
		return "failed", err.Error()
	}
	return "sent", "Action sent to agent"
}

// GetAlertDetails devuelve detalles extendidos de una alerta
func (rs *ResponseServer) GetAlertDetails(c *gin.Context) {
	alertID := c.Param("alertId")

	// Obtener alerta de ClickHouse
	alerts, err := rs.chClient.GetRecentAlerts(c.Request.Context(), "", 100)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	var alert storage.AlertRecord
	found := false
	for _, a := range alerts {
		if a.AlertID == alertID {
			alert = a
			found = true
			break
		}
	}

	if !found {
		c.JSON(http.StatusNotFound, gin.H{"error": "Alert not found"})
		return
	}

	// Generar detalles extendidos
	details := response.AlertDetails{
		AlertID:         alert.AlertID,
		HostID:          alert.HostID,
		Severity:        alert.Severity,
		Title:           alert.Title,
		Description:     alert.Description,
		DetectionType:   alert.DetectionType,
		DetectionRule:   alert.RuleID,
		DetectionMethod: response.MethodThreatIntel,
		DetectionScore:  alert.Score,
		ScoreBreakdown:  response.GenerateScoreBreakdown(alert.Score, alert.DetectionType, nil),
		ThreatCategory:  alert.DetectionType,
		MITREAttack:     []string{},
		Indicators:      []string{},
		RecommendedActions: response.GetRecommendedActions(response.AlertDetails{
			Severity:       alert.Severity,
			ThreatCategory: alert.DetectionType,
		}),
		Timestamp: alert.Timestamp,
		Status:    alert.Status,
	}

	c.JSON(http.StatusOK, details)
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

	if rs.yaraEngine != nil && req.FilePath != "" {
		if matches, err := rs.yaraEngine.ScanFile(req.FilePath); err == nil && len(matches) > 0 {
			c.JSON(http.StatusOK, gin.H{
				"status":    "malicious",
				"score":     95,
				"detection": "YARA rule match",
				"matches":   matches,
				"actions":   []string{"Quarantine file", "Terminate process"},
			})
			return
		}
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
	status, message := rs.dispatchAction(c.Request.Context(), req.HostID, actionType, params, req.Reason)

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
