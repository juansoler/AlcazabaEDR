package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/gin-gonic/gin"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/response"
	storage "sentinel/pkg/server/storage"
)

// ResponseServer maneja los endpoints de respuesta a amenazas
type ResponseServer struct {
	responseMgr   *response.ResponseManager
	chClient      *storage.ClickHouseClient
	streamManager *AgentStreamManager
}

// NewResponseServer crea un nuevo servidor de respuesta
func NewResponseServer(chClient *storage.ClickHouseClient, dataDir string, streamManager *AgentStreamManager) *ResponseServer {
	return &ResponseServer{
		responseMgr:   response.NewResponseManager(dataDir),
		chClient:      chClient,
		streamManager: streamManager,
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

	// Endpoint de test directo de acciones
	router.POST("/test/action", rs.TestAction)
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

// ExecuteAction ejecuta una acción de respuesta sobre una alerta
func (rs *ResponseServer) ExecuteAction(c *gin.Context) {
	alertID := c.Param("alertId")

	var req struct {
		ActionType string `json:"action_type"` // "block", "quarantine", "allow", "investigate", "terminate"
		TargetID   string `json:"target_id"`
		TargetType string `json:"target_type"` // "process", "file", "network"
		Reason     string `json:"reason"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Obtener host ID de la alerta para enviar la acción al agente correcto
	hostID := c.DefaultQuery("host_id", "")
	if hostID == "" {
		// Try to get from alert
		alerts, _ := rs.chClient.GetRecentAlerts(c.Request.Context(), "", 100)
		for _, a := range alerts {
			if a.AlertID == alertID {
				hostID = a.HostID
				break
			}
		}
	}

	// Create gRPC action
	actionID := fmt.Sprintf("action_%d", time.Now().UnixNano())
	params, _ := json.Marshal(map[string]string{
		"target_id":   req.TargetID,
		"target_type": req.TargetType,
		"alert_id":    alertID,
	})

	grpcAction := &pb.Action{
		ActionId:   actionID,
		ActionType: req.ActionType,
		Parameters: params,
		DryRun:     false,
		Reason:     req.Reason,
	}

	var sendErr error
	var actionStatus = "sent"

	log.Printf("EXECUTING ACTION: alert=%s type=%s target=%s host=%s action_id=%s",
		alertID, req.ActionType, req.TargetID, hostID, actionID)

	if hostID != "" && rs.streamManager != nil {
		// Send action to agent via gRPC stream
		sendErr = rs.streamManager.SendAction(hostID, grpcAction)
		if sendErr != nil {
			log.Printf("Failed to send action to agent %s: %v", hostID, sendErr)
			actionStatus = "queued"
		} else {
			log.Printf("ACTION SENT to agent %s: %s %s (action_id: %s)", hostID, req.ActionType, req.TargetID, actionID)
		}
	} else {
		actionStatus = "no_agent"
		log.Printf("ACTION QUEUED (no agent connected): %s %s (action_id: %s)", req.ActionType, req.TargetID, actionID)
	}

	// Crear registro de acción
	action := response.ResponseAction{
		ActionID:   actionID,
		AlertID:    alertID,
		ActionType: response.ResponseActionType(req.ActionType),
		TargetID:   req.TargetID,
		TargetType: req.TargetType,
		Status:     actionStatus,
		ExecutedAt: func() *time.Time { t := time.Now(); return &t }(),
		ExecutedBy: c.ClientIP(),
		Result:     "pending",
	}

	if sendErr != nil {
		action.Result = "error"
		action.ErrorMessage = sendErr.Error()
	}

	c.JSON(http.StatusOK, gin.H{
		"message":    "Action processed",
		"action_id":  action.ActionID,
		"action":     req.ActionType,
		"target":     req.TargetID,
		"status":     actionStatus,
		"host_id":    hostID,
		"executedAt": action.ExecutedAt.Format(time.RFC3339),
	})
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

	// Verificar en allowlist
	if allowed, entry := rs.responseMgr.IsAllowed("file_hash", req.Hash); allowed {
		c.JSON(http.StatusOK, gin.H{
			"status":   "allowed",
			"reason":   "File is in allowlist",
			"entry_id": entry.EntryID,
			"score":    0,
		})
		return
	}

	// Evaluación por defecto (en producción aquí se invoca el motor de detección)
	result := gin.H{
		"status":    "suspicious",
		"score":     50,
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

	// Create gRPC action
	actionID := fmt.Sprintf("test_%d", time.Now().UnixNano())
	params, _ := json.Marshal(map[string]string{
		"target_id":   req.TargetID,
		"target_type": req.TargetType,
		"alert_id":    "test-alert",
	})

	grpcAction := &pb.Action{
		ActionId:   actionID,
		ActionType: req.ActionType,
		Parameters: params,
		DryRun:     false,
		Reason:     req.Reason,
	}

	log.Printf("TEST ACTION: host=%s type=%s target=%s action_id=%s",
		req.HostID, req.ActionType, req.TargetID, actionID)

	// Send to agent
	if rs.streamManager != nil {
		sendErr := rs.streamManager.SendAction(req.HostID, grpcAction)
		if sendErr != nil {
			log.Printf("TEST ACTION FAILED: %v", sendErr)
			c.JSON(http.StatusServiceUnavailable, gin.H{
				"status":    "failed",
				"error":     sendErr.Error(),
				"action_id": actionID,
				"message":   "No agent connected or action send failed",
			})
			return
		}
		log.Printf("TEST ACTION SENT: %s to %s", actionID, req.HostID)
		c.JSON(http.StatusOK, gin.H{
			"status":    "sent",
			"action_id": actionID,
			"host_id":   req.HostID,
			"action":    req.ActionType,
			"target":    req.TargetID,
			"message":   "Action sent to agent successfully",
		})
		return
	}

	c.JSON(http.StatusServiceUnavailable, gin.H{
		"status":  "no_stream_manager",
		"message": "Stream manager not available",
	})
}

func init() {
	log.Println("Response API Server initialized")
}
