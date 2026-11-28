package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/storage"
)

// registerRoutes wires every HTTP route on the gin engine.
// The /api/v1 group is protected by the API key middleware; /health is open.
func registerRoutes(router *gin.Engine, server *Server, chClient *storage.ClickHouseClient,
	streamManager *AgentStreamManager, wsHub *WebSocketHub, responseServer *ResponseServer,
	deployServer *DeployServer, apiKey string, allowedOrigins []string, tlsEnabled bool) {

	router.GET("/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"status":     "ok",
			"grpc":       "running",
			"clickhouse": "connected",
			"detection":  "enabled",
			"tls":        tlsEnabled,
		})
	})

	api := router.Group("/api/v1")
	api.Use(apiKeyAuth(apiKey))
	{
		api.GET("/stats", func(c *gin.Context) {
			ctx := c.Request.Context()

			eventCount, _ := chClient.GetEventCount(ctx)
			alertStats, _ := chClient.GetAlertStats(ctx)

			server.agentsMu.RLock()
			agentCount := len(server.agents)
			server.agentsMu.RUnlock()

			criticalAlerts := alertStats["critical"]
			highAlerts := alertStats["high"]
			mediumAlerts := alertStats["medium"]
			lowAlerts := alertStats["low"]

			c.JSON(http.StatusOK, gin.H{
				"agents_connected": agentCount,
				"events_processed": eventCount,
				"alerts_generated": criticalAlerts + highAlerts + mediumAlerts + lowAlerts,
				"critical_alerts":  criticalAlerts,
				"high_alerts":      highAlerts,
				"medium_alerts":    mediumAlerts,
				"low_alerts":       lowAlerts,
				"detection_engines": map[string]interface{}{
					"enabled": true,
					"engines": 3,
				},
				"tls_enabled": tlsEnabled,
			})
		})

		api.GET("/events", func(c *gin.Context) {
			ctx := c.Request.Context()
			hostID := c.Query("host_id")
			limit := 50

			events, err := chClient.GetRecentEvents(ctx, hostID, limit)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}

			c.JSON(http.StatusOK, gin.H{
				"events": events,
				"count":  len(events),
			})
		})

		// Event ingestion for the attack simulator. Real agents use gRPC.
		api.POST("/events", func(c *gin.Context) {
			var eventData map[string]interface{}
			if err := c.ShouldBindJSON(&eventData); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}

			eventType := "unknown"
			if t, ok := eventData["event_type"].(string); ok {
				eventType = t
			}

			hostID := "TEST-HOST"
			if h, ok := eventData["host_id"].(string); ok {
				hostID = h
			}

			severity := "medium"
			score := 50
			title := fmt.Sprintf("Simulated Event: %s", eventType)

			if ti, ok := eventData["threat_intel"].(map[string]interface{}); ok {
				if isMal, ok := ti["is_malicious"].(bool); ok && isMal {
					severity = "high"
					score = 75
					title = "Malicious Activity Detected"
				}
				if malScore, ok := ti["malicious_score"].(float64); ok {
					score = int(malScore)
					if score >= 80 {
						severity = "critical"
					} else if score >= 60 {
						severity = "high"
					} else if score >= 40 {
						severity = "medium"
					} else {
						severity = "low"
					}
				}
			}

			if proc, ok := eventData["process"].(map[string]interface{}); ok {
				if signed, ok := proc["signed"].(bool); ok && !signed {
					score += 15
					title = "Unsigned Process Execution"
				}
				if masquerading, ok := proc["masquerading"].(bool); ok && masquerading {
					score += 20
					title = "Process Masquerading Detected"
				}
			}

			if net, ok := eventData["network"].(map[string]interface{}); ok {
				if remotePort, ok := net["remote_port"].(float64); ok {
					if remotePort != 80 && remotePort != 443 && remotePort != 53 && remotePort != 22 {
						score += 10
						title = "Unusual Network Connection"
					}
				}
			}

			newAlert := storage.AlertRecord{
				AlertID:       fmt.Sprintf("sim-event-%d", time.Now().UnixNano()),
				HostID:        hostID,
				Severity:      severity,
				Title:         title,
				Description:   fmt.Sprintf("Alert from simulator. Event type: %s", eventType),
				DetectionType: eventType,
				RuleID:        "simulator-001",
				Score:         int32(score),
				Timestamp:     time.Now(),
				Status:        "new",
			}

			if err := chClient.StoreAlert(context.Background(), &newAlert); err != nil {
				log.Printf("Failed to store alert: %v", err)
			} else {
				log.Printf("ALERT STORED: %s (Score: %d, Severity: %s)", newAlert.Title, newAlert.Score, newAlert.Severity)
			}

			c.JSON(http.StatusOK, gin.H{
				"message": "Event received and alert created",
				"alert":   newAlert,
			})
		})

		api.GET("/alerts", func(c *gin.Context) {
			ctx := c.Request.Context()
			hostID := c.Query("host_id")
			limit := 50

			alerts, err := chClient.GetRecentAlerts(ctx, hostID, limit)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}

			c.JSON(http.StatusOK, gin.H{
				"alerts": alerts,
				"count":  len(alerts),
			})
		})

		api.GET("/incidents", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{
				"message": "Incidents API - returns correlated security events",
				"endpoints": []string{
					"GET /incidents - List all incidents",
					"GET /incidents/:id - Get incident details",
					"GET /incidents/:id/timeline - Get incident timeline",
				},
				"implementation": "Use AlertRecord with correlation_id to group events",
			})
		})

		api.GET("/pipeline/stats", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{
				"pipeline": map[string]interface{}{
					"enabled":            true,
					"layers":             []string{"normalization", "baseline", "enrichment", "scoring", "correlation"},
					"dedup_window":       "30s",
					"correlation_window": "5m",
					"threat_intel": map[string]interface{}{
						"abuseipdb":  true,
						"alienvault": true,
						"greynoise":  true,
					},
				},
			})
		})

		api.GET("/agents", func(c *gin.Context) {
			server.agentsMu.RLock()
			agents := make([]*AgentInfo, 0, len(server.agents))
			for _, agent := range server.agents {
				agents = append(agents, agent)
			}
			server.agentsMu.RUnlock()

			c.JSON(http.StatusOK, gin.H{
				"agents": agents,
				"count":  len(agents),
			})
		})

		// Get processes for a specific agent (for console)
		api.GET("/agents/:host_id/processes", func(c *gin.Context) {
			ctx := c.Request.Context()
			hostID := c.Param("host_id")
			limit := 100

			processes, err := chClient.GetProcessList(ctx, hostID, limit)
			if err != nil {
				log.Printf("Failed to get processes for %s: %v", hostID, err)
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}

			// Format for console display
			output := " PID    NOMBRE                    USUARIO\n"
			output += "------  -------------------------  ----------------\n"
			for _, proc := range processes {
				name := proc.Name
				if len(name) > 24 {
					name = name[:24]
				}
				user := proc.User
				if user == "" {
					user = "SYSTEM"
				}
				output += fmt.Sprintf("%-6d  %-25s  %s\n", proc.PID, name, user)
			}

			if len(processes) == 0 {
				output = "No se encontraron procesos para este host.\n"
				output += "Los procesos apareceran aqui cuando el agente envie eventos de creacion de procesos.\n"
			}

			c.JSON(http.StatusOK, gin.H{
				"processes": processes,
				"count":     len(processes),
				"output":    output,
			})
		})

		// Get network connections for a specific agent (for console)
		api.GET("/agents/:host_id/network", func(c *gin.Context) {
			ctx := c.Request.Context()
			hostID := c.Param("host_id")
			limit := 50

			connections, err := chClient.GetNetworkConnections(ctx, hostID, limit)
			if err != nil {
				log.Printf("Failed to get network connections for %s: %v", hostID, err)
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}

			// Format for console display
			output := " PROTO  DIRECCION LOCAL      DIRECCION REMOTA    ESTADO     PID\n"
			output += "------  ---------------------  -----------------  ---------  ----\n"
			for _, conn := range connections {
				localAddr := fmt.Sprintf("%s:%d", conn.LocalAddress, conn.LocalPort)
				remoteAddr := fmt.Sprintf("%s:%d", conn.RemoteAddress, conn.RemotePort)
				if len(localAddr) > 21 {
					localAddr = localAddr[:21]
				}
				output += fmt.Sprintf("%-6s  %-21s  %-17s  %-9s  %d\n",
					conn.Protocol, localAddr, remoteAddr, conn.State, conn.PID)
			}

			if len(connections) == 0 {
				output = "No se encontraron conexiones de red para este host.\n"
			}

			c.JSON(http.StatusOK, gin.H{
				"connections": connections,
				"count":       len(connections),
				"output":      output,
			})
		})

		// Clear all events and alerts
		api.DELETE("/data/clear", func(c *gin.Context) {
			ctx := c.Request.Context()

			confirm := c.Query("confirm")
			if confirm != "CLEAR_ALL_DATA" {
				c.JSON(http.StatusBadRequest, gin.H{
					"error": "Confirmation required. Add ?confirm=CLEAR_ALL_DATA to proceed",
				})
				return
			}

			eventsCleared, err := chClient.ClearEvents(ctx)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": fmt.Sprintf("Failed to clear events: %v", err),
				})
				return
			}

			alertsCleared, err := chClient.ClearAlerts(ctx)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": fmt.Sprintf("Failed to clear alerts: %v", err),
				})
				return
			}

			log.Printf("DATA CLEAR: %d events and %d alerts cleared by %s",
				eventsCleared, alertsCleared, c.ClientIP())

			c.JSON(http.StatusOK, gin.H{
				"message":        "All data cleared successfully",
				"events_cleared": eventsCleared,
				"alerts_cleared": alertsCleared,
			})
		})

		// Clear data for specific host
		api.DELETE("/data/clear/:host_id", func(c *gin.Context) {
			ctx := c.Request.Context()
			hostID := c.Param("host_id")

			server.agentsMu.RLock()
			_, exists := server.agents[hostID]
			server.agentsMu.RUnlock()

			if !exists {
				c.JSON(http.StatusNotFound, gin.H{
					"error": fmt.Sprintf("Host %s not found", hostID),
				})
				return
			}

			eventsCleared, err := chClient.ClearEventsByHost(ctx, hostID)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": fmt.Sprintf("Failed to clear events for host %s: %v", hostID, err),
				})
				return
			}

			alertsCleared, err := chClient.ClearAlertsByHost(ctx, hostID)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": fmt.Sprintf("Failed to clear alerts for host %s: %v", hostID, err),
				})
				return
			}

			log.Printf("DATA CLEAR: %d events and %d alerts cleared for host %s by %s",
				eventsCleared, alertsCleared, hostID, c.ClientIP())

			c.JSON(http.StatusOK, gin.H{
				"message":        fmt.Sprintf("Data cleared for host %s", hostID),
				"host_id":        hostID,
				"events_cleared": eventsCleared,
				"alerts_cleared": alertsCleared,
			})
		})

		// Clear only events
		api.DELETE("/events/clear", func(c *gin.Context) {
			ctx := c.Request.Context()
			hostID := c.Query("host_id")

			var eventsCleared int64
			var err error

			if hostID != "" {
				eventsCleared, err = chClient.ClearEventsByHost(ctx, hostID)
			} else {
				eventsCleared, err = chClient.ClearEvents(ctx)
			}

			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": fmt.Sprintf("Failed to clear events: %v", err),
				})
				return
			}

			log.Printf("EVENTS CLEAR: %d events cleared by %s", eventsCleared, c.ClientIP())

			c.JSON(http.StatusOK, gin.H{
				"message":        "Events cleared successfully",
				"events_cleared": eventsCleared,
			})
		})

		// Clear only alerts
		api.DELETE("/alerts/clear", func(c *gin.Context) {
			ctx := c.Request.Context()
			hostID := c.Query("host_id")

			var alertsCleared int64
			var err error

			if hostID != "" {
				alertsCleared, err = chClient.ClearAlertsByHost(ctx, hostID)
			} else {
				alertsCleared, err = chClient.ClearAlerts(ctx)
			}

			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{
					"error": fmt.Sprintf("Failed to clear alerts: %v", err),
				})
				return
			}

			log.Printf("ALERTS CLEAR: %d alerts cleared by %s", alertsCleared, c.ClientIP())

			c.JSON(http.StatusOK, gin.H{
				"message":        "Alerts cleared successfully",
				"alerts_cleared": alertsCleared,
			})
		})

		// Get data statistics
		api.GET("/data/stats", func(c *gin.Context) {
			ctx := c.Request.Context()

			eventCount, _ := chClient.GetEventCount(ctx)
			alertCount, _ := chClient.GetAlertCount(ctx)

			c.JSON(http.StatusOK, gin.H{
				"total_events": eventCount,
				"total_alerts": alertCount,
				"tables":       []string{"events", "alerts"},
			})
		})

		// Debug endpoint - list active gRPC streams
		api.GET("/debug/streams", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{
				"stream_count": streamManager.Count(),
				"hosts":        streamManager.ConnectedHosts(),
			})
		})

		// Threat response endpoints (quarantine, allowlist, actions)
		responseServer.SetupRoutes(api)

		// Agent deployment endpoints (install scripts, binaries, certs)
		deployServer.SetupRoutes(api)
	}

	// WebSocket alerts stream. Browsers cannot set headers on WebSocket
	// handshakes, so the API key is accepted as an ?api_key= query param.
	upgrader := newUpgrader(allowedOrigins)
	router.GET("/api/v1/ws/alerts", func(c *gin.Context) {
		key := c.Query("api_key")
		if key != apiKey {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "missing or invalid API key"})
			return
		}

		conn, err := upgrader.Upgrade(c.Writer, c.Request, nil)
		if err != nil {
			log.Printf("WebSocket upgrade failed: %v", err)
			return
		}
		wsHub.register <- conn

		go func() {
			for {
				_, _, err := conn.ReadMessage()
				if err != nil {
					wsHub.unregister <- conn
					break
				}
			}
		}()
	})
}
