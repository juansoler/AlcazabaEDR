package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/common"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/fleet"
	"sentinel/pkg/server/rules"
	"sentinel/pkg/server/storage"
)

// AlertResponse is the API shape the UI expects (camelCase, includes eventData).
type AlertResponse struct {
	ID                 string                 `json:"id"`
	RuleID             string                 `json:"ruleId"`
	RuleTitle          string                 `json:"ruleTitle"`
	Severity           string                 `json:"severity"`
	Description        string                 `json:"description"`
	HostID             string                 `json:"hostId"`
	Timestamp          int64                  `json:"timestamp"` // milliseconds since epoch
	EventData          map[string]interface{} `json:"eventData"`
	Category           string                 `json:"category,omitempty"`
	Tags               []string               `json:"tags,omitempty"`
	Score              int                    `json:"score,omitempty"`
	Status             string                 `json:"status,omitempty"`
	Resolution         string                 `json:"resolution,omitempty"`
	DetectionType      string                 `json:"detectionType,omitempty"`
	DetectionMethod    string                 `json:"detectionMethod,omitempty"`
	Source             string                 `json:"source,omitempty"`
	Engine             string                 `json:"engine,omitempty"`
	EngineVersion      string                 `json:"engineVersion,omitempty"`
	IOCType            string                 `json:"iocType,omitempty"`
	IOCValue           string                 `json:"iocValue,omitempty"`
	MitreTechniques    []string               `json:"mitreTechniques,omitempty"`
	Indicators         []string               `json:"indicators,omitempty"`
	ScoreBreakdown     interface{}            `json:"scoreBreakdown,omitempty"`
	RecommendedActions interface{}            `json:"recommendedActions,omitempty"`
	JEV                interface{}            `json:"jev,omitempty"`
	Enrichment         *AlertEnrichment       `json:"enrichment,omitempty"`
}

// toAlertResponse converts a storage AlertRecord to the UI-compatible response.
func toAlertResponse(a storage.AlertRecord) AlertResponse {
	ts := a.Timestamp.UnixMilli()
	if ts == 0 && !a.Timestamp.IsZero() {
		ts = a.Timestamp.Unix() * 1000
	}
	resp := AlertResponse{
		ID:              a.AlertID,
		RuleID:          a.RuleID,
		RuleTitle:       a.Title,
		Severity:        a.Severity,
		Description:     a.Description,
		HostID:          a.HostID,
		Timestamp:       ts,
		EventData:       a.EventData,
		Score:           int(a.Score),
		Status:          a.Status,
		Resolution:      a.Resolution,
		DetectionType:   a.DetectionType,
		DetectionMethod: a.DetectionMethod,
		Source:          a.Source,
		Engine:          a.Engine,
		EngineVersion:   a.EngineVersion,
		IOCType:         a.IOCType,
		IOCValue:        a.IOCValue,
	}
	// The bounded metadata document carries the tags, the indicators and
	// the score breakdown. It is parsed best-effort: a malformed document
	// leaves those fields empty rather than failing the request.
	if a.MetadataJSON != "" {
		var meta map[string]interface{}
		if err := json.Unmarshal([]byte(a.MetadataJSON), &meta); err == nil {
			if tags, ok := meta["tags"].([]interface{}); ok {
				for _, t := range tags {
					if s, ok := t.(string); ok {
						resp.Tags = append(resp.Tags, s)
					}
				}
			}
			if techniques, ok := meta["mitre_techniques"].([]interface{}); ok {
				for _, t := range techniques {
					if s, ok := t.(string); ok {
						resp.MitreTechniques = append(resp.MitreTechniques, s)
					}
				}
			}
			if indicators, ok := meta["indicators"].([]interface{}); ok {
				for _, i := range indicators {
					if s, ok := i.(string); ok {
						resp.Indicators = append(resp.Indicators, s)
					}
				}
			}
			if sb, ok := meta["score_breakdown"]; ok {
				resp.ScoreBreakdown = sb
			}
			if jev, ok := meta["jev"]; ok {
				resp.JEV = jev
				if jevMap, ok := jev.(map[string]interface{}); ok {
					if acts, ok := jevMap["recommended_actions"]; ok && resp.RecommendedActions == nil {
						resp.RecommendedActions = acts
					}
				}
			}
		}
	}
	// Alerts stored before the metadata carried the techniques are still
	// rendered: the tags name the techniques, the same way the engines do.
	if len(resp.MitreTechniques) == 0 {
		resp.MitreTechniques = detection.ExtractMitreTechniques(resp.Tags)
	}
	return resp
}

// registerRoutes wires every HTTP route on the gin engine.
// The /api/v1 group is protected by the API key middleware; /health is open.
func registerRoutes(router *gin.Engine, server *Server, chClient *storage.ClickHouseClient,
	streamManager *AgentStreamManager, wsHub *WebSocketHub, responseServer *ResponseServer,
	deployServer *DeployServer, fleetServer *FleetServer, apiKey string, allowedOrigins []string, tlsEnabled bool) {

	router.GET("/health", func(c *gin.Context) {
		ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
		defer cancel()

		clickhouseStatus := "connected"
		httpStatus := http.StatusOK
		if err := chClient.Ping(ctx); err != nil {
			clickhouseStatus = "unavailable"
			httpStatus = http.StatusServiceUnavailable
		}

		// PostgreSQL is "disabled" in the explicit development mode without
		// POSTGRES_DSN; a configured database that does not answer is an
		// error, not a mode.
		postgresStatus := "disabled"
		if server.pg != nil {
			if err := server.pg.Health(ctx); err != nil {
				postgresStatus = "unavailable"
				httpStatus = http.StatusServiceUnavailable
			} else {
				postgresStatus = "connected"
			}
		}

		c.JSON(httpStatus, gin.H{
			"status":      "ok",
			"grpc":        "running",
			"clickhouse":  clickhouseStatus,
			"postgres":    postgresStatus,
			"detection":   server.detectionEngine.IsEnabled(),
			"sigma_rules": server.detectionEngine.SigmaRuleCount(),
			"tls":         tlsEnabled,
		})
	})

	publicAPI := router.Group("/api/v1")
	{
		publicAPI.GET("/setup/status", func(c *gin.Context) {
			ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
			defer cancel()

			needsSetup := true
			orgName := "Sentinel EDR"
			if server != nil && server.userManager != nil {
				if v, err := server.userManager.NeedsSetup(ctx); err == nil {
					needsSetup = v
				} else {
					c.JSON(http.StatusInternalServerError, gin.H{"error": "no se pudo verificar el estado inicial del sistema"})
					return
				}
				orgName = server.userManager.GetSetupConfig().OrganizationName
			}

			chStatus := "connected"
			if chClient == nil {
				chStatus = "unavailable"
			} else if err := chClient.Ping(ctx); err != nil {
				chStatus = "unavailable"
			}
			pgStatus := "disabled"
			if server != nil && server.pg != nil {
				if err := server.pg.Health(ctx); err != nil {
					pgStatus = "unavailable"
				} else {
					pgStatus = "connected"
				}
			}
			preventionMode := PreventionSmartQuarantine
			if responseServer != nil && responseServer.prevention != nil {
				preventionMode = responseServer.prevention.Mode()
			}

			c.JSON(http.StatusOK, gin.H{
				"needs_setup":       needsSetup,
				"organization_name": orgName,
				"version":           version,
				"tls_enabled":       tlsEnabled,
				"prevention_mode":   preventionMode,
				"databases": gin.H{
					"clickhouse": chStatus,
					"postgres":   pgStatus,
				},
			})
		})

		publicAPI.POST("/setup/complete", func(c *gin.Context) {
			if server == nil || server.userManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gestor de usuarios no disponible"})
				return
			}
			var req SetupCompleteRequest
			if err := c.ShouldBindJSON(&req); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "solicitud inválida"})
				return
			}
			user, token, exp, err := server.userManager.CompleteSetup(c.Request.Context(), req)
			if err != nil {
				code := http.StatusBadRequest
				if errors.Is(err, ErrAlreadyConfigured) {
					code = http.StatusConflict
				}
				c.JSON(code, gin.H{"error": err.Error()})
				return
			}

			// Apply optional initial system configuration chosen in the wizard.
			if req.PreventionMode != "" && responseServer != nil && responseServer.prevention != nil {
				if err := responseServer.prevention.SetMode(req.PreventionMode); err != nil {
					log.Printf("setup: invalid prevention_mode %q ignored: %v", req.PreventionMode, err)
				}
			}
			if strings.TrimSpace(req.EndpointPassword) != "" && server.endpointAuth != nil {
				maxPause := req.EndpointMaxPauseMinute
				if maxPause <= 0 {
					maxPause = defaultMaxPauseMinutes
				}
				if _, _, err := server.endpointAuth.SetPassword(c.Request.Context(), req.EndpointPassword, maxPause, user.Username); err != nil {
					log.Printf("setup: optional endpoint password error: %v", err)
				}
			}
			if req.ThreatIntel != nil && server.tiSettings != nil {
				if _, err := server.tiSettings.Update(c.Request.Context(), *req.ThreatIntel); err != nil {
					log.Printf("setup: optional threat intel update error: %v", err)
				}
			}

			c.JSON(http.StatusCreated, gin.H{
				"token":      token,
				"expires_at": exp.Unix(),
				"user":       toUserPublic(user),
				"setup":      server.userManager.GetSetupConfig(),
			})
		})

		publicAPI.POST("/auth/login", func(c *gin.Context) {
			if server == nil || server.userManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gestor de usuarios no disponible"})
				return
			}
			var req struct {
				Username string `json:"username"`
				Password string `json:"password"`
			}
			if err := c.ShouldBindJSON(&req); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "solicitud inválida"})
				return
			}
			user, token, exp, err := server.userManager.Authenticate(c.Request.Context(), req.Username, req.Password, c.ClientIP())
			if err != nil {
				code := http.StatusUnauthorized
				if errors.Is(err, ErrTooManyAttempts) {
					code = http.StatusTooManyRequests
				} else if errors.Is(err, ErrUserDisabled) {
					code = http.StatusForbidden
				}
				c.JSON(code, gin.H{"error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, gin.H{
				"token":      token,
				"expires_at": exp.Unix(),
				"user":       toUserPublic(user),
			})
		})
	}

	api := router.Group("/api/v1")
	var userMgr *UserManager
	if server != nil {
		userMgr = server.userManager
	}
	api.Use(combinedAuth(apiKey, userMgr))
	{
		// Session & account endpoints for authenticated users
		api.GET("/auth/me", func(c *gin.Context) {
			orgName := "Sentinel EDR"
			if server != nil && server.userManager != nil {
				orgName = server.userManager.GetSetupConfig().OrganizationName
			}
			role := c.GetString("auth_role")
			method := c.GetString("auth_method")
			userID := c.GetString("auth_user_id")
			if method == "session" && userID != "" && server != nil && server.userManager != nil {
				if u, found, err := server.userManager.getByID(c.Request.Context(), userID); err == nil && found && u != nil {
					c.JSON(http.StatusOK, gin.H{
						"user":              toUserPublic(u),
						"role":              u.Role,
						"auth_method":       method,
						"organization_name": orgName,
					})
					return
				}
			}
			c.JSON(http.StatusOK, gin.H{
				"user": gin.H{
					"id":           "api-key",
					"username":     c.GetString("auth_username"),
					"display_name": "API Key",
					"role":         role,
					"enabled":      true,
				},
				"role":              role,
				"auth_method":       method,
				"organization_name": orgName,
			})
		})

		api.POST("/auth/logout", func(c *gin.Context) {
			if c.GetString("auth_method") == "session" && server != nil && server.userManager != nil {
				if userID := c.GetString("auth_user_id"); userID != "" {
					_ = server.userManager.Logout(c.Request.Context(), userID)
				}
			}
			c.JSON(http.StatusOK, gin.H{"message": "sesión cerrada"})
		})

		api.PUT("/auth/password", func(c *gin.Context) {
			if c.GetString("auth_method") != "session" || server == nil || server.userManager == nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "esta acción solo está disponible para sesiones de usuario"})
				return
			}
			var req struct {
				CurrentPassword string `json:"current_password"`
				NewPassword     string `json:"new_password"`
			}
			if err := c.ShouldBindJSON(&req); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "solicitud inválida"})
				return
			}
			user, token, exp, err := server.userManager.ChangeOwnPassword(
				c.Request.Context(),
				c.GetString("auth_user_id"),
				req.CurrentPassword,
				req.NewPassword,
			)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, gin.H{
				"token":      token,
				"expires_at": exp.Unix(),
				"user":       toUserPublic(user),
				"message":    "contraseña actualizada",
			})
		})

		// Admin-only user & role management routes
		usersAdmin := api.Group("/users")
		usersAdmin.Use(requireAdmin())
		{
			usersAdmin.GET("", func(c *gin.Context) {
				if server == nil || server.userManager == nil {
					c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gestor de usuarios no disponible"})
					return
				}
				users, err := server.userManager.ListUsers(c.Request.Context())
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
					return
				}
				c.JSON(http.StatusOK, gin.H{"users": users, "count": len(users)})
			})

			usersAdmin.POST("", func(c *gin.Context) {
				if server == nil || server.userManager == nil {
					c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gestor de usuarios no disponible"})
					return
				}
				var req CreateUserRequest
				if err := c.ShouldBindJSON(&req); err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": "solicitud inválida"})
					return
				}
				created, err := server.userManager.CreateUser(c.Request.Context(), req)
				if err != nil {
					code := http.StatusBadRequest
					if errors.Is(err, ErrUsernameExists) {
						code = http.StatusConflict
					}
					c.JSON(code, gin.H{"error": err.Error()})
					return
				}
				c.JSON(http.StatusCreated, gin.H{"user": created})
			})

			usersAdmin.PUT("/:id", func(c *gin.Context) {
				if server == nil || server.userManager == nil {
					c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gestor de usuarios no disponible"})
					return
				}
				var req UpdateUserRequest
				if err := c.ShouldBindJSON(&req); err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": "solicitud inválida"})
					return
				}
				updated, err := server.userManager.UpdateUser(c.Request.Context(), c.Param("id"), req, c.GetString("auth_user_id"))
				if err != nil {
					code := http.StatusBadRequest
					if errors.Is(err, ErrUserNotFound) {
						code = http.StatusNotFound
					} else if errors.Is(err, ErrLastAdmin) || errors.Is(err, ErrCannotModifySelf) {
						code = http.StatusConflict
					}
					c.JSON(code, gin.H{"error": err.Error()})
					return
				}
				c.JSON(http.StatusOK, gin.H{"user": updated})
			})

			usersAdmin.PUT("/:id/password", func(c *gin.Context) {
				if server == nil || server.userManager == nil {
					c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gestor de usuarios no disponible"})
					return
				}
				var req struct {
					Password string `json:"password"`
				}
				if err := c.ShouldBindJSON(&req); err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"error": "solicitud inválida"})
					return
				}
				if err := server.userManager.ResetUserPassword(c.Request.Context(), c.Param("id"), req.Password); err != nil {
					code := http.StatusBadRequest
					if errors.Is(err, ErrUserNotFound) {
						code = http.StatusNotFound
					}
					c.JSON(code, gin.H{"error": err.Error()})
					return
				}
				c.JSON(http.StatusOK, gin.H{"message": "contraseña restablecida"})
			})

			usersAdmin.DELETE("/:id", func(c *gin.Context) {
				if server == nil || server.userManager == nil {
					c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gestor de usuarios no disponible"})
					return
				}
				if err := server.userManager.DeleteUser(c.Request.Context(), c.Param("id"), c.GetString("auth_user_id")); err != nil {
					code := http.StatusBadRequest
					if errors.Is(err, ErrUserNotFound) {
						code = http.StatusNotFound
					} else if errors.Is(err, ErrLastAdmin) || errors.Is(err, ErrCannotModifySelf) {
						code = http.StatusConflict
					}
					c.JSON(code, gin.H{"error": err.Error()})
					return
				}
				c.JSON(http.StatusOK, gin.H{"message": "usuario eliminado"})
			})
		}

		api.PUT("/settings/system", requireAdmin(), func(c *gin.Context) {
			if server == nil || server.userManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "gestor de usuarios no disponible"})
				return
			}
			var req struct {
				OrganizationName string `json:"organization_name"`
			}
			if err := c.ShouldBindJSON(&req); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "solicitud inválida"})
				return
			}
			cfg, err := server.userManager.UpdateOrganizationName(c.Request.Context(), req.OrganizationName, c.GetString("auth_username"))
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, cfg)
		})
		api.GET("/rules/yara/bundle", func(c *gin.Context) {
			platform := c.Query("platform")
			data, sha, count, err := rules.BuildYaraBundle("rules", platform)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			c.Header("X-Bundle-SHA256", sha)
			c.Header("X-Rule-Count", fmt.Sprintf("%d", count))
			if privKey := os.Getenv("SENTINEL_SIGNING_KEY"); privKey != "" {
				if sig, err := common.SignEd25519(privKey, data); err == nil {
					c.Header("X-Bundle-Signature", sig)
				}
			}
			c.Data(http.StatusOK, "application/gzip", data)
		})
		api.GET("/system/status", server.handleSystemStatus)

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

			pipelineStats := server.eventPipeline.GetStats()
			writerStats := map[string]int64{}
			if server.eventWriter != nil {
				writerStats = server.eventWriter.Stats()
			}

			threatIntelStats := gin.H{"enabled": false}
			if server.threatIntel != nil {
				stats := server.threatIntel.Stats()
				threatIntelStats = gin.H{
					"enabled":  true,
					"lookups":  stats.Lookups,
					"findings": stats.Findings,
					"errors":   stats.Errors,
					"dropped":  stats.Dropped,
				}
			}

			alertServiceStats := gin.H{}
			if server.alertService != nil {
				stats := server.alertService.Stats()
				alertServiceStats = gin.H{
					"published":             stats.Published,
					"suppressed_duplicates": stats.Suppressed,
					"persist_failed":        stats.PersistFailed,
				}
			}
			ingestStats := gin.H{}
			if server.ingest != nil {
				stats := server.ingest.Stats()
				ingestStats = gin.H{
					"processed":        stats.Processed,
					"invalid_events":   stats.Invalid,
					"engine_errors":    stats.EngineErrors,
					"store_failed":     stats.StoreFailed,
					"invalid_sha256":   stats.InvalidSHA256,
					"invalid_ip":       stats.InvalidIP,
					"alerts_published": stats.AlertsPublished,
				}
			}

			c.JSON(http.StatusOK, gin.H{
				"agents_connected":  agentCount,
				"server_version":    version,
				"events_processed":  eventCount,
				"alerts_generated":  criticalAlerts + highAlerts + mediumAlerts + lowAlerts,
				"critical_alerts":   criticalAlerts,
				"high_alerts":       highAlerts,
				"medium_alerts":     mediumAlerts,
				"low_alerts":        lowAlerts,
				"detection_engines": server.detectionEngine.GetEngineStats(),
				"pipeline":          pipelineStats,
				"event_writer":      writerStats,
				"threat_intel":      threatIntelStats,
				"alerts":            alertServiceStats,
				"ingest":            ingestStats,
				"tls_enabled":       tlsEnabled,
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
		// The event goes through the same pipeline and detection engines as an
		// agent event: the server computes the score, and any field the client
		// sends that claims a score or a threat verdict is ignored.
		api.POST("/events", func(c *gin.Context) {
			var payload simulatedEvent
			if err := c.ShouldBindJSON(&payload); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}

			event, err := payload.toProto()
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}

			server.processEvent(c.Request.Context(), event)
			c.JSON(http.StatusAccepted, gin.H{
				"message":  "event accepted and evaluated",
				"event_id": event.EventId,
				"host_id":  event.HostId,
			})
		})

		api.GET("/alerts", func(c *gin.Context) {
			ctx := c.Request.Context()
			hostID := c.Query("host_id")
			limit := 200
			if lStr := c.Query("limit"); lStr != "" {
				if parsed, err := strconv.Atoi(lStr); err == nil && parsed > 0 && parsed <= 500 {
					limit = parsed
				}
			}

			alerts, err := chClient.GetRecentAlerts(ctx, hostID, limit)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}

			// Map storage AlertRecord to UI-compatible AlertResponse (camelCase, eventData).
			resp := make([]AlertResponse, len(alerts))
			for i, a := range alerts {
				resp[i] = toAlertResponse(a)
				if server != nil && server.alertEnrichment != nil {
					resp[i].Enrichment = server.alertEnrichment.Get(a.AlertID)
				}
			}

			c.JSON(http.StatusOK, gin.H{
				"alerts": resp,
				"count":  len(resp),
			})
		})

		api.GET("/alerts/export", func(c *gin.Context) {
			ctx := c.Request.Context()
			hostID := strings.TrimSpace(c.Query("host_id"))
			severityFilter := strings.ToLower(strings.TrimSpace(c.Query("severity")))
			statusFilter := strings.ToLower(strings.TrimSpace(c.Query("status")))
			format := strings.ToLower(strings.TrimSpace(c.Query("format")))
			if format == "" {
				format = "json"
			}

			limit := 10000
			if lStr := c.Query("limit"); lStr != "" {
				if parsed, err := strconv.Atoi(lStr); err == nil && parsed > 0 {
					if parsed > 50000 {
						parsed = 50000
					}
					limit = parsed
				}
			}

			alerts, err := chClient.GetRecentAlerts(ctx, hostID, limit)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}

			resp := make([]AlertResponse, 0, len(alerts))
			for _, a := range alerts {
				if severityFilter != "" && !strings.EqualFold(a.Severity, severityFilter) {
					continue
				}
				if statusFilter != "" && !strings.EqualFold(a.Status, statusFilter) {
					continue
				}
				r := toAlertResponse(a)
				if server != nil && server.alertEnrichment != nil {
					r.Enrichment = server.alertEnrichment.Get(a.AlertID)
				}
				resp = append(resp, r)
			}

			dateStamp := time.Now().UTC().Format("2006-01-02")
			switch format {
			case "csv":
				c.Header("Content-Type", "text/csv; charset=utf-8")
				c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="sentinel-alerts-%s.csv"`, dateStamp))
				w := csv.NewWriter(c.Writer)
				_ = w.Write([]string{
					"id", "timestamp", "severity", "status", "hostId", "ruleId", "ruleTitle",
					"source", "engine", "detectionType", "score", "verdictHint",
					"targetObject", "processName", "commandLine",
				})
				for _, a := range resp {
					verdict := ""
					if a.Enrichment != nil {
						verdict = a.Enrichment.VerdictHint
					}
					_ = w.Write([]string{
						a.ID,
						time.UnixMilli(a.Timestamp).UTC().Format(time.RFC3339),
						a.Severity,
						a.Status,
						a.HostID,
						a.RuleID,
						a.RuleTitle,
						a.Source,
						a.Engine,
						a.DetectionType,
						strconv.Itoa(a.Score),
						verdict,
						alertEventDataString(a.EventData, "target_object", "targetObject"),
						alertEventDataString(a.EventData, "process_name", "processName", "image", "name"),
						alertEventDataString(a.EventData, "command_line", "commandLine"),
					})
				}
				w.Flush()

			case "summary":
				c.Header("Content-Type", "application/json; charset=utf-8")
				c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="sentinel-alerts-summary-%s.json"`, dateStamp))
				c.JSON(http.StatusOK, buildAlertsExportSummary(resp))

			default:
				c.Header("Content-Type", "application/json; charset=utf-8")
				c.Header("Content-Disposition", fmt.Sprintf(`attachment; filename="sentinel-alerts-%s.json"`, dateStamp))
				c.JSON(http.StatusOK, gin.H{
					"exported_at": time.Now().UTC().Format(time.RFC3339),
					"count":       len(resp),
					"limit":       limit,
					"alerts":      resp,
				})
			}
		})

		registerIncidentRoutes(api, chClient, server)

		api.GET("/pipeline/stats", func(c *gin.Context) {
			config := server.eventPipeline.Config()
			c.JSON(http.StatusOK, gin.H{
				"pipeline": map[string]interface{}{
					"enabled":            true,
					"layers":             []string{"normalization", "deduplication", "baseline", "scoring", "correlation"},
					"dedup_window":       config.DedupWindow.String(),
					"alert_threshold":    config.AlertScore,
					"high_threshold":     config.HighScore,
					"correlation_window": "5m",
					"stats":              server.eventPipeline.GetStats(),
				},
				"detection": server.detectionEngine.GetEngineStats(),
			})
		})

		api.GET("/agents", func(c *gin.Context) {
			now := time.Now().Unix()
			checksums := deployServer.computeChecksums()
			server.agentsMu.RLock()
			agents := make([]gin.H, 0, len(server.agents))
			for _, agent := range server.agents {
				_, streamConnected := streamManager.GetStream(agent.HostID)
				effStatus := effectiveAgentStatus(agent, streamConnected, now)
				meta := agent.Metadata
				if meta == nil {
					meta = map[string]string{}
				}
				latestSHA := ""
				switch strings.ToLower(agent.OS) {
				case "windows":
					latestSHA = checksums.Binaries.Windows.SHA256
				case "linux":
					latestSHA = checksums.Binaries.Linux.SHA256
				}
				if strings.Trim(latestSHA, "0") == "" {
					latestSHA = ""
				}
				binSHA := meta["binary_sha256"]
				updateAvailable := (version != "" && version != "dev" && agent.Version != "" && agent.Version != version) ||
					(latestSHA != "" && binSHA != "" && !strings.EqualFold(latestSHA, binSHA))

				sigCount, _ := strconv.Atoi(meta["signatures_count"])
				quarCount, _ := strconv.Atoi(meta["quarantine_count"])
				detCount, _ := strconv.Atoi(meta["detections_count"])
				vpatchRules, _ := strconv.Atoi(meta["vpatch_active_rules"])
				vpatchBlocked, _ := strconv.ParseInt(meta["vpatch_blocked_count"], 10, 64)
				cpuPct, _ := strconv.ParseFloat(meta["cpu_percent"], 64)
				memPct, _ := strconv.ParseFloat(meta["mem_percent"], 64)
				memUsedMB, _ := strconv.ParseUint(meta["mem_used_mb"], 10, 64)
				memTotalMB, _ := strconv.ParseUint(meta["mem_total_mb"], 10, 64)
				diskPct, _ := strconv.ParseFloat(meta["disk_percent"], 64)
				diskUsedGB, _ := strconv.ParseFloat(meta["disk_used_gb"], 64)
				diskTotalGB, _ := strconv.ParseFloat(meta["disk_total_gb"], 64)
				diskIOPct, _ := strconv.ParseFloat(meta["disk_io_percent"], 64)
				diskReadMBps, _ := strconv.ParseFloat(meta["disk_read_mbps"], 64)
				diskWriteMBps, _ := strconv.ParseFloat(meta["disk_write_mbps"], 64)
				osUptimeSec, _ := strconv.ParseUint(meta["os_uptime_sec"], 10, 64)
				procCount, _ := strconv.Atoi(meta["proc_count"])
				cpuCores, _ := strconv.Atoi(meta["cpu_cores"])
				var hostGroups []fleet.HostGroup
				if fleetServer != nil && fleetServer.manager != nil {
					hostGroups = fleetServer.manager.GroupsForHost(agent.HostID)
				}

				agents = append(agents, gin.H{
					"host_id":               agent.HostID,
					"hostname":              agent.Hostname,
					"os":                    agent.OS,
					"arch":                  agent.Arch,
					"version":               agent.Version,
					"server_version":        version,
					"latest_sha256":         latestSHA,
					"binary_sha256":         binSHA,
					"update_available":      updateAvailable,
					"ip":                    agent.IP,
					"status":                effStatus,
					"last_heartbeat":        agent.LastHeartbeat,
					"registered_at":         agent.RegisteredAt,
					"metadata":              meta,
					"stream_connected":      streamConnected,
					"isolated":              meta["isolated"] == "true",
					"signatures_count":      sigCount,
					"signatures_sha256":     meta["signatures_sha256"],
					"signatures_updated_at": meta["signatures_updated_at"],
					"signatures_status":     meta["signatures_status"],
					"update_status":         meta["update_status"],
					"update_error":          meta["update_error"],
					"uptime":                meta["uptime"],
					"events_sent":           meta["events_sent"],
					"quarantine_count":      quarCount,
					"detections_count":      detCount,
					"vpatch_active_rules":   vpatchRules,
					"vpatch_blocked_count":  vpatchBlocked,
					"cpu_percent":           cpuPct,
					"mem_percent":           memPct,
					"mem_used_mb":           memUsedMB,
					"mem_total_mb":          memTotalMB,
					"disk_percent":          diskPct,
					"disk_used_gb":          diskUsedGB,
					"disk_total_gb":         diskTotalGB,
					"disk_io_percent":       diskIOPct,
					"disk_read_mbps":        diskReadMBps,
					"disk_write_mbps":       diskWriteMBps,
					"os_uptime_sec":         osUptimeSec,
					"proc_count":            procCount,
					"os_version":            meta["os_version"],
					"cpu_cores":             cpuCores,
					"groups":                hostGroups,
				})
			}
			server.agentsMu.RUnlock()

			sort.Slice(agents, func(i, j int) bool {
				hi, _ := agents[i]["hostname"].(string)
				hj, _ := agents[j]["hostname"].(string)
				li, lj := strings.ToLower(hi), strings.ToLower(hj)
				if li != lj {
					return li < lj
				}
				idi, _ := agents[i]["host_id"].(string)
				idj, _ := agents[j]["host_id"].(string)
				return idi < idj
			})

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
		api.DELETE("/data/clear", requireAdmin(), func(c *gin.Context) {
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
		api.DELETE("/data/clear/:host_id", requireAdmin(), func(c *gin.Context) {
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
		api.DELETE("/events/clear", requireAdmin(), func(c *gin.Context) {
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
		api.DELETE("/alerts/clear", requireAdmin(), func(c *gin.Context) {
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

		// Fleet management, software deployment, resources, services, updates, power
		if fleetServer != nil {
			fleetServer.SetupRoutes(api)
		}

		// Maintenance windows ("preavisos") and UEBA baselines
		if server != nil && server.maintenanceServer != nil {
			server.maintenanceServer.SetupRoutes(api)
		}
		if server != nil && server.uebaServer != nil {
			server.uebaServer.SetupRoutes(api)
		}

		// External NIDS/NDR/Cloud sensor ingestion (Suricata, Zeek, Falco, Tetragon)
		registerExternalIngestRoutes(api, server)

		// Wazuh bidirectional SIEM/XDR integration routes (admin/analyst)
		registerWazuhAdminRoutes(api, server, responseServer)

		// Web & Email protection endpoints (URL feeds, custom blocklist, email/attachment inspection)
		if server != nil && server.protectionServer != nil {
			server.protectionServer.SetupRoutes(api)
		}

		// External Virtual Patching & CVE Shield endpoints
		if server != nil && server.vpatchServer != nil {
			server.vpatchServer.SetupRoutes(api)
		}

		// Predictive Defense, Attack Path Graph, Deception, AI SOC & Enterprise APIs
		if server != nil && server.predictiveServer != nil {
			server.predictiveServer.SetupRoutes(api)
		}

		// Sentinel v2.0 Apex APIs (S-KQL SIEM, Storylines, SOAR, ITDR, Cloud/K8s XDR, Zero Trust, Rollouts, Audit Chain, Compliance, Benchmark)
		if server != nil && server.apexServer != nil {
			server.apexServer.SetupRoutes(api)
		}

		// Application Control (prevent unauthorized installs and portable executables)
		if server != nil && server.appControlServer != nil {
			server.appControlServer.SetupRoutes(api)
		}

		// Geo-IP Country Blocking & Real-time SSH Alerts
		registerGeoBlockAndSSHRoutes(api, server)

		// Admin panel threat intel API keys & enrichment settings (masked GET, hot-reload PUT)
		registerThreatIntelSettingsRoutes(api, server)

		// Admin panel endpoint override password (pause protection / restore quarantine)
		registerEndpointPasswordRoutes(api, server)

		// Server version & signature update checker + hot reload
		if server != nil && server.updateManager != nil {
			server.updateManager.SetupRoutes(api)
		}
	}

	// Wazuh dedicated-auth ingestion endpoint (separate token/HMAC/anti-replay)
	registerWazuhIngestRoute(router, server)

	// WebSocket alerts stream. Browsers cannot set headers on WebSocket
	// handshakes, so either ?api_key= or a valid session ?token= is accepted.
	upgrader := newUpgrader(allowedOrigins)
	router.GET("/api/v1/ws/alerts", func(c *gin.Context) {
		key := c.Query("api_key")
		token := c.Query("token")
		authorized := false
		if constantTimeKeyEqual(key, apiKey) {
			authorized = true
		} else if token != "" && server != nil && server.userManager != nil {
			if _, err := server.userManager.ValidateToken(c.Request.Context(), token); err == nil {
				authorized = true
			}
		}
		if !authorized {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "missing or invalid credentials"})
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
