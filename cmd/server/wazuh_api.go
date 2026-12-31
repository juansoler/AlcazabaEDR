package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/external"
	"sentinel/pkg/server/wazuh"
)

const maxWazuhIngestBytes = 4 << 20 // 4 MiB

// registerWazuhIngestRoute mounts POST /api/v1/ingest/wazuh on the root router
// with its OWN dedicated token/HMAC/anti-replay/rate-limit middleware, completely
// separate from the admin API key and user sessions.
func registerWazuhIngestRoute(router *gin.Engine, server *Server) {
	router.POST("/api/v1/ingest/wazuh", func(c *gin.Context) {
		if server == nil || server.wazuhManager == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh integration is not initialized"})
			return
		}
		wm := server.wazuhManager
		if !wm.Limiter.Allow() {
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "wazuh ingest rate limit exceeded"})
			return
		}

		body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxWazuhIngestBytes+1))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "failed to read request body"})
			return
		}
		if len(body) > maxWazuhIngestBytes {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "payload exceeds 4 MiB limit"})
			return
		}

		token := strings.TrimSpace(c.GetHeader("X-Wazuh-Token"))
		if token == "" {
			authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
			if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
				token = strings.TrimSpace(authHeader[7:])
			}
		}
		sig := strings.TrimSpace(c.GetHeader("X-Wazuh-Signature"))
		ts := strings.TrimSpace(c.GetHeader("X-Wazuh-Timestamp"))
		nonce := strings.TrimSpace(c.GetHeader("X-Wazuh-Nonce"))

		cfg := wm.Config.Get()
		if code, authErr := wazuh.VerifyIngestRequest(cfg, wm.Replay, token, sig, ts, nonce, body); authErr != nil {
			c.JSON(code, gin.H{"error": authErr.Error()})
			return
		}

		defaultHost := strings.TrimSpace(c.Query("host_id"))
		res, err := external.ParseWazuhPayload(body, external.WazuhParseOptions{
			DefaultHost:       defaultHost,
			MinLevel:          cfg.IngestMinLevel,
			ExcludeGroups:     cfg.IngestExcludeGroups,
			AlcazabaRuleIDMin: cfg.AlcazabaRuleIDMin,
			AlcazabaRuleIDMax: cfg.AlcazabaRuleIDMax,
		})
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}

		endpoints := wm.Endpoints()
		accepted := 0
		dupCount := 0
		for i := range res.Alerts {
			alert := res.Alerts[i]
			ev := res.Evidence[i]

			if wm.CheckAndRememberAlertID(ev.WazuhAlertID) {
				dupCount++
				continue
			}

			mappedHost, matchMethod, registered := wm.Mapper.Resolve(ev.AgentID, ev.AgentName, ev.AgentIP, endpoints)
			alert.HostID = mappedHost
			if alert.EventData == nil {
				alert.EventData = make(map[string]interface{})
			}
			alert.EventData["wazuh_match_method"] = matchMethod
			alert.EventData["wazuh_host_registered"] = registered

			// Publish structured Wazuh alert without re-running Sigma/UEBA unnecessarily.
			if server.alertService != nil {
				server.publishAlert(c.Request.Context(), &alert)
			}
			if server.alertEnrichment != nil {
				if wCtx, ok := wm.Cache.Get(mappedHost); ok {
					server.alertEnrichment.Ensure(alert.ID, alert.EventID, alert.RuleID, ev.DstIP, ev.DstPort, int(alert.Score))
					server.alertEnrichment.AttachWazuhContext(alert.ID, wCtx)
				}
			}
			if cfg.CorrelationEnabled {
				wm.Correlator.Ingest(wazuh.Signal{
					ID:              alert.ID,
					Platform:        "wazuh",
					HostID:          mappedHost,
					WazuhAgentID:    ev.AgentID,
					Timestamp:       ev.Timestamp,
					RuleID:          alert.RuleID,
					Title:           alert.RuleTitle,
					Severity:        alert.Severity,
					Score:           alert.Score,
					Category:        ev.Category,
					DetectionMethod: "siem",
					ProcessName:     ev.ProcessName,
					PID:             ev.PID,
					CommandLine:     ev.CommandLine,
					FilePath:        ev.FilePath,
					SHA256:          ev.SHA256,
					SrcIP:           ev.SrcIP,
					DstIP:           ev.DstIP,
					Domain:          ev.Domain,
					User:            ev.User,
					CVE:             ev.CVE,
					MitreTechniques: ev.MitreTechniques,
					Summary:         ev.Description,
				})
			}
			accepted++
		}

		wm.RecordIngestBatch(res.Parsed, accepted, dupCount, res.LoopPrevented, res.Filtered)
		c.JSON(http.StatusAccepted, gin.H{
			"source":         "wazuh",
			"parsed":         res.Parsed,
			"accepted":       accepted,
			"deduplicated":   dupCount,
			"filtered":       res.Filtered,
			"loop_prevented": res.LoopPrevented,
			"skipped":        res.Skipped,
			"schemas_seen":   res.SchemasSeen,
		})
	})
}

// registerWazuhAdminRoutes mounts Wazuh management, observability, mapping,
// correlated incidents, and coordinated response endpoints under authenticated /api/v1.
func registerWazuhAdminRoutes(api *gin.RouterGroup, server *Server, responseServer *ResponseServer) {
	grp := api.Group("/wazuh")
	{
		grp.GET("/status", func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			c.JSON(http.StatusOK, server.wazuhManager.Status())
		})

		grp.GET("/config", func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			c.JSON(http.StatusOK, server.wazuhManager.Config.View())
		})

		grp.PUT("/config", requireAdmin(), func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			var upd wazuh.ConfigUpdate
			if err := c.ShouldBindJSON(&upd); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
				return
			}
			view, err := server.wazuhManager.UpdateConfig(c.Request.Context(), upd)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, view)
		})

		grp.POST("/test-connection", requireAdmin(), func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
			defer cancel()
			c.JSON(http.StatusOK, server.wazuhManager.TestConnectivity(ctx))
		})

		grp.POST("/validate-credentials", requireAdmin(), func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			ctx, cancel := context.WithTimeout(c.Request.Context(), 20*time.Second)
			defer cancel()
			report := server.wazuhManager.TestConnectivity(ctx)
			ok := (!report.Manager.Enabled || report.Manager.AuthOK) && (!report.Indexer.Enabled || report.Indexer.AuthOK)
			c.JSON(http.StatusOK, gin.H{
				"valid":      ok,
				"generation": report.Generation,
				"manager":    report.Manager,
				"indexer":    report.Indexer,
				"checked_at": report.CheckedAt,
			})
		})

		grp.POST("/sync", requireAdmin(), func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			ctx, cancel := context.WithTimeout(c.Request.Context(), 30*time.Second)
			defer cancel()
			agents, vulns, err := server.wazuhManager.SyncNow(ctx)
			resp := gin.H{
				"agents_synced": agents,
				"vulns_synced":  vulns,
				"status":        "ok",
			}
			if err != nil {
				resp["status"] = "partial"
				resp["error"] = err.Error()
			}
			c.JSON(http.StatusOK, resp)
		})

		grp.POST("/tokens/rotate", requireAdmin(), func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			var req struct {
				Kind string `json:"kind"` // "ingest_token" | "hmac"
			}
			_ = c.ShouldBindJSON(&req)
			kind := strings.TrimSpace(req.Kind)
			if kind == "" {
				kind = "ingest_token"
			}
			secret, cfg, err := server.wazuhManager.Config.RotateToken(c.Request.Context(), kind)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, gin.H{
				"kind":   kind,
				"secret": secret,
				"note":   "Guarda este valor ahora: no volverá a mostrarse en texto plano.",
				"config": cfg.View(server.wazuhManager.Config.StorageMode()),
			})
		})

		grp.POST("/tokens/revoke", requireAdmin(), func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			var req struct {
				Kind string `json:"kind"` // "ingest_token" | "hmac" | "all"
			}
			_ = c.ShouldBindJSON(&req)
			kind := strings.TrimSpace(req.Kind)
			if kind == "" {
				kind = "ingest_token"
			}
			cfg, err := server.wazuhManager.Config.RevokeToken(c.Request.Context(), kind)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, gin.H{
				"revoked": kind,
				"config":  cfg.View(server.wazuhManager.Config.StorageMode()),
			})
		})

		grp.GET("/agents", func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			agents := server.wazuhManager.Mapper.List()
			c.JSON(http.StatusOK, gin.H{
				"agents": agents,
				"count":  len(agents),
			})
		})

		grp.PUT("/mappings", requireAdmin(), func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			var req struct {
				WazuhAgentID   string `json:"wazuh_agent_id"`
				AlcazabaHostID string `json:"alcazaba_host_id"`
			}
			if err := c.ShouldBindJSON(&req); err != nil || strings.TrimSpace(req.WazuhAgentID) == "" || strings.TrimSpace(req.AlcazabaHostID) == "" {
				c.JSON(http.StatusBadRequest, gin.H{"error": "wazuh_agent_id and alcazaba_host_id are required"})
				return
			}
			if err := server.wazuhManager.Mapper.SetManualMapping(req.WazuhAgentID, req.AlcazabaHostID); err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, gin.H{"status": "mapped", "wazuh_agent_id": req.WazuhAgentID, "alcazaba_host_id": req.AlcazabaHostID})
		})

		grp.DELETE("/mappings/:agentId", requireAdmin(), func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			if err := server.wazuhManager.Mapper.DeleteManualMapping(c.Param("agentId")); err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
			c.JSON(http.StatusOK, gin.H{"status": "deleted", "wazuh_agent_id": c.Param("agentId")})
		})

		grp.GET("/incidents", func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			list := server.wazuhManager.Correlator.ListIncidents()
			c.JSON(http.StatusOK, gin.H{
				"incidents": list,
				"count":     len(list),
			})
		})

		grp.GET("/incidents/:id", func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			inc, ok := server.wazuhManager.Correlator.GetIncident(c.Param("id"))
			if !ok {
				c.JSON(http.StatusNotFound, gin.H{"error": "correlated incident not found"})
				return
			}
			c.JSON(http.StatusOK, inc)
		})

		grp.POST("/actions", func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			var req wazuh.CoordinatedActionRequest
			if err := c.ShouldBindJSON(&req); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "invalid action request"})
				return
			}
			req.RequestedBy = c.GetString("auth_username")
			if req.RequestedBy == "" {
				req.RequestedBy = "operator"
			}

			// Wire Alcazaba executor on demand if responseServer is available.
			if responseServer != nil {
				server.wazuhManager.Response.SetAlcazabaExecutor(func(ctx context.Context, ar wazuh.CoordinatedActionRequest) (string, string) {
					actionID := fmt.Sprintf("wcoord_%d", time.Now().UnixNano())
					params := actionDispatchParams{
						TargetID:   ar.TargetID,
						TargetType: ar.TargetType,
						AlertID:    ar.AlertID,
					}
					return responseServer.dispatchConfirmedAndWait(ctx, actionID, ar.HostID, ar.Action, params, ar.Reason, 10*time.Second)
				})
			}

			rec := server.wazuhManager.Response.Execute(c.Request.Context(), server.wazuhManager.Config.Get(), server.wazuhManager.Mapper, req)
			server.wazuhManager.Exporter.EnqueueActionAudit(rec)

			code := http.StatusOK
			if rec.Status == "rejected" {
				code = http.StatusBadRequest
			}
			c.JSON(code, rec)
		})

		grp.GET("/actions/audit", func(c *gin.Context) {
			if server == nil || server.wazuhManager == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "wazuh manager unavailable"})
				return
			}
			records := server.wazuhManager.Response.ListAudit()
			c.JSON(http.StatusOK, gin.H{
				"records": records,
				"count":   len(records),
			})
		})

		grp.GET("/artifacts", func(c *gin.Context) {
			dir := filepath.Join("deploy", "wazuh")
			names := []string{
				"custom-alcazaba.py",
				"custom-alcazaba",
				"alcazaba_decoders.xml",
				"alcazaba_rules.xml",
				"ossec.conf.snippet.xml",
				"install-wazuh-integration.sh",
			}
			artifacts := make([]gin.H, 0, len(names))
			for _, n := range names {
				if data, err := os.ReadFile(filepath.Join(dir, n)); err == nil {
					artifacts = append(artifacts, gin.H{
						"name":    n,
						"content": string(data),
						"size":    len(data),
					})
				}
			}
			c.JSON(http.StatusOK, gin.H{"artifacts": artifacts, "count": len(artifacts)})
		})
	}
}
