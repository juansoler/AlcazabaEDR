package main

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/geoblock"
)

// registerGeoBlockAndSSHRoutes mounts per-host/fleet Geo-IP country blocking
// endpoints and the real-time SSH connection alert toggle.
func registerGeoBlockAndSSHRoutes(api *gin.RouterGroup, server *Server) {
	if server == nil {
		return
	}

	geo := api.Group("/geoblock")
	{
		geo.GET("/countries", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{"countries": geoblock.ListCountries()})
		})
		geo.GET("/policies", func(c *gin.Context) {
			if server.vpatchServer == nil || server.vpatchServer.geoBlock == nil {
				c.JSON(http.StatusOK, gin.H{"policies": []geoblock.Policy{}})
				return
			}
			c.JSON(http.StatusOK, gin.H{"policies": server.vpatchServer.geoBlock.ListPolicies()})
		})
		geo.POST("/policies", requireAdmin(), func(c *gin.Context) {
			if server.vpatchServer == nil || server.vpatchServer.geoBlock == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "geo-blocking manager not initialized"})
				return
			}
			var body geoblock.Policy
			if err := c.ShouldBindJSON(&body); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			pol, err := server.vpatchServer.geoBlock.CreateOrUpdate(c.Request.Context(), body)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			synced := 0
			if pol.HostID == "*" {
				synced = server.vpatchServer.SyncAllConnected()
			} else if err := server.vpatchServer.SyncHost(pol.HostID); err == nil {
				synced = 1
			}
			c.JSON(http.StatusCreated, gin.H{
				"policy":       pol,
				"hosts_synced": synced,
			})
		})
		geo.DELETE("/policies/:id", requireAdmin(), func(c *gin.Context) {
			if server.vpatchServer == nil || server.vpatchServer.geoBlock == nil {
				c.JSON(http.StatusServiceUnavailable, gin.H{"error": "geo-blocking manager not initialized"})
				return
			}
			hostID, ok := server.vpatchServer.geoBlock.Delete(c.Param("id"))
			if !ok {
				c.JSON(http.StatusNotFound, gin.H{"error": "policy not found"})
				return
			}
			synced := 0
			if hostID == "*" {
				synced = server.vpatchServer.SyncAllConnected()
			} else if err := server.vpatchServer.SyncHost(hostID); err == nil {
				synced = 1
			}
			c.JSON(http.StatusOK, gin.H{
				"status":       "deleted",
				"hosts_synced": synced,
			})
		})
	}

	api.GET("/settings/ssh-alerts", func(c *gin.Context) {
		enabled := true
		if server.detectionEngine != nil {
			enabled = server.detectionEngine.SSHAlertsEnabled()
		}
		c.JSON(http.StatusOK, gin.H{"enabled": enabled})
	})
	api.PUT("/settings/ssh-alerts", requireAdmin(), func(c *gin.Context) {
		var body struct {
			Enabled bool `json:"enabled"`
		}
		if err := c.ShouldBindJSON(&body); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		if server.detectionEngine != nil {
			server.detectionEngine.SetSSHAlertsEnabled(body.Enabled)
		}
		c.JSON(http.StatusOK, gin.H{"enabled": body.Enabled})
	})
}
