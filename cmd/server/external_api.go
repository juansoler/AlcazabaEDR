package main

import (
	"io"
	"net/http"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/external"
)

const maxExternalIngestBytes = 4 << 20 // 4 MiB

func registerExternalIngestRoutes(api *gin.RouterGroup, server *Server) {
	api.POST("/ingest/suricata", func(c *gin.Context) {
		handleExternalIngest(c, server, "suricata")
	})
	api.POST("/ingest/zeek", func(c *gin.Context) {
		handleExternalIngest(c, server, "zeek")
	})
	api.POST("/ingest/falco", func(c *gin.Context) {
		handleExternalIngest(c, server, "falco")
	})
	api.POST("/ingest/tetragon", func(c *gin.Context) {
		handleExternalIngest(c, server, "tetragon")
	})
}

func handleExternalIngest(c *gin.Context, server *Server, source string) {
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxExternalIngestBytes))
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	defaultHost := c.Query("host_id")

	var res external.ParseResult
	switch source {
	case "suricata":
		res, err = external.ParseSuricataEVE(body, defaultHost)
	case "zeek":
		res, err = external.ParseZeekJSON(body, c.Query("log_type"), defaultHost)
	case "falco":
		res, err = external.ParseFalcoJSON(body, defaultHost)
	case "tetragon":
		res, err = external.ParseTetragonJSON(body, defaultHost)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported external source"})
		return
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if res.Parsed == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "no valid records found in payload"})
		return
	}

	if server != nil {
		for _, ev := range res.Events {
			server.processEvent(c.Request.Context(), ev)
		}
		for i := range res.Alerts {
			alert := res.Alerts[i]
			server.publishAlert(c.Request.Context(), &alert)
		}
	}

	c.JSON(http.StatusAccepted, gin.H{
		"source":           source,
		"parsed":           res.Parsed,
		"skipped":          res.Skipped,
		"events_ingested":  len(res.Events),
		"alerts_published": len(res.Alerts),
	})
}
