package handlers

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/telemetry"
	"sentinel/pkg/server/telemetry/providers"
)

type TelemetryHandler struct {
	service *telemetry.Service
}

func NewTelemetryHandler(svc *telemetry.Service) *TelemetryHandler {
	return &TelemetryHandler{
		service: svc,
	}
}

func (h *TelemetryHandler) RegisterRoutes(r *gin.Engine) {
	api := r.Group("/api/v1")
	api.GET("/telemetry/events", h.GetEvents)
	api.GET("/telemetry/hosts", h.GetHosts)
	api.GET("/telemetry/hosts/:id", h.GetHostDetail)
	api.GET("/telemetry/timeline/:hostId", h.GetHostTimeline)
	api.POST("/telemetry/search", h.Search)
	api.GET("/elastic/status", h.GetElasticStatus)
}

func (h *TelemetryHandler) GetEvents(c *gin.Context) {
	query := providers.SearchQuery{
		Providers: parseProviders(c.Query("providers")),
		HostName:  c.Query("host"),
		Query:     c.Query("q"),
		Limit:     parseInt(c.Query("limit"), 100),
		Offset:    parseInt(c.Query("offset"), 0),
	}

	if from := c.Query("from"); from != "" {
		if t, err := time.Parse(time.RFC3339, from); err == nil {
			query.TimeRange.From = t
		}
	}
	if to := c.Query("to"); to != "" {
		if t, err := time.Parse(time.RFC3339, to); err == nil {
			query.TimeRange.To = t
		}
	}

	if types := c.QueryArray("type"); len(types) > 0 {
		eventTypes := make([]providers.EventType, 0, len(types))
		for _, t := range types {
			eventTypes = append(eventTypes, providers.EventType(t))
		}
		query.EventTypes = eventTypes
	}

	if !query.TimeRange.From.IsZero() && query.TimeRange.To.IsZero() {
		query.TimeRange.To = time.Now()
	}

	events, err := h.service.SearchEvents(c.Request.Context(), query)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"events": events,
		"count":  len(events),
	})
}

func (h *TelemetryHandler) GetHosts(c *gin.Context) {
	hosts, err := h.service.GetHosts(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"hosts": hosts,
		"count": len(hosts),
	})
}

func (h *TelemetryHandler) GetHostDetail(c *gin.Context) {
	hostID := c.Param("id")
	if hostID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "host id required"})
		return
	}

	now := time.Now()
	tr := providers.TimeRange{
		From: now.Add(-24 * time.Hour),
		To:   now,
	}

	events, err := h.service.GetHostTimeline(c.Request.Context(), hostID, tr)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	alerts, err := h.service.GetSecurityAlerts(c.Request.Context(), tr)
	if err != nil {
		alerts = []providers.SecurityAlert{}
	}

	var hostAlerts []providers.SecurityAlert
	for _, a := range alerts {
		if a.HostName == hostID {
			hostAlerts = append(hostAlerts, a)
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"host_id": hostID,
		"events":  events,
		"alerts":  hostAlerts,
		"time_range": map[string]string{
			"from": tr.From.Format(time.RFC3339),
			"to":   tr.To.Format(time.RFC3339),
		},
	})
}

func (h *TelemetryHandler) GetHostTimeline(c *gin.Context) {
	hostID := c.Param("hostId")
	if hostID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "host id required"})
		return
	}

	hours := parseInt(c.Query("hours"), 24)
	now := time.Now()
	tr := providers.TimeRange{
		From: now.Add(-time.Duration(hours) * time.Hour),
		To:   now,
	}

	events, err := h.service.GetHostTimeline(c.Request.Context(), hostID, tr)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	timeline := buildTimeline(events)

	c.JSON(http.StatusOK, gin.H{
		"host_id":  hostID,
		"timeline": timeline,
		"count":    len(timeline),
	})
}

func (h *TelemetryHandler) Search(c *gin.Context) {
	var body struct {
		Query    string   `json:"query"`
		HostName string   `json:"host_name"`
		Types    []string `json:"types"`
		From     string   `json:"from"`
		To       string   `json:"to"`
		Limit    int      `json:"limit"`
	}

	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	if body.Limit == 0 {
		body.Limit = 100
	}

	searchQuery := providers.SearchQuery{
		HostName: body.HostName,
		Query:    body.Query,
		Limit:    body.Limit,
	}

	if body.From != "" {
		if t, err := time.Parse(time.RFC3339, body.From); err == nil {
			searchQuery.TimeRange.From = t
		}
	}
	if body.To != "" {
		if t, err := time.Parse(time.RFC3339, body.To); err == nil {
			searchQuery.TimeRange.To = t
		}
	}

	if len(body.Types) > 0 {
		eventTypes := make([]providers.EventType, 0, len(body.Types))
		for _, t := range body.Types {
			eventTypes = append(eventTypes, providers.EventType(t))
		}
		searchQuery.EventTypes = eventTypes
	}

	events, err := h.service.SearchEvents(c.Request.Context(), searchQuery)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"events": events,
		"count":  len(events),
	})
}

func (h *TelemetryHandler) GetElasticStatus(c *gin.Context) {
	health := h.service.Health(c.Request.Context())

	status := "unavailable"
	details := ""

	for provider, state := range health {
		if provider == "elastic" && state == "healthy" {
			status = "available"
			details = state
			break
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"status":    status,
		"details":   details,
		"providers": health,
	})
}

func parseProviders(p string) []string {
	if p == "" || p == "all" {
		return nil
	}
	var result []string
	for _, s := range splitString(p, ",") {
		s = trimSpace(s)
		if s != "" {
			result = append(result, s)
		}
	}
	return result
}

func parseInt(s string, defaultVal int) int {
	if s == "" {
		return defaultVal
	}
	if v, err := strconv.Atoi(s); err == nil {
		return v
	}
	return defaultVal
}

func splitString(s, sep string) []string {
	var result []string
	current := ""
	for i := 0; i < len(s); i++ {
		if s[i:i+len(sep)] == sep && i+len(sep) <= len(s) {
			result = append(result, current)
			current = ""
			i += len(sep) - 1
		} else {
			current += string(s[i])
		}
	}
	if current != "" {
		result = append(result, current)
	}
	return result
}

func trimSpace(s string) string {
	start := 0
	end := len(s)
	for start < end && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n' || s[start] == '\r') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\t' || s[end-1] == '\n' || s[end-1] == '\r') {
		end--
	}
	return s[start:end]
}

type TimelineEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Type      string    `json:"type"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Details   string    `json:"details"`
}

func buildTimeline(events []providers.TelemetryEvent) []TimelineEntry {
	timeline := make([]TimelineEntry, 0, len(events))
	severityMap := map[providers.EventType]string{
		providers.EventTypeProcess:    "medium",
		providers.EventTypeNetwork:    "medium",
		providers.EventTypeAuth:       "high",
		providers.EventTypePowerShell: "high",
		providers.EventTypeDNS:        "low",
	}

	for _, e := range events {
		severity := severityMap[e.EventType]
		if severity == "" {
			severity = "low"
		}

		title := e.EventAction
		if title == "" {
			title = string(e.EventType)
		}

		details := e.ProcessName
		if e.ProcessCommandLine != "" {
			details = e.ProcessCommandLine
		}

		timeline = append(timeline, TimelineEntry{
			Timestamp: e.Timestamp,
			Type:      string(e.EventType),
			Title:     title,
			Severity:  severity,
			Details:   details,
		})
	}

	return timeline
}
