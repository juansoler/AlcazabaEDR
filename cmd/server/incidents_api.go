package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/storage"
)

// IncidentRecord aggregates correlated alerts belonging to the same process tree
// or correlation chain on an endpoint into a single actionable SOC incident.
type IncidentRecord struct {
	IncidentID         string          `json:"incident_id"`
	CorrelationID      string          `json:"correlation_id"`
	HostID             string          `json:"host_id"`
	Title              string          `json:"title"`
	Severity           string          `json:"severity"`
	Classification     string          `json:"classification"`
	Status             string          `json:"status"`
	MaxScore           int             `json:"max_score"`
	AlertCount         int             `json:"alert_count"`
	FirstSeen          int64           `json:"first_seen"`
	LastSeen           int64           `json:"last_seen"`
	RulesTriggered     []string        `json:"rules_triggered"`
	MitreTechniques    []string        `json:"mitre_techniques"`
	AffectedProcesses  []string        `json:"affected_processes,omitempty"`
	RecommendedActions []string        `json:"recommended_actions,omitempty"`
	Platforms          []string        `json:"platforms,omitempty"`
	CorrelationRule    string          `json:"correlation_rule,omitempty"`
	Explanation        string          `json:"explanation,omitempty"`
	SharedEntities     []string        `json:"shared_entities,omitempty"`
	Alerts             []AlertResponse `json:"alerts,omitempty"`
}

func registerIncidentRoutes(api *gin.RouterGroup, chClient *storage.ClickHouseClient, server *Server) {
	api.GET("/incidents", func(c *gin.Context) {
		ctx := c.Request.Context()
		hostFilter := strings.TrimSpace(c.Query("host_id"))
		sevFilter := strings.ToLower(strings.TrimSpace(c.Query("severity")))
		statusFilter := strings.ToLower(strings.TrimSpace(c.Query("status")))

		var records []storage.AlertRecord
		if chClient != nil {
			var err error
			records, err = chClient.GetRecentAlerts(ctx, hostFilter, 500)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
				return
			}
		}

		incidents := buildIncidentsFromAlerts(records, false)
		if server != nil && server.wazuhManager != nil {
			for _, xinc := range server.wazuhManager.Correlator.ListIncidents() {
				if hostFilter != "" && !strings.EqualFold(xinc.HostID, hostFilter) {
					continue
				}
				incidents = append(incidents, IncidentRecord{
					IncidentID:      xinc.IncidentID,
					CorrelationID:   xinc.CorrelationID,
					HostID:          xinc.HostID,
					Title:           xinc.Title,
					Severity:        xinc.Severity,
					Classification:  incidentClassification(xinc.Severity, 0),
					Status:          xinc.Status,
					AlertCount:      len(xinc.Timeline),
					FirstSeen:       xinc.FirstSeen.UnixMilli(),
					LastSeen:        xinc.LastSeen.UnixMilli(),
					RulesTriggered:  []string{xinc.CorrelationRule},
					MitreTechniques: xinc.MitreTechniques,
					Platforms:       xinc.Platforms,
					CorrelationRule: xinc.CorrelationRule,
					Explanation:     xinc.Explanation,
					SharedEntities:  xinc.SharedEntities,
				})
			}
			sort.Slice(incidents, func(i, j int) bool {
				ri, rj := severityRank(incidents[i].Severity), severityRank(incidents[j].Severity)
				if ri != rj {
					return ri > rj
				}
				return incidents[i].LastSeen > incidents[j].LastSeen
			})
		}
		filtered := make([]IncidentRecord, 0, len(incidents))
		for _, inc := range incidents {
			if sevFilter != "" && !strings.EqualFold(inc.Severity, sevFilter) {
				continue
			}
			if statusFilter != "" && !strings.EqualFold(inc.Status, statusFilter) {
				continue
			}
			filtered = append(filtered, inc)
		}

		c.JSON(http.StatusOK, gin.H{
			"incidents": filtered,
			"count":     len(filtered),
		})
	})

	api.GET("/incidents/:id", func(c *gin.Context) {
		targetID := strings.TrimSpace(c.Param("id"))
		if server != nil && server.wazuhManager != nil {
			if xinc, ok := server.wazuhManager.Correlator.GetIncident(targetID); ok {
				c.JSON(http.StatusOK, xinc)
				return
			}
		}
		records, err := chClient.GetRecentAlerts(c.Request.Context(), "", 500)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		for _, inc := range buildIncidentsFromAlerts(records, true) {
			if inc.IncidentID == targetID || inc.CorrelationID == targetID {
				c.JSON(http.StatusOK, inc)
				return
			}
		}
		c.JSON(http.StatusNotFound, gin.H{"error": "incident not found"})
	})

	api.GET("/incidents/:id/timeline", func(c *gin.Context) {
		targetID := strings.TrimSpace(c.Param("id"))
		if server != nil && server.wazuhManager != nil {
			if xinc, ok := server.wazuhManager.Correlator.GetIncident(targetID); ok {
				c.JSON(http.StatusOK, gin.H{
					"incident_id": xinc.IncidentID,
					"host_id":     xinc.HostID,
					"platforms":   xinc.Platforms,
					"count":       len(xinc.Timeline),
					"timeline":    xinc.Timeline,
				})
				return
			}
		}
		records, err := chClient.GetRecentAlerts(c.Request.Context(), "", 500)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		for _, inc := range buildIncidentsFromAlerts(records, true) {
			if inc.IncidentID == targetID || inc.CorrelationID == targetID {
				c.JSON(http.StatusOK, gin.H{
					"incident_id": inc.IncidentID,
					"host_id":     inc.HostID,
					"count":       len(inc.Alerts),
					"timeline":    inc.Alerts,
				})
				return
			}
		}
		c.JSON(http.StatusNotFound, gin.H{"error": "incident not found"})
	})
}

func buildIncidentsFromAlerts(records []storage.AlertRecord, includeAlerts bool) []IncidentRecord {
	if len(records) == 0 {
		return []IncidentRecord{}
	}

	type groupAcc struct {
		hostID        string
		corrID        string
		title         string
		maxSevRank    int
		severity      string
		maxScore      int
		firstSeenMS   int64
		lastSeenMS    int64
		statuses      map[string]int
		rules         map[string]bool
		techniques    map[string]bool
		processes     map[string]bool
		actions       map[string]bool
		alertTimeline []AlertResponse
	}

	groups := make(map[string]*groupAcc)
	var order []string

	for _, rec := range records {
		resp := toAlertResponse(rec)
		corrID := extractAlertCorrelationKey(rec)
		groupKey := rec.HostID + "|" + corrID

		acc, exists := groups[groupKey]
		if !exists {
			acc = &groupAcc{
				hostID:     rec.HostID,
				corrID:     corrID,
				title:      rec.Title,
				severity:   "low",
				statuses:   make(map[string]int),
				rules:      make(map[string]bool),
				techniques: make(map[string]bool),
				processes:  make(map[string]bool),
				actions:    make(map[string]bool),
			}
			groups[groupKey] = acc
			order = append(order, groupKey)
		}

		rank := severityRank(rec.Severity)
		if rank > acc.maxSevRank {
			acc.maxSevRank = rank
			acc.severity = strings.ToLower(rec.Severity)
			if rec.Title != "" {
				acc.title = rec.Title
			}
		}
		if int(rec.Score) > acc.maxScore {
			acc.maxScore = int(rec.Score)
		}
		if acc.firstSeenMS == 0 || (resp.Timestamp > 0 && resp.Timestamp < acc.firstSeenMS) {
			acc.firstSeenMS = resp.Timestamp
		}
		if resp.Timestamp > acc.lastSeenMS {
			acc.lastSeenMS = resp.Timestamp
		}

		st := strings.ToLower(strings.TrimSpace(rec.Status))
		if st == "" {
			st = "new"
		}
		acc.statuses[st]++
		if rec.RuleID != "" {
			acc.rules[rec.RuleID] = true
		}
		for _, tech := range resp.MitreTechniques {
			if tech != "" {
				acc.techniques[tech] = true
			}
		}
		if proc := extractAlertProcessLabel(rec.EventData); proc != "" {
			acc.processes[proc] = true
		}
		if acts, ok := resp.RecommendedActions.([]interface{}); ok {
			for _, a := range acts {
				if s, ok := a.(string); ok && s != "" {
					acc.actions[s] = true
				}
			}
		} else if actsStr, ok := resp.RecommendedActions.([]string); ok {
			for _, s := range actsStr {
				if s != "" {
					acc.actions[s] = true
				}
			}
		}
		acc.alertTimeline = append(acc.alertTimeline, resp)
	}

	out := make([]IncidentRecord, 0, len(order))
	for _, gk := range order {
		acc := groups[gk]
		sort.Slice(acc.alertTimeline, func(i, j int) bool {
			return acc.alertTimeline[i].Timestamp < acc.alertTimeline[j].Timestamp
		})

		sum := sha256.Sum256([]byte(gk))
		incID := "inc_" + hex.EncodeToString(sum[:])[:12]

		title := acc.title
		if len(acc.alertTimeline) > 1 {
			title = fmt.Sprintf("%s (+%d alertas correlacionadas)", acc.title, len(acc.alertTimeline)-1)
		}

		inc := IncidentRecord{
			IncidentID:         incID,
			CorrelationID:      acc.corrID,
			HostID:             acc.hostID,
			Title:              title,
			Severity:           acc.severity,
			Classification:     incidentClassification(acc.severity, acc.maxScore),
			Status:             aggregateIncidentStatus(acc.statuses, len(acc.alertTimeline)),
			MaxScore:           acc.maxScore,
			AlertCount:         len(acc.alertTimeline),
			FirstSeen:          acc.firstSeenMS,
			LastSeen:           acc.lastSeenMS,
			RulesTriggered:     sortedKeys(acc.rules),
			MitreTechniques:    sortedKeys(acc.techniques),
			AffectedProcesses:  sortedKeys(acc.processes),
			RecommendedActions: sortedKeys(acc.actions),
		}
		if includeAlerts {
			inc.Alerts = acc.alertTimeline
		}
		out = append(out, inc)
	}

	sort.Slice(out, func(i, j int) bool {
		ri, rj := severityRank(out[i].Severity), severityRank(out[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return out[i].LastSeen > out[j].LastSeen
	})
	return out
}

func extractAlertCorrelationKey(rec storage.AlertRecord) string {
	if rec.EventData != nil {
		if cid, ok := rec.EventData["correlation_id"].(string); ok && strings.TrimSpace(cid) != "" {
			return strings.TrimSpace(cid)
		}
	}
	if rec.MetadataJSON != "" {
		var meta map[string]interface{}
		if json.Unmarshal([]byte(rec.MetadataJSON), &meta) == nil {
			if cid, ok := meta["correlation_id"].(string); ok && strings.TrimSpace(cid) != "" {
				return strings.TrimSpace(cid)
			}
		}
	}
	// Fallback for alerts generated outside the process pipeline (e.g. async hash reputation):
	// bucket by host + 5-minute time window.
	bucket := rec.Timestamp.Truncate(5 * time.Minute).Unix()
	if bucket <= 0 {
		return rec.AlertID
	}
	return fmt.Sprintf("win_%d", bucket)
}

func extractAlertProcessLabel(data map[string]interface{}) string {
	if len(data) == 0 {
		return ""
	}
	name := ""
	if v, ok := data["process_name"]; ok && v != nil {
		name = strings.TrimSpace(fmt.Sprintf("%v", v))
	}
	if name == "" {
		if v, ok := data["name"]; ok && v != nil {
			name = strings.TrimSpace(fmt.Sprintf("%v", v))
		}
	}
	if name == "" {
		return ""
	}
	if pid, ok := data["pid"]; ok && pid != nil {
		pidStr := strings.TrimSpace(fmt.Sprintf("%v", pid))
		if pidStr != "" && pidStr != "0" {
			return fmt.Sprintf("%s (PID %s)", name, pidStr)
		}
	}
	return name
}

func severityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func incidentClassification(sev string, maxScore int) string {
	fake := detection.Alert{Severity: sev, Score: float64(maxScore)}
	detection.EnsureAlertJEV(&fake)
	if fake.JEV != nil && fake.JEV.Classification != "" {
		return fake.JEV.Classification
	}
	return "suspicious"
}

func aggregateIncidentStatus(counts map[string]int, total int) string {
	if counts["new"] > 0 {
		return "new"
	}
	if counts["mitigated"] > 0 {
		return "mitigated"
	}
	if counts["resolved"] == total {
		return "resolved"
	}
	if counts["dismissed"] == total {
		return "dismissed"
	}
	return "new"
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
