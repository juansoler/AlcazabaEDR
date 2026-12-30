package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/common"
	pb "sentinel/pkg/common"
	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/response"
)

// QuarantinedEmailRecord stores metadata and forensic results of blocked/quarantined emails.
type QuarantinedEmailRecord struct {
	ID            string                     `json:"id"`
	HostID        string                     `json:"host_id,omitempty"`
	From          string                     `json:"from"`
	ReplyTo       string                     `json:"reply_to,omitempty"`
	To            string                     `json:"to,omitempty"`
	Subject       string                     `json:"subject"`
	Verdict       string                     `json:"verdict"`
	Severity      string                     `json:"severity"`
	RiskScore     int                        `json:"risk_score"`
	SPFStatus     string                     `json:"spf_status,omitempty"`
	DKIMStatus    string                     `json:"dkim_status,omitempty"`
	DMARCStatus   string                     `json:"dmarc_status,omitempty"`
	Reasons       []string                   `json:"reasons,omitempty"`
	MaliciousURLs []common.URLMatchSummary   `json:"malicious_urls,omitempty"`
	Attachments   []common.AttachmentFinding `json:"attachments,omitempty"`
	AlertID       string                     `json:"alert_id,omitempty"`
	BlockedAt     int64                      `json:"blocked_at"`
}

// ProtectionServer exposes HTTP endpoints for URL/domain feeds, blocklists,
// URL evaluation, and deep email/attachment inspection & quarantine.
type ProtectionServer struct {
	urlFeeds       *enrichment.URLFeedManager
	urlRep         *enrichment.URLReputationEngine
	server         *Server
	responseServer *ResponseServer
	streamManager  *AgentStreamManager
	wsHub          *WebSocketHub
	dataDir        string
	smtpProxyAddr  string

	emailMu sync.Mutex
	emails  []QuarantinedEmailRecord
}

// NewProtectionServer constructs a ProtectionServer and loads persisted email quarantine records.
func NewProtectionServer(urlFeeds *enrichment.URLFeedManager, server *Server, responseServer *ResponseServer, streamManager *AgentStreamManager, wsHub *WebSocketHub, dataDir string) *ProtectionServer {
	ps := &ProtectionServer{
		urlFeeds:       urlFeeds,
		urlRep:         enrichment.NewURLReputationEngine(urlFeeds, enrichment.URLOnlineConfigFromEnv(), nil),
		server:         server,
		responseServer: responseServer,
		streamManager:  streamManager,
		wsHub:          wsHub,
		dataDir:        dataDir,
	}
	ps.loadEmailQuarantine()
	return ps
}

func (ps *ProtectionServer) emailQuarantineFile() string {
	if strings.TrimSpace(ps.dataDir) == "" {
		return ""
	}
	return filepath.Join(ps.dataDir, "email_quarantine.json")
}

func (ps *ProtectionServer) loadEmailQuarantine() {
	path := ps.emailQuarantineFile()
	if path == "" {
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var items []QuarantinedEmailRecord
	if json.Unmarshal(raw, &items) == nil {
		ps.emailMu.Lock()
		ps.emails = items
		ps.emailMu.Unlock()
	}
}

func (ps *ProtectionServer) saveEmailQuarantineLocked() {
	path := ps.emailQuarantineFile()
	if path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	if raw, err := json.MarshalIndent(ps.emails, "", "  "); err == nil {
		_ = os.WriteFile(path, raw, 0o644)
	}
}

func (ps *ProtectionServer) EmailQuarantineCount() int {
	if ps == nil {
		return 0
	}
	ps.emailMu.Lock()
	defer ps.emailMu.Unlock()
	return len(ps.emails)
}

func (ps *ProtectionServer) recordEmailQuarantine(rec QuarantinedEmailRecord) {
	ps.emailMu.Lock()
	defer ps.emailMu.Unlock()
	ps.emails = append([]QuarantinedEmailRecord{rec}, ps.emails...)
	if len(ps.emails) > 500 {
		ps.emails = ps.emails[:500]
	}
	ps.saveEmailQuarantineLocked()
}

// SetupRoutes registers the web & email protection endpoints on /api/v1.
func (ps *ProtectionServer) SetupRoutes(api *gin.RouterGroup) {
	api.GET("/protection/status", ps.HandleStatus)
	api.POST("/protection/feeds/refresh", ps.HandleRefreshFeeds)
	api.GET("/protection/url-blocklist", ps.HandleListBlocklist)
	api.POST("/protection/url-blocklist", ps.HandleAddBlocklist)
	api.DELETE("/protection/url-blocklist/:id", ps.HandleDeleteBlocklist)
	api.GET("/protection/active-blocks", ps.HandleListActiveBlocks)
	api.POST("/protection/unblock", ps.HandleUnblockTarget)
	api.GET("/protection/url-allowlist", ps.HandleListURLAllowlist)
	api.POST("/protection/url-allowlist", ps.HandleAddURLAllowlist)
	api.DELETE("/protection/url-allowlist/:id", ps.HandleDeleteURLAllowlist)
	api.POST("/evaluate/url", ps.HandleEvaluateURL)
	api.POST("/email/inspect", ps.HandleInspectEmail)
	api.GET("/email/quarantine", ps.HandleListEmailQuarantine)
	api.DELETE("/email/quarantine/:id", ps.HandleDeleteEmailQuarantine)
}

// SyncHost pushes the custom URL/domain blocklist and allowlist to a newly connected agent.
func (ps *ProtectionServer) SyncHost(hostID string) {
	if ps == nil || ps.streamManager == nil || hostID == "" {
		return
	}
	var domains, urls []string
	if ps.urlFeeds != nil {
		domains = ps.urlFeeds.CustomBlockedDomains()
		for _, entry := range ps.urlFeeds.ListCustomEntries() {
			if entry.URL != "" {
				urls = append(urls, entry.URL)
			}
		}
	}
	var allowedDomains, allowedURLs []string
	if ps.responseServer != nil && ps.responseServer.responseMgr != nil {
		now := time.Now()
		if entries, err := ps.responseServer.responseMgr.LoadAllowlist(); err == nil {
			for _, e := range entries {
				if !e.Enabled || e.HasScope() || e.Expired(now) {
					continue
				}
				switch e.EntryType {
				case "domain":
					if nd := common.NormalizeDomain(e.Value); nd != "" {
						allowedDomains = append(allowedDomains, nd)
					}
				case "url":
					if nu, _, ok := common.NormalizeURL(e.Value); ok {
						allowedURLs = append(allowedURLs, nu)
					}
				}
			}
		}
	}
	if len(domains) == 0 && len(urls) == 0 && len(allowedDomains) == 0 && len(allowedURLs) == 0 {
		return
	}
	raw, _ := json.Marshal(actionDispatchParams{
		TargetID:   hostID,
		TargetType: "host",
		URLBlocklistSync: &common.URLBlocklistSyncPayload{
			Domains:        domains,
			URLs:           urls,
			AllowedDomains: allowedDomains,
			AllowedURLs:    allowedURLs,
			UpdatedAt:      time.Now().Unix(),
			EnforceHosts:   true,
		},
	})
	_ = ps.streamManager.SendAction(hostID, &pb.Action{
		ActionId:   fmt.Sprintf("urlsync_%d", time.Now().UnixNano()),
		ActionType: "sync_url_blocklist",
		Parameters: raw,
	})
}

func (ps *ProtectionServer) HandleStatus(c *gin.Context) {
	var urlStats enrichment.URLFeedStats
	if ps.urlFeeds != nil {
		urlStats = ps.urlFeeds.Stats()
	}
	c.JSON(http.StatusOK, gin.H{
		"url_feeds":        urlStats,
		"blocked_emails":   ps.EmailQuarantineCount(),
		"smtp_proxy_addr":  ps.smtpProxyAddr,
		"smtp_proxy_ready": ps.smtpProxyAddr != "",
	})
}

func (ps *ProtectionServer) HandleRefreshFeeds(c *gin.Context) {
	if ps.urlFeeds == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "URL feed manager not initialized"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 45*time.Second)
	defer cancel()
	err := ps.urlFeeds.RefreshAll(ctx)
	stats := ps.urlFeeds.Stats()
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"status": "partial",
			"error":  err.Error(),
			"stats":  stats,
		})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"status": "ok",
		"stats":  stats,
	})
}

func (ps *ProtectionServer) HandleListBlocklist(c *gin.Context) {
	if ps.urlFeeds == nil {
		c.JSON(http.StatusOK, gin.H{"entries": []interface{}{}, "count": 0})
		return
	}
	entries := ps.urlFeeds.ListCustomEntries()
	c.JSON(http.StatusOK, gin.H{
		"entries": entries,
		"count":   len(entries),
	})
}

func (ps *ProtectionServer) HandleAddBlocklist(c *gin.Context) {
	if ps.urlFeeds == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "URL feed manager not initialized"})
		return
	}
	var req struct {
		Target       string `json:"target" binding:"required"`
		Category     string `json:"category"`
		Reason       string `json:"reason"`
		PushToAgents *bool  `json:"push_to_agents"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	entry, err := ps.urlFeeds.AddCustomEntry(req.Target, req.Category, req.Reason, c.ClientIP())
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	pushed := 0
	push := req.PushToAgents == nil || *req.PushToAgents
	if push && ps.streamManager != nil {
		target := entry.Domain
		if target == "" || common.IsSharedHostingDomain(target) {
			target = entry.URL
		}
		if target != "" {
			for _, hostID := range ps.streamManager.ConnectedHosts() {
				raw, _ := json.Marshal(actionDispatchParams{
					TargetID:   target,
					TargetType: "network",
				})
				if err := ps.streamManager.SendAction(hostID, &pb.Action{
					ActionId:   fmt.Sprintf("blkdom_%d", time.Now().UnixNano()),
					ActionType: "block_domain",
					Parameters: raw,
					Reason:     "Custom URL/domain blocklist",
				}); err == nil {
					pushed++
				}
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"entry":         entry,
		"pushed_agents": pushed,
	})
}

func (ps *ProtectionServer) HandleDeleteBlocklist(c *gin.Context) {
	if ps.urlFeeds == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "URL feed manager not initialized"})
		return
	}
	id := c.Param("id")
	removedEntry, ok, err := ps.urlFeeds.RemoveCustomEntry(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if !ok {
		c.JSON(http.StatusNotFound, gin.H{"error": "blocklist entry not found"})
		return
	}

	if ps.streamManager != nil {
		target := removedEntry.Domain
		if target == "" {
			target = removedEntry.URL
		}
		if target != "" {
			for _, hostID := range ps.streamManager.ConnectedHosts() {
				raw, _ := json.Marshal(actionDispatchParams{
					TargetID:   target,
					TargetType: "network",
				})
				_ = ps.streamManager.SendAction(hostID, &pb.Action{
					ActionId:   fmt.Sprintf("unblkdom_%d", time.Now().UnixNano()),
					ActionType: "unblock_domain",
					Parameters: raw,
					Reason:     "Removed from URL/domain blocklist",
				})
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{"removed": removedEntry})
}

// ActiveURLBlockEntry represents a domain or URL currently enforced on endpoints
// (either from the custom blocklist or an automatic prevention policy action).
type ActiveURLBlockEntry struct {
	Target     string    `json:"target"`
	TargetType string    `json:"target_type"` // "domain" | "url"
	HostID     string    `json:"host_id"`
	Source     string    `json:"source"` // "custom_blocklist" | "auto_policy"
	Reason     string    `json:"reason,omitempty"`
	BlockedAt  time.Time `json:"blocked_at"`
	CustomID   string    `json:"custom_id,omitempty"`
}

func normalizeBlockTarget(raw string) (target string, targetType string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}
	if nu, _, ok := common.NormalizeURL(trimmed); ok && (strings.Contains(trimmed, "://") || strings.Contains(trimmed, "/")) {
		return nu, "url"
	}
	if nd := common.NormalizeDomain(trimmed); nd != "" {
		return nd, "domain"
	}
	return "", ""
}

func (ps *ProtectionServer) HandleListActiveBlocks(c *gin.Context) {
	var out []ActiveURLBlockEntry
	seen := make(map[string]bool)

	if ps.urlFeeds != nil {
		for _, entry := range ps.urlFeeds.ListCustomEntries() {
			t := entry.URL
			tType := "url"
			if t == "" {
				t = entry.Domain
				tType = "domain"
			}
			if t == "" {
				continue
			}
			key := "all|" + tType + "|" + t
			seen[key] = true
			out = append(out, ActiveURLBlockEntry{
				Target:     t,
				TargetType: tType,
				HostID:     "all",
				Source:     "custom_blocklist",
				Reason:     entry.Reason,
				BlockedAt:  entry.AddedAt,
				CustomID:   entry.ID,
			})
		}
	}

	if ps.responseServer != nil && ps.responseServer.responseMgr != nil {
		actions, _ := ps.responseServer.responseMgr.LoadResponseActions()
		actionTime := func(t *time.Time) time.Time {
			if t == nil {
				return time.Time{}
			}
			return *t
		}
		sort.SliceStable(actions, func(i, j int) bool {
			return actionTime(actions[i].ExecutedAt).Before(actionTime(actions[j].ExecutedAt))
		})

		type blockKey struct {
			host   string
			target string
		}
		activeAuto := make(map[blockKey]ActiveURLBlockEntry)

		for _, act := range actions {
			actType := strings.ToLower(strings.TrimSpace(string(act.ActionType)))
			normTarget, tType := normalizeBlockTarget(act.TargetID)
			if normTarget == "" {
				continue
			}
			switch actType {
			case "block_domain", "block_url":
				st := strings.ToLower(strings.TrimSpace(act.Status))
				if st != "completed" && st != "dispatched" {
					continue
				}
				src := "auto_policy"
				if act.ExecutedBy != "auto_policy" && act.ExecutedBy != "" {
					src = act.ExecutedBy
				}
				reason := fmt.Sprintf("Bloqueo (%s)", src)
				if act.AlertID != "" && act.AlertID != "test" {
					reason = fmt.Sprintf("Auto-bloqueo por alerta %s", act.AlertID)
				}
				activeAuto[blockKey{host: act.HostID, target: normTarget}] = ActiveURLBlockEntry{
					Target:     normTarget,
					TargetType: tType,
					HostID:     act.HostID,
					Source:     src,
					Reason:     reason,
					BlockedAt:  actionTime(act.ExecutedAt),
				}
			case "unblock_domain", "unblock_url":
				if act.HostID == "" || act.HostID == "*" || act.HostID == "all" {
					for k := range activeAuto {
						if k.target == normTarget {
							delete(activeAuto, k)
						}
					}
				} else {
					delete(activeAuto, blockKey{host: act.HostID, target: normTarget})
				}
			}
		}

		for _, entry := range activeAuto {
			if allowed, _ := ps.responseServer.responseMgr.IsAllowed(entry.TargetType, entry.Target); allowed {
				continue
			}
			if seen["all|"+entry.TargetType+"|"+entry.Target] {
				continue
			}
			out = append(out, entry)
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		return out[i].BlockedAt.After(out[j].BlockedAt)
	})
	if out == nil {
		out = []ActiveURLBlockEntry{}
	}
	c.JSON(http.StatusOK, gin.H{
		"entries": out,
		"count":   len(out),
	})
}

func (ps *ProtectionServer) HandleUnblockTarget(c *gin.Context) {
	var req struct {
		Target         string `json:"target" binding:"required"`
		HostID         string `json:"host_id"`
		AddToAllowlist bool   `json:"add_to_allowlist"`
		Reason         string `json:"reason"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	normTarget, targetType := normalizeBlockTarget(req.Target)
	if normTarget == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid domain or URL target"})
		return
	}

	if ps.urlFeeds != nil {
		for _, entry := range ps.urlFeeds.ListCustomEntries() {
			if (entry.Domain != "" && strings.EqualFold(entry.Domain, normTarget)) ||
				(entry.URL != "" && strings.EqualFold(entry.URL, normTarget)) {
				_, _, _ = ps.urlFeeds.RemoveCustomEntry(entry.ID)
			}
		}
	}

	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "Desbloqueado desde consola de administrador"
	}

	if req.AddToAllowlist && ps.responseServer != nil && ps.responseServer.responseMgr != nil {
		_ = ps.responseServer.responseMgr.AddToAllowlist(response.AllowlistEntry{
			EntryType:   targetType,
			Value:       normTarget,
			Description: reason,
			AddedBy:     c.ClientIP(),
			Enabled:     true,
		})
	}

	pushed := ps.dispatchUnblockAndAllow(normTarget, targetType, strings.TrimSpace(req.HostID), req.AddToAllowlist, reason, c.ClientIP())

	c.JSON(http.StatusOK, gin.H{
		"unblocked":     normTarget,
		"target_type":   targetType,
		"pushed_agents": pushed,
		"allowlisted":   req.AddToAllowlist,
	})
}

func (ps *ProtectionServer) dispatchUnblockAndAllow(normTarget, targetType, hostID string, sendAllow bool, reason, actor string) int {
	unblockAction := "unblock_domain"
	if targetType == "url" {
		unblockAction = "unblock_url"
	}

	var hosts []string
	if hostID != "" && hostID != "all" && hostID != "*" {
		hosts = []string{hostID}
	} else if ps.streamManager != nil {
		hosts = ps.streamManager.ConnectedHosts()
	}

	pushed := 0
	for _, hID := range hosts {
		if sendAllow && ps.streamManager != nil {
			allowRaw, _ := json.Marshal(actionDispatchParams{
				TargetID:   normTarget,
				TargetType: targetType,
			})
			_ = ps.streamManager.SendAction(hID, &pb.Action{
				ActionId:   fmt.Sprintf("allow_%d", time.Now().UnixNano()),
				ActionType: "allow",
				Parameters: allowRaw,
				Reason:     reason,
			})
		}
		if ps.streamManager != nil {
			raw, _ := json.Marshal(actionDispatchParams{
				TargetID:   normTarget,
				TargetType: "network",
			})
			actID := fmt.Sprintf("unblk_%d", time.Now().UnixNano())
			if err := ps.streamManager.SendAction(hID, &pb.Action{
				ActionId:   actID,
				ActionType: unblockAction,
				Parameters: raw,
				Reason:     reason,
			}); err == nil {
				pushed++
				if ps.responseServer != nil && ps.responseServer.responseMgr != nil {
					now := time.Now()
					_ = ps.responseServer.responseMgr.SaveResponseAction(response.ResponseAction{
						ActionID:   actID,
						AlertID:    "console_unblock",
						HostID:     hID,
						ActionType: response.ResponseActionType(unblockAction),
						TargetID:   normTarget,
						TargetType: "network",
						Status:     "completed",
						ExecutedAt: &now,
						ExecutedBy: actor,
						Result:     "success",
					})
				}
			}
		}
	}

	// Ensure active-blocks state clears even when no agents are currently online
	// or when unblocking across all hosts.
	if ps.responseServer != nil && ps.responseServer.responseMgr != nil && (hostID == "" || hostID == "all" || hostID == "*" || pushed == 0) {
		recordHost := hostID
		if recordHost == "" || recordHost == "*" {
			recordHost = "all"
		}
		now := time.Now()
		_ = ps.responseServer.responseMgr.SaveResponseAction(response.ResponseAction{
			ActionID:   fmt.Sprintf("unblk_rec_%d", time.Now().UnixNano()),
			AlertID:    "console_unblock",
			HostID:     recordHost,
			ActionType: response.ResponseActionType(unblockAction),
			TargetID:   normTarget,
			TargetType: "network",
			Status:     "completed",
			ExecutedAt: &now,
			ExecutedBy: actor,
			Result:     "success",
		})
	}
	return pushed
}

func (ps *ProtectionServer) HandleListURLAllowlist(c *gin.Context) {
	if ps.responseServer == nil || ps.responseServer.responseMgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "response manager not initialized"})
		return
	}
	all, err := ps.responseServer.responseMgr.LoadAllowlist()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	var filtered []response.AllowlistEntry
	for _, e := range all {
		if e.EntryType == "domain" || e.EntryType == "url" {
			filtered = append(filtered, e)
		}
	}
	if filtered == nil {
		filtered = []response.AllowlistEntry{}
	}
	c.JSON(http.StatusOK, gin.H{
		"entries": filtered,
		"count":   len(filtered),
	})
}

func (ps *ProtectionServer) HandleAddURLAllowlist(c *gin.Context) {
	if ps.responseServer == nil || ps.responseServer.responseMgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "response manager not initialized"})
		return
	}
	var req struct {
		Target      string `json:"target" binding:"required"`
		Reason      string `json:"reason"`
		ProcessName string `json:"process_name"`
		ProcessPath string `json:"process_path"`
		SHA256      string `json:"sha256"`
		URLPrefix   string `json:"url_prefix"`
		AccessKey   string `json:"access_key"`
		HostID      string `json:"host_id"`
		ExpiresAt   int64  `json:"expires_at"` // unix; 0 = sin caducidad
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	normTarget, targetType := normalizeBlockTarget(req.Target)
	if normTarget == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid domain or URL target"})
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "Permitido en lista blanca desde consola Sentinel"
	}

	entry := response.AllowlistEntry{
		EntryType:   targetType,
		Value:       normTarget,
		Description: reason,
		AddedBy:     c.ClientIP(),
		Enabled:     true,
		ProcessName: strings.TrimSpace(req.ProcessName),
		ProcessPath: strings.TrimSpace(req.ProcessPath),
		SHA256:      strings.ToLower(strings.TrimSpace(req.SHA256)),
		URLPrefix:   strings.TrimSpace(req.URLPrefix),
		AccessKey:   strings.TrimSpace(req.AccessKey),
		HostID:      strings.TrimSpace(req.HostID),
	}
	if req.ExpiresAt > 0 {
		exp := time.Unix(req.ExpiresAt, 0)
		entry.ExpiresAt = &exp
	}
	if err := ps.responseServer.responseMgr.AddToAllowlist(entry); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	// Entrada acotada: suprime la alerta solo cuando proceso/dominio/URL/host
	// coinciden. No retira el bloqueo de red del dominio ni las entradas de
	// bloqueo personalizadas: eso sería global y anularía el ámbito.
	pushed := 0
	if !entry.HasScope() {
		if ps.urlFeeds != nil {
			for _, feedEntry := range ps.urlFeeds.ListCustomEntries() {
				if (feedEntry.Domain != "" && strings.EqualFold(feedEntry.Domain, normTarget)) ||
					(feedEntry.URL != "" && strings.EqualFold(feedEntry.URL, normTarget)) {
					_, _, _ = ps.urlFeeds.RemoveCustomEntry(feedEntry.ID)
				}
			}
		}
		pushed = ps.dispatchUnblockAndAllow(normTarget, targetType, "", true, reason, c.ClientIP())
	}

	c.JSON(http.StatusOK, gin.H{
		"target":        normTarget,
		"entry_type":    targetType,
		"scoped":        entry.HasScope(),
		"pushed_agents": pushed,
	})
}

func (ps *ProtectionServer) HandleDeleteURLAllowlist(c *gin.Context) {
	if ps.responseServer == nil || ps.responseServer.responseMgr == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "response manager not initialized"})
		return
	}
	id := c.Param("id")
	if err := ps.responseServer.responseMgr.RemoveFromAllowlist(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "allowlist entry not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"removed_id": id})
}

func (ps *ProtectionServer) HandleEvaluateURL(c *gin.Context) {
	var req struct {
		URL           string `json:"url" binding:"required"`
		HostID        string `json:"host_id"`
		ProcessName   string `json:"process_name"`
		IncludeOnline *bool  `json:"include_online"`
		Block         bool   `json:"block"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	includeOnline := true
	if req.IncludeOnline != nil {
		includeOnline = *req.IncludeOnline
	}

	repEngine := ps.urlRep
	if repEngine == nil && ps.urlFeeds != nil {
		repEngine = enrichment.NewURLReputationEngine(ps.urlFeeds, enrichment.URLOnlineConfig{}, nil)
	}

	var report enrichment.URLRiskReport
	if repEngine != nil {
		report = repEngine.Evaluate(c.Request.Context(), enrichment.URLRiskRequest{
			URL:           req.URL,
			ProcessName:   req.ProcessName,
			IncludeOnline: includeOnline,
		})
	}

	var cat string
	if len(report.MatchedFeeds) > 0 {
		cat = report.MatchedFeeds[0].Category
	}

	blockedOnHost := false
	var alertID string
	if report.Verdict == "block" && req.HostID != "" && ps.server != nil {
		sev := "high"
		if report.Score >= 80 {
			sev = "critical"
		}
		src := "url_reputation"
		if len(report.Sources) > 0 {
			src = report.Sources[0]
		}
		alert := detection.Alert{
			ID:              fmt.Sprintf("url_eval_%s_%d", req.HostID, time.Now().UnixNano()),
			RuleID:          "url_intel/" + src,
			RuleTitle:       fmt.Sprintf("Acceso a URL/Dominio malicioso (%s): %s", src, firstNonEmptyStr(report.URL, report.Domain)),
			Severity:        sev,
			Description:     strings.Join(report.Reasons, "; "),
			HostID:          req.HostID,
			Timestamp:       time.Now(),
			Category:        "network",
			Tags:            []string{"url_intel", src},
			Status:          "new",
			Score:           float64(report.Score),
			DetectionMethod: "url_reputation",
			DetectionType:   "malicious_url",
			Source:          src,
			IOCType:         "domain",
			IOCValue:        report.Domain,
			EventData: map[string]interface{}{
				"url":             report.URL,
				"domain":          report.Domain,
				"url_hash":        report.URLHash,
				"source":          src,
				"sources":         report.Sources,
				"category":        cat,
				"risk_level":      report.RiskLevel,
				"confidence":      report.Confidence,
				"score_breakdown": report.ScoreBreakdown,
				"reasons":         report.Reasons,
			},
		}
		if ps.server.alertService != nil {
			ps.server.publishAlert(c.Request.Context(), &alert)
		}
		alertID = alert.ID
		if req.Block && report.Domain != "" && !common.IsSharedHostingDomain(report.Domain) && ps.streamManager != nil {
			raw, _ := json.Marshal(actionDispatchParams{TargetID: report.Domain, TargetType: "network"})
			if err := ps.streamManager.SendAction(req.HostID, &pb.Action{
				ActionId:   fmt.Sprintf("blkurl_%d", time.Now().UnixNano()),
				ActionType: "block_domain",
				Parameters: raw,
				Reason:     "Malicious URL evaluation",
			}); err == nil {
				blockedOnHost = true
			}
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"url":                    report.URL,
		"domain":                 report.Domain,
		"url_hash":               report.URLHash,
		"verdict":                report.Verdict,
		"risk_level":             report.RiskLevel,
		"malicious":              report.Verdict == "block",
		"score":                  report.Score,
		"confidence":             report.Confidence,
		"sources":                report.Sources,
		"category":               cat,
		"reasons":                report.Reasons,
		"score_breakdown":        report.ScoreBreakdown,
		"typosquatting":          report.Typosquatting,
		"process_context":        report.ProcessContext,
		"online_results":         report.OnlineResults,
		"privacy_skipped_online": report.PrivacySkippedOnline,
		"privacy_reason":         report.PrivacyReason,
		"cached":                 report.Cached,
		"alert_id":               alertID,
		"blocked_on_host":        blockedOnHost,
	})
}

func (ps *ProtectionServer) HandleInspectEmail(c *gin.Context) {
	ct := strings.ToLower(c.GetHeader("Content-Type"))

	var rawEML []byte
	var hostID string
	var reqStruct struct {
		HostID      string `json:"host_id"`
		RawEML      string `json:"raw_eml"`
		From        string `json:"from"`
		ReplyTo     string `json:"reply_to"`
		To          string `json:"to"`
		Subject     string `json:"subject"`
		Body        string `json:"body"`
		Attachments []struct {
			Filename      string `json:"filename"`
			ContentType   string `json:"content_type"`
			ContentBase64 string `json:"content_base64"`
		} `json:"attachments"`
	}

	if strings.Contains(ct, "application/json") {
		if err := c.ShouldBindJSON(&reqStruct); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		hostID = strings.TrimSpace(reqStruct.HostID)
		if reqStruct.RawEML != "" {
			rawEML = []byte(reqStruct.RawEML)
		}
	} else {
		body, err := io.ReadAll(io.LimitReader(c.Request.Body, 25<<20))
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		rawEML = body
		hostID = strings.TrimSpace(c.Query("host_id"))
	}

	var res *common.EmailAnalysisResult
	if len(rawEML) > 0 {
		res = common.AnalyzeRawEmail(rawEML, "api-upload.eml")
	} else {
		res = &common.EmailAnalysisResult{
			From:      reqStruct.From,
			ReplyTo:   reqStruct.ReplyTo,
			To:        reqStruct.To,
			Subject:   reqStruct.Subject,
			Timestamp: time.Now().Unix(),
		}
		res.ExtractedURLs = common.ExtractURLsFromText(reqStruct.Body)
		for _, att := range reqStruct.Attachments {
			decoded, err := base64.StdEncoding.DecodeString(att.ContentBase64)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("invalid base64 for attachment %q: %v", att.Filename, err)})
				return
			}
			finding := common.InspectAttachment(att.Filename, att.ContentType, decoded)
			res.Attachments = append(res.Attachments, finding)
			if finding.RiskScore > res.RiskScore {
				res.RiskScore = finding.RiskScore
			}
			res.Reasons = append(res.Reasons, finding.Reasons...)
		}
		common.RecomputeEmailVerdict(res)
	}

	var hashMatcher detection.FileIOCMatcher
	if ps.server != nil && ps.server.sysStatus != nil && ps.server.sysStatus.threatFox != nil {
		hashMatcher = ps.server.sysStatus.threatFox
	}
	detection.EnrichEmailResult(res, ps.urlFeeds, hashMatcher)

	blocked := res.Verdict == "block"
	var alertID string
	if res.RiskScore >= 40 {
		if blocked {
			res.ActionTaken = "blocked_quarantined"
		}
		targetHost := hostID
		if targetHost == "" {
			targetHost = "mail-gateway"
		}
		alert := detection.BuildEmailAlert(targetHost, fmt.Sprintf("mail_%d", time.Now().UnixNano()), res)
		alertID = alert.ID
		if ps.server != nil && ps.server.alertService != nil {
			ps.server.publishAlert(c.Request.Context(), alert)
		}
		if blocked {
			ps.recordEmailQuarantine(QuarantinedEmailRecord{
				ID:            fmt.Sprintf("eq_%d", time.Now().UnixNano()),
				HostID:        targetHost,
				From:          res.From,
				ReplyTo:       res.ReplyTo,
				To:            res.To,
				Subject:       res.Subject,
				Verdict:       res.Verdict,
				Severity:      res.Severity,
				RiskScore:     res.RiskScore,
				SPFStatus:     res.SPFStatus,
				DKIMStatus:    res.DKIMStatus,
				DMARCStatus:   res.DMARCStatus,
				Reasons:       res.Reasons,
				MaliciousURLs: res.MaliciousURLs,
				Attachments:   res.Attachments,
				AlertID:       alertID,
				BlockedAt:     time.Now().Unix(),
			})
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"verdict":  res.Verdict,
		"blocked":  blocked,
		"alert_id": alertID,
		"analysis": res,
	})
}

func (ps *ProtectionServer) HandleListEmailQuarantine(c *gin.Context) {
	ps.emailMu.Lock()
	items := make([]QuarantinedEmailRecord, len(ps.emails))
	copy(items, ps.emails)
	ps.emailMu.Unlock()
	c.JSON(http.StatusOK, gin.H{
		"emails": items,
		"count":  len(items),
	})
}

func (ps *ProtectionServer) HandleDeleteEmailQuarantine(c *gin.Context) {
	id := c.Param("id")
	ps.emailMu.Lock()
	defer ps.emailMu.Unlock()
	for i, item := range ps.emails {
		if item.ID == id {
			ps.emails = append(ps.emails[:i], ps.emails[i+1:]...)
			ps.saveEmailQuarantineLocked()
			c.JSON(http.StatusOK, gin.H{"deleted": id})
			return
		}
	}
	c.JSON(http.StatusNotFound, gin.H{"error": "quarantined email not found"})
}

// InspectSMTPMessage inspects an incoming SMTP message for the optional SMTP proxy.
func (ps *ProtectionServer) InspectSMTPMessage(ctx context.Context, from string, to []string, raw []byte) (bool, string) {
	res := common.AnalyzeRawEmail(raw, "smtp-proxy.eml")
	if res.From == "" {
		res.From = from
	}
	var hashMatcher detection.FileIOCMatcher
	if ps.server != nil && ps.server.sysStatus != nil && ps.server.sysStatus.threatFox != nil {
		hashMatcher = ps.server.sysStatus.threatFox
	}
	detection.EnrichEmailResult(res, ps.urlFeeds, hashMatcher)
	if res.Verdict != "block" {
		return false, ""
	}
	res.ActionTaken = "smtp_rejected"
	alert := detection.BuildEmailAlert("smtp-proxy", fmt.Sprintf("smtp_%d", time.Now().UnixNano()), res)
	if ps.server != nil && ps.server.alertService != nil {
		ps.server.publishAlert(ctx, alert)
	}
	ps.recordEmailQuarantine(QuarantinedEmailRecord{
		ID:            fmt.Sprintf("eq_%d", time.Now().UnixNano()),
		HostID:        "smtp-proxy",
		From:          res.From,
		ReplyTo:       res.ReplyTo,
		To:            strings.Join(to, ", "),
		Subject:       res.Subject,
		Verdict:       res.Verdict,
		Severity:      res.Severity,
		RiskScore:     res.RiskScore,
		SPFStatus:     res.SPFStatus,
		DKIMStatus:    res.DKIMStatus,
		DMARCStatus:   res.DMARCStatus,
		Reasons:       res.Reasons,
		MaliciousURLs: res.MaliciousURLs,
		Attachments:   res.Attachments,
		AlertID:       alert.ID,
		BlockedAt:     time.Now().Unix(),
	})
	reason := "Malicious email detected"
	if len(res.Reasons) > 0 {
		reason = res.Reasons[0]
	}
	log.Printf("SMTP PROXY BLOCKED email from=%q subject=%q reason=%q", res.From, res.Subject, reason)
	return true, reason
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
