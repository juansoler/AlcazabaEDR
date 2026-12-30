package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/detection"
	"sentinel/pkg/server/enrichment"
)

const (
	defaultUpdateRepo     = "juansoler/AlcazabaEDR"
	defaultUpdateAPIBase  = "https://api.github.com"
	defaultUpdateInterval = 5 * time.Minute
	maxReleaseNotesLen    = 2000
)

// SystemUpdateStatus describes the current server version and signature update state.
type SystemUpdateStatus struct {
	CurrentVersion            string `json:"current_version"`
	LatestVersion             string `json:"latest_version"`
	UpdateAvailable           bool   `json:"update_available"`
	ReleaseURL                string `json:"release_url"`
	ReleaseNotes              string `json:"release_notes"`
	PublishedAt               string `json:"published_at"`
	SignaturesUpdateAvailable bool   `json:"signatures_update_available"`
	LatestRulesSHA            string `json:"latest_rules_sha"`
	LatestRulesMessage        string `json:"latest_rules_message"`
	LatestRulesDate           string `json:"latest_rules_date"`
	LatestRulesURL            string `json:"latest_rules_url"`
	AppliedRulesSHA           string `json:"applied_rules_sha"`
	LastCheckedAt             string `json:"last_checked_at"`
	LastSignaturesReloadAt    string `json:"last_signatures_reload_at"`
	ServerAutoUpdate          bool   `json:"server_auto_update_configured"`
	RulesAutoUpdate           bool   `json:"rules_auto_update_configured"`
	Updating                  bool   `json:"updating"`
	ReloadingSignatures       bool   `json:"reloading_signatures"`
	UpdateError               string `json:"update_error"`
	CheckError                string `json:"check_error"`
	ManualCommand             string `json:"manual_command"`
	Repo                      string `json:"repo"`
	Enabled                   bool   `json:"enabled"`
}

// UpdateManager periodically checks GitHub Releases for new server versions
// and the repository's rules/ path for new signature commits. It also handles
// triggering server updates (via optional webhook/script) and hot-reloading
// local Sigma/YARA/threat-intel signatures.
type UpdateManager struct {
	mu              sync.RWMutex
	httpClient      *http.Client
	repo            string
	apiBase         string
	enabled         bool
	interval        time.Duration
	serverWebhook   string
	serverScript    string
	rulesWebhook    string
	rulesScript     string
	currentVersion  string
	detectionEngine *detection.MasterEngine
	sysStatus       *SystemStatusProvider
	threatFox       *enrichment.ThreatFoxClient
	urlFeeds        *enrichment.URLFeedManager
	wsHub           *WebSocketHub
	onSyncAgents    func(ctx context.Context)

	status            SystemUpdateStatus
	notifiedRelease   string
	notifiedRulesSHA  string
	baselineRulesInit bool
}

// UpdateManagerConfig configures UpdateManager; empty fields fall back to env vars.
type UpdateManagerConfig struct {
	Repo            string
	APIBase         string
	CurrentVersion  string
	DetectionEngine *detection.MasterEngine
	SysStatus       *SystemStatusProvider
	ThreatFox       *enrichment.ThreatFoxClient
	URLFeeds        *enrichment.URLFeedManager
	WSHub           *WebSocketHub
	HTTPClient      *http.Client
	OnSyncAgents    func(ctx context.Context)
}

func NewUpdateManager(cfg UpdateManagerConfig) *UpdateManager {
	repo := strings.TrimSpace(cfg.Repo)
	if repo == "" {
		repo = strings.TrimSpace(os.Getenv("SENTINEL_UPDATE_REPO"))
	}
	if repo == "" {
		repo = defaultUpdateRepo
	}

	apiBase := strings.TrimRight(strings.TrimSpace(cfg.APIBase), "/")
	if apiBase == "" {
		apiBase = strings.TrimRight(strings.TrimSpace(os.Getenv("SENTINEL_UPDATE_API_URL")), "/")
	}
	if apiBase == "" {
		apiBase = defaultUpdateAPIBase
	}

	enabled := !strings.EqualFold(strings.TrimSpace(os.Getenv("SENTINEL_UPDATE_CHECK_ENABLED")), "false")

	interval := defaultUpdateInterval
	if raw := strings.TrimSpace(os.Getenv("SENTINEL_UPDATE_INTERVAL")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d >= time.Minute {
			interval = d
		}
	}

	currentVer := strings.TrimSpace(cfg.CurrentVersion)
	if currentVer == "" {
		currentVer = version
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	serverWebhook := strings.TrimSpace(os.Getenv("SENTINEL_SERVER_UPDATE_WEBHOOK"))
	serverScript := strings.TrimSpace(os.Getenv("SENTINEL_SERVER_UPDATE_SCRIPT"))
	rulesWebhook := strings.TrimSpace(os.Getenv("SENTINEL_SIGNATURES_UPDATE_WEBHOOK"))
	rulesScript := strings.TrimSpace(os.Getenv("SENTINEL_RULES_UPDATE_SCRIPT"))

	manualCmd := "if [ -d /opt/alcazaba-edr/.git ]; then cd /opt/alcazaba-edr; else cd ~/sentinel-edr; fi && git pull --ff-only && docker compose up -d --build"

	return &UpdateManager{
		httpClient:      client,
		repo:            repo,
		apiBase:         apiBase,
		enabled:         enabled,
		interval:        interval,
		serverWebhook:   serverWebhook,
		serverScript:    serverScript,
		rulesWebhook:    rulesWebhook,
		rulesScript:     rulesScript,
		currentVersion:  currentVer,
		detectionEngine: cfg.DetectionEngine,
		sysStatus:       cfg.SysStatus,
		threatFox:       cfg.ThreatFox,
		urlFeeds:        cfg.URLFeeds,
		wsHub:           cfg.WSHub,
		onSyncAgents:    cfg.OnSyncAgents,
		status: SystemUpdateStatus{
			CurrentVersion:   currentVer,
			ServerAutoUpdate: serverWebhook != "" || serverScript != "",
			RulesAutoUpdate:  rulesWebhook != "" || rulesScript != "",
			ManualCommand:    manualCmd,
			Repo:             repo,
			Enabled:          enabled,
		},
	}
}

// Start launches the background update checker loop.
func (m *UpdateManager) Start(ctx context.Context) {
	if !m.enabled {
		log.Println("update-checker: disabled via SENTINEL_UPDATE_CHECK_ENABLED=false")
		return
	}
	go func() {
		// Delay the first check slightly so startup completes quickly.
		initTimer := time.NewTimer(20 * time.Second)
		defer initTimer.Stop()

		ticker := time.NewTicker(m.interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-initTimer.C:
				m.Check(ctx)
			case <-ticker.C:
				m.Check(ctx)
			}
		}
	}()
}

// Status returns a snapshot copy of the current update status.
func (m *UpdateManager) Status() SystemUpdateStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status
}

// Check queries GitHub for the latest release and latest commit touching rules/.
func (m *UpdateManager) Check(ctx context.Context) SystemUpdateStatus {
	var errs []string
	now := time.Now().UTC().Format(time.RFC3339)

	rel, relErr := m.fetchLatestRelease(ctx)
	if relErr != nil {
		errs = append(errs, "release: "+relErr.Error())
	}

	rulesCommit, rulesErr := m.fetchLatestRulesCommit(ctx)
	if rulesErr != nil {
		errs = append(errs, "rules: "+rulesErr.Error())
	}

	m.mu.Lock()
	m.status.LastCheckedAt = now
	m.status.CheckError = strings.Join(errs, "; ")

	shouldBroadcast := false

	if relErr == nil && rel.TagName != "" {
		m.status.LatestVersion = rel.TagName
		m.status.ReleaseURL = rel.HTMLURL
		m.status.PublishedAt = rel.PublishedAt
		m.status.ReleaseNotes = truncateText(rel.Body, maxReleaseNotesLen)
		avail := isNewerVersion(rel.TagName, m.currentVersion)
		m.status.UpdateAvailable = avail
		if avail && m.notifiedRelease != rel.TagName {
			m.notifiedRelease = rel.TagName
			shouldBroadcast = true
		}
	}

	if rulesErr == nil && rulesCommit.SHA != "" {
		shortSHA := rulesCommit.SHA
		if len(shortSHA) > 12 {
			shortSHA = shortSHA[:12]
		}
		m.status.LatestRulesSHA = shortSHA
		m.status.LatestRulesMessage = firstLine(rulesCommit.Commit.Message)
		m.status.LatestRulesDate = rulesCommit.Commit.Committer.Date
		m.status.LatestRulesURL = rulesCommit.HTMLURL

		if !m.baselineRulesInit {
			// Record initial commit as baseline so freshly deployed servers do
			// not raise a spurious signature-update banner immediately.
			m.status.AppliedRulesSHA = shortSHA
			m.baselineRulesInit = true
			m.status.SignaturesUpdateAvailable = false
		} else if shortSHA != m.status.AppliedRulesSHA {
			m.status.SignaturesUpdateAvailable = true
			if m.notifiedRulesSHA != shortSHA {
				m.notifiedRulesSHA = shortSHA
				shouldBroadcast = true
			}
		} else {
			m.status.SignaturesUpdateAvailable = false
		}
	}

	snap := m.status
	m.mu.Unlock()

	if shouldBroadcast && m.wsHub != nil {
		m.wsHub.BroadcastEvent(map[string]interface{}{
			"kind": "update_available",
			"data": snap,
		})
	}
	return snap
}

type githubRelease struct {
	TagName     string `json:"tag_name"`
	HTMLURL     string `json:"html_url"`
	Body        string `json:"body"`
	PublishedAt string `json:"published_at"`
}

type githubCommit struct {
	SHA     string `json:"sha"`
	HTMLURL string `json:"html_url"`
	Commit  struct {
		Message   string `json:"message"`
		Committer struct {
			Date string `json:"date"`
		} `json:"committer"`
	} `json:"commit"`
}

func (m *UpdateManager) fetchLatestRelease(ctx context.Context) (githubRelease, error) {
	url := fmt.Sprintf("%s/repos/%s/releases/latest", m.apiBase, m.repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return githubRelease{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Sentinel-EDR-Server/"+m.currentVersion)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return githubRelease{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return githubRelease{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var rel githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return githubRelease{}, err
	}
	return rel, nil
}

func (m *UpdateManager) fetchLatestRulesCommit(ctx context.Context) (githubCommit, error) {
	url := fmt.Sprintf("%s/repos/%s/commits?path=rules&per_page=1", m.apiBase, m.repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return githubCommit{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Sentinel-EDR-Server/"+m.currentVersion)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return githubCommit{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return githubCommit{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var commits []githubCommit
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&commits); err != nil {
		return githubCommit{}, err
	}
	if len(commits) == 0 {
		return githubCommit{}, nil
	}
	return commits[0], nil
}

// SetupRoutes registers the system update & signature reload API routes.
func (m *UpdateManager) SetupRoutes(router *gin.RouterGroup) {
	router.GET("/system/updates", m.handleGetStatus)
	router.POST("/system/updates/check", m.handleCheckNow)
	router.POST("/system/update", requireAdmin(), m.handleTriggerServerUpdate)
	router.POST("/system/signatures/update", requireAdmin(), m.handleUpdateSignatures)
}

func (m *UpdateManager) handleGetStatus(c *gin.Context) {
	c.JSON(http.StatusOK, m.Status())
}

func (m *UpdateManager) handleCheckNow(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	snap := m.Check(ctx)
	c.JSON(http.StatusOK, snap)
}

func (m *UpdateManager) handleTriggerServerUpdate(c *gin.Context) {
	m.mu.Lock()
	if m.status.Updating {
		snap := m.status
		m.mu.Unlock()
		c.JSON(http.StatusConflict, gin.H{
			"status":  "updating",
			"message": "Ya hay una actualización del servidor en curso.",
			"data":    snap,
		})
		return
	}
	hasWebhook := m.serverWebhook != ""
	hasScript := m.serverScript != ""
	if !hasWebhook && !hasScript {
		snap := m.status
		m.mu.Unlock()
		c.JSON(http.StatusOK, gin.H{
			"status":         "manual",
			"message":        "No hay webhook ni script de auto-actualización configurado en el contenedor del servidor. Ejecuta el comando indicado en el host para actualizar; los agentes se auto-actualizarán automáticamente después.",
			"manual_command": snap.ManualCommand,
			"release_url":    snap.ReleaseURL,
			"data":           snap,
		})
		return
	}
	m.status.Updating = true
	m.status.UpdateError = ""
	snap := m.status
	m.mu.Unlock()

	if m.wsHub != nil {
		m.wsHub.BroadcastEvent(map[string]interface{}{
			"kind": "update_status",
			"data": snap,
		})
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()

		var err error
		if hasWebhook {
			err = callUpdateWebhook(ctx, m.httpClient, m.serverWebhook, map[string]string{
				"current_version": snap.CurrentVersion,
				"target_version":  snap.LatestVersion,
				"repo":            snap.Repo,
			})
		} else {
			err = runUpdateScript(ctx, m.serverScript, snap.LatestVersion)
		}

		m.mu.Lock()
		m.status.Updating = false
		if err != nil {
			m.status.UpdateError = err.Error()
			log.Printf("update-checker: server update failed: %v", err)
		} else {
			m.status.UpdateError = ""
			log.Printf("update-checker: server update triggered successfully toward %s", snap.LatestVersion)
		}
		after := m.status
		m.mu.Unlock()

		if m.wsHub != nil {
			m.wsHub.BroadcastEvent(map[string]interface{}{
				"kind": "update_status",
				"data": after,
			})
		}
	}()

	c.JSON(http.StatusAccepted, gin.H{
		"status":  "updating",
		"message": "Actualización del servidor iniciada. Los agentes conectados se auto-actualizarán una vez el servidor vuelva a estar en línea.",
		"data":    snap,
	})
}

func (m *UpdateManager) handleUpdateSignatures(c *gin.Context) {
	m.mu.Lock()
	if m.status.ReloadingSignatures {
		m.mu.Unlock()
		c.JSON(http.StatusConflict, gin.H{
			"status":  "reloading",
			"message": "Ya hay una recarga de firmas en curso.",
		})
		return
	}
	m.status.ReloadingSignatures = true
	m.status.UpdateError = ""
	rulesWebhook := m.rulesWebhook
	rulesScript := m.rulesScript
	latestRulesSHA := m.status.LatestRulesSHA
	m.mu.Unlock()

	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Minute)
	defer cancel()

	var pullErr error
	if rulesWebhook != "" {
		pullErr = callUpdateWebhook(ctx, m.httpClient, rulesWebhook, map[string]string{
			"action":          "update_rules",
			"current_version": m.currentVersion,
			"target_sha":      latestRulesSHA,
		})
	} else if rulesScript != "" {
		pullErr = runUpdateScript(ctx, rulesScript, latestRulesSHA)
	}

	var reloadErr error
	if m.detectionEngine != nil {
		reloadErr = m.detectionEngine.ReloadSigmaRules()
	}
	if m.sysStatus != nil {
		m.sysStatus.InvalidateYaraCache()
	}

	// Refresh dynamic feeds asynchronously so the HTTP response returns quickly.
	if m.threatFox != nil {
		go func() {
			rctx, rcancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer rcancel()
			if err := m.threatFox.Refresh(rctx); err != nil {
				log.Printf("update-checker: ThreatFox refresh failed: %v", err)
			}
		}()
	}
	if m.urlFeeds != nil {
		go func() {
			rctx, rcancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer rcancel()
			if err := m.urlFeeds.RefreshAll(rctx); err != nil {
				log.Printf("update-checker: URL feeds refresh failed: %v", err)
			}
		}()
	}
	if m.onSyncAgents != nil {
		go func() {
			sctx, scancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer scancel()
			m.onSyncAgents(sctx)
		}()
	}

	now := time.Now().UTC().Format(time.RFC3339)
	sigmaCount := 0
	if m.detectionEngine != nil {
		sigmaCount = m.detectionEngine.SigmaRuleCount()
	}

	var errs []string
	if pullErr != nil {
		errs = append(errs, "pull: "+pullErr.Error())
	}
	if reloadErr != nil {
		errs = append(errs, "sigma: "+reloadErr.Error())
	}

	m.mu.Lock()
	m.status.ReloadingSignatures = false
	m.status.LastSignaturesReloadAt = now
	if len(errs) > 0 {
		m.status.UpdateError = strings.Join(errs, "; ")
	} else {
		m.status.UpdateError = ""
		if latestRulesSHA != "" {
			m.status.AppliedRulesSHA = latestRulesSHA
			m.status.SignaturesUpdateAvailable = false
		}
	}
	snap := m.status
	m.mu.Unlock()

	if m.wsHub != nil {
		m.wsHub.BroadcastEvent(map[string]interface{}{
			"kind":        "signatures_updated",
			"sigma_rules": sigmaCount,
			"data":        snap,
		})
	}

	if len(errs) > 0 {
		c.JSON(http.StatusInternalServerError, gin.H{
			"status":      "error",
			"message":     "Error actualizando firmas: " + strings.Join(errs, "; "),
			"sigma_rules": sigmaCount,
			"data":        snap,
		})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"status":      "ok",
		"message":     fmt.Sprintf("Firmas recargadas (%d reglas Sigma). Feeds de ThreatFox/URLs y agentes sincronizándose en segundo plano.", sigmaCount),
		"sigma_rules": sigmaCount,
		"data":        snap,
	})
}

func callUpdateWebhook(ctx context.Context, client *http.Client, webhookURL string, payload map[string]string) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token := strings.TrimSpace(os.Getenv("SENTINEL_UPDATE_WEBHOOK_TOKEN")); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func runUpdateScript(ctx context.Context, scriptPath, target string) error {
	cmd := exec.CommandContext(ctx, scriptPath, target)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 240 {
			msg = msg[:240]
		}
		if msg != "" {
			return fmt.Errorf("%w: %s", err, msg)
		}
		return err
	}
	return nil
}

// isNewerVersion compares two version strings (with optional leading "v").
// Returns false when current is empty or "dev" so dev builds do not show
// spurious release banners.
func isNewerVersion(latest, current string) bool {
	latest = strings.TrimSpace(strings.TrimPrefix(latest, "v"))
	current = strings.TrimSpace(strings.TrimPrefix(current, "v"))
	if latest == "" || current == "" || strings.EqualFold(current, "dev") {
		return false
	}

	lParts, lOK := parseSemver(latest)
	cParts, cOK := parseSemver(current)
	if !lOK || !cOK {
		return latest != current
	}
	for i := 0; i < 3; i++ {
		if lParts[i] != cParts[i] {
			return lParts[i] > cParts[i]
		}
	}
	return false
}

func parseSemver(raw string) ([3]int, bool) {
	var out [3]int
	core := strings.SplitN(strings.SplitN(raw, "-", 2)[0], "+", 2)[0]
	parts := strings.Split(core, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func truncateText(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return s
}
