package main

import (
	"context"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/rules"
	"sentinel/pkg/server/vpatch"
	"sentinel/pkg/server/wazuh"
)

// SystemStatusProvider aggregates non-secret runtime status of databases,
// signature bundles, and configured free/paid Threat Intelligence & notification APIs.
type SystemStatusProvider struct {
	startedAt             time.Time
	tlsEnabled            bool
	deployServer          *DeployServer
	prevention            *PreventionController
	threatFox             *enrichment.ThreatFoxClient
	urlFeeds              *enrichment.URLFeedManager
	urlRep                *enrichment.URLReputationEngine
	emailQuarantineCount  func() int
	vpatchMgr             *vpatch.Manager
	kevClient             *vpatch.KEVClient
	wazuhManager          *wazuh.Manager
	endpointAuth          *EndpointAuthManager
	threatIntelCfg        *enrichment.ThreatIntelConfig
	smtpEnabled           bool
	smtpHost              string
	policyCount           int
	yaraSigned            bool
	abuseCHConfigured     bool
	virusTotalConfigured  bool
	circlEnabled          bool
	hashReputationEnabled bool

	yaraMu         sync.Mutex
	yaraCachedAt   time.Time
	yaraWinCount   int
	yaraWinSHA     string
	yaraLinuxCount int
	yaraLinuxSHA   string
}

type IntegrationInfo struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Tier        string `json:"tier"` // "free", "paid", "api_key", "service", "local"
	Enabled     bool   `json:"enabled"`
	Configured  bool   `json:"configured"`
	Description string `json:"description"`
	Items       int    `json:"items,omitempty"`
}

func (p *SystemStatusProvider) InvalidateYaraCache() {
	p.yaraMu.Lock()
	p.yaraCachedAt = time.Time{}
	p.yaraMu.Unlock()
}

func (p *SystemStatusProvider) yaraSummary() (winCount int, winSHA string, linuxCount int, linuxSHA string) {
	p.yaraMu.Lock()
	defer p.yaraMu.Unlock()
	if time.Since(p.yaraCachedAt) < 60*time.Second && p.yaraCachedAt != (time.Time{}) {
		return p.yaraWinCount, p.yaraWinSHA, p.yaraLinuxCount, p.yaraLinuxSHA
	}
	if _, sha, cnt, err := rules.BuildYaraBundle("rules", "windows"); err == nil {
		p.yaraWinCount = cnt
		p.yaraWinSHA = sha
	}
	if _, sha, cnt, err := rules.BuildYaraBundle("rules", "linux"); err == nil {
		p.yaraLinuxCount = cnt
		p.yaraLinuxSHA = sha
	}
	p.yaraCachedAt = time.Now()
	return p.yaraWinCount, p.yaraWinSHA, p.yaraLinuxCount, p.yaraLinuxSHA
}

func (s *Server) handleSystemStatus(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()

	chStatus := "connected"
	if s.chClient == nil {
		chStatus = "unavailable"
	} else if err := s.chClient.Ping(ctx); err != nil {
		chStatus = "unavailable"
	}

	pgStatus := "disabled"
	if s.pg != nil {
		if err := s.pg.Health(ctx); err != nil {
			pgStatus = "unavailable"
		} else {
			pgStatus = "connected"
		}
	}

	var sigmaTotal, sigmaBuiltin, sigmaLocal int
	if s.detectionEngine != nil {
		if stats := s.detectionEngine.GetEngineStats(); stats != nil {
			if sigmaMap, ok := stats["sigma"].(map[string]interface{}); ok {
				if v, ok := sigmaMap["total_rules"].(int); ok {
					sigmaTotal = v
				}
				if v, ok := sigmaMap["builtin_rules"].(int); ok {
					sigmaBuiltin = v
				}
				if v, ok := sigmaMap["local_rules"].(int); ok {
					sigmaLocal = v
				}
			}
		}
		if sigmaTotal == 0 {
			sigmaTotal = s.detectionEngine.SigmaRuleCount()
		}
	}

	knownGoodCount := 0
	if s.knownHashes != nil {
		knownGoodCount = s.knownHashes.Count()
	}

	p := s.sysStatus
	var winCnt, linuxCnt int
	var winSHA, linuxSHA string
	var uptimeSec int64
	var tlsOn, yaraSigned bool
	var threatFoxCount int
	var malURLCount, malDomainCount, blockedEmailsCount int
	var integrations []IntegrationInfo

	if p != nil {
		winCnt, winSHA, linuxCnt, linuxSHA = p.yaraSummary()
		uptimeSec = int64(time.Since(p.startedAt).Seconds())
		tlsOn = p.tlsEnabled
		yaraSigned = p.yaraSigned
		if p.threatFox != nil {
			threatFoxCount = len(p.threatFox.IOCs())
		}
		var urlStats enrichment.URLFeedStats
		if p.urlFeeds != nil {
			urlStats = p.urlFeeds.Stats()
			malURLCount = urlStats.TotalURLs
			malDomainCount = urlStats.TotalDomains
		}
		if p.emailQuarantineCount != nil {
			blockedEmailsCount = p.emailQuarantineCount()
		}
		var onlineCfg enrichment.URLOnlineConfig
		if p.urlRep != nil {
			onlineCfg = p.urlRep.OnlineConfig()
		}

		vtEnabled := p.hashReputationEnabled && p.virusTotalConfigured
		mbEnabled := p.hashReputationEnabled && p.abuseCHConfigured
		circlEnabled := p.hashReputationEnabled && p.circlEnabled
		tfEnabled := p.threatFox != nil
		abuseIPDB := p.threatIntelCfg != nil && p.threatIntelCfg.AbuseIPDBEnabled
		greyNoise := p.threatIntelCfg != nil && p.threatIntelCfg.GreyNoiseEnabled
		otx := p.threatIntelCfg != nil && p.threatIntelCfg.AlienVaultEnabled

		var vpStats vpatch.Stats
		if p.vpatchMgr != nil {
			vpStats = p.vpatchMgr.Stats()
		}
		var kevCount int
		if p.kevClient != nil {
			kevCount, _ = p.kevClient.Stats()
		}

		integrations = []IntegrationInfo{
			{
				ID:          "virtual_patching",
				Name:        "Escudo Virtual / CVE Shield",
				Category:    "virtual_patch",
				Tier:        "local",
				Enabled:     vpStats.ActiveRules > 0,
				Configured:  p.vpatchMgr != nil,
				Description: "Capa externa WAF L7, anti-DDoS, microsegmentación de puertos y guardia runtime para CVEs sin parchear",
				Items:       vpStats.ActiveRules,
			},
			{
				ID:          "cisa_kev",
				Name:        "CISA KEV (Exploits Activos)",
				Category:    "virtual_patch",
				Tier:        "free",
				Enabled:     kevCount > 0,
				Configured:  p.kevClient != nil,
				Description: "Catálogo oficial de vulnerabilidades CVE explotadas activamente para priorizar blindaje virtual",
				Items:       kevCount,
			},
			{
				ID:          "virustotal",
				Name:        "VirusTotal",
				Category:    "file_reputation",
				Tier:        "paid",
				Enabled:     vtEnabled,
				Configured:  p.virusTotalConfigured,
				Description: "Análisis de hashes SHA-256 contra 70+ motores antivirus (VIRUSTOTAL_API_KEY)",
			},
			{
				ID:          "malwarebazaar",
				Name:        "MalwareBazaar (abuse.ch)",
				Category:    "file_reputation",
				Tier:        "api_key",
				Enabled:     mbEnabled,
				Configured:  p.abuseCHConfigured,
				Description: "Base de datos de muestras de malware por SHA-256 (ABUSECH_AUTH_KEY)",
			},
			{
				ID:          "circl_hashlookup",
				Name:        "CIRCL Hashlookup",
				Category:    "file_reputation",
				Tier:        "free",
				Enabled:     circlEnabled,
				Configured:  p.circlEnabled,
				Description: "Verificación de software legítimo y hashes maliciosos conocidos",
			},
			{
				ID:          "threatfox",
				Name:        "ThreatFox IOC Feed",
				Category:    "ioc_feed",
				Tier:        "api_key",
				Enabled:     tfEnabled,
				Configured:  tfEnabled || p.abuseCHConfigured,
				Description: "Feed local de indicadores de compromiso (THREATFOX_ENABLED)",
				Items:       threatFoxCount,
			},
			{
				ID:          "abuseipdb",
				Name:        "AbuseIPDB",
				Category:    "ip_reputation",
				Tier:        "api_key",
				Enabled:     abuseIPDB,
				Configured:  abuseIPDB,
				Description: "Reputación de IPs maliciosas y reportes de abuso (ABUSEIPDB_API_KEY)",
			},
			{
				ID:          "greynoise",
				Name:        "GreyNoise",
				Category:    "ip_reputation",
				Tier:        "api_key",
				Enabled:     greyNoise,
				Configured:  greyNoise,
				Description: "Detección de escáneres masivos, nodos Tor y ruido (GREYNOISE_API_KEY)",
			},
			{
				ID:          "alienvault_otx",
				Name:        "AlienVault OTX",
				Category:    "ip_reputation",
				Tier:        "free",
				Enabled:     otx,
				Configured:  otx,
				Description: "Inteligencia abierta de pulsos e indicadores IP (ALIENVAULT_OTX_ENABLED)",
			},
			{
				ID:         "smtp",
				Name:       "Alertas por Correo (SMTP)",
				Category:   "notifications",
				Tier:       "service",
				Enabled:    p.smtpEnabled,
				Configured: p.smtpEnabled,
				Description: func() string {
					if p.smtpHost != "" {
						return "Notificación por email ante alertas críticas y altas (" + p.smtpHost + ")"
					}
					return "Notificación por email ante alertas críticas y altas (SMTP_HOST)"
				}(),
			},
			{
				ID:          "policy_engine",
				Name:        "Motor de Políticas",
				Category:    "response",
				Tier:        "local",
				Enabled:     p.policyCount > 0,
				Configured:  strings.TrimSpace(os.Getenv("SENTINEL_POLICY_FILE")) != "",
				Description: "Reglas declarativas de respuesta automática (SENTINEL_POLICY_FILE)",
				Items:       p.policyCount,
			},
			{
				ID:          "urlhaus",
				Name:        "URLhaus (abuse.ch)",
				Category:    "url_reputation",
				Tier:        "api_key",
				Enabled:     urlStats.Enabled && urlStats.Config.URLhausEnabled,
				Configured:  urlStats.Config.URLhausEnabled && (urlStats.Config.URLhausAuthKey != "" || urlStats.Config.URLhausURL != enrichment.DefaultURLhausFeedURL),
				Description: "Base de datos de URLs maliciosas y malware de abuse.ch (requiere ABUSECH_AUTH_KEY gratuito en auth.abuse.ch)",
				Items:       urlStats.SourceCounts["urlhaus"],
			},
			{
				ID:          "openphish",
				Name:        "OpenPhish",
				Category:    "url_reputation",
				Tier:        "free",
				Enabled:     urlStats.Enabled && urlStats.Config.OpenPhishEnabled,
				Configured:  urlStats.Config.OpenPhishEnabled,
				Description: "Feed público de URLs activas de phishing",
				Items:       urlStats.SourceCounts["openphish"],
			},
			{
				ID:          "phishtank",
				Name:        "PhishTank",
				Category:    "url_reputation",
				Tier:        "free",
				Enabled:     urlStats.Enabled && urlStats.Config.PhishTankEnabled,
				Configured:  urlStats.Config.PhishTankEnabled,
				Description: "Base de datos colaborativa de phishing verificado (PHISHTANK_ENABLED)",
				Items:       urlStats.SourceCounts["phishtank"],
			},
			{
				ID:          "phishunt",
				Name:        "Phishunt",
				Category:    "url_reputation",
				Tier:        "free",
				Enabled:     urlStats.Enabled && urlStats.Config.PhishuntEnabled,
				Configured:  urlStats.Config.PhishuntEnabled,
				Description: "Feed comunitario de dominios y URLs de phishing activas (PHISHUNT_ENABLED)",
				Items:       urlStats.SourceCounts["phishunt"],
			},
			{
				ID:          "phishstats",
				Name:        "PhishStats",
				Category:    "url_reputation",
				Tier:        "free",
				Enabled:     urlStats.Enabled && urlStats.Config.PhishStatsEnabled,
				Configured:  urlStats.Config.PhishStatsEnabled,
				Description: "API pública de phishing con puntuación de riesgo (PHISHSTATS_ENABLED, PHISHSTATS_API_KEY opcional)",
				Items:       urlStats.SourceCounts["phishstats"],
			},
			{
				ID:          "phishing_database",
				Name:        "Phishing.Database",
				Category:    "url_reputation",
				Tier:        "free",
				Enabled:     urlStats.Enabled && urlStats.Config.PhishingDBEnabled,
				Configured:  urlStats.Config.PhishingDBEnabled,
				Description: "Phishing.Database (phish.co.za): enlaces, dominios e IPs activas de phishing (PHISHING_DB_ENABLED)",
				Items:       urlStats.SourceCounts["phishing_database"],
			},
			{
				ID:          "google_safebrowsing",
				Name:        "Google Safe Browsing",
				Category:    "url_reputation",
				Tier:        "api_key",
				Enabled:     onlineCfg.GoogleSafeBrowsingAPIKey != "",
				Configured:  onlineCfg.GoogleSafeBrowsingAPIKey != "",
				Description: "Consultas online de phishing, malware e ingeniería social (uso no comercial, GOOGLE_SAFE_BROWSING_API_KEY)",
			},
			{
				ID:          "virustotal_url",
				Name:        "VirusTotal URL",
				Category:    "url_reputation",
				Tier:        "paid",
				Enabled:     onlineCfg.VirusTotalURLEnabled && onlineCfg.VirusTotalAPIKey != "",
				Configured:  onlineCfg.VirusTotalAPIKey != "",
				Description: "Reputación multi-motor de URLs públicas sin parámetros sensibles (VIRUSTOTAL_URL_ENABLED)",
			},
			{
				ID:          "urlscan",
				Name:        "urlscan.io (Pasivo)",
				Category:    "url_reputation",
				Tier:        "free",
				Enabled:     onlineCfg.URLScanEnabled,
				Configured:  onlineCfg.URLScanEnabled,
				Description: "Búsqueda pasiva de capturas, IP, ASN y veredicto de dominios (URLSCAN_ENABLED / URLSCAN_API_KEY)",
			},
			{
				ID:          "email_guard",
				Name:        "Email & Attachment Guard",
				Category:    "email_inspection",
				Tier:        "local",
				Enabled:     true,
				Configured:  true,
				Description: "Inspección de correos, cabeceras mágicas, entropía, hashes, macros, PDF y ZIP",
				Items:       blockedEmailsCount,
			},
			func() IntegrationInfo {
				var wEnabled, wConfigured bool
				var wItems int
				if p.wazuhManager != nil {
					ws := p.wazuhManager.Status()
					wEnabled = ws.Enabled
					wConfigured = ws.ManagerConfigured || ws.IndexerConfigured || ws.IngestTokenSet
					wItems = ws.CorrelatedIncidents
				}
				return IntegrationInfo{
					ID:          "wazuh_siem",
					Name:        "Wazuh SIEM / XDR (4.x & 5.x)",
					Category:    "siem_xdr",
					Tier:        "service",
					Enabled:     wEnabled,
					Configured:  wConfigured,
					Description: "Integración bidireccional con Wazuh Manager/Indexer, correlación cruzada y exportación JSONL",
					Items:       wItems,
				}
			}(),
		}
	}

	threatIntelStats := gin.H{"enabled": false}
	if s.threatIntel != nil {
		st := s.threatIntel.Stats()
		threatIntelStats = gin.H{
			"enabled":  true,
			"lookups":  st.Lookups,
			"findings": st.Findings,
			"errors":   st.Errors,
			"dropped":  st.Dropped,
		}
	}

	preventionMode := PreventionSmartQuarantine
	var preventionStats map[string]interface{}
	if p != nil && p.prevention != nil {
		preventionMode = p.prevention.Mode()
		preventionStats = p.prevention.Stats()
	}

	c.JSON(http.StatusOK, gin.H{
		"server_version":               version,
		"uptime_seconds":               uptimeSec,
		"tls_enabled":                  tlsOn,
		"prevention_mode":              preventionMode,
		"prevention_stats":             preventionStats,
		"endpoint_password_configured": p != nil && p.endpointAuth != nil && p.endpointAuth.IsConfigured(),
		"databases": gin.H{
			"clickhouse": chStatus,
			"postgres":   pgStatus,
		},
		"signatures": gin.H{
			"sigma_total":         sigmaTotal,
			"sigma_builtin":       sigmaBuiltin,
			"sigma_local":         sigmaLocal,
			"yara_windows_count":  winCnt,
			"yara_windows_sha256": winSHA,
			"yara_linux_count":    linuxCnt,
			"yara_linux_sha256":   linuxSHA,
			"yara_signed":         yaraSigned,
			"known_good_hashes":   knownGoodCount,
			"threatfox_iocs":      threatFoxCount,
			"malicious_urls":      malURLCount,
			"malicious_domains":   malDomainCount,
			"blocked_emails":      blockedEmailsCount,
		},
		"integrations":       integrations,
		"threat_intel_stats": threatIntelStats,
	})
}
