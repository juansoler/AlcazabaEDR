package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"

	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/storage/postgres"
)

const threatIntelSettingKey = "threat_intel_config"

// ThreatIntelSettings holds API keys and enrichment toggles managed from the
// Admin Panel (with environment variable fallbacks).
type ThreatIntelSettings struct {
	AbuseIPDBAPIKey     string `json:"abuseipdb_api_key,omitempty"`
	AbuseIPDBEnabled    bool   `json:"abuseipdb_enabled"`
	GreyNoiseAPIKey     string `json:"greynoise_api_key,omitempty"`
	GreyNoiseEnabled    bool   `json:"greynoise_enabled"`
	AlienVaultEnabled   bool   `json:"alienvault_enabled"`
	AlienVaultAPIKey    string `json:"alienvault_api_key,omitempty"`
	VirusTotalAPIKey    string `json:"virustotal_api_key,omitempty"`
	AbuseCHAuthKey      string `json:"abusech_auth_key,omitempty"`
	RDAPEnabled         bool   `json:"rdap_enabled"`
	RDNSEnabled         bool   `json:"rdns_enabled"`
	AutoInspectEnabled  bool   `json:"auto_inspect_enabled"`
	PersistedInPostgres bool   `json:"-"`
}

// ThreatIntelSettingsResponse is the safe API view returned to the UI.
// Secret API keys are NEVER returned raw; only masked previews and flags.
type ThreatIntelSettingsResponse struct {
	AbuseIPDBEnabled   bool     `json:"abuseipdb_enabled"`
	AbuseIPDBKeySet    bool     `json:"abuseipdb_key_set"`
	AbuseIPDBKeyMask   string   `json:"abuseipdb_key_mask,omitempty"`
	GreyNoiseEnabled   bool     `json:"greynoise_enabled"`
	GreyNoiseKeySet    bool     `json:"greynoise_key_set"`
	GreyNoiseKeyMask   string   `json:"greynoise_key_mask,omitempty"`
	AlienVaultEnabled  bool     `json:"alienvault_enabled"`
	AlienVaultKeySet   bool     `json:"alienvault_key_set"`
	AlienVaultKeyMask  string   `json:"alienvault_key_mask,omitempty"`
	VirusTotalKeySet   bool     `json:"virustotal_key_set"`
	VirusTotalKeyMask  string   `json:"virustotal_key_mask,omitempty"`
	AbuseCHKeySet      bool     `json:"abusech_key_set"`
	AbuseCHKeyMask     string   `json:"abusech_key_mask,omitempty"`
	RDAPEnabled        bool     `json:"rdap_enabled"`
	RDNSEnabled        bool     `json:"rdns_enabled"`
	AutoInspectEnabled bool     `json:"auto_inspect_enabled"`
	StorageMode        string   `json:"storage_mode"` // "postgres" | "memory"
	EnabledSources     []string `json:"enabled_sources"`
}

// ThreatIntelSettingsUpdate is the payload accepted by PUT /api/v1/settings/threat-intel.
// A nil/empty key preserves the existing key unless the matching clear_* flag is true.
type ThreatIntelSettingsUpdate struct {
	AbuseIPDBAPIKey    *string `json:"abuseipdb_api_key"`
	AbuseIPDBClear     bool    `json:"abuseipdb_clear"`
	AbuseIPDBEnabled   *bool   `json:"abuseipdb_enabled"`
	GreyNoiseAPIKey    *string `json:"greynoise_api_key"`
	GreyNoiseClear     bool    `json:"greynoise_clear"`
	GreyNoiseEnabled   *bool   `json:"greynoise_enabled"`
	AlienVaultEnabled  *bool   `json:"alienvault_enabled"`
	AlienVaultAPIKey   *string `json:"alienvault_api_key"`
	AlienVaultClear    bool    `json:"alienvault_clear"`
	VirusTotalAPIKey   *string `json:"virustotal_api_key"`
	VirusTotalClear    bool    `json:"virustotal_clear"`
	AbuseCHAuthKey     *string `json:"abusech_auth_key"`
	AbuseCHClear       bool    `json:"abusech_clear"`
	RDAPEnabled        *bool   `json:"rdap_enabled"`
	RDNSEnabled        *bool   `json:"rdns_enabled"`
	AutoInspectEnabled *bool   `json:"auto_inspect_enabled"`
}

// ThreatIntelSettingsManager manages loading, masking, persisting, and hot-reloading
// threat intelligence API keys and enrichment toggles.
type ThreatIntelSettingsManager struct {
	mu       sync.RWMutex
	settings ThreatIntelSettings
	pg       *postgres.Client
	onReload func(cfg *enrichment.ThreatIntelConfig)
}

func NewThreatIntelSettingsManager(ctx context.Context, pg *postgres.Client, onReload func(cfg *enrichment.ThreatIntelConfig)) *ThreatIntelSettingsManager {
	// Start from environment variable defaults.
	s := ThreatIntelSettings{
		AbuseIPDBAPIKey:    strings.TrimSpace(os.Getenv("ABUSEIPDB_API_KEY")),
		AbuseIPDBEnabled:   strings.TrimSpace(os.Getenv("ABUSEIPDB_API_KEY")) != "",
		GreyNoiseAPIKey:    strings.TrimSpace(os.Getenv("GREYNOISE_API_KEY")),
		GreyNoiseEnabled:   strings.TrimSpace(os.Getenv("GREYNOISE_API_KEY")) != "",
		AlienVaultEnabled:  getEnv("ALIENVAULT_OTX_ENABLED", "false") == "true",
		AlienVaultAPIKey:   strings.TrimSpace(os.Getenv("ALIENVAULT_OTX_API_KEY")),
		VirusTotalAPIKey:   strings.TrimSpace(os.Getenv("VIRUSTOTAL_API_KEY")),
		AbuseCHAuthKey:     strings.TrimSpace(os.Getenv("ABUSECH_AUTH_KEY")),
		RDAPEnabled:        getEnv("RDAP_ENABLED", "true") != "false",
		RDNSEnabled:        getEnv("RDNS_ENABLED", "true") != "false",
		AutoInspectEnabled: getEnv("AUTO_INSPECT_PID_ENABLED", "true") != "false",
	}

	if pg != nil {
		raw, found, err := pg.GetSetting(ctx, threatIntelSettingKey)
		if err != nil {
			log.Printf("WARNING: could not load threat intel settings from PostgreSQL: %v", err)
		} else if found {
			var persisted ThreatIntelSettings
			if err := json.Unmarshal([]byte(raw), &persisted); err != nil {
				log.Printf("WARNING: invalid threat intel settings JSON in PostgreSQL: %v", err)
			} else {
				s = persisted
				s.PersistedInPostgres = true
				log.Println("Threat intel settings loaded from PostgreSQL (admin panel)")
			}
		}
	}

	return &ThreatIntelSettingsManager{
		settings: s,
		pg:       pg,
		onReload: onReload,
	}
}

func (m *ThreatIntelSettingsManager) BuildEnrichmentConfig() *enrichment.ThreatIntelConfig {
	m.mu.RLock()
	s := m.settings
	m.mu.RUnlock()

	cfg := enrichment.NewDefaultThreatIntelConfig()
	cfg.AbuseIPDBAPIKey = s.AbuseIPDBAPIKey
	cfg.AbuseIPDBEnabled = s.AbuseIPDBEnabled && s.AbuseIPDBAPIKey != ""
	cfg.GreyNoiseAPIKey = s.GreyNoiseAPIKey
	cfg.GreyNoiseEnabled = s.GreyNoiseEnabled && s.GreyNoiseAPIKey != ""
	cfg.AlienVaultEnabled = s.AlienVaultEnabled
	cfg.AlienVaultAPIKey = s.AlienVaultAPIKey
	return cfg
}

func (m *ThreatIntelSettingsManager) RDAPOptions() (rdapEnabled, rdnsEnabled bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings.RDAPEnabled, m.settings.RDNSEnabled
}

func (m *ThreatIntelSettingsManager) AutoInspectEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings.AutoInspectEnabled
}

func (m *ThreatIntelSettingsManager) AbuseCHAuthKey() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings.AbuseCHAuthKey
}

func (m *ThreatIntelSettingsManager) Response() ThreatIntelSettingsResponse {
	m.mu.RLock()
	s := m.settings
	pg := m.pg
	m.mu.RUnlock()

	cfg := m.BuildEnrichmentConfig()
	mode := "memory"
	if pg != nil {
		mode = "postgres"
	}
	return ThreatIntelSettingsResponse{
		AbuseIPDBEnabled:   s.AbuseIPDBEnabled,
		AbuseIPDBKeySet:    s.AbuseIPDBAPIKey != "",
		AbuseIPDBKeyMask:   maskSecret(s.AbuseIPDBAPIKey),
		GreyNoiseEnabled:   s.GreyNoiseEnabled,
		GreyNoiseKeySet:    s.GreyNoiseAPIKey != "",
		GreyNoiseKeyMask:   maskSecret(s.GreyNoiseAPIKey),
		AlienVaultEnabled:  s.AlienVaultEnabled,
		AlienVaultKeySet:   s.AlienVaultAPIKey != "",
		AlienVaultKeyMask:  maskSecret(s.AlienVaultAPIKey),
		VirusTotalKeySet:   s.VirusTotalAPIKey != "",
		VirusTotalKeyMask:  maskSecret(s.VirusTotalAPIKey),
		AbuseCHKeySet:      s.AbuseCHAuthKey != "",
		AbuseCHKeyMask:     maskSecret(s.AbuseCHAuthKey),
		RDAPEnabled:        s.RDAPEnabled,
		RDNSEnabled:        s.RDNSEnabled,
		AutoInspectEnabled: s.AutoInspectEnabled,
		StorageMode:        mode,
		EnabledSources:     cfg.EnabledSources(),
	}
}

func (m *ThreatIntelSettingsManager) Update(ctx context.Context, upd ThreatIntelSettingsUpdate) (ThreatIntelSettingsResponse, error) {
	m.mu.Lock()
	next := m.settings

	applyKey := func(dst *string, val *string, clear bool) {
		if clear {
			*dst = ""
			return
		}
		if val != nil {
			trimmed := strings.TrimSpace(*val)
			if trimmed != "" && !strings.Contains(trimmed, "...") {
				*dst = trimmed
			}
		}
	}

	applyKey(&next.AbuseIPDBAPIKey, upd.AbuseIPDBAPIKey, upd.AbuseIPDBClear)
	applyKey(&next.GreyNoiseAPIKey, upd.GreyNoiseAPIKey, upd.GreyNoiseClear)
	applyKey(&next.AlienVaultAPIKey, upd.AlienVaultAPIKey, upd.AlienVaultClear)
	applyKey(&next.VirusTotalAPIKey, upd.VirusTotalAPIKey, upd.VirusTotalClear)
	applyKey(&next.AbuseCHAuthKey, upd.AbuseCHAuthKey, upd.AbuseCHClear)

	if upd.AbuseIPDBEnabled != nil {
		next.AbuseIPDBEnabled = *upd.AbuseIPDBEnabled
	}
	if upd.GreyNoiseEnabled != nil {
		next.GreyNoiseEnabled = *upd.GreyNoiseEnabled
	}
	if upd.AlienVaultEnabled != nil {
		next.AlienVaultEnabled = *upd.AlienVaultEnabled
	}
	if upd.RDAPEnabled != nil {
		next.RDAPEnabled = *upd.RDAPEnabled
	}
	if upd.RDNSEnabled != nil {
		next.RDNSEnabled = *upd.RDNSEnabled
	}
	if upd.AutoInspectEnabled != nil {
		next.AutoInspectEnabled = *upd.AutoInspectEnabled
	}

	pg := m.pg
	if pg != nil {
		raw, err := json.Marshal(next)
		if err != nil {
			m.mu.Unlock()
			return ThreatIntelSettingsResponse{}, err
		}
		if err := pg.UpsertSetting(ctx, threatIntelSettingKey, string(raw)); err != nil {
			m.mu.Unlock()
			return ThreatIntelSettingsResponse{}, err
		}
		next.PersistedInPostgres = true
	}

	m.settings = next
	reloadFn := m.onReload
	m.mu.Unlock()

	if reloadFn != nil {
		reloadFn(m.BuildEnrichmentConfig())
	}
	return m.Response(), nil
}

func maskSecret(secret string) string {
	if secret == "" {
		return ""
	}
	if len(secret) <= 8 {
		return "****"
	}
	return secret[:4] + "..." + secret[len(secret)-4:]
}

func registerThreatIntelSettingsRoutes(api *gin.RouterGroup, server *Server) {
	api.GET("/settings/threat-intel", func(c *gin.Context) {
		if server == nil || server.tiSettings == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "threat intel settings manager unavailable"})
			return
		}
		c.JSON(http.StatusOK, server.tiSettings.Response())
	})

	api.PUT("/settings/threat-intel", requireAdmin(), func(c *gin.Context) {
		if server == nil || server.tiSettings == nil {
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "threat intel settings manager unavailable"})
			return
		}
		var req ThreatIntelSettingsUpdate
		if err := c.ShouldBindJSON(&req); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
			return
		}
		resp, err := server.tiSettings.Update(c.Request.Context(), req)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to persist threat intel settings"})
			return
		}
		c.JSON(http.StatusOK, resp)
	})
}
