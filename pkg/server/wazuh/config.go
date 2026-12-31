package wazuh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const SettingKey = "wazuh_integration_config"

// SettingsStore is the persistence interface satisfied by postgres.Client.
type SettingsStore interface {
	GetSetting(ctx context.Context, key string) (valueJSON string, found bool, err error)
	UpsertSetting(ctx context.Context, key, valueJSON string) error
}

// Config holds the full backend-only Wazuh integration configuration.
// Secrets are encrypted at rest and NEVER returned raw in API responses.
type Config struct {
	Enabled    bool   `json:"enabled"`
	Generation string `json:"generation"` // "auto" | "4.x" | "5.x"

	// Wazuh Manager API
	ManagerEnabled  bool   `json:"manager_enabled"`
	ManagerURL      string `json:"manager_url"`
	ManagerUsername string `json:"manager_username"`
	ManagerPassword string `json:"manager_password,omitempty"`

	// Wazuh Indexer API (OpenSearch)
	IndexerEnabled       bool   `json:"indexer_enabled"`
	IndexerURL           string `json:"indexer_url"`
	IndexerUsername      string `json:"indexer_username"`
	IndexerPassword      string `json:"indexer_password,omitempty"`
	AlertsIndexPattern   string `json:"alerts_index_pattern"`
	EventsV5IndexPattern string `json:"events_v5_index_pattern"`
	VulnsIndexPattern    string `json:"vulns_index_pattern"`

	// TLS / mTLS
	TLSCACertPEM          string `json:"tls_ca_cert_pem,omitempty"`
	TLSClientCertPEM      string `json:"tls_client_cert_pem,omitempty"`
	TLSClientKeyPEM       string `json:"tls_client_key_pem,omitempty"`
	TLSInsecureSkipVerify bool   `json:"tls_insecure_skip_verify"`
	AllowLoopback         bool   `json:"allow_loopback"`

	// Direction toggles & export settings
	IngestEnabled         bool     `json:"ingest_enabled"`
	ExportEnabled         bool     `json:"export_enabled"`
	ExportJSONLPath       string   `json:"export_jsonl_path"`
	ExportMaxSizeMB       int      `json:"export_max_size_mb"`
	ExportMaxBackups      int      `json:"export_max_backups"`
	ExportWebhookURL      string   `json:"export_webhook_url"`
	ExportWebhookToken    string   `json:"export_webhook_token,omitempty"`
	ExportMinSeverity     string   `json:"export_min_severity"`
	ExportCategories      []string `json:"export_categories,omitempty"`
	CorrelationEnabled    bool     `json:"correlation_enabled"`
	EnrichmentEnabled     bool     `json:"enrichment_enabled"`
	ActiveResponseEnabled bool     `json:"active_response_enabled"`
	APIPullEnabled        bool     `json:"api_pull_enabled"`
	APIPullIntervalSec    int      `json:"api_pull_interval_sec"`

	// Ingestion filters & loop prevention
	IngestMinLevel      int      `json:"ingest_min_level"`
	IngestExcludeGroups []string `json:"ingest_exclude_groups,omitempty"`
	AlcazabaRuleIDMin   int      `json:"alcazaba_rule_id_min"`
	AlcazabaRuleIDMax   int      `json:"alcazaba_rule_id_max"`

	// Dedicated ingestion authentication (separate from admin API key)
	IngestToken      string `json:"ingest_token,omitempty"`
	IngestHMACSecret string `json:"ingest_hmac_secret,omitempty"`
	RequireHMAC      bool   `json:"require_hmac"`
	RateLimitPerMin  int    `json:"rate_limit_per_min"`
	OriginInstanceID string `json:"origin_instance_id"`
}

// ConfigView is the safe, masked representation returned to the UI.
type ConfigView struct {
	Enabled    bool   `json:"enabled"`
	Generation string `json:"generation"`

	ManagerEnabled     bool   `json:"manager_enabled"`
	ManagerURL         string `json:"manager_url"`
	ManagerUsername    string `json:"manager_username"`
	ManagerPasswordSet bool   `json:"manager_password_set"`
	ManagerPasswordMsk string `json:"manager_password_mask,omitempty"`

	IndexerEnabled       bool   `json:"indexer_enabled"`
	IndexerURL           string `json:"indexer_url"`
	IndexerUsername      string `json:"indexer_username"`
	IndexerPasswordSet   bool   `json:"indexer_password_set"`
	IndexerPasswordMsk   string `json:"indexer_password_mask,omitempty"`
	AlertsIndexPattern   string `json:"alerts_index_pattern"`
	EventsV5IndexPattern string `json:"events_v5_index_pattern"`
	VulnsIndexPattern    string `json:"vulns_index_pattern"`

	TLSCACertSet          bool `json:"tls_ca_cert_set"`
	TLSClientCertSet      bool `json:"tls_client_cert_set"`
	TLSClientKeySet       bool `json:"tls_client_key_set"`
	TLSInsecureSkipVerify bool `json:"tls_insecure_skip_verify"`
	AllowLoopback         bool `json:"allow_loopback"`

	IngestEnabled         bool     `json:"ingest_enabled"`
	ExportEnabled         bool     `json:"export_enabled"`
	ExportJSONLPath       string   `json:"export_jsonl_path"`
	ExportMaxSizeMB       int      `json:"export_max_size_mb"`
	ExportMaxBackups      int      `json:"export_max_backups"`
	ExportWebhookURL      string   `json:"export_webhook_url"`
	ExportWebhookTokenSet bool     `json:"export_webhook_token_set"`
	ExportWebhookTokenMsk string   `json:"export_webhook_token_mask,omitempty"`
	ExportMinSeverity     string   `json:"export_min_severity"`
	ExportCategories      []string `json:"export_categories,omitempty"`
	CorrelationEnabled    bool     `json:"correlation_enabled"`
	EnrichmentEnabled     bool     `json:"enrichment_enabled"`
	ActiveResponseEnabled bool     `json:"active_response_enabled"`
	APIPullEnabled        bool     `json:"api_pull_enabled"`
	APIPullIntervalSec    int      `json:"api_pull_interval_sec"`

	IngestMinLevel      int      `json:"ingest_min_level"`
	IngestExcludeGroups []string `json:"ingest_exclude_groups,omitempty"`
	AlcazabaRuleIDMin   int      `json:"alcazaba_rule_id_min"`
	AlcazabaRuleIDMax   int      `json:"alcazaba_rule_id_max"`

	IngestTokenSet      bool   `json:"ingest_token_set"`
	IngestTokenMask     string `json:"ingest_token_mask,omitempty"`
	IngestHMACSecretSet bool   `json:"ingest_hmac_secret_set"`
	IngestHMACMask      string `json:"ingest_hmac_secret_mask,omitempty"`
	RequireHMAC         bool   `json:"require_hmac"`
	RateLimitPerMin     int    `json:"rate_limit_per_min"`
	OriginInstanceID    string `json:"origin_instance_id"`

	StorageMode string `json:"storage_mode"` // "postgres" | "file"
}

// ConfigUpdate supports partial updates without clobbering stored secrets.
type ConfigUpdate struct {
	Enabled    *bool   `json:"enabled"`
	Generation *string `json:"generation"`

	ManagerEnabled       *bool   `json:"manager_enabled"`
	ManagerURL           *string `json:"manager_url"`
	ManagerUsername      *string `json:"manager_username"`
	ManagerPassword      *string `json:"manager_password"`
	ManagerPasswordClear bool    `json:"manager_password_clear"`

	IndexerEnabled       *bool   `json:"indexer_enabled"`
	IndexerURL           *string `json:"indexer_url"`
	IndexerUsername      *string `json:"indexer_username"`
	IndexerPassword      *string `json:"indexer_password"`
	IndexerPasswordClear bool    `json:"indexer_password_clear"`
	AlertsIndexPattern   *string `json:"alerts_index_pattern"`
	EventsV5IndexPattern *string `json:"events_v5_index_pattern"`
	VulnsIndexPattern    *string `json:"vulns_index_pattern"`

	TLSCACertPEM          *string `json:"tls_ca_cert_pem"`
	TLSCACertClear        bool    `json:"tls_ca_cert_clear"`
	TLSClientCertPEM      *string `json:"tls_client_cert_pem"`
	TLSClientCertClear    bool    `json:"tls_client_cert_clear"`
	TLSClientKeyPEM       *string `json:"tls_client_key_pem"`
	TLSClientKeyClear     bool    `json:"tls_client_key_clear"`
	TLSInsecureSkipVerify *bool   `json:"tls_insecure_skip_verify"`
	AllowLoopback         *bool   `json:"allow_loopback"`

	IngestEnabled         *bool     `json:"ingest_enabled"`
	ExportEnabled         *bool     `json:"export_enabled"`
	ExportJSONLPath       *string   `json:"export_jsonl_path"`
	ExportMaxSizeMB       *int      `json:"export_max_size_mb"`
	ExportMaxBackups      *int      `json:"export_max_backups"`
	ExportWebhookURL      *string   `json:"export_webhook_url"`
	ExportWebhookToken    *string   `json:"export_webhook_token"`
	ExportWebhookClear    bool      `json:"export_webhook_clear"`
	ExportMinSeverity     *string   `json:"export_min_severity"`
	ExportCategories      *[]string `json:"export_categories"`
	CorrelationEnabled    *bool     `json:"correlation_enabled"`
	EnrichmentEnabled     *bool     `json:"enrichment_enabled"`
	ActiveResponseEnabled *bool     `json:"active_response_enabled"`
	APIPullEnabled        *bool     `json:"api_pull_enabled"`
	APIPullIntervalSec    *int      `json:"api_pull_interval_sec"`

	IngestMinLevel      *int      `json:"ingest_min_level"`
	IngestExcludeGroups *[]string `json:"ingest_exclude_groups"`
	AlcazabaRuleIDMin   *int      `json:"alcazaba_rule_id_min"`
	AlcazabaRuleIDMax   *int      `json:"alcazaba_rule_id_max"`

	RequireHMAC     *bool `json:"require_hmac"`
	RateLimitPerMin *int  `json:"rate_limit_per_min"`
}

// DefaultConfig returns secure defaults with integration disabled until configured.
func DefaultConfig() Config {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "alcazaba-server"
	}
	return Config{
		Enabled:               false,
		Generation:            "auto",
		ManagerEnabled:        false,
		IndexerEnabled:        false,
		AlertsIndexPattern:    "wazuh-alerts-*",
		EventsV5IndexPattern:  "wazuh-events-v5-*",
		VulnsIndexPattern:     "wazuh-states-vulnerabilities-*",
		TLSInsecureSkipVerify: false,
		AllowLoopback:         false,
		IngestEnabled:         true,
		ExportEnabled:         true,
		ExportJSONLPath:       filepath.Join("data", "wazuh", "alcazaba-alerts.jsonl"),
		ExportMaxSizeMB:       50,
		ExportMaxBackups:      5,
		ExportMinSeverity:     "low",
		CorrelationEnabled:    true,
		EnrichmentEnabled:     true,
		ActiveResponseEnabled: false,
		APIPullEnabled:        false,
		APIPullIntervalSec:    300,
		IngestMinLevel:        3,
		AlcazabaRuleIDMin:     100500,
		AlcazabaRuleIDMax:     100599,
		RequireHMAC:           false,
		RateLimitPerMin:       600,
		OriginInstanceID:      hostname,
	}
}

func LoadConfigFromEnv() Config {
	cfg := DefaultConfig()
	if v := strings.TrimSpace(os.Getenv("WAZUH_ENABLED")); v != "" {
		cfg.Enabled = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_GENERATION")); v != "" {
		cfg.Generation = normalizeGeneration(v)
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_MANAGER_URL")); v != "" {
		cfg.ManagerURL = v
		cfg.ManagerEnabled = true
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_MANAGER_USER")); v != "" {
		cfg.ManagerUsername = v
	}
	if v := os.Getenv("WAZUH_MANAGER_PASSWORD"); v != "" {
		cfg.ManagerPassword = v
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_INDEXER_URL")); v != "" {
		cfg.IndexerURL = v
		cfg.IndexerEnabled = true
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_INDEXER_USER")); v != "" {
		cfg.IndexerUsername = v
	}
	if v := os.Getenv("WAZUH_INDEXER_PASSWORD"); v != "" {
		cfg.IndexerPassword = v
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_ALERTS_INDEX_PATTERN")); v != "" {
		cfg.AlertsIndexPattern = v
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_EVENTS_V5_INDEX_PATTERN")); v != "" {
		cfg.EventsV5IndexPattern = v
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_VULNS_INDEX_PATTERN")); v != "" {
		cfg.VulnsIndexPattern = v
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_TLS_SKIP_VERIFY")); v != "" {
		cfg.TLSInsecureSkipVerify = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_ALLOW_LOOPBACK")); v != "" {
		cfg.AllowLoopback = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_INGEST_TOKEN")); v != "" {
		cfg.IngestToken = v
	}
	if v := os.Getenv("WAZUH_INGEST_HMAC_SECRET"); v != "" {
		cfg.IngestHMACSecret = v
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_REQUIRE_HMAC")); v != "" {
		cfg.RequireHMAC = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_EXPORT_JSONL_PATH")); v != "" {
		cfg.ExportJSONLPath = v
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_EXPORT_WEBHOOK_URL")); v != "" {
		cfg.ExportWebhookURL = v
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_EXPORT_WEBHOOK_TOKEN")); v != "" {
		cfg.ExportWebhookToken = v
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_EXPORT_MIN_SEVERITY")); v != "" {
		cfg.ExportMinSeverity = strings.ToLower(v)
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_INGEST_MIN_LEVEL")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 16 {
			cfg.IngestMinLevel = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_API_PULL_ENABLED")); v != "" {
		cfg.APIPullEnabled = strings.EqualFold(v, "true") || v == "1"
	}
	if v := strings.TrimSpace(os.Getenv("WAZUH_ACTIVE_RESPONSE_ENABLED")); v != "" {
		cfg.ActiveResponseEnabled = strings.EqualFold(v, "true") || v == "1"
	}
	return cfg
}

func normalizeGeneration(g string) string {
	switch strings.ToLower(strings.TrimSpace(g)) {
	case "4", "4.x", "v4":
		return "4.x"
	case "5", "5.x", "v5":
		return "5.x"
	default:
		return "auto"
	}
}

// Normalize fills defaults for empty/out-of-range fields.
func (c *Config) Normalize() {
	def := DefaultConfig()
	c.Generation = normalizeGeneration(c.Generation)
	if strings.TrimSpace(c.AlertsIndexPattern) == "" {
		c.AlertsIndexPattern = def.AlertsIndexPattern
	}
	if strings.TrimSpace(c.EventsV5IndexPattern) == "" {
		c.EventsV5IndexPattern = def.EventsV5IndexPattern
	}
	if strings.TrimSpace(c.VulnsIndexPattern) == "" {
		c.VulnsIndexPattern = def.VulnsIndexPattern
	}
	if strings.TrimSpace(c.ExportJSONLPath) == "" {
		c.ExportJSONLPath = def.ExportJSONLPath
	}
	if c.ExportMaxSizeMB <= 0 || c.ExportMaxSizeMB > 1024 {
		c.ExportMaxSizeMB = def.ExportMaxSizeMB
	}
	if c.ExportMaxBackups < 1 || c.ExportMaxBackups > 50 {
		c.ExportMaxBackups = def.ExportMaxBackups
	}
	switch strings.ToLower(strings.TrimSpace(c.ExportMinSeverity)) {
	case "informational", "low", "medium", "high", "critical":
		c.ExportMinSeverity = strings.ToLower(strings.TrimSpace(c.ExportMinSeverity))
	default:
		c.ExportMinSeverity = def.ExportMinSeverity
	}
	if c.APIPullIntervalSec < 30 || c.APIPullIntervalSec > 86400 {
		c.APIPullIntervalSec = def.APIPullIntervalSec
	}
	if c.IngestMinLevel < 0 || c.IngestMinLevel > 16 {
		c.IngestMinLevel = def.IngestMinLevel
	}
	if c.AlcazabaRuleIDMin <= 0 {
		c.AlcazabaRuleIDMin = def.AlcazabaRuleIDMin
	}
	if c.AlcazabaRuleIDMax < c.AlcazabaRuleIDMin {
		c.AlcazabaRuleIDMax = def.AlcazabaRuleIDMax
	}
	if c.RateLimitPerMin < 10 || c.RateLimitPerMin > 60_000 {
		c.RateLimitPerMin = def.RateLimitPerMin
	}
	if strings.TrimSpace(c.OriginInstanceID) == "" {
		c.OriginInstanceID = def.OriginInstanceID
	}
}

// Validate checks URL safety (SSRF rules) and TLS pair completeness.
func (c Config) Validate() error {
	if c.ManagerEnabled && strings.TrimSpace(c.ManagerURL) != "" {
		if _, err := ValidateOutboundURL(c.ManagerURL, c.AllowLoopback); err != nil {
			return fmt.Errorf("invalid manager_url: %w", err)
		}
	}
	if c.IndexerEnabled && strings.TrimSpace(c.IndexerURL) != "" {
		if _, err := ValidateOutboundURL(c.IndexerURL, c.AllowLoopback); err != nil {
			return fmt.Errorf("invalid indexer_url: %w", err)
		}
	}
	if strings.TrimSpace(c.ExportWebhookURL) != "" {
		if _, err := ValidateOutboundURL(c.ExportWebhookURL, c.AllowLoopback); err != nil {
			return fmt.Errorf("invalid export_webhook_url: %w", err)
		}
	}
	if (strings.TrimSpace(c.TLSClientCertPEM) != "") != (strings.TrimSpace(c.TLSClientKeyPEM) != "") {
		return errors.New("both tls_client_cert_pem and tls_client_key_pem are required for mTLS")
	}
	if _, err := BuildTLSConfig(TLSOptions{
		CACertPEM:          c.TLSCACertPEM,
		ClientCertPEM:      c.TLSClientCertPEM,
		ClientKeyPEM:       c.TLSClientKeyPEM,
		InsecureSkipVerify: c.TLSInsecureSkipVerify,
		AllowLoopback:      c.AllowLoopback,
	}); err != nil {
		return err
	}
	return nil
}

// View returns a masked view safe to send over HTTP to the browser.
func (c Config) View(storageMode string) ConfigView {
	return ConfigView{
		Enabled:               c.Enabled,
		Generation:            c.Generation,
		ManagerEnabled:        c.ManagerEnabled,
		ManagerURL:            c.ManagerURL,
		ManagerUsername:       c.ManagerUsername,
		ManagerPasswordSet:    c.ManagerPassword != "",
		ManagerPasswordMsk:    MaskSecret(c.ManagerPassword),
		IndexerEnabled:        c.IndexerEnabled,
		IndexerURL:            c.IndexerURL,
		IndexerUsername:       c.IndexerUsername,
		IndexerPasswordSet:    c.IndexerPassword != "",
		IndexerPasswordMsk:    MaskSecret(c.IndexerPassword),
		AlertsIndexPattern:    c.AlertsIndexPattern,
		EventsV5IndexPattern:  c.EventsV5IndexPattern,
		VulnsIndexPattern:     c.VulnsIndexPattern,
		TLSCACertSet:          strings.TrimSpace(c.TLSCACertPEM) != "",
		TLSClientCertSet:      strings.TrimSpace(c.TLSClientCertPEM) != "",
		TLSClientKeySet:       strings.TrimSpace(c.TLSClientKeyPEM) != "",
		TLSInsecureSkipVerify: c.TLSInsecureSkipVerify,
		AllowLoopback:         c.AllowLoopback,
		IngestEnabled:         c.IngestEnabled,
		ExportEnabled:         c.ExportEnabled,
		ExportJSONLPath:       c.ExportJSONLPath,
		ExportMaxSizeMB:       c.ExportMaxSizeMB,
		ExportMaxBackups:      c.ExportMaxBackups,
		ExportWebhookURL:      c.ExportWebhookURL,
		ExportWebhookTokenSet: c.ExportWebhookToken != "",
		ExportWebhookTokenMsk: MaskSecret(c.ExportWebhookToken),
		ExportMinSeverity:     c.ExportMinSeverity,
		ExportCategories:      append([]string(nil), c.ExportCategories...),
		CorrelationEnabled:    c.CorrelationEnabled,
		EnrichmentEnabled:     c.EnrichmentEnabled,
		ActiveResponseEnabled: c.ActiveResponseEnabled,
		APIPullEnabled:        c.APIPullEnabled,
		APIPullIntervalSec:    c.APIPullIntervalSec,
		IngestMinLevel:        c.IngestMinLevel,
		IngestExcludeGroups:   append([]string(nil), c.IngestExcludeGroups...),
		AlcazabaRuleIDMin:     c.AlcazabaRuleIDMin,
		AlcazabaRuleIDMax:     c.AlcazabaRuleIDMax,
		IngestTokenSet:        c.IngestToken != "",
		IngestTokenMask:       MaskSecret(c.IngestToken),
		IngestHMACSecretSet:   c.IngestHMACSecret != "",
		IngestHMACMask:        MaskSecret(c.IngestHMACSecret),
		RequireHMAC:           c.RequireHMAC,
		RateLimitPerMin:       c.RateLimitPerMin,
		OriginInstanceID:      c.OriginInstanceID,
		StorageMode:           storageMode,
	}
}

// ConfigStore manages encrypted persistence and hot-reloading of Wazuh config.
type ConfigStore struct {
	mu       sync.RWMutex
	cfg      Config
	store    SettingsStore
	filePath string
	encKey   [32]byte
}

func NewConfigStore(ctx context.Context, store SettingsStore, dataDir, masterSecret string) *ConfigStore {
	if masterSecret == "" {
		masterSecret = os.Getenv("WAZUH_SETTINGS_SECRET")
	}
	if masterSecret == "" {
		masterSecret = os.Getenv("SENTINEL_API_KEY")
	}
	cs := &ConfigStore{
		cfg:      LoadConfigFromEnv(),
		store:    store,
		filePath: filepath.Join(dataDir, "wazuh", "config.enc.json"),
		encKey:   DeriveEncryptionKey(masterSecret),
	}
	cs.load(ctx)
	cs.cfg.Normalize()
	return cs
}

func (cs *ConfigStore) load(ctx context.Context) {
	var raw string
	var found bool
	if cs.store != nil {
		var err error
		raw, found, err = cs.store.GetSetting(ctx, SettingKey)
		if err != nil {
			log.Printf("wazuh: warning loading config from postgres: %v", err)
		}
	} else if data, err := os.ReadFile(cs.filePath); err == nil {
		raw = string(data)
		found = true
	}
	if !found || strings.TrimSpace(raw) == "" {
		return
	}
	var loaded Config
	if err := json.Unmarshal([]byte(raw), &loaded); err != nil {
		log.Printf("wazuh: warning invalid persisted config JSON: %v", err)
		return
	}
	cs.decryptConfig(&loaded)
	cs.cfg = loaded
}

func (cs *ConfigStore) encryptConfig(cfg Config) (Config, error) {
	enc := cfg
	var err error
	if enc.ManagerPassword, err = EncryptSecret(cfg.ManagerPassword, cs.encKey); err != nil {
		return Config{}, err
	}
	if enc.IndexerPassword, err = EncryptSecret(cfg.IndexerPassword, cs.encKey); err != nil {
		return Config{}, err
	}
	if enc.TLSClientKeyPEM, err = EncryptSecret(cfg.TLSClientKeyPEM, cs.encKey); err != nil {
		return Config{}, err
	}
	if enc.ExportWebhookToken, err = EncryptSecret(cfg.ExportWebhookToken, cs.encKey); err != nil {
		return Config{}, err
	}
	if enc.IngestToken, err = EncryptSecret(cfg.IngestToken, cs.encKey); err != nil {
		return Config{}, err
	}
	if enc.IngestHMACSecret, err = EncryptSecret(cfg.IngestHMACSecret, cs.encKey); err != nil {
		return Config{}, err
	}
	return enc, nil
}

func (cs *ConfigStore) decryptConfig(cfg *Config) {
	dec := func(field *string, name string) {
		val, err := DecryptSecret(*field, cs.encKey)
		if err != nil {
			log.Printf("wazuh: warning decrypting %s: %v", name, err)
			*field = ""
			return
		}
		*field = val
	}
	dec(&cfg.ManagerPassword, "manager_password")
	dec(&cfg.IndexerPassword, "indexer_password")
	dec(&cfg.TLSClientKeyPEM, "tls_client_key_pem")
	dec(&cfg.ExportWebhookToken, "export_webhook_token")
	dec(&cfg.IngestToken, "ingest_token")
	dec(&cfg.IngestHMACSecret, "ingest_hmac_secret")
}

func (cs *ConfigStore) persistLocked(ctx context.Context, cfg Config) error {
	enc, err := cs.encryptConfig(cfg)
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(enc, "", "  ")
	if err != nil {
		return err
	}
	if cs.store != nil {
		return cs.store.UpsertSetting(ctx, SettingKey, string(raw))
	}
	if err := os.MkdirAll(filepath.Dir(cs.filePath), 0o700); err != nil {
		return err
	}
	return os.WriteFile(cs.filePath, raw, 0o600)
}

func (cs *ConfigStore) StorageMode() string {
	if cs.store != nil {
		return "postgres"
	}
	return "file"
}

func (cs *ConfigStore) Get() Config {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return cs.cfg
}

func (cs *ConfigStore) View() ConfigView {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return cs.cfg.View(cs.StorageMode())
}

func (cs *ConfigStore) Update(ctx context.Context, upd ConfigUpdate) (Config, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	next := cs.cfg
	applyStr := func(dst *string, val *string) {
		if val != nil {
			*dst = strings.TrimSpace(*val)
		}
	}
	applyBool := func(dst *bool, val *bool) {
		if val != nil {
			*dst = *val
		}
	}
	applySecret := func(dst *string, val *string, clear bool) {
		if clear {
			*dst = ""
			return
		}
		if val != nil {
			trimmed := strings.TrimSpace(*val)
			if trimmed != "" && !strings.Contains(trimmed, "...") && trimmed != "****" {
				*dst = trimmed
			}
		}
	}

	applyBool(&next.Enabled, upd.Enabled)
	applyStr(&next.Generation, upd.Generation)
	applyBool(&next.ManagerEnabled, upd.ManagerEnabled)
	applyStr(&next.ManagerURL, upd.ManagerURL)
	applyStr(&next.ManagerUsername, upd.ManagerUsername)
	applySecret(&next.ManagerPassword, upd.ManagerPassword, upd.ManagerPasswordClear)

	applyBool(&next.IndexerEnabled, upd.IndexerEnabled)
	applyStr(&next.IndexerURL, upd.IndexerURL)
	applyStr(&next.IndexerUsername, upd.IndexerUsername)
	applySecret(&next.IndexerPassword, upd.IndexerPassword, upd.IndexerPasswordClear)
	applyStr(&next.AlertsIndexPattern, upd.AlertsIndexPattern)
	applyStr(&next.EventsV5IndexPattern, upd.EventsV5IndexPattern)
	applyStr(&next.VulnsIndexPattern, upd.VulnsIndexPattern)

	if upd.TLSCACertClear {
		next.TLSCACertPEM = ""
	} else if upd.TLSCACertPEM != nil && strings.TrimSpace(*upd.TLSCACertPEM) != "" {
		next.TLSCACertPEM = strings.TrimSpace(*upd.TLSCACertPEM)
	}
	if upd.TLSClientCertClear {
		next.TLSClientCertPEM = ""
	} else if upd.TLSClientCertPEM != nil && strings.TrimSpace(*upd.TLSClientCertPEM) != "" {
		next.TLSClientCertPEM = strings.TrimSpace(*upd.TLSClientCertPEM)
	}
	if upd.TLSClientKeyClear {
		next.TLSClientKeyPEM = ""
	} else if upd.TLSClientKeyPEM != nil && strings.TrimSpace(*upd.TLSClientKeyPEM) != "" {
		next.TLSClientKeyPEM = strings.TrimSpace(*upd.TLSClientKeyPEM)
	}
	applyBool(&next.TLSInsecureSkipVerify, upd.TLSInsecureSkipVerify)
	applyBool(&next.AllowLoopback, upd.AllowLoopback)

	applyBool(&next.IngestEnabled, upd.IngestEnabled)
	applyBool(&next.ExportEnabled, upd.ExportEnabled)
	applyStr(&next.ExportJSONLPath, upd.ExportJSONLPath)
	if upd.ExportMaxSizeMB != nil {
		next.ExportMaxSizeMB = *upd.ExportMaxSizeMB
	}
	if upd.ExportMaxBackups != nil {
		next.ExportMaxBackups = *upd.ExportMaxBackups
	}
	applyStr(&next.ExportWebhookURL, upd.ExportWebhookURL)
	applySecret(&next.ExportWebhookToken, upd.ExportWebhookToken, upd.ExportWebhookClear)
	applyStr(&next.ExportMinSeverity, upd.ExportMinSeverity)
	if upd.ExportCategories != nil {
		next.ExportCategories = append([]string(nil), (*upd.ExportCategories)...)
	}
	applyBool(&next.CorrelationEnabled, upd.CorrelationEnabled)
	applyBool(&next.EnrichmentEnabled, upd.EnrichmentEnabled)
	applyBool(&next.ActiveResponseEnabled, upd.ActiveResponseEnabled)
	applyBool(&next.APIPullEnabled, upd.APIPullEnabled)
	if upd.APIPullIntervalSec != nil {
		next.APIPullIntervalSec = *upd.APIPullIntervalSec
	}
	if upd.IngestMinLevel != nil {
		next.IngestMinLevel = *upd.IngestMinLevel
	}
	if upd.IngestExcludeGroups != nil {
		next.IngestExcludeGroups = append([]string(nil), (*upd.IngestExcludeGroups)...)
	}
	if upd.AlcazabaRuleIDMin != nil {
		next.AlcazabaRuleIDMin = *upd.AlcazabaRuleIDMin
	}
	if upd.AlcazabaRuleIDMax != nil {
		next.AlcazabaRuleIDMax = *upd.AlcazabaRuleIDMax
	}
	applyBool(&next.RequireHMAC, upd.RequireHMAC)
	if upd.RateLimitPerMin != nil {
		next.RateLimitPerMin = *upd.RateLimitPerMin
	}

	next.Normalize()
	if err := next.Validate(); err != nil {
		return Config{}, err
	}
	if err := cs.persistLocked(ctx, next); err != nil {
		return Config{}, err
	}
	cs.cfg = next
	return next, nil
}

// RotateToken generates a new ingest token or HMAC secret and persists it encrypted.
func (cs *ConfigStore) RotateToken(ctx context.Context, kind string) (string, Config, error) {
	newSecret, err := GenerateSecureToken(32)
	if err != nil {
		return "", Config{}, err
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	next := cs.cfg
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "hmac", "ingest_hmac_secret":
		next.IngestHMACSecret = newSecret
	default:
		next.IngestToken = newSecret
	}
	if err := cs.persistLocked(ctx, next); err != nil {
		return "", Config{}, err
	}
	cs.cfg = next
	return newSecret, next, nil
}

// RevokeToken clears the ingest token and/or HMAC secret immediately.
func (cs *ConfigStore) RevokeToken(ctx context.Context, kind string) (Config, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	next := cs.cfg
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "hmac", "ingest_hmac_secret":
		next.IngestHMACSecret = ""
	case "all":
		next.IngestToken = ""
		next.IngestHMACSecret = ""
	default:
		next.IngestToken = ""
	}
	if err := cs.persistLocked(ctx, next); err != nil {
		return Config{}, err
	}
	cs.cfg = next
	return next, nil
}

var _ = time.Second
var _ = fmt.Sprintf
