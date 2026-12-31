package wazuh

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sentinel/pkg/server/detection"
)

const (
	maxRecentExchanges = 50
	maxRecentErrors    = 30
)

// ExchangeRecord summarizes one recent inbound/outbound Wazuh exchange.
type ExchangeRecord struct {
	Timestamp time.Time `json:"timestamp"`
	Direction string    `json:"direction"` // "ingest" | "export" | "sync" | "response"
	Kind      string    `json:"kind"`
	Summary   string    `json:"summary"`
	Status    string    `json:"status"` // "ok" | "error" | "filtered" | "loop_prevented"
}

// StatusSnapshot is the safe operational view served by GET /api/v1/wazuh/status.
type StatusSnapshot struct {
	Enabled             bool                `json:"enabled"`
	Generation          string              `json:"generation"`
	DetectedGeneration  string              `json:"detected_generation"`
	ManagerConfigured   bool                `json:"manager_configured"`
	IndexerConfigured   bool                `json:"indexer_configured"`
	IngestEnabled       bool                `json:"ingest_enabled"`
	ExportEnabled       bool                `json:"export_enabled"`
	CorrelationEnabled  bool                `json:"correlation_enabled"`
	EnrichmentEnabled   bool                `json:"enrichment_enabled"`
	ActiveResponse      bool                `json:"active_response_enabled"`
	IngestTokenSet      bool                `json:"ingest_token_set"`
	RequireHMAC         bool                `json:"require_hmac"`
	Received            int64               `json:"received"`
	Accepted            int64               `json:"accepted"`
	Deduplicated        int64               `json:"deduplicated"`
	LoopPrevented       int64               `json:"loop_prevented"`
	Filtered            int64               `json:"filtered"`
	ExportStats         ExportStats         `json:"export_stats"`
	CorrelatedIncidents int                 `json:"correlated_incidents"`
	MappedAgents        int                 `json:"mapped_agents"`
	LastIngestAt        *time.Time          `json:"last_ingest_at,omitempty"`
	LastSyncAt          *time.Time          `json:"last_sync_at,omitempty"`
	LastConnectivity    *ConnectivityReport `json:"last_connectivity,omitempty"`
	RecentExchanges     []ExchangeRecord    `json:"recent_exchanges"`
	RecentErrors        []string            `json:"recent_errors"`
}

// Manager orchestrates the complete bidirectional Wazuh integration.
type Manager struct {
	Config     *ConfigStore
	Exporter   *Exporter
	Correlator *CrossPlatformCorrelator
	Mapper     *HostMapper
	Cache      *ContextCache
	Response   *ResponseCoordinator
	Replay     *ReplayGuard
	Limiter    *RateLimiter

	received      atomic.Int64
	accepted      atomic.Int64
	deduplicated  atomic.Int64
	loopPrevented atomic.Int64
	filtered      atomic.Int64

	stateMu          sync.RWMutex
	detectedGen      string
	lastIngestAt     time.Time
	lastSyncAt       time.Time
	lastConnectivity *ConnectivityReport
	exchanges        []ExchangeRecord
	errors           []string
	dedupAlerts      map[string]time.Time

	endpointsFn func() []EndpointRef
	stopCh      chan struct{}
	startOnce   sync.Once
	stopOnce    sync.Once
}

func NewManager(ctx context.Context, store SettingsStore, dataDir, masterSecret string, endpointsFn func() []EndpointRef) *Manager {
	cfgStore := NewConfigStore(ctx, store, dataDir, masterSecret)
	cfg := cfgStore.Get()

	m := &Manager{
		Config:      cfgStore,
		Mapper:      NewHostMapper(dataDir),
		Cache:       NewContextCache(15 * time.Minute),
		Response:    NewResponseCoordinator(),
		Replay:      NewReplayGuard(5*time.Minute, 10_000),
		Limiter:     NewRateLimiter(cfg.RateLimitPerMin),
		dedupAlerts: make(map[string]time.Time),
		endpointsFn: endpointsFn,
		stopCh:      make(chan struct{}),
	}

	m.Exporter = NewExporter(cfg, m.recordExchange)
	m.Correlator = NewCrossPlatformCorrelator(15*time.Minute, func(inc CorrelatedIncident) {
		m.recordExchange("sync", "correlated_incident", inc.Title, "ok")
		m.Exporter.EnqueueIncident(inc)
	})
	return m
}

func (m *Manager) Start() {
	m.startOnce.Do(func() {
		m.Exporter.Start()
		go m.pullLoop()
	})
}

func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
		m.Exporter.Stop()
	})
}

func (m *Manager) UpdateConfig(ctx context.Context, upd ConfigUpdate) (ConfigView, error) {
	cfg, err := m.Config.Update(ctx, upd)
	if err != nil {
		return ConfigView{}, err
	}
	m.Exporter.UpdateConfig(cfg)
	m.Limiter.UpdateLimit(cfg.RateLimitPerMin)
	return cfg.View(m.Config.StorageMode()), nil
}

func (m *Manager) Endpoints() []EndpointRef {
	if m.endpointsFn == nil {
		return nil
	}
	return m.endpointsFn()
}

func (m *Manager) RecordIngestBatch(received, accepted, dup, loopPrev, filtered int) {
	m.received.Add(int64(received))
	m.accepted.Add(int64(accepted))
	m.deduplicated.Add(int64(dup))
	m.loopPrevented.Add(int64(loopPrev))
	m.filtered.Add(int64(filtered))
	if received > 0 {
		m.stateMu.Lock()
		m.lastIngestAt = time.Now().UTC()
		m.stateMu.Unlock()
	}
}

// CheckAndRememberAlertID deduplicates Wazuh alert IDs over a 30-minute sliding window.
func (m *Manager) CheckAndRememberAlertID(alertID string) bool {
	if alertID == "" {
		return false
	}
	now := time.Now()
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	if exp, exists := m.dedupAlerts[alertID]; exists && now.Before(exp) {
		return true
	}
	if len(m.dedupAlerts) > 20_000 {
		for k, exp := range m.dedupAlerts {
			if !now.Before(exp) {
				delete(m.dedupAlerts, k)
			}
		}
	}
	m.dedupAlerts[alertID] = now.Add(30 * time.Minute)
	return false
}

// HandleAlcazabaAlert exports an Alcazaba alert and feeds the cross-platform correlator.
func (m *Manager) HandleAlcazabaAlert(alert detection.Alert, hostname, hostIP string) {
	cfg := m.Config.Get()
	if !cfg.Enabled {
		return
	}
	// Never re-export or re-correlate Wazuh alerts as Alcazaba alerts.
	if strings.EqualFold(alert.Source, "wazuh") || strings.EqualFold(alert.Engine, "wazuh") {
		return
	}
	wAgentID := m.Mapper.LookupWazuhAgentID(alert.HostID)
	if cfg.ExportEnabled {
		m.Exporter.EnqueueAlert(alert, wAgentID, hostname, hostIP)
	}
	if cfg.CorrelationEnabled {
		sig := Signal{
			ID:              alert.ID,
			Platform:        "alcazaba",
			HostID:          alert.HostID,
			WazuhAgentID:    wAgentID,
			Timestamp:       alert.Timestamp,
			RuleID:          alert.RuleID,
			Title:           alert.RuleTitle,
			Severity:        alert.Severity,
			Score:           alert.Score,
			Category:        alert.Category,
			DetectionMethod: alert.DetectionMethod,
			MitreTechniques: alert.MitreTechniques,
			Summary:         alert.Description,
		}
		if alert.EventData != nil {
			sig.ProcessName = strVal(alert.EventData, "process_name", "name")
			sig.CommandLine = strVal(alert.EventData, "command_line")
			sig.FilePath = strVal(alert.EventData, "file_path", "path")
			sig.SHA256 = strVal(alert.EventData, "sha256")
			sig.SrcIP = strVal(alert.EventData, "src_ip")
			sig.DstIP = strVal(alert.EventData, "dst_ip", "remote_address")
			sig.Domain = strVal(alert.EventData, "domain")
			sig.User = strVal(alert.EventData, "user")
			sig.CVE = strVal(alert.EventData, "cve_id", "associated_cve")
			if pid, ok := alert.EventData["pid"].(int); ok {
				sig.PID = pid
			} else if pidF, ok := alert.EventData["pid"].(float64); ok {
				sig.PID = int(pidF)
			}
		}
		m.Correlator.Ingest(sig)
	}
}

func (m *Manager) TestConnectivity(ctx context.Context) ConnectivityReport {
	cfg := m.Config.Get()
	report := TestConnectivity(ctx, cfg)
	m.stateMu.Lock()
	m.lastConnectivity = &report
	if report.Generation != "" && report.Generation != "unknown" && report.Generation != "auto" {
		m.detectedGen = report.Generation
	}
	m.stateMu.Unlock()
	if report.Manager.Error != "" {
		m.recordError("manager: " + report.Manager.Error)
	}
	if report.Indexer.Error != "" {
		m.recordError("indexer: " + report.Indexer.Error)
	}
	status := "ok"
	if (cfg.ManagerEnabled && !report.Manager.AuthOK) || (cfg.IndexerEnabled && !report.Indexer.AuthOK) {
		status = "error"
	}
	m.recordExchange("sync", "connectivity_test", "generation="+report.Generation, status)
	return report
}

// SyncNow pulls agents, SCA/vulnerability context, and optionally alerts from Wazuh APIs.
// Failures are recorded safely and never impact AlcazabaEDR core operations.
func (m *Manager) SyncNow(ctx context.Context) (agentsSynced int, vulnsSynced int, err error) {
	cfg := m.Config.Get()
	if !cfg.Enabled {
		return 0, 0, nil
	}
	endpoints := m.Endpoints()

	if cfg.ManagerEnabled && strings.TrimSpace(cfg.ManagerURL) != "" {
		mc, cerr := NewManagerClient(cfg)
		if cerr != nil {
			m.recordError("sync manager init: " + cerr.Error())
			err = cerr
		} else {
			if info, ierr := mc.GetInfo(ctx); ierr == nil && info.Generation != "unknown" {
				m.stateMu.Lock()
				m.detectedGen = info.Generation
				m.stateMu.Unlock()
			}
			agents, aerr := mc.ListAgents(ctx, 500)
			if aerr != nil {
				m.recordError("sync agents: " + aerr.Error())
				err = aerr
			} else {
				for _, ag := range agents {
					mapping := m.Mapper.RecordAgent(ag, endpoints)
					agentsSynced++
					if cfg.EnrichmentEnabled && mapping.AlcazabaHostID != "" && !m.Cache.IsFresh(mapping.AlcazabaHostID) {
						ctxSum := HostContextSummary{
							WazuhAgentID:     ag.ID,
							WazuhAgentStatus: ag.Status,
							WazuhVersion:     ag.Version,
							UpdatedAt:        time.Now().UTC(),
						}
						if score, pol, serr := mc.GetAgentSCA(ctx, ag.ID); serr == nil {
							ctxSum.SCAScore = score
							ctxSum.SCAPolicy = pol
						}
						if pkgs, perr := mc.GetAgentPackages(ctx, ag.ID, 100); perr == nil {
							ctxSum.PackageCount = len(pkgs)
						}
						if vulns, verr := mc.GetAgentVulnerabilities(ctx, ag.ID, 25); verr == nil {
							applyVulns(&ctxSum, vulns)
							vulnsSynced += len(vulns)
						}
						m.Cache.Set(mapping.AlcazabaHostID, ctxSum)
					}
				}
			}
		}
	}

	if cfg.IndexerEnabled && strings.TrimSpace(cfg.IndexerURL) != "" && cfg.EnrichmentEnabled {
		ic, cerr := NewIndexerClient(cfg)
		if cerr != nil {
			m.recordError("sync indexer init: " + cerr.Error())
		} else {
			for _, mapping := range m.Mapper.List() {
				if mapping.WazuhAgentID == "" && mapping.WazuhAgentName == "" {
					continue
				}
				vulns, verr := ic.SearchVulnerabilities(ctx, cfg.VulnsIndexPattern, mapping.WazuhAgentID, mapping.WazuhAgentName, 25)
				if verr == nil && len(vulns) > 0 {
					existing, _ := m.Cache.Get(mapping.AlcazabaHostID)
					sum := HostContextSummary{
						WazuhAgentID:     mapping.WazuhAgentID,
						WazuhAgentStatus: mapping.WazuhStatus,
						WazuhVersion:     mapping.WazuhVersion,
						UpdatedAt:        time.Now().UTC(),
					}
					if existing != nil {
						sum = *existing
						sum.UpdatedAt = time.Now().UTC()
					}
					applyVulns(&sum, vulns)
					m.Cache.Set(mapping.AlcazabaHostID, sum)
					vulnsSynced += len(vulns)
				}
			}
		}
	}

	m.stateMu.Lock()
	m.lastSyncAt = time.Now().UTC()
	m.stateMu.Unlock()
	m.recordExchange("sync", "agents_context", "agents="+itoa(agentsSynced)+" vulns="+itoa(vulnsSynced), statusFromErr(err))
	return agentsSynced, vulnsSynced, err
}

func (m *Manager) pullLoop() {
	for {
		cfg := m.Config.Get()
		interval := time.Duration(cfg.APIPullIntervalSec) * time.Second
		if interval < 30*time.Second {
			interval = 300 * time.Second
		}
		select {
		case <-m.stopCh:
			return
		case <-time.After(interval):
			cfg = m.Config.Get()
			if cfg.Enabled && cfg.APIPullEnabled {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				_, _, _ = m.SyncNow(ctx)
				cancel()
			}
		}
	}
}

func (m *Manager) Status() StatusSnapshot {
	cfg := m.Config.Get()
	m.stateMu.RLock()
	detGen := m.detectedGen
	if detGen == "" {
		detGen = cfg.Generation
	}
	var lastIng, lastSync *time.Time
	if !m.lastIngestAt.IsZero() {
		t := m.lastIngestAt
		lastIng = &t
	}
	if !m.lastSyncAt.IsZero() {
		t := m.lastSyncAt
		lastSync = &t
	}
	ex := append([]ExchangeRecord(nil), m.exchanges...)
	errs := append([]string(nil), m.errors...)
	conn := m.lastConnectivity
	m.stateMu.RUnlock()

	return StatusSnapshot{
		Enabled:             cfg.Enabled,
		Generation:          cfg.Generation,
		DetectedGeneration:  detGen,
		ManagerConfigured:   cfg.ManagerEnabled && strings.TrimSpace(cfg.ManagerURL) != "",
		IndexerConfigured:   cfg.IndexerEnabled && strings.TrimSpace(cfg.IndexerURL) != "",
		IngestEnabled:       cfg.IngestEnabled,
		ExportEnabled:       cfg.ExportEnabled,
		CorrelationEnabled:  cfg.CorrelationEnabled,
		EnrichmentEnabled:   cfg.EnrichmentEnabled,
		ActiveResponse:      cfg.ActiveResponseEnabled,
		IngestTokenSet:      cfg.IngestToken != "",
		RequireHMAC:         cfg.RequireHMAC,
		Received:            m.received.Load(),
		Accepted:            m.accepted.Load(),
		Deduplicated:        m.deduplicated.Load(),
		LoopPrevented:       m.loopPrevented.Load(),
		Filtered:            m.filtered.Load(),
		ExportStats:         m.Exporter.Stats(),
		CorrelatedIncidents: m.Correlator.Count(),
		MappedAgents:        len(m.Mapper.List()),
		LastIngestAt:        lastIng,
		LastSyncAt:          lastSync,
		LastConnectivity:    conn,
		RecentExchanges:     ex,
		RecentErrors:        errs,
	}
}

func (m *Manager) recordExchange(direction, kind, summary, status string) {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	rec := ExchangeRecord{
		Timestamp: time.Now().UTC(),
		Direction: direction,
		Kind:      kind,
		Summary:   RedactSecrets(summary),
		Status:    status,
	}
	m.exchanges = append([]ExchangeRecord{rec}, m.exchanges...)
	if len(m.exchanges) > maxRecentExchanges {
		m.exchanges = m.exchanges[:maxRecentExchanges]
	}
}

func (m *Manager) recordError(msg string) {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	m.errors = append([]string{time.Now().UTC().Format(time.RFC3339) + " " + RedactSecrets(msg)}, m.errors...)
	if len(m.errors) > maxRecentErrors {
		m.errors = m.errors[:maxRecentErrors]
	}
}

func applyVulns(sum *HostContextSummary, vulns []VulnerabilityRecord) {
	crit, high := 0, 0
	top := make([]VulnerabilityRecord, 0, 10)
	for _, v := range vulns {
		switch strings.ToLower(v.Severity) {
		case "critical":
			crit++
		case "high":
			high++
		}
		if len(top) < 10 {
			top = append(top, v)
		}
	}
	sum.CriticalCVEs = crit
	sum.HighCVEs = high
	sum.TopCVEs = top
}

func strVal(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func statusFromErr(err error) string {
	if err != nil {
		return "error"
	}
	return "ok"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	buf := [20]byte{}
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
