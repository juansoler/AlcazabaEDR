package wazuh

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// EndpointRef describes an Alcazaba endpoint for identity matching.
type EndpointRef struct {
	HostID   string
	Hostname string
	IP       string
}

// HostMappingView represents the mapping between a Wazuh agent and an Alcazaba host.
type HostMappingView struct {
	WazuhAgentID   string    `json:"wazuh_agent_id"`
	WazuhAgentName string    `json:"wazuh_agent_name"`
	WazuhAgentIP   string    `json:"wazuh_agent_ip,omitempty"`
	WazuhStatus    string    `json:"wazuh_status,omitempty"`
	WazuhVersion   string    `json:"wazuh_version,omitempty"`
	AlcazabaHostID string    `json:"alcazaba_host_id"`
	MatchMethod    string    `json:"match_method"` // "manual" | "hostname" | "ip" | "unregistered"
	Registered     bool      `json:"registered"`
	LastSeenAt     time.Time `json:"last_seen_at"`
}

// HostMapper resolves Wazuh agent identities to Alcazaba host IDs with manual overrides.
type HostMapper struct {
	mu       sync.RWMutex
	filePath string
	manual   map[string]string          // wazuhAgentID -> alcazabaHostID
	observed map[string]HostMappingView // wazuhAgentID -> latest observed agent info
}

func NewHostMapper(dataDir string) *HostMapper {
	hm := &HostMapper{
		filePath: filepath.Join(dataDir, "wazuh", "host_mappings.json"),
		manual:   make(map[string]string),
		observed: make(map[string]HostMappingView),
	}
	hm.load()
	return hm
}

func (hm *HostMapper) load() {
	raw, err := os.ReadFile(hm.filePath)
	if err != nil {
		return
	}
	var m map[string]string
	if json.Unmarshal(raw, &m) == nil && m != nil {
		hm.manual = m
	}
}

func (hm *HostMapper) persistLocked() error {
	if err := os.MkdirAll(filepath.Dir(hm.filePath), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(hm.manual, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(hm.filePath, raw, 0o600)
}

func (hm *HostMapper) SetManualMapping(wazuhAgentID, alcazabaHostID string) error {
	wazuhAgentID = strings.TrimSpace(wazuhAgentID)
	alcazabaHostID = strings.TrimSpace(alcazabaHostID)
	if wazuhAgentID == "" || alcazabaHostID == "" {
		return os.ErrInvalid
	}
	hm.mu.Lock()
	defer hm.mu.Unlock()
	hm.manual[wazuhAgentID] = alcazabaHostID
	if obs, ok := hm.observed[wazuhAgentID]; ok {
		obs.AlcazabaHostID = alcazabaHostID
		obs.MatchMethod = "manual"
		obs.Registered = true
		hm.observed[wazuhAgentID] = obs
	}
	return hm.persistLocked()
}

func (hm *HostMapper) DeleteManualMapping(wazuhAgentID string) error {
	wazuhAgentID = strings.TrimSpace(wazuhAgentID)
	hm.mu.Lock()
	defer hm.mu.Unlock()
	delete(hm.manual, wazuhAgentID)
	return hm.persistLocked()
}

// Resolve maps a Wazuh agent to an Alcazaba HostID using precedence:
// manual override > exact hostname > unique IP > "wazuh:<agent_id>" (unregistered).
func (hm *HostMapper) Resolve(agentID, agentName, agentIP string, endpoints []EndpointRef) (hostID, method string, registered bool) {
	agentID = strings.TrimSpace(agentID)
	agentName = strings.TrimSpace(agentName)
	agentIP = strings.TrimSpace(agentIP)

	hm.mu.Lock()
	defer hm.mu.Unlock()

	if agentID != "" {
		if manualHost, ok := hm.manual[agentID]; ok && manualHost != "" {
			hm.recordObservedLocked(agentID, agentName, agentIP, manualHost, "manual", true, "", "")
			return manualHost, "manual", true
		}
	}

	if agentName != "" {
		for _, ep := range endpoints {
			if strings.EqualFold(strings.TrimSpace(ep.Hostname), agentName) || strings.EqualFold(strings.TrimSpace(ep.HostID), agentName) {
				hm.recordObservedLocked(agentID, agentName, agentIP, ep.HostID, "hostname", true, "", "")
				return ep.HostID, "hostname", true
			}
		}
	}

	if agentIP != "" {
		var ipMatches []string
		for _, ep := range endpoints {
			if strings.TrimSpace(ep.IP) == agentIP {
				ipMatches = append(ipMatches, ep.HostID)
			}
		}
		if len(ipMatches) == 1 {
			hm.recordObservedLocked(agentID, agentName, agentIP, ipMatches[0], "ip", true, "", "")
			return ipMatches[0], "ip", true
		}
	}

	fallback := agentName
	if agentID != "" {
		fallback = "wazuh:" + agentID
	} else if fallback == "" {
		fallback = "wazuh:unknown"
	}
	hm.recordObservedLocked(agentID, agentName, agentIP, fallback, "unregistered", false, "", "")
	return fallback, "unregistered", false
}

func (hm *HostMapper) RecordAgent(agent WazuhAgent, endpoints []EndpointRef) HostMappingView {
	hostID, method, reg := hm.Resolve(agent.ID, agent.Name, agent.IP, endpoints)
	hm.mu.Lock()
	defer hm.mu.Unlock()
	key := agent.ID
	if key == "" {
		key = agent.Name
	}
	obs := hm.observed[key]
	obs.WazuhAgentID = agent.ID
	obs.WazuhAgentName = agent.Name
	obs.WazuhAgentIP = agent.IP
	obs.WazuhStatus = agent.Status
	obs.WazuhVersion = agent.Version
	obs.AlcazabaHostID = hostID
	obs.MatchMethod = method
	obs.Registered = reg
	obs.LastSeenAt = time.Now().UTC()
	hm.observed[key] = obs
	return obs
}

func (hm *HostMapper) recordObservedLocked(agentID, agentName, agentIP, hostID, method string, registered bool, status, version string) {
	key := agentID
	if key == "" {
		key = agentName
	}
	if key == "" {
		return
	}
	prev := hm.observed[key]
	if status == "" {
		status = prev.WazuhStatus
	}
	if version == "" {
		version = prev.WazuhVersion
	}
	hm.observed[key] = HostMappingView{
		WazuhAgentID:   agentID,
		WazuhAgentName: agentName,
		WazuhAgentIP:   agentIP,
		WazuhStatus:    status,
		WazuhVersion:   version,
		AlcazabaHostID: hostID,
		MatchMethod:    method,
		Registered:     registered,
		LastSeenAt:     time.Now().UTC(),
	}
}

func (hm *HostMapper) LookupWazuhAgentID(alcazabaHostID string) string {
	alcazabaHostID = strings.TrimSpace(alcazabaHostID)
	if alcazabaHostID == "" {
		return ""
	}
	hm.mu.RLock()
	defer hm.mu.RUnlock()
	for agentID, mapped := range hm.manual {
		if strings.EqualFold(mapped, alcazabaHostID) {
			return agentID
		}
	}
	for _, obs := range hm.observed {
		if strings.EqualFold(obs.AlcazabaHostID, alcazabaHostID) && obs.WazuhAgentID != "" {
			return obs.WazuhAgentID
		}
	}
	return ""
}

func (hm *HostMapper) List() []HostMappingView {
	hm.mu.RLock()
	defer hm.mu.RUnlock()
	out := make([]HostMappingView, 0, len(hm.observed))
	for _, v := range hm.observed {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Registered != out[j].Registered {
			return out[i].Registered
		}
		return strings.ToLower(out[i].WazuhAgentName) < strings.ToLower(out[j].WazuhAgentName)
	})
	return out
}

// HostContextSummary is the read-only complementary Wazuh context attached to alerts.
type HostContextSummary struct {
	WazuhAgentID     string                `json:"wazuh_agent_id,omitempty"`
	WazuhAgentStatus string                `json:"wazuh_agent_status,omitempty"`
	WazuhVersion     string                `json:"wazuh_version,omitempty"`
	SCAScore         int                   `json:"sca_score,omitempty"`
	SCAPolicy        string                `json:"sca_policy,omitempty"`
	CriticalCVEs     int                   `json:"critical_cves,omitempty"`
	HighCVEs         int                   `json:"high_cves,omitempty"`
	TopCVEs          []VulnerabilityRecord `json:"top_cves,omitempty"`
	PackageCount     int                   `json:"package_count,omitempty"`
	Source           string                `json:"source"` // "wazuh_cache"
	UpdatedAt        time.Time             `json:"updated_at"`
	LastError        string                `json:"last_error,omitempty"`
}

// ContextCache caches per-host Wazuh context (SCA, CVEs, packages, agent status) with TTL.
type ContextCache struct {
	mu      sync.RWMutex
	ttl     time.Duration
	entries map[string]HostContextSummary
}

func NewContextCache(ttl time.Duration) *ContextCache {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	return &ContextCache{
		ttl:     ttl,
		entries: make(map[string]HostContextSummary),
	}
}

func (cc *ContextCache) Set(hostID string, ctx HostContextSummary) {
	if hostID == "" {
		return
	}
	ctx.Source = "wazuh_cache"
	if ctx.UpdatedAt.IsZero() {
		ctx.UpdatedAt = time.Now().UTC()
	}
	cc.mu.Lock()
	cc.entries[strings.ToLower(hostID)] = ctx
	cc.mu.Unlock()
}

func (cc *ContextCache) Get(hostID string) (*HostContextSummary, bool) {
	if hostID == "" {
		return nil, false
	}
	cc.mu.RLock()
	entry, ok := cc.entries[strings.ToLower(hostID)]
	cc.mu.RUnlock()
	if !ok {
		return nil, false
	}
	copyVal := entry
	return &copyVal, true
}

func (cc *ContextCache) IsFresh(hostID string) bool {
	if hostID == "" {
		return false
	}
	cc.mu.RLock()
	entry, ok := cc.entries[strings.ToLower(hostID)]
	cc.mu.RUnlock()
	return ok && time.Since(entry.UpdatedAt) < cc.ttl
}
