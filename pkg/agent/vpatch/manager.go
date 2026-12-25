package vpatch

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"sentinel/pkg/common"
)

// Manager coordinates endpoint-side virtual patching layers: HTTP reverse-proxy
// WAF/anti-DDoS listeners and OS-level firewall micro-segmentation rules.
type Manager struct {
	mu           sync.Mutex
	hostID       string
	stateDir     string
	rules        []common.VirtualPatchRule
	proxies      map[string]*HTTPShieldProxy
	proxyConfigs map[string]string
	netExecutor  *NetShieldExecutor
	onEvent      func(common.VirtualPatchEventPayload)

	blockedCount     atomic.Int64
	detectedCount    atomic.Int64
	rateLimitedCount atomic.Int64
	activeNetRules   int
	lastErrors       []string
	updatedAt        int64
}

// NewManager constructs a virtual patching manager for one endpoint.
func NewManager(hostID, stateDir, serverAddr string, onEvent func(common.VirtualPatchEventPayload)) *Manager {
	return &Manager{
		hostID:       hostID,
		stateDir:     stateDir,
		proxies:      make(map[string]*HTTPShieldProxy),
		proxyConfigs: make(map[string]string),
		netExecutor:  NewNetShieldExecutor(serverAddr),
		onEvent:      onEvent,
	}
}

func (m *Manager) rulesFilePath() string {
	if strings.TrimSpace(m.stateDir) == "" {
		return ""
	}
	return filepath.Join(m.stateDir, "vpatch_rules.json")
}

// LoadPersisted loads previously synced virtual patch rules from disk.
func (m *Manager) LoadPersisted() common.VirtualPatchStatusReport {
	path := m.rulesFilePath()
	if path == "" {
		return m.Status()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return m.Status()
	}
	var rules []common.VirtualPatchRule
	if err := json.Unmarshal(raw, &rules); err != nil {
		return m.Status()
	}
	return m.SyncRules(rules)
}

func (m *Manager) persistRulesLocked(rules []common.VirtualPatchRule) {
	path := m.rulesFilePath()
	if path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o700)
	if raw, err := json.MarshalIndent(rules, "", "  "); err == nil {
		_ = os.WriteFile(path, raw, 0o600)
	}
}

func (m *Manager) handleEvent(ev common.VirtualPatchEventPayload) {
	switch ev.ActionTaken {
	case "blocked", "contained":
		m.blockedCount.Add(1)
	case "rate_limited":
		m.rateLimitedCount.Add(1)
		m.blockedCount.Add(1)
	case "detected":
		m.detectedCount.Add(1)
	}
	if m.onEvent != nil {
		m.onEvent(ev)
	}
}

// SyncRules reconciles all HTTP reverse proxies and OS firewall rules to match
// the supplied desired rule set.
func (m *Manager) SyncRules(rules []common.VirtualPatchRule) common.VirtualPatchStatusReport {
	m.mu.Lock()
	defer m.mu.Unlock()

	var errs []string
	desiredProxies := make(map[string]common.VirtualPatchRule)
	desiredFingerprints := make(map[string]string)

	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if r.HTTPShield != nil && strings.TrimSpace(r.HTTPShield.ListenAddr) != "" && strings.TrimSpace(r.HTTPShield.UpstreamAddr) != "" {
			fpBytes, _ := json.Marshal(r)
			desiredProxies[r.ID] = r
			desiredFingerprints[r.ID] = string(fpBytes)
		}
	}

	// Stop proxies that were removed, disabled, or changed.
	for id, proxy := range m.proxies {
		newFP, keep := desiredFingerprints[id]
		if !keep || m.proxyConfigs[id] != newFP {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = proxy.Close(ctx)
			cancel()
			delete(m.proxies, id)
			delete(m.proxyConfigs, id)
		}
	}

	// Start new or updated proxies.
	for id, r := range desiredProxies {
		if _, running := m.proxies[id]; running {
			continue
		}
		proxy, err := StartHTTPShieldProxy(r, m.handleEvent)
		if err != nil {
			errs = append(errs, fmt.Sprintf("proxy %s: %v", id, err))
			continue
		}
		m.proxies[id] = proxy
		m.proxyConfigs[id] = desiredFingerprints[id]
	}

	// Reconcile OS-level network shields.
	netApplied, netErrs := m.netExecutor.Apply(rules)
	m.activeNetRules = netApplied
	errs = append(errs, netErrs...)

	m.rules = append([]common.VirtualPatchRule(nil), rules...)
	m.lastErrors = errs
	m.updatedAt = time.Now().Unix()
	m.persistRulesLocked(m.rules)

	return m.statusLocked()
}

// ProxyAddr returns the bound address of a running HTTP shield proxy, if any.
func (m *Manager) ProxyAddr(ruleID string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.proxies[ruleID]
	if !ok {
		return "", false
	}
	return p.Addr(), true
}

// Status returns the current endpoint virtual patching status report.
func (m *Manager) Status() common.VirtualPatchStatusReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

func (m *Manager) statusLocked() common.VirtualPatchStatusReport {
	activeRules := 0
	for _, r := range m.rules {
		if r.Enabled {
			activeRules++
		}
	}
	return common.VirtualPatchStatusReport{
		HostID:           m.hostID,
		ActiveRules:      activeRules,
		ActiveProxies:    len(m.proxies),
		ActiveNetRules:   m.activeNetRules,
		BlockedCount:     m.blockedCount.Load(),
		DetectedCount:    m.detectedCount.Load(),
		RateLimitedCount: m.rateLimitedCount.Load(),
		Errors:           append([]string(nil), m.lastErrors...),
		UpdatedAt:        m.updatedAt,
	}
}

// Shutdown gracefully stops all running HTTP shield proxies and cleans up firewall rules.
func (m *Manager) Shutdown(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, proxy := range m.proxies {
		_ = proxy.Close(ctx)
		delete(m.proxies, id)
		delete(m.proxyConfigs, id)
	}
	if m.netExecutor != nil {
		m.netExecutor.CleanupAll()
	}
	m.activeNetRules = 0
}
