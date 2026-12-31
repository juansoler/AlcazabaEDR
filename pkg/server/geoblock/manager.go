package geoblock

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/common"
)

const (
	defaultZoneBaseURL = "https://www.ipdeny.com/ipblocks/data/aggregated"
	defaultZoneTTL     = 24 * time.Hour
	maxZoneBytes       = 4 << 20 // 4 MiB per country file
)

// Policy defines a per-host (or fleet-wide "*") Geo-IP country blocking rule.
type Policy struct {
	ID           string   `json:"id"`
	HostID       string   `json:"host_id"`       // "*" for all hosts or specific host_id
	CountryCodes []string `json:"country_codes"` // ISO-3166 alpha-2 uppercase
	Direction    string   `json:"direction"`     // "in" | "out" | "both"
	Port         int      `json:"port"`          // 0 = all ports
	Protocol     string   `json:"protocol"`      // "any" | "tcp" | "udp"
	Enabled      bool     `json:"enabled"`
	CIDRCount    int      `json:"cidr_count"`
	UpdatedAt    int64    `json:"updated_at"`
}

// Manager persists Geo-IP blocking policies, caches aggregated country CIDR
// zone files, and emits standard VirtualPatchRule entries pushed to agents.
type Manager struct {
	mu          sync.RWMutex
	dataDir     string
	zoneBaseURL string
	zoneTTL     time.Duration
	httpClient  *http.Client
	policies    map[string]*Policy
	zoneCache   map[string][]string
}

// NewManager creates a Geo-IP blocking manager storing state under dataDir.
func NewManager(dataDir string) *Manager {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = "data"
	}
	m := &Manager{
		dataDir:     dataDir,
		zoneBaseURL: defaultZoneBaseURL,
		zoneTTL:     defaultZoneTTL,
		httpClient:  &http.Client{Timeout: 20 * time.Second},
		policies:    make(map[string]*Policy),
		zoneCache:   make(map[string][]string),
	}
	m.loadPolicies()
	return m
}

// SetZoneBaseURL overrides the CIDR zone download base URL (used in tests or mirrors).
func (m *Manager) SetZoneBaseURL(baseURL string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.zoneBaseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
}

func (m *Manager) policiesPath() string {
	return filepath.Join(m.dataDir, "geoblock_policies.json")
}

func (m *Manager) zoneFilePath(cc string) string {
	return filepath.Join(m.dataDir, "geoblock", strings.ToLower(cc)+".zone")
}

func (m *Manager) loadPolicies() {
	raw, err := os.ReadFile(m.policiesPath())
	if err != nil {
		return
	}
	var list []Policy
	if err := json.Unmarshal(raw, &list); err != nil {
		return
	}
	for i := range list {
		p := list[i]
		if p.ID != "" {
			cp := p
			m.policies[p.ID] = &cp
		}
	}
}

func (m *Manager) savePoliciesLocked() error {
	if err := os.MkdirAll(m.dataDir, 0o700); err != nil {
		return m.fallbackSavePoliciesLocked(err)
	}
	list := make([]Policy, 0, len(m.policies))
	for _, p := range m.policies {
		list = append(list, *p)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].UpdatedAt > list[j].UpdatedAt
	})
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return fmt.Errorf("geoblock marshal: %w", err)
	}
	if err := os.WriteFile(m.policiesPath(), raw, 0o600); err != nil {
		return m.fallbackSavePoliciesLocked(err)
	}
	return nil
}

func (m *Manager) fallbackSavePoliciesLocked(origErr error) error {
	if !os.IsPermission(origErr) {
		return fmt.Errorf("geoblock write: %w", origErr)
	}
	fallbackDir := filepath.Join(os.TempDir(), "sentinel-geoblock")
	if err := os.MkdirAll(fallbackDir, 0o700); err != nil {
		return fmt.Errorf("geoblock write: %w (fallback mkdir failed: %v)", origErr, err)
	}
	log.Printf("geoblock: %s is not writable (%v); falling back to %s", m.dataDir, origErr, fallbackDir)
	m.dataDir = fallbackDir
	list := make([]Policy, 0, len(m.policies))
	for _, p := range m.policies {
		list = append(list, *p)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].UpdatedAt > list[j].UpdatedAt
	})
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return fmt.Errorf("geoblock marshal: %w", err)
	}
	if err := os.WriteFile(m.policiesPath(), raw, 0o600); err != nil {
		return fmt.Errorf("geoblock fallback write: %w", err)
	}
	return nil
}

// CreateOrUpdate validates a policy, resolves its country CIDRs, persists it,
// and returns the saved Policy.
func (m *Manager) CreateOrUpdate(ctx context.Context, p Policy) (Policy, error) {
	p.HostID = strings.TrimSpace(p.HostID)
	if p.HostID == "" {
		return Policy{}, fmt.Errorf("host_id is required ('*' for all hosts)")
	}
	if len(p.CountryCodes) == 0 {
		return Policy{}, fmt.Errorf("at least one country code is required")
	}

	seen := make(map[string]bool)
	normCC := make([]string, 0, len(p.CountryCodes))
	for _, raw := range p.CountryCodes {
		cc, ok := NormalizeCountryCode(raw)
		if !ok {
			return Policy{}, fmt.Errorf("invalid ISO country code: %q", raw)
		}
		if !seen[cc] {
			seen[cc] = true
			normCC = append(normCC, cc)
		}
	}
	sort.Strings(normCC)
	p.CountryCodes = normCC

	dir := strings.ToLower(strings.TrimSpace(p.Direction))
	if dir != "in" && dir != "out" && dir != "both" {
		dir = "in"
	}
	p.Direction = dir

	proto := strings.ToLower(strings.TrimSpace(p.Protocol))
	if proto != "tcp" && proto != "udp" && proto != "any" {
		proto = "any"
	}
	p.Protocol = proto

	if p.Port < 0 || p.Port > 65535 {
		return Policy{}, fmt.Errorf("invalid port: %d", p.Port)
	}
	p.Enabled = true
	p.UpdatedAt = time.Now().Unix()

	// Resolve all country zones before persisting.
	totalCIDRs := 0
	for _, cc := range p.CountryCodes {
		cidrs, err := m.LoadCountryCIDRs(ctx, cc)
		if err != nil {
			return Policy{}, fmt.Errorf("failed to fetch CIDRs for %s: %w", cc, err)
		}
		totalCIDRs += len(cidrs)
	}
	p.CIDRCount = totalCIDRs

	if p.ID == "" {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d|%s", p.HostID, strings.Join(p.CountryCodes, ","), p.Direction, p.Port, p.Protocol)))
		p.ID = "geo_" + hex.EncodeToString(h[:6])
	}

	m.mu.Lock()
	cp := p
	m.policies[p.ID] = &cp
	err := m.savePoliciesLocked()
	m.mu.Unlock()
	if err != nil {
		return Policy{}, err
	}
	return p, nil
}

// Delete removes a policy by ID and returns the affected hostID ("*" or specific host).
func (m *Manager) Delete(id string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.policies[id]
	if !ok {
		return "", false
	}
	hostID := p.HostID
	delete(m.policies, id)
	_ = m.savePoliciesLocked()
	return hostID, true
}

// ListPolicies returns all configured Geo-IP policies.
func (m *Manager) ListPolicies() []Policy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Policy, 0, len(m.policies))
	for _, p := range m.policies {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt > out[j].UpdatedAt
	})
	return out
}

// LoadCountryCIDRs returns cached or freshly downloaded public IPv4 CIDRs for cc.
func (m *Manager) LoadCountryCIDRs(ctx context.Context, cc string) ([]string, error) {
	norm, ok := NormalizeCountryCode(cc)
	if !ok {
		return nil, fmt.Errorf("invalid country code %q", cc)
	}

	m.mu.RLock()
	cached := m.zoneCache[norm]
	baseURL := m.zoneBaseURL
	m.mu.RUnlock()
	if len(cached) > 0 {
		return cached, nil
	}

	zonePath := m.zoneFilePath(norm)
	if info, err := os.Stat(zonePath); err == nil && time.Since(info.ModTime()) < m.zoneTTL {
		if raw, err := os.ReadFile(zonePath); err == nil {
			cidrs := parseSafeZoneCIDRs(string(raw))
			if len(cidrs) > 0 {
				m.mu.Lock()
				m.zoneCache[norm] = cidrs
				m.mu.Unlock()
				return cidrs, nil
			}
		}
	}

	url := fmt.Sprintf("%s/%s-aggregated.zone", baseURL, strings.ToLower(norm))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		// Fall back to stale local cache if available.
		if raw, rErr := os.ReadFile(zonePath); rErr == nil {
			cidrs := parseSafeZoneCIDRs(string(raw))
			if len(cidrs) > 0 {
				return cidrs, nil
			}
		}
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("zone server HTTP %d for %s", resp.StatusCode, norm)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxZoneBytes))
	if err != nil {
		return nil, err
	}
	cidrs := parseSafeZoneCIDRs(string(raw))
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("no valid public CIDRs returned for %s", norm)
	}

	_ = os.MkdirAll(filepath.Dir(zonePath), 0o700)
	_ = os.WriteFile(zonePath, []byte(strings.Join(cidrs, "\n")+"\n"), 0o600)

	m.mu.Lock()
	m.zoneCache[norm] = cidrs
	m.mu.Unlock()
	return cidrs, nil
}

// RulesForHost returns active Geo-IP VirtualPatchRule entries targeting hostID (or "*").
func (m *Manager) RulesForHost(hostID string) []common.VirtualPatchRule {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	var matching []Policy
	for _, p := range m.policies {
		if !p.Enabled {
			continue
		}
		if p.HostID == "*" || strings.EqualFold(p.HostID, hostID) {
			matching = append(matching, *p)
		}
	}
	m.mu.RUnlock()

	var rules []common.VirtualPatchRule
	for _, p := range matching {
		seen := make(map[string]bool)
		var cidrs []string
		for _, cc := range p.CountryCodes {
			list, err := m.LoadCountryCIDRs(context.Background(), cc)
			if err != nil {
				continue
			}
			for _, c := range list {
				if !seen[c] {
					seen[c] = true
					cidrs = append(cidrs, c)
				}
			}
		}
		if len(cidrs) == 0 {
			continue
		}
		name := fmt.Sprintf("Geo-Bloqueo (%s)", strings.Join(p.CountryCodes, ", "))
		if p.Port > 0 {
			name = fmt.Sprintf("Geo-Bloqueo %s puerto %d", strings.Join(p.CountryCodes, ","), p.Port)
		}
		var targets []string
		if p.HostID != "*" {
			targets = []string{p.HostID}
		}
		rules = append(rules, common.VirtualPatchRule{
			ID:          "geo-" + p.ID,
			Name:        name,
			ShieldKind:  "compensating_guard",
			Severity:    "high",
			Category:    "network_port",
			Description: fmt.Sprintf("Bloqueo de rangos IP por país (%s) en dirección %s.", strings.Join(p.CountryCodes, ", "), p.Direction),
			Enabled:     true,
			Mode:        "enforce",
			TargetHosts: targets,
			NetworkShield: &common.NetworkShieldConfig{
				Port:         p.Port,
				Protocol:     p.Protocol,
				Direction:    p.Direction,
				Action:       "block_cidrs",
				BlockedCIDRs: cidrs,
				CountryCodes: p.CountryCodes,
			},
			UpdatedAt: p.UpdatedAt,
		})
	}
	return rules
}

func parseSafeZoneCIDRs(content string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		prefix, err := netip.ParsePrefix(line)
		if err != nil {
			continue
		}
		addr := prefix.Addr()
		// Never allow blocking private, loopback, link-local, or unspecified networks.
		if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
			continue
		}
		if prefix.Bits() == 0 {
			continue
		}
		c := prefix.Masked().String()
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}
