package fleet

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"sentinel/pkg/agent/posture"
	"sentinel/pkg/server/enrichment"
)

// CachedInventory holds the last collected software inventory + CVEs for a host.
type CachedInventory struct {
	HostID          string                            `json:"host_id"`
	Hostname        string                            `json:"hostname,omitempty"`
	OS              string                            `json:"os,omitempty"`
	CollectedAt     int64                             `json:"collected_at"`
	Packages        []posture.PackageInfo             `json:"packages"`
	Vulnerabilities []enrichment.PackageVulnerability `json:"vulnerabilities,omitempty"`
}

// SoftwarePolicy defines a prohibited app or minimum version requirement.
type SoftwarePolicy struct {
	ID                 string   `json:"id"`
	Name               string   `json:"name"`
	Description        string   `json:"description,omitempty"`
	Enabled            bool     `json:"enabled"`
	Type               string   `json:"type"` // "prohibited" | "min_version"
	MatchPattern       string   `json:"match_pattern"`
	MinVersion         string   `json:"min_version,omitempty"`
	Severity           string   `json:"severity"` // "low", "medium", "high", "critical"
	GroupIDs           []string `json:"group_ids,omitempty"`
	PreferredPackageID string   `json:"preferred_package_id,omitempty"`
	CreatedAt          int64    `json:"created_at"`
	UpdatedAt          int64    `json:"updated_at"`
}

// PolicyViolation represents a single host+package violating a SoftwarePolicy.
type PolicyViolation struct {
	PolicyID           string              `json:"policy_id"`
	PolicyName         string              `json:"policy_name"`
	PolicyType         string              `json:"policy_type"`
	Severity           string              `json:"severity"`
	MinVersion         string              `json:"min_version,omitempty"`
	PreferredPackageID string              `json:"preferred_package_id,omitempty"`
	HostID             string              `json:"host_id"`
	Hostname           string              `json:"hostname"`
	OS                 string              `json:"os"`
	Package            posture.PackageInfo `json:"package"`
	DetectedAt         int64               `json:"detected_at"`
}

// FleetAppHostEntry represents one installation of an app on a specific host.
type FleetAppHostEntry struct {
	HostID               string `json:"host_id"`
	Hostname             string `json:"hostname"`
	OS                   string `json:"os"`
	Version              string `json:"version"`
	Source               string `json:"source,omitempty"`
	Publisher            string `json:"publisher,omitempty"`
	PackageID            string `json:"package_id,omitempty"`
	ProductCode          string `json:"product_code,omitempty"`
	UninstallString      string `json:"uninstall_string,omitempty"`
	QuietUninstallString string `json:"quiet_uninstall_string,omitempty"`
}

// AggregatedApp groups identical software names across multiple hosts.
type AggregatedApp struct {
	Name      string              `json:"name"`
	Ecosystem string              `json:"ecosystem"`
	Publisher string              `json:"publisher,omitempty"`
	HostCount int                 `json:"host_count"`
	Versions  []string            `json:"versions"`
	Hosts     []FleetAppHostEntry `json:"hosts"`
}

func (m *Manager) saveInventoriesLocked() error {
	list := make([]*CachedInventory, 0, len(m.inventories))
	for _, inv := range m.inventories {
		list = append(list, inv)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].HostID < list[j].HostID
	})
	return writeJSONFile(filepath.Join(m.baseDir, "inventories.json"), list)
}

func (m *Manager) savePoliciesLocked() error {
	list := make([]*SoftwarePolicy, 0, len(m.policies))
	for _, p := range m.policies {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAt < list[j].CreatedAt
	})
	return writeJSONFile(filepath.Join(m.baseDir, "policies.json"), list)
}

func (m *Manager) SetInventory(inv CachedInventory) error {
	if inv.HostID == "" {
		return fmt.Errorf("host_id is required")
	}
	if inv.CollectedAt == 0 {
		inv.CollectedAt = time.Now().Unix()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := inv
	cp.Packages = append([]posture.PackageInfo(nil), inv.Packages...)
	cp.Vulnerabilities = append([]enrichment.PackageVulnerability(nil), inv.Vulnerabilities...)
	m.inventories[inv.HostID] = &cp
	return m.saveInventoriesLocked()
}

func (m *Manager) GetInventory(hostID string) (CachedInventory, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	inv, ok := m.inventories[hostID]
	if !ok {
		return CachedInventory{}, false
	}
	cp := *inv
	cp.Packages = append([]posture.PackageInfo(nil), inv.Packages...)
	cp.Vulnerabilities = append([]enrichment.PackageVulnerability(nil), inv.Vulnerabilities...)
	return cp, true
}

func (m *Manager) ListInventories() []CachedInventory {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]CachedInventory, 0, len(m.inventories))
	for _, inv := range m.inventories {
		cp := *inv
		cp.Packages = append([]posture.PackageInfo(nil), inv.Packages...)
		cp.Vulnerabilities = append([]enrichment.PackageVulnerability(nil), inv.Vulnerabilities...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].HostID < out[j].HostID
	})
	return out
}

func (m *Manager) ListPolicies() []SoftwarePolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]SoftwarePolicy, 0, len(m.policies))
	for _, p := range m.policies {
		cp := *p
		cp.GroupIDs = append([]string(nil), p.GroupIDs...)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}

func (m *Manager) CreatePolicy(p SoftwarePolicy) (SoftwarePolicy, error) {
	p.Name = strings.TrimSpace(p.Name)
	p.MatchPattern = strings.TrimSpace(p.MatchPattern)
	p.Type = strings.ToLower(strings.TrimSpace(p.Type))
	if p.Name == "" || p.MatchPattern == "" {
		return SoftwarePolicy{}, fmt.Errorf("policy name and match_pattern are required")
	}
	switch p.Type {
	case "prohibited", "min_version":
	default:
		return SoftwarePolicy{}, fmt.Errorf("policy type must be prohibited or min_version")
	}
	if p.Type == "min_version" && strings.TrimSpace(p.MinVersion) == "" {
		return SoftwarePolicy{}, fmt.Errorf("min_version is required for min_version policy")
	}
	if p.Severity == "" {
		p.Severity = "high"
	}
	now := time.Now().Unix()
	if p.ID == "" {
		p.ID = newID("pol")
	}
	p.GroupIDs = dedupStrings(p.GroupIDs)
	p.CreatedAt = now
	p.UpdatedAt = now

	m.mu.Lock()
	defer m.mu.Unlock()
	cp := p
	m.policies[p.ID] = &cp
	if err := m.savePoliciesLocked(); err != nil {
		return SoftwarePolicy{}, err
	}
	return p, nil
}

func (m *Manager) UpdatePolicy(id string, upd SoftwarePolicy) (SoftwarePolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.policies[id]
	if !ok {
		return SoftwarePolicy{}, fmt.Errorf("policy %q not found", id)
	}
	if name := strings.TrimSpace(upd.Name); name != "" {
		p.Name = name
	}
	p.Description = upd.Description
	p.Enabled = upd.Enabled
	if pat := strings.TrimSpace(upd.MatchPattern); pat != "" {
		p.MatchPattern = pat
	}
	if upd.Type == "prohibited" || upd.Type == "min_version" {
		p.Type = upd.Type
	}
	if upd.MinVersion != "" {
		p.MinVersion = upd.MinVersion
	}
	if upd.Severity != "" {
		p.Severity = upd.Severity
	}
	if upd.GroupIDs != nil {
		p.GroupIDs = dedupStrings(upd.GroupIDs)
	}
	if upd.PreferredPackageID != "" {
		p.PreferredPackageID = upd.PreferredPackageID
	}
	p.UpdatedAt = time.Now().Unix()
	if err := m.savePoliciesLocked(); err != nil {
		return SoftwarePolicy{}, err
	}
	cp := *p
	cp.GroupIDs = append([]string(nil), p.GroupIDs...)
	return cp, nil
}

func (m *Manager) DeletePolicy(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.policies[id]; !ok {
		return fmt.Errorf("policy %q not found", id)
	}
	delete(m.policies, id)
	return m.savePoliciesLocked()
}

// CompareVersions compares two dotted version strings numerically segment by segment.
// Returns -1 if a < b, 0 if a == b, 1 if a > b.
func CompareVersions(a, b string) int {
	aParts := splitVersionSegments(a)
	bParts := splitVersionSegments(b)
	maxLen := len(aParts)
	if len(bParts) > maxLen {
		maxLen = len(bParts)
	}
	for i := 0; i < maxLen; i++ {
		var av, bv int
		if i < len(aParts) {
			av = aParts[i]
		}
		if i < len(bParts) {
			bv = bParts[i]
		}
		if av < bv {
			return -1
		}
		if av > bv {
			return 1
		}
	}
	return 0
}

func splitVersionSegments(v string) []int {
	v = strings.TrimSpace(v)
	// Strip epoch like "2:" and Debian/RPM revision suffixes after '-' or '~' for base comparison if needed.
	if idx := strings.IndexByte(v, ':'); idx != -1 {
		v = v[idx+1:]
	}
	fields := strings.FieldsFunc(v, func(r rune) bool {
		return r == '.' || r == '-' || r == '_' || r == '~' || r == '+'
	})
	out := make([]int, 0, len(fields))
	for _, f := range fields {
		digits := strings.Builder{}
		for _, r := range f {
			if r >= '0' && r <= '9' {
				digits.WriteRune(r)
			} else {
				break
			}
		}
		if digits.Len() > 0 {
			if n, err := strconv.Atoi(digits.String()); err == nil {
				out = append(out, n)
			}
		}
	}
	return out
}

func matchesPackagePattern(pattern string, pkg posture.PackageInfo) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	if pat == "" {
		return false
	}
	name := strings.ToLower(pkg.Name)
	pkgID := strings.ToLower(pkg.PackageID)
	if strings.ContainsAny(pat, "*?") {
		if ok, _ := filepath.Match(pat, name); ok {
			return true
		}
		if pkgID != "" {
			if ok, _ := filepath.Match(pat, pkgID); ok {
				return true
			}
		}
		return false
	}
	return strings.Contains(name, pat) || (pkgID != "" && strings.Contains(pkgID, pat))
}

func (m *Manager) hostInAnyGroupLocked(hostID string, groupIDs []string) bool {
	if len(groupIDs) == 0 {
		return true
	}
	for _, gid := range groupIDs {
		g, ok := m.groups[gid]
		if !ok {
			continue
		}
		for _, h := range g.HostIDs {
			if h == hostID {
				return true
			}
		}
	}
	return false
}

// EvaluatePolicies evaluates all enabled software policies against all cached inventories.
func (m *Manager) EvaluatePolicies() []PolicyViolation {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.evaluateLocked("")
}

// EvaluateHostPolicies evaluates all enabled software policies for a single host.
func (m *Manager) EvaluateHostPolicies(hostID string) []PolicyViolation {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.evaluateLocked(hostID)
}

func (m *Manager) evaluateLocked(onlyHostID string) []PolicyViolation {
	now := time.Now().Unix()
	var violations []PolicyViolation
	for _, inv := range m.inventories {
		if inv == nil || (onlyHostID != "" && inv.HostID != onlyHostID) {
			continue
		}
		hostname := inv.Hostname
		if hostname == "" {
			hostname = inv.HostID
		}
		for _, pol := range m.policies {
			if pol == nil || !pol.Enabled {
				continue
			}
			if !m.hostInAnyGroupLocked(inv.HostID, pol.GroupIDs) {
				continue
			}
			for _, pkg := range inv.Packages {
				if !matchesPackagePattern(pol.MatchPattern, pkg) {
					continue
				}
				violated := false
				switch pol.Type {
				case "prohibited":
					violated = true
				case "min_version":
					if CompareVersions(pkg.Version, pol.MinVersion) < 0 {
						violated = true
					}
				}
				if violated {
					violations = append(violations, PolicyViolation{
						PolicyID:           pol.ID,
						PolicyName:         pol.Name,
						PolicyType:         pol.Type,
						Severity:           pol.Severity,
						MinVersion:         pol.MinVersion,
						PreferredPackageID: pol.PreferredPackageID,
						HostID:             inv.HostID,
						Hostname:           hostname,
						OS:                 inv.OS,
						Package:            pkg,
						DetectedAt:         now,
					})
				}
			}
		}
	}
	return violations
}

// SearchFleetSoftware aggregates installed applications across all cached host inventories.
func (m *Manager) SearchFleetSoftware(query, hostID, groupID string) []AggregatedApp {
	m.mu.RLock()
	defer m.mu.RUnlock()

	q := strings.ToLower(strings.TrimSpace(query))
	var allowedHosts map[string]bool
	if groupID != "" {
		allowedHosts = make(map[string]bool)
		if g, ok := m.groups[groupID]; ok {
			for _, h := range g.HostIDs {
				allowedHosts[h] = true
			}
		}
	}

	byKey := make(map[string]*AggregatedApp)
	versionSets := make(map[string]map[string]bool)

	for _, inv := range m.inventories {
		if inv == nil {
			continue
		}
		if hostID != "" && inv.HostID != hostID {
			continue
		}
		if allowedHosts != nil && !allowedHosts[inv.HostID] {
			continue
		}
		hostname := inv.Hostname
		if hostname == "" {
			hostname = inv.HostID
		}
		for _, pkg := range inv.Packages {
			if q != "" && !strings.Contains(strings.ToLower(pkg.Name), q) && !strings.Contains(strings.ToLower(pkg.Publisher), q) {
				continue
			}
			key := strings.ToLower(pkg.Name) + "|" + strings.ToLower(pkg.Ecosystem)
			agg, ok := byKey[key]
			if !ok {
				agg = &AggregatedApp{
					Name:      pkg.Name,
					Ecosystem: pkg.Ecosystem,
					Publisher: pkg.Publisher,
				}
				byKey[key] = agg
				versionSets[key] = make(map[string]bool)
			}
			if agg.Publisher == "" && pkg.Publisher != "" {
				agg.Publisher = pkg.Publisher
			}
			agg.Hosts = append(agg.Hosts, FleetAppHostEntry{
				HostID:               inv.HostID,
				Hostname:             hostname,
				OS:                   inv.OS,
				Version:              pkg.Version,
				Source:               pkg.Source,
				Publisher:            pkg.Publisher,
				PackageID:            pkg.PackageID,
				ProductCode:          pkg.ProductCode,
				UninstallString:      pkg.UninstallString,
				QuietUninstallString: pkg.QuietUninstallString,
			})
			if pkg.Version != "" && !versionSets[key][pkg.Version] {
				versionSets[key][pkg.Version] = true
				agg.Versions = append(agg.Versions, pkg.Version)
			}
		}
	}

	out := make([]AggregatedApp, 0, len(byKey))
	for _, agg := range byKey {
		agg.HostCount = len(agg.Hosts)
		sort.Strings(agg.Versions)
		out = append(out, *agg)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HostCount != out[j].HostCount {
			return out[i].HostCount > out[j].HostCount
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}
