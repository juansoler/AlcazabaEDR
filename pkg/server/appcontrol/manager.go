package appcontrol

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/agent/trust"
	"sentinel/pkg/common"
)

type persistedState struct {
	Policy       common.AppControlPolicy            `json:"policy"`
	HostPolicies map[string]common.AppControlPolicy `json:"host_policies,omitempty"`
	Events       []common.AppControlEventPayload    `json:"events,omitempty"`
}

// Manager manages fleet-wide and per-host Application Control policies plus
// the recent ring buffer of blocked/audited execution attempts.
type Manager struct {
	mu           sync.RWMutex
	path         string
	policy       common.AppControlPolicy
	hostPolicies map[string]common.AppControlPolicy
	events       []common.AppControlEventPayload
	maxEvents    int
}

// NewManager creates a Manager backed by <dataDir>/appcontrol_state.json.
func NewManager(dataDir string) *Manager {
	path := ""
	if strings.TrimSpace(dataDir) != "" {
		path = filepath.Join(dataDir, "appcontrol_state.json")
	}
	m := &Manager{
		path:         path,
		policy:       common.DefaultAppControlPolicy(),
		hostPolicies: make(map[string]common.AppControlPolicy),
		maxEvents:    5000,
	}
	m.load()
	return m
}

func (m *Manager) GetPolicyTimeForTest() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.policy.UpdatedAt > 0 {
		return time.Unix(m.policy.UpdatedAt, 0)
	}
	return time.Now()
}

// GetPolicy returns the global Application Control policy.
func (m *Manager) GetPolicy() common.AppControlPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.policy
}

// SetPolicy validates, increments version, persists, and updates the global policy.
func (m *Manager) SetPolicy(p common.AppControlPolicy) (common.AppControlPolicy, error) {
	if !common.IsValidAppControlMode(p.Mode) {
		return common.AppControlPolicy{}, errors.New("invalid appcontrol mode")
	}
	m.mu.Lock()
	p.Version = m.policy.Version + 1
	p.UpdatedAt = time.Now().Unix()
	m.policy = p
	m.saveLocked()
	m.mu.Unlock()
	return p, nil
}

// SetHostPolicy stores an override policy for a specific host.
func (m *Manager) SetHostPolicy(hostID string, p common.AppControlPolicy) (common.AppControlPolicy, error) {
	hostID = strings.TrimSpace(hostID)
	if hostID == "" {
		return common.AppControlPolicy{}, errors.New("host_id is required")
	}
	if !common.IsValidAppControlMode(p.Mode) {
		return common.AppControlPolicy{}, errors.New("invalid appcontrol mode")
	}
	m.mu.Lock()
	cur := m.hostPolicies[hostID]
	p.Version = cur.Version + 1
	p.UpdatedAt = time.Now().Unix()
	m.hostPolicies[hostID] = p
	m.saveLocked()
	m.mu.Unlock()
	return p, nil
}

// EffectivePolicy returns the host override if present, otherwise the global policy.
func (m *Manager) EffectivePolicy(hostID string) common.AppControlPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if hp, ok := m.hostPolicies[strings.TrimSpace(hostID)]; ok {
		return hp
	}
	return m.policy
}

// RecordEvent appends an endpoint block/audit event to the bounded history.
func (m *Manager) RecordEvent(ev common.AppControlEventPayload) {
	if ev.Timestamp == 0 {
		ev.Timestamp = time.Now().Unix()
	}
	m.mu.Lock()
	m.events = append(m.events, ev)
	if len(m.events) > m.maxEvents {
		m.events = m.events[len(m.events)-m.maxEvents:]
	}
	m.saveLocked()
	m.mu.Unlock()
}

// ListEvents returns recent events newest-first, optionally filtered by hostID.
func (m *Manager) ListEvents(hostID string, limit int) []common.AppControlEventPayload {
	if limit <= 0 || limit > m.maxEvents {
		limit = 100
	}
	hostID = strings.TrimSpace(hostID)
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]common.AppControlEventPayload, 0, min(len(m.events), limit))
	for i := len(m.events) - 1; i >= 0 && len(out) < limit; i-- {
		if hostID != "" && !strings.EqualFold(m.events[i].HostID, hostID) {
			continue
		}
		out = append(out, m.events[i])
	}
	return out
}

// Approve adds a hash, publisher, path, or process name to the global allowlist
// and removes any conflicting denylist entry for hashes or names.
func (m *Manager) Approve(kind, value string) (common.AppControlPolicy, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return common.AppControlPolicy{}, errors.New("value is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.policy
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "sha256", "hash":
		v := strings.ToLower(value)
		p.AllowedHashes = appendUniqueFold(p.AllowedHashes, v)
		p.BlockedHashes = removeFold(p.BlockedHashes, v)
		for hostID, hp := range m.hostPolicies {
			hp.BlockedHashes = removeFold(hp.BlockedHashes, v)
			hp.AllowedHashes = appendUniqueFold(hp.AllowedHashes, v)
			hp.Version++
			hp.UpdatedAt = time.Now().Unix()
			m.hostPolicies[hostID] = hp
		}
	case "publisher", "signer":
		p.TrustedPublishers = appendUniqueFold(p.TrustedPublishers, value)
	case "path":
		p.AllowedPaths = appendUniqueFold(p.AllowedPaths, value)
	case "name":
		p.AllowedNames = appendUniqueFold(p.AllowedNames, value)
		p.BlockedNames = removeFold(p.BlockedNames, value)
		for hostID, hp := range m.hostPolicies {
			hp.BlockedNames = removeFold(hp.BlockedNames, value)
			hp.AllowedNames = appendUniqueFold(hp.AllowedNames, value)
			hp.Version++
			hp.UpdatedAt = time.Now().Unix()
			m.hostPolicies[hostID] = hp
		}
	default:
		return common.AppControlPolicy{}, errors.New("invalid approve kind (expected sha256, publisher, path, or name)")
	}
	p.Version++
	p.UpdatedAt = time.Now().Unix()
	m.policy = p
	m.saveLocked()
	return p, nil
}

// Block adds a hash or process name to the global denylist.
func (m *Manager) Block(kind, value string) (common.AppControlPolicy, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return common.AppControlPolicy{}, errors.New("value is required")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.policy
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "sha256", "hash":
		p.BlockedHashes = appendUniqueFold(p.BlockedHashes, strings.ToLower(value))
	case "name":
		p.BlockedNames = appendUniqueFold(p.BlockedNames, value)
	default:
		return common.AppControlPolicy{}, errors.New("invalid block kind (expected sha256 or name)")
	}
	p.Version++
	p.UpdatedAt = time.Now().Unix()
	m.policy = p
	m.saveLocked()
	return p, nil
}

// BlockApp adds executable names and SHA-256 hashes to the denylist across the
// global policy and every host override policy, removing matching entries from
// AllowedNames, AllowedHashes, and BaselineEntries.
func (m *Manager) BlockApp(names, hashes []string) (common.AppControlPolicy, int) {
	normNames := make([]string, 0, len(names))
	seenNames := make(map[string]bool)
	for _, n := range names {
		v := strings.ToLower(strings.TrimSpace(n))
		if v == "" || seenNames[v] {
			continue
		}
		seenNames[v] = true
		normNames = append(normNames, v)
	}
	normHashes := make([]string, 0, len(hashes))
	seenHashes := make(map[string]bool)
	for _, h := range hashes {
		v := strings.ToLower(strings.TrimSpace(h))
		if v == "" || seenHashes[v] {
			continue
		}
		seenHashes[v] = true
		normHashes = append(normHashes, v)
	}
	if len(normNames) == 0 && len(normHashes) == 0 {
		return m.GetPolicy(), 0
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	added := applyBlockAppToPolicy(&m.policy, normNames, normHashes, seenNames, seenHashes)
	changed := added > 0
	for hostID, hp := range m.hostPolicies {
		if applyBlockAppToPolicy(&hp, normNames, normHashes, seenNames, seenHashes) > 0 {
			m.hostPolicies[hostID] = hp
			changed = true
		}
	}
	if changed {
		m.saveLocked()
	}
	return m.policy, added
}

func applyBlockAppToPolicy(p *common.AppControlPolicy, names, hashes []string, nameSet, hashSet map[string]bool) int {
	added := 0
	changed := false
	for _, n := range names {
		if !containsFold(p.BlockedNames, n) {
			p.BlockedNames = append(p.BlockedNames, n)
			added++
			changed = true
		}
		if next := removeFold(p.AllowedNames, n); len(next) != len(p.AllowedNames) {
			p.AllowedNames = next
			changed = true
		}
	}
	for _, h := range hashes {
		if !containsFold(p.BlockedHashes, h) {
			p.BlockedHashes = append(p.BlockedHashes, h)
			added++
			changed = true
		}
		if next := removeFold(p.AllowedHashes, h); len(next) != len(p.AllowedHashes) {
			p.AllowedHashes = next
			changed = true
		}
	}
	if len(p.BaselineEntries) > 0 {
		kept := make([]common.AppControlBaselineEntry, 0, len(p.BaselineEntries))
		for _, e := range p.BaselineEntries {
			base := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(e.Path), `\`, "/")))
			sha := strings.ToLower(strings.TrimSpace(e.SHA256))
			if (sha != "" && hashSet[sha]) || (base != "" && nameSet[base]) {
				changed = true
				continue
			}
			kept = append(kept, e)
		}
		if len(kept) != len(p.BaselineEntries) {
			p.BaselineEntries = kept
		}
	}
	if changed {
		p.Version++
		p.UpdatedAt = time.Now().Unix()
	}
	return added
}

func removeFold(list []string, target string) []string {
	if len(list) == 0 {
		return list
	}
	out := make([]string, 0, len(list))
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(target)) {
			continue
		}
		out = append(out, s)
	}
	return out
}

// the last `hours` (default 24h), deduplicating apps and suggesting allowlist rules.
func (m *Manager) ExportAudit(hours int, hostID string, now time.Time) common.AppControlAuditExport {
	if hours <= 0 {
		hours = 24
	}
	cutoff := now.Add(-time.Duration(hours) * time.Hour).Unix()
	hostID = strings.TrimSpace(hostID)

	m.mu.RLock()
	defer m.mu.RUnlock()

	var windowEvents []common.AppControlEventPayload
	type agg struct {
		app   common.AuditLearnedApp
		hosts map[string]bool
	}
	byKey := make(map[string]*agg)
	pubSet := make(map[string]bool)
	hashSet := make(map[string]bool)
	pathSet := make(map[string]bool)

	for _, ev := range m.events {
		if ev.Timestamp < cutoff {
			continue
		}
		if hostID != "" && !strings.EqualFold(ev.HostID, hostID) {
			continue
		}
		if ev.Action == "hash_updated" {
			continue
		}
		windowEvents = append(windowEvents, ev)

		sha := strings.ToLower(strings.TrimSpace(ev.SHA256))
		key := sha
		if key == "" {
			key = strings.ToLower(strings.TrimSpace(ev.FilePath)) + "|" + strings.ToLower(strings.TrimSpace(ev.ProcessName))
		}
		a, ok := byKey[key]
		if !ok {
			validPublisher := ev.SignedValid && strings.TrimSpace(ev.Signer) != "" && !trust.IsCertificateAuthorityName(ev.Signer)
			recRule := "hash"
			if validPublisher {
				recRule = "publisher"
			} else if sha == "" && ev.FilePath != "" {
				recRule = "path"
			}
			a = &agg{
				app: common.AuditLearnedApp{
					SHA256:          sha,
					ProcessName:     ev.ProcessName,
					FilePath:        ev.FilePath,
					Signer:          ev.Signer,
					SignedValid:     ev.SignedValid,
					Category:        ev.Category,
					FirstSeen:       ev.Timestamp,
					LastSeen:        ev.Timestamp,
					RecommendedRule: recRule,
				},
				hosts: make(map[string]bool),
			}
			byKey[key] = a
		}
		a.app.SeenCount++
		if ev.Timestamp < a.app.FirstSeen {
			a.app.FirstSeen = ev.Timestamp
		}
		if ev.Timestamp > a.app.LastSeen {
			a.app.LastSeen = ev.Timestamp
		}
		if ev.HostID != "" {
			a.hosts[ev.HostID] = true
		}
		if sha != "" {
			hashSet[sha] = true
		}
		if ev.SignedValid && strings.TrimSpace(ev.Signer) != "" && !trust.IsCertificateAuthorityName(ev.Signer) {
			pubSet[strings.TrimSpace(ev.Signer)] = true
		}
		if ev.FilePath != "" && sha == "" && !isEphemeralBuildPath(ev.FilePath) {
			pathSet[ev.FilePath] = true
		}
	}

	apps := make([]common.AuditLearnedApp, 0, len(byKey))
	for _, a := range byKey {
		for h := range a.hosts {
			a.app.Hosts = append(a.app.Hosts, h)
		}
		sort.Strings(a.app.Hosts)
		apps = append(apps, a.app)
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].SeenCount > apps[j].SeenCount })

	return common.AppControlAuditExport{
		ExportedAt:             now.Unix(),
		WindowHours:            hours,
		HostID:                 hostID,
		TotalEvents:            len(windowEvents),
		UniqueApps:             len(apps),
		Apps:                   apps,
		Events:                 windowEvents,
		SuggestedAllowedHashes: sortedMapKeys(hashSet),
		SuggestedPublishers:    sortedMapKeys(pubSet),
		SuggestedPaths:         sortedMapKeys(pathSet),
	}
}

// ApplyLearned merges suggested rules from an audit export JSON into the global policy.
func (m *Manager) ApplyLearned(exp common.AppControlAuditExport, approveHashes, approvePublishers, approvePaths bool) (common.AppControlPolicy, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.policy
	added := 0

	if approveHashes {
		for _, h := range exp.SuggestedAllowedHashes {
			if !containsFold(p.AllowedHashes, h) {
				p.AllowedHashes = append(p.AllowedHashes, strings.ToLower(strings.TrimSpace(h)))
				added++
			}
		}
		for _, app := range exp.Apps {
			if app.SHA256 != "" && !containsFold(p.AllowedHashes, app.SHA256) {
				p.AllowedHashes = append(p.AllowedHashes, strings.ToLower(strings.TrimSpace(app.SHA256)))
				added++
			}
		}
	}
	if approvePublishers {
		for _, pub := range exp.SuggestedPublishers {
			if trust.IsCertificateAuthorityName(pub) {
				continue
			}
			if !containsFold(p.TrustedPublishers, pub) {
				p.TrustedPublishers = append(p.TrustedPublishers, strings.TrimSpace(pub))
				added++
			}
		}
	}
	if approvePaths {
		for _, pt := range exp.SuggestedPaths {
			if isEphemeralBuildPath(pt) {
				continue
			}
			if !containsFold(p.AllowedPaths, pt) {
				p.AllowedPaths = append(p.AllowedPaths, strings.TrimSpace(pt))
				added++
			}
		}
	}

	if added > 0 {
		p.Version++
		p.UpdatedAt = time.Now().Unix()
		m.policy = p
		m.saveLocked()
	}
	return p, added
}

// MergeBaselineReport merges a captured endpoint golden baseline into the global policy.
func (m *Manager) MergeBaselineReport(report common.AppControlBaselineReport) (common.AppControlPolicy, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.policy
	byPath := make(map[string]common.AppControlBaselineEntry, len(p.BaselineEntries))
	for _, e := range p.BaselineEntries {
		byPath[strings.ToLower(strings.ReplaceAll(strings.TrimSpace(e.Path), `\`, "/"))] = e
	}
	added := 0
	for _, e := range report.Entries {
		sha := strings.ToLower(strings.TrimSpace(e.SHA256))
		if sha == "" {
			continue
		}
		key := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(e.Path), `\`, "/"))
		prev, exists := byPath[key]
		if !exists || !strings.EqualFold(prev.SHA256, sha) {
			added++
		}
		e.SHA256 = sha
		byPath[key] = e
		if !containsFold(p.AllowedHashes, sha) {
			p.AllowedHashes = append(p.AllowedHashes, sha)
		}
	}
	p.BaselineEntries = make([]common.AppControlBaselineEntry, 0, len(byPath))
	for _, e := range byPath {
		p.BaselineEntries = append(p.BaselineEntries, e)
	}
	if added > 0 {
		p.Version++
		p.UpdatedAt = time.Now().Unix()
		m.policy = p
		m.saveLocked()
	}
	return p, added
}

// PreauthorizeHash adds a catalog/installer SHA-256 to the global policy and
// every host override policy, removing it from BlockedHashes if present.
// Returns the updated global policy and whether any policy was modified.
func (m *Manager) PreauthorizeHash(sha256 string) (common.AppControlPolicy, bool) {
	sha := strings.ToLower(strings.TrimSpace(sha256))
	if sha == "" {
		return m.GetPolicy(), false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := ensureHashAllowed(&m.policy, sha)
	for hostID, hp := range m.hostPolicies {
		if ensureHashAllowed(&hp, sha) {
			m.hostPolicies[hostID] = hp
			changed = true
		}
	}
	if changed {
		m.saveLocked()
	}
	return m.policy, changed
}

func ensureHashAllowed(p *common.AppControlPolicy, sha string) bool {
	changed := false
	if len(p.BlockedHashes) > 0 {
		filtered := p.BlockedHashes[:0]
		removed := false
		for _, h := range p.BlockedHashes {
			if strings.EqualFold(strings.TrimSpace(h), sha) {
				removed = true
				continue
			}
			filtered = append(filtered, h)
		}
		if removed {
			p.BlockedHashes = append([]string(nil), filtered...)
			changed = true
		}
	}
	if !containsFold(p.AllowedHashes, sha) {
		p.AllowedHashes = append(p.AllowedHashes, sha)
		changed = true
	}
	if changed {
		p.Version++
		p.UpdatedAt = time.Now().Unix()
	}
	return changed
}

// ApplyHashUpdate replaces oldSHA with newSHA when a legitimized app updates legitimately.
func (m *Manager) ApplyHashUpdate(hostID, filePath, oldSHA, newSHA, signer string) (common.AppControlPolicy, bool) {
	return m.UpsertHashUpdate(hostID, filePath, filepath.Base(filePath), oldSHA, newSHA, signer, signer != "", "baseline_update")
}

// UpsertHashUpdate updates an existing baseline entry or inserts a new one
// (for example after a managed Fleet deployment) and allows newSHA in both
// the global policy and any host override policy for hostID.
func (m *Manager) UpsertHashUpdate(hostID, filePath, processName, oldSHA, newSHA, signer string, signedValid bool, source string) (common.AppControlPolicy, bool) {
	newSHA = strings.ToLower(strings.TrimSpace(newSHA))
	if newSHA == "" {
		return m.GetPolicy(), false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := applyHashUpdateToPolicy(&m.policy, hostID, filePath, processName, oldSHA, newSHA, signer, signedValid, source)
	if hostID != "" {
		if hp, ok := m.hostPolicies[strings.TrimSpace(hostID)]; ok {
			if applyHashUpdateToPolicy(&hp, hostID, filePath, processName, oldSHA, newSHA, signer, signedValid, source) {
				m.hostPolicies[strings.TrimSpace(hostID)] = hp
				changed = true
			}
		}
	}
	if changed {
		m.saveLocked()
	}
	return m.policy, changed
}

func applyHashUpdateToPolicy(p *common.AppControlPolicy, hostID, filePath, processName, oldSHA, newSHA, signer string, signedValid bool, source string) bool {
	changed := false
	now := time.Now().Unix()
	if strings.TrimSpace(filePath) != "" {
		normPath := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(filePath), `\`, "/"))
		found := false
		for i := range p.BaselineEntries {
			if strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p.BaselineEntries[i].Path), `\`, "/")) == normPath {
				found = true
				if !strings.EqualFold(p.BaselineEntries[i].SHA256, newSHA) {
					p.BaselineEntries[i].SHA256 = newSHA
					if signer != "" {
						p.BaselineEntries[i].Signer = signer
					}
					if signedValid {
						p.BaselineEntries[i].SignedValid = true
					}
					p.BaselineEntries[i].UpdatedAt = now
					changed = true
				}
			}
		}
		if !found {
			name := strings.TrimSpace(processName)
			if name == "" {
				name = filepath.Base(filePath)
			}
			src := strings.TrimSpace(source)
			if src == "" {
				src = "managed_deploy"
			}
			p.BaselineEntries = append(p.BaselineEntries, common.AppControlBaselineEntry{
				Path:        strings.TrimSpace(filePath),
				Name:        name,
				SHA256:      newSHA,
				Signer:      strings.TrimSpace(signer),
				SignedValid: signedValid,
				Source:      src,
				HostID:      strings.TrimSpace(hostID),
				UpdatedAt:   now,
			})
			changed = true
		}
	}

	if len(p.BlockedHashes) > 0 {
		filtered := p.BlockedHashes[:0]
		removed := false
		for _, h := range p.BlockedHashes {
			if strings.EqualFold(strings.TrimSpace(h), newSHA) {
				removed = true
				continue
			}
			filtered = append(filtered, h)
		}
		if removed {
			p.BlockedHashes = append([]string(nil), filtered...)
			changed = true
		}
	}

	replaced := false
	for i, h := range p.AllowedHashes {
		if oldSHA != "" && strings.EqualFold(h, oldSHA) {
			p.AllowedHashes[i] = newSHA
			replaced = true
			changed = true
			break
		}
	}
	if !replaced && !containsFold(p.AllowedHashes, newSHA) {
		p.AllowedHashes = append(p.AllowedHashes, newSHA)
		changed = true
	}

	if changed {
		p.Version++
		p.UpdatedAt = now
	}
	return changed
}

func isEphemeralBuildPath(p string) bool {
	lower := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	return strings.Contains(lower, "/go-build") || strings.Contains(lower, "/appdata/local/temp/") || strings.HasPrefix(lower, "/tmp/")
}

func containsFold(list []string, target string) bool {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(target)) {
			return true
		}
	}
	return false
}

func sortedMapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		if k != "" {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func appendUniqueFold(list []string, val string) []string {
	for _, s := range list {
		if strings.EqualFold(strings.TrimSpace(s), val) {
			return list
		}
	}
	return append(list, val)
}

func (m *Manager) load() {
	if m.path == "" {
		return
	}
	raw, err := os.ReadFile(m.path)
	if err != nil {
		return
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return
	}
	if common.IsValidAppControlMode(st.Policy.Mode) {
		m.policy = st.Policy
	}
	if st.HostPolicies != nil {
		m.hostPolicies = st.HostPolicies
	}
	if st.Events != nil {
		m.events = st.Events
	}
}

func (m *Manager) saveLocked() {
	if m.path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(m.path), 0700)
	raw, err := json.MarshalIndent(persistedState{
		Policy:       m.policy,
		HostPolicies: m.hostPolicies,
		Events:       m.events,
	}, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(m.path, raw, 0600)
}
