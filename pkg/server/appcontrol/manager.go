package appcontrol

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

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
		maxEvents:    500,
	}
	m.load()
	return m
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

// Approve adds a hash, publisher, path, or process name to the global allowlist.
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
		p.AllowedHashes = appendUniqueFold(p.AllowedHashes, strings.ToLower(value))
	case "publisher", "signer":
		p.TrustedPublishers = appendUniqueFold(p.TrustedPublishers, value)
	case "path":
		p.AllowedPaths = appendUniqueFold(p.AllowedPaths, value)
	case "name":
		p.AllowedNames = appendUniqueFold(p.AllowedNames, value)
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
