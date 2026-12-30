package deception

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// DecoyRecord tracks a deployed decoy in the server registry.
type DecoyRecord struct {
	ID         string    `json:"id"`
	HostID     string    `json:"host_id"`
	Kind       string    `json:"kind"`
	Path       string    `json:"path"`
	TokenID    string    `json:"token_id"`
	Status     string    `json:"status"` // active | triggered | removed
	DeployedAt time.Time `json:"deployed_at"`
}

// Interaction records a high-confidence interaction with a decoy.
type Interaction struct {
	ID          string    `json:"id"`
	DecoyID     string    `json:"decoy_id"`
	HostID      string    `json:"host_id"`
	ProcessName string    `json:"process_name,omitempty"`
	PID         int       `json:"pid,omitempty"`
	User        string    `json:"user,omitempty"`
	Action      string    `json:"action"` // read | modify | delete | rename
	Severity    string    `json:"severity"`
	Rationale   string    `json:"rationale"`
	OccurredAt  time.Time `json:"occurred_at"`
}

// Manager maintains active decoys and correlates high-confidence interactions.
type Manager struct {
	mu           sync.RWMutex
	decoys       map[string]*DecoyRecord
	interactions []Interaction
}

func NewManager() *Manager {
	return &Manager{decoys: make(map[string]*DecoyRecord)}
}

func (m *Manager) Register(hostID, kind, path, tokenID string) DecoyRecord {
	h := sha256.Sum256([]byte(hostID + "|" + kind + "|" + path))
	id := "dec_" + hex.EncodeToString(h[:6])
	rec := &DecoyRecord{
		ID:         id,
		HostID:     hostID,
		Kind:       kind,
		Path:       path,
		TokenID:    tokenID,
		Status:     "active",
		DeployedAt: time.Now().UTC(),
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.decoys[id] = rec
	return *rec
}

func (m *Manager) Remove(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.decoys[id]
	if !ok {
		return false
	}
	rec.Status = "removed"
	return true
}

func (m *Manager) RecordInteraction(decoyID, hostID, processName string, pid int, user, action string) (Interaction, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.decoys[decoyID]
	if !ok || rec.Status == "removed" {
		return Interaction{}, false
	}
	rec.Status = "triggered"
	now := time.Now().UTC()
	h := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%d", decoyID, processName, pid, now.UnixNano())))
	it := Interaction{
		ID:          "dint_" + hex.EncodeToString(h[:6]),
		DecoyID:     decoyID,
		HostID:      hostID,
		ProcessName: processName,
		PID:         pid,
		User:        user,
		Action:      action,
		Severity:    "critical",
		Rationale:   fmt.Sprintf("Interacción de alta confianza (%s) con señuelo %s (%s) por %s (PID %d)", action, rec.Kind, rec.TokenID, processName, pid),
		OccurredAt:  now,
	}
	m.interactions = append([]Interaction{it}, m.interactions...)
	if len(m.interactions) > 500 {
		m.interactions = m.interactions[:500]
	}
	return it, true
}

func (m *Manager) Snapshot() ([]DecoyRecord, []Interaction) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ds := make([]DecoyRecord, 0, len(m.decoys))
	for _, d := range m.decoys {
		ds = append(ds, *d)
	}
	is := make([]Interaction, len(m.interactions))
	copy(is, m.interactions)
	return ds, is
}
