package rollout

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	RingCanary = "canary"
	RingPilot  = "pilot"
	RingBroad  = "broad"
	RingPinned = "pinned"
)

// Campaign tracks a ringed zero-outage agent rollout with automatic halt on failure spikes.
type Campaign struct {
	TargetVersion  string    `json:"target_version"`
	Status         string    `json:"status"`           // active | halted_auto_rollback | completed
	ActiveStage    string    `json:"active_stage"`     // canary | pilot | broad
	MaxFailureRate float64   `json:"max_failure_rate"` // e.g. 0.05 (5%)
	StartedAt      time.Time `json:"started_at"`
	HaltReason     string    `json:"halt_reason,omitempty"`
}

// HostHealth records the boot/runtime health reported by an endpoint after update.
type HostHealth struct {
	HostID    string    `json:"host_id"`
	Ring      string    `json:"ring"`
	Version   string    `json:"version"`
	Healthy   bool      `json:"healthy"`
	ErrorMsg  string    `json:"error_msg,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// StatusSnapshot summarizes ring assignments and current rollout campaign safety.
type StatusSnapshot struct {
	Campaign    *Campaign            `json:"campaign,omitempty"`
	RingCounts  map[string]int       `json:"ring_counts"`
	StageHealth map[string]StageStat `json:"stage_health"`
	Hosts       []HostHealth         `json:"hosts,omitempty"`
}

// StageStat reports healthy vs failed endpoints in a rollout ring.
type StageStat struct {
	Healthy     int     `json:"healthy"`
	Failed      int     `json:"failed"`
	FailureRate float64 `json:"failure_rate"`
}

// Manager enforces progressive ring rollouts (canary -> pilot -> broad) with auto-halt.
type Manager struct {
	mu       sync.RWMutex
	rings    map[string]string
	health   map[string]HostHealth
	campaign *Campaign
}

// NewManager creates a new Canary Rollout Manager.
func NewManager() *Manager {
	return &Manager{
		rings:  make(map[string]string),
		health: make(map[string]HostHealth),
	}
}

// AssignRing assigns a host to canary, pilot, broad, or pinned.
func (m *Manager) AssignRing(hostID, ring string) error {
	ring = strings.ToLower(strings.TrimSpace(ring))
	switch ring {
	case RingCanary, RingPilot, RingBroad, RingPinned:
	default:
		return errors.New("invalid ring (expected canary, pilot, broad, or pinned)")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rings[strings.TrimSpace(hostID)] = ring
	return nil
}

// StartCampaign starts a progressive rollout starting at the canary ring.
func (m *Manager) StartCampaign(targetVersion string, maxFailureRate float64) (Campaign, error) {
	targetVersion = strings.TrimSpace(targetVersion)
	if targetVersion == "" {
		return Campaign{}, errors.New("target_version is required")
	}
	if maxFailureRate <= 0 || maxFailureRate > 0.5 {
		maxFailureRate = 0.05
	}
	c := &Campaign{
		TargetVersion:  targetVersion,
		Status:         "active",
		ActiveStage:    RingCanary,
		MaxFailureRate: maxFailureRate,
		StartedAt:      time.Now().UTC(),
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.campaign = c
	return *c, nil
}

// AdvanceStage promotes an active healthy campaign to the next ring.
func (m *Manager) AdvanceStage() (Campaign, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.campaign == nil {
		return Campaign{}, errors.New("no active rollout campaign")
	}
	if m.campaign.Status != "active" {
		return *m.campaign, errors.New("cannot advance non-active campaign")
	}
	switch m.campaign.ActiveStage {
	case RingCanary:
		m.campaign.ActiveStage = RingPilot
	case RingPilot:
		m.campaign.ActiveStage = RingBroad
	case RingBroad:
		m.campaign.Status = "completed"
	}
	return *m.campaign, nil
}

// ShouldHostUpdate reports whether hostID is cleared to pull the targetVersion right now.
func (m *Manager) ShouldHostUpdate(hostID, currentVersion string) (bool, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.campaign == nil {
		return false, "no_campaign"
	}
	if m.campaign.Status != "active" {
		return false, m.campaign.Status
	}
	if currentVersion == m.campaign.TargetVersion {
		return false, "up_to_date"
	}
	ring := m.rings[hostID]
	if ring == "" {
		ring = RingBroad
	}
	if ring == RingPinned {
		return false, "pinned"
	}
	if stageOrder(ring) <= stageOrder(m.campaign.ActiveStage) {
		return true, ring
	}
	return false, "waiting_for_" + m.campaign.ActiveStage
}

// ReportHostHealth records post-update health and auto-halts the campaign if failure rate spikes.
func (m *Manager) ReportHostHealth(hostID, version string, healthy bool, errMsg string) StatusSnapshot {
	m.mu.Lock()
	ring := m.rings[hostID]
	if ring == "" {
		ring = RingBroad
	}
	m.health[hostID] = HostHealth{
		HostID:    hostID,
		Ring:      ring,
		Version:   version,
		Healthy:   healthy,
		ErrorMsg:  errMsg,
		UpdatedAt: time.Now().UTC(),
	}
	if m.campaign != nil && m.campaign.Status == "active" && !healthy {
		stat := m.stageStatLocked(m.campaign.ActiveStage, m.campaign.TargetVersion)
		total := stat.Healthy + stat.Failed
		if total > 0 && stat.FailureRate > m.campaign.MaxFailureRate {
			m.campaign.Status = "halted_auto_rollback"
			m.campaign.HaltReason = "failure rate exceeded threshold in stage " + m.campaign.ActiveStage
		}
	}
	snap := m.snapshotLocked()
	m.mu.Unlock()
	return snap
}

// Snapshot returns the full rollout state.
func (m *Manager) Snapshot() StatusSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.snapshotLocked()
}

func (m *Manager) snapshotLocked() StatusSnapshot {
	counts := map[string]int{RingCanary: 0, RingPilot: 0, RingBroad: 0, RingPinned: 0}
	for _, r := range m.rings {
		counts[r]++
	}
	targetVer := ""
	var campCopy *Campaign
	if m.campaign != nil {
		cp := *m.campaign
		campCopy = &cp
		targetVer = cp.TargetVersion
	}
	stageHealth := map[string]StageStat{
		RingCanary: m.stageStatLocked(RingCanary, targetVer),
		RingPilot:  m.stageStatLocked(RingPilot, targetVer),
		RingBroad:  m.stageStatLocked(RingBroad, targetVer),
	}
	hosts := make([]HostHealth, 0, len(m.health))
	for _, h := range m.health {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].HostID < hosts[j].HostID })
	return StatusSnapshot{
		Campaign:    campCopy,
		RingCounts:  counts,
		StageHealth: stageHealth,
		Hosts:       hosts,
	}
}

func (m *Manager) stageStatLocked(stage, targetVer string) StageStat {
	var s StageStat
	for _, h := range m.health {
		if h.Ring != stage {
			continue
		}
		if targetVer != "" && h.Version != targetVer {
			continue
		}
		if h.Healthy {
			s.Healthy++
		} else {
			s.Failed++
		}
	}
	if total := s.Healthy + s.Failed; total > 0 {
		s.FailureRate = float64(s.Failed) / float64(total)
	}
	return s
}

func stageOrder(ring string) int {
	switch ring {
	case RingCanary:
		return 1
	case RingPilot:
		return 2
	case RingBroad:
		return 3
	default:
		return 99
	}
}
