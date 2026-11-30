package collectors

import (
	"strings"
	"sync"
	"time"
)

// AnomalyKind identifies the resource behavior that exceeded the baseline.
type AnomalyKind string

const (
	AnomalyDiskWrite AnomalyKind = "excessive_disk_write"
	AnomalyNetOut    AnomalyKind = "excessive_net_out"
)

// BehaviorThresholds configures when a process is flagged for excessive
// disk writes (possible ransomware) or outbound network activity (possible exfiltration).
type BehaviorThresholds struct {
	// DiskWriteBytesPerSec is the absolute floor above which a spike is flagged.
	DiskWriteBytesPerSec uint64
	// NetOutBytesPerSec is the absolute floor for outbound network bytes/sec.
	NetOutBytesPerSec uint64
	// BaselineMultiplier flags a process when its rate exceeds avg * multiplier.
	BaselineMultiplier float64
}

// DefaultBehaviorThresholds returns conservative defaults suitable for endpoints.
func DefaultBehaviorThresholds() BehaviorThresholds {
	return BehaviorThresholds{
		DiskWriteBytesPerSec: 50 << 20, // 50 MB/s sustained write
		NetOutBytesPerSec:    20 << 20, // 20 MB/s sustained outbound
		BaselineMultiplier:   5.0,
	}
}

type procSample struct {
	lastBytes uint64
	lastTime  time.Time
	avgRate   float64
	samples   int
}

// BehaviorAnomaly describes a detected spike that may trigger automatic containment.
type BehaviorAnomaly struct {
	PID         uint32
	ProcessName string
	ProcessPath string
	Kind        AnomalyKind
	RateBps     float64
	BaselineBps float64
}

// BehaviorMonitor tracks per-process normal I/O and outbound network rates
// and flags spikes unless the process is in the allowlist.
type BehaviorMonitor struct {
	mu         sync.Mutex
	thresholds BehaviorThresholds
	allowlist  map[string]bool
	disk       map[uint32]*procSample
	netOut     map[uint32]*procSample
}

// NewBehaviorMonitor creates a monitor with the given thresholds and allowlisted
// process names or paths (case-insensitive).
func NewBehaviorMonitor(thresholds BehaviorThresholds, allowed []string) *BehaviorMonitor {
	al := make(map[string]bool, len(allowed))
	for _, entry := range allowed {
		if trimmed := strings.ToLower(strings.TrimSpace(entry)); trimmed != "" {
			al[trimmed] = true
		}
	}
	return &BehaviorMonitor{
		thresholds: thresholds,
		allowlist:  al,
		disk:       make(map[uint32]*procSample),
		netOut:     make(map[uint32]*procSample),
	}
}

// AddAllowlist adds a process name, path, or hash to the local allowlist.
func (m *BehaviorMonitor) AddAllowlist(entry string) {
	if trimmed := strings.ToLower(strings.TrimSpace(entry)); trimmed != "" {
		m.mu.Lock()
		m.allowlist[trimmed] = true
		m.mu.Unlock()
	}
}

// IsAllowed reports whether the process name or path is allowlisted.
func (m *BehaviorMonitor) IsAllowed(name, path string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.allowlist[strings.ToLower(name)] || (path != "" && m.allowlist[strings.ToLower(path)])
}

// RecordDiskBytes records cumulative bytes written by pid at now and returns
// an anomaly if the rate exceeds both the baseline and the configured floor.
func (m *BehaviorMonitor) RecordDiskBytes(pid uint32, name, path string, totalBytes uint64, now time.Time) *BehaviorAnomaly {
	return m.record(m.disk, AnomalyDiskWrite, m.thresholds.DiskWriteBytesPerSec, pid, name, path, totalBytes, now)
}

// RecordNetOutBytes records cumulative outbound bytes sent by pid at now.
func (m *BehaviorMonitor) RecordNetOutBytes(pid uint32, name, path string, totalBytes uint64, now time.Time) *BehaviorAnomaly {
	return m.record(m.netOut, AnomalyNetOut, m.thresholds.NetOutBytesPerSec, pid, name, path, totalBytes, now)
}

func (m *BehaviorMonitor) record(
	store map[uint32]*procSample,
	kind AnomalyKind,
	floor uint64,
	pid uint32,
	name, path string,
	totalBytes uint64,
	now time.Time,
) *BehaviorAnomaly {
	if m.IsAllowed(name, path) {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := store[pid]
	if !ok {
		store[pid] = &procSample{lastBytes: totalBytes, lastTime: now}
		return nil
	}
	dt := now.Sub(s.lastTime).Seconds()
	if dt <= 0 || totalBytes < s.lastBytes {
		s.lastBytes = totalBytes
		s.lastTime = now
		return nil
	}

	rate := float64(totalBytes-s.lastBytes) / dt
	s.lastBytes = totalBytes
	s.lastTime = now

	// Update exponential moving average for the process's normal behavior.
	if s.samples == 0 {
		s.avgRate = rate
	} else {
		s.avgRate = 0.8*s.avgRate + 0.2*rate
	}
	s.samples++

	if rate >= float64(floor) && (s.samples < 3 || rate >= s.avgRate*m.thresholds.BaselineMultiplier) {
		return &BehaviorAnomaly{
			PID:         pid,
			ProcessName: name,
			ProcessPath: path,
			Kind:        kind,
			RateBps:     rate,
			BaselineBps: s.avgRate,
		}
	}
	return nil
}
