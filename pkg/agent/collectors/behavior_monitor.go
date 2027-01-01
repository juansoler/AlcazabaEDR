package collectors

import (
	"sort"
	"strings"
	"sync"
	"time"
)

// AnomalyKind identifies the resource behavior that exceeded the baseline.
type AnomalyKind string

const (
	AnomalyDiskWrite AnomalyKind = "excessive_disk_write"
	AnomalyDiskRead  AnomalyKind = "excessive_disk_read"
	AnomalyNetOut    AnomalyKind = "excessive_net_out"
	AnomalyCPUHigh   AnomalyKind = "excessive_cpu"
)

// BehaviorThresholds configures when a process is flagged for excessive
// disk writes (possible ransomware), disk reads (possible exfiltration/staging),
// outbound network activity (possible exfiltration), or sustained high CPU usage.
type BehaviorThresholds struct {
	// DiskWriteBytesPerSec is the absolute floor above which a write spike is flagged.
	DiskWriteBytesPerSec uint64
	// DiskReadBytesPerSec is the absolute floor above which a read spike is flagged.
	DiskReadBytesPerSec uint64
	// NetOutBytesPerSec is the absolute floor for outbound network bytes/sec.
	NetOutBytesPerSec uint64
	// CPUPercentFloor is the sustained CPU % floor above which a process is flagged.
	CPUPercentFloor float64
	// CPUSustainedSamples is the number of consecutive samples >= CPUPercentFloor
	// required before flagging (default 15 = 30s at 2s interval).
	CPUSustainedSamples int
	// DiskSustainedSamples is the number of consecutive disk I/O spike samples
	// required before flagging (default 3).
	DiskSustainedSamples int
	// AnomalyCooldown suppresses repeat alerts for the same PID and kind within
	// the cooldown window.
	AnomalyCooldown time.Duration
	// BaselineMultiplier flags a process when its rate exceeds avg * multiplier.
	BaselineMultiplier float64
}

// DefaultBehaviorThresholds returns conservative defaults suitable for endpoints.
func DefaultBehaviorThresholds() BehaviorThresholds {
	return BehaviorThresholds{
		DiskWriteBytesPerSec: 60 << 20,  // 60 MB/s sustained write
		DiskReadBytesPerSec:  100 << 20, // 100 MB/s sustained read
		NetOutBytesPerSec:    20 << 20,  // 20 MB/s sustained outbound
		CPUPercentFloor:      65.0,
		CPUSustainedSamples:  15,
		DiskSustainedSamples: 3,
		AnomalyCooldown:      5 * time.Minute,
		BaselineMultiplier:   5.0,
	}
}

type procSample struct {
	lastBytes  uint64
	lastTime   time.Time
	avgRate    float64
	lastRate   float64
	samples    int
	highStreak int
	lastAlert  time.Time
	name       string
	path       string
}

type cpuSample struct {
	lastNS     uint64
	lastTime   time.Time
	avgCPU     float64
	samples    int
	highStreak int
}

// ActiveWriter describes a process recently writing to disk.
type ActiveWriter struct {
	PID         uint32
	ProcessName string
	ProcessPath string
	RateBps     float64
	LastSeen    time.Time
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

// BehaviorMonitor tracks per-process normal I/O, CPU, and outbound network rates
// and flags spikes unless the process is in the allowlist.
type BehaviorMonitor struct {
	mu         sync.Mutex
	thresholds BehaviorThresholds
	allowlist  map[string]bool
	disk       map[uint32]*procSample
	diskRead   map[uint32]*procSample
	netOut     map[uint32]*procSample
	cpu        map[uint32]*cpuSample
}

// NewBehaviorMonitor creates a monitor with the given thresholds and allowlisted
// process names or paths (case-insensitive).
func NewBehaviorMonitor(thresholds BehaviorThresholds, allowed []string) *BehaviorMonitor {
	if thresholds.DiskReadBytesPerSec == 0 {
		thresholds.DiskReadBytesPerSec = 50 << 20
	}
	if thresholds.CPUPercentFloor <= 0 {
		thresholds.CPUPercentFloor = 65.0
	}
	if thresholds.CPUSustainedSamples <= 0 {
		thresholds.CPUSustainedSamples = 15
	}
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
		diskRead:   make(map[uint32]*procSample),
		netOut:     make(map[uint32]*procSample),
		cpu:        make(map[uint32]*cpuSample),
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

// RecordDiskReadBytes records cumulative bytes read by pid at now and returns
// an anomaly if the rate exceeds both the baseline and the configured floor.
func (m *BehaviorMonitor) RecordDiskReadBytes(pid uint32, name, path string, totalBytes uint64, now time.Time) *BehaviorAnomaly {
	return m.record(m.diskRead, AnomalyDiskRead, m.thresholds.DiskReadBytesPerSec, pid, name, path, totalBytes, now)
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
		store[pid] = &procSample{lastBytes: totalBytes, lastTime: now, name: name, path: path}
		return nil
	}
	s.name = name
	s.path = path
	dt := now.Sub(s.lastTime).Seconds()
	if dt <= 0 || totalBytes < s.lastBytes {
		s.lastBytes = totalBytes
		s.lastTime = now
		return nil
	}

	rate := float64(totalBytes-s.lastBytes) / dt
	s.lastBytes = totalBytes
	s.lastTime = now
	s.lastRate = rate

	// Update exponential moving average for the process's normal behavior.
	if s.samples == 0 {
		s.avgRate = rate
	} else {
		s.avgRate = 0.8*s.avgRate + 0.2*rate
	}
	s.samples++

	if rate >= float64(floor) && (s.samples < 3 || rate >= s.avgRate*m.thresholds.BaselineMultiplier) {
		s.highStreak++
		required := 1
		if kind == AnomalyDiskWrite || kind == AnomalyDiskRead {
			if m.thresholds.DiskSustainedSamples > 1 {
				required = m.thresholds.DiskSustainedSamples
			}
		}
		if s.highStreak >= required {
			if m.thresholds.AnomalyCooldown <= 0 || s.lastAlert.IsZero() || now.Sub(s.lastAlert) >= m.thresholds.AnomalyCooldown {
				s.highStreak = 0
				s.lastAlert = now
				return &BehaviorAnomaly{
					PID:         pid,
					ProcessName: name,
					ProcessPath: path,
					Kind:        kind,
					RateBps:     rate,
					BaselineBps: s.avgRate,
				}
			}
			s.highStreak = 0
		}
	} else {
		s.highStreak = 0
	}
	return nil
}

// RecordProcessCPUTime records cumulative process CPU time (ns) and flags
// sustained CPU spikes above CPUPercentFloor for CPUSustainedSamples consecutive samples.
func (m *BehaviorMonitor) RecordProcessCPUTime(pid uint32, name, path string, cpuNS uint64, numCPU int, now time.Time) *BehaviorAnomaly {
	if m.IsAllowed(name, path) {
		return nil
	}
	if numCPU <= 0 {
		numCPU = 1
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.cpu[pid]
	if !ok {
		m.cpu[pid] = &cpuSample{lastNS: cpuNS, lastTime: now}
		return nil
	}
	dtNS := now.Sub(s.lastTime).Nanoseconds()
	if dtNS <= 0 || cpuNS < s.lastNS {
		s.lastNS = cpuNS
		s.lastTime = now
		return nil
	}

	pct := (float64(cpuNS-s.lastNS) / float64(dtNS*int64(numCPU))) * 100.0
	if pct > 100.0 {
		pct = 100.0
	}
	s.lastNS = cpuNS
	s.lastTime = now

	if s.samples == 0 {
		s.avgCPU = pct
	} else {
		s.avgCPU = 0.85*s.avgCPU + 0.15*pct
	}
	s.samples++

	if pct >= m.thresholds.CPUPercentFloor {
		s.highStreak++
	} else {
		s.highStreak = 0
	}

	if s.highStreak >= m.thresholds.CPUSustainedSamples {
		s.highStreak = 0 // reset so we don't fire on every single tick
		return &BehaviorAnomaly{
			PID:         pid,
			ProcessName: name,
			ProcessPath: path,
			Kind:        AnomalyCPUHigh,
			RateBps:     pct,
			BaselineBps: s.avgCPU,
		}
	}
	return nil
}

// RecentHighWritePIDs returns processes observed writing to disk within window,
// ordered from highest write rate to lowest, for best-effort PID attribution.
func (m *BehaviorMonitor) RecentHighWritePIDs(window time.Duration) []ActiveWriter {
	cutoff := time.Now().Add(-window)
	m.mu.Lock()
	defer m.mu.Unlock()

	var out []ActiveWriter
	for pid, s := range m.disk {
		if s.lastTime.Before(cutoff) || s.lastRate <= 0 {
			continue
		}
		out = append(out, ActiveWriter{
			PID:         pid,
			ProcessName: s.name,
			ProcessPath: s.path,
			RateBps:     s.lastRate,
			LastSeen:    s.lastTime,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RateBps > out[j].RateBps })
	return out
}

// PruneActivePIDs evicts exited processes from the disk, network, and CPU maps
// so memory stays bounded and recycled PIDs never inherit stale baselines.
func (m *BehaviorMonitor) PruneActivePIDs(active map[uint32]struct{}) {
	if len(active) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for pid := range m.disk {
		if _, alive := active[pid]; !alive {
			delete(m.disk, pid)
		}
	}
	for pid := range m.diskRead {
		if _, alive := active[pid]; !alive {
			delete(m.diskRead, pid)
		}
	}
	for pid := range m.netOut {
		if _, alive := active[pid]; !alive {
			delete(m.netOut, pid)
		}
	}
	for pid := range m.cpu {
		if _, alive := active[pid]; !alive {
			delete(m.cpu, pid)
		}
	}
}
