package fleet

import (
	"strconv"
	"time"
)

const maxResourceSamplesPerHost = 60

// ResourceSample is one lightweight heartbeat telemetry point for a host.
type ResourceSample struct {
	Timestamp     int64   `json:"timestamp"`
	CPUPercent    float64 `json:"cpu_percent"`
	MemPercent    float64 `json:"mem_percent"`
	MemUsedMB     uint64  `json:"mem_used_mb"`
	MemTotalMB    uint64  `json:"mem_total_mb"`
	DiskPercent   float64 `json:"disk_percent"`
	DiskUsedGB    float64 `json:"disk_used_gb"`
	DiskTotalGB   float64 `json:"disk_total_gb"`
	DiskIOPercent float64 `json:"disk_io_percent"`
	DiskReadMBps  float64 `json:"disk_read_mbps"`
	DiskWriteMBps float64 `json:"disk_write_mbps"`
	OSUptimeSec   uint64  `json:"os_uptime_sec"`
	ProcessCount  int     `json:"proc_count"`
}

// RecordResourceSample parses resource metrics from an agent heartbeat status map
// and appends them to the host's in-memory ring buffer (capped at 60 samples).
func (m *Manager) RecordResourceSample(hostID string, status map[string]string) {
	if hostID == "" || len(status) == 0 {
		return
	}
	memTotal, _ := strconv.ParseUint(status["mem_total_mb"], 10, 64)
	if memTotal == 0 && status["cpu_percent"] == "" {
		return
	}
	cpuPct, _ := strconv.ParseFloat(status["cpu_percent"], 64)
	memPct, _ := strconv.ParseFloat(status["mem_percent"], 64)
	memUsed, _ := strconv.ParseUint(status["mem_used_mb"], 10, 64)
	diskPct, _ := strconv.ParseFloat(status["disk_percent"], 64)
	diskUsed, _ := strconv.ParseFloat(status["disk_used_gb"], 64)
	diskTotal, _ := strconv.ParseFloat(status["disk_total_gb"], 64)
	diskIOPct, _ := strconv.ParseFloat(status["disk_io_percent"], 64)
	diskReadMBps, _ := strconv.ParseFloat(status["disk_read_mbps"], 64)
	diskWriteMBps, _ := strconv.ParseFloat(status["disk_write_mbps"], 64)
	uptime, _ := strconv.ParseUint(status["os_uptime_sec"], 10, 64)
	procs, _ := strconv.Atoi(status["proc_count"])

	sample := ResourceSample{
		Timestamp:     time.Now().Unix(),
		CPUPercent:    cpuPct,
		MemPercent:    memPct,
		MemUsedMB:     memUsed,
		MemTotalMB:    memTotal,
		DiskPercent:   diskPct,
		DiskUsedGB:    diskUsed,
		DiskTotalGB:   diskTotal,
		DiskIOPercent: diskIOPct,
		DiskReadMBps:  diskReadMBps,
		DiskWriteMBps: diskWriteMBps,
		OSUptimeSec:   uptime,
		ProcessCount:  procs,
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	buf := append(m.resourceHistory[hostID], sample)
	if len(buf) > maxResourceSamplesPerHost {
		buf = buf[len(buf)-maxResourceSamplesPerHost:]
	}
	m.resourceHistory[hostID] = buf
}

// GetResourceHistory returns a copy of the recent resource samples for hostID.
func (m *Manager) GetResourceHistory(hostID string) []ResourceSample {
	m.mu.RLock()
	defer m.mu.RUnlock()
	src := m.resourceHistory[hostID]
	out := make([]ResourceSample, len(src))
	copy(out, src)
	return out
}
