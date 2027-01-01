package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// UEBAStore persists learned UEBA baselines when PostgreSQL is configured.
type UEBAStore interface {
	SaveHourlyBaseline(ctx context.Context, b HourlyBaselineBucket) error
	SaveProcessLineage(ctx context.Context, hostID string, l LineageEntry) error
	SaveKnownBinary(ctx context.Context, hostID string, b KnownBinaryEntry) error
}

// UEBALoader is optionally implemented by UEBAStore backends (such as PostgreSQL)
// to restore learned baselines, process lineages, and known binaries on startup.
type UEBALoader interface {
	LoadHourlyBaselines(ctx context.Context) ([]HourlyBaselineBucket, error)
	LoadProcessLineage(ctx context.Context) (map[string][]LineageEntry, error)
	LoadKnownBinaries(ctx context.Context) (map[string][]KnownBinaryEntry, error)
}

// UEBAConfig configures the hourly resource baseline and lineage learner.
type UEBAConfig struct {
	LearningMinSamples    int
	ConsecutiveAnomalies  int
	EWMAAlpha             float64
	MinCPUFloor           float64
	MinDiskFloorMBps      float64
	MinNetFloorMBps       float64
	LineageLearningEvents int
	AlertCooldown         time.Duration
}

// DefaultUEBAConfig returns production defaults for endpoint behavior learning.
func DefaultUEBAConfig() UEBAConfig {
	return UEBAConfig{
		LearningMinSamples:    7,
		ConsecutiveAnomalies:  5,
		EWMAAlpha:             0.05,
		MinCPUFloor:           70.0,
		MinDiskFloorMBps:      75.0,
		MinNetFloorMBps:       20.0,
		LineageLearningEvents: 50,
		AlertCooldown:         30 * time.Minute,
	}
}

// HourlyBaselineBucket holds the EWMA statistics for one (host, isWeekend, hour, metric).
type HourlyBaselineBucket struct {
	HostID       string  `json:"host_id"`
	IsWeekend    bool    `json:"is_weekend"`
	HourOfDay    int     `json:"hour_of_day"`
	MetricName   string  `json:"metric_name"`
	SampleCount  int     `json:"sample_count"`
	EWMAMean     float64 `json:"ewma_mean"`
	EWMAVariance float64 `json:"ewma_variance"`
	P95Estimate  float64 `json:"p95_estimate"`
	UpdatedAt    int64   `json:"updated_at"`
}

// LineageEntry records a parent -> child process execution pair observed on a host.
type LineageEntry struct {
	ParentImage string `json:"parent_image"`
	ChildImage  string `json:"child_image"`
	SeenCount   int    `json:"seen_count"`
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
}

// KnownBinaryEntry records a binary hash seen on a host.
type KnownBinaryEntry struct {
	SHA256      string `json:"sha256"`
	FirstPath   string `json:"first_path"`
	Signer      string `json:"signer,omitempty"`
	SignedValid bool   `json:"signed_valid,omitempty"`
	SeenCount   int    `json:"seen_count"`
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
}

// UEBAFinding describes an hourly resource anomaly detected against learned baseline.
type UEBAFinding struct {
	HostID      string  `json:"host_id"`
	MetricName  string  `json:"metric_name"`
	HourOfDay   int     `json:"hour_of_day"`
	IsWeekend   bool    `json:"is_weekend"`
	Value       float64 `json:"value"`
	Mean        float64 `json:"mean"`
	StdDev      float64 `json:"std_dev"`
	Threshold   float64 `json:"threshold"`
	SampleCount int     `json:"sample_count"`
}

// UEBAProcessResult reports whether a process execution had unseen lineage or a first-seen binary.
type UEBAProcessResult struct {
	UnseenLineage   bool `json:"unseen_lineage"`
	SensitiveParent bool `json:"sensitive_parent"`
	FirstSeenBinary bool `json:"first_seen_binary"`
	HostLearning    bool `json:"host_learning"`
}

// HostUEBAProfile is the API representation of a host's learned normal behavior.
type HostUEBAProfile struct {
	HostID         string                 `json:"host_id"`
	Learning       bool                   `json:"learning"`
	TotalBuckets   int                    `json:"total_buckets"`
	ReadyBuckets   int                    `json:"ready_buckets"`
	Buckets        []HourlyBaselineBucket `json:"buckets"`
	TopLineages    []LineageEntry         `json:"top_lineages"`
	KnownBinaries  int                    `json:"known_binaries"`
	ProcessSamples int                    `json:"process_samples"`
}

// HostUEBASummary summarizes learning status across hosts.
type HostUEBASummary struct {
	HostID        string `json:"host_id"`
	Learning      bool   `json:"learning"`
	ReadyBuckets  int    `json:"ready_buckets"`
	TotalBuckets  int    `json:"total_buckets"`
	KnownBinaries int    `json:"known_binaries"`
	LineagePairs  int    `json:"lineage_pairs"`
}

type hostUEBAState struct {
	buckets        map[string]*HourlyBaselineBucket
	streaks        map[string]int
	lastAlert      map[string]time.Time
	lineages       map[string]*LineageEntry
	binaries       map[string]*KnownBinaryEntry
	processSamples int
}

type uebaDiskSnapshot struct {
	Buckets        map[string][]HourlyBaselineBucket `json:"buckets"`
	Lineages       map[string][]LineageEntry         `json:"lineages"`
	Binaries       map[string][]KnownBinaryEntry     `json:"binaries"`
	ProcessSamples map[string]int                    `json:"process_samples,omitempty"`
}

// UEBAEngine learns normal hourly resource curves, parent->child lineage,
// and known binaries per host.
type UEBAEngine struct {
	mu           sync.Mutex
	cfg          UEBAConfig
	dataDir      string
	store        UEBAStore
	persistCh    chan func()
	hosts        map[string]*hostUEBAState
	lastSnapshot time.Time
}

const (
	maxUEBALineagesPerHost  = 4096
	maxUEBABinariesPerHost  = 4096
	uebaSnapshotMinInterval = 30 * time.Second
	uebaPersistQueueSize    = 512
)

func NewUEBAEngine(cfg UEBAConfig, dataDir string, store UEBAStore) *UEBAEngine {
	if cfg.LearningMinSamples <= 0 {
		cfg.LearningMinSamples = 7
	}
	if cfg.ConsecutiveAnomalies <= 0 {
		cfg.ConsecutiveAnomalies = 3
	}
	if cfg.EWMAAlpha <= 0 || cfg.EWMAAlpha >= 1 {
		cfg.EWMAAlpha = 0.05
	}
	if cfg.MinCPUFloor <= 0 {
		cfg.MinCPUFloor = 50.0
	}
	if cfg.LineageLearningEvents <= 0 {
		cfg.LineageLearningEvents = 50
	}
	e := &UEBAEngine{
		cfg:     cfg,
		dataDir: dataDir,
		store:   store,
		hosts:   make(map[string]*hostUEBAState),
	}
	e.loadSnapshot()
	if loader, ok := store.(UEBALoader); ok {
		e.loadFromStore(loader)
	}
	if store != nil {
		e.persistCh = make(chan func(), uebaPersistQueueSize)
		go func(ch chan func()) {
			for fn := range ch {
				fn()
			}
		}(e.persistCh)
	}
	return e
}

func (e *UEBAEngine) enqueuePersist(fn func()) {
	if e.persistCh == nil {
		return
	}
	select {
	case e.persistCh <- fn:
	default:
	}
}

func (e *UEBAEngine) loadFromStore(loader UEBALoader) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if buckets, err := loader.LoadHourlyBaselines(ctx); err == nil {
		for _, b := range buckets {
			cp := b
			st := e.hostStateLocked(cp.HostID)
			key := fmt.Sprintf("%t|%d|%s", cp.IsWeekend, cp.HourOfDay, cp.MetricName)
			st.buckets[key] = &cp
		}
	}
	if lineages, err := loader.LoadProcessLineage(ctx); err == nil {
		for hostID, list := range lineages {
			st := e.hostStateLocked(hostID)
			sum := 0
			for _, l := range list {
				cp := l
				st.lineages[cp.ParentImage+"->"+cp.ChildImage] = &cp
				sum += cp.SeenCount
			}
			if sum > st.processSamples {
				st.processSamples = sum
			}
		}
	}
	if bins, err := loader.LoadKnownBinaries(ctx); err == nil {
		for hostID, list := range bins {
			st := e.hostStateLocked(hostID)
			for _, b := range list {
				cp := b
				st.binaries[cp.SHA256] = &cp
			}
		}
	}
}

func (e *UEBAEngine) hostStateLocked(hostID string) *hostUEBAState {
	st, ok := e.hosts[hostID]
	if !ok {
		st = &hostUEBAState{
			buckets:   make(map[string]*HourlyBaselineBucket),
			streaks:   make(map[string]int),
			lastAlert: make(map[string]time.Time),
			lineages:  make(map[string]*LineageEntry),
			binaries:  make(map[string]*KnownBinaryEntry),
		}
		e.hosts[hostID] = st
	}
	return st
}

type uebaMetricSample struct {
	name  string
	val   float64
	floor float64
}

// ObserveResource updates the (is_weekend, hour_of_day, metric) EWMA buckets
// and returns findings when consecutive samples exceed the learned threshold.
func (e *UEBAEngine) ObserveResource(hostID string, ts time.Time, cpuPct, diskWriteMBps, netOutMBps float64) []UEBAFinding {
	return e.observeMetrics(hostID, ts, []uebaMetricSample{
		{"cpu_pct", cpuPct, e.cfg.MinCPUFloor},
		{"disk_write_mbps", diskWriteMBps, e.cfg.MinDiskFloorMBps},
		{"net_out_mbps", netOutMBps, e.cfg.MinNetFloorMBps},
	})
}

// ObserveHostDiskIO updates the hourly EWMA buckets for aggregate host disk
// read and write throughput (MB/s). Pass a negative value to skip a metric.
func (e *UEBAEngine) ObserveHostDiskIO(hostID string, ts time.Time, diskReadMBps, diskWriteMBps float64) []UEBAFinding {
	return e.observeMetrics(hostID, ts, []uebaMetricSample{
		{"disk_read_mbps", diskReadMBps, e.cfg.MinDiskFloorMBps},
		{"disk_write_mbps", diskWriteMBps, e.cfg.MinDiskFloorMBps},
	})
}

func (e *UEBAEngine) observeMetrics(hostID string, ts time.Time, metrics []uebaMetricSample) []UEBAFinding {
	if hostID == "" {
		return nil
	}
	if ts.IsZero() {
		ts = time.Now()
	}
	wd := ts.Weekday()
	isWeekend := wd == time.Saturday || wd == time.Sunday
	hour := ts.Hour()

	e.mu.Lock()
	defer e.mu.Unlock()

	st := e.hostStateLocked(hostID)
	var findings []UEBAFinding
	var toSave []HourlyBaselineBucket

	for _, m := range metrics {
		if m.val < 0 {
			continue
		}
		key := fmt.Sprintf("%t|%d|%s", isWeekend, hour, m.name)
		b, exists := st.buckets[key]
		if !exists {
			b = &HourlyBaselineBucket{
				HostID:      hostID,
				IsWeekend:   isWeekend,
				HourOfDay:   hour,
				MetricName:  m.name,
				SampleCount: 1,
				EWMAMean:    m.val,
				P95Estimate: m.val,
				UpdatedAt:   ts.Unix(),
			}
			st.buckets[key] = b
			toSave = append(toSave, *b)
			continue
		}

		// Evaluate against existing baseline BEFORE polluting it with the spike.
		stddev := math.Sqrt(math.Max(b.EWMAVariance, 0))
		threshold := math.Max(m.floor, b.EWMAMean+3.5*stddev)
		isAnomaly := b.SampleCount >= e.cfg.LearningMinSamples && m.val > threshold

		if isAnomaly {
			st.streaks[key]++
			if st.streaks[key] >= e.cfg.ConsecutiveAnomalies {
				last := st.lastAlert[m.name]
				if e.cfg.AlertCooldown <= 0 || last.IsZero() || ts.Sub(last) >= e.cfg.AlertCooldown {
					findings = append(findings, UEBAFinding{
						HostID:      hostID,
						MetricName:  m.name,
						HourOfDay:   hour,
						IsWeekend:   isWeekend,
						Value:       m.val,
						Mean:        b.EWMAMean,
						StdDev:      stddev,
						Threshold:   threshold,
						SampleCount: b.SampleCount,
					})
					st.lastAlert[m.name] = ts
				}
				st.streaks[key] = 0
			}
		} else {
			st.streaks[key] = 0
			// Update EWMA mean and variance only on non-anomalous (or learning) samples.
			alpha := e.cfg.EWMAAlpha
			diff := m.val - b.EWMAMean
			b.EWMAMean += alpha * diff
			b.EWMAVariance = (1 - alpha) * (b.EWMAVariance + alpha*diff*diff)
			b.P95Estimate = math.Max(b.P95Estimate*(1-alpha)+m.val*alpha, b.EWMAMean+1.645*math.Sqrt(math.Max(b.EWMAVariance, 0)))
			b.SampleCount++
			b.UpdatedAt = ts.Unix()
			toSave = append(toSave, *b)
		}
	}

	if e.store != nil && len(toSave) > 0 {
		store := e.store
		rows := toSave
		e.enqueuePersist(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			for _, r := range rows {
				_ = store.SaveHourlyBaseline(ctx, r)
			}
		})
	}
	e.saveSnapshotLocked()
	return findings
}

// ObserveProcess records parent->child lineage and binary hash for hostID.
func (e *UEBAEngine) ObserveProcess(hostID string, proc *ProcessInfo, ts time.Time) UEBAProcessResult {
	if hostID == "" || proc == nil {
		return UEBAProcessResult{}
	}
	if ts.IsZero() {
		ts = time.Now()
	}
	nowUnix := ts.Unix()
	parentNorm := normalizeImageName(proc.ParentName, proc.ParentPath)
	childNorm := normalizeImageName(proc.Name, proc.Path)

	e.mu.Lock()
	defer e.mu.Unlock()

	st := e.hostStateLocked(hostID)
	st.processSamples++
	learning := st.processSamples < e.cfg.LineageLearningEvents
	res := UEBAProcessResult{HostLearning: learning}

	if parentNorm != "" && childNorm != "" {
		lKey := parentNorm + "->" + childNorm
		l, ok := st.lineages[lKey]
		if !ok {
			if len(st.lineages) >= maxUEBALineagesPerHost {
				evictOldestLineage(st.lineages)
			}
			l = &LineageEntry{
				ParentImage: parentNorm,
				ChildImage:  childNorm,
				SeenCount:   1,
				FirstSeen:   nowUnix,
				LastSeen:    nowUnix,
			}
			st.lineages[lKey] = l
			if !learning {
				res.UnseenLineage = true
				res.SensitiveParent = isSensitiveLineageParent(parentNorm)
			}
		} else {
			l.SeenCount++
			l.LastSeen = nowUnix
		}
		if e.store != nil {
			entry := *l
			store := e.store
			e.enqueuePersist(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = store.SaveProcessLineage(ctx, hostID, entry)
			})
		}
	}

	if sha := strings.ToLower(strings.TrimSpace(proc.Hash)); sha != "" {
		b, ok := st.binaries[sha]
		if !ok {
			if len(st.binaries) >= maxUEBABinariesPerHost {
				evictOldestBinary(st.binaries)
			}
			b = &KnownBinaryEntry{
				SHA256:    sha,
				FirstPath: proc.Path,
				SeenCount: 1,
				FirstSeen: nowUnix,
				LastSeen:  nowUnix,
			}
			st.binaries[sha] = b
			if !learning {
				res.FirstSeenBinary = true
			}
		} else {
			b.SeenCount++
			b.LastSeen = nowUnix
		}
		if e.store != nil {
			entry := *b
			store := e.store
			e.enqueuePersist(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_ = store.SaveKnownBinary(ctx, hostID, entry)
			})
		}
	}

	e.saveSnapshotLocked()
	return res
}

// GetHostProfile returns the learned hourly buckets, lineages, and binary stats for hostID.
func (e *UEBAEngine) GetHostProfile(hostID string) HostUEBAProfile {
	e.mu.Lock()
	defer e.mu.Unlock()

	st, ok := e.hosts[hostID]
	if !ok {
		return HostUEBAProfile{HostID: hostID, Learning: true}
	}
	buckets := make([]HourlyBaselineBucket, 0, len(st.buckets))
	ready := 0
	for _, b := range st.buckets {
		buckets = append(buckets, *b)
		if b.SampleCount >= e.cfg.LearningMinSamples {
			ready++
		}
	}
	sort.Slice(buckets, func(i, j int) bool {
		if buckets[i].IsWeekend != buckets[j].IsWeekend {
			return !buckets[i].IsWeekend
		}
		if buckets[i].HourOfDay != buckets[j].HourOfDay {
			return buckets[i].HourOfDay < buckets[j].HourOfDay
		}
		return buckets[i].MetricName < buckets[j].MetricName
	})

	lineages := make([]LineageEntry, 0, len(st.lineages))
	for _, l := range st.lineages {
		lineages = append(lineages, *l)
	}
	sort.Slice(lineages, func(i, j int) bool { return lineages[i].SeenCount > lineages[j].SeenCount })
	if len(lineages) > 50 {
		lineages = lineages[:50]
	}

	return HostUEBAProfile{
		HostID:         hostID,
		Learning:       ready == 0,
		TotalBuckets:   len(buckets),
		ReadyBuckets:   ready,
		Buckets:        buckets,
		TopLineages:    lineages,
		KnownBinaries:  len(st.binaries),
		ProcessSamples: st.processSamples,
	}
}

// Summary returns learning status across all observed hosts.
func (e *UEBAEngine) Summary() []HostUEBASummary {
	e.mu.Lock()
	defer e.mu.Unlock()

	out := make([]HostUEBASummary, 0, len(e.hosts))
	for hostID, st := range e.hosts {
		ready := 0
		for _, b := range st.buckets {
			if b.SampleCount >= e.cfg.LearningMinSamples {
				ready++
			}
		}
		out = append(out, HostUEBASummary{
			HostID:        hostID,
			Learning:      ready == 0,
			ReadyBuckets:  ready,
			TotalBuckets:  len(st.buckets),
			KnownBinaries: len(st.binaries),
			LineagePairs:  len(st.lineages),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].HostID < out[j].HostID })
	return out
}

func (e *UEBAEngine) snapshotPath() string {
	if e.dataDir == "" {
		return ""
	}
	return filepath.Join(e.dataDir, "ueba_baselines.json")
}

func (e *UEBAEngine) loadSnapshot() {
	p := e.snapshotPath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var snap uebaDiskSnapshot
	if json.Unmarshal(raw, &snap) != nil {
		return
	}
	for hostID, list := range snap.Buckets {
		st := e.hostStateLocked(hostID)
		for _, b := range list {
			cp := b
			key := fmt.Sprintf("%t|%d|%s", cp.IsWeekend, cp.HourOfDay, cp.MetricName)
			st.buckets[key] = &cp
		}
	}
	for hostID, list := range snap.Lineages {
		st := e.hostStateLocked(hostID)
		sum := 0
		for _, l := range list {
			cp := l
			st.lineages[cp.ParentImage+"->"+cp.ChildImage] = &cp
			sum += cp.SeenCount
		}
		if sum > st.processSamples {
			st.processSamples = sum
		}
	}
	for hostID, list := range snap.Binaries {
		st := e.hostStateLocked(hostID)
		for _, b := range list {
			cp := b
			st.binaries[cp.SHA256] = &cp
		}
	}
	for hostID, n := range snap.ProcessSamples {
		st := e.hostStateLocked(hostID)
		if n > st.processSamples {
			st.processSamples = n
		}
	}
}

func (e *UEBAEngine) saveSnapshotLocked() {
	p := e.snapshotPath()
	if p == "" {
		return
	}
	now := time.Now()
	if !e.lastSnapshot.IsZero() && now.Sub(e.lastSnapshot) < uebaSnapshotMinInterval {
		return
	}
	e.lastSnapshot = now
	snap := uebaDiskSnapshot{
		Buckets:        make(map[string][]HourlyBaselineBucket),
		Lineages:       make(map[string][]LineageEntry),
		Binaries:       make(map[string][]KnownBinaryEntry),
		ProcessSamples: make(map[string]int),
	}
	for hostID, st := range e.hosts {
		for _, b := range st.buckets {
			snap.Buckets[hostID] = append(snap.Buckets[hostID], *b)
		}
		for _, l := range st.lineages {
			snap.Lineages[hostID] = append(snap.Lineages[hostID], *l)
		}
		for _, b := range st.binaries {
			snap.Binaries[hostID] = append(snap.Binaries[hostID], *b)
		}
		snap.ProcessSamples[hostID] = st.processSamples
	}
	writeSnap := func() {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return
		}
		raw, err := json.Marshal(snap)
		if err != nil {
			return
		}
		tmp := p + ".tmp"
		if os.WriteFile(tmp, raw, 0o644) == nil {
			_ = os.Rename(tmp, p)
		}
	}
	if e.persistCh != nil {
		e.enqueuePersist(writeSnap)
	} else {
		writeSnap()
	}
}

func normalizeImageName(name, path string) string {
	val := strings.TrimSpace(path)
	if val == "" {
		val = strings.TrimSpace(name)
	}
	if val == "" {
		return ""
	}
	return strings.ToLower(filepath.Base(strings.ReplaceAll(val, `\`, "/")))
}

func isSensitiveLineageParent(parent string) bool {
	switch parent {
	case "sqlservr.exe", "w3wp.exe", "nginx", "httpd", "apache2", "postgres", "mysqld",
		"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe":
		return true
	default:
		return false
	}
}

func evictOldestLineage(m map[string]*LineageEntry) {
	var oldestKey string
	var oldestTS int64
	for k, v := range m {
		if oldestKey == "" || v.LastSeen < oldestTS {
			oldestKey = k
			oldestTS = v.LastSeen
		}
	}
	if oldestKey != "" {
		delete(m, oldestKey)
	}
}

func evictOldestBinary(m map[string]*KnownBinaryEntry) {
	var oldestKey string
	var oldestTS int64
	for k, v := range m {
		if oldestKey == "" || v.LastSeen < oldestTS {
			oldestKey = k
			oldestTS = v.LastSeen
		}
	}
	if oldestKey != "" {
		delete(m, oldestKey)
	}
}
