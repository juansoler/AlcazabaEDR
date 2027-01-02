package collectors

import (
	"context"
	"log"
	"sync"
	"time"
)

// ProcessData describes one process-creation event. It only carries values
// that were actually read from the operating system; anything that could not
// be obtained is left empty (or zero) instead of being filled with a guess.
type ProcessData struct {
	ID          int    `json:"pid"`
	PPID        int    `json:"ppid"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	CommandLine string `json:"command_line"`
	Username    string `json:"username"`
	// ParentName is the parent image path when the parent could be resolved,
	// otherwise just the parent executable name (or empty when unknown).
	ParentName string `json:"parent_name"`
	// ParentPath is the full path of the parent image. Unlike ParentName it
	// never falls back to the bare name: it is empty when the parent had
	// already exited or its image could not be read, so that a path can be
	// told apart from a name.
	ParentPath string `json:"parent_path"`
	ParentID   int    `json:"parent_id"`
	SessionID  int    `json:"session_id"`
	// CreateTime is the process creation time in Unix seconds (0 = unknown).
	CreateTime int64  `json:"create_time"`
	Hash       string `json:"hash"` // SHA-256 of the image, empty when not computed
	// Baseline marks the processes that were already running when the agent
	// started (first snapshot), as opposed to processes created afterwards.
	Baseline bool `json:"baseline"`
	// IsContainer reports whether the process ran inside a container namespace
	// (captured while /proc/<pid> was still alive on Linux).
	IsContainer bool `json:"is_container,omitempty"`
}

// ProcessEntry is one row of a process snapshot. The platform-specific code
// fills it from the native source (Toolhelp/PEB on Windows, /proc on Linux).
type ProcessEntry struct {
	Name            string
	ProcessID       uint32
	ParentProcessID uint32
	ExePath         string
	CommandLine     string
	CreateTime      int64 // Unix seconds, 0 when unknown
	SessionID       int   // 0 when unknown
	IsContainer     bool
}

// ProcessLookup resolves a PID to its executable using the latest snapshot.
// The network collector uses it to attach the owning process to a connection.
type ProcessLookup interface {
	LookupProcess(pid int) (name, path string, ok bool)
}

// ProcessContext holds extended metadata resolved from the process snapshot.
type ProcessContext struct {
	Name        string
	Path        string
	CommandLine string
	ParentPID   int
	ParentName  string
	ParentPath  string
	User        string
}

// ProcessContextLookup is an optional extension of ProcessLookup that returns
// command line, parent metadata and user when available.
type ProcessContextLookup interface {
	ProcessLookup
	LookupProcessContext(pid int) (ProcessContext, bool)
}

// procKey identifies a process by PID and creation time so that a reused PID
// is reported as a new process instead of being confused with the old one.
type procKey struct {
	pid     uint32
	created int64
}

type ProcessCollector struct {
	interval     time.Duration
	maxHashBytes int64
	hasher       *hasher

	// snap and describe are the platform-specific parts; tests replace them.
	snap     func() ([]ProcessEntry, error)
	describe func(p ProcessEntry, byPID map[uint32]ProcessEntry, baseline bool) *ProcessData

	mu       sync.Mutex // guards snapshot and last
	snapshot map[uint32]ProcessEntry
	last     map[procKey]struct{}
	started  bool
}

func NewProcessCollector() *ProcessCollector {
	c := &ProcessCollector{
		interval:     envDuration("SENTINEL_PROCESS_INTERVAL", 2*time.Second),
		maxHashBytes: envInt("SENTINEL_MAX_HASH_BYTES", 128<<20),
		snapshot:     make(map[uint32]ProcessEntry),
		last:         make(map[procKey]struct{}),
	}
	c.hasher = newHasher(c.maxHashBytes, int(envInt("SENTINEL_HASH_CACHE_ENTRIES", 4096)))
	c.snap = c.getProcessesNative
	c.describe = c.describePlatform
	return c
}

// Start polls the process list until ctx is cancelled and pushes one
// ProcessData per newly detected process to eventCh.
//
// A nil channel is accepted on purpose so callers can keep a uniform
// "Start(ctx, ch)" shape, but the collector does nothing in that case:
// collecting data just to discard it would waste CPU and disk for no value.
func (c *ProcessCollector) Start(ctx context.Context, eventCh chan<- interface{}) {
	if eventCh == nil {
		return
	}

	// Take the initial baseline snapshot immediately.
	c.collect(ctx, eventCh)

	// Start real-time ETW / proc_connector monitoring when available.
	// When a health callback is provided (Windows ETW), stay at the fast poll
	// interval until real-time callbacks are verified flowing, and fall back
	// to fast polling if the real-time session ever exits.
	pollInterval := c.interval
	const slowPollInterval = 30 * time.Second
	realtimeStarted, realtimeHealthy := c.startRealtimeProcessMonitor(ctx, eventCh)
	if realtimeStarted && realtimeHealthy == nil {
		pollInterval = slowPollInterval
	}

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.collect(ctx, eventCh)
			if realtimeStarted && realtimeHealthy != nil {
				want := c.interval
				if realtimeHealthy() {
					want = slowPollInterval
				}
				if want != pollInterval {
					pollInterval = want
					ticker.Reset(pollInterval)
				}
			}
		}
	}
}

func (c *ProcessCollector) collect(ctx context.Context, eventCh chan<- interface{}) {
	procs, err := c.snap()
	if err != nil {
		log.Printf("process collector: %v", err)
		return
	}

	byPID := make(map[uint32]ProcessEntry, len(procs))
	current := make(map[procKey]struct{}, len(procs))
	var fresh []ProcessEntry

	c.mu.Lock()
	for _, p := range procs {
		if p.ProcessID == 0 {
			continue // idle process
		}
		byPID[p.ProcessID] = p
		key := procKey{pid: p.ProcessID, created: p.CreateTime}
		current[key] = struct{}{}
		if _, seen := c.last[key]; !seen {
			fresh = append(fresh, p)
		}
	}
	c.snapshot = byPID
	baseline := !c.started
	c.last = current
	c.started = true
	c.mu.Unlock()

	for _, p := range fresh {
		data := c.describe(p, byPID, baseline)
		select {
		case eventCh <- data:
		case <-ctx.Done():
			return
		}
	}
}

// SnapshotProcesses returns the current process list from the native source.
func SnapshotProcesses() ([]ProcessEntry, error) {
	return (&ProcessCollector{}).getProcessesNative()
}

// SnapshotProcessesLight returns the active process table without performing
// cross-process PEB memory reads for command lines. Use it in high-frequency
// resource/behavior sampling loops where only PID, PPID, Name, and ExePath matter.
func SnapshotProcessesLight() ([]ProcessEntry, error) {
	return (&ProcessCollector{}).getProcessesLight()
}

// recordRealtimeEntry updates both snapshot and last under c.mu so a process
// captured via ETW or proc_connector is not emitted a second time on the next
// periodic snapshot sweep.
func (c *ProcessCollector) recordRealtimeEntry(entry ProcessEntry) (map[uint32]ProcessEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := procKey{pid: entry.ProcessID, created: entry.CreateTime}
	if _, already := c.last[key]; already {
		return nil, false
	}
	if c.last == nil {
		c.last = make(map[procKey]struct{})
	}
	c.last[key] = struct{}{}
	byPID := make(map[uint32]ProcessEntry, len(c.snapshot)+1)
	for k, v := range c.snapshot {
		byPID[k] = v
	}
	byPID[entry.ProcessID] = entry
	c.snapshot = byPID
	return byPID, true
}

// newProcessData builds the platform-independent part of a process event.
func newProcessData(p ProcessEntry, byPID map[uint32]ProcessEntry, baseline bool) *ProcessData {
	data := &ProcessData{
		ID:          int(p.ProcessID),
		PPID:        int(p.ParentProcessID),
		Name:        p.Name,
		Path:        p.ExePath,
		CommandLine: p.CommandLine,
		ParentID:    int(p.ParentProcessID),
		CreateTime:  p.CreateTime,
		Baseline:    baseline,
		IsContainer: p.IsContainer,
	}
	if !data.IsContainer && p.ParentProcessID != 0 {
		if parent, ok := byPID[p.ParentProcessID]; ok && parent.IsContainer {
			if p.CreateTime == 0 || parent.CreateTime <= p.CreateTime {
				data.IsContainer = true
			}
		}
	}
	parentName, parentPath := resolveParent(p, byPID)
	data.ParentPath = parentPath
	if parentPath != "" {
		data.ParentName = parentPath
	} else {
		data.ParentName = parentName
	}
	return data
}

// LookupProcess implements ProcessLookup from the most recent snapshot.
func (c *ProcessCollector) LookupProcess(pid int) (name, path string, ok bool) {
	if pid <= 0 {
		return "", "", false
	}
	c.mu.Lock()
	p, found := c.snapshot[uint32(pid)]
	c.mu.Unlock()
	if !found {
		return "", "", false
	}
	return p.Name, p.ExePath, true
}

// LookupProcessContext implements ProcessContextLookup from the most recent snapshot.
func (c *ProcessCollector) LookupProcessContext(pid int) (ProcessContext, bool) {
	if pid <= 0 {
		return ProcessContext{}, false
	}
	c.mu.Lock()
	p, found := c.snapshot[uint32(pid)]
	if !found {
		c.mu.Unlock()
		return ProcessContext{}, false
	}
	parentName, parentPath := resolveParent(p, c.snapshot)
	c.mu.Unlock()
	return ProcessContext{
		Name:        p.Name,
		Path:        p.ExePath,
		CommandLine: p.CommandLine,
		ParentPID:   int(p.ParentProcessID),
		ParentName:  parentName,
		ParentPath:  parentPath,
		User:        processUserForEntry(p),
	}, true
}

// resolveParent returns the parent's name and image path. The OS only gives
// us a parent PID, and PIDs are recycled: if the candidate parent is younger
// than the child, the original parent already exited and the PID belongs to
// an unrelated process, so it must not be attributed.
func resolveParent(p ProcessEntry, byPID map[uint32]ProcessEntry) (name, path string) {
	if p.ParentProcessID == 0 {
		return "", ""
	}
	parent, ok := byPID[p.ParentProcessID]
	if !ok {
		return "", ""
	}
	if p.CreateTime != 0 && parent.CreateTime > p.CreateTime {
		return "", ""
	}
	return parent.Name, parent.ExePath
}
