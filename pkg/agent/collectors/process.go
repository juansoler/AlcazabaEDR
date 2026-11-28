package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"os"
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
	ParentID   int    `json:"parent_id"`
	SessionID  int    `json:"session_id"`
	// CreateTime is the process creation time in Unix seconds (0 = unknown).
	CreateTime int64  `json:"create_time"`
	Hash       string `json:"hash"` // SHA-256 of the image, empty when not computed
	// Baseline marks the processes that were already running when the agent
	// started (first snapshot), as opposed to processes created afterwards.
	Baseline bool `json:"baseline"`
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
}

// ProcessLookup resolves a PID to its executable using the latest snapshot.
// The network collector uses it to attach the owning process to a connection.
type ProcessLookup interface {
	LookupProcess(pid int) (name, path string, ok bool)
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

	// snap and describe are the platform-specific parts; tests replace them.
	snap     func() ([]ProcessEntry, error)
	describe func(p ProcessEntry, byPID map[uint32]ProcessEntry, baseline bool) *ProcessData

	mu       sync.Mutex // guards snapshot
	snapshot map[uint32]ProcessEntry

	// last and started are only touched by the collector goroutine.
	last    map[procKey]struct{}
	started bool
}

func NewProcessCollector() *ProcessCollector {
	c := &ProcessCollector{
		interval:     envDuration("SENTINEL_PROCESS_INTERVAL", 2*time.Second),
		maxHashBytes: envInt("SENTINEL_MAX_HASH_BYTES", 128<<20),
		snapshot:     make(map[uint32]ProcessEntry),
		last:         make(map[procKey]struct{}),
	}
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

	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.collect(ctx, eventCh)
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

	c.setSnapshot(byPID)
	baseline := !c.started
	c.last = current
	c.started = true

	for _, p := range fresh {
		data := c.describe(p, byPID, baseline)
		select {
		case eventCh <- data:
		case <-ctx.Done():
			return
		}
	}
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
	}
	parentName, parentPath := resolveParent(p, byPID)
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

func (c *ProcessCollector) setSnapshot(byPID map[uint32]ProcessEntry) {
	c.mu.Lock()
	c.snapshot = byPID
	c.mu.Unlock()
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

// hashFile returns the SHA-256 of a regular file, or "" when the file cannot
// be read or is larger than maxBytes (large images are skipped to keep the
// agent's CPU and I/O usage low).
func hashFile(path string, maxBytes int64) string {
	if path == "" {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return ""
	}

	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxBytes+1)); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
