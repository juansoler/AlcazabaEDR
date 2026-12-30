package collectors

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	fimMaxTrackedFiles = 5000
	fimMaxDepth        = 4
	fimMaxHashBytes    = 32 << 20 // 32 MiB
)

type fimEntry struct {
	SHA256  string
	Size    int64
	ModTime time.Time
}

// FIMCollector monitors critical system and configuration paths in real time
// (ReadDirectoryChangesW on Windows, inotify on Linux) plus periodic hash
// verification to detect creations, modifications and deletions.
type FIMCollector struct {
	paths    []string
	interval time.Duration
	hasher   *hasher

	mu       sync.Mutex
	baseline map[string]fimEntry
}

// NewFIMCollector creates a File Integrity Monitoring collector.
func NewFIMCollector(paths []string) *FIMCollector {
	if len(paths) == 0 {
		paths = DefaultFIMPaths()
	}
	if custom := strings.TrimSpace(os.Getenv("SENTINEL_FIM_PATHS")); custom != "" {
		for _, p := range strings.Split(custom, ",") {
			if p = strings.TrimSpace(p); p != "" {
				paths = append(paths, p)
			}
		}
	}
	return &FIMCollector{
		paths:    dedupePaths(paths),
		interval: envDuration("SENTINEL_FIM_INTERVAL", 30*time.Second),
		hasher:   newHasher(fimMaxHashBytes, 4096),
		baseline: make(map[string]fimEntry),
	}
}

// DefaultFIMPaths returns critical OS and persistence paths per platform.
func DefaultFIMPaths() []string {
	if runtime.GOOS == "windows" {
		return []string{
			`C:\Windows\System32\drivers\etc`,
			`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`,
			`C:\Windows\System32\Tasks`,
		}
	}
	if runtime.GOOS == "linux" {
		return []string{
			"/etc/passwd",
			"/etc/shadow",
			"/etc/sudoers",
			"/etc/sudoers.d",
			"/etc/ssh/sshd_config",
			"/etc/crontab",
			"/etc/cron.d",
			"/etc/ld.so.preload",
			"/etc/systemd/system",
			"/root/.ssh/authorized_keys",
		}
	}
	return nil
}

// Start runs the baseline scan, starts OS-native real-time directory watches
// where available, and processes changes until ctx is cancelled.
func (f *FIMCollector) Start(ctx context.Context, eventCh chan<- interface{}) {
	if eventCh == nil || strings.EqualFold(os.Getenv("SENTINEL_FIM_ENABLED"), "false") || len(f.paths) == 0 {
		return
	}

	f.ScanOnce(ctx, eventCh, true)

	triggerCh := make(chan struct{}, 16)
	watchDirs := f.resolveWatchDirs()
	_ = startFIMRealtimeWatch(ctx, watchDirs, triggerCh)

	ticker := time.NewTicker(f.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			f.ScanOnce(ctx, eventCh, false)
		case <-triggerCh:
			// Debounce rapid bursts of file writes (200ms).
			timer := time.NewTimer(200 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			for len(triggerCh) > 0 {
				<-triggerCh
			}
			f.ScanOnce(ctx, eventCh, false)
		}
	}
}

// ScanOnce compares the current state of watched paths against the baseline.
// When baseline is true it records initial state without emitting alerts.
func (f *FIMCollector) ScanOnce(ctx context.Context, eventCh chan<- interface{}, baseline bool) {
	current := make(map[string]fimEntry)
	for _, target := range f.paths {
		if ctx.Err() != nil {
			return
		}
		info, err := os.Stat(target)
		if err != nil {
			continue
		}
		if !info.IsDir() {
			if info.Mode().IsRegular() {
				if sha := f.hasher.SHA256(target); sha != "" {
					current[target] = fimEntry{SHA256: sha, Size: info.Size(), ModTime: info.ModTime()}
				}
			}
			continue
		}
		f.walkDirBounded(ctx, target, 0, current)
	}

	f.mu.Lock()
	if baseline {
		f.baseline = current
		f.mu.Unlock()
		return
	}
	prev := f.baseline
	f.baseline = current
	f.mu.Unlock()

	now := time.Now().Unix()
	var events []*FIMEventData

	for path, cur := range current {
		old, existed := prev[path]
		if !existed {
			events = append(events, &FIMEventData{
				FilePath:  path,
				Operation: "created",
				NewSHA256: cur.SHA256,
				FileSize:  cur.Size,
				Severity:  classifyFIMPathSeverity(path),
				Timestamp: now,
			})
		} else if old.SHA256 != cur.SHA256 {
			events = append(events, &FIMEventData{
				FilePath:  path,
				Operation: "modified",
				OldSHA256: old.SHA256,
				NewSHA256: cur.SHA256,
				FileSize:  cur.Size,
				Severity:  classifyFIMPathSeverity(path),
				Timestamp: now,
			})
		}
	}

	for path, old := range prev {
		if _, exists := current[path]; !exists {
			events = append(events, &FIMEventData{
				FilePath:  path,
				Operation: "deleted",
				OldSHA256: old.SHA256,
				FileSize:  old.Size,
				Severity:  classifyFIMPathSeverity(path),
				Timestamp: now,
			})
		}
	}

	for _, ev := range events {
		select {
		case eventCh <- ev:
		case <-ctx.Done():
			return
		}
	}
}

func (f *FIMCollector) walkDirBounded(ctx context.Context, dir string, depth int, current map[string]fimEntry) {
	if ctx.Err() != nil || depth > fimMaxDepth || len(current) >= fimMaxTrackedFiles {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if ctx.Err() != nil || len(current) >= fimMaxTrackedFiles {
			return
		}
		name := entry.Name()
		full := filepath.Join(dir, name)
		if entry.IsDir() {
			if name == ".git" || name == "node_modules" || name == "__pycache__" {
				continue
			}
			if depth < fimMaxDepth {
				f.walkDirBounded(ctx, full, depth+1, current)
			}
			continue
		}
		eInfo, err := entry.Info()
		if err != nil || !eInfo.Mode().IsRegular() || eInfo.Size() > fimMaxHashBytes {
			continue
		}
		if sha := f.hasher.SHA256(full); sha != "" {
			current[full] = fimEntry{SHA256: sha, Size: eInfo.Size(), ModTime: eInfo.ModTime()}
		}
	}
}

func (f *FIMCollector) resolveWatchDirs() []string {
	var dirs []string
	for _, p := range f.paths {
		if info, err := os.Stat(p); err == nil {
			if info.IsDir() {
				dirs = append(dirs, p)
			} else {
				dirs = append(dirs, filepath.Dir(p))
			}
		}
	}
	return dedupePaths(dirs)
}

func classifyFIMPathSeverity(path string) string {
	lower := strings.ToLower(filepath.ToSlash(path))
	switch {
	case strings.Contains(lower, "ld.so.preload"),
		strings.Contains(lower, "/etc/shadow"),
		strings.Contains(lower, "/etc/sudoers"),
		strings.Contains(lower, "authorized_keys"),
		strings.Contains(lower, "drivers/etc/hosts"),
		strings.Contains(lower, "/startup/"):
		return "critical"
	default:
		return "high"
	}
}

func dedupePaths(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		p = filepath.Clean(strings.TrimSpace(p))
		if p == "" || p == "." {
			continue
		}
		key := p
		if runtime.GOOS == "windows" {
			key = strings.ToLower(p)
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, p)
		}
	}
	return out
}
