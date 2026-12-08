package collectors

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// HashData describes a newly observed executable or script file on disk.
type HashData struct {
	FilePath  string `json:"file_path"`
	SHA256    string `json:"sha256"`
	FileSize  int64  `json:"file_size"`
	Timestamp int64  `json:"timestamp"`
}

// FileWatcher periodically scans user-writable drop directories for new
// executables/scripts and emits HashData events using the bounded hasher cache.
type FileWatcher struct {
	dirs     []string
	interval time.Duration
	hasher   *hasher
	seen     map[string]time.Time
}

// NewFileWatcher creates a watcher for common drop locations.
func NewFileWatcher() *FileWatcher {
	return &FileWatcher{
		dirs:     defaultWatchDirs(),
		interval: envDuration("SENTINEL_FILE_WATCH_INTERVAL", 5*time.Second),
		hasher:   newHasher(envInt("SENTINEL_MAX_HASH_BYTES", 128<<20), 4096),
		seen:     make(map[string]time.Time),
	}
}

// Start runs the file watcher loop until ctx is cancelled.
func (w *FileWatcher) Start(ctx context.Context, eventCh chan<- interface{}) {
	if eventCh == nil || len(w.dirs) == 0 {
		return
	}
	w.scan(ctx, eventCh, true)

	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.scan(ctx, eventCh, false)
		}
	}
}

func (w *FileWatcher) scan(ctx context.Context, eventCh chan<- interface{}, baseline bool) {
	for _, dir := range w.dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !isInterestingFile(entry.Name()) {
				continue
			}
			full := filepath.Join(dir, entry.Name())
			info, err := entry.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			if prev, ok := w.seen[full]; ok && prev.Equal(info.ModTime()) {
				continue
			}
			w.seen[full] = info.ModTime()
			if baseline {
				continue
			}
			sha := w.hasher.SHA256(full)
			if sha == "" {
				continue
			}
			select {
			case eventCh <- &HashData{
				FilePath:  full,
				SHA256:    sha,
				FileSize:  info.Size(),
				Timestamp: time.Now().Unix(),
			}:
			case <-ctx.Done():
				return
			}
		}
	}
}

func isInterestingFile(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".exe", ".dll", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".msi", ".sh", ".elf", ".bin":
		return true
	}
	return runtime.GOOS == "linux" && ext == ""
}

func defaultWatchDirs() []string {
	var dirs []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dirs = append(dirs, filepath.Join(home, "Downloads"))
	}
	if tmp := os.TempDir(); tmp != "" {
		dirs = append(dirs, tmp)
	}
	if runtime.GOOS == "linux" {
		dirs = append(dirs, "/dev/shm", "/var/tmp")
	}
	return dirs
}
