package collectors

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// HashData describes a newly observed executable, script or archive file on disk.
type HashData struct {
	FilePath     string `json:"file_path"`
	SHA256       string `json:"sha256"`
	FileSize     int64  `json:"file_size"`
	Timestamp    int64  `json:"timestamp"`
	CreatorImage string `json:"creator_image,omitempty"`
	CreatorPID   int    `json:"creator_pid,omitempty"`
}

// FileWatcher periodically scans user-writable drop directories for new
// executables, scripts and archives and emits HashData events using the bounded hasher cache.
type FileWatcher struct {
	dirs     []string
	interval time.Duration
	hasher   *hasher
	seen     map[string]time.Time
}

// NewFileWatcher creates a watcher for common drop locations across all user profiles.
func NewFileWatcher() *FileWatcher {
	return &FileWatcher{
		dirs:     DefaultWatchDirs(),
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
			if entry.IsDir() || !IsInterestingFile(entry.Name()) {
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
			// During initial baseline, skip old historical files (>30m) to avoid flood,
			// but still emit recently dropped files so threats downloaded right before
			// agent startup/restart are inspected.
			if baseline && time.Since(info.ModTime()) > 30*time.Minute {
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

// IsInterestingFile reports whether a dropped filename should be hashed and YARA-scanned.
func IsInterestingFile(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".exe", ".dll", ".sys", ".scr", ".com", ".cpl",
		".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".py",
		".msi", ".jar", ".lnk", ".zip", ".iso",
		".sh", ".elf", ".bin":
		return true
	}
	return runtime.GOOS == "linux" && ext == ""
}

// DefaultWatchDirs returns user drop directories (Downloads, Desktop, Temp),
// enumerating all real user profiles so agents running as SYSTEM or root still
// monitor active desktop user downloads.
func DefaultWatchDirs() []string {
	seen := make(map[string]bool)
	var dirs []string
	addDir := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		key := clean
		if runtime.GOOS == "windows" {
			key = strings.ToLower(clean)
		}
		if seen[key] {
			return
		}
		if info, err := os.Stat(clean); err == nil && info.IsDir() {
			seen[key] = true
			dirs = append(dirs, clean)
		}
	}

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		addDir(filepath.Join(home, "Downloads"))
		addDir(filepath.Join(home, "Desktop"))
	}
	if tmp := os.TempDir(); tmp != "" {
		addDir(tmp)
	}

	if runtime.GOOS == "windows" {
		sysDrive := os.Getenv("SystemDrive")
		if sysDrive == "" {
			sysDrive = "C:"
		}
		usersRoot := filepath.Join(sysDrive+`\`, "Users")
		if entries, err := os.ReadDir(usersRoot); err == nil {
			for _, e := range entries {
				if !e.IsDir() {
					continue
				}
				lower := strings.ToLower(e.Name())
				if lower == "all users" || lower == "default" || lower == "default user" {
					continue
				}
				profile := filepath.Join(usersRoot, e.Name())
				addDir(filepath.Join(profile, "Downloads"))
				addDir(filepath.Join(profile, "Desktop"))
				addDir(filepath.Join(profile, "AppData", "Local", "Temp"))
			}
		}
		addDir(`C:\Temp`)
	} else if runtime.GOOS == "linux" {
		if entries, err := os.ReadDir("/home"); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					addDir(filepath.Join("/home", e.Name(), "Downloads"))
				}
			}
		}
		addDir("/dev/shm")
		addDir("/var/tmp")
	}
	return dirs
}
