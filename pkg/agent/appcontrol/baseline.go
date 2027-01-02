package appcontrol

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"sentinel/pkg/common"
)

const (
	defaultBaselineMaxFiles = 2500
	maxBaselineFileBytes    = 150 << 20 // 150 MiB
)

// SignatureResolver resolves SHA-256 and code-signing status for an executable path.
type SignatureResolver func(path string) (sha256Hex string, signedValid bool, signer string)

// DefaultInstalledDirs returns standard installed-software directories for goos.
func DefaultInstalledDirs(goos string) []string {
	switch strings.ToLower(goos) {
	case "windows":
		return []string{`C:\Program Files`, `C:\Program Files (x86)`}
	case "darwin":
		return []string{"/Applications", "/usr/local/bin", "/opt/homebrew/bin"}
	default:
		return []string{"/opt", "/usr/local/bin", "/usr/local/sbin", "/snap"}
	}
}

// CaptureBaseline builds a golden baseline of SHA-256 hashes from currently
// running processes and executables inside installed-software directories.
func CaptureBaseline(hostID, goos string, running []ProcessCandidate, extraDirs []string, maxFiles int, resolve SignatureResolver) common.AppControlBaselineReport {
	dirs := DefaultInstalledDirs(goos)
	dirs = append(dirs, extraDirs...)
	return CaptureBaselineDirs(hostID, goos, running, dirs, maxFiles, resolve)
}

// CaptureBaselineDirs captures a golden baseline strictly from running processes and the provided dirs.
func CaptureBaselineDirs(hostID, goos string, running []ProcessCandidate, dirs []string, maxFiles int, resolve SignatureResolver) common.AppControlBaselineReport {
	now := time.Now().Unix()
	if maxFiles <= 0 {
		maxFiles = defaultBaselineMaxFiles
	}
	report := common.AppControlBaselineReport{
		HostID:     hostID,
		OS:         goos,
		CapturedAt: now,
	}

	seenPaths := make(map[string]common.AppControlBaselineEntry)
	uniqueHashes := make(map[string]bool)

	record := func(rawPath, name, source string) {
		clean := ResolveExecutablePath(strings.TrimSpace(rawPath))
		if clean == "" {
			return
		}
		norm := normalizePath(clean)
		if _, exists := seenPaths[norm]; exists {
			return
		}
		info, err := os.Stat(clean)
		if err != nil || info.IsDir() || info.Size() == 0 || info.Size() > maxBaselineFileBytes {
			return
		}
		if resolve == nil {
			return
		}
		sha, signed, signer := resolve(clean)
		sha = strings.ToLower(strings.TrimSpace(sha))
		if sha == "" {
			return
		}
		if name == "" {
			name = filepath.Base(clean)
		}
		entry := common.AppControlBaselineEntry{
			Path:        clean,
			Name:        name,
			SHA256:      sha,
			Signer:      signer,
			SignedValid: signed,
			Source:      source,
			HostID:      hostID,
			UpdatedAt:   now,
		}
		seenPaths[norm] = entry
		uniqueHashes[sha] = true
		if source == "running" {
			report.TotalRunning++
		} else {
			report.TotalInstalled++
		}
	}

	// 1. Running processes first (highest priority).
	for _, proc := range running {
		if len(seenPaths) >= maxFiles {
			break
		}
		if proc.FilePath != "" {
			record(proc.FilePath, proc.ProcessName, "running")
		}
	}

	// 2. Installed software directories.
	for _, dir := range dirs {
		if len(seenPaths) >= maxFiles {
			break
		}
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info == nil || len(seenPaths) >= maxFiles {
				return nil
			}
			if info.IsDir() {
				return nil
			}
			if !isBaselineExecutable(goos, path, info) {
				return nil
			}
			record(path, info.Name(), "installed")
			return nil
		})
	}

	entries := make([]common.AppControlBaselineEntry, 0, len(seenPaths))
	for _, e := range seenPaths {
		entries = append(entries, e)
	}
	report.Entries = entries
	report.TotalUniqueHashes = len(uniqueHashes)
	return report
}

func isBaselineExecutable(goos, path string, info os.FileInfo) bool {
	if info.Size() == 0 || info.Size() > maxBaselineFileBytes {
		return false
	}
	ext := strings.ToLower(filepath.Ext(path))
	if strings.EqualFold(goos, "windows") {
		return ext == ".exe" || ext == ".com" || ext == ".scr"
	}
	// On Linux/macOS require executable bit and avoid scanning non-binary asset files.
	if info.Mode()&0111 == 0 {
		return false
	}
	lower := normalizePath(path)
	if strings.Contains(lower, ".app/contents/macos/") || strings.Contains(lower, "/bin/") || strings.Contains(lower, "/sbin/") || strings.HasPrefix(lower, "/opt/") {
		return true
	}
	return ext == "" || ext == ".bin" || ext == ".appimage"
}

// CapturePostInstallDelta scans newly added install directories (from inventory
// diff) plus executables created/modified in standard/watched install directories
// after startedAt, returning BaselineEntries tagged with source "managed_deploy".
func CapturePostInstallDelta(hostID, goos string, beforeDirs, afterDirs []string, startedAt time.Time, maxFiles int, resolve SignatureResolver) []common.AppControlBaselineEntry {
	watchDirs := DefaultInstalledDirs(goos)
	if strings.EqualFold(goos, "windows") {
		if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
			watchDirs = append(watchDirs, filepath.Join(localAppData, "Programs"))
		}
	}
	watchDirs = append(watchDirs, afterDirs...)
	return CapturePostInstallDeltaDirs(hostID, goos, beforeDirs, afterDirs, watchDirs, startedAt, maxFiles, resolve)
}

// CapturePostInstallDeltaDirs is the explicit-watchDirs form of CapturePostInstallDelta.
func CapturePostInstallDeltaDirs(hostID, goos string, beforeDirs, afterDirs, watchDirs []string, startedAt time.Time, maxFiles int, resolve SignatureResolver) []common.AppControlBaselineEntry {
	if resolve == nil {
		return nil
	}
	if maxFiles <= 0 {
		maxFiles = 500
	}
	now := time.Now().Unix()
	cutoff := startedAt.Add(-10 * time.Second)

	beforeSet := make(map[string]bool, len(beforeDirs))
	for _, d := range beforeDirs {
		if norm := normalizePath(ResolveExecutablePath(strings.TrimSpace(d))); norm != "" {
			beforeSet[norm] = true
		}
	}

	newDirSet := make(map[string]bool)
	var newDirs []string
	for _, d := range afterDirs {
		clean := ResolveExecutablePath(strings.TrimSpace(d))
		norm := normalizePath(clean)
		if norm == "" || beforeSet[norm] || newDirSet[norm] {
			continue
		}
		newDirSet[norm] = true
		newDirs = append(newDirs, clean)
	}

	seenPaths := make(map[string]bool)
	var entries []common.AppControlBaselineEntry

	record := func(rawPath, name string) {
		if len(entries) >= maxFiles {
			return
		}
		clean := ResolveExecutablePath(strings.TrimSpace(rawPath))
		norm := normalizePath(clean)
		if norm == "" || seenPaths[norm] {
			return
		}
		sha, signed, signer := resolve(clean)
		sha = strings.ToLower(strings.TrimSpace(sha))
		if sha == "" {
			return
		}
		seenPaths[norm] = true
		if name == "" {
			name = filepath.Base(clean)
		}
		entries = append(entries, common.AppControlBaselineEntry{
			Path:        clean,
			Name:        name,
			SHA256:      sha,
			Signer:      signer,
			SignedValid: signed,
			Source:      "managed_deploy",
			HostID:      hostID,
			UpdatedAt:   now,
		})
	}

	// Pass 1: Walk every newly added install directory regardless of file mtime,
	// because MSI/archive installers often preserve old build timestamps.
	for _, dir := range newDirs {
		if len(entries) >= maxFiles {
			break
		}
		if _, err := os.Stat(dir); err != nil {
			continue
		}
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info == nil || info.IsDir() || len(entries) >= maxFiles {
				return nil
			}
			if !isBaselineExecutable(goos, path, info) {
				return nil
			}
			record(path, info.Name())
			return nil
		})
	}

	// Pass 2: Walk watched/existing install directories and capture any executable
	// whose own mtime or immediate parent directory mtime is newer than cutoff.
	parentRecent := make(map[string]bool)
	isParentRecent := func(path string) bool {
		parent := filepath.Dir(path)
		if recent, ok := parentRecent[parent]; ok {
			return recent
		}
		info, err := os.Stat(parent)
		recent := err == nil && info.ModTime().After(cutoff)
		parentRecent[parent] = recent
		return recent
	}

	for _, dir := range watchDirs {
		if len(entries) >= maxFiles {
			break
		}
		cleanDir := ResolveExecutablePath(strings.TrimSpace(dir))
		normDir := normalizePath(cleanDir)
		if normDir == "" || newDirSet[normDir] {
			continue
		}
		if _, err := os.Stat(cleanDir); err != nil {
			continue
		}
		_ = filepath.Walk(cleanDir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info == nil || info.IsDir() || len(entries) >= maxFiles {
				return nil
			}
			if !isBaselineExecutable(goos, path, info) {
				return nil
			}
			if !info.ModTime().After(cutoff) && !isParentRecent(path) {
				return nil
			}
			record(path, info.Name())
			return nil
		})
	}

	return entries
}
