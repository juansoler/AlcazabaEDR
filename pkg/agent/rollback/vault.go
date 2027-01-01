package rollback

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxFileBytes = 16 << 20  // 16 MiB per file
	defaultQuotaBytes   = 256 << 20 // 256 MiB total vault quota
)

var highValueExtensions = map[string]bool{
	".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".ppt": true, ".pptx": true,
	".pdf": true, ".txt": true, ".csv": true, ".md": true, ".rtf": true,
	".json": true, ".xml": true, ".yaml": true, ".yml": true, ".sql": true,
	".db": true, ".sqlite": true, ".sqlite3": true, ".kdbx": true,
	".png": true, ".jpg": true, ".jpeg": true, ".zip": true, ".7z": true,
	".key": true, ".pem": true, ".crt": true, ".pfx": true, ".p12": true,
}

// SnapshotEntry tracks a copy-on-write backup stored in the rollback vault.
type SnapshotEntry struct {
	OriginalPath string    `json:"original_path"`
	BlobSHA256   string    `json:"blob_sha256"`
	Size         int64     `json:"size"`
	ModTimeUnix  int64     `json:"mod_time_unix"`
	Snapshotted  time.Time `json:"snapshotted"`
}

// RestoreReport summarizes the result of a ransomware rollback operation.
type RestoreReport struct {
	Requested int      `json:"requested"`
	Restored  int      `json:"restored"`
	Failed    int      `json:"failed"`
	Files     []string `json:"files,omitempty"`
	Errors    []string `json:"errors,omitempty"`
	Timestamp int64    `json:"timestamp"`
}

// VaultStatus describes the live readiness of the local rollback vault.
type VaultStatus struct {
	Enabled             bool  `json:"enabled"`
	TotalSnapshots      int   `json:"total_snapshots"`
	TotalBytes          int64 `json:"total_bytes"`
	QuotaBytes          int64 `json:"quota_bytes"`
	RestoredCount       int64 `json:"restored_count"`
	LastRestoreAt       int64 `json:"last_restore_at,omitempty"`
	ShadowCopyAvailable bool  `json:"shadow_copy_available"`
}

// Vault is a content-addressed, quota-bounded ransomware rollback store.
type Vault struct {
	mu            sync.Mutex
	rootDir       string
	blobsDir      string
	manifestPath  string
	maxFileBytes  int64
	quotaBytes    int64
	entries       map[string]SnapshotEntry
	totalBytes    int64
	restoredCount int64
	lastRestoreAt int64
}

// OpenVault initializes or reloads a rollback vault at rootDir.
func OpenVault(rootDir string, quotaBytes int64) (*Vault, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, errors.New("vault directory cannot be empty")
	}
	if quotaBytes <= 0 {
		quotaBytes = defaultQuotaBytes
	}
	blobsDir := filepath.Join(rootDir, "blobs")
	if err := os.MkdirAll(blobsDir, 0700); err != nil {
		return nil, err
	}
	v := &Vault{
		rootDir:      rootDir,
		blobsDir:     blobsDir,
		manifestPath: filepath.Join(rootDir, "manifest.json"),
		maxFileBytes: defaultMaxFileBytes,
		quotaBytes:   quotaBytes,
		entries:      make(map[string]SnapshotEntry),
	}
	v.loadManifest()
	return v, nil
}

// IsHighValueFile reports whether path has an extension worth protecting in the vault.
func IsHighValueFile(path string) bool {
	return highValueExtensions[strings.ToLower(filepath.Ext(path))]
}

// SnapshotFile captures a verified SHA-256 copy-on-write snapshot of path.
func (v *Vault) SnapshotFile(path string) (SnapshotEntry, error) {
	clean, err := filepath.Abs(path)
	if err != nil {
		return SnapshotEntry{}, err
	}
	info, err := os.Stat(clean)
	if err != nil {
		return SnapshotEntry{}, err
	}
	if info.IsDir() || info.Size() == 0 || info.Size() > v.maxFileBytes {
		return SnapshotEntry{}, errors.New("file ineligible for snapshot")
	}

	raw, err := os.ReadFile(clean)
	if err != nil {
		return SnapshotEntry{}, err
	}
	sum := sha256.Sum256(raw)
	hashHex := hex.EncodeToString(sum[:])

	v.mu.Lock()
	defer v.mu.Unlock()

	blobPath := filepath.Join(v.blobsDir, hashHex)
	if _, err := os.Stat(blobPath); os.IsNotExist(err) {
		v.evictLocked(int64(len(raw)))
		if err := os.WriteFile(blobPath, raw, 0600); err != nil {
			return SnapshotEntry{}, err
		}
		v.totalBytes += int64(len(raw))
	}

	entry := SnapshotEntry{
		OriginalPath: clean,
		BlobSHA256:   hashHex,
		Size:         int64(len(raw)),
		ModTimeUnix:  info.ModTime().Unix(),
		Snapshotted:  time.Now().UTC(),
	}
	v.entries[clean] = entry
	v.saveManifestLocked()
	return entry, nil
}

// SeedDirectories snapshots eligible high-value files across dirs up to maxFiles.
func (v *Vault) SeedDirectories(dirs []string, maxFiles int) int {
	if maxFiles <= 0 {
		maxFiles = 500
	}
	count := 0
	for _, dir := range dirs {
		if count >= maxFiles {
			break
		}
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info == nil || info.IsDir() || count >= maxFiles {
				return nil
			}
			if !IsHighValueFile(path) || info.Size() > v.maxFileBytes || info.Size() == 0 {
				return nil
			}
			if _, err := v.SnapshotFile(path); err == nil {
				count++
			}
			return nil
		})
	}
	return count
}

// RestoreFiles atomically restores the requested paths from verified vault blobs.
func (v *Vault) RestoreFiles(paths []string) RestoreReport {
	report := RestoreReport{
		Requested: len(paths),
		Timestamp: time.Now().Unix(),
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	for _, p := range paths {
		clean, err := filepath.Abs(p)
		if err != nil {
			report.Failed++
			report.Errors = append(report.Errors, err.Error())
			continue
		}
		entry, ok := v.entries[clean]
		if !ok {
			report.Failed++
			report.Errors = append(report.Errors, "no snapshot for "+clean)
			continue
		}
		if err := v.restoreEntryLocked(entry); err != nil {
			report.Failed++
			report.Errors = append(report.Errors, clean+": "+err.Error())
			continue
		}
		report.Restored++
		report.Files = append(report.Files, clean)
		v.restoredCount++
	}
	if report.Restored > 0 {
		v.lastRestoreAt = report.Timestamp
	}
	return report
}

// RestoreModifiedSince restores every snapshotted file that was deleted or
// whose contents changed after snapshot time.
func (v *Vault) RestoreModifiedSince(since time.Time) RestoreReport {
	report := RestoreReport{
		Timestamp: time.Now().Unix(),
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	for _, entry := range v.entries {
		needsRestore := false
		info, err := os.Stat(entry.OriginalPath)
		if os.IsNotExist(err) {
			needsRestore = true
		} else if err == nil {
			if info.ModTime().After(since) || info.Size() != entry.Size {
				curHash, hErr := hashFile(entry.OriginalPath)
				if hErr != nil || !strings.EqualFold(curHash, entry.BlobSHA256) {
					needsRestore = true
				}
			}
		}
		if !needsRestore {
			continue
		}
		report.Requested++
		if err := v.restoreEntryLocked(entry); err != nil {
			report.Failed++
			report.Errors = append(report.Errors, entry.OriginalPath+": "+err.Error())
			continue
		}
		report.Restored++
		report.Files = append(report.Files, entry.OriginalPath)
		v.restoredCount++
	}
	if report.Restored > 0 {
		v.lastRestoreAt = report.Timestamp
	}
	return report
}

// Status returns the current vault usage and readiness snapshot.
func (v *Vault) Status() VaultStatus {
	v.mu.Lock()
	defer v.mu.Unlock()
	return VaultStatus{
		Enabled:             true,
		TotalSnapshots:      len(v.entries),
		TotalBytes:          v.totalBytes,
		QuotaBytes:          v.quotaBytes,
		RestoredCount:       v.restoredCount,
		LastRestoreAt:       v.lastRestoreAt,
		ShadowCopyAvailable: shadowCopyAvailable(),
	}
}

func (v *Vault) restoreEntryLocked(entry SnapshotEntry) error {
	blobPath := filepath.Join(v.blobsDir, entry.BlobSHA256)
	raw, err := os.ReadFile(blobPath)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), entry.BlobSHA256) {
		return errors.New("vault blob integrity verification failed")
	}
	if err := os.MkdirAll(filepath.Dir(entry.OriginalPath), 0755); err != nil {
		return err
	}
	tmp := entry.OriginalPath + ".sentinel_restore.tmp"
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, entry.OriginalPath)
}

func (v *Vault) evictLocked(needed int64) {
	if v.totalBytes+needed <= v.quotaBytes {
		return
	}
	list := make([]SnapshotEntry, 0, len(v.entries))
	for _, e := range v.entries {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].Snapshotted.Before(list[j].Snapshotted)
	})
	for _, e := range list {
		if v.totalBytes+needed <= v.quotaBytes {
			break
		}
		delete(v.entries, e.OriginalPath)
		blobUsed := false
		for _, other := range v.entries {
			if other.BlobSHA256 == e.BlobSHA256 {
				blobUsed = true
				break
			}
		}
		if !blobUsed {
			_ = os.Remove(filepath.Join(v.blobsDir, e.BlobSHA256))
			v.totalBytes -= e.Size
			if v.totalBytes < 0 {
				v.totalBytes = 0
			}
		}
	}
}

func (v *Vault) loadManifest() {
	raw, err := os.ReadFile(v.manifestPath)
	if err != nil {
		return
	}
	var entries map[string]SnapshotEntry
	if json.Unmarshal(raw, &entries) != nil {
		return
	}
	v.entries = entries
	seenBlobs := map[string]bool{}
	var total int64
	for _, e := range entries {
		if !seenBlobs[e.BlobSHA256] {
			seenBlobs[e.BlobSHA256] = true
			total += e.Size
		}
	}
	v.totalBytes = total
}

func (v *Vault) saveManifestLocked() {
	raw, err := json.MarshalIndent(v.entries, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(v.manifestPath, raw, 0600)
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
