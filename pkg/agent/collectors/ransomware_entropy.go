package collectors

import (
	"bytes"
	"context"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	entropySampleMaxBytes = 64 << 10 // 64 KiB (first 32 KiB + middle 32 KiB)
	entropyBaselineCap    = 4096
	entropyWindow         = 10 * time.Second
	entropyBurstCooldown  = 15 * time.Second
)

// DirChangeEvent describes a file creation, write, or rename observed in a watched folder.
type DirChangeEvent struct {
	Path    string
	Op      string // "create", "write", "rename"
	OldPath string
}

// RansomwareBurstData describes a detected ransomware-like burst of encrypted writes,
// magic-byte destruction, mass renames, or multi-directory ransom notes.
type RansomwareBurstData struct {
	Kind            string   `json:"kind"` // "entropy_burst", "mass_rename", "ransom_note"
	PID             uint32   `json:"pid,omitempty"`
	PIDAttributed   bool     `json:"pid_attributed,omitempty"`
	ProcessName     string   `json:"process_name,omitempty"`
	ProcessPath     string   `json:"process_path,omitempty"`
	FilesAffected   int      `json:"files_affected"`
	DirsAffected    int      `json:"dirs_affected"`
	AvgEntropyDelta float64  `json:"avg_entropy_delta"`
	SamplePaths     []string `json:"sample_paths,omitempty"`
	Timestamp       int64    `json:"timestamp"`
}

type fileBaseline struct {
	entropy float64
	magic   [8]byte
	ext     string
	seenAt  time.Time
}

type burstEventRecord struct {
	ts     time.Time
	dir    string
	path   string
	delta  float64
	isEnc  bool
	newExt string
	isNote bool
}

// ShannonEntropy computes Shannon entropy in bits/byte [0, 8].
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// SampleFileEntropyAndMagic reads up to 64 KiB (first 32 KiB + middle 32 KiB)
// and returns the Shannon entropy, first 8 magic bytes, and file size.
func SampleFileEntropyAndMagic(path string) (float64, [8]byte, int64, error) {
	var magic [8]byte
	f, err := openReadShared(path)
	if err != nil {
		return 0, magic, 0, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return 0, magic, 0, err
	}
	size := info.Size()
	if size == 0 {
		return 0, magic, 0, nil
	}

	const half = entropySampleMaxBytes / 2
	buf := make([]byte, 0, entropySampleMaxBytes)
	head := make([]byte, half)
	n1, err := io.ReadFull(f, head)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return 0, magic, size, err
	}
	buf = append(buf, head[:n1]...)
	copy(magic[:], head[:min(n1, 8)])

	if size > int64(entropySampleMaxBytes) {
		midOffset := size/2 - int64(half/2)
		if midOffset > int64(n1) {
			if _, err := f.Seek(midOffset, io.SeekStart); err == nil {
				mid := make([]byte, half)
				n2, _ := io.ReadFull(f, mid)
				buf = append(buf, mid[:n2]...)
			}
		}
	}
	return ShannonEntropy(buf), magic, size, nil
}

// HasValidMagicForExt checks if a file extension has a known binary signature
// and whether magic matches it.
func HasValidMagicForExt(ext string, magic []byte) (known bool, valid bool) {
	ext = strings.ToLower(strings.TrimSpace(ext))
	if len(magic) < 4 {
		return false, false
	}
	switch ext {
	case ".docx", ".xlsx", ".pptx", ".zip", ".jar", ".odt", ".ods":
		return true, bytes.HasPrefix(magic, []byte{0x50, 0x4B, 0x03, 0x04}) ||
			bytes.HasPrefix(magic, []byte{0x50, 0x4B, 0x05, 0x06})
	case ".pdf":
		return true, bytes.HasPrefix(magic, []byte("%PDF"))
	case ".png":
		return true, bytes.HasPrefix(magic, []byte{0x89, 0x50, 0x4E, 0x47})
	case ".jpg", ".jpeg":
		return true, magic[0] == 0xFF && magic[1] == 0xD8 && magic[2] == 0xFF
	case ".gif":
		return true, bytes.HasPrefix(magic, []byte("GIF8"))
	case ".gz":
		return true, magic[0] == 0x1F && magic[1] == 0x8B
	case ".7z":
		return true, bytes.HasPrefix(magic, []byte{0x37, 0x7A, 0xBC, 0xAF})
	case ".rar":
		return true, bytes.HasPrefix(magic, []byte("Rar!"))
	case ".sqlite", ".db":
		return true, bytes.HasPrefix(magic, []byte("SQLite"))
	default:
		return false, false
	}
}

// IsRansomNoteFilename detects common ransom note filename patterns.
func IsRansomNoteFilename(name string) bool {
	lower := strings.ToLower(filepath.Base(name))
	if !strings.HasSuffix(lower, ".txt") && !strings.HasSuffix(lower, ".html") && !strings.HasSuffix(lower, ".hta") {
		return false
	}
	for _, pat := range []string{
		"readme_decrypt", "readme-decrypt", "how_to_recover", "how_to_decrypt",
		"restore_files", "restore-my-files", "ransom_note", "decrypt_instruction",
		"recover_your_files", "all_your_files",
	} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// isIgnoredVCSOrCachePath skips internal version-control object stores and
// dependency/build/editor cache directories whose files are legitimately
// high-entropy and renamed atomically in bursts. Working-tree files and
// executable hook directories remain monitored.
func isIgnoredVCSOrCachePath(path string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(path), `\`, "/"))
	for _, marker := range []string{
		"/.git/objects/",
		"/.git/refs/",
		"/.git/logs/",
		"/.hg/store/",
		"/.svn/pristine/",
		"/node_modules/",
		"/.next/",
		"/.cache/",
		"/__pycache__/",
		"/.vscode/",
		"/.idea/",
		"/.antigravity/",
	} {
		if strings.Contains(norm, marker) {
			return true
		}
	}
	if strings.HasSuffix(norm, "/.git/index") ||
		strings.HasSuffix(norm, "/.git/index.lock") ||
		strings.HasSuffix(norm, "/.git/head.lock") ||
		strings.HasSuffix(norm, "/.git/packed-refs.lock") {
		return true
	}
	return false
}

func isAtomicTempRename(oldPath, newPath string) bool {
	if oldPath == "" || newPath == "" {
		return false
	}
	oldBase := strings.ToLower(filepath.Base(oldPath))
	oldExt := strings.ToLower(filepath.Ext(oldBase))
	newExt := strings.ToLower(filepath.Ext(newPath))
	if strings.HasPrefix(oldBase, "~$") {
		return true
	}
	isTempExt := func(ext string) bool {
		switch ext {
		case ".tmp", ".temp", ".bak", ".part", ".crdownload", ".swp", ".partial", ".download", ".new", ".atomic":
			return true
		default:
			return false
		}
	}
	return isTempExt(oldExt) && !isTempExt(newExt)
}

// RansomwareEntropyMonitor detects bursts of high-entropy writes, magic-byte
// destruction, mass extension renames, and multi-directory ransom notes.
type RansomwareEntropyMonitor struct {
	dirs         []string
	writerLookup func(time.Duration) []ActiveWriter

	mu        sync.Mutex
	baselines map[string]fileBaseline
	records   []burstEventRecord
	lastAlert time.Time
}

// NewRansomwareEntropyMonitor creates an entropy/burst monitor for user data dirs.
func NewRansomwareEntropyMonitor(dirs []string, writerLookup func(time.Duration) []ActiveWriter) *RansomwareEntropyMonitor {
	if len(dirs) == 0 {
		if custom := strings.TrimSpace(os.Getenv("SENTINEL_RANSOM_WATCH_DIRS")); custom != "" {
			for _, p := range strings.Split(custom, ",") {
				if p = strings.TrimSpace(p); p != "" {
					dirs = append(dirs, p)
				}
			}
		} else {
			dirs = defaultUserDataDirs()
		}
	}
	return &RansomwareEntropyMonitor{
		dirs:         dedupePaths(dirs),
		writerLookup: writerLookup,
		baselines:    make(map[string]fileBaseline),
	}
}

// Start seeds initial baselines for existing files and watches dirs in real time.
func (m *RansomwareEntropyMonitor) Start(ctx context.Context, eventCh chan<- interface{}) {
	if eventCh == nil || strings.EqualFold(os.Getenv("SENTINEL_ENTROPY_ENABLED"), "false") || len(m.dirs) == 0 {
		return
	}
	for _, d := range m.dirs {
		m.SeedBaselineDir(d, 512)
	}

	ch := make(chan DirChangeEvent, 512)
	if !startRansomwareDirWatch(ctx, m.dirs, ch) {
		return
	}

	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-ch:
			if burst := m.ProcessChange(ev, time.Now()); burst != nil {
				select {
				case eventCh <- burst:
				case <-ctx.Done():
					return
				}
			}
		}
	}
}

// SeedBaselineDir records initial entropy and magic bytes for up to maxFiles in dir.
func (m *RansomwareEntropyMonitor) SeedBaselineDir(dir string, maxFiles int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	count := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if maxFiles > 0 && count >= maxFiles {
			break
		}
		full := filepath.Join(dir, e.Name())
		ent, magic, size, err := SampleFileEntropyAndMagic(full)
		if err != nil || size == 0 {
			continue
		}
		m.setBaseline(full, fileBaseline{
			entropy: ent,
			magic:   magic,
			ext:     strings.ToLower(filepath.Ext(full)),
			seenAt:  time.Now(),
		})
		count++
	}
}

func (m *RansomwareEntropyMonitor) setBaseline(path string, b fileBaseline) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.baselines) >= entropyBaselineCap {
		// Evict ~25% oldest entries
		cutoff := time.Now().Add(-30 * time.Minute)
		for k, v := range m.baselines {
			if v.seenAt.Before(cutoff) {
				delete(m.baselines, k)
			}
		}
		if len(m.baselines) >= entropyBaselineCap {
			m.baselines = make(map[string]fileBaseline)
		}
	}
	m.baselines[path] = b
}

// ProcessChange evaluates one filesystem change event against the sliding window
// and returns a RansomwareBurstData if a burst threshold is crossed.
func (m *RansomwareEntropyMonitor) ProcessChange(ev DirChangeEvent, now time.Time) *RansomwareBurstData {
	if ev.Path == "" {
		return nil
	}
	if isIgnoredVCSOrCachePath(ev.Path) {
		return nil
	}
	baseName := filepath.Base(ev.Path)
	// Ignore Sentinel's own canary files (handled by CanaryCollector) and temp lockfiles.
	if strings.HasPrefix(baseName, "!00_") || strings.HasPrefix(baseName, "zzz_") || strings.HasPrefix(baseName, "~$") {
		return nil
	}

	dir := filepath.Dir(ev.Path)
	if IsRansomNoteFilename(baseName) {
		return m.recordAndEvaluate(burstEventRecord{
			ts:     now,
			dir:    dir,
			path:   ev.Path,
			isNote: true,
		}, now)
	}

	// Track rename extension
	newExt := ""
	if ev.Op == "rename" {
		if isAtomicTempRename(ev.OldPath, ev.Path) {
			return nil
		}
		newExt = strings.ToLower(filepath.Ext(ev.Path))
		if ev.OldPath != "" {
			oldExt := strings.ToLower(filepath.Ext(ev.OldPath))
			if oldExt == newExt {
				newExt = ""
			}
		}
	}

	ent, magic, size, err := SampleFileEntropyAndMagic(ev.Path)
	if err != nil || size == 0 {
		if newExt != "" {
			return m.recordAndEvaluate(burstEventRecord{
				ts:     now,
				dir:    dir,
				path:   ev.Path,
				newExt: newExt,
			}, now)
		}
		return nil
	}

	ext := strings.ToLower(filepath.Ext(ev.Path))
	m.mu.Lock()
	prev, hasPrev := m.baselines[ev.Path]
	if !hasPrev && ev.OldPath != "" {
		prev, hasPrev = m.baselines[ev.OldPath]
	}
	m.mu.Unlock()

	knownMagic, magicValid := HasValidMagicForExt(ext, magic[:])
	isEncrypted := false
	delta := 0.0

	if hasPrev {
		delta = ent - prev.entropy
		prevKnown, prevValid := HasValidMagicForExt(prev.ext, prev.magic[:])
		if prevKnown && prevValid && !magicValid && ent >= 7.4 {
			// Known compressed/structured format (docx/pdf/zip/jpg) lost its magic header and became random.
			isEncrypted = true
		} else if delta >= 1.8 && ent >= 7.2 && !(knownMagic && magicValid) {
			// Plaintext/low-entropy file jumped sharply to encrypted entropy.
			isEncrypted = true
		}
	} else {
		// Newly written file: only flag if it has a known extension whose magic header
		// is broken AND entropy is very high (e.g. ransomware writing encrypted .docx/.pdf in place),
		// OR if it was renamed to a new unknown extension with high entropy.
		if knownMagic && !magicValid && ent >= 7.5 {
			isEncrypted = true
			delta = ent - 4.5
		} else if newExt != "" && !knownMagic && ent >= 7.5 {
			isEncrypted = true
			delta = ent - 4.5
		}
	}

	m.setBaseline(ev.Path, fileBaseline{
		entropy: ent,
		magic:   magic,
		ext:     ext,
		seenAt:  now,
	})

	if !isEncrypted && newExt == "" {
		return nil
	}

	return m.recordAndEvaluate(burstEventRecord{
		ts:     now,
		dir:    dir,
		path:   ev.Path,
		delta:  delta,
		isEnc:  isEncrypted,
		newExt: newExt,
	}, now)
}

func (m *RansomwareEntropyMonitor) recordAndEvaluate(rec burstEventRecord, now time.Time) *RansomwareBurstData {
	m.mu.Lock()
	defer m.mu.Unlock()

	cutoff := now.Add(-entropyWindow)
	kept := m.records[:0]
	for _, r := range m.records {
		if !r.ts.Before(cutoff) {
			kept = append(kept, r)
		}
	}
	kept = append(kept, rec)
	m.records = kept

	if !m.lastAlert.IsZero() && now.Sub(m.lastAlert) < entropyBurstCooldown {
		return nil
	}

	encCount := 0
	var deltaSum float64
	renameByExt := make(map[string]int)
	noteDirs := make(map[string]bool)
	touchedDirs := make(map[string]bool)
	var samples []string

	for _, r := range m.records {
		touchedDirs[r.dir] = true
		if len(samples) < 5 {
			samples = append(samples, r.path)
		}
		if r.isEnc {
			encCount++
			deltaSum += r.delta
		}
		if r.newExt != "" {
			renameByExt[r.newExt]++
		}
		if r.isNote {
			noteDirs[r.dir] = true
		}
	}

	maxRenameExtCount := 0
	for _, c := range renameByExt {
		if c > maxRenameExtCount {
			maxRenameExtCount = c
		}
	}

	var burstKind string
	affected := 0
	switch {
	case encCount >= 10:
		burstKind = "entropy_burst"
		affected = encCount
	case maxRenameExtCount >= 10:
		burstKind = "mass_rename"
		affected = maxRenameExtCount
	case encCount >= 5 && maxRenameExtCount >= 5:
		burstKind = "entropy_burst"
		affected = encCount
	case len(noteDirs) >= 2:
		burstKind = "ransom_note"
		affected = len(noteDirs)
	default:
		return nil
	}

	m.lastAlert = now
	avgDelta := 0.0
	if encCount > 0 {
		avgDelta = deltaSum / float64(encCount)
	}

	out := &RansomwareBurstData{
		Kind:            burstKind,
		FilesAffected:   affected,
		DirsAffected:    len(touchedDirs),
		AvgEntropyDelta: avgDelta,
		SamplePaths:     samples,
		Timestamp:       now.Unix(),
	}
	if m.writerLookup != nil {
		// Directory notifications carry no kernel PID; mark PIDAttributed=false
		// so unverified writer hints are reported for triage without auto-killing
		// unrelated high-IO processes.
		if writers := m.writerLookup(10 * time.Second); len(writers) > 0 {
			out.PID = writers[0].PID
			out.PIDAttributed = false
			out.ProcessName = writers[0].ProcessName
			out.ProcessPath = writers[0].ProcessPath
		}
	}
	return out
}
