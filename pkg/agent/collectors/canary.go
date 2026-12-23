package collectors

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// CanaryHitData describes a modification, rename, or deletion of a decoy canary file.
type CanaryHitData struct {
	FilePath      string `json:"file_path"`
	Operation     string `json:"operation"` // "modified", "deleted"
	ExpectedSHA   string `json:"expected_sha256"`
	ActualSHA     string `json:"actual_sha256,omitempty"`
	PID           uint32 `json:"pid,omitempty"`
	PIDAttributed bool   `json:"pid_attributed,omitempty"`
	ProcessName   string `json:"process_name,omitempty"`
	ProcessPath   string `json:"process_path,omitempty"`
	Timestamp     int64  `json:"timestamp"`
}

type canarySpec struct {
	path   string
	sha256 string
	size   int64
}

// CanaryCollector deploys deterministic decoy files in user data directories
// and watches them for modification, rename, or deletion (near-zero false positives).
type CanaryCollector struct {
	hostID       string
	dirs         []string
	interval     time.Duration
	writerLookup func(time.Duration) []ActiveWriter

	mu       sync.Mutex
	canaries map[string]canarySpec
	reported map[string]bool
}

// NewCanaryCollector creates a canary collector. When dirs is empty, it reads
// SENTINEL_CANARY_DIRS or falls back to user Documents/Desktop/Pictures.
func NewCanaryCollector(hostID string, dirs []string, writerLookup func(time.Duration) []ActiveWriter) *CanaryCollector {
	if len(dirs) == 0 {
		if custom := strings.TrimSpace(os.Getenv("SENTINEL_CANARY_DIRS")); custom != "" {
			for _, p := range strings.Split(custom, ",") {
				if p = strings.TrimSpace(p); p != "" {
					dirs = append(dirs, p)
				}
			}
		} else {
			dirs = defaultUserDataDirs()
		}
	}
	return &CanaryCollector{
		hostID:       hostID,
		dirs:         dedupePaths(dirs),
		interval:     2 * time.Second,
		writerLookup: writerLookup,
		canaries:     make(map[string]canarySpec),
		reported:     make(map[string]bool),
	}
}

// Start deploys canaries idempotently and monitors them until ctx is cancelled.
func (c *CanaryCollector) Start(ctx context.Context, eventCh chan<- interface{}) {
	if eventCh == nil || strings.EqualFold(os.Getenv("SENTINEL_CANARY_ENABLED"), "false") || len(c.dirs) == 0 {
		return
	}
	c.EnsureDeployed()

	triggerCh := make(chan struct{}, 16)
	_ = startFIMRealtimeWatch(ctx, c.dirs, triggerCh)

	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.CheckOnce(ctx, eventCh)
		case <-triggerCh:
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			for len(triggerCh) > 0 {
				<-triggerCh
			}
			c.CheckOnce(ctx, eventCh)
		}
	}
}

// EnsureDeployed creates deterministic canary files in each configured directory
// if they do not already exist intact.
func (c *CanaryCollector) EnsureDeployed() {
	tag := canaryTag(c.hostID)
	docxContent := buildDocxCanaryPayload(tag)
	pdfContent := buildPDFCanaryPayload(tag)

	c.mu.Lock()
	defer c.mu.Unlock()

	for _, dir := range c.dirs {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		specs := []struct {
			name string
			data []byte
		}{
			{name: fmt.Sprintf("!00_%s_report.docx", tag), data: docxContent},
			{name: fmt.Sprintf("zzz_%s_summary.pdf", tag), data: pdfContent},
		}
		for _, sp := range specs {
			full := filepath.Join(dir, sp.name)
			sum := sha256.Sum256(sp.data)
			expectedSHA := hex.EncodeToString(sum[:])

			// Reuse intact existing canary on restart.
			if existing, err := os.ReadFile(full); err == nil {
				exSum := sha256.Sum256(existing)
				if hex.EncodeToString(exSum[:]) == expectedSHA {
					c.canaries[full] = canarySpec{path: full, sha256: expectedSHA, size: int64(len(sp.data))}
					continue
				}
			}
			if err := os.WriteFile(full, sp.data, 0o644); err == nil {
				hideCanaryFile(full)
				c.canaries[full] = canarySpec{path: full, sha256: expectedSHA, size: int64(len(sp.data))}
			}
		}
	}
}

// CheckOnce verifies all deployed canary files and emits CanaryHitData if any
// was modified, renamed, or deleted.
func (c *CanaryCollector) CheckOnce(ctx context.Context, eventCh chan<- interface{}) {
	c.mu.Lock()
	specs := make([]canarySpec, 0, len(c.canaries))
	for _, s := range c.canaries {
		specs = append(specs, s)
	}
	c.mu.Unlock()

	for _, s := range specs {
		c.mu.Lock()
		alreadyReported := c.reported[s.path]
		c.mu.Unlock()
		if alreadyReported {
			continue
		}

		info, err := os.Stat(s.path)
		if err != nil {
			c.emitHit(ctx, eventCh, s, "deleted", "")
			continue
		}
		if info.Size() != s.size {
			actual := fileSHA256Quick(s.path)
			c.emitHit(ctx, eventCh, s, "modified", actual)
			continue
		}
		if actual := fileSHA256Quick(s.path); actual != "" && actual != s.sha256 {
			c.emitHit(ctx, eventCh, s, "modified", actual)
		}
	}
}

func (c *CanaryCollector) emitHit(ctx context.Context, eventCh chan<- interface{}, s canarySpec, op, actualSHA string) {
	c.mu.Lock()
	c.reported[s.path] = true
	c.mu.Unlock()

	hit := &CanaryHitData{
		FilePath:    s.path,
		Operation:   op,
		ExpectedSHA: s.sha256,
		ActualSHA:   actualSHA,
		Timestamp:   time.Now().Unix(),
	}
	if c.writerLookup != nil {
		// ReadDirectoryChangesW and inotify do not report the offending PID.
		// Record the top active writer as an unverified investigative hint only
		// (PIDAttributed=false) so containment never suspends or kills an innocent
		// background database or application by guesswork.
		if writers := c.writerLookup(10 * time.Second); len(writers) > 0 {
			hit.PID = writers[0].PID
			hit.PIDAttributed = false
			hit.ProcessName = writers[0].ProcessName
			hit.ProcessPath = writers[0].ProcessPath
		}
	}
	select {
	case eventCh <- hit:
	case <-ctx.Done():
	}
}

func canaryTag(hostID string) string {
	mac := hmac.New(sha256.New, []byte("sentinel-canary-v1"))
	mac.Write([]byte(hostID))
	return hex.EncodeToString(mac.Sum(nil))[:6]
}

func buildDocxCanaryPayload(tag string) []byte {
	// Starts with valid ZIP/DOCX magic bytes PK\x03\x04 followed by low-entropy readable XML text.
	header := []byte{0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00}
	body := strings.Repeat(fmt.Sprintf("<doc id=\"%s\">Financial summary quarterly report baseline entry.</doc>\n", tag), 16)
	return append(header, []byte(body)...)
}

func buildPDFCanaryPayload(tag string) []byte {
	body := fmt.Sprintf("%%PDF-1.4\n%% Sentinel Canary %s\n", tag) +
		strings.Repeat("1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n", 12) +
		"%%EOF\n"
	return []byte(body)
}

func fileSHA256Quick(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func defaultUserDataDirs() []string {
	var dirs []string
	addIfDir := func(p string) {
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			dirs = append(dirs, p)
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		addIfDir(filepath.Join(home, "Documents"))
		addIfDir(filepath.Join(home, "Desktop"))
		addIfDir(filepath.Join(home, "Pictures"))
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
				if lower == "all users" || lower == "default" || lower == "default user" || lower == "public" {
					continue
				}
				prof := filepath.Join(usersRoot, e.Name())
				addIfDir(filepath.Join(prof, "Documents"))
				addIfDir(filepath.Join(prof, "Desktop"))
				addIfDir(filepath.Join(prof, "Pictures"))
			}
		}
	} else if runtime.GOOS == "linux" {
		if entries, err := os.ReadDir("/home"); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					addIfDir(filepath.Join("/home", e.Name(), "Documents"))
					addIfDir(filepath.Join("/home", e.Name(), "Desktop"))
				}
			}
		}
	}
	return dedupePaths(dirs)
}
