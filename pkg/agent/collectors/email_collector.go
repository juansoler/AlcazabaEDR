package collectors

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"sentinel/pkg/common"
)

const (
	maxEmailFileInspectBytes = 25 << 20 // 25 MiB
)

// EmailEventData describes an inspected .eml file or mail client attachment dropped on disk.
type EmailEventData struct {
	Result    *common.EmailAnalysisResult `json:"result"`
	FilePath  string                      `json:"file_path"`
	Timestamp int64                       `json:"timestamp"`
}

type seenFileMeta struct {
	modTime time.Time
	size    int64
}

// EmailCollector watches drop directories, mail spools, and mail client attachment temp folders
// for .eml files and newly dropped attachments.
type EmailCollector struct {
	emlDirs        []string
	attachmentDirs []string
	interval       time.Duration
	seen           map[string]seenFileMeta
}

// NewEmailCollector creates an email & attachment collector for the current OS.
func NewEmailCollector() *EmailCollector {
	emlDirs, attDirs := defaultMailWatchDirs()
	return &EmailCollector{
		emlDirs:        emlDirs,
		attachmentDirs: attDirs,
		interval:       envDuration("SENTINEL_MAIL_WATCH_INTERVAL", 5*time.Second),
		seen:           make(map[string]seenFileMeta),
	}
}

// Start polls mail and attachment directories until ctx is cancelled.
func (c *EmailCollector) Start(ctx context.Context, eventCh chan<- interface{}) {
	if eventCh == nil || strings.EqualFold(os.Getenv("SENTINEL_EMAIL_WATCH_ENABLED"), "false") {
		return
	}
	if len(c.emlDirs) == 0 && len(c.attachmentDirs) == 0 {
		return
	}

	c.scan(ctx, eventCh, true)

	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.scan(ctx, eventCh, false)
		}
	}
}

func (c *EmailCollector) scan(ctx context.Context, eventCh chan<- interface{}, baseline bool) {
	for _, dir := range c.emlDirs {
		c.scanDir(ctx, dir, false, baseline, eventCh)
	}
	for _, dir := range c.attachmentDirs {
		c.scanDir(ctx, dir, true, baseline, eventCh)
	}
}

func (c *EmailCollector) scanDir(ctx context.Context, dir string, anyAttachment bool, baseline bool, eventCh chan<- interface{}) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		ext := strings.ToLower(filepath.Ext(name))
		isEML := ext == ".eml"
		if !isEML && !anyAttachment {
			continue
		}
		if anyAttachment && strings.HasPrefix(name, "~$") {
			continue
		}
		full := filepath.Join(dir, name)
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxEmailFileInspectBytes {
			continue
		}
		if prev, ok := c.seen[full]; ok && prev.modTime.Equal(info.ModTime()) && prev.size == info.Size() {
			continue
		}
		c.seen[full] = seenFileMeta{modTime: info.ModTime(), size: info.Size()}

		if baseline && time.Since(info.ModTime()) > 30*time.Minute {
			continue
		}

		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}

		var res *common.EmailAnalysisResult
		if isEML {
			res = common.AnalyzeRawEmail(raw, full)
		} else {
			res = common.AnalyzeStandaloneAttachment(full, raw)
		}
		if res == nil {
			continue
		}

		hasURLs := len(res.ExtractedURLs) > 0
		hasAttHashes := false
		for _, a := range res.Attachments {
			if a.SHA256 != "" {
				hasAttHashes = true
				break
			}
		}
		if res.RiskScore < 40 && !hasURLs && !hasAttHashes {
			continue
		}

		select {
		case eventCh <- &EmailEventData{
			Result:    res,
			FilePath:  full,
			Timestamp: time.Now().Unix(),
		}:
		case <-ctx.Done():
			return
		}
	}
}

func defaultMailWatchDirs() (emlDirs []string, attDirs []string) {
	seenEML := make(map[string]bool)
	seenAtt := make(map[string]bool)
	add := func(dst *[]string, seen map[string]bool, p string) {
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
			*dst = append(*dst, clean)
		}
	}

	for _, d := range DefaultWatchDirs() {
		add(&emlDirs, seenEML, d)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		add(&emlDirs, seenEML, filepath.Join(home, "Documents"))
	}
	if custom := strings.TrimSpace(os.Getenv("SENTINEL_MAIL_WATCH_DIRS")); custom != "" {
		for _, p := range strings.Split(custom, ",") {
			add(&emlDirs, seenEML, p)
		}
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
				add(&emlDirs, seenEML, filepath.Join(profile, "Documents"))

				// Outlook attachment cache
				outlookBase := filepath.Join(profile, "AppData", "Local", "Microsoft", "Windows", "INetCache", "Content.Outlook")
				if subs, err := os.ReadDir(outlookBase); err == nil {
					for _, s := range subs {
						if s.IsDir() {
							add(&attDirs, seenAtt, filepath.Join(outlookBase, s.Name()))
						}
					}
				}
				// Temp Outlook / Thunderbird attachment folders
				localTemp := filepath.Join(profile, "AppData", "Local", "Temp")
				if subs, err := os.ReadDir(localTemp); err == nil {
					for _, s := range subs {
						if !s.IsDir() {
							continue
						}
						sn := strings.ToLower(s.Name())
						if strings.HasPrefix(sn, "outlook") || strings.HasPrefix(sn, "thunderbird") {
							add(&attDirs, seenAtt, filepath.Join(localTemp, s.Name()))
						}
					}
				}
			}
		}
	} else if runtime.GOOS == "linux" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			add(&emlDirs, seenEML, filepath.Join(home, "Maildir", "new"))
			add(&emlDirs, seenEML, filepath.Join(home, "Maildir", "cur"))
		}
		if entries, err := os.ReadDir("/home"); err == nil {
			for _, e := range entries {
				if e.IsDir() {
					add(&emlDirs, seenEML, filepath.Join("/home", e.Name(), "Maildir", "new"))
					add(&emlDirs, seenEML, filepath.Join("/home", e.Name(), "Maildir", "cur"))
				}
			}
		}
	}
	return emlDirs, attDirs
}
