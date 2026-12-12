package collectors

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/common"
)

type browserDBTarget struct {
	Path        string
	BrowserName string
	IsFirefox   bool
}

type browserDBState struct {
	lastVisitID     int64
	lastURLID       int64
	changeCounter   uint32
	versionValidFor uint32
	modTime         time.Time
	size            int64
	walModTime      time.Time
	walSize         int64
	journalModTime  time.Time
	journalSize     int64
	seeded          bool
	lastErrLog      time.Time

	netStateModTime time.Time
	netStateSize    int64
	netStateSeeded  bool
	knownNetOrigins map[string]bool
}

// BrowserHistoryMonitor watches Chrome, Edge, Brave, Opera, and Firefox history
// databases in real time using zero-CGO rightmost B-tree reads, emitting URLAccessData
// for newly visited HTTP/HTTPS URLs (even when browsers use DoH or internal DNS).
type BrowserHistoryMonitor struct {
	interval    time.Duration
	cooldown    time.Duration
	discoverFn  func() []browserDBTarget
	openReadFn  func(path string) (*os.File, error)
	mu          sync.Mutex
	states      map[string]*browserDBState
	emittedURLs map[string]time.Time
	loggedInit  bool
}

// NewBrowserHistoryMonitor creates a browser navigation monitor.
func NewBrowserHistoryMonitor() *BrowserHistoryMonitor {
	return &BrowserHistoryMonitor{
		interval:    envDuration("SENTINEL_BROWSER_WATCH_INTERVAL", 2*time.Second),
		cooldown:    15 * time.Second,
		discoverFn:  discoverBrowserHistoryDBs,
		openReadFn:  openFileSharedRead,
		states:      make(map[string]*browserDBState),
		emittedURLs: make(map[string]time.Time),
	}
}

// Start polls discovered browser history databases until ctx is cancelled.
func (m *BrowserHistoryMonitor) Start(ctx context.Context, eventCh chan<- interface{}) {
	if eventCh == nil || strings.EqualFold(os.Getenv("SENTINEL_BROWSER_WATCH_ENABLED"), "false") {
		return
	}

	m.pollOnce(ctx, eventCh)

	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.pollOnce(ctx, eventCh)
		}
	}
}

func (m *BrowserHistoryMonitor) pollOnce(ctx context.Context, eventCh chan<- interface{}) {
	if m.discoverFn == nil || m.openReadFn == nil {
		return
	}
	targets := m.discoverFn()
	now := time.Now()

	m.mu.Lock()
	if !m.loggedInit && len(targets) > 0 {
		m.loggedInit = true
		log.Printf("BrowserHistoryMonitor: watching %d browser history database(s)", len(targets))
	}
	m.mu.Unlock()

	for _, t := range targets {
		info, err := os.Stat(t.Path)
		if err != nil || !info.Mode().IsRegular() || info.Size() < 100 {
			continue
		}
		walPath := t.Path + "-wal"
		var walMod time.Time
		var walSize int64
		if wInfo, wErr := os.Stat(walPath); wErr == nil && wInfo.Mode().IsRegular() {
			walMod = wInfo.ModTime()
			walSize = wInfo.Size()
		}
		journalPath := t.Path + "-journal"
		var jMod time.Time
		var jSize int64
		if jInfo, jErr := os.Stat(journalPath); jErr == nil && jInfo.Mode().IsRegular() {
			jMod = jInfo.ModTime()
			jSize = jInfo.Size()
		}

		m.mu.Lock()
		st, exists := m.states[t.Path]
		if !exists {
			st = &browserDBState{}
			m.states[t.Path] = st
		}
		lastVisitID := st.lastVisitID
		lastURLID := st.lastURLID
		m.mu.Unlock()

		f, err := m.openReadFn(t.Path)
		if err != nil {
			m.logThrottledErr(st, now, "BrowserHistoryMonitor: open %s: %v", t.Path, err)
			if !t.IsFirefox {
				m.pollChromiumNetworkState(ctx, t, st, now, eventCh)
			}
			continue
		}

		liveMod := info.ModTime()
		liveSize := info.Size()
		if fi, fErr := f.Stat(); fErr == nil {
			liveMod = fi.ModTime()
			liveSize = fi.Size()
		}
		chgCnt, verValid, hdrErr := ReadSQLiteChangeCounter(f)

		m.mu.Lock()
		unchanged := hdrErr == nil && st.seeded &&
			chgCnt == st.changeCounter && verValid == st.versionValidFor &&
			st.modTime.Equal(liveMod) && st.size == liveSize &&
			st.walModTime.Equal(walMod) && st.walSize == walSize &&
			st.journalModTime.Equal(jMod) && st.journalSize == jSize
		m.mu.Unlock()

		if unchanged {
			_ = f.Close()
			if !t.IsFirefox {
				m.pollChromiumNetworkState(ctx, t, st, now, eventCh)
			}
			continue
		}

		var walBytes []byte
		if walSize > 0 && walSize <= 32<<20 {
			if wf, wErr := m.openReadFn(walPath); wErr == nil {
				walBytes = make([]byte, walSize)
				n, _ := wf.Read(walBytes)
				walBytes = walBytes[:n]
				_ = wf.Close()
			}
		}

		newMaxVisitID, newMaxURLID, urls, rErr := ReadLatestBrowserActivity(f, liveSize, walBytes, lastVisitID, lastURLID, t.IsFirefox)
		_ = f.Close()
		if rErr != nil {
			m.logThrottledErr(st, now, "BrowserHistoryMonitor: read %s: %v", t.Path, rErr)
			if !t.IsFirefox {
				m.pollChromiumNetworkState(ctx, t, st, now, eventCh)
			}
			continue
		}

		m.mu.Lock()
		st.lastVisitID = newMaxVisitID
		st.lastURLID = newMaxURLID
		if hdrErr == nil {
			st.changeCounter = chgCnt
			st.versionValidFor = verValid
		}
		st.modTime = liveMod
		st.size = liveSize
		st.walModTime = walMod
		st.walSize = walSize
		st.journalModTime = jMod
		st.journalSize = jSize
		st.seeded = true
		m.mu.Unlock()

		for _, rawURL := range urls {
			norm, host, ok := common.NormalizeURL(rawURL)
			if !ok || !isExternalDomainCandidate(host) {
				continue
			}
			if !m.shouldEmitURL(t.BrowserName+"|"+norm, now) {
				continue
			}
			select {
			case eventCh <- &URLAccessData{
				URL:         norm,
				Domain:      host,
				ProcessName: t.BrowserName,
				Source:      "browser_history",
				Timestamp:   now.Unix(),
			}:
			case <-ctx.Done():
				return
			}
		}

		if !t.IsFirefox {
			m.pollChromiumNetworkState(ctx, t, st, now, eventCh)
		}
	}
}

func (m *BrowserHistoryMonitor) logThrottledErr(st *browserDBState, now time.Time, format string, args ...interface{}) {
	m.mu.Lock()
	shouldLog := st.lastErrLog.IsZero() || now.Sub(st.lastErrLog) >= 5*time.Minute
	if shouldLog {
		st.lastErrLog = now
	}
	m.mu.Unlock()
	if shouldLog {
		log.Printf(format, args...)
	}
}

type chromiumNetStateDoc struct {
	Net struct {
		HTTPServerProperties struct {
			Servers []struct {
				Server string `json:"server"`
			} `json:"servers"`
		} `json:"http_server_properties"`
	} `json:"net"`
}

func (m *BrowserHistoryMonitor) pollChromiumNetworkState(ctx context.Context, t browserDBTarget, st *browserDBState, now time.Time, eventCh chan<- interface{}) {
	profileDir := filepath.Dir(t.Path)
	netPath := filepath.Join(profileDir, "Network", "Network Persistent State")
	ni, err := os.Stat(netPath)
	if err != nil {
		netPath = filepath.Join(profileDir, "Network Persistent State")
		ni, err = os.Stat(netPath)
	}
	if err != nil || !ni.Mode().IsRegular() || ni.Size() == 0 || ni.Size() > 8<<20 {
		return
	}

	m.mu.Lock()
	unchanged := st.netStateSeeded && st.netStateModTime.Equal(ni.ModTime()) && st.netStateSize == ni.Size()
	m.mu.Unlock()
	if unchanged {
		return
	}

	nf, err := m.openReadFn(netPath)
	if err != nil {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(nf, 8<<20))
	_ = nf.Close()
	if err != nil || len(raw) == 0 {
		return
	}

	var doc chromiumNetStateDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return
	}

	m.mu.Lock()
	wasSeeded := st.netStateSeeded
	if st.knownNetOrigins == nil {
		st.knownNetOrigins = make(map[string]bool)
	}
	var newOrigins []string
	for _, srv := range doc.Net.HTTPServerProperties.Servers {
		norm, host, ok := common.NormalizeURL(srv.Server)
		if !ok || !isExternalDomainCandidate(host) {
			continue
		}
		if !st.knownNetOrigins[norm] {
			st.knownNetOrigins[norm] = true
			if wasSeeded {
				newOrigins = append(newOrigins, norm)
			}
		}
	}
	st.netStateSeeded = true
	st.netStateModTime = ni.ModTime()
	st.netStateSize = ni.Size()
	m.mu.Unlock()

	for _, norm := range newOrigins {
		_, host, ok := common.NormalizeURL(norm)
		if !ok {
			continue
		}
		if !m.shouldEmitURL(t.BrowserName+"|net|"+norm, now) {
			continue
		}
		select {
		case eventCh <- &URLAccessData{
			URL:         norm,
			Domain:      host,
			ProcessName: t.BrowserName,
			Source:      "browser_network_state",
			Timestamp:   now.Unix(),
		}:
		case <-ctx.Done():
			return
		}
	}
}

func (m *BrowserHistoryMonitor) shouldEmitURL(key string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if last, ok := m.emittedURLs[key]; ok && now.Sub(last) < m.cooldown {
		return false
	}
	if len(m.emittedURLs) > 4096 {
		for k, ts := range m.emittedURLs {
			if now.Sub(ts) >= m.cooldown {
				delete(m.emittedURLs, k)
			}
		}
	}
	m.emittedURLs[key] = now
	return true
}
