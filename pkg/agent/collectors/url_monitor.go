package collectors

import (
	"context"
	"os"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/common"
)

// URLAccessData describes a URL or web access observed on the endpoint.
type URLAccessData struct {
	URL         string `json:"url"`
	Domain      string `json:"domain"`
	PID         int    `json:"pid"`
	ProcessName string `json:"process_name"`
	ProcessPath string `json:"process_path"`
	Source      string `json:"source"`
	Timestamp   int64  `json:"timestamp"`
}

// URLMonitor polls endpoint DNS cache (Windows) and process URL arguments (Linux)
// so malicious URLs/domains are observed even without ETW elevation.
type URLMonitor struct {
	interval time.Duration
	ttl      time.Duration

	mu   sync.Mutex
	seen map[string]time.Time
}

// NewURLMonitor creates a URL/DNS monitor.
func NewURLMonitor() *URLMonitor {
	return &URLMonitor{
		interval: envDuration("SENTINEL_URL_WATCH_INTERVAL", 5*time.Second),
		ttl:      5 * time.Minute,
		seen:     make(map[string]time.Time),
	}
}

// Start runs the URL/DNS monitor loop until ctx is cancelled.
func (m *URLMonitor) Start(ctx context.Context, eventCh chan<- interface{}) {
	if eventCh == nil || strings.EqualFold(os.Getenv("SENTINEL_URL_WATCH_ENABLED"), "false") {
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

func (m *URLMonitor) shouldEmit(key string, now time.Time) bool {
	if key == "" {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if last, ok := m.seen[key]; ok && now.Sub(last) < m.ttl {
		return false
	}
	if len(m.seen) > 4096 {
		for k, ts := range m.seen {
			if now.Sub(ts) >= m.ttl {
				delete(m.seen, k)
			}
		}
	}
	m.seen[key] = now
	return true
}

func isExternalDomainCandidate(domain string) bool {
	d := common.NormalizeDomain(domain)
	if d == "" || !strings.Contains(d, ".") {
		return false
	}
	if d == "localhost" || strings.HasSuffix(d, ".local") || strings.HasSuffix(d, ".internal") ||
		strings.HasSuffix(d, ".arpa") || strings.HasSuffix(d, ".lan") {
		return false
	}
	return true
}
