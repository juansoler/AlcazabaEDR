package enrichment

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/common"
)

const (
	DefaultURLhausFeedURL       = "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"
	DefaultOpenPhishFeedURL     = "https://openphish.com/feed.txt"
	DefaultPhishTankFeedURL     = "https://data.phishtank.com/data/online-valid.csv.gz"
	DefaultPhishuntFeedURL      = "https://phishunt.io/feed.txt"
	DefaultPhishStatsFeedURL    = "https://api.phishstats.info/api/phishing?_where=(score,gt,4)&_sort=-id&_size=100&_p=0"
	DefaultPhishingDBFeedURL    = "https://phish.co.za/latest/phishing-links-ACTIVE.txt"
	DefaultPhishingDBDomainsURL = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"
	DefaultPhishingDBIPsURL     = "https://phish.co.za/latest/phishing-IPs-ACTIVE.txt"

	maxURLFeedBytes        = 128 << 20 // 128 MiB per feed
	urlFeedTimeout         = 30 * time.Second
	defaultURLRefresh      = time.Hour
	defaultPhishTankUA     = "phishtank/alcazabaedr"
	phishTankCacheFreshTTL = 50 * time.Minute
)

// URLIndicator represents a known malicious URL or domain from a public feed or custom blocklist.
type URLIndicator struct {
	ID         string    `json:"id"`
	URL        string    `json:"url,omitempty"`
	Domain     string    `json:"domain,omitempty"`
	Source     string    `json:"source"`
	Category   string    `json:"category"` // "malware_url", "phishing", "c2", "custom_block"
	ThreatType string    `json:"threat_type,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	AddedBy    string    `json:"added_by,omitempty"`
	AddedAt    time.Time `json:"added_at,omitempty"`
	FirstSeen  time.Time `json:"first_seen,omitempty"`
}

// URLFeedConfig configures public malicious URL feeds and custom blocklist storage.
type URLFeedConfig struct {
	Enabled              bool
	URLhausEnabled       bool
	URLhausURL           string
	URLhausAuthKey       string
	OpenPhishEnabled     bool
	OpenPhishURL         string
	PhishTankEnabled     bool
	PhishTankURL         string
	PhishTankUserAgent   string
	PhishuntEnabled      bool
	PhishuntURL          string
	PhishStatsEnabled    bool
	PhishStatsURL        string
	PhishStatsAPIKey     string
	PhishingDBEnabled    bool
	PhishingDBURL        string
	PhishingDBDomainsURL string
	PhishingDBIPsURL     string
	RefreshInterval      time.Duration
	DataDir              string
}

// URLFeedConfigFromEnv reads URL feed settings from environment variables.
func URLFeedConfigFromEnv(dataDir string) URLFeedConfig {
	enabled := strings.ToLower(strings.TrimSpace(os.Getenv("URL_PROTECTION_ENABLED"))) != "false"
	urlhausEnabled := strings.ToLower(strings.TrimSpace(os.Getenv("URLHAUS_ENABLED"))) != "false"
	openphishEnabled := strings.ToLower(strings.TrimSpace(os.Getenv("OPENPHISH_ENABLED"))) != "false"
	phishtankEnabled := strings.ToLower(strings.TrimSpace(os.Getenv("PHISHTANK_ENABLED"))) != "false"
	phishuntEnabled := strings.ToLower(strings.TrimSpace(os.Getenv("PHISHUNT_ENABLED"))) != "false"
	phishstatsEnabled := strings.ToLower(strings.TrimSpace(os.Getenv("PHISHSTATS_ENABLED"))) != "false"
	phishingDBEnabled := strings.ToLower(strings.TrimSpace(os.Getenv("PHISHING_DB_ENABLED"))) != "false"

	urlhausURL := strings.TrimSpace(os.Getenv("URLHAUS_FEED_URL"))
	if urlhausURL == "" {
		urlhausURL = DefaultURLhausFeedURL
	}
	openphishURL := strings.TrimSpace(os.Getenv("OPENPHISH_FEED_URL"))
	if openphishURL == "" {
		openphishURL = DefaultOpenPhishFeedURL
	}
	phishtankURL := strings.TrimSpace(os.Getenv("PHISHTANK_FEED_URL"))
	if phishtankURL == "" {
		if apiKey := strings.TrimSpace(os.Getenv("PHISHTANK_API_KEY")); apiKey != "" {
			phishtankURL = "https://data.phishtank.com/data/" + apiKey + "/online-valid.csv.gz"
		} else {
			phishtankURL = DefaultPhishTankFeedURL
		}
	}
	phishtankUA := strings.TrimSpace(os.Getenv("PHISHTANK_USER_AGENT"))
	if phishtankUA == "" {
		phishtankUA = defaultPhishTankUA
	}
	phishuntURL := strings.TrimSpace(os.Getenv("PHISHUNT_FEED_URL"))
	if phishuntURL == "" {
		phishuntURL = DefaultPhishuntFeedURL
	}
	phishstatsURL := strings.TrimSpace(os.Getenv("PHISHSTATS_FEED_URL"))
	if phishstatsURL == "" {
		phishstatsURL = DefaultPhishStatsFeedURL
	}
	phishingDBURL := strings.TrimSpace(os.Getenv("PHISHING_DB_FEED_URL"))
	if phishingDBURL == "" {
		phishingDBURL = DefaultPhishingDBFeedURL
	}
	phishingDBDomainsURL := strings.TrimSpace(os.Getenv("PHISHING_DB_DOMAINS_URL"))
	if phishingDBDomainsURL == "" {
		phishingDBDomainsURL = DefaultPhishingDBDomainsURL
	}
	phishingDBIPsURL := strings.TrimSpace(os.Getenv("PHISHING_DB_IPS_URL"))
	if phishingDBIPsURL == "" {
		phishingDBIPsURL = DefaultPhishingDBIPsURL
	}

	refresh := defaultURLRefresh
	if raw := strings.TrimSpace(os.Getenv("URL_FEED_REFRESH")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			refresh = d
		}
	}

	return URLFeedConfig{
		Enabled:              enabled,
		URLhausEnabled:       urlhausEnabled,
		URLhausURL:           urlhausURL,
		URLhausAuthKey:       strings.TrimSpace(os.Getenv("ABUSECH_AUTH_KEY")),
		OpenPhishEnabled:     openphishEnabled,
		OpenPhishURL:         openphishURL,
		PhishTankEnabled:     phishtankEnabled,
		PhishTankURL:         phishtankURL,
		PhishTankUserAgent:   phishtankUA,
		PhishuntEnabled:      phishuntEnabled,
		PhishuntURL:          phishuntURL,
		PhishStatsEnabled:    phishstatsEnabled,
		PhishStatsURL:        phishstatsURL,
		PhishStatsAPIKey:     strings.TrimSpace(os.Getenv("PHISHSTATS_API_KEY")),
		PhishingDBEnabled:    phishingDBEnabled,
		PhishingDBURL:        phishingDBURL,
		PhishingDBDomainsURL: phishingDBDomainsURL,
		PhishingDBIPsURL:     phishingDBIPsURL,
		RefreshInterval:      refresh,
		DataDir:              dataDir,
	}
}

// URLFeedStats summarizes loaded indicators, refresh status, and errors.
type URLFeedStats struct {
	Enabled      bool              `json:"enabled"`
	TotalURLs    int               `json:"total_urls"`
	TotalDomains int               `json:"total_domains"`
	TotalIPs     int               `json:"total_ips"`
	CustomCount  int               `json:"custom_count"`
	SourceCounts map[string]int    `json:"source_counts"`
	SourceErrors map[string]string `json:"source_errors,omitempty"`
	LastRefresh  *time.Time        `json:"last_refresh,omitempty"`
	Config       URLFeedConfig     `json:"-"`
}

// URLFeedManager maintains in-memory indexes of public malicious URL feeds and a persisted custom blocklist.
type URLFeedManager struct {
	cfg       URLFeedConfig
	client    *http.Client
	threatFox *ThreatFoxClient

	mu           sync.RWMutex
	urlIndex     map[string][]URLIndicator
	domainIndex  map[string][]URLIndicator
	ipIndex      map[string][]URLIndicator
	customURLIdx map[string]URLIndicator
	customDomIdx map[string]URLIndicator
	customList   []URLIndicator
	sourceCounts map[string]int
	sourceErrors map[string]string
	lastRefresh  time.Time
}

var builtinSecurityTestURLs = []URLIndicator{
	{
		ID:       "test-gsb-phishing-https",
		URL:      "https://testsafebrowsing.appspot.com/s/phishing.html",
		Domain:   "testsafebrowsing.appspot.com",
		Source:   "security_test_url",
		Category: "phishing",
		Reason:   "Google Safe Browsing official phishing test page",
	},
	{
		ID:       "test-gsb-phishing-http",
		URL:      "http://testsafebrowsing.appspot.com/s/phishing.html",
		Domain:   "testsafebrowsing.appspot.com",
		Source:   "security_test_url",
		Category: "phishing",
		Reason:   "Google Safe Browsing official phishing test page",
	},
	{
		ID:       "test-gsb-malware-https",
		URL:      "https://testsafebrowsing.appspot.com/s/malware.html",
		Domain:   "testsafebrowsing.appspot.com",
		Source:   "security_test_url",
		Category: "malware_url",
		Reason:   "Google Safe Browsing official malware test page",
	},
	{
		ID:       "test-gsb-malware-http",
		URL:      "http://testsafebrowsing.appspot.com/s/malware.html",
		Domain:   "testsafebrowsing.appspot.com",
		Source:   "security_test_url",
		Category: "malware_url",
		Reason:   "Google Safe Browsing official malware test page",
	},
	{
		ID:       "test-gsb-unwanted",
		URL:      "https://testsafebrowsing.appspot.com/s/unwanted.html",
		Domain:   "testsafebrowsing.appspot.com",
		Source:   "security_test_url",
		Category: "malware_url",
		Reason:   "Google Safe Browsing official unwanted software test page",
	},
	{
		ID:       "test-google-malware-testing",
		URL:      "http://malware.testing.google.test/testing/malware",
		Domain:   "malware.testing.google.test",
		Source:   "security_test_url",
		Category: "malware_url",
		Reason:   "Google Malware Testing reference URL",
	},
	{
		ID:       "test-amtso-phishing",
		URL:      "https://www.amtso.org/check-desktop-phishing-page",
		Domain:   "www.amtso.org",
		Source:   "security_test_url",
		Category: "phishing",
		Reason:   "AMTSO official phishing test page",
	},
	{
		ID:       "test-amtso-eicar",
		URL:      "https://amtso.eicar.org",
		Domain:   "amtso.eicar.org",
		Source:   "security_test_url",
		Category: "malware_url",
		Reason:   "AMTSO/EICAR official test URL",
	},
	{
		ID:       "test-eicar-com",
		URL:      "https://secure.eicar.org/eicar.com",
		Domain:   "secure.eicar.org",
		Source:   "security_test_url",
		Category: "malware_url",
		Reason:   "EICAR standard anti-malware test URL",
	},
	{
		ID:       "test-eicar-txt",
		URL:      "https://secure.eicar.org/eicar.com.txt",
		Domain:   "secure.eicar.org",
		Source:   "security_test_url",
		Category: "malware_url",
		Reason:   "EICAR standard anti-malware test URL",
	},
	{
		ID:       "test-eicar-zip",
		URL:      "https://secure.eicar.org/eicar_com.zip",
		Domain:   "secure.eicar.org",
		Source:   "security_test_url",
		Category: "malware_url",
		Reason:   "EICAR standard anti-malware test archive URL",
	},
	{
		ID:       "test-wicar",
		URL:      "https://www.wicar.org/test-malware.html",
		Domain:   "www.wicar.org",
		Source:   "security_test_url",
		Category: "malware_url",
		Reason:   "WICAR official malware test page",
	},
}

// NewURLFeedManager creates a manager and loads any persisted custom blocklist entries.
func NewURLFeedManager(cfg URLFeedConfig, client *http.Client) *URLFeedManager {
	if client == nil {
		client = &http.Client{Timeout: urlFeedTimeout}
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = defaultURLRefresh
	}
	m := &URLFeedManager{
		cfg:          cfg,
		client:       client,
		urlIndex:     make(map[string][]URLIndicator),
		domainIndex:  make(map[string][]URLIndicator),
		ipIndex:      make(map[string][]URLIndicator),
		customURLIdx: make(map[string]URLIndicator),
		customDomIdx: make(map[string]URLIndicator),
		sourceCounts: make(map[string]int),
		sourceErrors: make(map[string]string),
	}
	m.loadCustomBlocklist()
	m.seedBuiltinTestURLs()
	return m
}

func appendUniqueSource(slice []URLIndicator, ind URLIndicator) []URLIndicator {
	for _, existing := range slice {
		if existing.Source == ind.Source {
			return slice
		}
	}
	return append(slice, ind)
}

func (m *URLFeedManager) seedBuiltinTestURLs() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ind := range builtinSecurityTestURLs {
		norm, _, ok := common.NormalizeURL(ind.URL)
		if !ok {
			continue
		}
		ind.URL = norm
		m.urlIndex[norm] = append(m.urlIndex[norm], ind)
		if d := common.NormalizeDomain(ind.Domain); d != "" && !common.IsSharedHostingDomain(d) {
			m.domainIndex[d] = appendUniqueSource(m.domainIndex[d], ind)
		}
	}
}

// SetThreatFox attaches an optional ThreatFoxClient for unified URL/domain lookup.
func (m *URLFeedManager) SetThreatFox(tf *ThreatFoxClient) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.threatFox = tf
	m.mu.Unlock()
}

// SetURLhausAuthKey updates the abuse.ch Auth-Key used for URLhaus API v1 requests.
func (m *URLFeedManager) SetURLhausAuthKey(key string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.cfg.URLhausAuthKey = strings.TrimSpace(key)
	m.mu.Unlock()
}

// Config returns the active feed configuration.
func (m *URLFeedManager) Config() URLFeedConfig {
	if m == nil {
		return URLFeedConfig{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

func (m *URLFeedManager) customFilePath() string {
	if strings.TrimSpace(m.cfg.DataDir) == "" {
		return ""
	}
	return filepath.Join(m.cfg.DataDir, "url_blocklist.json")
}

func (m *URLFeedManager) loadCustomBlocklist() {
	path := m.customFilePath()
	if path == "" {
		return
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var items []URLIndicator
	if err := json.Unmarshal(raw, &items); err != nil {
		return
	}
	m.mu.Lock()
	m.customList = items
	m.rebuildCustomIndexesLocked()
	m.mu.Unlock()
}

func (m *URLFeedManager) saveCustomBlocklistLocked() error {
	path := m.customFilePath()
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(m.customList, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o644)
}

func (m *URLFeedManager) rebuildCustomIndexesLocked() {
	m.customURLIdx = make(map[string]URLIndicator)
	m.customDomIdx = make(map[string]URLIndicator)
	for _, item := range m.customList {
		if item.URL != "" {
			if norm, _, ok := common.NormalizeURL(item.URL); ok {
				m.customURLIdx[norm] = item
			}
		}
		if item.Domain != "" && !common.IsSharedHostingDomain(item.Domain) {
			if d := common.NormalizeDomain(item.Domain); d != "" {
				m.customDomIdx[d] = item
			}
		}
	}
}

// AddCustomEntry adds a URL or domain to the custom blocklist and persists it.
func (m *URLFeedManager) AddCustomEntry(target, category, reason, addedBy string) (URLIndicator, error) {
	if m == nil {
		return URLIndicator{}, fmt.Errorf("url feed manager is nil")
	}
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return URLIndicator{}, fmt.Errorf("target URL or domain is required")
	}
	if category == "" {
		category = "custom_block"
	}

	var normURL, domain string
	if u, host, ok := common.NormalizeURL(trimmed); ok {
		normURL = u
		domain = host
	} else {
		domain = common.NormalizeDomain(trimmed)
	}
	if normURL == "" && domain == "" {
		return URLIndicator{}, fmt.Errorf("invalid URL or domain %q", target)
	}

	entry := URLIndicator{
		ID:       fmt.Sprintf("urlblk_%d", time.Now().UnixNano()),
		URL:      normURL,
		Domain:   domain,
		Source:   "custom_blocklist",
		Category: category,
		Reason:   reason,
		AddedBy:  addedBy,
		AddedAt:  time.Now().UTC(),
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.customList {
		if (normURL != "" && existing.URL == normURL) || (normURL == "" && existing.Domain == domain && existing.URL == "") {
			return existing, nil
		}
	}
	m.customList = append(m.customList, entry)
	m.rebuildCustomIndexesLocked()
	if err := m.saveCustomBlocklistLocked(); err != nil {
		return entry, err
	}
	return entry, nil
}

// RemoveCustomEntry removes an entry by ID (or matching domain/URL) from the custom blocklist.
func (m *URLFeedManager) RemoveCustomEntry(idOrTarget string) (URLIndicator, bool, error) {
	if m == nil {
		return URLIndicator{}, false, fmt.Errorf("url feed manager is nil")
	}
	key := strings.TrimSpace(idOrTarget)
	normDom := common.NormalizeDomain(key)
	normURL, _, _ := common.NormalizeURL(key)

	m.mu.Lock()
	defer m.mu.Unlock()
	for i, item := range m.customList {
		if item.ID == key || (normURL != "" && item.URL == normURL) || (normDom != "" && item.Domain == normDom) {
			m.customList = append(m.customList[:i], m.customList[i+1:]...)
			m.rebuildCustomIndexesLocked()
			err := m.saveCustomBlocklistLocked()
			return item, true, err
		}
	}
	return URLIndicator{}, false, nil
}

// ListCustomEntries returns a copy of all custom blocklist entries.
func (m *URLFeedManager) ListCustomEntries() []URLIndicator {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]URLIndicator, len(m.customList))
	copy(out, m.customList)
	return out
}

// RefreshAll downloads enabled public malicious URL feeds and rebuilds in-memory indexes.
func (m *URLFeedManager) RefreshAll(ctx context.Context) error {
	if m == nil || !m.cfg.Enabled {
		return nil
	}
	newURLIdx := make(map[string][]URLIndicator)
	newDomIdx := make(map[string][]URLIndicator)
	newIPIdx := make(map[string][]URLIndicator)
	counts := make(map[string]int)
	errs := make(map[string]string)

	var resMu sync.Mutex
	var wg sync.WaitGroup

	addIndicator := func(ind URLIndicator) {
		if ind.URL != "" {
			newURLIdx[ind.URL] = appendUniqueSource(newURLIdx[ind.URL], ind)
		}
		if ind.Domain != "" && !common.IsSharedHostingDomain(ind.Domain) {
			newDomIdx[ind.Domain] = appendUniqueSource(newDomIdx[ind.Domain], ind)
		}
	}

	runFeed := func(name string, fn func() ([]URLIndicator, error)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			items, err := fn()
			resMu.Lock()
			defer resMu.Unlock()
			if err != nil {
				errs[name] = err.Error()
				return
			}
			for _, it := range items {
				addIndicator(it)
			}
			counts[name] += len(items)
		}()
	}

	if m.cfg.URLhausEnabled && m.cfg.URLhausURL != "" {
		runFeed("urlhaus", func() ([]URLIndicator, error) {
			return m.fetchURLhaus(ctx, m.cfg.URLhausURL)
		})
	}
	if m.cfg.OpenPhishEnabled && m.cfg.OpenPhishURL != "" {
		runFeed("openphish", func() ([]URLIndicator, error) {
			return m.fetchTextFeed(ctx, m.cfg.OpenPhishURL, "openphish", "phishing")
		})
	}
	if m.cfg.PhishTankEnabled && m.cfg.PhishTankURL != "" {
		runFeed("phishtank", func() ([]URLIndicator, error) {
			return m.fetchPhishTankCSV(ctx, m.cfg.PhishTankURL)
		})
	}
	if m.cfg.PhishuntEnabled && m.cfg.PhishuntURL != "" {
		runFeed("phishunt", func() ([]URLIndicator, error) {
			return m.fetchTextFeed(ctx, m.cfg.PhishuntURL, "phishunt", "phishing")
		})
	}
	if m.cfg.PhishStatsEnabled && m.cfg.PhishStatsURL != "" {
		runFeed("phishstats", func() ([]URLIndicator, error) {
			return m.fetchPhishStats(ctx, m.cfg.PhishStatsURL)
		})
	}
	if m.cfg.PhishingDBEnabled && (m.cfg.PhishingDBURL != "" || m.cfg.PhishingDBDomainsURL != "" || m.cfg.PhishingDBIPsURL != "") {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var all []URLIndicator
			var ipItems []URLIndicator
			var subErrs []string
			if m.cfg.PhishingDBURL != "" {
				items, err := m.fetchTextFeed(ctx, m.cfg.PhishingDBURL, "phishing_database", "phishing")
				if err != nil {
					subErrs = append(subErrs, err.Error())
				} else {
					all = append(all, items...)
				}
			}
			if m.cfg.PhishingDBDomainsURL != "" {
				domItems, err := m.fetchDomainFeed(ctx, m.cfg.PhishingDBDomainsURL, "phishing_database", "phishing")
				if err != nil {
					subErrs = append(subErrs, err.Error())
				} else {
					all = append(all, domItems...)
				}
			}
			if m.cfg.PhishingDBIPsURL != "" {
				ips, err := m.fetchIPFeed(ctx, m.cfg.PhishingDBIPsURL, "phishing_database", "phishing_ip")
				if err != nil {
					subErrs = append(subErrs, err.Error())
				} else {
					ipItems = append(ipItems, ips...)
				}
			}
			resMu.Lock()
			defer resMu.Unlock()
			if len(all) == 0 && len(ipItems) == 0 && len(subErrs) > 0 {
				errs["phishing_database"] = strings.Join(subErrs, "; ")
				return
			}
			for _, it := range all {
				addIndicator(it)
			}
			for _, it := range ipItems {
				if it.Domain != "" {
					newIPIdx[it.Domain] = appendUniqueSource(newIPIdx[it.Domain], it)
				}
			}
			counts["phishing_database"] = len(all) + len(ipItems)
		}()
	}

	wg.Wait()

	m.mu.Lock()
	if len(newURLIdx) > 0 || len(newDomIdx) > 0 || len(newIPIdx) > 0 || len(errs) == 0 {
		for _, ind := range builtinSecurityTestURLs {
			if norm, _, ok := common.NormalizeURL(ind.URL); ok {
				ind.URL = norm
				newURLIdx[norm] = appendUniqueSource(newURLIdx[norm], ind)
				if d := common.NormalizeDomain(ind.Domain); d != "" && !common.IsSharedHostingDomain(d) {
					newDomIdx[d] = appendUniqueSource(newDomIdx[d], ind)
				}
			}
		}
		m.urlIndex = newURLIdx
		m.domainIndex = newDomIdx
		m.ipIndex = newIPIdx
	}
	m.sourceCounts = counts
	m.sourceErrors = errs
	m.lastRefresh = time.Now().UTC()
	m.mu.Unlock()

	if len(errs) > 0 && len(counts) == 0 {
		return fmt.Errorf("all URL feeds failed: %v", errs)
	}
	return nil
}

func (m *URLFeedManager) fetchTextFeed(ctx context.Context, feedURL, source, category string) ([]URLIndicator, error) {
	body, err := m.doGet(ctx, feedURL)
	if err != nil {
		return nil, err
	}
	defer body.Close()

	var out []URLIndicator
	scanner := bufio.NewScanner(io.LimitReader(body, maxURLFeedBytes))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		norm, host, ok := common.NormalizeURL(line)
		if !ok {
			continue
		}
		out = append(out, URLIndicator{
			URL:      norm,
			Domain:   host,
			Source:   source,
			Category: category,
		})
	}
	return out, scanner.Err()
}

func (m *URLFeedManager) fetchDomainFeed(ctx context.Context, feedURL, source, category string) ([]URLIndicator, error) {
	body, err := m.doGet(ctx, feedURL)
	if err != nil {
		return nil, err
	}
	defer body.Close()

	var out []URLIndicator
	scanner := bufio.NewScanner(io.LimitReader(body, maxURLFeedBytes))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var domain string
		if _, host, ok := common.NormalizeURL(line); ok {
			domain = host
		} else {
			domain = common.NormalizeDomain(line)
		}
		if domain == "" || !strings.Contains(domain, ".") || common.IsSharedHostingDomain(domain) {
			continue
		}
		out = append(out, URLIndicator{
			Domain:   domain,
			Source:   source,
			Category: category,
		})
	}
	return out, scanner.Err()
}

func (m *URLFeedManager) fetchIPFeed(ctx context.Context, feedURL, source, category string) ([]URLIndicator, error) {
	body, err := m.doGet(ctx, feedURL)
	if err != nil {
		return nil, err
	}
	defer body.Close()

	var out []URLIndicator
	scanner := bufio.NewScanner(io.LimitReader(body, maxURLFeedBytes))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ip := net.ParseIP(line)
		if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			continue
		}
		out = append(out, URLIndicator{
			Domain:   ip.String(),
			Source:   source,
			Category: category,
		})
	}
	return out, scanner.Err()
}

func parsePhishTankPayload(raw []byte) ([]URLIndicator, error) {
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("phishtank gzip open: %w", err)
		}
		decompressed, err := io.ReadAll(io.LimitReader(gz, maxURLFeedBytes))
		_ = gz.Close()
		if err != nil {
			return nil, fmt.Errorf("phishtank gzip read: %w", err)
		}
		raw = decompressed
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("phishtank returned empty payload")
	}
	if trimmed[0] == '<' {
		return nil, fmt.Errorf("phishtank returned HTML instead of CSV (rate-limited or challenge)")
	}

	cr := csv.NewReader(bytes.NewReader(trimmed))
	cr.FieldsPerRecord = -1
	var out []URLIndicator
	rowIdx := 0
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		rowIdx++
		if rowIdx == 1 && len(rec) > 1 && strings.EqualFold(strings.TrimSpace(rec[1]), "url") {
			continue
		}
		if len(rec) < 2 {
			continue
		}
		norm, host, ok := common.NormalizeURL(rec[1])
		if !ok {
			continue
		}
		out = append(out, URLIndicator{
			ID:       strings.TrimSpace(rec[0]),
			URL:      norm,
			Domain:   host,
			Source:   "phishtank",
			Category: "phishing",
		})
	}
	return out, nil
}

func (m *URLFeedManager) fetchPhishTankCSV(ctx context.Context, feedURL string) ([]URLIndicator, error) {
	useDiskCache := strings.TrimSpace(m.cfg.DataDir) != "" && strings.Contains(strings.ToLower(feedURL), "phishtank.com")
	var cachePath string
	if useDiskCache {
		cachePath = filepath.Join(m.cfg.DataDir, "feeds_cache", "phishtank.cache")
		if info, err := os.Stat(cachePath); err == nil && time.Since(info.ModTime()) < phishTankCacheFreshTTL {
			if raw, rErr := os.ReadFile(cachePath); rErr == nil {
				if items, pErr := parsePhishTankPayload(raw); pErr == nil && len(items) > 0 {
					return items, nil
				}
			}
		}
	}

	ua := strings.TrimSpace(m.cfg.PhishTankUserAgent)
	if ua == "" {
		ua = defaultPhishTankUA
	}

	var fetchErr error
	body, err := m.doGetWithUA(ctx, feedURL, ua)
	if err != nil {
		fetchErr = err
	} else {
		raw, rErr := io.ReadAll(io.LimitReader(body, maxURLFeedBytes))
		_ = body.Close()
		if rErr != nil {
			fetchErr = rErr
		} else {
			items, pErr := parsePhishTankPayload(raw)
			if pErr == nil {
				if useDiskCache && len(items) > 0 {
					if mkErr := os.MkdirAll(filepath.Dir(cachePath), 0o755); mkErr == nil {
						_ = os.WriteFile(cachePath, raw, 0o644)
					}
				}
				return items, nil
			}
			fetchErr = pErr
		}
	}

	if useDiskCache {
		if raw, rErr := os.ReadFile(cachePath); rErr == nil {
			if items, pErr := parsePhishTankPayload(raw); pErr == nil && len(items) > 0 {
				return items, nil
			}
		}
	}
	return nil, fetchErr
}

func (m *URLFeedManager) fetchURLhaus(ctx context.Context, feedURL string) ([]URLIndicator, error) {
	m.mu.RLock()
	authKey := strings.TrimSpace(m.cfg.URLhausAuthKey)
	m.mu.RUnlock()

	if feedURL == DefaultURLhausFeedURL && authKey == "" {
		return nil, fmt.Errorf("requiere ABUSECH_AUTH_KEY (gratis en auth.abuse.ch; configúralo en Ajustes → Threat Intel o variable de entorno)")
	}

	var headers map[string]string
	if authKey != "" {
		headers = map[string]string{
			"Auth-Key": authKey,
			"Accept":   "application/json",
		}
	}

	body, err := m.doGetWithHeaders(ctx, feedURL, "Sentinel-EDR/1.0", headers)
	if err != nil {
		if authKey != "" && strings.Contains(err.Error(), authKey) {
			return nil, fmt.Errorf("%s", strings.ReplaceAll(err.Error(), authKey, "***"))
		}
		return nil, err
	}
	defer body.Close()

	raw, err := io.ReadAll(io.LimitReader(body, maxURLFeedBytes))
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}

	if trimmed[0] == '{' {
		var resp struct {
			QueryStatus string `json:"query_status"`
			URLs        []struct {
				ID        json.RawMessage `json:"id"`
				URL       string          `json:"url"`
				URLStatus string          `json:"url_status"`
				Threat    string          `json:"threat"`
			} `json:"urls"`
		}
		if err := json.Unmarshal(trimmed, &resp); err != nil {
			return nil, fmt.Errorf("urlhaus JSON decode: %w", err)
		}
		if resp.QueryStatus != "" && !strings.EqualFold(resp.QueryStatus, "ok") && !strings.EqualFold(resp.QueryStatus, "no_results") {
			return nil, fmt.Errorf("urlhaus API status: %s", resp.QueryStatus)
		}
		out := make([]URLIndicator, 0, len(resp.URLs))
		for _, entry := range resp.URLs {
			if entry.URLStatus != "" && !strings.EqualFold(entry.URLStatus, "online") {
				continue
			}
			norm, host, ok := common.NormalizeURL(entry.URL)
			if !ok {
				continue
			}
			idStr := strings.Trim(strings.TrimSpace(string(entry.ID)), `"`)
			if idStr == "null" {
				idStr = ""
			}
			out = append(out, URLIndicator{
				ID:         idStr,
				URL:        norm,
				Domain:     host,
				Source:     "urlhaus",
				Category:   "malware_url",
				ThreatType: entry.Threat,
			})
		}
		return out, nil
	}

	var out []URLIndicator
	scanner := bufio.NewScanner(bytes.NewReader(trimmed))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		norm, host, ok := common.NormalizeURL(line)
		if !ok {
			continue
		}
		out = append(out, URLIndicator{
			URL:      norm,
			Domain:   host,
			Source:   "urlhaus",
			Category: "malware_url",
		})
	}
	return out, scanner.Err()
}

func parsePhishStatsPayload(raw []byte) ([]URLIndicator, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if trimmed[0] == '<' {
		return nil, fmt.Errorf("phishstats returned HTML instead of JSON/CSV")
	}

	if trimmed[0] == '[' {
		type phishStatsRecord struct {
			ID    json.RawMessage `json:"id"`
			URL   string          `json:"url"`
			Score float64         `json:"score"`
		}
		var records []phishStatsRecord
		if err := json.Unmarshal(trimmed, &records); err != nil {
			return nil, fmt.Errorf("phishstats JSON decode: %w", err)
		}
		out := make([]URLIndicator, 0, len(records))
		for _, item := range records {
			norm, host, ok := common.NormalizeURL(item.URL)
			if !ok {
				continue
			}
			idStr := strings.Trim(strings.TrimSpace(string(item.ID)), `"`)
			out = append(out, URLIndicator{
				ID:       idStr,
				URL:      norm,
				Domain:   host,
				Source:   "phishstats",
				Category: "phishing",
				Reason:   fmt.Sprintf("PhishStats score %.1f", item.Score),
			})
		}
		return out, nil
	}

	cr := csv.NewReader(bytes.NewReader(trimmed))
	cr.FieldsPerRecord = -1
	cr.Comment = '#'
	var out []URLIndicator
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil || len(rec) < 3 {
			continue
		}
		norm, host, ok := common.NormalizeURL(rec[2])
		if !ok {
			continue
		}
		out = append(out, URLIndicator{
			URL:      norm,
			Domain:   host,
			Source:   "phishstats",
			Category: "phishing",
			Reason:   "PhishStats score " + strings.TrimSpace(rec[1]),
		})
	}
	return out, nil
}

func (m *URLFeedManager) fetchPhishStats(ctx context.Context, feedURL string) ([]URLIndicator, error) {
	m.mu.RLock()
	apiKey := strings.TrimSpace(m.cfg.PhishStatsAPIKey)
	dataDir := strings.TrimSpace(m.cfg.DataDir)
	m.mu.RUnlock()

	useDiskCache := dataDir != "" && strings.Contains(strings.ToLower(feedURL), "phishstats.info")
	var cachePath string
	if useDiskCache {
		cachePath = filepath.Join(dataDir, "feeds_cache", "phishstats.cache")
	}

	headers := map[string]string{
		"Accept": "application/json",
	}
	if apiKey != "" {
		headers["X-API-Key"] = apiKey
	}

	var fetchErr error
	body, err := m.doGetWithHeaders(ctx, feedURL, "Sentinel-EDR/1.0", headers)
	if err != nil {
		fetchErr = err
	} else {
		raw, rErr := io.ReadAll(io.LimitReader(body, maxURLFeedBytes))
		_ = body.Close()
		if rErr != nil {
			fetchErr = rErr
		} else {
			items, pErr := parsePhishStatsPayload(raw)
			if pErr == nil {
				if useDiskCache && len(items) > 0 {
					if mkErr := os.MkdirAll(filepath.Dir(cachePath), 0o755); mkErr == nil {
						_ = os.WriteFile(cachePath, raw, 0o644)
					}
				}
				return items, nil
			}
			fetchErr = pErr
		}
	}

	if useDiskCache {
		if raw, rErr := os.ReadFile(cachePath); rErr == nil {
			if items, pErr := parsePhishStatsPayload(raw); pErr == nil && len(items) > 0 {
				return items, nil
			}
		}
	}
	return nil, fetchErr
}

func (m *URLFeedManager) doGet(ctx context.Context, targetURL string) (io.ReadCloser, error) {
	return m.doGetWithUA(ctx, targetURL, "Sentinel-EDR/1.0")
}

func (m *URLFeedManager) doGetWithUA(ctx context.Context, targetURL, userAgent string) (io.ReadCloser, error) {
	return m.doGetWithHeaders(ctx, targetURL, userAgent, nil)
}

func (m *URLFeedManager) doGetWithHeaders(ctx context.Context, targetURL, userAgent string, headers map[string]string) (io.ReadCloser, error) {
	reqCtx, cancel := context.WithTimeout(ctx, urlFeedTimeout)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	if userAgent == "" {
		userAgent = "Sentinel-EDR/1.0"
	}
	req.Header.Set("User-Agent", userAgent)
	for k, v := range headers {
		if k != "" && v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := m.client.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("%s returned HTTP %d", targetURL, resp.StatusCode)
	}
	return struct {
		io.Reader
		io.Closer
	}{
		Reader: resp.Body,
		Closer: closerFunc(func() error {
			err := resp.Body.Close()
			cancel()
			return err
		}),
	}, nil
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// MatchURL checks a URL against custom blocklist, public URL feeds, and ThreatFox.
func (m *URLFeedManager) MatchURL(rawURL string) (URLIndicator, bool) {
	matches := m.MatchURLAll(rawURL)
	if len(matches) == 0 {
		return URLIndicator{}, false
	}
	return matches[0], true
}

// MatchURLAll returns all independent matching indicators for a URL across custom blocklist,
// public feeds (URLhaus, OpenPhish, PhishTank, Phishunt, PhishStats, Phishing.Database), and ThreatFox.
func (m *URLFeedManager) MatchURLAll(rawURL string) []URLIndicator {
	if m == nil || !m.cfg.Enabled {
		return nil
	}
	norm, host, ok := common.NormalizeURL(rawURL)
	if !ok {
		return m.MatchDomainAll(rawURL)
	}

	var out []URLIndicator
	seen := make(map[string]bool)
	add := func(ind URLIndicator) {
		if ind.Source == "" || seen[ind.Source] {
			return
		}
		seen[ind.Source] = true
		out = append(out, ind)
	}

	m.mu.RLock()
	if ind, found := m.customURLIdx[norm]; found {
		add(ind)
	}
	if host != "" && !common.IsSharedHostingDomain(host) {
		if ind, found := matchDomainMap(m.customDomIdx, host); found {
			add(ind)
		}
	}
	for _, ind := range m.urlIndex[norm] {
		add(ind)
	}
	if strings.HasSuffix(norm, "/") {
		for _, ind := range m.urlIndex[strings.TrimRight(norm, "/")] {
			add(ind)
		}
	} else {
		for _, ind := range m.urlIndex[norm+"/"] {
			add(ind)
		}
	}
	if host != "" && !common.IsSharedHostingDomain(host) {
		for _, ind := range matchDomainMultiMap(m.domainIndex, host) {
			add(ind)
		}
		if parsed := net.ParseIP(host); parsed != nil {
			for _, ind := range m.ipIndex[parsed.String()] {
				add(ind)
			}
		}
	}
	tf := m.threatFox
	m.mu.RUnlock()

	if tf != nil {
		if ioc, found := tf.MatchURL(norm); found {
			add(URLIndicator{
				ID:         ioc.IOCID,
				URL:        norm,
				Domain:     host,
				Source:     SourceThreatFox,
				Category:   "ioc_url",
				ThreatType: ioc.IndicatorType,
				FirstSeen:  ioc.FirstSeen,
			})
		}
	}
	return out
}

// MatchDomain checks a domain (or parent domain) against custom blocklist, public feeds, and ThreatFox.
func (m *URLFeedManager) MatchDomain(domain string) (URLIndicator, bool) {
	matches := m.MatchDomainAll(domain)
	if len(matches) == 0 {
		return URLIndicator{}, false
	}
	return matches[0], true
}

// MatchDomainAll returns all independent matching indicators for a domain across all sources.
func (m *URLFeedManager) MatchDomainAll(domain string) []URLIndicator {
	if m == nil || !m.cfg.Enabled {
		return nil
	}
	d := common.NormalizeDomain(domain)
	if d == "" || common.IsSharedHostingDomain(d) {
		return nil
	}

	var out []URLIndicator
	seen := make(map[string]bool)
	add := func(ind URLIndicator) {
		if ind.Source == "" || seen[ind.Source] {
			return
		}
		seen[ind.Source] = true
		out = append(out, ind)
	}

	m.mu.RLock()
	if ind, found := matchDomainMap(m.customDomIdx, d); found {
		add(ind)
	}
	for _, ind := range matchDomainMultiMap(m.domainIndex, d) {
		add(ind)
	}
	if parsed := net.ParseIP(d); parsed != nil {
		for _, ind := range m.ipIndex[parsed.String()] {
			add(ind)
		}
	}
	tf := m.threatFox
	m.mu.RUnlock()

	if tf != nil {
		if ioc, found := tf.MatchDomain(d); found {
			add(URLIndicator{
				ID:         ioc.IOCID,
				Domain:     d,
				Source:     SourceThreatFox,
				Category:   "ioc_domain",
				ThreatType: ioc.IndicatorType,
				FirstSeen:  ioc.FirstSeen,
			})
		}
	}
	return out
}

// MatchIP checks an IP address against public phishing IP feeds (e.g., Phishing.Database).
func (m *URLFeedManager) MatchIP(ip string) (URLIndicator, bool) {
	matches := m.MatchIPAll(ip)
	if len(matches) == 0 {
		return URLIndicator{}, false
	}
	return matches[0], true
}

// MatchIPAll returns all matching indicators for an IP address.
func (m *URLFeedManager) MatchIPAll(ip string) []URLIndicator {
	if m == nil || !m.cfg.Enabled {
		return nil
	}
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return nil
	}
	key := parsed.String()
	m.mu.RLock()
	list := m.ipIndex[key]
	m.mu.RUnlock()
	if len(list) == 0 {
		return nil
	}
	out := make([]URLIndicator, len(list))
	copy(out, list)
	return out
}

func matchDomainMultiMap(idx map[string][]URLIndicator, d string) []URLIndicator {
	if len(idx) == 0 {
		return nil
	}
	if list, ok := idx[d]; ok && len(list) > 0 {
		return list
	}
	parts := strings.Split(d, ".")
	for i := 1; i+1 < len(parts); i++ {
		parent := strings.Join(parts[i:], ".")
		if common.IsSharedHostingDomain(parent) {
			break
		}
		if list, ok := idx[parent]; ok && len(list) > 0 {
			return list
		}
	}
	return nil
}

func matchDomainMap(idx map[string]URLIndicator, d string) (URLIndicator, bool) {
	if len(idx) == 0 {
		return URLIndicator{}, false
	}
	if ind, ok := idx[d]; ok {
		return ind, true
	}
	parts := strings.Split(d, ".")
	for i := 1; i+1 < len(parts); i++ {
		parent := strings.Join(parts[i:], ".")
		if common.IsSharedHostingDomain(parent) {
			break
		}
		if ind, ok := idx[parent]; ok {
			return ind, true
		}
	}
	return URLIndicator{}, false
}

// CustomBlockedDomains returns all non-shared domains explicitly added by the operator.
func (m *URLFeedManager) CustomBlockedDomains() []string {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]string, 0, len(m.customDomIdx))
	for d := range m.customDomIdx {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// SyncDomains returns up to limit blocked domains (custom domains first, then feed domains)
// for lightweight agent-side local blocklist synchronization.
func (m *URLFeedManager) SyncDomains(limit int) []string {
	if m == nil {
		return nil
	}
	if limit <= 0 {
		limit = 2000
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	seen := make(map[string]bool)
	var out []string
	for d := range m.customDomIdx {
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	for d := range m.domainIndex {
		if len(out) >= limit {
			break
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// Stats returns current counts and refresh metadata.
func (m *URLFeedManager) Stats() URLFeedStats {
	if m == nil {
		return URLFeedStats{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	counts := make(map[string]int, len(m.sourceCounts))
	for k, v := range m.sourceCounts {
		counts[k] = v
	}
	errs := make(map[string]string, len(m.sourceErrors))
	for k, v := range m.sourceErrors {
		errs[k] = v
	}
	var last *time.Time
	if !m.lastRefresh.IsZero() {
		t := m.lastRefresh
		last = &t
	}
	return URLFeedStats{
		Enabled:      m.cfg.Enabled,
		TotalURLs:    len(m.urlIndex),
		TotalDomains: len(m.domainIndex),
		TotalIPs:     len(m.ipIndex),
		CustomCount:  len(m.customList),
		SourceCounts: counts,
		SourceErrors: errs,
		LastRefresh:  last,
		Config:       m.cfg,
	}
}
