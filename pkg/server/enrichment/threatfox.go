// Package enrichment looks up the reputation of IP addresses in open threat
// intelligence sources, and keeps the indicators of compromise (IOCs) of the
// file-hash kind used by the detection engines. Lookups are made by the
// asynchronous ThreatIntelWorker, never from the detection path, and only for
// addresses that already raised an alert: every lookup sends the address to a
// third party and spends a quota.
package enrichment

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/common"
)

// SourceThreatFox is the threat intelligence source that publishes file
// indicators of compromise (hashes) matched against the events of an agent.
const SourceThreatFox = "threatfox"

// ThreatFoxFeedURL is the default ThreatFox API endpoint. It can be
// overridden with the THREATFOX_URL environment variable for mirrors.
const ThreatFoxFeedURL = "https://threatfox-api.abuse.ch/api/v1/"

const (
	threatFoxCacheDuration  = time.Hour
	threatFoxRefreshTimeout = 30 * time.Second
)

// IOC is one indicator of compromise from a threat intelligence feed.
type IOC struct {
	IOCID          string    `json:"ioc_id"`
	IndicatorType  string    `json:"indicator_type"`
	IndicatorValue string    `json:"indicator_value"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
}

type threatfoxAPIResponse struct {
	QueryStatus string            `json:"query_status"`
	Data        []threatfoxAPIIOC `json:"data"`
	// Legacy/mock field kept for backwards-compatible test fixtures.
	IOCs []IOC `json:"iocs"`
}

type threatfoxAPIIOC struct {
	ID            string `json:"id"`
	IOC           string `json:"ioc"`
	IOCType       string `json:"ioc_type"`
	ThreatType    string `json:"threat_type"`
	Malware       string `json:"malware"`
	FirstSeen     string `json:"first_seen"`
	LastSeen      string `json:"last_seen"`
	IndicatorType string `json:"indicator_type"`
}

// ThreatFoxClient downloads the indicator feed with a TTL cache and reports
// the last error. It is an enrichment dependency: the detection engine only
// asks it for the indicators that are currently known malicious, and a feed
// failure never blocks event ingestion (it only means the next event misses
// the indicators of that feed).
type ThreatFoxClient struct {
	url     string
	authKey string
	days    int
	client  *http.Client
	ttl     time.Duration

	mu            sync.RWMutex
	cacheUntil    time.Time
	cached        []IOC
	cacheErr      error
	cacheErrUntil time.Time

	indexMu     sync.RWMutex
	index       map[string]IOC
	urlIndex    map[string]IOC
	domainIndex map[string]IOC
	indexBuilt  bool
}

func NewThreatFoxClient(client *http.Client) *ThreatFoxClient {
	if client == nil {
		client = &http.Client{Timeout: threatFoxRefreshTimeout}
	}
	feedURL := ThreatFoxFeedURL
	if url := strings.TrimSpace(os.Getenv("THREATFOX_URL")); url != "" {
		feedURL = url
	}
	return &ThreatFoxClient{
		url:        feedURL,
		authKey:    strings.TrimSpace(os.Getenv("ABUSECH_AUTH_KEY")),
		days:       7,
		client:     client,
		ttl:        threatFoxCacheDuration,
		cacheUntil: time.Time{},
	}
}

// FetchIOCs returns the indicators of the feed, reusing the cached answer
// while it is fresh. A cached error is reused for the same TTL so a feed that
// is down is not asked again for every event.
func (c *ThreatFoxClient) FetchIOCs(ctx context.Context) ([]IOC, error) {
	if c == nil {
		return nil, fmt.Errorf("threatfox: client is not configured")
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if time.Now().Before(c.cacheUntil) && c.cacheErr == nil {
		cached := c.cached
		return cached, nil
	}
	if time.Now().Before(c.cacheErrUntil) && c.cacheErr != nil {
		err := c.cacheErr
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, threatFoxRefreshTimeout)
	defer cancel()

	payload, _ := json.Marshal(map[string]any{
		"query": "get_iocs",
		"days":  c.days,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(payload))
	if err != nil {
		cErr := fmt.Errorf("threatfox: building the request: %w", err)
		c.cacheErr = cErr
		c.cacheErrUntil = time.Now().Add(c.ttl)
		return nil, cErr
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if c.authKey != "" {
		req.Header.Set("Auth-Key", c.authKey)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		cErr := fmt.Errorf("threatfox: fetching the feed: %w", err)
		c.cacheErr = cErr
		c.cacheErrUntil = time.Now().Add(c.ttl)
		return nil, cErr
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		cErr := fmt.Errorf("threatfox: reading the feed: %w", err)
		c.cacheErr = cErr
		c.cacheErrUntil = time.Now().Add(c.ttl)
		return nil, cErr
	}
	if resp.StatusCode != http.StatusOK {
		cErr := fmt.Errorf("threatfox: feed answered %d", resp.StatusCode)
		c.cacheErr = cErr
		c.cacheErrUntil = time.Now().Add(c.ttl)
		return nil, cErr
	}

	var feed threatfoxAPIResponse
	if err := json.Unmarshal(body, &feed); err != nil {
		cErr := fmt.Errorf("threatfox: parsing the feed: %w", err)
		c.cacheErr = cErr
		c.cacheErrUntil = time.Now().Add(c.ttl)
		return nil, cErr
	}
	if feed.QueryStatus != "" && feed.QueryStatus != "ok" && feed.QueryStatus != "no_result" {
		cErr := fmt.Errorf("threatfox: query_status=%s", feed.QueryStatus)
		c.cacheErr = cErr
		c.cacheErrUntil = time.Now().Add(c.ttl)
		return nil, cErr
	}
	cached := feed.IOCs
	for _, raw := range feed.Data {
		indType := raw.IOCType
		if indType == "" {
			indType = raw.IndicatorType
		}
		// Normalize ThreatFox hash types (sha256_hash, md5_hash) to "file"
		if strings.HasSuffix(strings.ToLower(indType), "_hash") || strings.EqualFold(indType, "sha256") || strings.EqualFold(indType, "md5") {
			indType = "file"
		}
		firstSeen, _ := time.Parse("2006-01-02 15:04:05 UTC", raw.FirstSeen)
		lastSeen, _ := time.Parse("2006-01-02 15:04:05 UTC", raw.LastSeen)
		cached = append(cached, IOC{
			IOCID:          raw.ID,
			IndicatorType:  indType,
			IndicatorValue: raw.IOC,
			FirstSeen:      firstSeen,
			LastSeen:       lastSeen,
		})
	}
	if cached == nil {
		cached = []IOC{}
	}
	c.cacheUntil = time.Now().Add(c.ttl)
	c.cached = cached
	c.cacheErr = nil
	c.cacheErrUntil = time.Time{}

	c.indexMu.Lock()
	c.index = buildFileHashIndex(cached)
	c.urlIndex, c.domainIndex = buildURLAndDomainIndexes(cached)
	c.indexBuilt = true
	c.indexMu.Unlock()
	return cached, nil
}

// Refresh forces a new download of the feed and replaces the cached answer.
func (c *ThreatFoxClient) Refresh(ctx context.Context) error {
	if c == nil {
		return fmt.Errorf("threatfox: client is not configured")
	}
	c.mu.Lock()
	c.cacheUntil = time.Time{}
	c.cacheErr = nil
	c.cacheErrUntil = time.Time{}
	c.mu.Unlock()
	_, err := c.FetchIOCs(ctx)
	c.mu.Lock()
	c.cacheErr = err
	c.cacheErrUntil = time.Now().Add(c.ttl)
	c.mu.Unlock()
	return err
}

// IOCs returns the indicators of the last successful download, or nil when
// none is cached yet.
func (c *ThreatFoxClient) IOCs() []IOC {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cached
}

// MatchFileHash reports whether a SHA-256 digest (or any hash string that
// appears in the feed as a "file" indicator) is present in the cached feed.
// The hash is canonicalized (lower-case, trimmed) before the lookup.
func (c *ThreatFoxClient) MatchFileHash(hash string) (IOC, bool) {
	if c == nil {
		return IOC{}, false
	}
	c.indexMu.RLock()
	defer c.indexMu.RUnlock()
	if !c.indexBuilt {
		return IOC{}, false
	}
	ioc, ok := c.index[strings.ToLower(strings.TrimSpace(hash))]
	return ioc, ok
}

// buildFileHashIndex builds a lookup map from the indicator value to the IOC
// for indicators of type "file". Only the file-hash kind is indexed because
// the other types (IP, domain, URL) are handled by the IP reputation worker.
func buildFileHashIndex(iocs []IOC) map[string]IOC {
	out := make(map[string]IOC, len(iocs))
	for _, ioc := range iocs {
		if strings.EqualFold(ioc.IndicatorType, "file") {
			key := strings.ToLower(strings.TrimSpace(ioc.IndicatorValue))
			if key != "" {
				out[key] = ioc
			}
		}
	}
	return out
}

// MatchURL reports whether a URL or its non-shared domain matches a cached ThreatFox IOC.
func (c *ThreatFoxClient) MatchURL(rawURL string) (IOC, bool) {
	if c == nil {
		return IOC{}, false
	}
	norm, host, ok := common.NormalizeURL(rawURL)
	if !ok {
		return c.MatchDomain(rawURL)
	}
	c.indexMu.RLock()
	defer c.indexMu.RUnlock()
	if !c.indexBuilt {
		return IOC{}, false
	}
	if ioc, found := c.urlIndex[norm]; found {
		return ioc, true
	}
	if host != "" && !common.IsSharedHostingDomain(host) {
		if ioc, found := c.matchDomainUnlocked(host); found {
			return ioc, true
		}
	}
	return IOC{}, false
}

// MatchDomain reports whether a domain (or parent domain) matches a cached ThreatFox IOC.
func (c *ThreatFoxClient) MatchDomain(domain string) (IOC, bool) {
	if c == nil {
		return IOC{}, false
	}
	d := common.NormalizeDomain(domain)
	if d == "" || common.IsSharedHostingDomain(d) {
		return IOC{}, false
	}
	c.indexMu.RLock()
	defer c.indexMu.RUnlock()
	if !c.indexBuilt {
		return IOC{}, false
	}
	return c.matchDomainUnlocked(d)
}

func (c *ThreatFoxClient) matchDomainUnlocked(d string) (IOC, bool) {
	if ioc, ok := c.domainIndex[d]; ok {
		return ioc, true
	}
	parts := strings.Split(d, ".")
	for i := 1; i+1 < len(parts); i++ {
		parent := strings.Join(parts[i:], ".")
		if common.IsSharedHostingDomain(parent) {
			break
		}
		if ioc, ok := c.domainIndex[parent]; ok {
			return ioc, true
		}
	}
	return IOC{}, false
}

func buildURLAndDomainIndexes(iocs []IOC) (map[string]IOC, map[string]IOC) {
	urls := make(map[string]IOC)
	domains := make(map[string]IOC)
	for _, ioc := range iocs {
		kind := strings.ToLower(strings.TrimSpace(ioc.IndicatorType))
		val := strings.TrimSpace(ioc.IndicatorValue)
		if val == "" {
			continue
		}
		switch kind {
		case "url":
			if norm, host, ok := common.NormalizeURL(val); ok {
				urls[norm] = ioc
				if host != "" && !common.IsSharedHostingDomain(host) {
					domains[host] = ioc
				}
			}
		case "domain":
			if d := common.NormalizeDomain(val); d != "" && !common.IsSharedHostingDomain(d) {
				domains[d] = ioc
			}
		}
	}
	return urls, domains
}
