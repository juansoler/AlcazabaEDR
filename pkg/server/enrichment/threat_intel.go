// Package enrichment looks up the reputation of IP addresses in open threat
// intelligence sources. Lookups are made by the asynchronous ThreatIntelWorker,
// never from the detection path, and only for addresses that already raised an
// alert: every lookup sends the address to a third party and spends a quota.
package enrichment

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Threat intelligence sources, as they appear in results and errors.
const (
	SourceAbuseIPDB  = "abuseipdb"
	SourceAlienVault = "alienvault"
	SourceGreyNoise  = "greynoise"
)

// MaliciousScore is the abuse confidence from which an address is reported
// as malicious.
const MaliciousScore = 60

// greyNoiseScannerScore is the confidence of an address that GreyNoise only
// observed scanning the internet. On its own it never reaches MaliciousScore:
// being a scanner is internet background noise, not evidence about an endpoint.
const greyNoiseScannerScore = 50

const (
	defaultCacheDuration = time.Hour
	// partialCacheDuration is how long a result is reused when a source
	// failed: shorter, so the missing source is asked again soon.
	partialCacheDuration = 5 * time.Minute
	// failureCacheDuration is how long a total failure is remembered, so a
	// source that is down is not asked again for every event.
	failureCacheDuration = time.Minute
	lookupTimeout        = 8 * time.Second
	maxResponseBytes     = 1 << 20
	maxCacheEntries      = 10_000
)

// ThreatIntelConfig selects the reputation sources and how results are reused.
type ThreatIntelConfig struct {
	AbuseIPDBAPIKey   string
	AbuseIPDBEnabled  bool
	AlienVaultEnabled bool
	AlienVaultAPIKey  string // optional: raises the OTX rate limit
	GreyNoiseEnabled  bool
	GreyNoiseAPIKey   string
	CacheDuration     time.Duration // how long a complete result is reused
	RateLimit         time.Duration // minimum interval between two lookups
}

// EnabledSources lists the sources that are actually queried. AbuseIPDB and
// GreyNoise need their key to answer at all, so they count as enabled only
// when the key is set.
func (c *ThreatIntelConfig) EnabledSources() []string {
	var sources []string
	if c.AbuseIPDBEnabled && c.AbuseIPDBAPIKey != "" {
		sources = append(sources, SourceAbuseIPDB)
	}
	if c.AlienVaultEnabled {
		sources = append(sources, SourceAlienVault)
	}
	if c.GreyNoiseEnabled && c.GreyNoiseAPIKey != "" {
		sources = append(sources, SourceGreyNoise)
	}
	return sources
}

// SourceContribution is what one source reported about an address.
type SourceContribution struct {
	Source string `json:"source"`
	Score  int    `json:"score"`
	Detail string `json:"detail"`
}

// IPReputation is what the configured sources reported about one address.
//
// Score is the highest abuse confidence any source reported (0-100), halved
// when a source identifies the address as a common internet service or a known
// false positive. Sources lists the sources that answered and Errors the ones
// that did not: an address is never reported as not flagged only because a
// lookup failed.
type IPReputation struct {
	IP            string               `json:"ip"`
	Score         int                  `json:"score"`
	Verdict       string               `json:"verdict"` // "malicious" or "not_flagged"
	Country       string               `json:"country,omitempty"`
	ASN           string               `json:"asn,omitempty"`
	ASNName       string               `json:"asn_name,omitempty"`
	ReportCount   int                  `json:"report_count,omitempty"`
	LastReported  *time.Time           `json:"last_reported,omitempty"`
	Scanner       bool                 `json:"scanner"`        // observed scanning the internet
	CommonService bool                 `json:"common_service"` // known common internet service
	KnownClean    bool                 `json:"known_clean"`    // flagged as a false positive
	Contributions []SourceContribution `json:"contributions"`
	Sources       []string             `json:"sources"`
	Errors        map[string]string    `json:"errors,omitempty"`
	CheckedAt     time.Time            `json:"checked_at"`
}

// CachedResult is a reused lookup. A cached Err is a remembered failure.
type CachedResult struct {
	Reputation *IPReputation
	Err        error
	Expiry     time.Time
}

// ThreatIntelClient queries the configured reputation sources.
type ThreatIntelClient struct {
	config         *ThreatIntelConfig
	client         *http.Client
	abuseIPDBURL   string
	alienVaultURL  string // IPv4 template
	alienVaultURL6 string // IPv6 template
	greyNoiseURL   string

	cacheMu    sync.Mutex
	cache      map[string]*CachedResult
	rateMu     sync.Mutex
	lastLookup time.Time
}

func NewDefaultThreatIntelConfig() *ThreatIntelConfig {
	return &ThreatIntelConfig{
		CacheDuration: defaultCacheDuration,
		RateLimit:     200 * time.Millisecond,
	}
}

func NewThreatIntelClient(config *ThreatIntelConfig) *ThreatIntelClient {
	if config == nil {
		config = NewDefaultThreatIntelConfig()
	}
	if config.CacheDuration <= 0 {
		config.CacheDuration = defaultCacheDuration
	}
	return &ThreatIntelClient{
		config:         config,
		client:         &http.Client{Timeout: lookupTimeout},
		abuseIPDBURL:   "https://api.abuseipdb.com/api/v2/check",
		alienVaultURL:  "https://otx.alienvault.com/api/v1/indicators/IPv4/%s/general",
		alienVaultURL6: "https://otx.alienvault.com/api/v1/indicators/IPv6/%s/general",
		greyNoiseURL:   "https://api.greynoise.io/v3/community/%s",
		cache:          make(map[string]*CachedResult),
	}
}

// nonPublicPrefixes are globally routed-looking ranges that never belong to a
// real host on the Internet, so a reputation service knows nothing about them.
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network" (RFC 791)
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space (RFC 6598)
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1 (RFC 5737)
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2 (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3 (RFC 5737)
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved (RFC 1112)
	netip.MustParsePrefix("2001:db8::/32"),   // IPv6 documentation (RFC 3849)
}

// IsPublicIP reports whether an address can have a public reputation: it must
// parse and be a routable unicast address outside private, loopback,
// link-local and documentation ranges.
func IsPublicIP(ip string) bool {
	address, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	address = address.Unmap()
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() ||
		address.IsLinkLocalUnicast() {
		return false
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(address) {
			return false
		}
	}
	return true
}

// GetReputation asks every enabled source about an address. It returns an
// error when the address is not public, no source is configured, or every
// source failed; a failure is never turned into a "not flagged" reputation.
// The returned reputation is shared with the cache and must not be modified.
func (c *ThreatIntelClient) GetReputation(ctx context.Context, ip string) (*IPReputation, error) {
	ip = strings.TrimSpace(ip)
	if !IsPublicIP(ip) {
		return nil, fmt.Errorf("%q is not a public IP address", ip)
	}
	sources := c.config.EnabledSources()
	if len(sources) == 0 {
		return nil, fmt.Errorf("no threat intelligence source is configured")
	}
	if cached := c.cached(ip); cached != nil {
		if cached.Err != nil {
			return nil, cached.Err
		}
		return cached.Reputation, nil
	}
	if err := c.waitRateLimit(ctx); err != nil {
		return nil, err
	}

	queries := map[string]func(context.Context, string) (*sourceAnswer, error){
		SourceAbuseIPDB:  c.queryAbuseIPDB,
		SourceAlienVault: c.queryAlienVault,
		SourceGreyNoise:  c.queryGreyNoise,
	}
	answers := make([]*sourceAnswer, len(sources))
	failures := make([]error, len(sources))

	var wg sync.WaitGroup
	for i, source := range sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers[i], failures[i] = queries[source](ctx, ip)
		}()
	}
	wg.Wait()

	reputation := &IPReputation{
		IP:        ip,
		Verdict:   "not_flagged",
		Sources:   make([]string, 0, len(sources)),
		Errors:    make(map[string]string),
		CheckedAt: time.Now(),
	}
	for i, source := range sources {
		if failures[i] != nil {
			reputation.Errors[source] = failures[i].Error()
			continue
		}
		answer := answers[i]
		reputation.Sources = append(reputation.Sources, source)
		reputation.Contributions = append(reputation.Contributions, answer.contribution)
		reputation.Score = max(reputation.Score, answer.contribution.Score)
		reputation.Country = firstNonEmpty(reputation.Country, answer.country)
		reputation.ASN = firstNonEmpty(reputation.ASN, answer.asn)
		reputation.ASNName = firstNonEmpty(reputation.ASNName, answer.asnName)
		reputation.Scanner = reputation.Scanner || answer.scanner
		reputation.CommonService = reputation.CommonService || answer.commonService
		reputation.KnownClean = reputation.KnownClean || answer.knownClean
		if answer.reportCount > reputation.ReportCount {
			reputation.ReportCount = answer.reportCount
			reputation.LastReported = answer.lastReported
		}
	}

	if len(reputation.Sources) == 0 {
		messages := make([]string, 0, len(failures))
		for _, failure := range failures {
			messages = append(messages, failure.Error())
		}
		err := fmt.Errorf("every threat intelligence source failed for %s: %s", ip, strings.Join(messages, "; "))
		c.remember(ip, nil, err, failureCacheDuration)
		return nil, err
	}

	if reputation.CommonService || reputation.KnownClean {
		reputation.Score /= 2
	}
	if reputation.Score >= MaliciousScore {
		reputation.Verdict = "malicious"
	}

	ttl := c.config.CacheDuration
	if len(reputation.Errors) > 0 {
		ttl = min(ttl, partialCacheDuration)
	}
	c.remember(ip, reputation, nil, ttl)
	return reputation, nil
}

// sourceAnswer is one source's view of an address.
type sourceAnswer struct {
	contribution  SourceContribution
	country       string
	asn           string
	asnName       string
	reportCount   int
	lastReported  *time.Time
	scanner       bool
	commonService bool
	knownClean    bool
}

func (c *ThreatIntelClient) queryAbuseIPDB(ctx context.Context, ip string) (*sourceAnswer, error) {
	var response struct {
		Data struct {
			AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
			CountryCode          string `json:"countryCode"`
			ASN                  string `json:"asn"`
			ISP                  string `json:"isp"`
			TotalReports         int    `json:"totalReports"`
			LastReportedAt       string `json:"lastReportedAt"`
		} `json:"data"`
	}
	endpoint := fmt.Sprintf("%s?ipAddress=%s", c.abuseIPDBURL, url.QueryEscape(ip))
	headers := map[string]string{"Key": c.config.AbuseIPDBAPIKey, "Accept": "application/json"}
	if err := c.getJSON(ctx, SourceAbuseIPDB, endpoint, headers, false, &response); err != nil {
		return nil, err
	}

	data := response.Data
	answer := &sourceAnswer{
		country:     data.CountryCode,
		asn:         data.ASN,
		asnName:     data.ISP,
		reportCount: data.TotalReports,
	}
	if last, err := time.Parse(time.RFC3339, data.LastReportedAt); err == nil {
		answer.lastReported = &last
	}
	answer.contribution = SourceContribution{
		Source: SourceAbuseIPDB,
		Score:  data.AbuseConfidenceScore,
		Detail: fmt.Sprintf("%d reports, confidence %d", data.TotalReports, data.AbuseConfidenceScore),
	}
	return answer, nil
}

// otxPulseScore converts the number of OTX pulses that reference an address
// into an abuse confidence. A single pulse is weak evidence: blocklists are
// published as pulses that list thousands of addresses.
func otxPulseScore(pulses int) int {
	if pulses <= 0 {
		return 0
	}
	return min(80, 15+10*pulses)
}

func (c *ThreatIntelClient) queryAlienVault(ctx context.Context, ip string) (*sourceAnswer, error) {
	var response struct {
		PulseInfo struct {
			Count int `json:"count"`
		} `json:"pulse_info"`
		// The API also sends the pulse count as a flattened key.
		PulseCount  *int   `json:"pulse_info.count"`
		CountryCode string `json:"country_code"`
		ASN         string `json:"asn"`
		Validation  []struct {
			Source string `json:"source"`
		} `json:"validation"`
	}
	endpoint := fmt.Sprintf(c.alienVaultURL, ip)
	if !isIPv4(ip) {
		endpoint = fmt.Sprintf(c.alienVaultURL6, ip)
	}
	headers := map[string]string{"Accept": "application/json"}
	if c.config.AlienVaultAPIKey != "" {
		headers["X-OTX-API-KEY"] = c.config.AlienVaultAPIKey
	}
	if err := c.getJSON(ctx, SourceAlienVault, endpoint, headers, false, &response); err != nil {
		return nil, err
	}

	answer := &sourceAnswer{country: response.CountryCode, asn: response.ASN}
	pulses := response.PulseInfo.Count
	if response.PulseCount != nil && *response.PulseCount > pulses {
		pulses = *response.PulseCount
	}
	for _, validation := range response.Validation {
		if validation.Source == "false_positive" || validation.Source == "whitelist" {
			answer.knownClean = true
		}
	}
	switch {
	case answer.knownClean:
		answer.contribution = SourceContribution{
			Source: SourceAlienVault,
			Detail: "flagged by OTX as a known false positive or whitelisted",
		}
	default:
		answer.contribution = SourceContribution{
			Source: SourceAlienVault,
			Score:  otxPulseScore(pulses),
			Detail: fmt.Sprintf("%d pulses", pulses),
		}
	}
	return answer, nil
}

func (c *ThreatIntelClient) queryGreyNoise(ctx context.Context, ip string) (*sourceAnswer, error) {
	var response struct {
		Noise          bool   `json:"noise"`
		RIOT           bool   `json:"riot"`
		Classification string `json:"classification"`
		Name           string `json:"name"`
		LastSeen       string `json:"last_seen"`
	}
	// A 404 means GreyNoise never observed the address: an answer, not a failure.
	endpoint := fmt.Sprintf(c.greyNoiseURL, url.PathEscape(ip))
	headers := map[string]string{"key": c.config.GreyNoiseAPIKey, "Accept": "application/json"}
	if err := c.getJSON(ctx, SourceGreyNoise, endpoint, headers, true, &response); err != nil {
		return nil, err
	}

	answer := &sourceAnswer{asnName: response.Name}
	switch {
	case response.RIOT:
		answer.commonService = true
		answer.contribution = SourceContribution{
			Source: SourceGreyNoise,
			Detail: "common internet service (RIOT)",
		}
	case response.Noise:
		answer.scanner = true
		detail := "observed scanning the internet"
		if response.Classification != "" {
			detail += ", classified " + response.Classification
		}
		if response.LastSeen != "" {
			detail += ", last seen " + response.LastSeen
		}
		answer.contribution = SourceContribution{
			Source: SourceGreyNoise,
			Score:  greyNoiseScannerScore,
			Detail: detail,
		}
	default:
		detail := "never observed"
		if response.Classification != "" {
			detail = "classified " + response.Classification
		}
		answer.contribution = SourceContribution{
			Source: SourceGreyNoise,
			Detail: detail,
		}
	}
	return answer, nil
}

// getJSON performs one GET and decodes the JSON body into out. With
// allowNotFound, a 404 is a valid answer and leaves out untouched.
func (c *ThreatIntelClient) getJSON(ctx context.Context, source, endpoint string,
	headers map[string]string, allowNotFound bool, out any) error {

	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("%s: %w", source, err)
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}

	response, err := c.client.Do(request)
	if err != nil {
		return fmt.Errorf("%s: %w", source, err)
	}
	defer response.Body.Close()

	switch {
	case response.StatusCode == http.StatusNotFound && allowNotFound:
		return nil
	case response.StatusCode == http.StatusTooManyRequests:
		return fmt.Errorf("%s: rate limit exceeded", source)
	case response.StatusCode != http.StatusOK:
		return fmt.Errorf("%s: unexpected HTTP status %d", source, response.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("%s: %w", source, err)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%s: unreadable response: %w", source, err)
	}
	return nil
}

// waitRateLimit keeps lookups at least RateLimit apart.
func (c *ThreatIntelClient) waitRateLimit(ctx context.Context) error {
	interval := c.config.RateLimit
	if interval <= 0 {
		return nil
	}
	c.rateMu.Lock()
	wait := time.Until(c.lastLookup.Add(interval))
	if wait < 0 {
		wait = 0
	}
	c.lastLookup = time.Now().Add(wait)
	c.rateMu.Unlock()

	if wait == 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// cached returns the unexpired result for an address, or nil.
func (c *ThreatIntelClient) cached(ip string) *CachedResult {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	cached, ok := c.cache[ip]
	if !ok {
		return nil
	}
	if time.Now().Before(cached.Expiry) {
		return cached
	}
	delete(c.cache, ip)
	return nil
}

// remember stores a result for an address for the given time.
func (c *ThreatIntelClient) remember(ip string, reputation *IPReputation, err error, ttl time.Duration) {
	c.cacheMu.Lock()
	defer c.cacheMu.Unlock()
	if len(c.cache) >= maxCacheEntries {
		now := time.Now()
		for key, entry := range c.cache {
			if !now.Before(entry.Expiry) {
				delete(c.cache, key)
			}
		}
	}
	c.cache[ip] = &CachedResult{Reputation: reputation, Err: err, Expiry: time.Now().Add(ttl)}
}

func isIPv4(ip string) bool {
	address, err := netip.ParseAddr(ip)
	return err == nil && address.Unmap().Is4()
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}
