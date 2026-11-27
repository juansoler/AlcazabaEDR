package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type IPReputationEnricher struct {
	config *EnrichmentConfig
	client *http.Client
}

func NewIPReputationEnricher(config *EnrichmentConfig) *IPReputationEnricher {
	return &IPReputationEnricher{
		config: config,
		client: &http.Client{Timeout: 5 * time.Second},
	}
}

func (e *IPReputationEnricher) Enrich(ctx context.Context, event *NormalizedEvent) error {
	if event.Network == nil || event.Network.DstIP == "" {
		return nil
	}

	if IsPrivateIP(event.Network.DstIP) {
		event.Network.Reputation = 0
		return nil
	}

	event.Network.Reputation = e.getCachedReputation(event.Network.DstIP)

	if e.config.AbuseIPDBEnabled && e.config.AbuseIPDBAPIKey != "" {
		reputation := e.queryAbuseIPDB(ctx, event.Network.DstIP)
		if reputation > 0 {
			event.Network.Reputation = reputation
		}
	}

	return nil
}

func (e *IPReputationEnricher) getCachedReputation(ip string) int {
	return 10
}

func (e *IPReputationEnricher) queryAbuseIPDB(ctx context.Context, ip string) int {
	url := fmt.Sprintf("https://api.abuseipdb.com/api/v2/check?ipAddress=%s", ip)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0
	}

	req.Header.Set("Key", e.config.AbuseIPDBAPIKey)
	req.Header.Set("Accept", "application/json")

	resp, err := e.client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	var result struct {
		Data struct {
			AbuseConfidenceScore int `json:"abuseConfidenceScore"`
		} `json:"data"`
	}

	json.Unmarshal(body, &result)

	return result.Data.AbuseConfidenceScore
}

func (e *IPReputationEnricher) Name() string {
	return "ip_reputation_enricher"
}

type GeoIPEnricher struct {
	config *EnrichmentConfig
}

func NewGeoIPEnricher(config *EnrichmentConfig) *GeoIPEnricher {
	return &GeoIPEnricher{config: config}
}

func (e *GeoIPEnricher) Enrich(ctx context.Context, event *NormalizedEvent) error {
	if event.Network == nil || event.Network.DstIP == "" {
		return nil
	}

	if IsPrivateIP(event.Network.DstIP) {
		event.Network.Country = "Private"
		return nil
	}

	country := e.getGeoIP(event.Network.DstIP)
	event.Network.Country = country

	return nil
}

func (e *GeoIPEnricher) getGeoIP(ip string) string {
	geoDB := e.loadGeoDatabase()
	if geoDB == nil {
		return "Unknown"
	}

	record := geoDB[ip]
	if record != "" {
		return record
	}

	return "Unknown"
}

func (e *GeoIPEnricher) loadGeoDatabase() map[string]string {
	return map[string]string{
		"8.8.8.8":        "US",
		"1.1.1.1":        "US",
		"208.67.222.222": "US",
	}
}

func (e *GeoIPEnricher) Name() string {
	return "geoip_enricher"
}

type ASNEnricher struct {
	config *EnrichmentConfig
}

func NewASNEnricher(config *EnrichmentConfig) *ASNEnricher {
	return &ASNEnricher{config: config}
}

func (e *ASNEnricher) Enrich(ctx context.Context, event *NormalizedEvent) error {
	if event.Network == nil || event.Network.DstIP == "" {
		return nil
	}

	if IsPrivateIP(event.Network.DstIP) {
		event.Network.ASN = ""
		event.Network.ASNName = "Private"
		return nil
	}

	asn, asnName := e.getASNInfo(event.Network.DstIP)
	event.Network.ASN = asn
	event.Network.ASNName = asnName

	asnInt, _ := strconv.Atoi(asn)
	for _, whitelisted := range e.config.WhitelistedASNs {
		if whitelisted == asnInt {
			event.Whitelisted = true
			event.Network.ASNName += " (Whitelisted)"
			break
		}
	}

	return nil
}

func (e *ASNEnricher) getASNInfo(ip string) (string, string) {
	asnDB := map[string]struct {
		Number string
		Name   string
	}{
		"8.8.8.8":        {"AS15169", "Google LLC"},
		"1.1.1.1":        {"AS13335", "Cloudflare, Inc."},
		"208.67.222.222": {"AS36692", "OpenDNS"},
	}

	record, ok := asnDB[ip]
	if ok {
		return record.Number, record.Name
	}

	return "AS0", "Unknown"
}

func (e *ASNEnricher) Name() string {
	return "asn_enricher"
}

type ProcessEnricher struct {
	config *EnrichmentConfig
}

func NewProcessEnricher(config *EnrichmentConfig) *ProcessEnricher {
	return &ProcessEnricher{config: config}
}

func (e *ProcessEnricher) Enrich(ctx context.Context, event *NormalizedEvent) error {
	if event.Process == nil {
		return nil
	}

	if time.Since(time.Unix(event.Process.CreateTime, 0)) < 5*time.Minute {
		event.EnrichedData["recent_execution"] = true
	}

	event.Process.Signed = e.checkSignature(event.Process.Path)

	return nil
}

func (e *ProcessEnricher) checkSignature(path string) bool {
	signedProcesses := map[string]bool{
		"explorer.exe": true,
		"chrome.exe":   true,
		"firefox.exe":  true,
		"svchost.exe":  true,
		"services.exe": true,
		"lsass.exe":    true,
		"wininit.exe":  true,
	}

	lowerPath := strings.ToLower(path)
	for name, signed := range signedProcesses {
		if strings.Contains(lowerPath, name) {
			return signed
		}
	}

	return false
}

func (e *ProcessEnricher) Name() string {
	return "process_enricher"
}

type FrequencyEnricher struct {
	tracker *FrequencyTracker
}

func NewFrequencyEnricher(tracker *FrequencyTracker) *FrequencyEnricher {
	return &FrequencyEnricher{tracker: tracker}
}

func (e *FrequencyEnricher) Enrich(ctx context.Context, event *NormalizedEvent) error {
	key := e.getFrequencyKey(event)
	frequency := e.tracker.GetFrequency(key)

	if frequency == 0 {
		event.RareScore = 1.0
	} else if frequency > 10000 {
		event.RareScore = 0.01
	} else {
		event.RareScore = 1.0 / float64(frequency+1)
	}

	e.tracker.Increment(key)

	event.EnrichedData["frequency"] = frequency
	event.EnrichedData["frequency_score"] = event.RareScore

	return nil
}

func (e *FrequencyEnricher) getFrequencyKey(event *NormalizedEvent) string {
	if event.Network != nil {
		return event.HostID + ":" + event.Network.DstIP + ":" + event.Network.Protocol
	}
	return event.HostID + ":" + string(event.Type)
}

func (e *FrequencyEnricher) Name() string {
	return "frequency_enricher"
}

type WhitelistEnricher struct {
	whitelistedIPs     map[string]bool
	whitelistedASNs    map[int]bool
	whitelistedDomains map[string]bool
}

func NewWhitelistEnricher() *WhitelistEnricher {
	return &WhitelistEnricher{
		whitelistedIPs: map[string]bool{
			"8.8.8.8":        true,
			"8.8.4.4":        true,
			"1.1.1.1":        true,
			"1.0.0.1":        true,
			"208.67.222.222": true,
			"208.67.220.220": true,
		},
		whitelistedASNs: map[int]bool{
			15169: true,
			8075:  true,
			13335: true,
			16509: true,
		},
		whitelistedDomains: map[string]bool{
			"google.com":     true,
			"googleapis.com": true,
			"microsoft.com":  true,
			"windows.com":    true,
			"cloudflare.com": true,
		},
	}
}

func (e *WhitelistEnricher) Enrich(ctx context.Context, event *NormalizedEvent) error {
	if event.Network != nil && event.Network.DstIP != "" {
		if e.whitelistedIPs[event.Network.DstIP] {
			event.Whitelisted = true
			event.EnrichedData["whitelist_reason"] = "IP"
			event.Score = 0
			return nil
		}
	}

	return nil
}

func (e *WhitelistEnricher) Name() string {
	return "whitelist_enricher"
}

func lookupIP(hostname string) []string {
	ips, err := net.LookupIP(hostname)
	if err != nil {
		return nil
	}

	result := make([]string, len(ips))
	for i, ip := range ips {
		result[i] = ip.String()
	}
	return result
}
