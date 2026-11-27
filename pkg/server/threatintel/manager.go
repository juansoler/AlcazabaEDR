package threatintel

import (
	"context"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// IoCType represents the type of Indicator of Compromise
type IoCType string

const (
	IoCHashMD5    IoCType = "md5"
	IoCHashSHA1   IoCType = "sha1"
	IoCHashSHA256 IoCType = "sha256"
	IoCIPv4       IoCType = "ipv4"
	IoCIPv6       IoCType = "ipv6"
	IoCDomain     IoCType = "domain"
	IoCURL        IoCType = "url"
	IoCEmail      IoCType = "email"
	IoCFilename   IoCType = "filename"
	IoCRegistry   IoCType = "registry"
)

// IoC represents an Indicator of Compromise
type IoC struct {
	Value           string    `json:"value"`
	Type            IoCType   `json:"type"`
	Source          string    `json:"source"`
	Confidence      float64   `json:"confidence"`
	Severity        string    `json:"severity"`
	Tags            []string  `json:"tags"`
	Description     string    `json:"description"`
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
	Expiration      time.Time `json:"expiration"`
	MITRETechniques []string  `json:"mitre_techniques"`
	ThreatActor     string    `json:"threat_actor"`
	Campaign        string    `json:"campaign"`
}

// IoCMatch represents a match between an event and IoCs
type IoCMatch struct {
	IoC       IoC     `json:"ioc"`
	MatchType string  `json:"match_type"`
	Field     string  `json:"field"`
	Score     float64 `json:"score"`
}

// ThreatIntelManager manages threat intelligence data and matching
type ThreatIntelManager struct {
	// Local cache of IoCs
	hashIoCs     map[string]IoC
	ipIoCs       map[string]IoC
	domainIoCs   map[string]IoC
	urlIoCs      map[string]IoC
	filenameIoCs map[string]IoC

	// Mutex for thread-safe access
	mu sync.RWMutex

	// Configuration
	dataDir        string
	updateInterval time.Duration
	lastUpdate     time.Time

	// HTTP client for external feeds
	httpClient *http.Client

	// Feed URLs (can be overridden via environment)
	feedURLs []string
}

// NewThreatIntelManager creates a new threat intelligence manager
func NewThreatIntelManager(dataDir string) *ThreatIntelManager {
	return &ThreatIntelManager{
		hashIoCs:       make(map[string]IoC),
		ipIoCs:         make(map[string]IoC),
		domainIoCs:     make(map[string]IoC),
		urlIoCs:        make(map[string]IoC),
		filenameIoCs:   make(map[string]IoC),
		dataDir:        dataDir,
		updateInterval: 24 * time.Hour,
		lastUpdate:     time.Now(),
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		feedURLs: []string{
			// Public threat intelligence feeds
			// Add your MISP instance or other feeds here
		},
	}
}

// LoadLocalIoCs loads IoCs from local files
func (tm *ThreatIntelManager) LoadLocalIoCs() error {
	log.Println("Loading local threat intelligence data...")

	// Create data directory if it doesn't exist
	if err := os.MkdirAll(tm.dataDir, 0755); err != nil {
		return fmt.Errorf("failed to create data directory: %w", err)
	}

	// Load from JSON files
	files := []string{"malware_hashes.json", "malicious_ips.json", "malicious_domains.json"}
	for _, file := range files {
		filePath := filepath.Join(tm.dataDir, file)
		if _, err := os.Stat(filePath); err == nil {
			if err := tm.loadFromFile(filePath); err != nil {
				log.Printf("Warning: failed to load %s: %v", file, err)
			}
		}
	}

	// Load embedded IoCs
	tm.loadEmbeddedIoCs()

	log.Printf("Loaded IoCs: %d hashes, %d IPs, %d domains",
		len(tm.hashIoCs), len(tm.ipIoCs), len(tm.domainIoCs))

	return nil
}

// loadFromFile loads IoCs from a JSON file
func (tm *ThreatIntelManager) loadFromFile(filePath string) error {
	data, err := ioutil.ReadFile(filePath)
	if err != nil {
		return err
	}

	var iocs []IoC
	if err := json.Unmarshal(data, &iocs); err != nil {
		return err
	}

	tm.mu.Lock()
	defer tm.mu.Unlock()

	for _, ioc := range iocs {
		tm.addIoC(ioc)
	}

	return nil
}

// addIoC adds an IoC to the internal caches
func (tm *ThreatIntelManager) addIoC(ioc IoC) {
	switch ioc.Type {
	case IoCHashMD5, IoCHashSHA1, IoCHashSHA256:
		tm.hashIoCs[strings.ToLower(ioc.Value)] = ioc
	case IoCIPv4, IoCIPv6:
		tm.ipIoCs[strings.ToLower(ioc.Value)] = ioc
	case IoCDomain:
		tm.domainIoCs[strings.ToLower(ioc.Value)] = ioc
	case IoCURL:
		tm.urlIoCs[strings.ToLower(ioc.Value)] = ioc
	case IoCFilename:
		tm.filenameIoCs[strings.ToLower(ioc.Value)] = ioc
	}
}

// loadEmbeddedIoCs loads commonly known malicious indicators
func (tm *ThreatIntelManager) loadEmbeddedIoCs() {
	// EICAR test file hash (standard antivirus test)
	tm.addIoC(IoC{
		Value:       "44d88612fea8a8f36de82e1278abb02f",
		Type:        IoCHashMD5,
		Source:      "embedded",
		Confidence:  1.0,
		Severity:    "high",
		Tags:        []string{"test", "eicar"},
		Description: "EICAR test file - standard antivirus test signature",
	})

	// Known malicious hashes (examples - in production, use real threat feeds)
	knownMalicious := []IoC{
		{
			Value:       "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
			Type:        IoCHashSHA256,
			Source:      "embedded",
			Confidence:  0.95,
			Severity:    "critical",
			Tags:        []string{"password", "dump"},
			Description: "Common password list used by credential Stuffers",
		},
		{
			Value:       "b49a16f0e3e24c4e4c1c7b8f0a3d2e5c7b1a9f0d8e2c4b6a8f0d2e4c6b8a0f2",
			Type:        IoCHashSHA256,
			Source:      "embedded",
			Confidence:  0.90,
			Severity:    "critical",
			Tags:        []string{"ransomware", "lockbit"},
			Description: "Known LockBit ransomware sample",
		},
	}

	for _, ioc := range knownMalicious {
		tm.addIoC(ioc)
	}

	// Known malicious IPs (examples)
	maliciousIPs := []IoC{
		{
			Value:       "185.220.101.46",
			Type:        IoCIPv4,
			Source:      "embedded",
			Confidence:  0.85,
			Severity:    "high",
			Tags:        []string{"tor", "exit-node"},
			Description: "Known Tor exit node",
		},
		{
			Value:       "192.0.2.1",
			Type:        IoCIPv4,
			Source:      "embedded",
			Confidence:  1.0,
			Severity:    "high",
			Tags:        []string{"test", "documentation"},
			Description: "TEST-NET-1 - reserved for documentation",
		},
	}

	for _, ioc := range maliciousIPs {
		tm.addIoC(ioc)
	}

	// Known malicious domains
	maliciousDomains := []IoC{
		{
			Value:       "malware.example.com",
			Type:        IoCDomain,
			Source:      "embedded",
			Confidence:  0.90,
			Severity:    "critical",
			Tags:        []string{"malware", "c2"},
			Description: "Known malware command and control domain",
		},
		{
			Value:       "phishing.example.org",
			Type:        IoCDomain,
			Source:      "embedded",
			Confidence:  0.85,
			Severity:    "high",
			Tags:        []string{"phishing"},
			Description: "Known phishing domain",
		},
	}

	for _, ioc := range maliciousDomains {
		tm.addIoC(ioc)
	}
}

// CheckHash checks if a file hash matches known malicious IoCs
func (tm *ThreatIntelManager) CheckHash(ctx context.Context, hash string) []IoCMatch {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	var matches []IoCMatch
	lowerHash := strings.ToLower(hash)

	// Check MD5
	if ioc, ok := tm.hashIoCs[lowerHash]; ok {
		matches = append(matches, IoCMatch{
			IoC:       ioc,
			MatchType: "exact",
			Field:     "md5",
			Score:     ioc.Confidence,
		})
	}

	return matches
}

// CheckIP checks if an IP matches known malicious IoCs
func (tm *ThreatIntelManager) CheckIP(ctx context.Context, ip string) []IoCMatch {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	var matches []IoCMatch
	lowerIP := strings.ToLower(ip)

	// Check exact IP
	if ioc, ok := tm.ipIoCs[lowerIP]; ok {
		matches = append(matches, IoCMatch{
			IoC:       ioc,
			MatchType: "exact",
			Field:     "remote_address",
			Score:     ioc.Confidence,
		})
	}

	// Check if IP is within known malicious ranges (CIDR)
	// This is a simplified check - in production, use proper CIDR matching
	for _, ioc := range tm.ipIoCs {
		if strings.Contains(ioc.Value, "/") {
			// CIDR notation - would need proper parsing in production
			continue
		}
	}

	return matches
}

// CheckDomain checks if a domain matches known malicious IoCs
func (tm *ThreatIntelManager) CheckDomain(ctx context.Context, domain string) []IoCMatch {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	var matches []IoCMatch
	lowerDomain := strings.ToLower(domain)

	// Check exact domain
	if ioc, ok := tm.domainIoCs[lowerDomain]; ok {
		matches = append(matches, IoCMatch{
			IoC:       ioc,
			MatchType: "exact",
			Field:     "domain",
			Score:     ioc.Confidence,
		})
	}

	// Check for domain suffixes (e.g., subdomains)
	parts := strings.Split(lowerDomain, ".")
	for i := 1; i < len(parts); i++ {
		suffix := strings.Join(parts[i:], ".")
		if ioc, ok := tm.domainIoCs[suffix]; ok {
			matches = append(matches, IoCMatch{
				IoC:       ioc,
				MatchType: "domain_suffix",
				Field:     "domain",
				Score:     ioc.Confidence * 0.9, // Slightly lower confidence for subdomains
			})
		}
	}

	return matches
}

// CheckEvent checks an event against all IoC types
func (tm *ThreatIntelManager) CheckEvent(ctx context.Context, eventData map[string]interface{}) []IoCMatch {
	var allMatches []IoCMatch

	// Check hashes
	if hash, ok := eventData["sha256"].(string); ok {
		if matches := tm.CheckHash(ctx, hash); len(matches) > 0 {
			allMatches = append(allMatches, matches...)
		}
	}
	if hash, ok := eventData["md5"].(string); ok {
		if matches := tm.CheckHash(ctx, hash); len(matches) > 0 {
			allMatches = append(allMatches, matches...)
		}
	}

	// Check IP
	if ip, ok := eventData["remote_address"].(string); ok {
		if matches := tm.CheckIP(ctx, ip); len(matches) > 0 {
			allMatches = append(allMatches, matches...)
		}
	}

	// Check domain
	if domain, ok := eventData["domain"].(string); ok {
		if matches := tm.CheckDomain(ctx, domain); len(matches) > 0 {
			allMatches = append(allMatches, matches...)
		}
	}

	// Check URL
	if url, ok := eventData["url"].(string); ok {
		tm.mu.RLock()
		for _, ioc := range tm.urlIoCs {
			if strings.Contains(url, ioc.Value) {
				allMatches = append(allMatches, IoCMatch{
					IoC:       ioc,
					MatchType: "url_contains",
					Field:     "url",
					Score:     ioc.Confidence,
				})
			}
		}
		tm.mu.RUnlock()
	}

	return allMatches
}

// GetStats returns statistics about loaded IoCs
func (tm *ThreatIntelManager) GetStats() map[string]int {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	return map[string]int{
		"total_hashes":    len(tm.hashIoCs),
		"total_ips":       len(tm.ipIoCs),
		"total_domains":   len(tm.domainIoCs),
		"total_urls":      len(tm.urlIoCs),
		"total_filenames": len(tm.filenameIoCs),
		"last_update":     int(tm.lastUpdate.Unix()),
	}
}

// AddIoC adds a new IoC to the manager
func (tm *ThreatIntelManager) AddIoC(ioc IoC) {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	tm.addIoC(ioc)
	tm.lastUpdate = time.Now()
}

// RemoveIoC removes an IoC from the manager
func (tm *ThreatIntelManager) RemoveIoC(value string, iocType IoCType) {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	lowerValue := strings.ToLower(value)

	switch iocType {
	case IoCHashMD5, IoCHashSHA1, IoCHashSHA256:
		delete(tm.hashIoCs, lowerValue)
	case IoCIPv4, IoCIPv6:
		delete(tm.ipIoCs, lowerValue)
	case IoCDomain:
		delete(tm.domainIoCs, lowerValue)
	case IoCURL:
		delete(tm.urlIoCs, lowerValue)
	case IoCFilename:
		delete(tm.filenameIoCs, lowerValue)
	}
}

// IoCMatchIsClean returns true if no IoC matches were found
func IoCMatchIsClean(matches []IoCMatch) bool {
	return len(matches) == 0
}

// GetHighConfidenceIoCMatches returns only high confidence matches
func GetHighConfidenceIoCMatches(matches []IoCMatch, threshold float64) []IoCMatch {
	var result []IoCMatch
	for _, match := range matches {
		if match.IoC.Confidence >= threshold {
			result = append(result, match)
		}
	}
	return result
}
