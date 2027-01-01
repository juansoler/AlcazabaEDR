package vpatch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/common"
	"sentinel/pkg/server/fleet"
)

const defaultKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// KEVEntry mirrors the essential fields of a CISA Known Exploited Vulnerability entry.
type KEVEntry struct {
	CVEID                      string `json:"cveID"`
	VendorProject              string `json:"vendorProject"`
	Product                    string `json:"product"`
	VulnerabilityName          string `json:"vulnerabilityName"`
	DateAdded                  string `json:"dateAdded"`
	ShortDescription           string `json:"shortDescription"`
	RequiredAction             string `json:"requiredAction"`
	KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
}

// ExposureItem describes one host + package/CVE exposure finding and whether
// an active virtual patch rule currently shields it.
type ExposureItem struct {
	HostID            string `json:"host_id"`
	Hostname          string `json:"hostname,omitempty"`
	OS                string `json:"os,omitempty"`
	PackageName       string `json:"package_name"`
	PackageVersion    string `json:"package_version"`
	CVEID             string `json:"cve_id,omitempty"`
	Source            string `json:"source"` // "cisa_kev" | "osv" | "product_match"
	RansomwareLinked  bool   `json:"ransomware_linked,omitempty"`
	Severity          string `json:"severity"`
	Status            string `json:"status"` // "shielded" | "detect_only" | "exposed"
	RecommendedRuleID string `json:"recommended_rule_id,omitempty"`
	ShieldRuleName    string `json:"shield_rule_name,omitempty"`
	Description       string `json:"description,omitempty"`
}

// ExposureReport summarizes fleet-wide exposure against CISA KEV and virtual patch coverage.
type ExposureReport struct {
	TotalFindings   int            `json:"total_findings"`
	TotalExposed    int            `json:"total_exposed"`
	TotalDetectOnly int            `json:"total_detect_only"`
	TotalShielded   int            `json:"total_shielded"`
	KEVMatches      int            `json:"kev_matches"`
	CoveragePercent float64        `json:"coverage_percent"`
	KEVCount        int            `json:"kev_count"`
	KEVLastRefresh  int64          `json:"kev_last_refresh"`
	Items           []ExposureItem `json:"items"`
}

// KEVClient fetches and caches CISA's Known Exploited Vulnerabilities catalog
// with an embedded baseline so exposure assessment works offline too.
type KEVClient struct {
	mu          sync.RWMutex
	feedURL     string
	cachePath   string
	httpClient  *http.Client
	entries     []KEVEntry
	byCVE       map[string]KEVEntry
	lastRefresh int64
}

func baselineKEVEntries() []KEVEntry {
	return []KEVEntry{
		{
			CVEID:                      "CVE-2021-44228",
			VendorProject:              "Apache",
			Product:                    "Log4j",
			VulnerabilityName:          "Apache Log4j2 Remote Code Execution (Log4Shell)",
			DateAdded:                  "2021-12-10",
			ShortDescription:           "JNDI injection in Log4j2 enables unauthenticated remote code execution.",
			KnownRansomwareCampaignUse: "Known",
		},
		{
			CVEID:                      "CVE-2024-4577",
			VendorProject:              "PHP",
			Product:                    "PHP-CGI",
			VulnerabilityName:          "PHP-CGI Argument Injection Vulnerability",
			DateAdded:                  "2024-06-12",
			ShortDescription:           "Argument injection in PHP-CGI on Windows allows remote code execution.",
			KnownRansomwareCampaignUse: "Known",
		},
		{
			CVEID:                      "CVE-2024-6387",
			VendorProject:              "OpenBSD",
			Product:                    "OpenSSH",
			VulnerabilityName:          "OpenSSH Server regreSSHion RCE",
			DateAdded:                  "2024-07-01",
			ShortDescription:           "Signal handler race condition in sshd may allow unauthenticated RCE on glibc Linux.",
			KnownRansomwareCampaignUse: "Unknown",
		},
		{
			CVEID:                      "CVE-2024-55591",
			VendorProject:              "Fortinet",
			Product:                    "FortiOS",
			VulnerabilityName:          "Fortinet FortiOS Authentication Bypass",
			DateAdded:                  "2025-01-14",
			ShortDescription:           "Authentication bypass in Node.js websocket module used by ransomware groups in Europe.",
			KnownRansomwareCampaignUse: "Known",
		},
		{
			CVEID:                      "CVE-2021-41773",
			VendorProject:              "Apache",
			Product:                    "HTTP Server",
			VulnerabilityName:          "Apache HTTP Server Path Traversal and RCE",
			DateAdded:                  "2021-11-03",
			ShortDescription:           "Path traversal flaw allows reading arbitrary files and executing CGI scripts.",
			KnownRansomwareCampaignUse: "Known",
		},
		{
			CVEID:                      "CVE-2022-22965",
			VendorProject:              "VMware",
			Product:                    "Spring Framework",
			VulnerabilityName:          "Spring4Shell Remote Code Execution",
			DateAdded:                  "2022-04-04",
			ShortDescription:           "ClassLoader manipulation via data binding allows remote code execution.",
			KnownRansomwareCampaignUse: "Known",
		},
		{
			CVEID:                      "CVE-2024-23897",
			VendorProject:              "Jenkins",
			Product:                    "Jenkins",
			VulnerabilityName:          "Jenkins CLI Arbitrary File Read",
			DateAdded:                  "2024-01-24",
			ShortDescription:           "CLI command parser expands @ file references exposing secrets and credentials.",
			KnownRansomwareCampaignUse: "Unknown",
		},
		{
			CVEID:                      "CVE-2023-22515",
			VendorProject:              "Atlassian",
			Product:                    "Confluence",
			VulnerabilityName:          "Atlassian Confluence Broken Access Control",
			DateAdded:                  "2023-10-05",
			ShortDescription:           "Privilege escalation lets unauthenticated attackers create admin accounts.",
			KnownRansomwareCampaignUse: "Known",
		},
		{
			CVEID:                      "CVE-2021-34527",
			VendorProject:              "Microsoft",
			Product:                    "Windows Print Spooler",
			VulnerabilityName:          "PrintNightmare Remote Code Execution",
			DateAdded:                  "2021-11-03",
			ShortDescription:           "Print Spooler allows privilege escalation and remote code execution.",
			KnownRansomwareCampaignUse: "Known",
		},
		{
			CVEID:                      "CVE-2024-40766",
			VendorProject:              "SonicWall",
			Product:                    "SonicOS",
			VulnerabilityName:          "SonicWall SonicOS Improper Access Control",
			DateAdded:                  "2024-09-09",
			ShortDescription:           "Actively exploited by ransomware groups to breach perimeter VPN appliances.",
			KnownRansomwareCampaignUse: "Known",
		},
	}
}

// NewKEVClient creates a CISA KEV client backed by an optional disk cache.
func NewKEVClient(dataDir, feedURL string, client *http.Client) *KEVClient {
	if strings.TrimSpace(feedURL) == "" {
		feedURL = defaultKEVURL
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	var cachePath string
	if strings.TrimSpace(dataDir) != "" {
		cachePath = filepath.Join(dataDir, "cisa_kev_cache.json")
	}
	k := &KEVClient{
		feedURL:    feedURL,
		cachePath:  cachePath,
		httpClient: client,
		byCVE:      make(map[string]KEVEntry),
	}
	if !k.loadCache() {
		k.setEntriesLocked(baselineKEVEntries(), 0)
	}
	return k
}

func (k *KEVClient) setEntriesLocked(entries []KEVEntry, refreshedAt int64) {
	k.entries = entries
	k.byCVE = make(map[string]KEVEntry, len(entries))
	for _, e := range entries {
		if id := strings.ToUpper(strings.TrimSpace(e.CVEID)); id != "" {
			k.byCVE[id] = e
		}
	}
	k.lastRefresh = refreshedAt
}

func (k *KEVClient) loadCache() bool {
	if k.cachePath == "" {
		return false
	}
	raw, err := os.ReadFile(k.cachePath)
	if err != nil {
		return false
	}
	var cached struct {
		RefreshedAt int64      `json:"refreshed_at"`
		Entries     []KEVEntry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &cached); err != nil || len(cached.Entries) == 0 {
		return false
	}
	k.mu.Lock()
	k.setEntriesLocked(cached.Entries, cached.RefreshedAt)
	k.mu.Unlock()
	return true
}

func (k *KEVClient) saveCache(entries []KEVEntry, refreshedAt int64) {
	if k.cachePath == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(k.cachePath), 0o755)
	payload := struct {
		RefreshedAt int64      `json:"refreshed_at"`
		Entries     []KEVEntry `json:"entries"`
	}{
		RefreshedAt: refreshedAt,
		Entries:     entries,
	}
	if raw, err := json.Marshal(payload); err == nil {
		_ = os.WriteFile(k.cachePath, raw, 0o644)
	}
}

// Refresh downloads the latest CISA KEV catalog and updates the local cache.
func (k *KEVClient) Refresh(ctx context.Context) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.feedURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := k.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("cisa kev fetch: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("cisa kev fetch: unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return 0, fmt.Errorf("cisa kev read: %w", err)
	}
	var parsed struct {
		Vulnerabilities []KEVEntry `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return 0, fmt.Errorf("cisa kev decode: %w", err)
	}
	if len(parsed.Vulnerabilities) == 0 {
		return 0, fmt.Errorf("cisa kev feed returned 0 entries")
	}

	now := time.Now().Unix()
	k.mu.Lock()
	k.setEntriesLocked(parsed.Vulnerabilities, now)
	k.mu.Unlock()
	k.saveCache(parsed.Vulnerabilities, now)
	return len(parsed.Vulnerabilities), nil
}

// Stats returns the current cached KEV entry count and last refresh timestamp.
func (k *KEVClient) Stats() (count int, lastRefresh int64) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return len(k.entries), k.lastRefresh
}

// ListEntries returns cached CISA KEV entries matching optional search and filter criteria.
func (k *KEVClient) ListEntries(query string, ransomwareOnly bool, limit, offset int) ([]KEVEntry, int) {
	k.mu.RLock()
	defer k.mu.RUnlock()

	q := strings.ToLower(strings.TrimSpace(query))
	filtered := make([]KEVEntry, 0, len(k.entries))
	for _, e := range k.entries {
		if ransomwareOnly && !strings.EqualFold(strings.TrimSpace(e.KnownRansomwareCampaignUse), "known") {
			continue
		}
		if q != "" {
			if !strings.Contains(strings.ToLower(e.CVEID), q) &&
				!strings.Contains(strings.ToLower(e.VendorProject), q) &&
				!strings.Contains(strings.ToLower(e.Product), q) &&
				!strings.Contains(strings.ToLower(e.VulnerabilityName), q) &&
				!strings.Contains(strings.ToLower(e.ShortDescription), q) {
				continue
			}
		}
		filtered = append(filtered, e)
	}

	total := len(filtered)
	if offset < 0 {
		offset = 0
	}
	if offset >= total {
		return []KEVEntry{}, total
	}
	if limit <= 0 {
		limit = 50
	}
	end := offset + limit
	if end > total {
		end = total
	}
	out := make([]KEVEntry, end-offset)
	copy(out, filtered[offset:end])
	return out, total
}

// Lookup returns a KEV entry by CVE ID if present.
func (k *KEVClient) Lookup(cveID string) (KEVEntry, bool) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	e, ok := k.byCVE[strings.ToUpper(strings.TrimSpace(cveID))]
	return e, ok
}

// AssessFleetExposure correlates cached host software inventories and OSV
// vulnerabilities against CISA KEV and active virtual patch rules.
func (k *KEVClient) AssessFleetExposure(inventories []fleet.CachedInventory, rules []common.VirtualPatchRule) ExposureReport {
	kevCount, kevLast := k.Stats()
	report := ExposureReport{
		KEVCount:       kevCount,
		KEVLastRefresh: kevLast,
		Items:          []ExposureItem{},
	}

	validRules := make([]common.VirtualPatchRule, 0, len(rules))
	for _, r := range rules {
		if common.ValidateVirtualPatchRule(r) == nil {
			validRules = append(validRules, r)
		}
	}

	seen := make(map[string]bool)

	for _, inv := range inventories {
		// 1. Check OSV-detected vulnerabilities against CISA KEV & virtual patch rules.
		for _, v := range inv.Vulnerabilities {
			for _, id := range v.VulnIDs {
				upperID := strings.ToUpper(strings.TrimSpace(id))
				key := inv.HostID + "|" + strings.ToLower(v.Package) + "|" + upperID
				if seen[key] {
					continue
				}
				seen[key] = true

				kevEntry, isKEV := k.Lookup(upperID)
				source := "osv"
				sev := "high"
				desc := fmt.Sprintf("Vulnerabilidad %s detectada en %s %s", upperID, v.Package, v.Version)
				ransomLinked := false
				if isKEV {
					source = "cisa_kev"
					sev = "critical"
					ransomLinked = strings.EqualFold(kevEntry.KnownRansomwareCampaignUse, "Known")
					desc = kevEntry.VulnerabilityName
					report.KEVMatches++
				}

				recRule := findMatchingRule(validRules, inv.HostID, upperID, v.Package)
				status := shieldStatusForRule(recRule, inv.HostID)
				item := ExposureItem{
					HostID:           inv.HostID,
					Hostname:         inv.Hostname,
					OS:               inv.OS,
					PackageName:      v.Package,
					PackageVersion:   v.Version,
					CVEID:            upperID,
					Source:           source,
					RansomwareLinked: ransomLinked,
					Severity:         sev,
					Status:           status,
					Description:      desc,
				}
				if recRule != nil {
					item.RecommendedRuleID = recRule.ID
					item.ShieldRuleName = recRule.Name
				}
				report.Items = append(report.Items, item)
			}
		}

		// 2. Check installed package names against virtual patch target products.
		for _, pkg := range inv.Packages {
			pkgLower := strings.ToLower(strings.TrimSpace(pkg.Name))
			if pkgLower == "" {
				continue
			}
			for i := range validRules {
				r := &validRules[i]
				if len(r.TargetProducts) == 0 {
					continue
				}
				matched := false
				for _, prod := range r.TargetProducts {
					pl := strings.ToLower(strings.TrimSpace(prod))
					if pl != "" && strings.Contains(pkgLower, pl) {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
				cveKey := strings.ToUpper(strings.TrimSpace(r.CVEID))
				if cveKey == "" {
					cveKey = r.ID
				}
				key := inv.HostID + "|" + pkgLower + "|" + cveKey
				if seen[key] {
					continue
				}
				seen[key] = true

				kevEntry, isKEV := k.Lookup(cveKey)
				ransomLinked := false
				if isKEV {
					ransomLinked = strings.EqualFold(kevEntry.KnownRansomwareCampaignUse, "Known")
					report.KEVMatches++
				}

				// Unversioned product-name matches are inventory hints only;
				// do not inflate high/critical exposed counts on patched packages.
				status := shieldStatusForRule(r, inv.HostID)
				report.Items = append(report.Items, ExposureItem{
					HostID:            inv.HostID,
					Hostname:          inv.Hostname,
					OS:                inv.OS,
					PackageName:       pkg.Name,
					PackageVersion:    pkg.Version,
					CVEID:             r.CVEID,
					Source:            "inventory_match",
					RansomwareLinked:  ransomLinked,
					Severity:          "low",
					Status:            status,
					RecommendedRuleID: r.ID,
					ShieldRuleName:    r.Name,
					Description:       fmt.Sprintf("Coincidencia de producto sin versión confirmada (%s %s) para %s; validar CVE/OSV", pkg.Name, pkg.Version, r.Name),
				})
			}
		}
	}

	report.TotalFindings = len(report.Items)
	for _, it := range report.Items {
		switch it.Status {
		case "shielded":
			report.TotalShielded++
		case "detect_only":
			report.TotalDetectOnly++
		default:
			report.TotalExposed++
		}
	}
	if report.TotalFindings > 0 {
		report.CoveragePercent = float64(report.TotalShielded) * 100.0 / float64(report.TotalFindings)
	}
	return report
}

func ruleAppliesToHost(r *common.VirtualPatchRule, hostID string) bool {
	if r == nil {
		return false
	}
	if len(r.TargetHosts) == 0 {
		return true
	}
	for _, h := range r.TargetHosts {
		if strings.EqualFold(strings.TrimSpace(h), strings.TrimSpace(hostID)) || strings.TrimSpace(h) == "*" {
			return true
		}
	}
	return false
}

func shieldStatusForRule(r *common.VirtualPatchRule, hostID string) string {
	if r == nil || !r.Enabled || !ruleAppliesToHost(r, hostID) {
		return "exposed"
	}
	if strings.EqualFold(r.Mode, "enforce") {
		return "shielded"
	}
	return "detect_only"
}

func findMatchingRule(rules []common.VirtualPatchRule, hostID, cveID, pkgName string) *common.VirtualPatchRule {
	pkgLower := strings.ToLower(strings.TrimSpace(pkgName))
	var fallback *common.VirtualPatchRule
	// 1. Exact CVE match (prefer enabled host-matching rules).
	for i := range rules {
		r := &rules[i]
		if cveID != "" && strings.EqualFold(strings.TrimSpace(r.CVEID), cveID) {
			if ruleAppliesToHost(r, hostID) && r.Enabled {
				return r
			}
			if fallback == nil {
				fallback = r
			}
		}
	}
	// 2. Exact product name match (prefer enabled host-matching rules over generic fallbacks).
	for i := range rules {
		r := &rules[i]
		for _, prod := range r.TargetProducts {
			pl := strings.ToLower(strings.TrimSpace(prod))
			if pl != "" && pl == pkgLower && ruleAppliesToHost(r, hostID) && r.Enabled {
				return r
			}
		}
	}
	if fallback != nil {
		return fallback
	}
	// 3. Substring product match.
	for i := range rules {
		r := &rules[i]
		for _, prod := range r.TargetProducts {
			pl := strings.ToLower(strings.TrimSpace(prod))
			if pl != "" && strings.Contains(pkgLower, pl) {
				if ruleAppliesToHost(r, hostID) && r.Enabled {
					return r
				}
				if fallback == nil {
					fallback = r
				}
			}
		}
	}
	return fallback
}
