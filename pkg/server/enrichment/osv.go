package enrichment

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const defaultOSVBaseURL = "https://api.osv.dev"

// VulnDetail holds enriched metadata for a single vulnerability fetched from
// OSV.dev's /v1/vulns/{id} endpoint, used to distinguish DoS/local bugs from
// remote code execution or injection vulnerabilities.
type VulnDetail struct {
	ID           string   `json:"id"`
	Aliases      []string `json:"aliases,omitempty"`
	Summary      string   `json:"summary,omitempty"`
	Details      string   `json:"details,omitempty"`
	Severity     string   `json:"severity,omitempty"`     // "critical" | "high" | "medium" | "low" | "unknown"
	AttackClass  string   `json:"attack_class,omitempty"` // "rce" | "auth_bypass" | "path_traversal" | "injection" | "privesc" | "dos" | "memory_corruption" | "info_disclosure" | "other"
	RemoteVector bool     `json:"remote_vector,omitempty"`
}

// PackageQuery identifies a software package for OSV.dev vulnerability lookup.
type PackageQuery struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"`
}

// PackageVulnerability describes CVEs/advisories returned by OSV.dev for one package.
type PackageVulnerability struct {
	Package   string       `json:"package"`
	Version   string       `json:"version"`
	Ecosystem string       `json:"ecosystem"`
	VulnIDs   []string     `json:"vuln_ids"`
	Details   []VulnDetail `json:"details,omitempty"`
}

// OSVClient queries OSV.dev's batch vulnerability API.
type OSVClient struct {
	baseURL     string
	httpClient  *http.Client
	mu          sync.RWMutex
	detailCache map[string]VulnDetail
}

// NewOSVClient creates an OSV.dev client. Empty baseURL defaults to https://api.osv.dev.
func NewOSVClient(baseURL string, client *http.Client) *OSVClient {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = defaultOSVBaseURL
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &OSVClient{
		baseURL:     strings.TrimRight(baseURL, "/"),
		httpClient:  client,
		detailCache: make(map[string]VulnDetail),
	}
}

// QueryBatch checks up to 100 packages per request against /v1/querybatch.
func (c *OSVClient) QueryBatch(ctx context.Context, pkgs []PackageQuery) ([]PackageVulnerability, error) {
	var valid []PackageQuery
	for _, p := range pkgs {
		eco := normalizeOSVEcosystem(p.Ecosystem)
		if p.Name == "" || p.Version == "" || eco == "" {
			continue
		}
		valid = append(valid, PackageQuery{
			Name:      p.Name,
			Version:   p.Version,
			Ecosystem: eco,
		})
	}
	if len(valid) == 0 {
		return nil, nil
	}

	const chunkSize = 100
	var out []PackageVulnerability
	for i := 0; i < len(valid); i += chunkSize {
		end := min(i+chunkSize, len(valid))
		chunk := valid[i:end]
		vulns, err := c.queryChunk(ctx, chunk)
		if err != nil {
			return out, err
		}
		out = append(out, vulns...)
	}
	c.enrichVulnDetails(ctx, out)
	return out, nil
}

// enrichVulnDetails fetches /v1/vulns/{id} metadata for unique IDs returned by
// QueryBatch (capped at 50 per batch, bounded concurrency, 5s sub-timeout).
func (c *OSVClient) enrichVulnDetails(ctx context.Context, vulns []PackageVulnerability) {
	if len(vulns) == 0 {
		return
	}
	const maxUniqueIDs = 50
	const maxConcurrency = 5

	seen := make(map[string]bool)
	var toFetch []string
	for _, v := range vulns {
		for _, id := range v.VulnIDs {
			key := strings.TrimSpace(id)
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			if len(toFetch) < maxUniqueIDs {
				toFetch = append(toFetch, key)
			}
		}
	}
	if len(toFetch) == 0 {
		return
	}

	subCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	fetched := make(map[string]VulnDetail, len(toFetch))
	var resMu sync.Mutex
	sem := make(chan struct{}, maxConcurrency)
	var wg sync.WaitGroup

	for _, id := range toFetch {
		wg.Add(1)
		go func(vulnID string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-subCtx.Done():
				return
			}
			defer func() { <-sem }()

			detail, ok := c.FetchVulnDetail(subCtx, vulnID)
			if !ok {
				return
			}
			resMu.Lock()
			fetched[vulnID] = detail
			resMu.Unlock()
		}(id)
	}
	wg.Wait()

	if len(fetched) == 0 {
		return
	}
	for i := range vulns {
		var details []VulnDetail
		for _, id := range vulns[i].VulnIDs {
			if d, ok := fetched[strings.TrimSpace(id)]; ok {
				details = append(details, d)
			}
		}
		if len(details) > 0 {
			vulns[i].Details = details
		}
	}
}

// FetchVulnDetail retrieves and classifies metadata for a single vulnerability ID.
// Returns (detail, false) on non-200 or transport/decode errors so callers can
// gracefully fall back when only batch IDs are available.
func (c *OSVClient) FetchVulnDetail(ctx context.Context, id string) (VulnDetail, bool) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return VulnDetail{}, false
	}

	c.mu.RLock()
	if c.detailCache != nil {
		if cached, ok := c.detailCache[trimmed]; ok {
			c.mu.RUnlock()
			return cached, true
		}
	}
	c.mu.RUnlock()

	endpoint := c.baseURL + "/v1/vulns/" + url.PathEscape(trimmed)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return VulnDetail{}, false
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return VulnDetail{}, false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return VulnDetail{}, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return VulnDetail{}, false
	}

	var parsed struct {
		ID       string   `json:"id"`
		Aliases  []string `json:"aliases"`
		Summary  string   `json:"summary"`
		Details  string   `json:"details"`
		Severity []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return VulnDetail{}, false
	}

	cvssVector := ""
	for _, s := range parsed.Severity {
		if strings.TrimSpace(s.Score) != "" {
			cvssVector = strings.TrimSpace(s.Score)
			break
		}
	}
	attackClass, remoteVector, severity := ClassifyVuln(parsed.Summary, parsed.Details, cvssVector)
	if severity == "unknown" && parsed.DatabaseSpecific.Severity != "" {
		switch strings.ToLower(strings.TrimSpace(parsed.DatabaseSpecific.Severity)) {
		case "critical", "high", "medium", "low":
			severity = strings.ToLower(strings.TrimSpace(parsed.DatabaseSpecific.Severity))
		case "moderate":
			severity = "medium"
		}
	}

	detailID := strings.TrimSpace(parsed.ID)
	if detailID == "" {
		detailID = trimmed
	}
	detail := VulnDetail{
		ID:           detailID,
		Aliases:      parsed.Aliases,
		Summary:      parsed.Summary,
		Details:      parsed.Details,
		Severity:     severity,
		AttackClass:  attackClass,
		RemoteVector: remoteVector,
	}

	c.mu.Lock()
	if c.detailCache == nil {
		c.detailCache = make(map[string]VulnDetail)
	}
	c.detailCache[trimmed] = detail
	c.mu.Unlock()
	return detail, true
}

// ClassifyVuln categorizes a vulnerability from its summary, details, and optional CVSS vector.
func ClassifyVuln(summary, details, cvssVector string) (attackClass string, remoteVector bool, severity string) {
	severity = "unknown"
	cvssSetRemote := false
	upperCVSS := strings.ToUpper(strings.TrimSpace(cvssVector))
	if upperCVSS != "" {
		if strings.Contains(upperCVSS, "/AV:N") {
			remoteVector = true
			cvssSetRemote = true
		} else if strings.Contains(upperCVSS, "/AV:L") || strings.Contains(upperCVSS, "/AV:P") {
			remoteVector = false
			cvssSetRemote = true
		}
		if strings.Contains(upperCVSS, "CVSS:") {
			switch {
			case strings.Contains(upperCVSS, "/C:H/I:H/A:H"):
				severity = "critical"
			case strings.Contains(upperCVSS, "/C:H") || strings.Contains(upperCVSS, "/I:H"):
				severity = "high"
			case strings.Contains(upperCVSS, "/A:H"):
				severity = "medium"
			default:
				severity = "low"
			}
		}
	}

	text := strings.ToLower(summary + " " + details)
	switch {
	case containsAny(text, "remote code execution", "arbitrary code execution", "command injection", "os command", "execute arbitrary code", "execute arbitrary commands"):
		attackClass = "rce"
	case containsAny(text, "authentication bypass", "broken access control", "improper access control", "unauthorized access"):
		attackClass = "auth_bypass"
	case containsAny(text, "path traversal", "directory traversal", "arbitrary file read", "arbitrary file write"):
		attackClass = "path_traversal"
	case containsAny(text, "sql injection", "jndi", "xxe", "ssrf", "deserialization", "argument injection"):
		attackClass = "injection"
	case containsAny(text, "privilege escalation", "local privilege"):
		attackClass = "privesc"
	case containsAny(text, "denial of service", "denial-of-service", "unbounded recursion", "infinite loop", "cpu consumption", "resource exhaustion", "stack exhaustion", "out-of-bounds read", "null pointer dereference", "crash"):
		attackClass = "dos"
	case containsAny(text, "information disclosure", "memory leak", "exposure of sensitive"):
		attackClass = "info_disclosure"
	case containsAny(text, "buffer overflow", "heap overflow", "out-of-bounds write", "use-after-free", "use after free"):
		attackClass = "memory_corruption"
	default:
		attackClass = "other"
	}

	if !cvssSetRemote {
		if strings.Contains(text, "remote") && !containsAny(text, "local user", "local attacker") {
			remoteVector = true
		}
	}
	return attackClass, remoteVector, severity
}

func containsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func (c *OSVClient) queryChunk(ctx context.Context, chunk []PackageQuery) ([]PackageVulnerability, error) {
	type osvPackage struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	}
	type osvQuery struct {
		Package osvPackage `json:"package"`
		Version string     `json:"version"`
	}
	reqBody := struct {
		Queries []osvQuery `json:"queries"`
	}{
		Queries: make([]osvQuery, len(chunk)),
	}
	for i, p := range chunk {
		reqBody.Queries[i] = osvQuery{
			Package: osvPackage{Name: p.Name, Ecosystem: p.Ecosystem},
			Version: p.Version,
		}
	}

	raw, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/querybatch", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("osv querybatch: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv querybatch: unexpected status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("osv querybatch read: %w", err)
	}

	var parsed struct {
		Results []struct {
			Vulns []struct {
				ID string `json:"id"`
			} `json:"vulns"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("osv querybatch decode: %w", err)
	}

	var out []PackageVulnerability
	for i, res := range parsed.Results {
		if i >= len(chunk) || len(res.Vulns) == 0 {
			continue
		}
		ids := make([]string, 0, len(res.Vulns))
		for _, v := range res.Vulns {
			if v.ID != "" {
				ids = append(ids, v.ID)
			}
		}
		if len(ids) > 0 {
			out = append(out, PackageVulnerability{
				Package:   chunk[i].Name,
				Version:   chunk[i].Version,
				Ecosystem: chunk[i].Ecosystem,
				VulnIDs:   ids,
			})
		}
	}
	return out, nil
}

func normalizeOSVEcosystem(eco string) string {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "debian":
		return "Debian"
	case "ubuntu":
		return "Ubuntu"
	case "alpine":
		return "Alpine"
	case "pypi":
		return "PyPI"
	case "npm":
		return "npm"
	case "go":
		return "Go"
	default:
		return ""
	}
}
