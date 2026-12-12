package enrichment

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/common"
)

const (
	DefaultGoogleSafeBrowsingURL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
	DefaultVirusTotalBaseURL     = "https://www.virustotal.com/api/v3"
	DefaultURLScanBaseURL        = "https://urlscan.io/api/v1"

	defaultURLCacheTTL     = time.Hour
	onlineURLTimeout       = 8 * time.Second
	maxOnlineResponseBytes = 2 << 20
	maxURLMemoryCache      = 10_000
)

// URLOnlineConfig configures optional online URL reputation APIs.
// All external queries are strictly gated by common.IsSafeForExternalURLQuery.
type URLOnlineConfig struct {
	GoogleSafeBrowsingAPIKey string
	GoogleSafeBrowsingURL    string
	VirusTotalAPIKey         string
	VirusTotalURLEnabled     bool
	VirusTotalBaseURL        string
	URLScanEnabled           bool
	URLScanAPIKey            string
	URLScanBaseURL           string
	CacheTTL                 time.Duration
	VTRateLimit              time.Duration
}

// URLOnlineConfigFromEnv loads online URL reputation settings from environment variables.
func URLOnlineConfigFromEnv() URLOnlineConfig {
	gsbKey := strings.TrimSpace(os.Getenv("GOOGLE_SAFE_BROWSING_API_KEY"))
	vtKey := strings.TrimSpace(os.Getenv("VIRUSTOTAL_API_KEY"))
	vtEnabled := strings.EqualFold(strings.TrimSpace(os.Getenv("VIRUSTOTAL_URL_ENABLED")), "true")
	usKey := strings.TrimSpace(os.Getenv("URLSCAN_API_KEY"))
	usEnabled := strings.EqualFold(strings.TrimSpace(os.Getenv("URLSCAN_ENABLED")), "true") || usKey != ""

	ttl := defaultURLCacheTTL
	if raw := strings.TrimSpace(os.Getenv("URL_VERDICT_CACHE_TTL")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			ttl = d
		}
	}

	return URLOnlineConfig{
		GoogleSafeBrowsingAPIKey: gsbKey,
		GoogleSafeBrowsingURL:    DefaultGoogleSafeBrowsingURL,
		VirusTotalAPIKey:         vtKey,
		VirusTotalURLEnabled:     vtEnabled && vtKey != "",
		VirusTotalBaseURL:        DefaultVirusTotalBaseURL,
		URLScanEnabled:           usEnabled,
		URLScanAPIKey:            usKey,
		URLScanBaseURL:           DefaultURLScanBaseURL,
		CacheTTL:                 ttl,
		VTRateLimit:              15 * time.Second,
	}
}

// HasAnyOnlineSource reports whether at least one online URL reputation API is configured.
func (c URLOnlineConfig) HasAnyOnlineSource() bool {
	return c.GoogleSafeBrowsingAPIKey != "" || (c.VirusTotalURLEnabled && c.VirusTotalAPIKey != "") || c.URLScanEnabled
}

// OnlineURLResult holds a finding from an online URL reputation provider.
type OnlineURLResult struct {
	Source     string `json:"source"`
	Malicious  bool   `json:"malicious"`
	Category   string `json:"category,omitempty"`
	ThreatType string `json:"threat_type,omitempty"`
	Detections int    `json:"detections,omitempty"`
	Total      int    `json:"total,omitempty"`
	Detail     string `json:"detail,omitempty"`
	Screenshot string `json:"screenshot,omitempty"`
	ASNName    string `json:"asn_name,omitempty"`
	Country    string `json:"country,omitempty"`
	ServerIP   string `json:"server_ip,omitempty"`
	Error      string `json:"error,omitempty"`
}

// URLScoreFactor explains one weighted contribution to the 0-100 risk score.
type URLScoreFactor struct {
	Factor string `json:"factor"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

// URLRiskRequest describes a URL/domain evaluation request with optional process context.
type URLRiskRequest struct {
	URL           string `json:"url"`
	Domain        string `json:"domain,omitempty"`
	ProcessName   string `json:"process_name,omitempty"`
	ProcessPath   string `json:"process_path,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	CommandLine   string `json:"command_line,omitempty"`
	HostID        string `json:"host_id,omitempty"`
	PID           int    `json:"pid,omitempty"`
	IncludeOnline bool   `json:"include_online,omitempty"`
}

// URLRiskReport is the explainable 0-100 risk verdict produced by URLReputationEngine.
type URLRiskReport struct {
	URL                  string                       `json:"url"`
	Domain               string                       `json:"domain"`
	URLHash              string                       `json:"url_hash"`
	Score                int                          `json:"score"`
	RiskLevel            string                       `json:"risk_level"` // "low", "suspicious", "high", "critical"
	Verdict              string                       `json:"verdict"`    // "allow", "suspicious", "block"
	Confidence           float64                      `json:"confidence"`
	Sources              []string                     `json:"sources"`
	MatchedFeeds         []URLIndicator               `json:"matched_feeds,omitempty"`
	OnlineResults        []OnlineURLResult            `json:"online_results,omitempty"`
	Typosquatting        *common.TyposquattingFinding `json:"typosquatting,omitempty"`
	ProcessContext       string                       `json:"process_context,omitempty"`
	PrivacySkippedOnline bool                         `json:"privacy_skipped_online,omitempty"`
	PrivacyReason        string                       `json:"privacy_reason,omitempty"`
	ScoreBreakdown       []URLScoreFactor             `json:"score_breakdown"`
	Reasons              []string                     `json:"reasons"`
	CheckedAt            time.Time                    `json:"checked_at"`
	Cached               bool                         `json:"cached,omitempty"`
}

// ErrCachedURLNotFound indicates no cached verdict exists in a persistent URLVerdictStore.
var ErrCachedURLNotFound = errors.New("url verdict not found")

// URLVerdictStore abstracts persistent caching (e.g., PostgreSQL url_verdicts table).
type URLVerdictStore interface {
	Get(ctx context.Context, urlHash string) (*URLRiskReport, error)
	Put(ctx context.Context, report URLRiskReport, expiresAt time.Time) error
}

type cachedURLReport struct {
	report    URLRiskReport
	expiresAt time.Time
}

// URLReputationEngine correlates local public feeds, online reputation APIs,
// lexical/typosquatting heuristics, and endpoint process context into a 0-100 risk report.
type URLReputationEngine struct {
	feeds          *URLFeedManager
	online         URLOnlineConfig
	client         *http.Client
	store          URLVerdictStore
	allowlistCheck func(req URLRiskRequest, domain, rawURL string) bool

	cacheMu sync.RWMutex
	cache   map[string]cachedURLReport

	vtMu     sync.Mutex
	vtLastAt time.Time
}

// NewURLReputationEngine creates a URLReputationEngine.
func NewURLReputationEngine(feeds *URLFeedManager, online URLOnlineConfig, client *http.Client) *URLReputationEngine {
	if client == nil {
		client = &http.Client{Timeout: onlineURLTimeout}
	}
	if online.GoogleSafeBrowsingURL == "" {
		online.GoogleSafeBrowsingURL = DefaultGoogleSafeBrowsingURL
	}
	if online.VirusTotalBaseURL == "" {
		online.VirusTotalBaseURL = DefaultVirusTotalBaseURL
	}
	if online.URLScanBaseURL == "" {
		online.URLScanBaseURL = DefaultURLScanBaseURL
	}
	if online.CacheTTL <= 0 {
		online.CacheTTL = defaultURLCacheTTL
	}
	return &URLReputationEngine{
		feeds:  feeds,
		online: online,
		client: client,
		cache:  make(map[string]cachedURLReport),
	}
}

// SetStore attaches a persistent URLVerdictStore (e.g., PostgreSQL).
func (e *URLReputationEngine) SetStore(store URLVerdictStore) {
	if e == nil {
		return
	}
	e.cacheMu.Lock()
	e.store = store
	e.cacheMu.Unlock()
}

// SetAllowlistCheck registers a callback that reports whether a domain or URL
// is explicitly allowlisted and must bypass reputation blocking. The callback
// receives the full request so entries scoped to a process, bucket prefix,
// host or access key only match when their conditions hold.
func (e *URLReputationEngine) SetAllowlistCheck(fn func(req URLRiskRequest, domain, rawURL string) bool) {
	if e == nil {
		return
	}
	e.cacheMu.Lock()
	e.allowlistCheck = fn
	e.cacheMu.Unlock()
}

// OnlineConfig returns the active online API configuration.
func (e *URLReputationEngine) OnlineConfig() URLOnlineConfig {
	if e == nil {
		return URLOnlineConfig{}
	}
	return e.online
}

// Evaluate computes a 0-100 URL risk report with explainable factors, confidence, and optional online enrichment.
func (e *URLReputationEngine) Evaluate(ctx context.Context, req URLRiskRequest) URLRiskReport {
	rawTarget := strings.TrimSpace(req.URL)
	if rawTarget == "" {
		rawTarget = strings.TrimSpace(req.Domain)
	}

	normURL, domain, isURL := common.NormalizeURL(rawTarget)
	if !isURL {
		domain = common.NormalizeDomain(rawTarget)
	}
	urlHash := common.URLHash(firstStr(normURL, domain))

	if e != nil {
		e.cacheMu.RLock()
		allowFn := e.allowlistCheck
		e.cacheMu.RUnlock()
		if allowFn != nil && allowFn(req, domain, normURL) {
			return URLRiskReport{
				URL:        normURL,
				Domain:     domain,
				URLHash:    urlHash,
				Score:      0,
				RiskLevel:  "low",
				Verdict:    "allow",
				Confidence: 1.0,
				Sources:    []string{"allowlist"},
				Reasons:    []string{"Permitido explícitamente por lista blanca de Sentinel"},
				CheckedAt:  time.Now().UTC(),
			}
		}
	}

	// Check cache for non-process-specific evaluations (or reuse base online/feed verdict)
	if req.ProcessName == "" && urlHash != "" {
		if rep, ok := e.lookupCache(ctx, urlHash, req.IncludeOnline); ok {
			rep.Cached = true
			return rep
		}
	}

	report := URLRiskReport{
		URL:       normURL,
		Domain:    domain,
		URLHash:   urlHash,
		CheckedAt: time.Now().UTC(),
	}

	// 1. Local multi-source threat intelligence feeds
	var feedMatches []URLIndicator
	if e != nil && e.feeds != nil {
		if isURL {
			feedMatches = e.feeds.MatchURLAll(normURL)
		} else if domain != "" {
			feedMatches = e.feeds.MatchDomainAll(domain)
		}
	}
	report.MatchedFeeds = feedMatches

	// 2. Opt-in online APIs (strictly guarded for privacy)
	if req.IncludeOnline && e != nil && e.online.HasAnyOnlineSource() {
		queryTarget := normURL
		if queryTarget == "" && domain != "" {
			queryTarget = "https://" + domain
		}
		safe, sanitized, privReason := common.IsSafeForExternalURLQuery(queryTarget)
		if !safe {
			report.PrivacySkippedOnline = true
			report.PrivacyReason = privReason
		} else {
			report.OnlineResults = e.queryOnlineProviders(ctx, sanitized, domain)
		}
	}

	// 3. Lexical & Typosquatting heuristics
	var hScore int
	var hReasons []string
	if isURL {
		hScore, hReasons = common.EvaluateURLHeuristics(normURL)
	}
	if domain != "" {
		report.Typosquatting = common.DetectTyposquatting(domain)
	}

	// 4. Score aggregation following the AlcazabaEDR 0-100 model
	e.scoreReport(&report, hScore, hReasons, req.ProcessName)

	// 5. Persist to cache when evaluated without ephemeral process context
	if req.ProcessName == "" && urlHash != "" {
		e.storeCache(ctx, urlHash, report)
	}
	return report
}

func (e *URLReputationEngine) scoreReport(report *URLRiskReport, hScore int, hReasons []string, procName string) {
	sourceSet := make(map[string]bool)
	addSource := func(s string) {
		if s != "" && !sourceSet[s] {
			sourceSet[s] = true
			report.Sources = append(report.Sources, s)
		}
	}

	var hasVerifiedPhishing bool
	var hasConfirmedMalware bool
	var hasCustomBlock bool
	var hasNegDomainRep bool
	intelSources := 0

	for _, ind := range report.MatchedFeeds {
		addSource(ind.Source)
		intelSources++
		switch strings.ToLower(ind.Source) {
		case "custom_blocklist":
			hasCustomBlock = true
			hasNegDomainRep = true
		case "urlhaus":
			hasConfirmedMalware = true
		case "threatfox":
			if strings.Contains(strings.ToLower(ind.Category), "url") {
				hasConfirmedMalware = true
			} else {
				hasNegDomainRep = true
			}
		case "phishtank", "openphish", "phishstats", "phishunt", "phishing_database":
			hasVerifiedPhishing = true
		case "security_test_url":
			if strings.Contains(strings.ToLower(ind.Category), "phish") {
				hasVerifiedPhishing = true
			} else {
				hasConfirmedMalware = true
			}
		default:
			if strings.Contains(strings.ToLower(ind.Category), "phish") {
				hasVerifiedPhishing = true
			} else if strings.Contains(strings.ToLower(ind.Category), "malware") {
				hasConfirmedMalware = true
			} else {
				hasNegDomainRep = true
			}
		}
	}

	for _, ol := range report.OnlineResults {
		if !ol.Malicious {
			continue
		}
		addSource(ol.Source)
		intelSources++
		switch ol.Source {
		case "google_safebrowsing":
			if strings.Contains(strings.ToUpper(ol.ThreatType), "MALWARE") {
				hasConfirmedMalware = true
			} else {
				hasVerifiedPhishing = true
			}
		case "virustotal":
			if ol.Detections >= 3 {
				hasConfirmedMalware = true
			} else {
				hasNegDomainRep = true
			}
		case "urlscan":
			hasNegDomainRep = true
		}
	}

	score := 0
	addFactor := func(factor string, pts int, detail string) {
		if pts <= 0 {
			return
		}
		score += pts
		report.ScoreBreakdown = append(report.ScoreBreakdown, URLScoreFactor{
			Factor: factor,
			Points: pts,
			Detail: detail,
		})
		report.Reasons = append(report.Reasons, detail)
	}

	if hasVerifiedPhishing {
		addFactor("verified_phishing", 40, "Coincidencia con feed verificado de phishing")
	}
	if hasConfirmedMalware {
		addFactor("malware_distribution", 35, "Coincidencia con distribución confirmada de malware")
	}
	if hasNegDomainRep {
		addFactor("domain_reputation", 15, "Reputación negativa del dominio / lista de bloqueo")
	}

	// Suspicious URL characteristics (base 10 points + escalation for severe lexical patterns)
	if hScore > 0 {
		pts := 10
		if hScore >= 70 {
			pts = 40
		} else if hScore >= 40 {
			pts = 25
		}
		addSource("url_heuristic")
		detail := "Características sospechosas en la URL"
		if len(hReasons) > 0 {
			detail = strings.Join(hReasons, "; ")
		}
		addFactor("url_characteristics", pts, detail)
	}

	if report.Typosquatting != nil {
		addSource("typosquatting")
		addFactor("typosquatting", 25, report.Typosquatting.Reason)
	}

	if intelSources >= 2 {
		addFactor("multi_source_corroboration", 10, fmt.Sprintf("Corroborado por %d fuentes independientes de Threat Intelligence", intelSources))
	}

	// Process-to-URL context correlation
	if procName != "" {
		highRiskProc, isBrowser := common.ClassifyURLProcess(procName)
		switch {
		case highRiskProc:
			report.ProcessContext = "high_risk_process"
			if score >= 20 {
				addFactor("high_risk_process_context", 20, fmt.Sprintf("URL sospechosa accedida desde proceso de alto riesgo (%s)", procName))
			}
		case isBrowser:
			report.ProcessContext = "browser"
		default:
			report.ProcessContext = "other_process"
		}
	}

	// Special minimum-floor rules (HTTPS never subtracts points)
	if hasVerifiedPhishing && score < 80 {
		diff := 80 - score
		addFactor("confirmed_phishing_floor", diff, "Regla especial: phishing confirmado (mínimo 80)")
	}
	if hasConfirmedMalware && score < 90 {
		diff := 90 - score
		addFactor("confirmed_malware_floor", diff, "Regla especial: distribución de malware confirmada (mínimo 90)")
	}
	if hasCustomBlock && score < 85 {
		diff := 85 - score
		addFactor("custom_blocklist_floor", diff, "Bloqueado explícitamente en lista negra corporativa (mínimo 85)")
	}

	if score > 100 {
		score = 100
	}
	report.Score = score

	switch {
	case score >= 80:
		report.RiskLevel = "critical"
		report.Verdict = "block"
	case score >= 50:
		report.RiskLevel = "high"
		report.Verdict = "block"
	case score >= 20:
		report.RiskLevel = "suspicious"
		report.Verdict = "suspicious"
	default:
		report.RiskLevel = "low"
		report.Verdict = "allow"
	}

	// Confidence calculation
	conf := 0.25
	switch {
	case intelSources >= 3:
		conf = 1.0
	case intelSources == 2:
		conf = 0.95
	case intelSources == 1:
		conf = 0.85
	case report.Typosquatting != nil && hScore >= 40:
		conf = 0.80
	case hScore >= 70:
		conf = 0.75
	case report.Typosquatting != nil || hScore >= 25:
		conf = 0.60
	}
	report.Confidence = math.Round(conf*100) / 100
}

func (e *URLReputationEngine) queryOnlineProviders(ctx context.Context, targetURL, domain string) []OnlineURLResult {
	var results []OnlineURLResult
	if e.online.GoogleSafeBrowsingAPIKey != "" {
		results = append(results, e.queryGoogleSafeBrowsing(ctx, targetURL))
	}
	if e.online.VirusTotalURLEnabled && e.online.VirusTotalAPIKey != "" {
		results = append(results, e.queryVirusTotalURL(ctx, targetURL))
	}
	if e.online.URLScanEnabled && domain != "" {
		results = append(results, e.queryURLScanPassive(ctx, domain))
	}
	return results
}

func (e *URLReputationEngine) queryGoogleSafeBrowsing(ctx context.Context, targetURL string) OnlineURLResult {
	res := OnlineURLResult{Source: "google_safebrowsing"}
	endpoint := fmt.Sprintf("%s?key=%s", strings.TrimRight(e.online.GoogleSafeBrowsingURL, "?"), url.QueryEscape(e.online.GoogleSafeBrowsingAPIKey))
	bodyMap := map[string]interface{}{
		"client": map[string]string{
			"clientId":      "sentinel-edr",
			"clientVersion": "1.0",
		},
		"threatInfo": map[string]interface{}{
			"threatTypes":      []string{"MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"},
			"platformTypes":    []string{"ANY_PLATFORM"},
			"threatEntryTypes": []string{"URL"},
			"threatEntries":    []map[string]string{{"url": targetURL}},
		},
	}
	rawReq, _ := json.Marshal(bodyMap)

	reqCtx, cancel := context.WithTimeout(ctx, onlineURLTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(rawReq))
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxOnlineResponseBytes))
	if resp.StatusCode != http.StatusOK {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}
	var parsed struct {
		Matches []struct {
			ThreatType string `json:"threatType"`
		} `json:"matches"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		res.Error = err.Error()
		return res
	}
	if len(parsed.Matches) > 0 {
		res.Malicious = true
		res.ThreatType = parsed.Matches[0].ThreatType
		res.Category = strings.ToLower(parsed.Matches[0].ThreatType)
		res.Detail = "Google Safe Browsing: " + parsed.Matches[0].ThreatType
	} else {
		res.Detail = "Google Safe Browsing: sin coincidencias"
	}
	return res
}

func (e *URLReputationEngine) queryVirusTotalURL(ctx context.Context, targetURL string) OnlineURLResult {
	res := OnlineURLResult{Source: "virustotal"}

	if e.online.VTRateLimit > 0 {
		e.vtMu.Lock()
		wait := time.Until(e.vtLastAt.Add(e.online.VTRateLimit))
		if wait > 0 {
			e.vtMu.Unlock()
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				res.Error = ctx.Err().Error()
				return res
			}
			e.vtMu.Lock()
		}
		e.vtLastAt = time.Now()
		e.vtMu.Unlock()
	}

	urlID := base64.RawURLEncoding.EncodeToString([]byte(targetURL))
	endpoint := strings.TrimRight(e.online.VirusTotalBaseURL, "/") + "/urls/" + urlID

	reqCtx, cancel := context.WithTimeout(ctx, onlineURLTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("x-apikey", e.online.VirusTotalAPIKey)
	resp, err := e.client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxOnlineResponseBytes))
	if resp.StatusCode == http.StatusNotFound {
		res.Detail = "VirusTotal: URL no indexada"
		return res
	}
	if resp.StatusCode != http.StatusOK {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}

	var parsed struct {
		Data struct {
			Attributes struct {
				LastAnalysisStats struct {
					Malicious  int `json:"malicious"`
					Suspicious int `json:"suspicious"`
					Harmless   int `json:"harmless"`
					Undetected int `json:"undetected"`
				} `json:"last_analysis_stats"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		res.Error = err.Error()
		return res
	}
	st := parsed.Data.Attributes.LastAnalysisStats
	total := st.Malicious + st.Suspicious + st.Harmless + st.Undetected
	res.Detections = st.Malicious
	res.Total = total
	res.Malicious = st.Malicious >= 1
	res.Category = "url_reputation"
	res.Detail = fmt.Sprintf("VirusTotal: %d/%d motores detectaron amenaza", st.Malicious, total)
	return res
}

func (e *URLReputationEngine) queryURLScanPassive(ctx context.Context, domain string) OnlineURLResult {
	res := OnlineURLResult{Source: "urlscan"}
	endpoint := fmt.Sprintf("%s/search/?q=domain:%s&size=1", strings.TrimRight(e.online.URLScanBaseURL, "/"), url.QueryEscape(domain))

	reqCtx, cancel := context.WithTimeout(ctx, onlineURLTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if e.online.URLScanAPIKey != "" {
		req.Header.Set("API-Key", e.online.URLScanAPIKey)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxOnlineResponseBytes))
	if resp.StatusCode != http.StatusOK {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}

	var parsed struct {
		Results []struct {
			Verdicts struct {
				Overall struct {
					Malicious bool `json:"malicious"`
					Score     int  `json:"score"`
				} `json:"overall"`
			} `json:"verdicts"`
			Page struct {
				IP      string `json:"ip"`
				ASNName string `json:"asnname"`
				Country string `json:"country"`
			} `json:"page"`
			Screenshot string `json:"screenshot"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		res.Error = err.Error()
		return res
	}
	if len(parsed.Results) == 0 {
		res.Detail = "urlscan.io: sin escaneos previos"
		return res
	}
	top := parsed.Results[0]
	res.Malicious = top.Verdicts.Overall.Malicious
	res.Screenshot = top.Screenshot
	res.ASNName = top.Page.ASNName
	res.Country = top.Page.Country
	res.ServerIP = top.Page.IP
	if res.Malicious {
		res.Category = "urlscan_malicious"
		res.Detail = fmt.Sprintf("urlscan.io: veredicto malicioso (IP %s, %s)", top.Page.IP, top.Page.ASNName)
	} else {
		res.Detail = fmt.Sprintf("urlscan.io: sin veredicto malicioso (IP %s, %s)", top.Page.IP, top.Page.ASNName)
	}
	return res
}

func (e *URLReputationEngine) lookupCache(ctx context.Context, urlHash string, includeOnline bool) (URLRiskReport, bool) {
	if e == nil {
		return URLRiskReport{}, false
	}
	now := time.Now()
	e.cacheMu.RLock()
	entry, ok := e.cache[urlHash]
	store := e.store
	e.cacheMu.RUnlock()

	if ok && now.Before(entry.expiresAt) {
		if !includeOnline || len(entry.report.OnlineResults) > 0 || entry.report.PrivacySkippedOnline {
			return entry.report, true
		}
	}
	if store != nil {
		if rep, err := store.Get(ctx, urlHash); err == nil && rep != nil {
			if !includeOnline || len(rep.OnlineResults) > 0 || rep.PrivacySkippedOnline {
				return *rep, true
			}
		}
	}
	return URLRiskReport{}, false
}

func (e *URLReputationEngine) storeCache(ctx context.Context, urlHash string, report URLRiskReport) {
	if e == nil {
		return
	}
	exp := time.Now().Add(e.online.CacheTTL)
	e.cacheMu.Lock()
	if len(e.cache) >= maxURLMemoryCache {
		now := time.Now()
		for k, v := range e.cache {
			if now.After(v.expiresAt) {
				delete(e.cache, k)
			}
		}
	}
	e.cache[urlHash] = cachedURLReport{report: report, expiresAt: exp}
	store := e.store
	e.cacheMu.Unlock()

	if store != nil {
		_ = store.Put(ctx, report, exp)
	}
}

func firstStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
