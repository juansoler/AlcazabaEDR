package vpatch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/common"
)

const (
	defaultMaxBodyBytes   = 65536
	defaultBlockStatus    = http.StatusForbidden
	maxSnippetLength      = 160
	maxRateLimiterEntries = 4096
)

// HTTPInspectionInput describes one HTTP request to evaluate against a virtual patch rule.
type HTTPInspectionInput struct {
	ClientIP string            `json:"client_ip"`
	Method   string            `json:"method"`
	URI      string            `json:"uri"`
	Query    string            `json:"query"`
	Headers  map[string]string `json:"headers"`
	Body     string            `json:"body"`
}

// HTTPInspectionResult reports whether a request matched a virtual patch rule.
type HTTPInspectionResult struct {
	Matched     bool   `json:"matched"`
	PatternID   string `json:"pattern_id,omitempty"`
	PatternName string `json:"pattern_name,omitempty"`
	Snippet     string `json:"snippet,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

var (
	regexCacheMu sync.RWMutex
	regexCache   = make(map[string]*regexp.Regexp)
)

func getCompiledRegex(pattern string, caseInsensitive bool) (*regexp.Regexp, error) {
	expr := pattern
	if caseInsensitive && !strings.HasPrefix(expr, "(?i)") {
		expr = "(?i)" + expr
	}
	regexCacheMu.RLock()
	re, ok := regexCache[expr]
	regexCacheMu.RUnlock()
	if ok {
		return re, nil
	}
	compiled, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	regexCacheMu.Lock()
	if len(regexCache) > 1024 {
		regexCache = make(map[string]*regexp.Regexp)
	}
	regexCache[expr] = compiled
	regexCacheMu.Unlock()
	return compiled, nil
}

// normalizeForInspection defeats double-encoding, mixed slashes, and null-byte evasion.
func normalizeForInspection(raw string) string {
	cur := strings.ReplaceAll(raw, "\x00", "")
	for i := 0; i < 3; i++ {
		decoded, err := url.QueryUnescape(cur)
		if err != nil || decoded == cur {
			break
		}
		cur = decoded
	}
	cur = strings.ReplaceAll(cur, "\x00", "")
	cur = strings.ReplaceAll(cur, `\`, "/")
	return cur
}

func truncateSnippet(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxSnippetLength {
		return s
	}
	return s[:maxSnippetLength] + "..."
}

func ipAllowedByList(rawIP string, cidrs []string) bool {
	if len(cidrs) == 0 {
		return false
	}
	host := strings.TrimSpace(rawIP)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false
	}
	for _, entry := range cidrs {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(e); err == nil {
			if network.Contains(ip) {
				return true
			}
			continue
		}
		if allowedIP := net.ParseIP(e); allowedIP != nil && allowedIP.Equal(ip) {
			return true
		}
	}
	return false
}

func canonicalRequestPath(rawURI string) string {
	p := rawURI
	if q := strings.IndexByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	p = normalizeForInspection(p)
	p = strings.ReplaceAll(p, `\`, "/")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return path.Clean(p)
}

func hasBodyPattern(patterns []common.HTTPPatternRule) bool {
	for _, p := range patterns {
		t := strings.ToLower(strings.TrimSpace(p.Target))
		if t == "" || t == "any" || t == "body" {
			return true
		}
	}
	return false
}

// EvaluateHTTPRequest inspects an HTTP request against a virtual patch rule's
// protected paths and exploit patterns without side effects.
func EvaluateHTTPRequest(rule common.VirtualPatchRule, req HTTPInspectionInput) HTTPInspectionResult {
	cfg := rule.HTTPShield
	if cfg == nil {
		return HTTPInspectionResult{}
	}

	normURI := normalizeForInspection(req.URI)
	canonPath := canonicalRequestPath(req.URI)
	normQuery := normalizeForInspection(req.Query)
	normBody := normalizeForInspection(req.Body)

	// Protected path CIDR lockout (e.g., admin consoles, setup endpoints).
	if len(cfg.ProtectedPaths) > 0 {
		lowerPath := strings.ToLower(canonPath)
		for _, protected := range cfg.ProtectedPaths {
			pp := strings.ToLower(canonicalRequestPath(protected))
			if pp == "" || pp == "/" {
				continue
			}
			if lowerPath == pp || strings.HasPrefix(lowerPath, pp+"/") {
				if !ipAllowedByList(req.ClientIP, cfg.AllowedCIDRs) {
					return HTTPInspectionResult{
						Matched:     true,
						PatternID:   "protected_path",
						PatternName: "Protected Path Access Denied",
						Snippet:     truncateSnippet(req.URI),
						Reason:      fmt.Sprintf("access to protected path %s denied for IP %s", protected, req.ClientIP),
					}
				}
			}
		}
	}

	for _, pat := range cfg.Patterns {
		if matched, snippet := matchHTTPPattern(pat, normURI, normQuery, normBody, req.Headers); matched {
			return HTTPInspectionResult{
				Matched:     true,
				PatternID:   pat.ID,
				PatternName: pat.Name,
				Snippet:     truncateSnippet(snippet),
				Reason:      fmt.Sprintf("matched pattern %s (%s)", pat.Name, pat.ID),
			}
		}
	}

	return HTTPInspectionResult{}
}

func matchHTTPPattern(pat common.HTTPPatternRule, uri, query, body string, headers map[string]string) (bool, string) {
	candidates := collectPatternCandidates(pat.Target, pat.HeaderName, uri, query, body, headers)
	mt := strings.ToLower(strings.TrimSpace(pat.MatchType))

	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		switch mt {
		case "contains":
			hay := candidate
			needle := pat.Pattern
			if pat.CaseInsensitive {
				hay = strings.ToLower(hay)
				needle = strings.ToLower(needle)
			}
			if idx := strings.Index(hay, needle); idx >= 0 {
				start := idx - 20
				if start < 0 {
					start = 0
				}
				end := idx + len(needle) + 40
				if end > len(candidate) {
					end = len(candidate)
				}
				return true, candidate[start:end]
			}
		case "path_prefix":
			hay := candidate
			needle := pat.Pattern
			if pat.CaseInsensitive {
				hay = strings.ToLower(hay)
				needle = strings.ToLower(needle)
			}
			if strings.HasPrefix(hay, needle) {
				return true, candidate
			}
		case "regex":
			re, err := getCompiledRegex(pat.Pattern, pat.CaseInsensitive)
			if err != nil {
				continue
			}
			if loc := re.FindStringIndex(candidate); loc != nil {
				start := loc[0] - 16
				if start < 0 {
					start = 0
				}
				end := loc[1] + 24
				if end > len(candidate) {
					end = len(candidate)
				}
				return true, candidate[start:end]
			}
		}
	}
	return false, ""
}

func collectPatternCandidates(target, headerName, uri, query, body string, headers map[string]string) []string {
	t := strings.ToLower(strings.TrimSpace(target))
	switch t {
	case "uri":
		return []string{uri}
	case "query":
		return []string{query}
	case "body":
		return []string{body}
	case "header":
		if strings.TrimSpace(headerName) != "" {
			want := strings.ToLower(strings.TrimSpace(headerName))
			for k, v := range headers {
				if strings.ToLower(k) == want {
					return []string{normalizeForInspection(v)}
				}
			}
			return nil
		}
		out := make([]string, 0, len(headers))
		for k, v := range headers {
			out = append(out, k+": "+normalizeForInspection(v))
		}
		return out
	case "any":
		out := make([]string, 0, 3+len(headers))
		if uri != "" {
			out = append(out, uri)
		}
		if query != "" {
			out = append(out, query)
		}
		if body != "" {
			out = append(out, body)
		}
		for k, v := range headers {
			out = append(out, k+": "+normalizeForInspection(v))
		}
		return out
	default:
		return nil
	}
}

// ipBucket implements a lightweight token bucket per client IP.
type ipBucket struct {
	tokens   float64
	lastSeen time.Time
}

type ipRateLimiter struct {
	mu          sync.Mutex
	ratePerSec  float64
	burst       float64
	buckets     map[string]*ipBucket
	lastCleanup time.Time
}

func newIPRateLimiter(perMin, burst int) *ipRateLimiter {
	if perMin <= 0 {
		return nil
	}
	if burst <= 0 {
		burst = perMin
		if burst > 60 {
			burst = 60
		}
		if burst < 1 {
			burst = 1
		}
	}
	return &ipRateLimiter{
		ratePerSec:  float64(perMin) / 60.0,
		burst:       float64(burst),
		buckets:     make(map[string]*ipBucket),
		lastCleanup: time.Now(),
	}
}

func (l *ipRateLimiter) allow(ip string, now time.Time) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) > maxRateLimiterEntries || now.Sub(l.lastCleanup) > 2*time.Minute {
		cutoff := now.Add(-2 * time.Minute)
		for k, b := range l.buckets {
			if b.lastSeen.Before(cutoff) {
				delete(l.buckets, k)
			}
		}
		l.lastCleanup = now
	}

	b, ok := l.buckets[ip]
	if !ok {
		b = &ipBucket{tokens: l.burst, lastSeen: now}
		l.buckets[ip] = b
	} else {
		elapsed := now.Sub(b.lastSeen).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * l.ratePerSec
			if b.tokens > l.burst {
				b.tokens = l.burst
			}
		}
		b.lastSeen = now
	}

	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// HTTPShieldProxy is a live reverse-proxy WAF protecting an unpatched HTTP service.
type HTTPShieldProxy struct {
	rule    common.VirtualPatchRule
	server  *http.Server
	ln      net.Listener
	limiter *ipRateLimiter
	onEvent func(common.VirtualPatchEventPayload)
	proxy   *httputil.ReverseProxy
	addr    string
}

// StartHTTPShieldProxy binds ListenAddr and forwards vetted traffic to UpstreamAddr.
func StartHTTPShieldProxy(rule common.VirtualPatchRule, onEvent func(common.VirtualPatchEventPayload)) (*HTTPShieldProxy, error) {
	if rule.HTTPShield == nil {
		return nil, fmt.Errorf("rule %s missing http_shield config", rule.ID)
	}
	cfg := rule.HTTPShield
	if strings.TrimSpace(cfg.ListenAddr) == "" || strings.TrimSpace(cfg.UpstreamAddr) == "" {
		return nil, fmt.Errorf("rule %s requires listen_addr and upstream_addr", rule.ID)
	}
	upstreamURL, err := url.Parse(cfg.UpstreamAddr)
	if err != nil || upstreamURL.Scheme == "" || upstreamURL.Host == "" {
		return nil, fmt.Errorf("rule %s invalid upstream_addr %q", rule.ID, cfg.UpstreamAddr)
	}

	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("rule %s listen %s: %w", rule.ID, cfg.ListenAddr, err)
	}

	p := &HTTPShieldProxy{
		rule:    rule,
		ln:      ln,
		addr:    ln.Addr().String(),
		limiter: newIPRateLimiter(cfg.RateLimitPerMin, cfg.BurstSize),
		onEvent: onEvent,
		proxy:   httputil.NewSingleHostReverseProxy(upstreamURL),
	}

	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		_ = p.server.Serve(ln)
	}()

	return p, nil
}

// Addr returns the bound listener address (useful when ListenAddr uses port 0).
func (p *HTTPShieldProxy) Addr() string {
	return p.addr
}

// Close gracefully stops the proxy listener.
func (p *HTTPShieldProxy) Close(ctx context.Context) error {
	if p.server == nil {
		return nil
	}
	return p.server.Shutdown(ctx)
}

func (p *HTTPShieldProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	clientIP := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		clientIP = host
	}
	enforce := strings.EqualFold(p.rule.Mode, "enforce")
	cfg := p.rule.HTTPShield

	// 1. Per-IP L7 anti-DDoS rate limiter.
	if p.limiter != nil && !p.limiter.allow(clientIP, time.Now()) {
		action := "detected"
		if enforce {
			action = "rate_limited"
		}
		if p.onEvent != nil {
			p.onEvent(common.VirtualPatchEventPayload{
				RuleID:         p.rule.ID,
				CVEID:          p.rule.CVEID,
				RuleName:       p.rule.Name,
				Layer:          p.rule.Category,
				ActionTaken:    action,
				Severity:       p.rule.Severity,
				ClientIP:       clientIP,
				Method:         r.Method,
				Path:           r.URL.Path,
				PatternID:      "rate_limit",
				MatchedSnippet: fmt.Sprintf("exceeded %d req/min", cfg.RateLimitPerMin),
				Upstream:       cfg.UpstreamAddr,
				Timestamp:      time.Now().Unix(),
			})
		}
		if enforce {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Sentinel-Shield", p.rule.ID)
			w.WriteHeader(http.StatusTooManyRequests)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":   "rate limit exceeded by Sentinel EDR Shield",
				"rule_id": p.rule.ID,
			})
			return
		}
	}

	// 2. Peek body up to MaxBodyBytes+1 so oversized bodies cannot evade body inspection.
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	var peek []byte
	if r.Body != nil {
		peek, _ = io.ReadAll(io.LimitReader(r.Body, int64(maxBody)+1))
		if len(peek) > maxBody && enforce && hasBodyPattern(cfg.Patterns) {
			if p.onEvent != nil {
				p.onEvent(common.VirtualPatchEventPayload{
					RuleID:            p.rule.ID,
					CVEID:             p.rule.CVEID,
					RuleName:          p.rule.Name,
					Layer:             p.rule.Category,
					ActionTaken:       "blocked",
					Severity:          p.rule.Severity,
					ClientIP:          clientIP,
					Method:            r.Method,
					Path:              r.URL.Path,
					PatternID:         "body_too_large",
					MatchedSnippet:    fmt.Sprintf("body exceeds max_body_bytes=%d", maxBody),
					Upstream:          cfg.UpstreamAddr,
					AutoBlockAttacker: p.rule.AutoBlockAttacker,
					Timestamp:         time.Now().Unix(),
				})
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Sentinel-Shield", p.rule.ID)
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":   "request body too large for virtual patch inspection",
				"rule_id": p.rule.ID,
			})
			return
		}
		if len(peek) > maxBody {
			peek = peek[:maxBody]
		}
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peek), r.Body))
	}

	headers := make(map[string]string, len(r.Header))
	for k, vals := range r.Header {
		headers[k] = strings.Join(vals, ", ")
	}

	input := HTTPInspectionInput{
		ClientIP: clientIP,
		Method:   r.Method,
		URI:      r.URL.RequestURI(),
		Query:    r.URL.RawQuery,
		Headers:  headers,
		Body:     string(peek),
	}

	res := EvaluateHTTPRequest(p.rule, input)
	if res.Matched {
		action := "detected"
		if enforce {
			action = "blocked"
		}
		if p.onEvent != nil {
			p.onEvent(common.VirtualPatchEventPayload{
				RuleID:            p.rule.ID,
				CVEID:             p.rule.CVEID,
				RuleName:          p.rule.Name,
				Layer:             p.rule.Category,
				ActionTaken:       action,
				Severity:          p.rule.Severity,
				ClientIP:          clientIP,
				Method:            r.Method,
				Path:              r.URL.Path,
				PatternID:         res.PatternID,
				MatchedSnippet:    res.Snippet,
				Upstream:          cfg.UpstreamAddr,
				AutoBlockAttacker: p.rule.AutoBlockAttacker,
				Timestamp:         time.Now().Unix(),
			})
		}
		if enforce {
			statusCode := cfg.BlockStatusCode
			if statusCode < 400 || statusCode > 599 {
				statusCode = defaultBlockStatus
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Sentinel-Shield", p.rule.ID)
			w.WriteHeader(statusCode)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":   "blocked by Sentinel EDR Virtual Patch Shield",
				"rule_id": p.rule.ID,
				"cve_id":  p.rule.CVEID,
				"pattern": res.PatternID,
			})
			return
		}
	}

	p.proxy.ServeHTTP(w, r)
}
