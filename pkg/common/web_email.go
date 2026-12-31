package common

import (
	"archive/zip"
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// EmailEventPrefix is the HashEvent.ProcessName prefix used to transport
	// structured email/attachment inspection telemetry without changing the
	// gRPC protobuf descriptor.
	EmailEventPrefix = "email:"

	// URLEventPrefix is the HashEvent.ProcessName prefix used to transport
	// structured URL access telemetry without changing the protobuf descriptor.
	URLEventPrefix = "url:"
)

const (
	maxRawEmailBytes      = 25 << 20 // 25 MiB
	maxMIMEDepth          = 5
	maxEmailAttachments   = 32
	maxArchiveInspectSize = 32 << 20 // 32 MiB
	maxArchiveEntries     = 128
	maxInnerEntryRead     = 8 << 20 // 8 MiB
)

// URLTelemetryPayload carries URL access telemetry from the endpoint to the server.
type URLTelemetryPayload struct {
	URL         string `json:"url"`
	Domain      string `json:"domain"`
	PID         uint32 `json:"pid,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	ProcessPath string `json:"process_path,omitempty"`
	Source      string `json:"source,omitempty"`
	Blocked     bool   `json:"blocked,omitempty"`
	ActionTaken string `json:"action_taken,omitempty"`
	Timestamp   int64  `json:"timestamp"`
}

// EncodeURLPayload serializes payload with URLEventPrefix.
func EncodeURLPayload(p URLTelemetryPayload) (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return URLEventPrefix + string(raw), nil
}

// DecodeURLPayload parses a HashEvent.ProcessName carrying a URL payload.
func DecodeURLPayload(raw string) (*URLTelemetryPayload, bool) {
	if !strings.HasPrefix(raw, URLEventPrefix) {
		return nil, false
	}
	body := strings.TrimPrefix(raw, URLEventPrefix)
	var p URLTelemetryPayload
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		return nil, false
	}
	return &p, true
}

// URLMatchSummary describes a malicious URL matched against a feed or heuristic.
type URLMatchSummary struct {
	URL        string `json:"url"`
	Domain     string `json:"domain"`
	Source     string `json:"source"`
	Category   string `json:"category"`
	ThreatType string `json:"threat_type,omitempty"`
}

// FileHeaderInfo describes magic-byte header analysis of a file.
type FileHeaderInfo struct {
	MagicHex          string `json:"magic_hex"`
	DetectedType      string `json:"detected_type"`
	ExpectedType      string `json:"expected_type"`
	Mismatch          bool   `json:"mismatch"`
	DangerousMismatch bool   `json:"dangerous_mismatch"`
}

// AttachmentFinding holds forensic inspection results for an email attachment.
type AttachmentFinding struct {
	Filename            string   `json:"filename"`
	ContentType         string   `json:"content_type,omitempty"`
	Size                int64    `json:"size"`
	SHA256              string   `json:"sha256"`
	SHA1                string   `json:"sha1,omitempty"`
	MD5                 string   `json:"md5,omitempty"`
	Entropy             float64  `json:"entropy"`
	MagicHex            string   `json:"magic_hex"`
	DetectedType        string   `json:"detected_type"`
	ExpectedType        string   `json:"expected_type"`
	HeaderMismatch      bool     `json:"header_mismatch"`
	DangerousMismatch   bool     `json:"dangerous_mismatch"`
	DoubleExtension     bool     `json:"double_extension"`
	RTLOverride         bool     `json:"rtl_override"`
	HasMacros           bool     `json:"has_macros"`
	HasSuspiciousPDF    bool     `json:"has_suspicious_pdf"`
	EncryptedArchive    bool     `json:"encrypted_archive"`
	HTMLSmuggling       bool     `json:"html_smuggling"`
	InnerDangerousFiles []string `json:"inner_dangerous_files,omitempty"`
	InnerHashes         []string `json:"inner_hashes,omitempty"`
	RiskScore           int      `json:"risk_score"`
	Reasons             []string `json:"reasons,omitempty"`
}

// EmailAnalysisResult holds the full inspection result for an email or standalone attachment.
type EmailAnalysisResult struct {
	MessageID          string              `json:"message_id,omitempty"`
	FilePath           string              `json:"file_path,omitempty"`
	From               string              `json:"from,omitempty"`
	ReplyTo            string              `json:"reply_to,omitempty"`
	ReturnPath         string              `json:"return_path,omitempty"`
	To                 string              `json:"to,omitempty"`
	Subject            string              `json:"subject,omitempty"`
	SenderIP           string              `json:"sender_ip,omitempty"`
	SPFStatus          string              `json:"spf_status,omitempty"`
	DKIMStatus         string              `json:"dkim_status,omitempty"`
	DMARCStatus        string              `json:"dmarc_status,omitempty"`
	SpoofingIndicators []string            `json:"spoofing_indicators,omitempty"`
	PhishingIndicators []string            `json:"phishing_indicators,omitempty"`
	ExtractedURLs      []string            `json:"extracted_urls,omitempty"`
	MaliciousURLs      []URLMatchSummary   `json:"malicious_urls,omitempty"`
	Attachments        []AttachmentFinding `json:"attachments,omitempty"`
	RiskScore          int                 `json:"risk_score"`
	Severity           string              `json:"severity"`
	Verdict            string              `json:"verdict"` // "allow", "suspicious", "block"
	ActionTaken        string              `json:"action_taken,omitempty"`
	Reasons            []string            `json:"reasons,omitempty"`
	Timestamp          int64               `json:"timestamp"`
}

// URLBlocklistSyncPayload is pushed to agents to keep local URL/domain blocking in sync.
type URLBlocklistSyncPayload struct {
	Domains        []string `json:"domains,omitempty"`
	URLs           []string `json:"urls,omitempty"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
	AllowedURLs    []string `json:"allowed_urls,omitempty"`
	UpdatedAt      int64    `json:"updated_at"`
	EnforceHosts   bool     `json:"enforce_hosts"`
}

// EncodeEmailPayload serializes EmailAnalysisResult with EmailEventPrefix.
func EncodeEmailPayload(p EmailAnalysisResult) (string, error) {
	if len(p.ExtractedURLs) > 40 {
		p.ExtractedURLs = p.ExtractedURLs[:40]
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return EmailEventPrefix + string(raw), nil
}

// DecodeEmailPayload parses a HashEvent.ProcessName carrying an email payload.
func DecodeEmailPayload(raw string) (*EmailAnalysisResult, bool) {
	if !strings.HasPrefix(raw, EmailEventPrefix) {
		return nil, false
	}
	body := strings.TrimPrefix(raw, EmailEventPrefix)
	var p EmailAnalysisResult
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		return nil, false
	}
	return &p, true
}

// NormalizeURL canonicalizes an HTTP/HTTPS URL and extracts its lowercased host.
func NormalizeURL(raw string) (string, string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'<>()[]`)
	if s == "" {
		return "", "", false
	}
	lower := strings.ToLower(s)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return "", "", false
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", false
	}
	host := NormalizeDomain(u.Hostname())
	if host == "" {
		return "", "", false
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	u.Scheme = scheme
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else {
		u.Host = host
	}
	u.Fragment = ""
	if u.Path == "/" && u.RawQuery == "" {
		u.Path = ""
	}
	return u.String(), host, true
}

// NormalizeDomain canonicalizes a domain or hostname.
func NormalizeDomain(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'<>()[]`)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	} else {
		if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
			s = s[:idx]
		}
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
	}
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if s == "" || len(s) > 253 || strings.ContainsAny(s, " \t\r\n/\\@") {
		return ""
	}
	return s
}

var (
	rawURLRegex  = regexp.MustCompile(`(?i)https?://[^\s<>"'\)\]]+`)
	hrefAttrRe   = regexp.MustCompile(`(?is)(?:href|src)\s*=\s*["']([^"']+)["']`)
	anchorPairRe = regexp.MustCompile(`(?is)<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>`)
	htmlTagRe    = regexp.MustCompile(`<[^>]+>`)
	passInputRe  = regexp.MustCompile(`(?is)<input\b[^>]*type\s*=\s*["']?password["']?`)
	formActionRe = regexp.MustCompile(`(?is)<form\b[^>]*action\s*=\s*["']([^"']+)["']`)
	emailAddrRe  = regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`)
)

// ExtractURLsFromText extracts deduplicated, normalized HTTP/HTTPS URLs from text or HTML.
func ExtractURLsFromText(text string) []string {
	if text == "" {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	add := func(candidate string) {
		candidate = strings.TrimRight(candidate, ".,;)'\">]")
		norm, _, ok := NormalizeURL(candidate)
		if !ok || seen[norm] {
			return
		}
		seen[norm] = true
		out = append(out, norm)
	}

	for _, m := range hrefAttrRe.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			add(m[1])
			if len(out) >= 100 {
				return out
			}
		}
	}
	for _, m := range rawURLRegex.FindAllString(text, -1) {
		add(m)
		if len(out) >= 100 {
			return out
		}
	}
	return out
}

var sharedHostingDomains = map[string]bool{
	"drive.google.com":               true,
	"docs.google.com":                true,
	"sites.google.com":               true,
	"storage.googleapis.com":         true,
	"firebasestorage.googleapis.com": true,
	"github.com":                     true,
	"github.io":                      true,
	"gitlab.io":                      true,
	"raw.githubusercontent.com":      true,
	"gist.github.com":                true,
	"firebaseapp.com":                true,
	"web.app":                        true,
	"herokuapp.com":                  true,
	"onrender.com":                   true,
	"fly.dev":                        true,
	"r2.dev":                         true,
	"notion.site":                    true,
	"forms.gle":                      true,
	"aka.ms":                         true,
	"ow.ly":                          true,
	"rb.gy":                          true,
	"is.gd":                          true,
	"rebrand.ly":                     true,
	"cutt.ly":                        true,
	"lnkd.in":                        true,
	"youtu.be":                       true,
	"amzn.to":                        true,
	"amzn.eu":                        true,
	"share.google":                   true,
	"linktr.ee":                      true,
	"carrd.co":                       true,
	"canva.site":                     true,
	"my.canva.site":                  true,
	"duckdns.org":                    true,
	"ngrok.io":                       true,
	"ngrok-free.app":                 true,
	"trycloudflare.com":              true,
	"cloudfront.net":                 true,
	"akamaized.net":                  true,
	"azureedge.net":                  true,
	"windows.net":                    true,
	"blob.core.windows.net":          true,
	"amazonaws.com":                  true,
	"dropbox.com":                    true,
	"dl.dropboxusercontent.com":      true,
	"cdn.discordapp.com":             true,
	"media.discordapp.net":           true,
	"onedrive.live.com":              true,
	"1drv.ms":                        true,
	"s3.amazonaws.com":               true,
	"bit.ly":                         true,
	"tinyurl.com":                    true,
	"t.co":                           true,
	"goo.gl":                         true,
	"pastebin.com":                   true,
	"pages.dev":                      true,
	"workers.dev":                    true,
	"vercel.app":                     true,
	"netlify.app":                    true,
	"azurewebsites.net":              true,
	"blogspot.com":                   true,
	"wordpress.com":                  true,
	"wixsite.com":                    true,
	"weebly.com":                     true,
	"telegram.org":                   true,
	"t.me":                           true,
	"appspot.com":                    true,
	"amtso.org":                      true,
	"www.amtso.org":                  true,
	"eicar.org":                      true,
}

// protectedGlobalPlatformSuffixes lists major platform apex domains whose
// apex and subdomains must only ever be matched by exact URL, never indexed or
// sinkholed wholesale by domain.
var protectedGlobalPlatformSuffixes = []string{
	// Google & regional ccTLDs
	"google.com", "google.es", "google.co.uk", "google.de", "google.fr",
	"google.it", "google.pt", "google.lu", "google.gr", "google.nl",
	"google.be", "google.ch", "google.at", "google.pl", "google.se",
	"google.no", "google.dk", "google.fi", "google.ie", "google.ca",
	"google.com.br", "google.com.mx", "google.com.ar", "google.com.co",
	"google.cl", "google.pe", "google.com.au", "google.co.jp", "google.co.in",
	"google.co.kr", "google.com.tr", "google.ru", "google.ro", "google.cz",
	"google.hu", "google.sk", "googleapis.com", "googleusercontent.com",
	"gstatic.com", "youtube.com", "gmail.com", "googlemail.com", "doubleclick.net",
	"googletagmanager.com", "google-analytics.com", "googlesyndication.com", "googleadservices.com",
	// Microsoft
	"microsoft.com", "microsoftonline.com", "live.com", "office.com",
	"office365.com", "outlook.com", "sharepoint.com", "msn.com", "bing.com",
	"windows.com", "windowsupdate.com", "skype.com", "xbox.com", "linkedin.com",
	// Apple
	"apple.com", "icloud.com", "cdn-apple.com", "mzstatic.com",
	// Amazon
	"amazon.com", "amazon.es", "amazon.co.uk", "amazon.de", "amazon.fr",
	"amazon.it", "amazon.ca", "amazon.co.jp",
	// Meta / Social / Reference
	"facebook.com", "fb.com", "fbcdn.net", "instagram.com", "whatsapp.com",
	"whatsapp.net", "meta.com", "messenger.com", "threads.net", "twitter.com",
	"x.com", "twimg.com", "tiktok.com", "reddit.com", "wikipedia.org",
	"wikimedia.org", "telegram.org", "t.me",
	// Cloud / Dev / Major SaaS / CDN / Analytics
	"cloudflare.com", "amazonaws.com", "cloudfront.net", "azureedge.net",
	"akamaiedge.net", "akamaihd.net", "fastly.net", "jsdelivr.net", "unpkg.com",
	"yandex.ru", "yandex.net", "yastatic.net",
	"sentry.io", "datadoghq.com", "segment.io", "hotjar.com", "hubspot.com",
	"github.com", "githubusercontent.com", "gitlab.com",
	"bitbucket.org", "npmjs.org", "pypi.org", "docker.com", "docker.io",
	"paypal.com", "stripe.com", "adobe.com", "zoom.us", "slack.com",
	"discord.com", "discordapp.com", "dropbox.com", "box.com",
	"salesforce.com", "atlassian.com", "atlassian.net", "notion.so",
	"canva.com", "spotify.com", "netflix.com", "twitch.tv", "yahoo.com",
	"mozilla.org", "mozilla.com", "firefox.com", "brave.com", "opera.com",
	"openai.com", "chatgpt.com", "anthropic.com", "claude.ai",
	// Security analysis & threat-intel platforms (user-submitted scans can appear in feeds)
	"urlscan.io", "virustotal.com", "any.run", "hybrid-analysis.com",
}

// IsSharedHostingDomain reports whether domain is a multi-tenant hosting/shortener
// platform that must only be matched by exact URL, never blocked wholesale by domain.
func IsSharedHostingDomain(domain string) bool {
	d := NormalizeDomain(domain)
	if d == "" {
		return false
	}
	if sharedHostingDomains[d] {
		return true
	}
	for _, suffix := range protectedGlobalPlatformSuffixes {
		if d == suffix || strings.HasSuffix(d, "."+suffix) {
			return true
		}
	}
	return false
}

var highAbuseTLDs = map[string]bool{
	"tk": true, "ml": true, "ga": true, "cf": true, "gq": true,
	"top": true, "xyz": true, "click": true, "zip": true, "mov": true,
	"pw": true, "cc": true, "buzz": true, "icu": true, "work": true,
}

var phishingURLKeywords = []string{
	"login", "signin", "verify", "secure", "update", "account",
	"wallet", "factura", "banco", "correo", "password", "suspend",
}

var impersonatedBrands = []string{
	"paypal", "microsoft", "office365", "google", "apple", "amazon",
	"dhl", "correos", "santander", "bbva", "caixabank",
}

var dangerousDownloadExts = map[string]bool{
	".exe": true, ".dll": true, ".scr": true, ".ps1": true, ".bat": true,
	".vbs": true, ".js": true, ".hta": true, ".msi": true, ".sh": true,
	".elf": true, ".iso": true, ".zip": true,
}

// EvaluateURLHeuristics scores URL lexical/structural phishing and malware delivery indicators.
func EvaluateURLHeuristics(rawURL string) (int, []string) {
	norm, host, ok := NormalizeURL(rawURL)
	if !ok {
		return 0, nil
	}
	u, err := url.Parse(norm)
	if err != nil {
		return 0, nil
	}

	score := 0
	var reasons []string

	if u.User != nil {
		score += 40
		reasons = append(reasons, "URL contiene credenciales embebidas (user:pass@host)")
	}

	labels := strings.Split(host, ".")
	for _, lbl := range labels {
		if strings.HasPrefix(lbl, "xn--") {
			score += 25
			reasons = append(reasons, "Dominio Punycode/IDN homográfico (xn--)")
			break
		}
	}

	pathLower := strings.ToLower(u.Path)
	ext := filepath.Ext(pathLower)
	if ip := net.ParseIP(host); ip != nil && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && dangerousDownloadExts[ext] {
		score += 50
		reasons = append(reasons, "Descarga de ejecutable/script/archivo directamente desde IP literal")
	}

	if hasDoubleExtension(filepath.Base(pathLower)) {
		score += 55
		reasons = append(reasons, "Doble extensión sospechosa en ruta de URL")
	}

	tld := ""
	if len(labels) >= 2 {
		tld = labels[len(labels)-1]
	}
	fullLower := strings.ToLower(norm)
	hasCredKW := false
	for _, kw := range phishingURLKeywords {
		if strings.Contains(fullLower, kw) {
			hasCredKW = true
			break
		}
	}
	if hasCredKW && highAbuseTLDs[tld] {
		score += 35
		reasons = append(reasons, "Palabras clave de phishing en TLD de alto abuso (."+tld+")")
	}
	if len(labels) >= 4 {
		subPart := strings.Join(labels[:len(labels)-2], ".")
		for _, brand := range impersonatedBrands {
			if strings.Contains(subPart, brand) {
				score += 40
				reasons = append(reasons, "Suplantación de marca en subdominio profundo ("+brand+")")
				break
			}
		}
	}

	if score > 100 {
		score = 100
	}
	return score, reasons
}

// ShannonEntropy computes exact Shannon entropy in bits/byte [0, 8].
func ShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	n := float64(len(data))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// InspectFileHeader inspects magic bytes and compares against the declared extension and MIME type.
func InspectFileHeader(filename, contentType string, data []byte) FileHeaderInfo {
	magicLen := min(len(data), 16)
	magicHex := ""
	if magicLen > 0 {
		magicHex = strings.ToUpper(hex.EncodeToString(data[:magicLen]))
	}

	detected := detectMagicType(data)
	expected := expectedTypeFromNameAndMIME(filename, contentType)

	mismatch := false
	dangerousMismatch := false

	if expected != "" && expected != "unknown" && detected != "unknown" {
		if !typesCompatible(expected, detected) {
			mismatch = true
			if isBenignDeclaredType(expected) && isDangerousDetectedType(detected) {
				dangerousMismatch = true
			}
		}
	}

	return FileHeaderInfo{
		MagicHex:          magicHex,
		DetectedType:      detected,
		ExpectedType:      expected,
		Mismatch:          mismatch,
		DangerousMismatch: dangerousMismatch,
	}
}

func detectMagicType(data []byte) string {
	if len(data) == 0 {
		return "empty"
	}
	if len(data) >= 2 && data[0] == 0x4D && data[1] == 0x5A {
		return "pe_executable"
	}
	if len(data) >= 4 && data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F' {
		return "elf_executable"
	}
	if len(data) >= 4 {
		if (data[0] == 0xCF && data[1] == 0xFA && data[2] == 0xED && data[3] == 0xFE) ||
			(data[0] == 0xFE && data[1] == 0xED && data[2] == 0xFA && data[3] == 0xCE) ||
			(data[0] == 0xCA && data[1] == 0xFE && data[2] == 0xBA && data[3] == 0xBE) {
			return "macho_executable"
		}
	}
	if bytes.HasPrefix(data, []byte("%PDF")) {
		return "pdf"
	}
	if bytes.HasPrefix(data, []byte{0x50, 0x4B, 0x03, 0x04}) || bytes.HasPrefix(data, []byte{0x50, 0x4B, 0x05, 0x06}) {
		return "zip_archive"
	}
	if bytes.HasPrefix(data, []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}) {
		return "ole2_office"
	}
	if bytes.HasPrefix(data, []byte("Rar!")) {
		return "rar_archive"
	}
	if bytes.HasPrefix(data, []byte{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}) {
		return "7z_archive"
	}
	if len(data) >= 2 && data[0] == 0x1F && data[1] == 0x8B {
		return "gzip"
	}
	if bytes.HasPrefix(data, []byte{0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00}) {
		return "windows_lnk"
	}
	if bytes.HasPrefix(data, []byte("{\\rtf")) {
		return "rtf"
	}
	if bytes.HasPrefix(data, []byte{0x89, 0x50, 0x4E, 0x47}) {
		return "png"
	}
	if len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF {
		return "jpeg"
	}
	if bytes.HasPrefix(data, []byte("GIF8")) {
		return "gif"
	}
	if len(data) >= 0x8006 && bytes.Equal(data[0x8001:0x8006], []byte("CD001")) {
		return "iso_image"
	}

	prefix := strings.ToLower(strings.TrimSpace(string(data[:min(len(data), 256)])))
	if strings.HasPrefix(prefix, "<!doctype") || strings.HasPrefix(prefix, "<html") || strings.HasPrefix(prefix, "<script") {
		return "html"
	}
	if strings.HasPrefix(prefix, "<svg") || (strings.HasPrefix(prefix, "<?xml") && strings.Contains(prefix, "<svg")) {
		return "svg"
	}
	if strings.HasPrefix(prefix, "#!/") || strings.HasPrefix(prefix, "@echo") || strings.HasPrefix(prefix, "powershell") {
		return "script"
	}
	if utf8.Valid(data[:min(len(data), 1024)]) && isMostlyPrintable(data[:min(len(data), 1024)]) {
		return "text"
	}
	return "unknown"
}

func isMostlyPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	nonPrint := 0
	for _, c := range b {
		if c < 0x09 || (c > 0x0D && c < 0x20) {
			nonPrint++
		}
	}
	return float64(nonPrint)/float64(len(b)) < 0.05
}

func expectedTypeFromNameAndMIME(filename, contentType string) string {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filename)))
	switch ext {
	case ".exe", ".dll", ".scr", ".com", ".cpl", ".sys", ".pif":
		return "pe_executable"
	case ".elf":
		return "elf_executable"
	case ".pdf":
		return "pdf"
	case ".zip", ".jar", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods":
		return "zip_archive"
	case ".doc", ".xls", ".ppt", ".msi":
		return "ole2_office"
	case ".rar":
		return "rar_archive"
	case ".7z":
		return "7z_archive"
	case ".gz", ".tgz":
		return "gzip"
	case ".lnk":
		return "windows_lnk"
	case ".rtf":
		return "rtf"
	case ".png":
		return "png"
	case ".jpg", ".jpeg":
		return "jpeg"
	case ".gif":
		return "gif"
	case ".iso", ".img":
		return "iso_image"
	case ".html", ".htm":
		return "html"
	case ".svg":
		return "svg"
	case ".ps1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".sh", ".py":
		return "script"
	case ".txt", ".csv", ".log", ".json", ".xml":
		return "text"
	}

	ct := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	switch ct {
	case "application/pdf":
		return "pdf"
	case "application/zip", "application/x-zip-compressed":
		return "zip_archive"
	case "image/png":
		return "png"
	case "image/jpeg":
		return "jpeg"
	case "image/gif":
		return "gif"
	case "text/html":
		return "html"
	case "text/plain", "text/csv":
		return "text"
	}
	return ""
}

func typesCompatible(expected, detected string) bool {
	if expected == detected {
		return true
	}
	if expected == "ole2_office" && (detected == "zip_archive" || detected == "rtf") {
		return true
	}
	if expected == "script" && (detected == "text" || detected == "html") {
		return true
	}
	if expected == "html" && detected == "text" {
		return true
	}
	if expected == "svg" && (detected == "text" || detected == "html") {
		return true
	}
	return false
}

func isBenignDeclaredType(expected string) bool {
	switch expected {
	case "pdf", "zip_archive", "ole2_office", "png", "jpeg", "gif", "text", "rtf":
		return true
	}
	return false
}

func isDangerousDetectedType(detected string) bool {
	switch detected {
	case "pe_executable", "elf_executable", "macho_executable", "windows_lnk", "html", "script", "rtf":
		return true
	}
	return false
}

var highRiskAttachmentExts = map[string]bool{
	".exe": true, ".dll": true, ".scr": true, ".com": true, ".pif": true,
	".cpl": true, ".bat": true, ".cmd": true, ".ps1": true, ".vbs": true,
	".vbe": true, ".js": true, ".jse": true, ".wsf": true, ".hta": true,
	".lnk": true, ".iso": true, ".img": true, ".vhd": true, ".msi": true,
	".chm": true, ".jar": true, ".cab": true, ".one": true, ".reg": true,
}

var macroEnabledExts = map[string]bool{
	".docm": true, ".xlsm": true, ".pptm": true, ".dotm": true, ".xltm": true,
}

func hasDoubleExtension(filename string) bool {
	lower := strings.ToLower(strings.TrimSpace(filename))
	parts := strings.Split(lower, ".")
	if len(parts) < 3 {
		return false
	}
	last := "." + parts[len(parts)-1]
	prev := "." + parts[len(parts)-2]
	if !highRiskAttachmentExts[last] {
		return false
	}
	switch prev {
	case ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
		".txt", ".csv", ".jpg", ".jpeg", ".png", ".gif", ".rtf", ".zip":
		return true
	}
	return false
}

// InspectAttachment performs deep forensic inspection on an attachment's name, MIME type, and bytes.
func InspectAttachment(filename, contentType string, data []byte) AttachmentFinding {
	s256 := sha256.Sum256(data)
	s1 := sha1.Sum(data)
	m5 := md5.Sum(data)
	ent := ShannonEntropy(data)
	hdr := InspectFileHeader(filename, contentType, data)

	f := AttachmentFinding{
		Filename:          filename,
		ContentType:       contentType,
		Size:              int64(len(data)),
		SHA256:            hex.EncodeToString(s256[:]),
		SHA1:              hex.EncodeToString(s1[:]),
		MD5:               hex.EncodeToString(m5[:]),
		Entropy:           math.Round(ent*100) / 100,
		MagicHex:          hdr.MagicHex,
		DetectedType:      hdr.DetectedType,
		ExpectedType:      hdr.ExpectedType,
		HeaderMismatch:    hdr.Mismatch,
		DangerousMismatch: hdr.DangerousMismatch,
	}

	if hdr.DangerousMismatch {
		f.RiskScore += 75
		f.Reasons = append(f.Reasons, "Cabecera mágica peligrosa suplantada ("+hdr.DetectedType+" disfrazado como "+hdr.ExpectedType+")")
	} else if hdr.Mismatch && ent >= 7.2 {
		f.RiskScore += 50
		f.Reasons = append(f.Reasons, "Inconsistencia de cabecera mágica con alta entropía")
	} else if hdr.Mismatch {
		f.RiskScore += 30
		f.Reasons = append(f.Reasons, "La cabecera real ("+hdr.DetectedType+") no coincide con la extensión ("+hdr.ExpectedType+")")
	}

	if strings.ContainsRune(filename, '\u202e') || strings.ContainsRune(filename, '\u202d') {
		f.RTLOverride = true
		f.RiskScore += 70
		f.Reasons = append(f.Reasons, "Nombre de archivo con carácter Unicode RTL override (spoofing de extensión)")
	}

	if hasDoubleExtension(filename) {
		f.DoubleExtension = true
		f.RiskScore += 65
		f.Reasons = append(f.Reasons, "Doble extensión engañosa en archivo adjunto")
	}

	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filename)))
	if highRiskAttachmentExts[ext] {
		f.RiskScore += 55
		f.Reasons = append(f.Reasons, "Extensión ejecutable/script/contenedor de alto riesgo ("+ext+")")
	} else if macroEnabledExts[ext] {
		f.RiskScore += 30
		f.Reasons = append(f.Reasons, "Documento Office con macros habilitadas ("+ext+")")
	}

	// Entropy checks
	if (hdr.DetectedType == "pe_executable" || hdr.DetectedType == "elf_executable") && ent >= 7.2 {
		f.RiskScore += 30
		f.Reasons = append(f.Reasons, "Ejecutable con entropía muy alta (posible empaquetado/cifrado)")
	} else if (hdr.ExpectedType == "script" || hdr.ExpectedType == "html" || hdr.ExpectedType == "svg" || hdr.ExpectedType == "text" ||
		hdr.DetectedType == "script" || hdr.DetectedType == "html") && len(data) >= 256 && ent >= 5.8 {
		f.RiskScore += 35
		f.Reasons = append(f.Reasons, "Script o HTML con alta entropía (posible ofuscación)")
	} else if (hdr.DetectedType == "unknown" || hdr.Mismatch) && ent >= 7.5 {
		f.RiskScore += 30
		f.Reasons = append(f.Reasons, "Archivo desconocido o inconsistente con entropía anómala")
	}

	// PDF active content
	if hdr.DetectedType == "pdf" || ext == ".pdf" {
		pdfLower := strings.ToLower(string(data[:min(len(data), 1<<20)]))
		hasJS := strings.Contains(pdfLower, "/javascript") || strings.Contains(pdfLower, "/js")
		hasOpenAction := strings.Contains(pdfLower, "/openaction") || strings.Contains(pdfLower, "/aa")
		hasLaunch := strings.Contains(pdfLower, "/launch")
		hasEmbedded := strings.Contains(pdfLower, "/embeddedfile") || strings.Contains(pdfLower, "/xfa")
		if hasLaunch || (hasJS && hasOpenAction) {
			f.HasSuspiciousPDF = true
			f.RiskScore += 55
			f.Reasons = append(f.Reasons, "PDF con contenido activo peligroso (/Launch o /JavaScript + /OpenAction)")
		} else if hasJS || hasOpenAction || hasEmbedded {
			f.HasSuspiciousPDF = true
			f.RiskScore += 40
			f.Reasons = append(f.Reasons, "PDF con acciones automáticas, JavaScript o archivos embebidos")
		}
	}

	// OLE2 / RTF macros & exploit markers
	if hdr.DetectedType == "ole2_office" || hdr.DetectedType == "rtf" {
		sample := data[:min(len(data), 2<<20)]
		lowerSample := strings.ToLower(string(sample))
		if bytes.Contains(sample, []byte("vbaProject")) ||
			bytes.Contains(sample, []byte("AutoOpen")) ||
			bytes.Contains(sample, []byte("Document_Open")) ||
			bytes.Contains(sample, []byte("Workbook_Open")) {
			f.HasMacros = true
			f.RiskScore += 45
			f.Reasons = append(f.Reasons, "Macros VBA detectadas en documento Office/OLE2")
		}
		if strings.Contains(lowerSample, "equation.3") || strings.Contains(lowerSample, `\objdata`) || strings.Contains(lowerSample, `\objocx`) {
			f.RiskScore += 50
			f.Reasons = append(f.Reasons, "Objeto OLE/RTF sospechoso (posible exploit Equation/objdata)")
		}
	}

	// ZIP / OOXML inspection
	if hdr.DetectedType == "zip_archive" && len(data) <= maxArchiveInspectSize {
		inspectZipAttachment(&f, data)
	}

	// HTML smuggling
	if hdr.DetectedType == "html" || hdr.DetectedType == "svg" || ext == ".html" || ext == ".htm" || ext == ".svg" {
		htmlLower := strings.ToLower(string(data[:min(len(data), 1<<20)]))
		smugHits := 0
		for _, marker := range []string{"atob(", "uint8array", "new blob", "createobjecturl", "mssaveoropenblob"} {
			if strings.Contains(htmlLower, marker) {
				smugHits++
			}
		}
		if smugHits >= 2 {
			f.HTMLSmuggling = true
			f.RiskScore += 55
			f.Reasons = append(f.Reasons, "Técnica de HTML Smuggling detectada (ensamblado de payload en navegador)")
		}
	}

	if f.RiskScore > 100 {
		f.RiskScore = 100
	}
	return f
}

func inspectZipAttachment(f *AttachmentFinding, data []byte) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return
	}
	limit := min(len(zr.File), maxArchiveEntries)
	for i := 0; i < limit; i++ {
		zf := zr.File[i]
		if zf.FileInfo().IsDir() {
			continue
		}
		nameLower := strings.ToLower(zf.Name)
		if zf.Flags&0x1 != 0 && !f.EncryptedArchive {
			f.EncryptedArchive = true
			f.RiskScore += 40
			f.Reasons = append(f.Reasons, "Archivo ZIP cifrado/protegido con contraseña (evasión de inspección)")
		}
		if strings.HasSuffix(nameLower, "vbaproject.bin") && !f.HasMacros {
			f.HasMacros = true
			f.RiskScore += 45
			f.Reasons = append(f.Reasons, "Proyecto de macros VBA embebido en OOXML (vbaProject.bin)")
		}

		ext := strings.ToLower(filepath.Ext(nameLower))
		isDangerousInner := highRiskAttachmentExts[ext] || hasDoubleExtension(filepath.Base(nameLower))
		if isDangerousInner {
			f.InnerDangerousFiles = append(f.InnerDangerousFiles, zf.Name)
			if len(f.InnerDangerousFiles) == 1 {
				f.RiskScore += 65
				f.Reasons = append(f.Reasons, "Contiene archivo peligroso dentro del ZIP: "+zf.Name)
			}
		}

		if zf.Flags&0x1 == 0 && (isDangerousInner || strings.HasSuffix(nameLower, ".rels")) && zf.UncompressedSize64 <= maxInnerEntryRead {
			rc, err := zf.Open()
			if err != nil {
				continue
			}
			innerBytes, rErr := io.ReadAll(io.LimitReader(rc, maxInnerEntryRead))
			_ = rc.Close()
			if rErr != nil {
				continue
			}
			if isDangerousInner {
				h := sha256.Sum256(innerBytes)
				f.InnerHashes = append(f.InnerHashes, hex.EncodeToString(h[:]))
			}
			if strings.HasSuffix(nameLower, ".rels") && strings.Contains(strings.ToLower(string(innerBytes)), `targetmode="external"`) {
				f.RiskScore += 55
				f.Reasons = append(f.Reasons, "Referencia de plantilla externa en OOXML (TargetMode=External)")
			}
		}
	}
}

var phishingBodyMarkers = []string{
	"urgent action required", "verify your account", "account suspended",
	"password expires", "wire transfer", "gift cards",
	"acción urgente", "verifica tu cuenta", "cuenta suspendida",
	"factura vencida", "transferencia urgente", "restablecer contraseña",
}

// AnalyzeRawEmail parses an RFC 5322 email, inspecting authentication headers, spoofing,
// phishing body/URLs, and all MIME attachments (hashes, entropy, magic headers, macros, PDF, ZIP).
func AnalyzeRawEmail(raw []byte, filePath string) *EmailAnalysisResult {
	res := &EmailAnalysisResult{
		FilePath:  filePath,
		Severity:  "low",
		Verdict:   "allow",
		Timestamp: time.Now().Unix(),
	}
	if len(raw) == 0 {
		return res
	}
	if len(raw) > maxRawEmailBytes {
		raw = raw[:maxRawEmailBytes]
	}

	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		// Fallback: extract URLs from raw text if MIME parsing fails.
		res.ExtractedURLs = ExtractURLsFromText(string(raw))
		scoreEmailAggregate(res)
		return res
	}

	dec := new(mime.WordDecoder)
	decodeHeader := func(v string) string {
		if v == "" {
			return ""
		}
		if d, err := dec.DecodeHeader(v); err == nil {
			return d
		}
		return v
	}

	res.MessageID = strings.TrimSpace(msg.Header.Get("Message-ID"))
	res.From = decodeHeader(msg.Header.Get("From"))
	res.ReplyTo = decodeHeader(msg.Header.Get("Reply-To"))
	res.ReturnPath = decodeHeader(msg.Header.Get("Return-Path"))
	res.To = decodeHeader(msg.Header.Get("To"))
	res.Subject = decodeHeader(msg.Header.Get("Subject"))

	inspectEmailHeaders(msg.Header, res)

	urlSet := make(map[string]bool)
	addURL := func(u string) {
		if !urlSet[u] && len(res.ExtractedURLs) < 100 {
			urlSet[u] = true
			res.ExtractedURLs = append(res.ExtractedURLs, u)
		}
	}

	bodyBuf := new(strings.Builder)
	walkMIMEPart(msg.Header.Get("Content-Type"), msg.Header.Get("Content-Transfer-Encoding"), "", msg.Body, 0, res, bodyBuf, addURL)

	bodyText := bodyBuf.String()
	for _, u := range ExtractURLsFromText(bodyText) {
		addURL(u)
	}
	inspectEmailBody(bodyText, res)
	scoreEmailAggregate(res)
	return res
}

func inspectEmailHeaders(h mail.Header, res *EmailAnalysisResult) {
	authResults := strings.ToLower(strings.Join(h["Authentication-Results"], " "))
	receivedSPF := strings.ToLower(strings.Join(h["Received-Spf"], " ") + " " + strings.Join(h["Received-SPF"], " "))
	combinedAuth := authResults + " " + receivedSPF

	switch {
	case strings.Contains(combinedAuth, "spf=fail"):
		res.SPFStatus = "fail"
		res.RiskScore += 30
		res.SpoofingIndicators = append(res.SpoofingIndicators, "SPF fail")
		res.Reasons = append(res.Reasons, "Fallo de autenticación SPF (spf=fail)")
	case strings.Contains(combinedAuth, "spf=softfail"):
		res.SPFStatus = "softfail"
		res.RiskScore += 15
		res.SpoofingIndicators = append(res.SpoofingIndicators, "SPF softfail")
		res.Reasons = append(res.Reasons, "SPF softfail detectado")
	case strings.Contains(combinedAuth, "spf=pass"):
		res.SPFStatus = "pass"
	}

	if strings.Contains(combinedAuth, "dkim=fail") {
		res.DKIMStatus = "fail"
		res.RiskScore += 25
		res.SpoofingIndicators = append(res.SpoofingIndicators, "DKIM fail")
		res.Reasons = append(res.Reasons, "Fallo de firma DKIM (dkim=fail)")
	} else if strings.Contains(combinedAuth, "dkim=pass") {
		res.DKIMStatus = "pass"
	}

	if strings.Contains(combinedAuth, "dmarc=fail") {
		res.DMARCStatus = "fail"
		res.RiskScore += 35
		res.SpoofingIndicators = append(res.SpoofingIndicators, "DMARC fail")
		res.Reasons = append(res.Reasons, "Fallo de política DMARC (dmarc=fail)")
	} else if strings.Contains(combinedAuth, "dmarc=pass") {
		res.DMARCStatus = "pass"
	}

	fromAddr, fromDomain := extractPrimaryAddress(res.From)
	if res.ReplyTo != "" {
		_, replyDomain := extractPrimaryAddress(res.ReplyTo)
		if fromDomain != "" && replyDomain != "" && !strings.EqualFold(fromDomain, replyDomain) {
			res.RiskScore += 25
			res.SpoofingIndicators = append(res.SpoofingIndicators, "From/Reply-To domain mismatch")
			res.Reasons = append(res.Reasons, "Dominio de Reply-To ("+replyDomain+") no coincide con From ("+fromDomain+")")
		}
	}
	if res.ReturnPath != "" {
		_, rpDomain := extractPrimaryAddress(res.ReturnPath)
		if fromDomain != "" && rpDomain != "" && !strings.EqualFold(fromDomain, rpDomain) {
			res.RiskScore += 25
			res.SpoofingIndicators = append(res.SpoofingIndicators, "From/Return-Path domain mismatch")
			res.Reasons = append(res.Reasons, "Dominio de Return-Path ("+rpDomain+") no coincide con From ("+fromDomain+")")
		}
	}

	// Display-name spoofing: e.g. `"ceo@company.com" <attacker@evil.xyz>`
	if parsed, err := mail.ParseAddress(res.From); err == nil && parsed.Name != "" {
		for _, embedded := range emailAddrRe.FindAllString(parsed.Name, -1) {
			if !strings.EqualFold(embedded, fromAddr) {
				res.RiskScore += 40
				res.SpoofingIndicators = append(res.SpoofingIndicators, "Display-name spoofing")
				res.Reasons = append(res.Reasons, "Suplantación en nombre visible del remitente ("+embedded+" vs "+fromAddr+")")
				break
			}
		}
	}
}

func extractPrimaryAddress(headerVal string) (addr, domain string) {
	if parsed, err := mail.ParseAddress(headerVal); err == nil {
		addr = strings.ToLower(strings.TrimSpace(parsed.Address))
	} else {
		addr = strings.ToLower(strings.TrimSpace(emailAddrRe.FindString(headerVal)))
	}
	if at := strings.LastIndex(addr, "@"); at >= 0 {
		domain = NormalizeDomain(addr[at+1:])
	}
	return addr, domain
}

func walkMIMEPart(contentType, transferEnc, disposition string, r io.Reader, depth int, res *EmailAnalysisResult, bodyBuf *strings.Builder, addURL func(string)) {
	if depth > maxMIMEDepth {
		return
	}
	if contentType == "" {
		contentType = "text/plain"
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = "text/plain"
		params = map[string]string{}
	}
	mediaLower := strings.ToLower(mediaType)

	if strings.HasPrefix(mediaLower, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return
		}
		mr := multipart.NewReader(r, boundary)
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			walkMIMEPart(
				part.Header.Get("Content-Type"),
				part.Header.Get("Content-Transfer-Encoding"),
				part.Header.Get("Content-Disposition"),
				part,
				depth+1,
				res,
				bodyBuf,
				addURL,
			)
			_ = part.Close()
		}
		return
	}

	rawPart, err := io.ReadAll(io.LimitReader(r, maxRawEmailBytes))
	if err != nil || len(rawPart) == 0 {
		return
	}
	decoded := decodeMIMEBody(rawPart, transferEnc)

	filename := params["name"]
	if filename == "" && disposition != "" {
		if _, dispParams, dErr := mime.ParseMediaType(disposition); dErr == nil {
			filename = dispParams["filename"]
		}
	}
	if filename != "" {
		dec := new(mime.WordDecoder)
		if d, err := dec.DecodeHeader(filename); err == nil {
			filename = d
		}
	}

	isAttachment := filename != "" || strings.HasPrefix(strings.ToLower(disposition), "attachment") ||
		(!strings.HasPrefix(mediaLower, "text/") && mediaLower != "message/rfc822")

	if isAttachment && len(res.Attachments) < maxEmailAttachments {
		if filename == "" {
			filename = "attachment.bin"
		}
		finding := InspectAttachment(filename, mediaLower, decoded)
		res.Attachments = append(res.Attachments, finding)
		return
	}

	if strings.HasPrefix(mediaLower, "text/") {
		if bodyBuf.Len() < 2<<20 {
			bodyBuf.Write(decoded)
			bodyBuf.WriteByte('\n')
		}
	}
}

func decodeMIMEBody(data []byte, encoding string) []byte {
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		cleaned := bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, data)
		if out, err := base64.StdEncoding.DecodeString(string(cleaned)); err == nil {
			return out
		}
		if out, err := base64.RawStdEncoding.DecodeString(string(cleaned)); err == nil {
			return out
		}
	case "quoted-printable":
		if out, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(data))); err == nil {
			return out
		}
	}
	return data
}

func inspectEmailBody(body string, res *EmailAnalysisResult) {
	if body == "" {
		return
	}
	// HTML anchor href vs link text mismatch
	for _, m := range anchorPairRe.FindAllStringSubmatch(body, 32) {
		if len(m) < 3 {
			continue
		}
		_, hrefHost, okHref := NormalizeURL(m[1])
		visible := strings.TrimSpace(htmlTagRe.ReplaceAllString(m[2], ""))
		_, visHost, okVis := NormalizeURL(visible)
		if okHref && okVis && hrefHost != visHost {
			res.RiskScore += 45
			res.PhishingIndicators = append(res.PhishingIndicators, "Enlace HTML engañoso ("+visHost+" -> "+hrefHost+")")
			res.Reasons = append(res.Reasons, "Enlace HTML apunta a "+hrefHost+" pero muestra "+visHost)
			break
		}
	}

	// Credential form submission in email HTML
	if passInputRe.MatchString(body) && formActionRe.MatchString(body) {
		res.RiskScore += 45
		res.PhishingIndicators = append(res.PhishingIndicators, "Formulario de credenciales embebido en correo")
		res.Reasons = append(res.Reasons, "El correo contiene un formulario HTML con campo de contraseña")
	}

	// Phishing urgency / BEC markers in subject + body
	combinedLower := strings.ToLower(res.Subject + "\n" + body)
	hits := 0
	for _, marker := range phishingBodyMarkers {
		if strings.Contains(combinedLower, marker) {
			hits++
		}
	}
	if hits >= 2 {
		res.RiskScore += 25
		res.PhishingIndicators = append(res.PhishingIndicators, "Lenguaje de urgencia/phishing o BEC")
		res.Reasons = append(res.Reasons, "Múltiples indicadores textuales de phishing/BEC en asunto o cuerpo")
	} else if hits == 1 {
		res.RiskScore += 15
		res.PhishingIndicators = append(res.PhishingIndicators, "Indicador textual de phishing/urgencia")
	}

	// Evaluate extracted URL heuristics directly as well
	for _, rawURL := range res.ExtractedURLs {
		hScore, hReasons := EvaluateURLHeuristics(rawURL)
		if hScore >= 40 {
			res.RiskScore += min(hScore, 60)
			_, host, _ := NormalizeURL(rawURL)
			res.MaliciousURLs = append(res.MaliciousURLs, URLMatchSummary{
				URL:      rawURL,
				Domain:   host,
				Source:   "url_heuristic",
				Category: "phishing_url",
			})
			res.Reasons = append(res.Reasons, hReasons...)
			break
		}
	}
}

func scoreEmailAggregate(res *EmailAnalysisResult) {
	maxAttScore := 0
	for _, att := range res.Attachments {
		if att.RiskScore > maxAttScore {
			maxAttScore = att.RiskScore
		}
		if att.RiskScore >= 40 {
			for _, r := range att.Reasons {
				res.Reasons = append(res.Reasons, att.Filename+": "+r)
			}
		}
	}
	if maxAttScore > res.RiskScore {
		res.RiskScore = maxAttScore
	} else if maxAttScore >= 30 {
		res.RiskScore += maxAttScore / 2
	}

	if res.RiskScore > 100 {
		res.RiskScore = 100
	}
	switch {
	case res.RiskScore >= 85:
		res.Severity = "critical"
		res.Verdict = "block"
	case res.RiskScore >= 70:
		res.Severity = "high"
		res.Verdict = "block"
	case res.RiskScore >= 40:
		res.Severity = "medium"
		res.Verdict = "suspicious"
	default:
		res.Severity = "low"
		res.Verdict = "allow"
	}
}

// RecomputeEmailVerdict recalculates Severity and Verdict after server-side enrichment adds score/reasons.
func RecomputeEmailVerdict(res *EmailAnalysisResult) {
	if res == nil {
		return
	}
	if res.RiskScore > 100 {
		res.RiskScore = 100
	}
	switch {
	case res.RiskScore >= 85:
		res.Severity = "critical"
		res.Verdict = "block"
	case res.RiskScore >= 70:
		res.Severity = "high"
		res.Verdict = "block"
	case res.RiskScore >= 40:
		res.Severity = "medium"
		res.Verdict = "suspicious"
	default:
		res.Severity = "low"
		res.Verdict = "allow"
	}
}

// AnalyzeStandaloneAttachment wraps InspectAttachment into an EmailAnalysisResult
// for attachments dropped into mail client temp folders.
func AnalyzeStandaloneAttachment(filePath string, data []byte) *EmailAnalysisResult {
	finding := InspectAttachment(filepath.Base(filePath), "", data)
	res := &EmailAnalysisResult{
		FilePath:    filePath,
		Subject:     "Adjunto de correo: " + filepath.Base(filePath),
		Attachments: []AttachmentFinding{finding},
		RiskScore:   finding.RiskScore,
		Reasons:     append([]string(nil), finding.Reasons...),
		Timestamp:   time.Now().Unix(),
	}
	RecomputeEmailVerdict(res)
	return res
}

// URLHash returns the lowercase hex SHA-256 of a normalized URL (or normalized domain).
func URLHash(raw string) string {
	target := strings.TrimSpace(raw)
	if norm, _, ok := NormalizeURL(target); ok {
		target = norm
	} else if dom := NormalizeDomain(target); dom != "" {
		target = dom
	}
	if target == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(target))
	return hex.EncodeToString(sum[:])
}

// TyposquattingFinding describes a potential brand-impersonating lookalike domain.
type TyposquattingFinding struct {
	MatchedBrand        string `json:"matched_brand"`
	DomainLabel         string `json:"domain_label"`
	Distance            int    `json:"distance"`
	HomoglyphNormalized string `json:"homoglyph_normalized"`
	Reason              string `json:"reason"`
}

var protectedBrands = []string{
	"paypal", "microsoft", "office365", "google", "apple", "amazon",
	"dhl", "correos", "santander", "bbva", "caixabank", "bankinter",
	"aeat", "agenciatributaria", "netflix", "dropbox", "linkedin",
	"facebook", "instagram", "whatsapp", "icloud", "outlook", "github", "stripe",
}

var officialBrandDomains = map[string]bool{
	"paypal.com":           true,
	"microsoft.com":        true,
	"office.com":           true,
	"office365.com":        true,
	"google.com":           true,
	"apple.com":            true,
	"amazon.com":           true,
	"amazon.es":            true,
	"dhl.com":              true,
	"correos.es":           true,
	"santander.es":         true,
	"santander.com":        true,
	"bbva.es":              true,
	"bbva.com":             true,
	"caixabank.es":         true,
	"bankinter.com":        true,
	"agenciatributaria.es": true,
	"netflix.com":          true,
	"dropbox.com":          true,
	"linkedin.com":         true,
	"facebook.com":         true,
	"instagram.com":        true,
	"whatsapp.com":         true,
	"icloud.com":           true,
	"outlook.com":          true,
	"github.com":           true,
	"stripe.com":           true,
}

// DetectTyposquatting inspects a domain's registrable label for homoglyph/leetspeak
// or low-edit-distance impersonation of protected brands.
func DetectTyposquatting(domain string) *TyposquattingFinding {
	d := NormalizeDomain(domain)
	if d == "" || net.ParseIP(d) != nil {
		return nil
	}
	parts := strings.Split(d, ".")
	if len(parts) < 2 {
		return nil
	}
	regDomain := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if officialBrandDomains[d] || officialBrandDomains[regDomain] {
		return nil
	}
	label := parts[len(parts)-2]
	if len(label) < 3 {
		return nil
	}

	normVariants := homoglyphVariants(label)
	for _, brand := range protectedBrands {
		if label == brand {
			// Exact brand name on an unofficial TLD (e.g., paypal.tk)
			return &TyposquattingFinding{
				MatchedBrand:        brand,
				DomainLabel:         label,
				Distance:            0,
				HomoglyphNormalized: label,
				Reason:              "Nombre de marca protegida (" + brand + ") en dominio no oficial (" + regDomain + ")",
			}
		}
		for _, norm := range normVariants {
			if norm == brand {
				return &TyposquattingFinding{
					MatchedBrand:        brand,
					DomainLabel:         label,
					Distance:            0,
					HomoglyphNormalized: norm,
					Reason:              "Suplantación homográfica/leetspeak de " + brand + " (" + label + ")",
				}
			}
			for _, tok := range strings.Split(norm, "-") {
				if len(tok) >= 4 && tok == brand {
					return &TyposquattingFinding{
						MatchedBrand:        brand,
						DomainLabel:         label,
						Distance:            0,
						HomoglyphNormalized: norm,
						Reason:              "Suplantación de marca en dominio compuesto (" + brand + " en " + label + ")",
					}
				}
			}
		}
		// Check edit distance against the raw label and its primary normalized variant
		maxDist := 1
		if len(brand) >= 5 {
			maxDist = 2
		}
		bestDist := levenshteinDistance(label, brand)
		bestNorm := label
		for _, norm := range normVariants {
			if dist := levenshteinDistance(norm, brand); dist < bestDist {
				bestDist = dist
				bestNorm = norm
			}
		}
		if bestDist > 0 && bestDist <= maxDist {
			return &TyposquattingFinding{
				MatchedBrand:        brand,
				DomainLabel:         label,
				Distance:            bestDist,
				HomoglyphNormalized: bestNorm,
				Reason:              "Posible typosquatting de " + brand + " (distancia " + string(rune('0'+bestDist)) + " en " + label + ")",
			}
		}
	}
	return nil
}

func homoglyphVariants(s string) []string {
	r := strings.NewReplacer("0", "o", "3", "e", "5", "s", "4", "a", "rn", "m", "vv", "w")
	base := r.Replace(s)
	v1 := strings.ReplaceAll(base, "1", "l")
	v2 := strings.ReplaceAll(base, "1", "i")
	if v1 == v2 {
		return []string{v1}
	}
	return []string{v1, v2}
}

func levenshteinDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	curr := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		curr[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			m := prev[j] + 1
			if curr[j-1]+1 < m {
				m = curr[j-1] + 1
			}
			if prev[j-1]+cost < m {
				m = prev[j-1] + cost
			}
			curr[j] = m
		}
		prev, curr = curr, prev
	}
	return prev[lb]
}

var sensitiveQueryParams = map[string]bool{
	"token": true, "key": true, "apikey": true, "api_key": true,
	"auth": true, "session": true, "sid": true, "jwt": true,
	"password": true, "passwd": true, "pwd": true, "secret": true,
	"sig": true, "signature": true, "code": true, "cookie": true,
	"access_token": true, "id_token": true, "reset": true,
}

// IsSafeForExternalURLQuery verifies that a URL is public and contains no
// credentials, private hosts, or sensitive session/token query parameters before
// sending it to third-party reputation APIs.
func IsSafeForExternalURLQuery(rawURL string) (bool, string, string) {
	norm, host, ok := NormalizeURL(rawURL)
	if !ok {
		return false, "", "URL no válida o sin esquema http/https para consulta externa"
	}
	u, err := url.Parse(norm)
	if err != nil {
		return false, "", "URL no parseable"
	}
	if u.User != nil {
		return false, "", "URL contiene credenciales embebidas; consulta externa omitida por privacidad"
	}
	if host == "" || !strings.Contains(host, ".") || host == "localhost" ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".lan") || strings.HasSuffix(host, ".corp") ||
		strings.HasSuffix(host, ".home") {
		return false, "", "Dominio interno o local; consulta externa omitida por privacidad"
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return false, "", "Dirección IP privada/local; consulta externa omitida por privacidad"
		}
	}
	for k := range u.Query() {
		if sensitiveQueryParams[strings.ToLower(strings.TrimSpace(k))] {
			return false, "", "URL contiene parámetros sensibles (token/sesión/credenciales); consulta externa omitida por privacidad"
		}
	}
	return true, norm, ""
}

var highRiskURLProcesses = map[string]bool{
	"powershell.exe": true, "pwsh.exe": true, "cmd.exe": true, "mshta.exe": true,
	"wscript.exe": true, "cscript.exe": true, "certutil.exe": true, "bitsadmin.exe": true,
	"rundll32.exe": true, "regsvr32.exe": true, "curl.exe": true, "curl": true,
	"wget": true, "python.exe": true, "python": true, "python3": true,
	"bash": true, "sh": true,
}

var standardBrowserProcesses = map[string]bool{
	"chrome.exe": true, "msedge.exe": true, "firefox.exe": true, "brave.exe": true,
	"opera.exe": true, "iexplore.exe": true, "chromium": true, "firefox": true,
	"google-chrome": true, "safari": true,
}

// ClassifyURLProcess classifies the originating process as a high-risk scripting/LOLBin
// tool or a standard web browser for URL context correlation.
func ClassifyURLProcess(processName string) (highRisk bool, isBrowser bool) {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(processName), `\`, "/")))
	if base == "" || base == "." {
		return false, false
	}
	return highRiskURLProcesses[base], standardBrowserProcesses[base]
}
