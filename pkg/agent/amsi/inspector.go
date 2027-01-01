package amsi

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf16"
)

// ScanResult describes the outcome of multi-layer script de-obfuscation and AMSI inspection.
type ScanResult struct {
	Malicious     bool     `json:"malicious"`
	Score         int      `json:"score"`   // 0..100
	Verdict       string   `json:"verdict"` // clean | suspicious | malicious
	Reasons       []string `json:"reasons,omitempty"`
	MITRE         []string `json:"mitre,omitempty"`
	DecodedLayers int      `json:"decoded_layers"`
	MatchedRules  []string `json:"matched_rules,omitempty"`
	NativeAMSIHit bool     `json:"native_amsi_hit,omitempty"`
}

type rule struct {
	id     string
	label  string
	mitre  string
	weight int
	re     *regexp.Regexp
}

var (
	base64BlobRe = regexp.MustCompile(`[A-Za-z0-9+/]{32,}={0,2}`)
	encFlagRe    = regexp.MustCompile(`(?i)-(?:e|en|enc|enco|encodedcommand)\s+([A-Za-z0-9+/=]{16,})`)
	charCastRe   = regexp.MustCompile(`(?i)\[char\]\s*(0x[0-9a-f]+|\d+)`)
	tickRe       = regexp.MustCompile("`([a-zA-Z0-9])")
	caretRe      = regexp.MustCompile(`\^([a-zA-Z0-9/\\.:_-])`)

	scriptRules = []rule{
		{id: "amsi-bypass-buffer", label: "AMSI buffer bypass attempt", mitre: "T1562.001", weight: 55, re: regexp.MustCompile(`(?i)(amsiscanbuffer|amsiinitfailed|amsiutils|amsicontext|0x80070057)`)},
		{id: "etw-patch", label: "ETW telemetry patching attempt", mitre: "T1562.006", weight: 55, re: regexp.MustCompile(`(?i)(etweventwrite|nttraceevent|etwti)`)},
		{id: "reflective-load", label: "Reflective in-memory assembly/PE load", mitre: "T1620", weight: 45, re: regexp.MustCompile(`(?i)(assembly\]::load|invoke-reflectivepeinjection|virtualalloc|virtualprotect|createthread)`)},
		{id: "cred-dump", label: "Credential dumping tool or API pattern", mitre: "T1003.001", weight: 60, re: regexp.MustCompile(`(?i)(invoke-mimikatz|sekurlsa|comsvcs(?:\.dll)?[,\s]+minidump|lsadump|procdump.*lsass)`)},
		{id: "download-cradle", label: "Remote download-and-execute cradle", mitre: "T1059.001", weight: 55, re: regexp.MustCompile(`(?is)(?:(?:downloadstring|downloaddata|downloadfile|invoke-webrequest|iwr\s+http).*(?:iex|invoke-expression|start-process)|(?:iex|invoke-expression)\s*[\(\s].*(?:downloadstring|downloaddata|downloadfile|invoke-webrequest|iwr\s+http))`)},
		{id: "iex-encoded", label: "Invoke-Expression with encoded payload", mitre: "T1027", weight: 40, re: regexp.MustCompile(`(?i)(frombase64string).*(iex|invoke-expression|assembly)`)},
		{id: "bash-revshell", label: "POSIX/bash reverse shell pattern", mitre: "T1059.004", weight: 60, re: regexp.MustCompile(`(?i)(/dev/tcp/\d|nc\s+-e\s+/bin/|bash\s+-i\s+>&|python[23]?\s+-c.*pty\.spawn|mkfifo\s+/tmp/)`)},
		{id: "curl-pipe-sh", label: "Remote script piped directly to shell", mitre: "T1059.004", weight: 45, re: regexp.MustCompile(`(?i)(curl|wget)[^|\n]+\|\s*(?:sudo\s+)?(ba)?sh\b`)},
		{id: "b64-pipe-sh", label: "Base64 decoded payload piped to shell", mitre: "T1027", weight: 50, re: regexp.MustCompile(`(?i)base64\s+(?:-d|--decode)[^|\n]*\|\s*(?:sudo\s+)?(ba)?sh\b`)},
		{id: "shadow-delete", label: "Shadow copy or backup destruction", mitre: "T1490", weight: 65, re: regexp.MustCompile(`(?i)(vssadmin\s+delete\s+shadows|win32_shadowcopy.*delete|wbadmin\s+delete\s+catalog|bcdedit.*recoveryenabled\s+no)`)},
		{id: "defender-disable", label: "Security tool tampering command", mitre: "T1562.001", weight: 55, re: regexp.MustCompile(`(?i)(set-mppreference.*disablerealtimemonitoring\s+\$?true|uninstall-windowsfeature.*defender)`)},
	}
)

// Inspector performs multi-layer de-obfuscation and optional native Windows AMSI scanning.
type Inspector struct {
	MaxLayers int
	UseNative bool
}

// NewInspector returns an Inspector with default production settings.
func NewInspector() *Inspector {
	return &Inspector{
		MaxLayers: 3,
		UseNative: true,
	}
}

// Inspect normalizes, recursively decodes, and scores a script or command line.
func (ins *Inspector) Inspect(contentName, script string) ScanResult {
	res := ScanResult{Verdict: "clean"}
	if strings.TrimSpace(script) == "" {
		return res
	}
	maxLayers := ins.MaxLayers
	if maxLayers <= 0 {
		maxLayers = 3
	}

	seen := map[string]bool{script: true}
	queue := []string{script}
	layer := 0

	for len(queue) > 0 && layer < maxLayers {
		var next []string
		for _, item := range queue {
			for _, dec := range deobfuscateOnce(item) {
				if dec == "" || seen[dec] {
					continue
				}
				seen[dec] = true
				next = append(next, dec)
			}
		}
		if len(next) > 0 {
			layer++
			queue = next
		} else {
			break
		}
	}
	res.DecodedLayers = layer

	var corpusBuilder strings.Builder
	for s := range seen {
		corpusBuilder.WriteString(s)
		corpusBuilder.WriteByte('\n')
	}
	corpus := corpusBuilder.String()

	matchedRule := map[string]bool{}
	mitreSet := map[string]bool{}
	for _, r := range scriptRules {
		if r.re.MatchString(corpus) && !matchedRule[r.id] {
			matchedRule[r.id] = true
			res.Score += r.weight
			res.MatchedRules = append(res.MatchedRules, r.id)
			res.Reasons = append(res.Reasons, r.label)
			if r.mitre != "" && !mitreSet[r.mitre] {
				mitreSet[r.mitre] = true
				res.MITRE = append(res.MITRE, r.mitre)
			}
		}
	}

	if ins.UseNative {
		if hit, reason := nativeAMSIScan(contentName, script); hit {
			res.NativeAMSIHit = true
			res.Score += 70
			res.MatchedRules = append(res.MatchedRules, "windows-amsi-native")
			if reason != "" {
				res.Reasons = append(res.Reasons, reason)
			}
		}
	}

	if res.Score > 100 {
		res.Score = 100
	}
	switch {
	case res.Score >= 50:
		res.Malicious = true
		res.Verdict = "malicious"
	case res.Score >= 30:
		res.Verdict = "suspicious"
	default:
		res.Verdict = "clean"
	}
	return res
}

func deobfuscateOnce(input string) []string {
	var out []string

	// 1. Strip PowerShell backticks and CMD carets.
	cleaned := tickRe.ReplaceAllString(input, "$1")
	cleaned = caretRe.ReplaceAllString(cleaned, "$1")
	if cleaned != input {
		out = append(out, cleaned)
	}

	// 2. URL decode when percent-encoding is present.
	if strings.Contains(input, "%") {
		if dec, err := url.QueryUnescape(input); err == nil && dec != input && isMostlyPrintable(dec) {
			out = append(out, dec)
		}
	}

	// 3. Explicit PowerShell -EncodedCommand blobs (UTF-16LE).
	for _, m := range encFlagRe.FindAllStringSubmatch(input, 4) {
		if dec := decodeBase64UTF16OrUTF8(m[1]); dec != "" {
			out = append(out, dec)
		}
	}

	// 4. Generic base64 blobs inside scripts.
	for _, blob := range base64BlobRe.FindAllString(input, 6) {
		if dec := decodeBase64UTF16OrUTF8(blob); dec != "" {
			out = append(out, dec)
		}
	}

	// 5. Simple [char]0x41 / [char]65 arrays.
	if strings.Contains(strings.ToLower(input), "[char]") {
		matches := charCastRe.FindAllStringSubmatch(input, 64)
		if len(matches) >= 3 {
			var sb strings.Builder
			for _, m := range matches {
				if val := parseCharCode(m[1]); val >= 32 && val <= 126 {
					sb.WriteByte(byte(val))
				}
			}
			if sb.Len() >= 3 {
				out = append(out, sb.String())
			}
		}
	}

	return out
}

func decodeBase64UTF16OrUTF8(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil || len(raw) == 0 {
			return ""
		}
	}
	// Detect UTF-16LE (common for PowerShell -EncodedCommand: ASCII bytes interleaved with 0x00).
	if len(raw) >= 4 && len(raw)%2 == 0 {
		zeros := 0
		for i := 1; i < len(raw); i += 2 {
			if raw[i] == 0 {
				zeros++
			}
		}
		if zeros >= len(raw)/4 {
			u16 := make([]uint16, len(raw)/2)
			for i := 0; i < len(u16); i++ {
				u16[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
			}
			dec := string(utf16.Decode(u16))
			if isMostlyPrintable(dec) {
				return dec
			}
		}
	}
	dec := string(raw)
	if isMostlyPrintable(dec) {
		return dec
	}
	return ""
}

func isMostlyPrintable(s string) bool {
	if len(s) == 0 {
		return false
	}
	printable := 0
	for _, r := range s {
		if (r >= 32 && r <= 126) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	return float64(printable)/float64(len([]rune(s))) >= 0.85
}

func parseCharCode(tok string) int {
	tok = strings.ToLower(strings.TrimSpace(tok))
	val := 0
	if strings.HasPrefix(tok, "0x") {
		for _, c := range tok[2:] {
			val *= 16
			switch {
			case c >= '0' && c <= '9':
				val += int(c - '0')
			case c >= 'a' && c <= 'f':
				val += int(c-'a') + 10
			default:
				return -1
			}
		}
		return val
	}
	for _, c := range tok {
		if c < '0' || c > '9' {
			return -1
		}
		val = val*10 + int(c-'0')
	}
	return val
}
