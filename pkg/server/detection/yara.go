package detection

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// YaraMatch represents a YARA rule that matched a scanned buffer or file.
type YaraMatch struct {
	RuleName   string            `json:"rule_name"`
	ThreatName string            `json:"threat_name,omitempty"`
	Severity   string            `json:"severity,omitempty"`
	Meta       map[string]string `json:"meta,omitempty"`
}

type yaraString struct {
	id     string
	ascii  []byte
	wide   []byte
	hexPat []int // -1 represents wildcard ??
	nocase bool
}

type yaraRule struct {
	name      string
	meta      map[string]string
	strings   []yaraString
	condition string
}

// YaraEngine evaluates files and byte buffers against YARA rules in pure Go.
type YaraEngine struct {
	rules []yaraRule
}

// LoadYaraDir loads all .yar and .yara files from dir.
func LoadYaraDir(dir string) (*YaraEngine, error) {
	eng := &YaraEngine{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".yar" && ext != ".yara" {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		eng.rules = append(eng.rules, parseYaraFile(string(data))...)
		return nil
	})
	return eng, err
}

// RuleCount returns the number of loaded YARA rules.
func (e *YaraEngine) RuleCount() int {
	if e == nil {
		return 0
	}
	return len(e.rules)
}

// ScanFile reads path and scans its contents against all loaded YARA rules.
func (e *YaraEngine) ScanFile(path string) ([]YaraMatch, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return e.ScanBytes(data), nil
}

// ScanBytes evaluates all loaded YARA rules against data.
func (e *YaraEngine) ScanBytes(data []byte) []YaraMatch {
	if e == nil || len(e.rules) == 0 {
		return nil
	}
	var matches []YaraMatch
	for _, r := range e.rules {
		if r.matches(data) {
			matches = append(matches, YaraMatch{
				RuleName:   r.name,
				ThreatName: r.meta["threat_name"],
				Severity:   r.meta["severity"],
				Meta:       r.meta,
			})
		}
	}
	return matches
}

func (r *yaraRule) matches(data []byte) bool {
	if len(r.strings) == 0 {
		return false
	}
	matched := make(map[string]bool, len(r.strings))
	hitCount := 0
	for _, s := range r.strings {
		if s.matchBytes(data) {
			matched[s.id] = true
			hitCount++
		}
	}

	cond := strings.TrimSpace(strings.ToLower(r.condition))
	switch {
	case cond == "" || cond == "all of them":
		return hitCount == len(r.strings)
	case cond == "any of them":
		return hitCount > 0
	case strings.HasSuffix(cond, " of them"):
		nStr := strings.TrimSpace(strings.TrimSuffix(cond, " of them"))
		if n, err := strconv.Atoi(nStr); err == nil {
			return hitCount >= n
		}
	}

	// Simple boolean expressions referencing $id
	if strings.Contains(cond, " or ") {
		for _, part := range strings.Split(cond, " or ") {
			if evalSimpleTerm(strings.TrimSpace(part), matched) {
				return true
			}
		}
		return false
	}
	if strings.Contains(cond, " and ") {
		for _, part := range strings.Split(cond, " and ") {
			if !evalSimpleTerm(strings.TrimSpace(part), matched) {
				return false
			}
		}
		return true
	}
	return evalSimpleTerm(cond, matched)
}

func evalSimpleTerm(term string, matched map[string]bool) bool {
	term = strings.Trim(term, "() ")
	if strings.HasPrefix(term, "not ") {
		return !matched[strings.TrimSpace(strings.TrimPrefix(term, "not "))]
	}
	if strings.HasPrefix(term, "$") {
		return matched[term]
	}
	return false
}

func (s *yaraString) matchBytes(data []byte) bool {
	if len(s.hexPat) > 0 {
		return matchHexPattern(data, s.hexPat)
	}
	if len(s.ascii) > 0 && containsBytes(data, s.ascii, s.nocase) {
		return true
	}
	if len(s.wide) > 0 && containsBytes(data, s.wide, s.nocase) {
		return true
	}
	return false
}

func containsBytes(haystack, needle []byte, nocase bool) bool {
	if !nocase {
		return bytes.Contains(haystack, needle)
	}
	return bytes.Contains(bytes.ToLower(haystack), bytes.ToLower(needle))
}

func matchHexPattern(data []byte, pat []int) bool {
	if len(pat) == 0 || len(data) < len(pat) {
		return false
	}
	limit := len(data) - len(pat)
	for i := 0; i <= limit; i++ {
		ok := true
		for j, p := range pat {
			if p >= 0 && int(data[i+j]) != p {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

var ruleHeaderRe = regexp.MustCompile(`(?m)^\s*(?:private\s+|global\s+)?rule\s+([A-Za-z0-9_]+)`)

func parseYaraFile(src string) []yaraRule {
	locs := ruleHeaderRe.FindAllStringSubmatchIndex(src, -1)
	if len(locs) == 0 {
		return nil
	}
	var rules []yaraRule
	for i, loc := range locs {
		name := src[loc[2]:loc[3]]
		start := loc[1]
		end := len(src)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		if r, ok := parseRuleBody(name, src[start:end]); ok {
			rules = append(rules, r)
		}
	}
	return rules
}

func parseRuleBody(name, body string) (yaraRule, bool) {
	openIdx := strings.IndexByte(body, '{')
	closeIdx := strings.LastIndexByte(body, '}')
	if openIdx < 0 || closeIdx <= openIdx {
		return yaraRule{}, false
	}
	inner := body[openIdx+1 : closeIdx]
	rule := yaraRule{name: name, meta: map[string]string{}}

	section := ""
	for _, rawLine := range strings.Split(inner, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		switch strings.ToLower(line) {
		case "meta:":
			section = "meta"
			continue
		case "strings:":
			section = "strings"
			continue
		case "condition:":
			section = "condition"
			continue
		}
		switch section {
		case "meta":
			if k, v, ok := strings.Cut(line, "="); ok {
				rule.meta[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
			}
		case "strings":
			if ys, ok := parseYaraStringLine(line); ok {
				rule.strings = append(rule.strings, ys)
			}
		case "condition":
			if rule.condition != "" {
				rule.condition += " "
			}
			rule.condition += line
		}
	}
	return rule, len(rule.strings) > 0
}

func parseYaraStringLine(line string) (yaraString, bool) {
	id, rest, ok := strings.Cut(line, "=")
	if !ok {
		return yaraString{}, false
	}
	id = strings.ToLower(strings.TrimSpace(id))
	rest = strings.TrimSpace(rest)
	ys := yaraString{id: id}

	if strings.HasPrefix(rest, "{") {
		if end := strings.IndexByte(rest, '}'); end > 0 {
			ys.hexPat = parseHexString(rest[1:end])
			return ys, len(ys.hexPat) > 0
		}
		return yaraString{}, false
	}

	if strings.HasPrefix(rest, `"`) {
		val, mods, ok := extractQuoted(rest)
		if !ok {
			return yaraString{}, false
		}
		lowerMods := strings.ToLower(mods)
		ys.nocase = strings.Contains(lowerMods, "nocase")
		hasWide := strings.Contains(lowerMods, "wide")
		hasASCII := strings.Contains(lowerMods, "ascii") || !hasWide
		if hasASCII {
			ys.ascii = []byte(val)
		}
		if hasWide {
			ys.wide = encodeUTF16LE(val)
		}
		return ys, true
	}
	return yaraString{}, false
}

func extractQuoted(s string) (val, rest string, ok bool) {
	var b strings.Builder
	escaped := false
	for i := 1; i < len(s); i++ {
		c := s[i]
		if escaped {
			switch c {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			default:
				b.WriteByte(c)
			}
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			return b.String(), s[i+1:], true
		}
		b.WriteByte(c)
	}
	return "", "", false
}

func encodeUTF16LE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, len(u16)*2)
	for i, v := range u16 {
		out[i*2] = byte(v)
		out[i*2+1] = byte(v >> 8)
	}
	return out
}

func parseHexString(s string) []int {
	tokens := strings.Fields(s)
	pat := make([]int, 0, len(tokens))
	for _, tok := range tokens {
		if tok == "??" || tok == "?" {
			pat = append(pat, -1)
			continue
		}
		b, err := hex.DecodeString(fmt.Sprintf("%02s", tok))
		if err != nil || len(b) != 1 {
			continue
		}
		pat = append(pat, int(b[0]))
	}
	return pat
}
