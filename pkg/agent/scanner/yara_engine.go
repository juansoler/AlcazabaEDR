package scanner

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf16"
)

const (
	defaultMaxScanBytes     int64 = 32 << 20 // 32 MiB
	maxPureGoRuleFileBytes  int64 = 1 << 20  // 1 MiB (skip monolithic bundles in linear pure-Go engine)
	maxZipEntries                 = 32
	maxZipEntryBytes        int64 = 8 << 20  // 8 MiB per entry
	maxZipTotalExtractBytes int64 = 16 << 20 // 16 MiB total across archive
)

// RuleScanner is a pure-Go YARA rule evaluator that supports the rule, meta,
// strings (text with ascii/wide/nocase/fullword and hex patterns with
// wildcards/jumps), and condition constructs used in the Sentinel rule set.
type RuleScanner struct {
	maxFileBytes int64
	mu           sync.RWMutex
	rules        []compiledRule
}

// NewRuleScanner creates a pure-Go YARA scanner bounded by maxFileBytes.
func NewRuleScanner(maxFileBytes int64) *RuleScanner {
	if maxFileBytes <= 0 {
		maxFileBytes = defaultMaxScanBytes
	}
	return &RuleScanner{
		maxFileBytes: maxFileBytes,
	}
}

// EngineName identifies this backend.
func (s *RuleScanner) EngineName() string {
	return "pure-go"
}

// Enabled reports whether at least one YARA rule is loaded.
func (s *RuleScanner) Enabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.rules) > 0
}

// RuleCount returns the number of compiled YARA rules loaded.
func (s *RuleScanner) RuleCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.rules)
}

// Close releases loaded rules.
func (s *RuleScanner) Close() error {
	s.mu.Lock()
	s.rules = nil
	s.mu.Unlock()
	return nil
}

// LoadDir walks dir recursively and compiles all .yar / .yara files.
// Unsupported or malformed individual rules are skipped without failing the load.
func (s *RuleScanner) LoadDir(dir string) (loaded int, skipped int, err error) {
	if _, statErr := os.Stat(dir); statErr != nil {
		return 0, 0, statErr
	}
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".yar" && ext != ".yara" {
			return nil
		}
		if info, infoErr := d.Info(); infoErr == nil && info.Size() > maxPureGoRuleFileBytes {
			skipped++
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		rel, relErr := filepath.Rel(dir, path)
		if relErr != nil {
			rel = d.Name()
		}
		l, sk := s.LoadRuleBytes(filepath.ToSlash(rel), data)
		loaded += l
		skipped += sk
		return nil
	})
	return loaded, skipped, err
}

// LoadRuleBytes parses and appends YARA rules from a raw .yar file buffer.
func (s *RuleScanner) LoadRuleBytes(namespace string, content []byte) (loaded int, skipped int) {
	parsed, sk := parseYaraFile(namespace, string(content))
	if len(parsed) > 0 {
		s.mu.Lock()
		s.rules = append(s.rules, parsed...)
		s.mu.Unlock()
		loaded = len(parsed)
	}
	return loaded, sk
}

// ScanFile reads path and evaluates all loaded YARA rules against its contents.
// If path is a ZIP archive, bounded decompression inspects inner entries too.
func (s *RuleScanner) ScanFile(ctx context.Context, path string) ([]Match, error) {
	return scanFileWith(ctx, path, s.maxFileBytes, s.ScanBytes)
}

func scanFileWith(
	ctx context.Context,
	path string,
	maxFileBytes int64,
	scanBytes func(context.Context, []byte) ([]Match, error),
) ([]Match, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if maxFileBytes <= 0 {
		maxFileBytes = defaultMaxScanBytes
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > maxFileBytes {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	matches, err := scanBytes(ctx, data)
	if err != nil {
		return matches, err
	}
	if isZipPayload(path, data) {
		budget := maxZipTotalExtractBytes
		zipMatches := scanZipBytesWith(ctx, data, 0, &budget, scanBytes)
		matches = deduplicateMatches(append(matches, zipMatches...))
	}
	return matches, nil
}

func isZipPayload(path string, data []byte) bool {
	if len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03 && data[3] == 0x04 {
		return true
	}
	return strings.EqualFold(filepath.Ext(path), ".zip")
}

func scanZipBytesWith(
	ctx context.Context,
	data []byte,
	depth int,
	budget *int64,
	scanBytes func(context.Context, []byte) ([]Match, error),
) []Match {
	if depth > 1 || *budget <= 0 || len(data) < 4 {
		return nil
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	var out []Match
	inspected := 0
	for _, f := range zr.File {
		if ctx.Err() != nil || inspected >= maxZipEntries || *budget <= 0 {
			break
		}
		if f.FileInfo().IsDir() || f.UncompressedSize64 == 0 || f.UncompressedSize64 > uint64(maxZipEntryBytes) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		limit := maxZipEntryBytes
		if *budget < limit {
			limit = *budget
		}
		entryBytes, readErr := io.ReadAll(io.LimitReader(rc, limit+1))
		rc.Close()
		inspected++
		if readErr != nil || int64(len(entryBytes)) > limit {
			continue
		}
		*budget -= int64(len(entryBytes))

		mList, _ := scanBytes(ctx, entryBytes)
		for _, m := range mList {
			metaCopy := make(map[string]string, len(m.Meta)+1)
			for k, v := range m.Meta {
				metaCopy[k] = v
			}
			metaCopy["archive_entry"] = f.Name
			m.Meta = metaCopy
			out = append(out, m)
		}
		if depth == 0 && isZipPayload(f.Name, entryBytes) {
			out = append(out, scanZipBytesWith(ctx, entryBytes, depth+1, budget, scanBytes)...)
		}
	}
	return out
}

func deduplicateMatches(in []Match) []Match {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]bool, len(in))
	out := make([]Match, 0, len(in))
	for _, m := range in {
		if !seen[m.Rule] {
			seen[m.Rule] = true
			out = append(out, m)
		}
	}
	return out
}

// ScanBytes evaluates all loaded YARA rules against an in-memory byte slice.
func (s *RuleScanner) ScanBytes(ctx context.Context, data []byte) ([]Match, error) {
	if len(data) == 0 {
		return nil, nil
	}
	s.mu.RLock()
	rules := s.rules
	s.mu.RUnlock()
	if len(rules) == 0 {
		return nil, nil
	}

	var matches []Match
	var lowerCache []byte
	for i := range rules {
		if ctx.Err() != nil {
			return matches, ctx.Err()
		}
		r := &rules[i]
		if r.needsLower && lowerCache == nil {
			lowerCache = bytes.ToLower(data)
		}
		if r.match(data, lowerCache) {
			matches = append(matches, Match{
				Rule:      r.name,
				Namespace: r.namespace,
				Tags:      r.tags,
				Meta:      r.meta,
			})
		}
	}
	return matches, nil
}

// --- Internal representation & evaluator --------------------------------------

type compiledRule struct {
	name       string
	namespace  string
	tags       []string
	meta       map[string]string
	strings    map[string]*yaraString
	stringList []*yaraString
	cond       condNode
	needsLower bool
}

func (r *compiledRule) match(data, lower []byte) bool {
	if r.cond == nil {
		return false
	}
	ctx := &evalCtx{
		data:  data,
		lower: lower,
		rule:  r,
		hits:  make(map[string]int, len(r.strings)),
	}
	return r.cond.evalBool(ctx)
}

type evalCtx struct {
	data  []byte
	lower []byte
	rule  *compiledRule
	hits  map[string]int
}

func (e *evalCtx) countMatches(id string, maxNeed int) int {
	if v, ok := e.hits[id]; ok {
		return v
	}
	ys := e.rule.strings[id]
	if ys == nil {
		e.hits[id] = 0
		return 0
	}
	c := ys.count(e.data, e.lower, maxNeed)
	e.hits[id] = c
	return c
}

type yaraString struct {
	id       string
	nocase   bool
	fullword bool
	variants []stringVariant
}

type stringVariant struct {
	exact []byte
	lower []byte // pre-lowercased when nocase=true
	hex   []hexToken
}

type hexToken struct {
	wildcard bool
	mask     byte
	val      byte
	jumpMin  int
	jumpMax  int
	isJump   bool
}

func (ys *yaraString) count(data, lower []byte, maxNeed int) int {
	total := 0
	for i := range ys.variants {
		v := &ys.variants[i]
		c := v.count(data, lower, ys.nocase, ys.fullword, maxNeed-total)
		total += c
		if maxNeed > 0 && total >= maxNeed {
			return total
		}
	}
	return total
}

func (v *stringVariant) count(data, lower []byte, nocase, fullword bool, limit int) int {
	if len(v.exact) > 0 {
		haystack := data
		needle := v.exact
		if nocase && len(v.lower) > 0 && lower != nil {
			haystack = lower
			needle = v.lower
		}
		if len(needle) > len(haystack) {
			return 0
		}
		count := 0
		idx := 0
		for idx <= len(haystack)-len(needle) {
			pos := bytes.Index(haystack[idx:], needle)
			if pos < 0 {
				break
			}
			abs := idx + pos
			if !fullword || isFullwordAt(data, abs, abs+len(needle)) {
				count++
				if limit > 0 && count >= limit {
					return count
				}
			}
			idx = abs + 1
		}
		return count
	}
	if len(v.hex) > 0 {
		return countHexMatches(data, v.hex, limit)
	}
	return 0
}

func isFullwordAt(data []byte, start, end int) bool {
	if start > 0 && isWordByte(data[start-1]) {
		return false
	}
	if end < len(data) && isWordByte(data[end]) {
		return false
	}
	return true
}

func isWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func countHexMatches(data []byte, tokens []hexToken, limit int) int {
	if len(tokens) == 0 {
		return 0
	}
	count := 0
	for i := 0; i < len(data); i++ {
		if matchHexAt(data, i, tokens, 0) {
			count++
			if limit > 0 && count >= limit {
				return count
			}
		}
	}
	return count
}

func matchHexAt(data []byte, pos int, tokens []hexToken, ti int) bool {
	for ti < len(tokens) {
		tok := tokens[ti]
		if tok.isJump {
			maxJ := tok.jumpMax
			if pos+maxJ > len(data) {
				maxJ = len(data) - pos
			}
			for j := tok.jumpMin; j <= maxJ; j++ {
				if matchHexAt(data, pos+j, tokens, ti+1) {
					return true
				}
			}
			return false
		}
		if pos >= len(data) {
			return false
		}
		if !tok.wildcard {
			if (data[pos] & tok.mask) != tok.val {
				return false
			}
		}
		pos++
		ti++
	}
	return true
}

// --- Parser -----------------------------------------------------------------

func parseYaraFile(namespace, src string) ([]compiledRule, int) {
	cleaned := stripYaraComments(src)
	var compiled []compiledRule
	skipped := 0

	i := 0
	n := len(cleaned)
	for i < n {
		// Find next "rule" keyword at token boundary
		idx := findKeyword(cleaned, i, "rule")
		if idx < 0 {
			break
		}
		pos := idx + 4
		for pos < n && unicode.IsSpace(rune(cleaned[pos])) {
			pos++
		}
		nameStart := pos
		for pos < n && isIdentChar(cleaned[pos]) {
			pos++
		}
		ruleName := cleaned[nameStart:pos]
		if ruleName == "" {
			i = idx + 4
			continue
		}

		// Parse optional tags before '{'
		braceStart := strings.IndexByte(cleaned[pos:], '{')
		if braceStart < 0 {
			break
		}
		headerRest := strings.TrimSpace(cleaned[pos : pos+braceStart])
		var tags []string
		if strings.HasPrefix(headerRest, ":") {
			for _, t := range strings.Fields(headerRest[1:]) {
				if t != "" {
					tags = append(tags, t)
				}
			}
		}

		bodyStart := pos + braceStart + 1
		bodyEnd, ok := findMatchingBrace(cleaned, pos+braceStart)
		if !ok {
			skipped++
			break
		}
		body := cleaned[bodyStart:bodyEnd]
		i = bodyEnd + 1

		rule, compileOK := compileRule(ruleName, namespace, tags, body)
		if !compileOK {
			skipped++
			continue
		}
		compiled = append(compiled, rule)
	}
	return compiled, skipped
}

func stripYaraComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	inStr := false
	escaped := false
	inLineComment := false
	inBlockComment := false

	for i := 0; i < len(src); i++ {
		c := src[i]
		if inLineComment {
			if c == '\n' {
				inLineComment = false
				b.WriteByte('\n')
			}
			continue
		}
		if inBlockComment {
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				inBlockComment = false
				i++
			}
			continue
		}
		if inStr {
			b.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				inLineComment = true
				i++
				continue
			}
			if src[i+1] == '*' {
				inBlockComment = true
				i++
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func findKeyword(s string, start int, kw string) int {
	n := len(s)
	inStr := false
	escaped := false
	for i := start; i <= n-len(kw); i++ {
		c := s[i]
		if inStr {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			continue
		}
		if strings.HasPrefix(s[i:], kw) {
			beforeOK := i == 0 || !isIdentChar(s[i-1])
			afterPos := i + len(kw)
			afterOK := afterPos == n || !isIdentChar(s[afterPos])
			if beforeOK && afterOK {
				return i
			}
		}
	}
	return -1
}

func findMatchingBrace(s string, openIdx int) (int, bool) {
	depth := 0
	inStr := false
	escaped := false
	for i := openIdx; i < len(s); i++ {
		c := s[i]
		if inStr {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			continue
		}
		if c == '{' {
			depth++
		} else if c == '}' {
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return -1, false
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func compileRule(name, namespace string, tags []string, body string) (compiledRule, bool) {
	rule := compiledRule{
		name:      name,
		namespace: namespace,
		tags:      tags,
		meta:      make(map[string]string),
		strings:   make(map[string]*yaraString),
	}

	sections := splitRuleSections(body)
	if condRaw, ok := sections["condition"]; !ok || strings.TrimSpace(condRaw) == "" {
		return rule, false
	}

	if metaRaw, ok := sections["meta"]; ok {
		parseMetaSection(metaRaw, rule.meta)
	}
	if strRaw, ok := sections["strings"]; ok {
		if !parseStringsSection(strRaw, &rule) {
			return rule, false
		}
	}

	condNode, ok := parseCondition(sections["condition"], &rule)
	if !ok {
		return rule, false
	}
	rule.cond = condNode
	return rule, true
}

func splitRuleSections(body string) map[string]string {
	type secPos struct {
		name string
		idx  int
		end  int
	}
	var found []secPos
	for _, sec := range []string{"meta:", "strings:", "condition:"} {
		idx := findSectionHeader(body, sec)
		if idx >= 0 {
			found = append(found, secPos{
				name: strings.TrimSuffix(sec, ":"),
				idx:  idx,
				end:  idx + len(sec),
			})
		}
	}
	// Sort by idx
	for i := 0; i < len(found); i++ {
		for j := i + 1; j < len(found); j++ {
			if found[j].idx < found[i].idx {
				found[i], found[j] = found[j], found[i]
			}
		}
	}
	out := make(map[string]string, len(found))
	for i, sp := range found {
		next := len(body)
		if i+1 < len(found) {
			next = found[i+1].idx
		}
		out[sp.name] = body[sp.end:next]
	}
	return out
}

func findSectionHeader(body, header string) int {
	inStr := false
	escaped := false
	for i := 0; i <= len(body)-len(header); i++ {
		c := body[i]
		if inStr {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			continue
		}
		if strings.HasPrefix(body[i:], header) {
			if i == 0 || unicode.IsSpace(rune(body[i-1])) {
				return i
			}
		}
	}
	return -1
}

func parseMetaSection(raw string, meta map[string]string) {
	lines := strings.Split(raw, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		v := strings.TrimSpace(line[eq+1:])
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			if unq, ok := unquoteYaraString(v[1 : len(v)-1]); ok {
				v = string(unq)
			}
		}
		meta[k] = v
	}
}

func parseStringsSection(raw string, rule *compiledRule) bool {
	i := 0
	n := len(raw)
	for i < n {
		for i < n && unicode.IsSpace(rune(raw[i])) {
			i++
		}
		if i >= n {
			break
		}
		if raw[i] != '$' {
			i++
			continue
		}
		idStart := i
		i++
		for i < n && isIdentChar(raw[i]) {
			i++
		}
		id := raw[idStart:i]
		for i < n && unicode.IsSpace(rune(raw[i])) {
			i++
		}
		if i >= n || raw[i] != '=' {
			return false
		}
		i++
		for i < n && unicode.IsSpace(rune(raw[i])) {
			i++
		}
		if i >= n {
			return false
		}

		ys := &yaraString{id: id}
		switch raw[i] {
		case '"':
			endIdx, decoded, ok := readQuotedLiteral(raw, i)
			if !ok {
				return false
			}
			i = endIdx
			mods, nextIdx := readModifiers(raw, i)
			i = nextIdx
			if mods["xor"] || mods["base64"] || mods["base64wide"] {
				return false
			}
			ys.nocase = mods["nocase"]
			ys.fullword = mods["fullword"]
			if ys.nocase {
				rule.needsLower = true
			}
			wantWide := mods["wide"]
			wantASCII := mods["ascii"] || !wantWide
			if wantASCII {
				v := stringVariant{exact: decoded}
				if ys.nocase {
					v.lower = bytes.ToLower(decoded)
				}
				ys.variants = append(ys.variants, v)
			}
			if wantWide {
				wideBytes := encodeUTF16LE(string(decoded))
				v := stringVariant{exact: wideBytes}
				if ys.nocase {
					v.lower = bytes.ToLower(wideBytes)
				}
				ys.variants = append(ys.variants, v)
			}

		case '{':
			closeBrace := strings.IndexByte(raw[i:], '}')
			if closeBrace < 0 {
				return false
			}
			hexBody := raw[i+1 : i+closeBrace]
			i = i + closeBrace + 1
			_, nextIdx := readModifiers(raw, i)
			i = nextIdx
			tokens, exactBytes, ok := parseHexPattern(hexBody)
			if !ok {
				return false
			}
			if len(exactBytes) > 0 {
				ys.variants = append(ys.variants, stringVariant{exact: exactBytes})
			} else {
				ys.variants = append(ys.variants, stringVariant{hex: tokens})
			}

		case '/':
			// Regex strings are not compiled in pure Go yet; skip this rule safely.
			return false

		default:
			return false
		}

		if existing, exists := rule.strings[id]; exists {
			existing.variants = append(existing.variants, ys.variants...)
		} else {
			rule.strings[id] = ys
			rule.stringList = append(rule.stringList, ys)
		}
	}
	return true
}

func readQuotedLiteral(s string, start int) (int, []byte, bool) {
	if start >= len(s) || s[start] != '"' {
		return start, nil, false
	}
	i := start + 1
	escaped := false
	for i < len(s) {
		c := s[i]
		if escaped {
			escaped = false
			i++
			continue
		}
		if c == '\\' {
			escaped = true
			i++
			continue
		}
		if c == '"' {
			decoded, ok := unquoteYaraString(s[start+1 : i])
			return i + 1, decoded, ok
		}
		i++
	}
	return start, nil, false
}

func unquoteYaraString(inner string) ([]byte, bool) {
	var out []byte
	for i := 0; i < len(inner); i++ {
		if inner[i] != '\\' {
			out = append(out, inner[i])
			continue
		}
		if i+1 >= len(inner) {
			return nil, false
		}
		i++
		switch inner[i] {
		case '\\':
			out = append(out, '\\')
		case '"':
			out = append(out, '"')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'x':
			if i+2 >= len(inner) {
				return nil, false
			}
			val, err := strconv.ParseUint(inner[i+1:i+3], 16, 8)
			if err != nil {
				return nil, false
			}
			out = append(out, byte(val))
			i += 2
		default:
			out = append(out, inner[i])
		}
	}
	return out, true
}

func readModifiers(s string, start int) (map[string]bool, int) {
	mods := make(map[string]bool)
	i := start
	for i < len(s) {
		for i < len(s) && unicode.IsSpace(rune(s[i])) {
			i++
		}
		if i >= len(s) || s[i] == '$' || !isIdentChar(s[i]) {
			break
		}
		wStart := i
		for i < len(s) && isIdentChar(s[i]) {
			i++
		}
		word := strings.ToLower(s[wStart:i])
		switch word {
		case "ascii", "wide", "nocase", "fullword", "xor", "base64", "base64wide", "private":
			mods[word] = true
		default:
			return mods, wStart
		}
	}
	return mods, i
}

func encodeUTF16LE(s string) []byte {
	runes := []rune(s)
	u16 := utf16.Encode(runes)
	out := make([]byte, len(u16)*2)
	for idx, v := range u16 {
		binary.LittleEndian.PutUint16(out[idx*2:], v)
	}
	return out
}

func parseHexPattern(body string) ([]hexToken, []byte, bool) {
	if strings.ContainsAny(body, "()") {
		// Alternations like ( AA | BB ) are skipped gracefully.
		return nil, nil, false
	}
	var tokens []hexToken
	var exact []byte
	allExact := true

	i := 0
	n := len(body)
	for i < n {
		if unicode.IsSpace(rune(body[i])) {
			i++
			continue
		}
		if body[i] == '[' {
			end := strings.IndexByte(body[i:], ']')
			if end < 0 {
				return nil, nil, false
			}
			jumpStr := strings.TrimSpace(body[i+1 : i+end])
			i = i + end + 1
			minJ, maxJ, ok := parseJump(jumpStr)
			if !ok {
				return nil, nil, false
			}
			allExact = false
			tokens = append(tokens, hexToken{isJump: true, jumpMin: minJ, jumpMax: maxJ})
			continue
		}
		if i+1 >= n {
			return nil, nil, false
		}
		hi := body[i]
		lo := body[i+1]
		i += 2
		if hi == '?' && lo == '?' {
			allExact = false
			tokens = append(tokens, hexToken{wildcard: true})
			continue
		}
		var mask, val byte
		if hi != '?' {
			hv, ok := hexNibble(hi)
			if !ok {
				return nil, nil, false
			}
			mask |= 0xF0
			val |= hv << 4
		} else {
			allExact = false
		}
		if lo != '?' {
			lv, ok := hexNibble(lo)
			if !ok {
				return nil, nil, false
			}
			mask |= 0x0F
			val |= lv
		} else {
			allExact = false
		}
		tokens = append(tokens, hexToken{mask: mask, val: val})
		if mask == 0xFF {
			exact = append(exact, val)
		}
	}
	if len(tokens) == 0 {
		return nil, nil, false
	}
	if allExact {
		return tokens, exact, true
	}
	return tokens, nil, true
}

func parseJump(s string) (int, int, bool) {
	if strings.Contains(s, "-") {
		parts := strings.SplitN(s, "-", 2)
		minStr := strings.TrimSpace(parts[0])
		maxStr := strings.TrimSpace(parts[1])
		minJ, err1 := strconv.Atoi(minStr)
		if err1 != nil || minJ < 0 {
			return 0, 0, false
		}
		if maxStr == "" {
			return minJ, minJ + 256, true
		}
		maxJ, err2 := strconv.Atoi(maxStr)
		if err2 != nil || maxJ < minJ || maxJ > 4096 {
			return 0, 0, false
		}
		return minJ, maxJ, true
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 || v > 4096 {
		return 0, 0, false
	}
	return v, v, true
}

func hexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// --- Condition parser & evaluator -------------------------------------------

type condNode interface {
	evalBool(ctx *evalCtx) bool
}

type intExpr interface {
	evalInt(ctx *evalCtx) (int64, bool)
}

type boolNode struct {
	fn func(ctx *evalCtx) bool
}

func (b boolNode) evalBool(ctx *evalCtx) bool { return b.fn(ctx) }

type intNode struct {
	fn func(ctx *evalCtx) (int64, bool)
}

func (n intNode) evalInt(ctx *evalCtx) (int64, bool) { return n.fn(ctx) }

type condTokenKind int

const (
	tokEOF condTokenKind = iota
	tokIdent
	tokStringRef // $a, $a*
	tokCountRef  // #a
	tokNumber
	tokLParen
	tokRParen
	tokComma
	tokOp
)

type condToken struct {
	kind condTokenKind
	val  string
	num  int64
}

type condParser struct {
	tokens []condToken
	pos    int
	rule   *compiledRule
}

func parseCondition(raw string, rule *compiledRule) (condNode, bool) {
	tokens, ok := tokenizeCondition(raw)
	if !ok {
		return nil, false
	}
	p := &condParser{tokens: tokens, rule: rule}
	node, ok := p.parseOr()
	if !ok || p.peek().kind != tokEOF {
		return nil, false
	}
	return node, true
}

func tokenizeCondition(raw string) ([]condToken, bool) {
	var tokens []condToken
	i := 0
	n := len(raw)
	for i < n {
		c := raw[i]
		if unicode.IsSpace(rune(c)) {
			i++
			continue
		}
		switch c {
		case '(':
			tokens = append(tokens, condToken{kind: tokLParen, val: "("})
			i++
		case ')':
			tokens = append(tokens, condToken{kind: tokRParen, val: ")"})
			i++
		case ',':
			tokens = append(tokens, condToken{kind: tokComma, val: ","})
			i++
		case '=', '!', '<', '>':
			if i+1 < n && (raw[i+1] == '=' || (c == '<' && raw[i+1] == '>') || (c == '<' && raw[i+1] == '<') || (c == '>' && raw[i+1] == '>')) {
				tokens = append(tokens, condToken{kind: tokOp, val: raw[i : i+2]})
				i += 2
			} else {
				tokens = append(tokens, condToken{kind: tokOp, val: string(c)})
				i++
			}
		case '$', '#':
			kind := tokStringRef
			if c == '#' {
				kind = tokCountRef
			}
			start := i
			i++
			for i < n && (isIdentChar(raw[i]) || raw[i] == '*') {
				i++
			}
			tokens = append(tokens, condToken{kind: kind, val: raw[start:i]})
		default:
			if c >= '0' && c <= '9' {
				start := i
				for i < n && (isIdentChar(raw[i]) || raw[i] == '.') {
					i++
				}
				num, ok := parseYaraNumber(raw[start:i])
				if !ok {
					return nil, false
				}
				tokens = append(tokens, condToken{kind: tokNumber, val: raw[start:i], num: num})
			} else if isIdentChar(c) {
				start := i
				for i < n && (isIdentChar(raw[i]) || raw[i] == '.') {
					i++
				}
				tokens = append(tokens, condToken{kind: tokIdent, val: raw[start:i]})
			} else {
				return nil, false
			}
		}
	}
	tokens = append(tokens, condToken{kind: tokEOF})
	return tokens, true
}

func parseYaraNumber(s string) (int64, bool) {
	lower := strings.ToLower(s)
	mult := int64(1)
	if strings.HasSuffix(lower, "kb") {
		mult = 1024
		lower = strings.TrimSuffix(lower, "kb")
	} else if strings.HasSuffix(lower, "mb") {
		mult = 1024 * 1024
		lower = strings.TrimSuffix(lower, "mb")
	}
	val, err := strconv.ParseInt(lower, 0, 64)
	if err != nil {
		return 0, false
	}
	return val * mult, true
}

func (p *condParser) peek() condToken {
	if p.pos >= len(p.tokens) {
		return condToken{kind: tokEOF}
	}
	return p.tokens[p.pos]
}

func (p *condParser) next() condToken {
	tok := p.peek()
	if p.pos < len(p.tokens) {
		p.pos++
	}
	return tok
}

func (p *condParser) parseOr() (condNode, bool) {
	left, ok := p.parseAnd()
	if !ok {
		return nil, false
	}
	for p.peek().kind == tokIdent && strings.EqualFold(p.peek().val, "or") {
		p.next()
		right, ok := p.parseAnd()
		if !ok {
			return nil, false
		}
		l, r := left, right
		left = boolNode{fn: func(ctx *evalCtx) bool {
			return l.evalBool(ctx) || r.evalBool(ctx)
		}}
	}
	return left, true
}

func (p *condParser) parseAnd() (condNode, bool) {
	left, ok := p.parseNot()
	if !ok {
		return nil, false
	}
	for p.peek().kind == tokIdent && strings.EqualFold(p.peek().val, "and") {
		p.next()
		right, ok := p.parseNot()
		if !ok {
			return nil, false
		}
		l, r := left, right
		left = boolNode{fn: func(ctx *evalCtx) bool {
			return l.evalBool(ctx) && r.evalBool(ctx)
		}}
	}
	return left, true
}

func (p *condParser) parseNot() (condNode, bool) {
	if p.peek().kind == tokIdent && strings.EqualFold(p.peek().val, "not") {
		p.next()
		inner, ok := p.parseNot()
		if !ok {
			return nil, false
		}
		return boolNode{fn: func(ctx *evalCtx) bool {
			return !inner.evalBool(ctx)
		}}, true
	}
	return p.parsePrimary()
}

func (p *condParser) parsePrimary() (condNode, bool) {
	tok := p.peek()

	if tok.kind == tokLParen {
		savePos := p.pos
		p.next()
		inner, ok := p.parseOr()
		if ok && p.peek().kind == tokRParen {
			p.next()
			return inner, true
		}
		p.pos = savePos
	}

	// Quantifier: all/any/<N> of (them | ($a, $b) | ($a*))
	if (tok.kind == tokIdent && (strings.EqualFold(tok.val, "all") || strings.EqualFold(tok.val, "any"))) || tok.kind == tokNumber {
		if p.pos+1 < len(p.tokens) && p.tokens[p.pos+1].kind == tokIdent && strings.EqualFold(p.tokens[p.pos+1].val, "of") {
			return p.parseQuantifier()
		}
	}

	if tok.kind == tokStringRef {
		p.next()
		id := tok.val
		if p.rule.strings[id] == nil {
			return nil, false
		}
		return boolNode{fn: func(ctx *evalCtx) bool {
			return ctx.countMatches(id, 1) > 0
		}}, true
	}

	if tok.kind == tokIdent {
		if strings.EqualFold(tok.val, "true") {
			p.next()
			return boolNode{fn: func(*evalCtx) bool { return true }}, true
		}
		if strings.EqualFold(tok.val, "false") {
			p.next()
			return boolNode{fn: func(*evalCtx) bool { return false }}, true
		}
	}

	// Comparison: <intExpr> <op> <intExpr>
	left, ok := p.parseIntExpr()
	if !ok {
		return nil, false
	}
	opTok := p.peek()
	if opTok.kind != tokOp {
		return nil, false
	}
	p.next()
	right, ok := p.parseIntExpr()
	if !ok {
		return nil, false
	}
	return boolNode{fn: func(ctx *evalCtx) bool {
		lv, lok := left.evalInt(ctx)
		rv, rok := right.evalInt(ctx)
		if !lok || !rok {
			return false
		}
		switch opTok.val {
		case "==":
			return lv == rv
		case "!=":
			return lv != rv
		case "<":
			return lv < rv
		case "<=":
			return lv <= rv
		case ">":
			return lv > rv
		case ">=":
			return lv >= rv
		default:
			return false
		}
	}}, true
}

func (p *condParser) parseQuantifier() (condNode, bool) {
	qTok := p.next()
	p.next() // consume "of"

	var minRequired int
	isAll := false
	switch {
	case qTok.kind == tokIdent && strings.EqualFold(qTok.val, "all"):
		isAll = true
	case qTok.kind == tokIdent && strings.EqualFold(qTok.val, "any"):
		minRequired = 1
	case qTok.kind == tokNumber:
		minRequired = int(qTok.num)
	default:
		return nil, false
	}

	var targetIDs []string
	next := p.peek()
	if next.kind == tokIdent && strings.EqualFold(next.val, "them") {
		p.next()
		for _, ys := range p.rule.stringList {
			targetIDs = append(targetIDs, ys.id)
		}
	} else if next.kind == tokLParen {
		p.next()
		for p.peek().kind != tokRParen && p.peek().kind != tokEOF {
			item := p.next()
			if item.kind == tokComma {
				continue
			}
			if item.kind != tokStringRef {
				return nil, false
			}
			if strings.HasSuffix(item.val, "*") {
				prefix := strings.TrimSuffix(item.val, "*")
				for _, ys := range p.rule.stringList {
					if strings.HasPrefix(ys.id, prefix) {
						targetIDs = append(targetIDs, ys.id)
					}
				}
			} else {
				if p.rule.strings[item.val] == nil {
					return nil, false
				}
				targetIDs = append(targetIDs, item.val)
			}
		}
		if p.peek().kind != tokRParen {
			return nil, false
		}
		p.next()
	} else {
		return nil, false
	}

	if len(targetIDs) == 0 {
		return nil, false
	}
	if isAll {
		minRequired = len(targetIDs)
	}
	if minRequired <= 0 {
		return boolNode{fn: func(*evalCtx) bool { return true }}, true
	}

	return boolNode{fn: func(ctx *evalCtx) bool {
		matched := 0
		for _, id := range targetIDs {
			if ctx.countMatches(id, 1) > 0 {
				matched++
				if matched >= minRequired {
					return true
				}
			}
		}
		return false
	}}, true
}

func (p *condParser) parseIntExpr() (intExpr, bool) {
	tok := p.next()
	switch tok.kind {
	case tokNumber:
		v := tok.num
		return intNode{fn: func(*evalCtx) (int64, bool) { return v, true }}, true
	case tokCountRef:
		id := "$" + strings.TrimPrefix(tok.val, "#")
		if p.rule.strings[id] == nil {
			return nil, false
		}
		return intNode{fn: func(ctx *evalCtx) (int64, bool) {
			return int64(ctx.countMatches(id, 0)), true
		}}, true
	case tokIdent:
		if strings.EqualFold(tok.val, "filesize") {
			return intNode{fn: func(ctx *evalCtx) (int64, bool) {
				return int64(len(ctx.data)), true
			}}, true
		}
		if fnName, ok := isIntReadFunc(tok.val); ok && p.peek().kind == tokLParen {
			p.next() // '('
			offExpr, ok := p.parseIntExpr()
			if !ok || p.peek().kind != tokRParen {
				return nil, false
			}
			p.next() // ')'
			return intNode{fn: func(ctx *evalCtx) (int64, bool) {
				off, ok := offExpr.evalInt(ctx)
				if !ok || off < 0 {
					return 0, false
				}
				return readIntAt(ctx.data, int(off), fnName)
			}}, true
		}
	}
	return nil, false
}

func isIntReadFunc(name string) (string, bool) {
	switch strings.ToLower(name) {
	case "uint8", "uint16", "uint32", "uint16be", "uint32be":
		return strings.ToLower(name), true
	default:
		return "", false
	}
}

func readIntAt(data []byte, off int, kind string) (int64, bool) {
	switch kind {
	case "uint8":
		if off+1 > len(data) {
			return 0, false
		}
		return int64(data[off]), true
	case "uint16":
		if off+2 > len(data) {
			return 0, false
		}
		return int64(binary.LittleEndian.Uint16(data[off : off+2])), true
	case "uint16be":
		if off+2 > len(data) {
			return 0, false
		}
		return int64(binary.BigEndian.Uint16(data[off : off+2])), true
	case "uint32":
		if off+4 > len(data) {
			return 0, false
		}
		return int64(binary.LittleEndian.Uint32(data[off : off+4])), true
	case "uint32be":
		if off+4 > len(data) {
			return 0, false
		}
		return int64(binary.BigEndian.Uint32(data[off : off+4])), true
	default:
		return 0, false
	}
}

var _ = fmt.Sprintf
