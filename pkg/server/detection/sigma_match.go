package detection

import (
	"encoding/base64"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

var sigmaRegexCache sync.Map

// unpopulatedSchemaFields lists Sigma fields that the endpoint agent does not
// populate by default. Checking `Field: null` on them must not fabricate a
// match on every event unless the key actually exists in eventData.
var unpopulatedSchemaFields = map[string]bool{
	"originalfilename":     true,
	"currentdirectory":     true,
	"integritylevel":       true,
	"parentintegritylevel": true,
	"parentcommandline":    true,
	"company":              true,
	"product":              true,
	"description":          true,
	"fileversion":          true,
	"logonid":              true,
	"logonguid":            true,
	"parentuser":           true,
	"initiated":            true,
	"destinationhostname":  true,
	"sourcehostname":       true,
	"providername":         true,
	"imphash":              true,
	"signed":               true,
	"signature":            true,
	"signaturestatus":      true,
}

// sigmaMatcher evaluates the selectors of one rule against one event.
type sigmaMatcher struct {
	selectors map[string]interface{}
	data      map[string]interface{}
	text      string
	textPtr   *string
	textReady *bool
}

// sigmaFieldAliases maps the field names used by Sigma rules to the keys of
// the event map built by eventToMap. Keys are normalized: lower case, without
// separators.
var sigmaFieldAliases = map[string][]string{
	"image":              {"path"},
	"executable":         {"path"},
	"processpath":        {"path"},
	"processexecutable":  {"path"},
	"commandline":        {"command_line"},
	"processcommandline": {"command_line"},
	"parentimage":        {"parent_path", "parent_name"},
	"parentprocesspath":  {"parent_name"},
	"parentcommandline":  {"parent_command_line"},
	"parentprocessid":    {"parent_pid"},
	"processid":          {"pid"},
	"pid":                {"pid"},
	"user":               {"user"},
	"username":           {"user"},
	"targetuser":         {"user"},
	"targetfilename":     {"file_path"},
	"filename":           {"file_path"},
	"filepath":           {"file_path"},
	"destinationip":      {"remote_address"},
	"destinationport":    {"remote_port"},
	"sourceip":           {"local_address"},
	"sourceport":         {"local_port"},
	"protocol":           {"protocol"},
	"hashes":             {"hashes"},
	"md5":                {"md5"},
	"sha1":               {"sha1"},
	"sha256":             {"sha256"},
	"processname":        {"name", "process_name"},
	"originalfilename":   {"original_file_name"},
	"currentdirectory":   {"current_directory"},
	"integritylevel":     {"integrity_level"},
	"queryname":          {"query_name", "remote_address"},
	"query":              {"query_name", "remote_address"},
	"targetobject":       {"target_object", "file_path"},
	"details":            {"details", "command_line"},
	"scriptblocktext":    {"script_block_text", "command_line"},
}

// unsupportedModifiers are Sigma modifiers whose semantics cannot be
// reproduced here. A rule that uses one is skipped and reported, because
// guessing would produce false positives or false negatives.
var unsupportedModifiers = map[string]bool{
	"utf16": true, "utf16le": true, "utf16be": true, "wide": true,
	"expand": true,
}

func newSigmaMatcher(selectors map[string]interface{}, data map[string]interface{}) *sigmaMatcher {
	return &sigmaMatcher{
		selectors: selectors,
		data:      data,
		text:      joinSigmaText(data),
	}
}

func newSigmaMatcherLazy(selectors map[string]interface{}, data map[string]interface{}, sharedText *string, ready *bool) *sigmaMatcher {
	return &sigmaMatcher{
		selectors: selectors,
		data:      data,
		textPtr:   sharedText,
		textReady: ready,
	}
}

func (m *sigmaMatcher) joinedText() string {
	if m.textPtr == nil {
		return m.text
	}
	if !*m.textReady {
		*m.textPtr = joinSigmaText(m.data)
		*m.textReady = true
	}
	return *m.textPtr
}

// selectorUsesOnlyUnpopulatedFields reports whether every field referenced in a
// selector map (or list of maps) is missing from the current event and belongs
// to the schema's unpopulated fields, preventing `and not filter_*` from
// inverting unknown telemetry into false positives.
func (m *sigmaMatcher) selectorUsesOnlyUnpopulatedFields(selector interface{}) bool {
	switch s := widen(selector).(type) {
	case map[string]interface{}:
		if len(s) == 0 {
			return false
		}
		for fieldSpec := range s {
			field := strings.Split(fieldSpec, "|")[0]
			norm := normalizeSigmaField(field)
			if !unpopulatedSchemaFields[norm] {
				return false
			}
			if _, present := m.fieldValues(field); present {
				return false
			}
		}
		return true
	case []interface{}:
		if len(s) == 0 {
			return false
		}
		for _, item := range s {
			mp, ok := widen(item).(map[string]interface{})
			if !ok || !m.selectorUsesOnlyUnpopulatedFields(mp) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// normalizeSigmaField turns "winlog.event_data.CommandLine" and
// "command_line" into "commandline".
func normalizeSigmaField(field string) string {
	if i := strings.LastIndex(field, "."); i >= 0 {
		field = field[i+1:]
	}
	field = strings.ToLower(field)
	field = strings.ReplaceAll(field, "_", "")
	field = strings.ReplaceAll(field, "-", "")
	return field
}

// matchSelector applies Sigma's selector semantics: a map is an AND of its
// fields, a list is an OR of its items.
func (m *sigmaMatcher) matchSelector(selector interface{}) (bool, error) {
	switch s := widen(selector).(type) {
	case []interface{}:
		for _, item := range s {
			ok, err := m.matchSelector(item)
			if err != nil {
				return false, err
			}
			if ok {
				return true, nil
			}
		}
		return false, nil
	case map[string]interface{}:
		if len(s) == 0 {
			return false, nil
		}
		for field, condition := range s {
			ok, err := m.matchField(field, condition)
			if err != nil {
				return false, err
			}
			if !ok {
				return false, nil
			}
		}
		return true, nil
	case string:
		return m.matchKeyword(s), nil
	case nil:
		return false, nil
	default:
		return m.matchKeyword(fmt.Sprintf("%v", s)), nil
	}
}

// matchKeyword searches a bare string selector in the free-text fields of the
// event, which is how Sigma keyword rules work.
func (m *sigmaMatcher) matchKeyword(pattern string) bool {
	pattern = strings.ToLower(pattern)
	if strings.ContainsAny(pattern, "*?") {
		for _, value := range sigmaTextFields(m.data) {
			if sigmaStringMatch(pattern, value, false) {
				return true
			}
		}
		return false
	}
	return strings.Contains(m.joinedText(), pattern)
}

// matchField evaluates one "Field|modifier: value" entry of a selector.
func (m *sigmaMatcher) matchField(fieldSpec string, condition interface{}) (bool, error) {
	parts := strings.Split(fieldSpec, "|")
	field := parts[0]
	modifiers := parts[1:]

	opts := sigmaMatchOptions{}
	for _, modifier := range modifiers {
		switch strings.ToLower(modifier) {
		case "contains":
			opts.contains = true
		case "startswith":
			opts.startsWith = true
		case "endswith":
			opts.endsWith = true
		case "all":
			opts.all = true
		case "re":
			opts.regex = true
		case "cidr":
			opts.cidr = true
		case "gt", "gte", "lt", "lte":
			opts.numeric = strings.ToLower(modifier)
		case "case_sensitive", "casesensitive":
			opts.caseSensitive = true
		case "exists":
			opts.exists = true
		case "windash":
			opts.windash = true
		case "base64":
			opts.base64 = true
		case "base64offset":
			opts.base64Offset = true
		case "fieldref":
			opts.fieldRef = true
		case "":
			// "Field|" is not valid; ignore it.
		default:
			if unsupportedModifiers[strings.ToLower(modifier)] {
				return false, fmt.Errorf("%w: modifier %q", errUnsupportedCondition, modifier)
			}
			return false, fmt.Errorf("%w: unknown modifier %q", errUnsupportedCondition, modifier)
		}
	}

	values, present := m.fieldValues(field)

	if opts.fieldRef {
		otherField, ok := condition.(string)
		if !ok {
			return false, fmt.Errorf("%w: fieldref needs a field name", errUnsupportedCondition)
		}
		otherValues, otherPresent := m.fieldValues(otherField)
		if !present || !otherPresent {
			return false, nil
		}
		for _, value := range values {
			for _, other := range otherValues {
				if strings.EqualFold(value, other) {
					return true, nil
				}
			}
		}
		return false, nil
	}

	if opts.exists {
		want, ok := condition.(bool)
		if !ok {
			return false, fmt.Errorf("%w: exists needs a boolean", errUnsupportedCondition)
		}
		return present == want, nil
	}

	// "Field: null" means the field must be missing or empty, provided the
	// event schema actually supports collecting that field.
	if condition == nil {
		if !m.isFieldSupported(field) {
			return false, nil
		}
		if !present {
			return true, nil
		}
		for _, value := range values {
			if value != "" {
				return false, nil
			}
		}
		return true, nil
	}

	patterns := sigmaPatterns(condition)
	if len(patterns) == 0 {
		return false, nil
	}
	if !present {
		return false, nil
	}

	matches := 0
	for _, pattern := range patterns {
		matched, err := matchAnyValue(pattern, values, opts)
		if err != nil {
			return false, err
		}
		if matched {
			matches++
			if !opts.all {
				return true, nil
			}
		} else if opts.all {
			return false, nil
		}
	}
	return opts.all && matches == len(patterns), nil
}

type sigmaMatchOptions struct {
	contains      bool
	startsWith    bool
	endsWith      bool
	all           bool
	regex         bool
	cidr          bool
	exists        bool
	caseSensitive bool
	numeric       string
	windash       bool
	base64        bool
	base64Offset  bool
	fieldRef      bool
}

// widen turns the typed slices of the built-in rules into the generic shape
// the YAML loader produces, so that a rule shipped in the server binary and
// a rule read from a file are evaluated exactly the same way.
func widen(value interface{}) interface{} {
	if list, ok := value.([]string); ok {
		items := make([]interface{}, len(list))
		for i, item := range list {
			items[i] = item
		}
		return items
	}
	return value
}

func sigmaPatterns(condition interface{}) []string {
	switch c := widen(condition).(type) {
	case []interface{}:
		patterns := make([]string, 0, len(c))
		for _, item := range c {
			patterns = append(patterns, fmt.Sprintf("%v", item))
		}
		return patterns
	case string:
		return []string{c}
	case nil:
		return nil
	default:
		return []string{fmt.Sprintf("%v", c)}
	}
}

func matchAnyValue(pattern string, values []string, opts sigmaMatchOptions) (bool, error) {
	if opts.cidr {
		return matchCIDR(pattern, values)
	}
	if opts.fieldRef {
		// Field references are resolved by matchField; reaching here means
		// the other field is missing.
		return false, nil
	}
	if opts.regex {
		flags := "(?i)"
		if opts.caseSensitive {
			flags = ""
		}
		expr := flags + pattern
		re, err := cachedSigmaRegex(expr)
		if err != nil {
			return false, fmt.Errorf("%w: invalid regular expression %q", errUnsupportedCondition, pattern)
		}
		for _, value := range values {
			if re.MatchString(value) {
				return true, nil
			}
		}
		return false, nil
	}
	if opts.numeric != "" {
		return matchNumeric(opts.numeric, pattern, values)
	}

	// Transformations apply to the pattern, not to the event.
	if opts.base64 || opts.base64Offset {
		transformed := opts
		transformed.base64, transformed.base64Offset = false, false
		for _, variant := range base64Variants(pattern, opts.base64Offset) {
			matched, err := matchAnyValue(variant, values, transformed)
			if err != nil {
				return false, err
			}
			if matched {
				return true, nil
			}
		}
		return false, nil
	}
	if opts.windash {
		transformed := opts
		transformed.windash = false
		for _, variant := range windashVariants(pattern) {
			matched, err := matchAnyValue(variant, values, transformed)
			if err != nil {
				return false, err
			}
			if matched {
				return true, nil
			}
		}
		return false, nil
	}

	for _, value := range values {
		if opts.contains {
			haystack, needle := value, pattern
			if !opts.caseSensitive {
				haystack, needle = strings.ToLower(haystack), strings.ToLower(needle)
			}
			if strings.Contains(haystack, needle) {
				return true, nil
			}
			continue
		}
		if opts.startsWith || opts.endsWith {
			haystack, needle := value, pattern
			if !opts.caseSensitive {
				haystack, needle = strings.ToLower(haystack), strings.ToLower(needle)
			}
			if opts.startsWith && strings.HasPrefix(haystack, needle) {
				return true, nil
			}
			if opts.endsWith && strings.HasSuffix(haystack, needle) {
				return true, nil
			}
			continue
		}
		if sigmaStringMatch(pattern, value, opts.caseSensitive) {
			return true, nil
		}
	}
	return false, nil
}

// windashVariants expands the dashes of a pattern, because Sigma's "windash"
// modifier matches any of the dash characters a command line may use.
func windashVariants(pattern string) []string {
	const dashes = "-/\u2013\u2014\u2015"
	variants := []string{""}
	for _, r := range pattern {
		if r == '-' || strings.ContainsRune(dashes, r) {
			next := make([]string, 0, len(variants)*len(dashes))
			for _, prefix := range variants {
				for _, dash := range dashes {
					next = append(next, prefix+string(dash))
				}
			}
			variants = next
			if len(variants) > 32 {
				variants = variants[:32]
			}
			continue
		}
		for i := range variants {
			variants[i] += string(r)
		}
	}
	return variants
}

// base64Variants encodes the pattern the way Sigma's base64 and base64offset
// modifiers do. With offsets, the pattern may start at any byte position in
// the encoded stream, so the first and last partial characters are dropped.
func base64Variants(pattern string, withOffsets bool) []string {
	encode := func(prefix int) string {
		padded := strings.Repeat(" ", prefix) + pattern
		encoded := base64.StdEncoding.EncodeToString([]byte(padded))
		if !withOffsets {
			return strings.TrimRight(encoded, "=")
		}
		totalBytes := len(padded)
		start := (4*prefix + 2) / 3
		end := (8*totalBytes + 5) / 6
		if start >= len(encoded) {
			return ""
		}
		if end > len(encoded) {
			end = len(encoded)
		}
		return strings.TrimRight(encoded[start:end], "=")
	}

	if !withOffsets {
		return []string{encode(0)}
	}
	variants := make([]string, 0, 3)
	for prefix := 0; prefix < 3; prefix++ {
		if variant := encode(prefix); variant != "" {
			variants = append(variants, variant)
		}
	}
	return variants
}

// sigmaStringMatch implements Sigma's string comparison: case-insensitive by
// default, "*" matches any sequence (including newlines) and "?" any single
// byte/character, without compiling a regular expression per comparison.
func sigmaStringMatch(pattern, value string, caseSensitive bool) bool {
	if !caseSensitive {
		pattern = strings.ToLower(pattern)
		value = strings.ToLower(value)
	}
	if !strings.ContainsAny(pattern, "*?") {
		return pattern == value
	}
	return wildcardMatch(pattern, value)
}

func cachedSigmaRegex(expr string) (*regexp.Regexp, error) {
	if cached, ok := sigmaRegexCache.Load(expr); ok {
		return cached.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	sigmaRegexCache.Store(expr, re)
	return re, nil
}

// wildcardMatch performs allocation-free iterative glob matching where '*'
// matches zero or more bytes (including '\n') and '?' matches any single rune.
func wildcardMatch(pattern, str string) bool {
	px, sx := 0, 0
	nextPx, nextSx := 0, 0
	for px < len(pattern) || sx < len(str) {
		if px < len(pattern) {
			c := pattern[px]
			switch c {
			case '?':
				if sx < len(str) {
					px++
					sx += utf8RuneLen(str[sx])
					continue
				}
			case '*':
				nextPx = px
				nextSx = sx + 1
				if sx < len(str) {
					nextSx = sx + utf8RuneLen(str[sx])
				}
				px++
				continue
			default:
				if sx < len(str) && str[sx] == c {
					px++
					sx++
					continue
				}
			}
		}
		if nextSx > 0 && nextSx <= len(str) {
			px = nextPx
			sx = nextSx
			continue
		}
		return false
	}
	return true
}

func utf8RuneLen(b byte) int {
	switch {
	case b < 0x80:
		return 1
	case b < 0xE0:
		return 2
	case b < 0xF0:
		return 3
	default:
		return 4
	}
}

func (m *sigmaMatcher) isFieldSupported(field string) bool {
	norm := normalizeSigmaField(field)
	if !unpopulatedSchemaFields[norm] {
		return true
	}
	keys, ok := sigmaFieldAliases[norm]
	if !ok {
		keys = []string{norm}
	}
	for _, k := range keys {
		if _, exists := m.data[k]; exists {
			return true
		}
	}
	return false
}

func matchCIDR(pattern string, values []string) (bool, error) {
	_, network, err := net.ParseCIDR(pattern)
	if err != nil {
		return false, fmt.Errorf("%w: invalid CIDR %q", errUnsupportedCondition, pattern)
	}
	for _, value := range values {
		if ip := net.ParseIP(value); ip != nil && network.Contains(ip) {
			return true, nil
		}
	}
	return false, nil
}

func matchNumeric(operator, pattern string, values []string) (bool, error) {
	want, err := strconv.ParseFloat(pattern, 64)
	if err != nil {
		return false, fmt.Errorf("%w: %q is not a number", errUnsupportedCondition, pattern)
	}
	for _, value := range values {
		got, err := strconv.ParseFloat(value, 64)
		if err != nil {
			continue
		}
		switch operator {
		case "gt":
			if got > want {
				return true, nil
			}
		case "gte":
			if got >= want {
				return true, nil
			}
		case "lt":
			if got < want {
				return true, nil
			}
		case "lte":
			if got <= want {
				return true, nil
			}
		}
	}
	return false, nil
}

// fieldValues resolves a Sigma field name to the values of the event. A field
// may map to several keys (Image maps to the image path, for instance).
func (m *sigmaMatcher) fieldValues(field string) ([]string, bool) {
	normalized := normalizeSigmaField(field)

	keys, ok := sigmaFieldAliases[normalized]
	if !ok {
		keys = []string{normalized}
	}

	var values []string
	for _, key := range keys {
		value, exists := m.data[key]
		if !exists {
			continue
		}
		switch v := value.(type) {
		case string:
			if v != "" {
				values = append(values, v)
			}
		case []string:
			values = append(values, v...)
		case nil:
		default:
			values = append(values, fmt.Sprintf("%v", v))
		}
	}
	return values, len(values) > 0
}

func sigmaTextFields(data map[string]interface{}) []string {
	fields := []string{"name", "path", "command_line", "parent_name", "process_name", "file_path", "remote_address", "local_address", "user"}
	values := make([]string, 0, len(fields))
	for _, field := range fields {
		if value, ok := data[field].(string); ok && value != "" {
			values = append(values, value)
		}
	}
	return values
}

func joinSigmaText(data map[string]interface{}) string {
	return strings.ToLower(strings.Join(sigmaTextFields(data), "\n"))
}
