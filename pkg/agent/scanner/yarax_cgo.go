//go:build !windows && yarax

package scanner

/*
#cgo pkg-config: yara_x_capi
#include <stdlib.h>
#include <yara_x.h>

extern void goYrxOnRule(const struct YRX_RULE *rule, void *user_data);
extern void goYrxOnTag(const char *tag, void *user_data);
extern void goYrxOnMetadata(const struct YRX_METADATA *metadata, void *user_data);
*/
import "C"

import (
	"context"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"
)

const (
	yrxCgoDefaultFlags     C.uint32_t = C.YRX_RELAXED_RE_SYNTAX | C.YRX_ENABLE_CONDITION_OPTIMIZATION | C.YRX_DISABLE_INCLUDES
	yrxCgoDefaultTimeout              = 10
	yrxCgoMaxPooledScanner            = 4
)

type cgoRuleSource struct {
	namespace string
	source    string
}

type cgoScanCapture struct {
	matches []Match
}

var (
	cgoHandleSeq atomic.Uintptr
	cgoScanMu    sync.Mutex
	cgoScans     = make(map[uintptr]*cgoScanCapture)
	cgoMatchMu   sync.Mutex
	cgoMatches   = make(map[uintptr]*Match)
)

func regCgoScan(c *cgoScanCapture) uintptr {
	id := cgoHandleSeq.Add(1)
	if id == 0 {
		id = cgoHandleSeq.Add(1)
	}
	cgoScanMu.Lock()
	cgoScans[id] = c
	cgoScanMu.Unlock()
	return id
}

func getCgoScan(id uintptr) *cgoScanCapture {
	cgoScanMu.Lock()
	c := cgoScans[id]
	cgoScanMu.Unlock()
	return c
}

func delCgoScan(id uintptr) {
	cgoScanMu.Lock()
	delete(cgoScans, id)
	cgoScanMu.Unlock()
}

func regCgoMatch(m *Match) uintptr {
	id := cgoHandleSeq.Add(1)
	if id == 0 {
		id = cgoHandleSeq.Add(1)
	}
	cgoMatchMu.Lock()
	cgoMatches[id] = m
	cgoMatchMu.Unlock()
	return id
}

func getCgoMatch(id uintptr) *Match {
	cgoMatchMu.Lock()
	m := cgoMatches[id]
	cgoMatchMu.Unlock()
	return m
}

func delCgoMatch(id uintptr) {
	cgoMatchMu.Lock()
	delete(cgoMatches, id)
	cgoMatchMu.Unlock()
}

//export goYrxOnRule
func goYrxOnRule(rule *C.struct_YRX_RULE, userData unsafe.Pointer) {
	cap := getCgoScan(uintptr(userData))
	if cap == nil || rule == nil {
		return
	}
	var identPtr *C.uint8_t
	var identLen C.size_t
	var ruleName string
	if C.yrx_rule_identifier(rule, &identPtr, &identLen) == C.YRX_SUCCESS && identPtr != nil && identLen > 0 {
		ruleName = C.GoStringN((*C.char)(unsafe.Pointer(identPtr)), C.int(identLen))
	}
	var nsPtr *C.uint8_t
	var nsLen C.size_t
	var nsName string
	if C.yrx_rule_namespace(rule, &nsPtr, &nsLen) == C.YRX_SUCCESS && nsPtr != nil && nsLen > 0 {
		nsName = C.GoStringN((*C.char)(unsafe.Pointer(nsPtr)), C.int(nsLen))
	}

	m := Match{
		Rule:      ruleName,
		Namespace: nsName,
		Meta:      make(map[string]string),
	}
	mh := regCgoMatch(&m)
	defer delCgoMatch(mh)

	C.yrx_rule_iter_tags(rule, C.YRX_TAG_CALLBACK(C.goYrxOnTag), unsafe.Pointer(mh))
	C.yrx_rule_iter_metadata(rule, C.YRX_METADATA_CALLBACK(C.goYrxOnMetadata), unsafe.Pointer(mh))
	cap.matches = append(cap.matches, m)
}

//export goYrxOnTag
func goYrxOnTag(tag *C.char, userData unsafe.Pointer) {
	m := getCgoMatch(uintptr(userData))
	if m == nil || tag == nil {
		return
	}
	if t := C.GoString(tag); t != "" {
		m.Tags = append(m.Tags, t)
	}
}

//export goYrxOnMetadata
func goYrxOnMetadata(meta *C.struct_YRX_METADATA, userData unsafe.Pointer) {
	m := getCgoMatch(uintptr(userData))
	if m == nil || meta == nil || meta.identifier == nil {
		return
	}
	ident := C.GoString(meta.identifier)
	if ident == "" {
		return
	}
	switch meta.value_type {
	case C.YRX_I64:
		v := *(*C.int64_t)(unsafe.Pointer(&meta.value[0]))
		m.Meta[ident] = strconv.FormatInt(int64(v), 10)
	case C.YRX_F64:
		v := *(*C.double)(unsafe.Pointer(&meta.value[0]))
		m.Meta[ident] = strconv.FormatFloat(float64(v), 'g', -1, 64)
	case C.YRX_BOOLEAN:
		v := *(*C.bool)(unsafe.Pointer(&meta.value[0]))
		m.Meta[ident] = strconv.FormatBool(bool(v))
	case C.YRX_STRING:
		v := *(**C.char)(unsafe.Pointer(&meta.value[0]))
		if v != nil {
			m.Meta[ident] = C.GoString(v)
		}
	case C.YRX_BYTES:
		v := *(*C.struct_YRX_METADATA_BYTES)(unsafe.Pointer(&meta.value[0]))
		if v.length > 0 && v.data != nil {
			m.Meta[ident] = C.GoStringN((*C.char)(unsafe.Pointer(v.data)), C.int(v.length))
		} else {
			m.Meta[ident] = ""
		}
	}
}

// YaraXScanner evaluates files and byte slices using VirusTotal's YARA-X C API.
type YaraXScanner struct {
	maxFileBytes int64

	mu        sync.RWMutex
	rules     *C.struct_YRX_RULES
	ruleCount int
	sources   []cgoRuleSource
	closed    bool

	poolMu sync.Mutex
	pool   []*C.struct_YRX_SCANNER
}

func newYaraXEngine(maxFileBytes int64) RuleEngine {
	if maxFileBytes <= 0 {
		maxFileBytes = defaultMaxScanBytes
	}
	return &YaraXScanner{maxFileBytes: maxFileBytes}
}

func (s *YaraXScanner) EngineName() string { return "yara-x" }

func (s *YaraXScanner) Enabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.closed && s.rules != nil && s.ruleCount > 0
}

func (s *YaraXScanner) RuleCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ruleCount
}

func (s *YaraXScanner) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.drainScannerPoolLocked()
	if s.rules != nil {
		C.yrx_rules_destroy(s.rules)
		s.rules = nil
	}
	s.ruleCount = 0
	s.sources = nil
	return nil
}

func (s *YaraXScanner) drainScannerPoolLocked() {
	s.poolMu.Lock()
	scanners := s.pool
	s.pool = nil
	s.poolMu.Unlock()
	for _, sc := range scanners {
		if sc != nil {
			C.yrx_scanner_destroy(sc)
		}
	}
}

func (s *YaraXScanner) LoadDir(dir string) (loaded int, skipped int, err error) {
	if _, statErr := os.Stat(dir); statErr != nil {
		return 0, 0, statErr
	}
	var files []string
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext == ".yar" || ext == ".yara" {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	sort.Strings(files)

	var entries []cgoRuleSource
	for _, path := range files {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			skipped++
			continue
		}
		rel, relErr := filepath.Rel(dir, path)
		if relErr != nil {
			rel = filepath.Base(path)
		}
		entries = append(entries, cgoRuleSource{
			namespace: filepath.ToSlash(rel),
			source:    string(data),
		})
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, len(entries), fmt.Errorf("scanner is closed")
	}

	combined := make([]cgoRuleSource, 0, len(s.sources)+len(entries))
	combined = append(combined, s.sources...)
	combined = append(combined, entries...)

	rulesPtr, count, validSources, sk, buildErr := s.compileSources(combined)
	if buildErr != nil {
		return 0, sk, buildErr
	}

	prevCount := s.ruleCount
	s.drainScannerPoolLocked()
	if s.rules != nil {
		C.yrx_rules_destroy(s.rules)
	}
	s.rules = rulesPtr
	s.ruleCount = count
	s.sources = validSources

	loaded = count - prevCount
	if loaded < 0 {
		loaded = count
	}
	return loaded, sk, nil
}

func (s *YaraXScanner) LoadRuleBytes(namespace string, content []byte) (loaded int, skipped int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, 1
	}

	candidate := make([]cgoRuleSource, 0, len(s.sources)+1)
	candidate = append(candidate, s.sources...)
	candidate = append(candidate, cgoRuleSource{
		namespace: namespace,
		source:    string(content),
	})

	rulesPtr, count, validSources, sk, err := s.compileSources(candidate)
	if err != nil {
		return 0, 1
	}

	prevCount := s.ruleCount
	s.drainScannerPoolLocked()
	if s.rules != nil {
		C.yrx_rules_destroy(s.rules)
	}
	s.rules = rulesPtr
	s.ruleCount = count
	s.sources = validSources

	if sk > 0 && count == prevCount {
		return 0, sk
	}
	loaded = count - prevCount
	if loaded < 0 {
		loaded = count
	}
	return loaded, sk
}

func (s *YaraXScanner) compileSources(sources []cgoRuleSource) (*C.struct_YRX_RULES, int, []cgoRuleSource, int, error) {
	if len(sources) == 0 {
		return nil, 0, nil, 0, nil
	}
	var compiler *C.struct_YRX_COMPILER
	if r := C.yrx_compiler_create(yrxCgoDefaultFlags, &compiler); r != C.YRX_SUCCESS || compiler == nil {
		return nil, 0, nil, len(sources), fmt.Errorf("yrx_compiler_create failed (%d)", r)
	}
	defer func() {
		if compiler != nil {
			C.yrx_compiler_destroy(compiler)
		}
	}()

	valid := make([]cgoRuleSource, 0, len(sources))
	skipped := 0
	hadErrors := false

	for _, src := range sources {
		if strings.TrimSpace(src.source) == "" {
			continue
		}
		cNS := C.CString(src.namespace)
		cSrc := C.CString(strings.ReplaceAll(src.source, "\x00", ""))
		if C.yrx_compiler_new_namespace(compiler, cNS) != C.YRX_SUCCESS {
			C.free(unsafe.Pointer(cNS))
			C.free(unsafe.Pointer(cSrc))
			skipped++
			hadErrors = true
			continue
		}
		res := C.yrx_compiler_add_source_with_origin(compiler, cSrc, cNS)
		C.free(unsafe.Pointer(cNS))
		C.free(unsafe.Pointer(cSrc))
		if res != C.YRX_SUCCESS {
			skipped++
			hadErrors = true
			log.Printf("yara-x: skipped %s (%s)", src.namespace, C.GoString(C.yrx_last_error()))
			continue
		}
		valid = append(valid, src)
	}

	rulesPtr := C.yrx_compiler_build(compiler)
	if rulesPtr == nil {
		if hadErrors && len(valid) > 0 {
			C.yrx_compiler_destroy(compiler)
			compiler = nil
			return s.compileValidOnly(valid, skipped)
		}
		return nil, 0, nil, skipped, nil
	}
	count := int(C.yrx_rules_count(rulesPtr))
	if count <= 0 && hadErrors && len(valid) > 0 {
		C.yrx_rules_destroy(rulesPtr)
		C.yrx_compiler_destroy(compiler)
		compiler = nil
		return s.compileValidOnly(valid, skipped)
	}
	if count < 0 {
		count = 0
	}
	return rulesPtr, count, valid, skipped, nil
}

func (s *YaraXScanner) compileValidOnly(valid []cgoRuleSource, skipped int) (*C.struct_YRX_RULES, int, []cgoRuleSource, int, error) {
	var compiler *C.struct_YRX_COMPILER
	if r := C.yrx_compiler_create(yrxCgoDefaultFlags, &compiler); r != C.YRX_SUCCESS || compiler == nil {
		return nil, 0, nil, skipped + len(valid), fmt.Errorf("yrx_compiler_create rebuild failed (%d)", r)
	}
	defer C.yrx_compiler_destroy(compiler)

	kept := make([]cgoRuleSource, 0, len(valid))
	for _, src := range valid {
		cNS := C.CString(src.namespace)
		cSrc := C.CString(strings.ReplaceAll(src.source, "\x00", ""))
		C.yrx_compiler_new_namespace(compiler, cNS)
		res := C.yrx_compiler_add_source_with_origin(compiler, cSrc, cNS)
		C.free(unsafe.Pointer(cNS))
		C.free(unsafe.Pointer(cSrc))
		if res == C.YRX_SUCCESS {
			kept = append(kept, src)
		} else {
			skipped++
		}
	}
	rulesPtr := C.yrx_compiler_build(compiler)
	if rulesPtr == nil {
		return nil, 0, nil, skipped, nil
	}
	count := int(C.yrx_rules_count(rulesPtr))
	if count < 0 {
		count = 0
	}
	return rulesPtr, count, kept, skipped, nil
}

func (s *YaraXScanner) borrowScannerLocked() (*C.struct_YRX_SCANNER, error) {
	s.poolMu.Lock()
	if n := len(s.pool); n > 0 {
		sc := s.pool[n-1]
		s.pool = s.pool[:n-1]
		s.poolMu.Unlock()
		return sc, nil
	}
	s.poolMu.Unlock()

	var sc *C.struct_YRX_SCANNER
	if r := C.yrx_scanner_create(s.rules, &sc); r != C.YRX_SUCCESS || sc == nil {
		return nil, fmt.Errorf("yrx_scanner_create failed (%d)", r)
	}
	C.yrx_scanner_set_timeout(sc, C.uint64_t(yrxCgoDefaultTimeout))
	C.yrx_scanner_fast_scan(sc, true)
	return sc, nil
}

func (s *YaraXScanner) releaseScannerLocked(sc *C.struct_YRX_SCANNER) {
	if sc == nil {
		return
	}
	s.poolMu.Lock()
	if !s.closed && len(s.pool) < yrxCgoMaxPooledScanner {
		s.pool = append(s.pool, sc)
		s.poolMu.Unlock()
		return
	}
	s.poolMu.Unlock()
	C.yrx_scanner_destroy(sc)
}

func (s *YaraXScanner) ScanFile(ctx context.Context, path string) ([]Match, error) {
	return scanFileWith(ctx, path, s.maxFileBytes, s.ScanBytes)
}

func (s *YaraXScanner) ScanBytes(ctx context.Context, data []byte) ([]Match, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(data) == 0 {
		return nil, nil
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.rules == nil || s.ruleCount == 0 {
		return nil, nil
	}

	sc, err := s.borrowScannerLocked()
	if err != nil {
		return nil, err
	}
	defer s.releaseScannerLocked(sc)

	cap := &cgoScanCapture{}
	h := regCgoScan(cap)
	defer delCgoScan(h)

	if r := C.yrx_scanner_on_matching_rule(sc, C.YRX_RULE_CALLBACK(C.goYrxOnRule), unsafe.Pointer(h)); r != C.YRX_SUCCESS {
		return nil, fmt.Errorf("yrx_scanner_on_matching_rule failed (%d)", r)
	}

	r := C.yrx_scanner_scan(sc, (*C.uint8_t)(unsafe.Pointer(&data[0])), C.size_t(len(data)))
	if r != C.YRX_SUCCESS {
		return cap.matches, fmt.Errorf("yrx_scanner_scan failed (%d): %s", r, C.GoString(C.yrx_last_error()))
	}
	return cap.matches, nil
}
