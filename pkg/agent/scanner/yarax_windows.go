//go:build windows

package scanner

import (
	"context"
	"fmt"
	"io/fs"
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	yrxSuccess = 0

	// Compiler flags from yara_x.h
	yrxFlagRelaxedRESyntax             uint32 = 2
	yrxFlagEnableConditionOptimization uint32 = 16
	yrxFlagDisableIncludes             uint32 = 32
	yrxDefaultCompilerFlags            uint32 = yrxFlagRelaxedRESyntax | yrxFlagEnableConditionOptimization | yrxFlagDisableIncludes

	// YRX_METADATA_TYPE values from yara_x.h
	yrxMetaI64     uint32 = 0
	yrxMetaF64     uint32 = 1
	yrxMetaBoolean uint32 = 2
	yrxMetaString  uint32 = 3
	yrxMetaBytes   uint32 = 4

	yaraxDefaultTimeoutSec = 10
	yaraxMaxPooledScanners = 4
)

type yaraxProcs struct {
	dll *windows.LazyDLL

	compilerCreate            *windows.LazyProc
	compilerDestroy           *windows.LazyProc
	compilerNewNamespace      *windows.LazyProc
	compilerAddSourceWithOrig *windows.LazyProc
	compilerBuild             *windows.LazyProc
	rulesCount                *windows.LazyProc
	rulesDestroy              *windows.LazyProc
	scannerCreate             *windows.LazyProc
	scannerDestroy            *windows.LazyProc
	scannerSetTimeout         *windows.LazyProc
	scannerFastScan           *windows.LazyProc
	scannerOnMatchingRule     *windows.LazyProc
	scannerScan               *windows.LazyProc
	ruleIdentifier            *windows.LazyProc
	ruleNamespace             *windows.LazyProc
	ruleIterTags              *windows.LazyProc
	ruleIterMetadata          *windows.LazyProc
	lastError                 *windows.LazyProc

	rtlMoveMemory *windows.LazyProc
	lstrlenA      *windows.LazyProc
}

var (
	yaraxDLLMu     sync.Mutex
	yaraxLoaded    *yaraxProcs
	yaraxCallbacks struct {
		once           sync.Once
		onMatchingRule uintptr
		onTag          uintptr
		onMetadata     uintptr
	}

	yaraxHandleSeq atomic.Uintptr
	yaraxHandleMu  sync.Mutex
	yaraxHandles   = make(map[uintptr]*yaraxScanCapture)
)

type yaraxScanCapture struct {
	procs   *yaraxProcs
	matches []Match
}

type yaraxRuleSource struct {
	namespace string
	source    string
}

// YaraXScanner evaluates files and byte slices using VirusTotal's YARA-X C API
// loaded dynamically from yara_x_capi.dll without requiring CGo.
type YaraXScanner struct {
	procs        *yaraxProcs
	maxFileBytes int64

	mu        sync.RWMutex
	rules     uintptr
	ruleCount int
	sources   []yaraxRuleSource
	closed    bool

	poolMu sync.Mutex
	pool   []uintptr
}

func newYaraXEngine(maxFileBytes int64) RuleEngine {
	procs, err := loadYaraXProcs()
	if err != nil {
		return nil
	}
	if maxFileBytes <= 0 {
		maxFileBytes = defaultMaxScanBytes
	}
	return &YaraXScanner{
		procs:        procs,
		maxFileBytes: maxFileBytes,
	}
}

func findYaraXDLL() string {
	if envPath := strings.TrimSpace(os.Getenv("SENTINEL_YARAX_DLL")); envPath != "" {
		if info, err := os.Stat(envPath); err == nil && !info.IsDir() {
			return envPath
		}
	}

	var candidates []string
	isTestBin := false
	if exe, err := os.Executable(); err == nil {
		exeLower := strings.ToLower(exe)
		isTestBin = strings.HasSuffix(exeLower, ".test.exe") || strings.HasSuffix(exeLower, ".test")
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "yara_x_capi.dll"),
			filepath.Join(exeDir, "lib", "yara_x_capi.dll"),
		)
	}

	progData := strings.TrimSpace(os.Getenv("ProgramData"))
	if progData == "" {
		progData = `C:\ProgramData`
	}
	candidates = append(candidates, filepath.Join(progData, "Sentinel", "lib", "yara_x_capi.dll"))

	// Never walk arbitrary parent working directories (such as C:\deploy or
	// C:\third_party) in production SYSTEM agent binaries to prevent local DLL
	// planting privilege escalation. Only test binaries locate the repo's
	// third_party fixture relative to the package directory.
	if isTestBin {
		if cwd, err := os.Getwd(); err == nil {
			dir := cwd
			relArch := filepath.Join("third_party", "yarax", "windows-"+runtime.GOARCH, "yara_x_capi.dll")
			for i := 0; i < 5; i++ {
				candidates = append(candidates, filepath.Join(dir, relArch))
				parent := filepath.Dir(dir)
				if parent == dir {
					break
				}
				dir = parent
			}
		}
	}

	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c
		}
	}
	return ""
}

func loadYaraXProcs() (*yaraxProcs, error) {
	yaraxDLLMu.Lock()
	defer yaraxDLLMu.Unlock()

	if yaraxLoaded != nil {
		return yaraxLoaded, nil
	}
	dllPath := findYaraXDLL()
	if dllPath == "" {
		return nil, fmt.Errorf("yara_x_capi.dll not found")
	}

	dll := windows.NewLazyDLL(dllPath)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("load %s: %w", dllPath, err)
	}
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")

	p := &yaraxProcs{
		dll:                       dll,
		compilerCreate:            dll.NewProc("yrx_compiler_create"),
		compilerDestroy:           dll.NewProc("yrx_compiler_destroy"),
		compilerNewNamespace:      dll.NewProc("yrx_compiler_new_namespace"),
		compilerAddSourceWithOrig: dll.NewProc("yrx_compiler_add_source_with_origin"),
		compilerBuild:             dll.NewProc("yrx_compiler_build"),
		rulesCount:                dll.NewProc("yrx_rules_count"),
		rulesDestroy:              dll.NewProc("yrx_rules_destroy"),
		scannerCreate:             dll.NewProc("yrx_scanner_create"),
		scannerDestroy:            dll.NewProc("yrx_scanner_destroy"),
		scannerSetTimeout:         dll.NewProc("yrx_scanner_set_timeout"),
		scannerFastScan:           dll.NewProc("yrx_scanner_fast_scan"),
		scannerOnMatchingRule:     dll.NewProc("yrx_scanner_on_matching_rule"),
		scannerScan:               dll.NewProc("yrx_scanner_scan"),
		ruleIdentifier:            dll.NewProc("yrx_rule_identifier"),
		ruleNamespace:             dll.NewProc("yrx_rule_namespace"),
		ruleIterTags:              dll.NewProc("yrx_rule_iter_tags"),
		ruleIterMetadata:          dll.NewProc("yrx_rule_iter_metadata"),
		lastError:                 dll.NewProc("yrx_last_error"),
		rtlMoveMemory:             kernel32.NewProc("RtlMoveMemory"),
		lstrlenA:                  kernel32.NewProc("lstrlenA"),
	}

	required := []*windows.LazyProc{
		p.compilerCreate, p.compilerDestroy, p.compilerNewNamespace,
		p.compilerAddSourceWithOrig, p.compilerBuild, p.rulesCount, p.rulesDestroy,
		p.scannerCreate, p.scannerDestroy, p.scannerSetTimeout, p.scannerFastScan,
		p.scannerOnMatchingRule, p.scannerScan, p.ruleIdentifier, p.ruleNamespace,
		p.ruleIterTags, p.ruleIterMetadata, p.lastError,
	}
	for _, proc := range required {
		if err := proc.Find(); err != nil {
			return nil, fmt.Errorf("resolve %s in %s: %w", proc.Name, dllPath, err)
		}
	}

	initYaraXCallbacks(p)
	yaraxLoaded = p
	return p, nil
}

func initYaraXCallbacks(p *yaraxProcs) {
	yaraxCallbacks.once.Do(func() {
		yaraxCallbacks.onMatchingRule = syscall.NewCallback(func(rulePtr, userData uintptr) uintptr {
			cap := lookupYaraXCapture(userData)
			if cap == nil || rulePtr == 0 {
				return 0
			}
			m := Match{
				Rule:      readRuleIdentWith(cap.procs.ruleIdentifier, cap.procs, rulePtr),
				Namespace: readRuleIdentWith(cap.procs.ruleNamespace, cap.procs, rulePtr),
				Meta:      make(map[string]string),
			}
			matchHandle := registerYaraXMatchCapture(cap.procs, &m)
			defer unregisterYaraXMatchCapture(matchHandle)

			_, _, _ = cap.procs.ruleIterTags.Call(rulePtr, yaraxCallbacks.onTag, matchHandle)
			_, _, _ = cap.procs.ruleIterMetadata.Call(rulePtr, yaraxCallbacks.onMetadata, matchHandle)
			cap.matches = append(cap.matches, m)
			return 0
		})

		yaraxCallbacks.onTag = syscall.NewCallback(func(tagPtr, userData uintptr) uintptr {
			mc := lookupYaraXMatchCapture(userData)
			if mc == nil || tagPtr == 0 {
				return 0
			}
			if tag := readCStr(mc.procs, tagPtr); tag != "" {
				mc.match.Tags = append(mc.match.Tags, tag)
			}
			return 0
		})

		yaraxCallbacks.onMetadata = syscall.NewCallback(func(metaPtr, userData uintptr) uintptr {
			mc := lookupYaraXMatchCapture(userData)
			if mc == nil || metaPtr == 0 {
				return 0
			}
			// YRX_METADATA on 64-bit Windows (32 bytes):
			// offset 0:  const char *identifier (8 bytes)
			// offset 8:  uint32 value_type (4 bytes) + 4 bytes padding
			// offset 16: union YRX_METADATA_VALUE (val0 at 16, val1 at 24)
			var raw [32]byte
			_, _, _ = mc.procs.rtlMoveMemory.Call(uintptr(unsafe.Pointer(&raw[0])), metaPtr, 32)
			identPtr := *(*uintptr)(unsafe.Pointer(&raw[0]))
			valType := *(*uint32)(unsafe.Pointer(&raw[8]))
			val0 := *(*uintptr)(unsafe.Pointer(&raw[16]))
			val1 := *(*uintptr)(unsafe.Pointer(&raw[24]))

			ident := readCStr(mc.procs, identPtr)
			if ident == "" {
				return 0
			}
			switch valType {
			case yrxMetaI64:
				mc.match.Meta[ident] = strconv.FormatInt(int64(val0), 10)
			case yrxMetaF64:
				mc.match.Meta[ident] = strconv.FormatFloat(math.Float64frombits(uint64(val0)), 'g', -1, 64)
			case yrxMetaBoolean:
				mc.match.Meta[ident] = strconv.FormatBool(byte(val0) != 0)
			case yrxMetaString:
				mc.match.Meta[ident] = readCStr(mc.procs, val0)
			case yrxMetaBytes:
				length := int(val0)
				if length > 0 && val1 != 0 {
					buf := make([]byte, length)
					_, _, _ = mc.procs.rtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), val1, uintptr(length))
					mc.match.Meta[ident] = string(buf)
				} else {
					mc.match.Meta[ident] = ""
				}
			}
			return 0
		})
	})
}

type yaraxMatchCapture struct {
	procs *yaraxProcs
	match *Match
}

var (
	yaraxMatchHandleMu sync.Mutex
	yaraxMatchHandles  = make(map[uintptr]*yaraxMatchCapture)
)

func registerYaraXCapture(c *yaraxScanCapture) uintptr {
	id := yaraxHandleSeq.Add(1)
	if id == 0 {
		id = yaraxHandleSeq.Add(1)
	}
	yaraxHandleMu.Lock()
	yaraxHandles[id] = c
	yaraxHandleMu.Unlock()
	return id
}

func lookupYaraXCapture(id uintptr) *yaraxScanCapture {
	yaraxHandleMu.Lock()
	c := yaraxHandles[id]
	yaraxHandleMu.Unlock()
	return c
}

func unregisterYaraXCapture(id uintptr) {
	yaraxHandleMu.Lock()
	delete(yaraxHandles, id)
	yaraxHandleMu.Unlock()
}

func registerYaraXMatchCapture(procs *yaraxProcs, m *Match) uintptr {
	id := yaraxHandleSeq.Add(1)
	if id == 0 {
		id = yaraxHandleSeq.Add(1)
	}
	yaraxMatchHandleMu.Lock()
	yaraxMatchHandles[id] = &yaraxMatchCapture{procs: procs, match: m}
	yaraxMatchHandleMu.Unlock()
	return id
}

func lookupYaraXMatchCapture(id uintptr) *yaraxMatchCapture {
	yaraxMatchHandleMu.Lock()
	c := yaraxMatchHandles[id]
	yaraxMatchHandleMu.Unlock()
	return c
}

func unregisterYaraXMatchCapture(id uintptr) {
	yaraxMatchHandleMu.Lock()
	delete(yaraxMatchHandles, id)
	yaraxMatchHandleMu.Unlock()
}

func readRuleIdentWith(proc *windows.LazyProc, procs *yaraxProcs, rulePtr uintptr) string {
	var ptr uintptr
	var length uintptr
	r, _, _ := proc.Call(rulePtr, uintptr(unsafe.Pointer(&ptr)), uintptr(unsafe.Pointer(&length)))
	if r != yrxSuccess || ptr == 0 || length == 0 {
		return ""
	}
	buf := make([]byte, int(length))
	_, _, _ = procs.rtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), ptr, length)
	return string(buf)
}

func readCStr(procs *yaraxProcs, ptr uintptr) string {
	if ptr == 0 {
		return ""
	}
	n, _, _ := procs.lstrlenA.Call(ptr)
	if n == 0 {
		return ""
	}
	buf := make([]byte, int(n))
	_, _, _ = procs.rtlMoveMemory.Call(uintptr(unsafe.Pointer(&buf[0])), ptr, n)
	return string(buf)
}

func toCStrBytes(s string) []byte {
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	buf := make([]byte, len(s)+1)
	copy(buf, s)
	return buf
}

// EngineName identifies this backend.
func (s *YaraXScanner) EngineName() string {
	return "yara-x"
}

// Enabled reports whether at least one YARA rule is compiled and ready.
func (s *YaraXScanner) Enabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.closed && s.rules != 0 && s.ruleCount > 0
}

// RuleCount returns the number of compiled YARA rules loaded.
func (s *YaraXScanner) RuleCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ruleCount
}

// Close destroys pooled scanners and releases compiled YARA-X rules.
func (s *YaraXScanner) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.drainScannerPoolLocked()
	if s.rules != 0 {
		_, _, _ = s.procs.rulesDestroy.Call(s.rules)
		s.rules = 0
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
		if sc != 0 {
			_, _, _ = s.procs.scannerDestroy.Call(sc)
		}
	}
}

// LoadDir walks dir recursively and compiles all .yar / .yara files.
// Files that fail YARA-X compilation are skipped without failing the load.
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

	var entries []yaraxRuleSource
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
		entries = append(entries, yaraxRuleSource{
			namespace: filepath.ToSlash(rel),
			source:    string(data),
		})
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, len(entries), fmt.Errorf("scanner is closed")
	}

	combined := make([]yaraxRuleSource, 0, len(s.sources)+len(entries))
	combined = append(combined, s.sources...)
	combined = append(combined, entries...)

	rulesPtr, count, validSources, sk, buildErr := s.compileSources(combined)
	if buildErr != nil {
		return 0, sk, buildErr
	}

	prevCount := s.ruleCount
	s.drainScannerPoolLocked()
	if s.rules != 0 {
		_, _, _ = s.procs.rulesDestroy.Call(s.rules)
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

// LoadRuleBytes compiles and appends YARA rules from a raw .yar buffer.
func (s *YaraXScanner) LoadRuleBytes(namespace string, content []byte) (loaded int, skipped int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, 1
	}

	candidate := make([]yaraxRuleSource, 0, len(s.sources)+1)
	candidate = append(candidate, s.sources...)
	candidate = append(candidate, yaraxRuleSource{
		namespace: namespace,
		source:    string(content),
	})

	rulesPtr, count, validSources, sk, err := s.compileSources(candidate)
	if err != nil {
		return 0, 1
	}

	prevCount := s.ruleCount
	s.drainScannerPoolLocked()
	if s.rules != 0 {
		_, _, _ = s.procs.rulesDestroy.Call(s.rules)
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

func (s *YaraXScanner) compileSources(sources []yaraxRuleSource) (uintptr, int, []yaraxRuleSource, int, error) {
	if len(sources) == 0 {
		return 0, 0, nil, 0, nil
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	var compiler uintptr
	r, _, _ := s.procs.compilerCreate.Call(uintptr(yrxDefaultCompilerFlags), uintptr(unsafe.Pointer(&compiler)))
	if r != yrxSuccess || compiler == 0 {
		return 0, 0, nil, len(sources), fmt.Errorf("yrx_compiler_create failed (%d): %s", r, readLastError(s.procs))
	}
	defer func() {
		if compiler != 0 {
			_, _, _ = s.procs.compilerDestroy.Call(compiler)
		}
	}()

	valid := make([]yaraxRuleSource, 0, len(sources))
	skipped := 0
	hadErrors := false

	for _, src := range sources {
		if strings.TrimSpace(src.source) == "" {
			continue
		}
		nsBytes := toCStrBytes(src.namespace)
		srcBytes := toCStrBytes(src.source)
		if nsPtr, _, _ := s.procs.compilerNewNamespace.Call(compiler, uintptr(unsafe.Pointer(&nsBytes[0]))); nsPtr != yrxSuccess {
			runtime.KeepAlive(nsBytes)
			skipped++
			hadErrors = true
			continue
		}
		res, _, _ := s.procs.compilerAddSourceWithOrig.Call(
			compiler,
			uintptr(unsafe.Pointer(&srcBytes[0])),
			uintptr(unsafe.Pointer(&nsBytes[0])),
		)
		runtime.KeepAlive(srcBytes)
		runtime.KeepAlive(nsBytes)
		if res != yrxSuccess {
			skipped++
			hadErrors = true
			log.Printf("yara-x: skipped %s (%s)", src.namespace, readLastError(s.procs))
			continue
		}
		valid = append(valid, src)
	}

	rulesPtr, _, _ := s.procs.compilerBuild.Call(compiler)
	if rulesPtr == 0 {
		if hadErrors && len(valid) > 0 {
			// Rebuild cleanly with only the sources that passed validation.
			_, _, _ = s.procs.compilerDestroy.Call(compiler)
			compiler = 0
			return s.compileValidOnly(valid, skipped)
		}
		return 0, 0, nil, skipped, nil
	}

	cntRaw, _, _ := s.procs.rulesCount.Call(rulesPtr)
	count := int(int32(cntRaw))
	if count <= 0 && hadErrors && len(valid) > 0 {
		_, _, _ = s.procs.rulesDestroy.Call(rulesPtr)
		_, _, _ = s.procs.compilerDestroy.Call(compiler)
		compiler = 0
		return s.compileValidOnly(valid, skipped)
	}
	if count < 0 {
		count = 0
	}
	return rulesPtr, count, valid, skipped, nil
}

func (s *YaraXScanner) compileValidOnly(valid []yaraxRuleSource, skipped int) (uintptr, int, []yaraxRuleSource, int, error) {
	var compiler uintptr
	r, _, _ := s.procs.compilerCreate.Call(uintptr(yrxDefaultCompilerFlags), uintptr(unsafe.Pointer(&compiler)))
	if r != yrxSuccess || compiler == 0 {
		return 0, 0, nil, skipped + len(valid), fmt.Errorf("yrx_compiler_create rebuild failed (%d)", r)
	}
	defer func() {
		_, _, _ = s.procs.compilerDestroy.Call(compiler)
	}()

	kept := make([]yaraxRuleSource, 0, len(valid))
	for _, src := range valid {
		nsBytes := toCStrBytes(src.namespace)
		srcBytes := toCStrBytes(src.source)
		_, _, _ = s.procs.compilerNewNamespace.Call(compiler, uintptr(unsafe.Pointer(&nsBytes[0])))
		res, _, _ := s.procs.compilerAddSourceWithOrig.Call(
			compiler,
			uintptr(unsafe.Pointer(&srcBytes[0])),
			uintptr(unsafe.Pointer(&nsBytes[0])),
		)
		runtime.KeepAlive(srcBytes)
		runtime.KeepAlive(nsBytes)
		if res == yrxSuccess {
			kept = append(kept, src)
		} else {
			skipped++
		}
	}

	rulesPtr, _, _ := s.procs.compilerBuild.Call(compiler)
	if rulesPtr == 0 {
		return 0, 0, nil, skipped, nil
	}
	cntRaw, _, _ := s.procs.rulesCount.Call(rulesPtr)
	count := int(int32(cntRaw))
	if count < 0 {
		count = 0
	}
	return rulesPtr, count, kept, skipped, nil
}

func readLastError(procs *yaraxProcs) string {
	ptr, _, _ := procs.lastError.Call()
	return readCStr(procs, ptr)
}

func (s *YaraXScanner) borrowScannerLocked() (uintptr, error) {
	s.poolMu.Lock()
	if n := len(s.pool); n > 0 {
		sc := s.pool[n-1]
		s.pool = s.pool[:n-1]
		s.poolMu.Unlock()
		return sc, nil
	}
	s.poolMu.Unlock()

	var sc uintptr
	r, _, _ := s.procs.scannerCreate.Call(s.rules, uintptr(unsafe.Pointer(&sc)))
	if r != yrxSuccess || sc == 0 {
		return 0, fmt.Errorf("yrx_scanner_create failed (%d): %s", r, readLastError(s.procs))
	}
	_, _, _ = s.procs.scannerSetTimeout.Call(sc, uintptr(yaraxDefaultTimeoutSec))
	_, _, _ = s.procs.scannerFastScan.Call(sc, 1)
	return sc, nil
}

func (s *YaraXScanner) releaseScannerLocked(sc uintptr) {
	if sc == 0 {
		return
	}
	s.poolMu.Lock()
	if !s.closed && len(s.pool) < yaraxMaxPooledScanners {
		s.pool = append(s.pool, sc)
		s.poolMu.Unlock()
		return
	}
	s.poolMu.Unlock()
	_, _, _ = s.procs.scannerDestroy.Call(sc)
}

// ScanFile reads path and evaluates all loaded YARA-X rules against its contents
// (including bounded inspection of ZIP and nested ZIP archives).
func (s *YaraXScanner) ScanFile(ctx context.Context, path string) ([]Match, error) {
	return scanFileWith(ctx, path, s.maxFileBytes, s.ScanBytes)
}

// ScanBytes evaluates all loaded YARA-X rules against an in-memory byte slice.
func (s *YaraXScanner) ScanBytes(ctx context.Context, data []byte) ([]Match, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(data) == 0 {
		return nil, nil
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.rules == 0 || s.ruleCount == 0 {
		return nil, nil
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	sc, err := s.borrowScannerLocked()
	if err != nil {
		return nil, err
	}
	defer s.releaseScannerLocked(sc)

	cap := &yaraxScanCapture{procs: s.procs}
	handle := registerYaraXCapture(cap)
	defer unregisterYaraXCapture(handle)

	if r, _, _ := s.procs.scannerOnMatchingRule.Call(sc, yaraxCallbacks.onMatchingRule, handle); r != yrxSuccess {
		return nil, fmt.Errorf("yrx_scanner_on_matching_rule failed (%d)", r)
	}

	r, _, _ := s.procs.scannerScan.Call(sc, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)))
	runtime.KeepAlive(data)
	if r != yrxSuccess {
		return cap.matches, fmt.Errorf("yrx_scanner_scan failed (%d): %s", r, readLastError(s.procs))
	}
	return cap.matches, nil
}
