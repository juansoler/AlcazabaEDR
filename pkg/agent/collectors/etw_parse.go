package collectors

import (
	"encoding/binary"
	"strings"
	"sync"
	"unicode/utf16"
)

// ParseDNSClientUserData extracts the queried domain name from a
// Microsoft-Windows-DNS-Client Event 3006/3008 ETW payload.
// The first field in Event 3006/3008 UserData is QueryName (null-terminated UTF-16LE).
func ParseDNSClientUserData(buf []byte) (string, bool) {
	if len(buf) < 4 {
		return "", false
	}
	name := decodeUTF16LEPrefix(buf)
	name = strings.TrimSpace(strings.TrimSuffix(name, "."))
	if !isValidDNSQueryName(name) {
		return "", false
	}
	return strings.ToLower(name), true
}

func isValidDNSQueryName(name string) bool {
	if len(name) < 2 || len(name) > 253 {
		return false
	}
	lower := strings.ToLower(name)
	if lower == "localhost" || lower == "wpad" || !strings.Contains(lower, ".") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= ' ' || c == 0x7f || c == '/' || c == '\\' {
			return false
		}
	}
	return true
}

// ParseKernelRegistryUserData scans a Microsoft-Windows-Kernel-Registry ETW
// UserData buffer for a UTF-16LE registry key or value path.
func ParseKernelRegistryUserData(buf []byte) (string, bool) {
	if len(buf) < 16 {
		return "", false
	}
	// Scan for UTF-16LE prefixes like `\REGISTRY\` or `CurrentVersion\`.
	candidates := extractUTF16LEStrings(buf, 8)
	for _, s := range candidates {
		if strings.Contains(s, `\`) && (strings.HasPrefix(strings.ToUpper(s), `\REGISTRY\`) ||
			strings.Contains(strings.ToLower(s), "currentversion") ||
			strings.Contains(strings.ToLower(s), `\services\`) ||
			strings.Contains(strings.ToLower(s), `\policies\`)) {
			return s, true
		}
	}
	return "", false
}

// ClassifyRegistryPersistencePath returns whether a registry path is a
// high-signal persistence or defense-evasion location, along with its severity.
func ClassifyRegistryPersistencePath(path string) (bool, string) {
	norm := strings.ToLower(strings.TrimSpace(path))
	if norm == "" {
		return false, ""
	}

	criticalMarkers := []string{
		`\image file execution options\`,
		`\windows defender\`,
		`\policies\system`,
		`\securityproviders\wdigest`,
		`\control\lsa`,
		`\appinit_dlls`,
	}
	for _, m := range criticalMarkers {
		if strings.Contains(norm, m) {
			return true, "critical"
		}
	}

	highMarkers := []string{
		`\currentversion\run`,
		`\currentversion\runonce`,
		`\currentversion\runservices`,
		`\winlogon`,
		`\safeboot\`,
		`\services\`,
	}
	for _, m := range highMarkers {
		if strings.Contains(norm, m) {
			return true, "high"
		}
	}

	return false, ""
}

func decodeUTF16LEPrefix(buf []byte) string {
	u16 := make([]uint16, 0, min(len(buf)/2, 256))
	for i := 0; i+1 < len(buf); i += 2 {
		v := binary.LittleEndian.Uint16(buf[i : i+2])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
		if len(u16) >= 256 {
			break
		}
	}
	if len(u16) == 0 {
		return ""
	}
	return string(utf16.Decode(u16))
}

func extractUTF16LEStrings(buf []byte, minChars int) []string {
	var out []string
	var cur []uint16
	flush := func() {
		if len(cur) >= minChars {
			out = append(out, string(utf16.Decode(cur)))
		}
		cur = cur[:0]
	}
	for i := 0; i+1 < len(buf); i += 2 {
		v := binary.LittleEndian.Uint16(buf[i : i+2])
		if v >= 0x20 && v <= 0x7e {
			cur = append(cur, v)
		} else {
			flush()
		}
	}
	flush()
	return out
}

// RegistryKeyTracker maps kernel KeyObject handles to full registry key paths
// so SetValueKey (ID 5) and DeleteValueKey (ID 6) ETW events can be attributed
// to the exact key opened by CreateKey (ID 1) or OpenKey (ID 2).
type RegistryKeyTracker struct {
	mu         sync.RWMutex
	maxEntries int
	keys       map[uint64]string
	order      []uint64
}

// NewRegistryKeyTracker creates a bounded KeyObject -> KeyPath cache.
func NewRegistryKeyTracker(maxEntries int) *RegistryKeyTracker {
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	return &RegistryKeyTracker{
		maxEntries: maxEntries,
		keys:       make(map[uint64]string, min(maxEntries, 256)),
	}
}

func (t *RegistryKeyTracker) Set(keyObj uint64, path string) {
	if t == nil || keyObj == 0 || path == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.keys[keyObj]; !exists {
		if len(t.keys) >= t.maxEntries && len(t.order) > 0 {
			evict := t.maxEntries / 8
			if evict < 1 {
				evict = 1
			}
			for i := 0; i < evict && len(t.order) > 0; i++ {
				old := t.order[0]
				t.order = t.order[1:]
				delete(t.keys, old)
			}
		}
		t.order = append(t.order, keyObj)
	}
	t.keys[keyObj] = path
}

func (t *RegistryKeyTracker) Get(keyObj uint64) (string, bool) {
	if t == nil || keyObj == 0 {
		return "", false
	}
	t.mu.RLock()
	p, ok := t.keys[keyObj]
	t.mu.RUnlock()
	return p, ok
}

func (t *RegistryKeyTracker) Delete(keyObj uint64) {
	if t == nil || keyObj == 0 {
		return
	}
	t.mu.Lock()
	delete(t.keys, keyObj)
	t.mu.Unlock()
}

func readPtrUint64(buf []byte, offset, ptrSize int) (uint64, bool) {
	if offset < 0 || offset+ptrSize > len(buf) {
		return 0, false
	}
	if ptrSize == 8 {
		return binary.LittleEndian.Uint64(buf[offset : offset+8]), true
	}
	return uint64(binary.LittleEndian.Uint32(buf[offset : offset+4])), true
}

func readUTF16LEStringWithLen(buf []byte, offset int) (s string, next int) {
	if offset >= len(buf) {
		return "", len(buf)
	}
	var u16 []uint16
	pos := offset
	for pos+1 < len(buf) {
		v := binary.LittleEndian.Uint16(buf[pos : pos+2])
		pos += 2
		if v == 0 {
			break
		}
		u16 = append(u16, v)
		if len(u16) >= 512 {
			break
		}
	}
	if len(u16) == 0 {
		return "", pos
	}
	return string(utf16.Decode(u16)), pos
}

func joinRegistryPath(base, rel string) string {
	base = strings.TrimRight(strings.TrimSpace(base), `\`)
	rel = strings.TrimLeft(strings.TrimSpace(rel), `\`)
	switch {
	case base == "":
		return rel
	case rel == "":
		return base
	default:
		return base + `\` + rel
	}
}

// ParseKernelRegistryEvent parses Microsoft-Windows-Kernel-Registry events:
//   - ID 1 (CreateKey) / ID 2 (OpenKey): updates tracker; only ID 1 emits "create"
//   - ID 5 (SetValueKey): resolves KeyObject via tracker and appends ValueName
//   - ID 6 (DeleteValueKey): resolves KeyObject via tracker and appends ValueName
//   - ID 7 (CloseKey): removes KeyObject from tracker
func ParseKernelRegistryEvent(eventID uint16, ptrSize int, buf []byte, tracker *RegistryKeyTracker) (op, targetPath string, emit bool) {
	if ptrSize != 4 && ptrSize != 8 {
		ptrSize = 8
	}
	switch eventID {
	case 1, 2: // CreateKey / OpenKey
		baseObj, ok1 := readPtrUint64(buf, 0, ptrSize)
		keyObj, ok2 := readPtrUint64(buf, ptrSize, ptrSize)
		if !ok1 || !ok2 {
			return "", "", false
		}
		// Status(4) + Disposition(4)
		off := ptrSize*2 + 8
		baseName, next := readUTF16LEStringWithLen(buf, off)
		relName, _ := readUTF16LEStringWithLen(buf, next)
		if baseName == "" && baseObj != 0 && tracker != nil {
			if resolved, ok := tracker.Get(baseObj); ok {
				baseName = resolved
			}
		}
		full := joinRegistryPath(baseName, relName)
		if full == "" {
			if scanned, ok := ParseKernelRegistryUserData(buf); ok {
				full = scanned
			}
		}
		if keyObj != 0 && full != "" && tracker != nil {
			tracker.Set(keyObj, full)
		}
		if eventID == 1 && full != "" {
			return "create", full, true
		}
		return "", "", false

	case 5: // SetValueKey: KeyObject(ptr), Status(4), Type(4), DataSize(4), ValueName(UTF16Z)
		keyObj, ok := readPtrUint64(buf, 0, ptrSize)
		if !ok {
			return "", "", false
		}
		valName, _ := readUTF16LEStringWithLen(buf, ptrSize+12)
		if keyPath, found := tracker.Get(keyObj); found {
			return "set", joinRegistryPath(keyPath, valName), true
		}
		if scanned, ok := ParseKernelRegistryUserData(buf); ok {
			return "set", scanned, true
		}
		return "", "", false

	case 6: // DeleteValueKey: KeyObject(ptr), Status(4), ValueName(UTF16Z)
		keyObj, ok := readPtrUint64(buf, 0, ptrSize)
		if !ok {
			return "", "", false
		}
		valName, _ := readUTF16LEStringWithLen(buf, ptrSize+4)
		if keyPath, found := tracker.Get(keyObj); found {
			return "delete", joinRegistryPath(keyPath, valName), true
		}
		if scanned, ok := ParseKernelRegistryUserData(buf); ok {
			return "delete", scanned, true
		}
		return "", "", false

	case 7: // CloseKey: KeyObject(ptr)
		if keyObj, ok := readPtrUint64(buf, 0, ptrSize); ok && tracker != nil {
			tracker.Delete(keyObj)
		}
		return "", "", false

	default:
		return "", "", false
	}
}

func isRootedETWPath(s string) bool {
	if strings.HasPrefix(s, `\`) || strings.HasPrefix(s, `/`) {
		return true
	}
	return len(s) >= 3 && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) && s[1] == ':' && s[2] == '\\'
}

// ParseKernelProcessStartUserData extracts ProcessID, ParentProcessID and ImageName
// from Microsoft-Windows-Kernel-Process Event ID 1 (ProcessStart) across manifest
// versions:
//   - v0/v1: ProcessID(4), CreateTime(8), ParentProcessID(4), SessionID(4), [Flags(4), UserSID(var)], ImageName
//   - v2: ProcessID(4), CreateTime(8), ParentProcessID(4), SessionID(4), Flags(4), ImageName...
//   - v3/v4 (Windows 10/11): ProcessID(4), ProcessSequenceNumber(8), CreateTime(8),
//     ParentProcessID(4), ParentProcessSequenceNumber(8), SessionID(4), Flags(4),
//     ElevationType(4), IsElevated(4), MandatoryLabel(SID), ImageName
func ParseKernelProcessStartUserData(version uint8, buf []byte) (pid, ppid uint32, image string, ok bool) {
	if version >= 3 {
		if len(buf) < 32 {
			return 0, 0, "", false
		}
		pid = binary.LittleEndian.Uint32(buf[0:4])
		ppid = binary.LittleEndian.Uint32(buf[20:24])
		var cand48, cand32 string
		if len(buf) > 48 {
			cand48 = extractETWProcessImage(buf[48:])
		}
		cand32 = extractETWProcessImage(buf[32:])
		switch {
		case isRootedETWPath(cand48):
			image = cand48
		case isRootedETWPath(cand32):
			image = cand32
		case cand48 != "":
			image = cand48
		default:
			image = cand32
		}
		return pid, ppid, image, true
	}

	if version == 2 {
		if len(buf) < 24 {
			return 0, 0, "", false
		}
		pid = binary.LittleEndian.Uint32(buf[0:4])
		ppid = binary.LittleEndian.Uint32(buf[12:16])
		image = extractETWProcessImage(buf[24:])
		return pid, ppid, image, true
	}

	if len(buf) < 20 {
		return 0, 0, "", false
	}
	pid = binary.LittleEndian.Uint32(buf[0:4])
	ppid = binary.LittleEndian.Uint32(buf[12:16])
	if len(buf) > 20 {
		// Support both legacy 20-byte test headers and real v1 headers (Flags + SID at 20..).
		if buf[20] >= 0x20 && buf[20] <= 0x7e {
			image = readNullTerminatedANSIPrefix(buf[20:])
		} else if len(buf) > 24 {
			image = extractETWProcessImage(buf[24:])
		}
	}
	return pid, ppid, image, true
}

func extractETWProcessImage(tail []byte) string {
	if len(tail) == 0 {
		return ""
	}
	// ETW win:SID is either a raw SID (Revision=1, SubAuthorityCount<=15 -> 8+4*N bytes)
	// or a 64-bit TOKEN_USER header (16 bytes) followed by a SID.
	offset := 0
	if sidLen := parseWindowsSIDLength(tail); sidLen > 0 && sidLen < len(tail) {
		offset = sidLen
	} else if len(tail) > 24 {
		if sidLen := parseWindowsSIDLength(tail[16:]); sidLen > 0 && 16+sidLen < len(tail) {
			offset = 16 + sidLen
		}
	}
	rem := tail[offset:]
	if len(rem) >= 4 && rem[1] == 0 && rem[3] == 0 && rem[0] != 0 {
		return decodeUTF16LEPrefix(rem)
	}
	if s := readNullTerminatedANSIPrefix(rem); len(s) >= 3 {
		return s
	}
	for _, cand := range extractUTF16LEStrings(rem, 4) {
		if strings.Contains(cand, `\`) || strings.HasSuffix(strings.ToLower(cand), ".exe") {
			return cand
		}
	}
	return ""
}

func parseWindowsSIDLength(b []byte) int {
	if len(b) < 8 {
		return 0
	}
	rev := b[0]
	subCount := int(b[1])
	if rev != 1 || subCount < 0 || subCount > 15 {
		return 0
	}
	total := 8 + 4*subCount
	if total > len(b) {
		return 0
	}
	return total
}

func readNullTerminatedANSIPrefix(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
		if c < 0x20 || c > 0x7e {
			return ""
		}
	}
	return string(b)
}
