package collectors

import (
	"encoding/binary"
	"strings"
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

// ParseKernelProcessStartUserData extracts ProcessID, ParentProcessID and ImageName
// from Microsoft-Windows-Kernel-Process Event ID 1 (ProcessStart) across manifest
// versions:
//   - v0/v1: ProcessID(4), CreateTime(8), ParentProcessID(4), SessionID(4), [Flags(4), UserSID(var)], ImageName
//   - v2/v3/v4 (Windows 10/11): ProcessID(4), ProcessSequenceNumber(8), CreateTime(8),
//     ParentProcessID(4), SessionID(4), Flags(4), UserSID(var), ImageName
func ParseKernelProcessStartUserData(version uint8, buf []byte) (pid, ppid uint32, image string, ok bool) {
	if version >= 2 {
		if len(buf) < 32 {
			return 0, 0, "", false
		}
		pid = binary.LittleEndian.Uint32(buf[0:4])
		ppid = binary.LittleEndian.Uint32(buf[20:24])
		image = extractETWProcessImage(buf[32:])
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
