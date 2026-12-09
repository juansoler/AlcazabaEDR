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
