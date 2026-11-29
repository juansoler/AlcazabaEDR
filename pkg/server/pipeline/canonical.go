package pipeline

import (
	"crypto/sha256"
	"net/netip"
	"strings"
)

// Helpers that turn the values reported by an agent into one canonical form.
// They are shared by the ingest normalizer and the detection engines so that
// both compare the same representation of a hash or an address.

// CanonicalSHA256 returns hash as a lower-case SHA-256 digest when the value
// really is one (64 hexadecimal characters), and "" otherwise. A value that
// is not a valid digest must never take part in a comparison, so callers use
// the empty result to mean "no usable hash".
func CanonicalSHA256(hash string) string {
	return CanonicalHex(hash, sha256.Size)
}

// CanonicalHex returns value as a lower-case hexadecimal digest of the given
// byte length, and "" when the value is not one. MD5 and SHA-1 are weaker
// digests kept only for compatibility with older telemetry; new code uses
// CanonicalSHA256.
func CanonicalHex(value string, size int) string {
	value = strings.ToLower(strings.TrimSpace(value))
	if len(value) != size*2 || !isLowerHex(value) {
		return ""
	}
	return value
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ParseAddr parses an IP address into its canonical form. IPv4-mapped IPv6
// addresses are unmapped, so "::ffff:203.0.113.7" and "203.0.113.7" are the
// same address. The second result is false for anything that is not an IP
// address; such a value is never replaced by a guess.
func ParseAddr(ip string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// CanonicalIP returns the canonical text of an IP address, or "" when the
// value is not an address.
func CanonicalIP(ip string) string {
	addr, ok := ParseAddr(ip)
	if !ok {
		return ""
	}
	return addr.String()
}
