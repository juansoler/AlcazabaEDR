package pipeline

import (
	"net"
	"strings"
)

// IsPrivateIP reports whether an address needs no routing to reach from the
// local network: private, loopback or link-local ranges. Such a destination
// is less suspicious than a public one, but it is never treated as trusted.
func IsPrivateIP(ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return false
	}
	return parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast()
}
