package pipeline

// IsPrivateIP reports whether an address needs no routing to reach from the
// local network: private, loopback or link-local ranges. Such a destination
// is less suspicious than a public one, but it is never treated as trusted.
// A value that is not an IP address is not private: it earns no reduction.
func IsPrivateIP(ip string) bool {
	addr, ok := ParseAddr(ip)
	if !ok {
		return false
	}
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast()
}
