package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
)

// resolveHostIP parses or resolves the IP portion of a host or host:port string.
func resolveHostIP(addr string) net.IP {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return nil
	}
	host := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return ip
	}
	if addrs, err := net.LookupIP(host); err == nil && len(addrs) > 0 {
		return addrs[0]
	}
	return nil
}

// validateBlockableIP verifies that rawTarget is a global unicast IP address
// and never matches loopback, link-local, multicast, unspecified, or the
// Sentinel server's own address (preventing self-lockout).
func validateBlockableIP(rawTarget, srvAddr string) (net.IP, string) {
	ip := net.ParseIP(strings.TrimSpace(rawTarget))
	if ip == nil {
		return nil, fmt.Sprintf("network blocking needs an IP address; %q is not one (domains are not supported)", rawTarget)
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return nil, fmt.Sprintf("refusing to block protected local/infrastructure IP %s", ip)
	}
	if srvIP := resolveHostIP(srvAddr); srvIP != nil && srvIP.Equal(ip) {
		return nil, fmt.Sprintf("refusing to block Sentinel management server IP %s", ip)
	}
	return ip, ""
}

// complementIPv4BlockRanges returns 1 or 2 contiguous IPv4 range strings
// ("start-end") covering all of 0.0.0.0..255.255.255.255 EXCEPT excludeIP.
// Windows Filtering Platform (netsh advfirewall) evaluates explicit block rules
// ahead of allow rules, so excluding the Sentinel server IP from the block
// range guarantees the agent's gRPC control channel survives host isolation.
func complementIPv4BlockRanges(excludeIP net.IP) []string {
	v4 := excludeIP.To4()
	if v4 == nil {
		return []string{"0.0.0.0-255.255.255.255"}
	}
	val := binary.BigEndian.Uint32(v4)
	var ranges []string
	if val > 0 {
		ranges = append(ranges, fmt.Sprintf("0.0.0.0-%s", uint32ToIPv4(val-1)))
	}
	if val < 0xffffffff {
		ranges = append(ranges, fmt.Sprintf("%s-255.255.255.255", uint32ToIPv4(val+1)))
	}
	return ranges
}

func uint32ToIPv4(v uint32) net.IP {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return net.IPv4(b[0], b[1], b[2], b[3])
}
