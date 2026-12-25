package vpatch

import (
	"encoding/binary"
	"net"
	"os/exec"
	"sort"
	"strings"

	"sentinel/pkg/common"
)

// CommandRunner executes an OS command and returns combined output.
// Injected in unit tests to verify firewall commands safely.
type CommandRunner func(name string, args ...string) ([]byte, error)

// CommandRunnerWithStdin executes an OS command passing stdin text.
type CommandRunnerWithStdin func(stdin string, name string, args ...string) ([]byte, error)

// NetShieldExecutor reconciles OS-level firewall micro-segmentation rules
// for active virtual patch policies without ever locking out the Sentinel server.
type NetShieldExecutor struct {
	serverAddr string
	runCmd     CommandRunner
	runStdin   CommandRunnerWithStdin
	activeIDs  []string
}

// NewNetShieldExecutor constructs a platform firewall executor.
func NewNetShieldExecutor(serverAddr string) *NetShieldExecutor {
	return &NetShieldExecutor{
		serverAddr: serverAddr,
		runCmd: func(name string, args ...string) ([]byte, error) {
			return exec.Command(name, args...).CombinedOutput()
		},
		runStdin: func(stdin string, name string, args ...string) ([]byte, error) {
			cmd := exec.Command(name, args...)
			cmd.Stdin = strings.NewReader(stdin)
			return cmd.CombinedOutput()
		},
	}
}

func resolveServerIP(addr string) net.IP {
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

func sanitizeRuleName(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

type ipv4Range struct {
	start uint32
	end   uint32
}

func ipToUint32(ip net.IP) (uint32, bool) {
	v4 := ip.To4()
	if v4 == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(v4), true
}

func uint32ToIP(v uint32) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return net.IPv4(b[0], b[1], b[2], b[3]).String()
}

func cidrToRange(raw string) (ipv4Range, bool) {
	e := strings.TrimSpace(raw)
	if e == "" {
		return ipv4Range{}, false
	}
	if ip := net.ParseIP(e); ip != nil {
		if v, ok := ipToUint32(ip); ok {
			return ipv4Range{start: v, end: v}, true
		}
		return ipv4Range{}, false
	}
	_, network, err := net.ParseCIDR(e)
	if err != nil {
		return ipv4Range{}, false
	}
	start, ok := ipToUint32(network.IP)
	if !ok {
		return ipv4Range{}, false
	}
	mask := binary.BigEndian.Uint32(network.Mask)
	end := start | ^mask
	return ipv4Range{start: start, end: end}, true
}

// computeIPv4ComplementRanges returns contiguous IPv4 ranges covering
// 0.0.0.0-255.255.255.255 excluding loopback, the Sentinel server IP, and allowedCIDRs.
func computeIPv4ComplementRanges(allowedCIDRs []string, serverIP net.IP) []string {
	var excluded []ipv4Range
	// Always protect loopback.
	if lr, ok := cidrToRange("127.0.0.0/8"); ok {
		excluded = append(excluded, lr)
	}
	// Always protect Sentinel management server.
	if serverIP != nil {
		if sv, ok := ipToUint32(serverIP); ok {
			excluded = append(excluded, ipv4Range{start: sv, end: sv})
		}
	}
	for _, c := range allowedCIDRs {
		if r, ok := cidrToRange(c); ok {
			excluded = append(excluded, r)
		}
	}
	sort.Slice(excluded, func(i, j int) bool {
		if excluded[i].start == excluded[j].start {
			return excluded[i].end < excluded[j].end
		}
		return excluded[i].start < excluded[j].start
	})

	// Merge overlapping or adjacent ranges.
	var merged []ipv4Range
	for _, r := range excluded {
		if len(merged) == 0 {
			merged = append(merged, r)
			continue
		}
		last := &merged[len(merged)-1]
		if r.start <= last.end || (last.end < 0xffffffff && r.start == last.end+1) {
			if r.end > last.end {
				last.end = r.end
			}
		} else {
			merged = append(merged, r)
		}
	}

	var out []string
	var cursor uint32
	for _, r := range merged {
		if cursor < r.start {
			out = append(out, uint32ToIP(cursor)+"-"+uint32ToIP(r.start-1))
		}
		if r.end == 0xffffffff {
			return out
		}
		cursor = r.end + 1
	}
	out = append(out, uint32ToIP(cursor)+"-255.255.255.255")
	return out
}

func activeNetworkRules(rules []common.VirtualPatchRule) []common.VirtualPatchRule {
	var out []common.VirtualPatchRule
	for _, r := range rules {
		if r.Enabled && strings.EqualFold(r.Mode, "enforce") && r.NetworkShield != nil {
			out = append(out, r)
		}
	}
	return out
}
