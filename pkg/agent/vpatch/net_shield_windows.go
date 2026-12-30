//go:build windows

package vpatch

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"sentinel/pkg/common"
)

const (
	winNetShieldPrefix = "Sentinel VPatch "
	winCIDRChunkSize   = 150
)

// Apply replaces all managed Windows Firewall virtual patch rules with the active set.
func (e *NetShieldExecutor) Apply(rules []common.VirtualPatchRule) (int, []string) {
	e.CleanupAll()
	active := activeNetworkRules(rules)
	if len(active) == 0 {
		return 0, nil
	}

	serverIP := resolveServerIP(e.serverAddr)
	var errs []string
	applied := 0

	for _, rule := range active {
		cfg := rule.NetworkShield
		ruleName := winNetShieldPrefix + sanitizeRuleName(rule.ID)
		proto := strings.ToUpper(strings.TrimSpace(cfg.Protocol))
		if proto == "" {
			proto = "TCP"
		}
		dir := strings.ToLower(strings.TrimSpace(cfg.Direction))
		if dir != "in" && dir != "out" && dir != "both" {
			dir = "in"
		}

		switch strings.ToLower(strings.TrimSpace(cfg.Action)) {
		case "block_cidrs":
			valid := filterSafeBlockedCIDRs(cfg.BlockedCIDRs, serverIP)
			if len(valid) == 0 {
				continue
			}
			dirs := []string{dir}
			if dir == "both" {
				dirs = []string{"in", "out"}
			}
			ruleApplied := false
			for _, d := range dirs {
				for i := 0; i < len(valid); i += winCIDRChunkSize {
					end := i + winCIDRChunkSize
					if end > len(valid) {
						end = len(valid)
					}
					batch := valid[i:end]
					name := fmt.Sprintf("%s-%s-b%d", ruleName, d, i/winCIDRChunkSize)
					args := []string{
						"advfirewall", "firewall", "add", "rule",
						"name=" + name,
						"dir=" + d,
						"action=block",
						"protocol=" + proto,
						"remoteip=" + strings.Join(batch, ","),
					}
					if cfg.Port > 0 && proto != "ANY" {
						if d == "out" {
							args = append(args, "remoteport="+strconv.Itoa(cfg.Port))
						} else {
							args = append(args, "localport="+strconv.Itoa(cfg.Port))
						}
					}
					if cfg.ProcessPath != "" {
						args = append(args, "program="+cfg.ProcessPath)
					}
					if out, err := e.runCmd("netsh", args...); err != nil {
						errs = append(errs, fmt.Sprintf("netsh %s failed: %v: %s", name, err, strings.TrimSpace(string(out))))
						continue
					}
					e.activeIDs = append(e.activeIDs, name)
					ruleApplied = true
				}
			}
			if ruleApplied {
				applied++
			}

		case "restrict_to_cidrs":
			ranges := computeIPv4ComplementRanges(cfg.AllowedCIDRs, serverIP)
			if len(ranges) == 0 {
				continue
			}
			portArg := "localport=" + strconv.Itoa(cfg.Port)
			if dir == "out" {
				portArg = "remoteport=" + strconv.Itoa(cfg.Port)
			}
			args := []string{
				"advfirewall", "firewall", "add", "rule",
				"name=" + ruleName,
				"dir=" + dir,
				"action=block",
				"protocol=" + proto,
				portArg,
				"remoteip=" + strings.Join(ranges, ","),
			}
			if cfg.ProcessPath != "" {
				args = append(args, "program="+cfg.ProcessPath)
			}
			if out, err := e.runCmd("netsh", args...); err != nil {
				errs = append(errs, fmt.Sprintf("netsh %s failed: %v: %s", rule.ID, err, strings.TrimSpace(string(out))))
				continue
			}
			e.activeIDs = append(e.activeIDs, ruleName)
			// Block IPv6 bypass when no IPv6 allowlist/server IP is present.
			if (serverIP == nil || serverIP.To4() != nil) && !hasIPv6Entry(cfg.AllowedCIDRs) {
				v6Name := ruleName + "-v6"
				v6Args := []string{
					"advfirewall", "firewall", "add", "rule",
					"name=" + v6Name,
					"dir=" + dir,
					"action=block",
					"protocol=" + proto,
					portArg,
					"remoteip=::/0",
				}
				if cfg.ProcessPath != "" {
					v6Args = append(v6Args, "program="+cfg.ProcessPath)
				}
				if _, err := e.runCmd("netsh", v6Args...); err == nil {
					e.activeIDs = append(e.activeIDs, v6Name)
				}
			}
			applied++

		case "block_all":
			ranges := computeIPv4ComplementRanges(nil, serverIP)
			portArg := "localport=" + strconv.Itoa(cfg.Port)
			if dir == "out" {
				portArg = "remoteport=" + strconv.Itoa(cfg.Port)
			}
			args := []string{
				"advfirewall", "firewall", "add", "rule",
				"name=" + ruleName,
				"dir=" + dir,
				"action=block",
				"protocol=" + proto,
				portArg,
				"remoteip=" + strings.Join(ranges, ","),
			}
			if cfg.ProcessPath != "" {
				args = append(args, "program="+cfg.ProcessPath)
			}
			if out, err := e.runCmd("netsh", args...); err != nil {
				errs = append(errs, fmt.Sprintf("netsh %s failed: %v: %s", rule.ID, err, strings.TrimSpace(string(out))))
				continue
			}
			e.activeIDs = append(e.activeIDs, ruleName)
			if serverIP == nil || serverIP.To4() != nil {
				v6Name := ruleName + "-v6"
				v6Args := []string{
					"advfirewall", "firewall", "add", "rule",
					"name=" + v6Name,
					"dir=" + dir,
					"action=block",
					"protocol=" + proto,
					portArg,
					"remoteip=::/0",
				}
				if cfg.ProcessPath != "" {
					v6Args = append(v6Args, "program="+cfg.ProcessPath)
				}
				if _, err := e.runCmd("netsh", v6Args...); err == nil {
					e.activeIDs = append(e.activeIDs, v6Name)
				}
			}
			applied++

		case "block_egress_ports":
			ports := cfg.EgressPorts
			if len(ports) == 0 && cfg.Port > 0 {
				ports = []int{cfg.Port}
			}
			portStrs := make([]string, 0, len(ports))
			for _, p := range ports {
				portStrs = append(portStrs, strconv.Itoa(p))
			}
			ranges := computeIPv4ComplementRanges(cfg.AllowedCIDRs, serverIP)
			args := []string{
				"advfirewall", "firewall", "add", "rule",
				"name=" + ruleName,
				"dir=out",
				"action=block",
				"protocol=" + proto,
				"remoteport=" + strings.Join(portStrs, ","),
				"remoteip=" + strings.Join(ranges, ","),
			}
			if cfg.ProcessPath != "" {
				args = append(args, "program="+cfg.ProcessPath)
			}
			if out, err := e.runCmd("netsh", args...); err != nil {
				errs = append(errs, fmt.Sprintf("netsh %s failed: %v: %s", rule.ID, err, strings.TrimSpace(string(out))))
				continue
			}
			e.activeIDs = append(e.activeIDs, ruleName)
			applied++
		}
	}

	return applied, errs
}

func hasIPv6Entry(entries []string) bool {
	for _, e := range entries {
		if strings.Contains(e, ":") {
			return true
		}
	}
	return false
}

func filterSafeBlockedCIDRs(raw []string, serverIP net.IP) []string {
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, item := range raw {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(item)
		if err != nil {
			if ip := net.ParseIP(item); ip != nil && ip.To4() != nil {
				if serverIP != nil && serverIP.Equal(ip) {
					continue
				}
				c := ip.String() + "/32"
				if !seen[c] {
					seen[c] = true
					out = append(out, c)
				}
			}
			continue
		}
		if ipNet.IP.To4() == nil {
			continue
		}
		if serverIP != nil && ipNet.Contains(serverIP) {
			continue
		}
		c := ipNet.String()
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

// CleanupAll removes previously created Windows Firewall virtual patch rules,
// including orphaned "Sentinel VPatch *" rules surviving a restart/crash.
func (e *NetShieldExecutor) CleanupAll() {
	seen := make(map[string]bool)
	for _, name := range e.activeIDs {
		seen[name] = true
		_, _ = e.runCmd("netsh", "advfirewall", "firewall", "delete", "rule", "name="+name)
	}
	if out, err := e.runCmd("netsh", "advfirewall", "firewall", "show", "rule", "name=all"); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "Rule Name:") {
				name := strings.TrimSpace(strings.TrimPrefix(line, "Rule Name:"))
				if strings.HasPrefix(name, winNetShieldPrefix) && !seen[name] {
					seen[name] = true
					_, _ = e.runCmd("netsh", "advfirewall", "firewall", "delete", "rule", "name="+name)
				}
			}
		}
	}
	e.activeIDs = nil
}
