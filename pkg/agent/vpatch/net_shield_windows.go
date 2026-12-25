//go:build windows

package vpatch

import (
	"fmt"
	"strconv"
	"strings"

	"sentinel/pkg/common"
)

const winNetShieldPrefix = "Sentinel VPatch "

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
		if dir != "in" && dir != "out" {
			dir = "in"
		}

		switch strings.ToLower(strings.TrimSpace(cfg.Action)) {
		case "restrict_to_cidrs":
			ranges := computeIPv4ComplementRanges(cfg.AllowedCIDRs, serverIP)
			if len(ranges) == 0 {
				continue
			}
			args := []string{
				"advfirewall", "firewall", "add", "rule",
				"name=" + ruleName,
				"dir=" + dir,
				"action=block",
				"protocol=" + proto,
				"localport=" + strconv.Itoa(cfg.Port),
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

		case "block_all":
			ranges := computeIPv4ComplementRanges(nil, serverIP)
			args := []string{
				"advfirewall", "firewall", "add", "rule",
				"name=" + ruleName,
				"dir=" + dir,
				"action=block",
				"protocol=" + proto,
				"localport=" + strconv.Itoa(cfg.Port),
				"remoteip=" + strings.Join(ranges, ","),
			}
			if dir == "out" {
				args[len(args)-2] = "remoteport=" + strconv.Itoa(cfg.Port)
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

// CleanupAll removes previously created Windows Firewall virtual patch rules.
func (e *NetShieldExecutor) CleanupAll() {
	for _, name := range e.activeIDs {
		_, _ = e.runCmd("netsh", "advfirewall", "firewall", "delete", "rule", "name="+name)
	}
	e.activeIDs = nil
}
