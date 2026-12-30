//go:build linux

package vpatch

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"sentinel/pkg/common"
)

const linuxVPatchTable = "sentinel_vpatch"

// Apply atomically replaces the dedicated inet sentinel_vpatch nftables table.
func (e *NetShieldExecutor) Apply(rules []common.VirtualPatchRule) (int, []string) {
	active := activeNetworkRules(rules)
	if len(active) == 0 {
		e.CleanupAll()
		return 0, nil
	}

	serverIP := resolveServerIP(e.serverAddr)
	var inputRules []string
	var outputRules []string
	var setDefs []string
	var errs []string
	applied := 0
	geoSetIdx := 0

	for _, rule := range active {
		cfg := rule.NetworkShield
		proto := strings.ToLower(strings.TrimSpace(cfg.Protocol))
		if proto != "udp" && proto != "any" {
			proto = "tcp"
		}
		switch strings.ToLower(strings.TrimSpace(cfg.Action)) {
		case "block_cidrs":
			var v4, v6 []string
			for _, c := range cfg.BlockedCIDRs {
				canonical, fam, ok := validateNFTAddrOrCIDR(c)
				if !ok {
					errs = append(errs, fmt.Sprintf("invalid CIDR/IP %q in rule %s skipped", c, rule.ID))
					continue
				}
				if fam == "ip6" {
					v6 = append(v6, canonical)
				} else {
					v4 = append(v4, canonical)
				}
			}
			if len(v4) == 0 && len(v6) == 0 {
				continue
			}
			dir := strings.ToLower(strings.TrimSpace(cfg.Direction))
			if dir != "in" && dir != "out" && dir != "both" {
				dir = "in"
			}
			portMatch := ""
			if cfg.Port > 0 && proto != "any" {
				portMatch = fmt.Sprintf(" %s dport %d", proto, cfg.Port)
			}
			geoSetIdx++
			if len(v4) > 0 {
				setName := fmt.Sprintf("geo_v4_%d", geoSetIdx)
				setDefs = append(setDefs, fmt.Sprintf("\tset %s {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { %s }\n\t}", setName, strings.Join(v4, ", ")))
				if dir == "in" || dir == "both" {
					inputRules = append(inputRules, fmt.Sprintf("\t\tip saddr @%s%s drop", setName, portMatch))
				}
				if dir == "out" || dir == "both" {
					outputRules = append(outputRules, fmt.Sprintf("\t\tip daddr @%s%s drop", setName, portMatch))
				}
			}
			if len(v6) > 0 {
				setName := fmt.Sprintf("geo_v6_%d", geoSetIdx)
				setDefs = append(setDefs, fmt.Sprintf("\tset %s {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t\tauto-merge\n\t\telements = { %s }\n\t}", setName, strings.Join(v6, ", ")))
				if dir == "in" || dir == "both" {
					inputRules = append(inputRules, fmt.Sprintf("\t\tip6 saddr @%s%s drop", setName, portMatch))
				}
				if dir == "out" || dir == "both" {
					outputRules = append(outputRules, fmt.Sprintf("\t\tip6 daddr @%s%s drop", setName, portMatch))
				}
			}
			applied++

		case "restrict_to_cidrs":
			for _, c := range cfg.AllowedCIDRs {
				canonical, fam, ok := validateNFTAddrOrCIDR(c)
				if !ok {
					errs = append(errs, fmt.Sprintf("invalid CIDR/IP %q in rule %s skipped", c, rule.ID))
					continue
				}
				if cfg.Direction == "out" {
					outputRules = append(outputRules, fmt.Sprintf("\t\t%s daddr %s %s dport %d accept", fam, canonical, proto, cfg.Port))
				} else {
					inputRules = append(inputRules, fmt.Sprintf("\t\t%s saddr %s %s dport %d accept", fam, canonical, proto, cfg.Port))
				}
			}
			if cfg.Direction == "out" {
				outputRules = append(outputRules, fmt.Sprintf("\t\t%s dport %d drop", proto, cfg.Port))
			} else {
				inputRules = append(inputRules, fmt.Sprintf("\t\t%s dport %d drop", proto, cfg.Port))
			}
			applied++

		case "block_all":
			if cfg.Direction == "out" {
				outputRules = append(outputRules, fmt.Sprintf("\t\t%s dport %d drop", proto, cfg.Port))
			} else {
				inputRules = append(inputRules, fmt.Sprintf("\t\t%s dport %d drop", proto, cfg.Port))
			}
			applied++

		case "block_egress_ports":
			ports := cfg.EgressPorts
			if len(ports) == 0 && cfg.Port > 0 {
				ports = []int{cfg.Port}
			}
			if len(ports) == 0 {
				continue
			}
			portStrs := make([]string, 0, len(ports))
			for _, p := range ports {
				portStrs = append(portStrs, strconv.Itoa(p))
			}
			outputRules = append(outputRules, fmt.Sprintf("\t\t%s dport { %s } drop", proto, strings.Join(portStrs, ", ")))
			applied++
		}
	}

	var script strings.Builder
	script.WriteString(fmt.Sprintf("add table inet %s\n", linuxVPatchTable))
	script.WriteString(fmt.Sprintf("flush table inet %s\n", linuxVPatchTable))
	script.WriteString(fmt.Sprintf("table inet %s {\n", linuxVPatchTable))
	for _, sdef := range setDefs {
		script.WriteString(sdef + "\n")
	}
	script.WriteString("\tchain input {\n\t\ttype filter hook input priority -5; policy accept;\n")
	script.WriteString("\t\tiif \"lo\" accept\n\t\tct state established,related accept\n")
	if serverIP != nil {
		fam := "ip"
		if serverIP.To4() == nil {
			fam = "ip6"
		}
		script.WriteString(fmt.Sprintf("\t\t%s saddr %s accept\n", fam, serverIP.String()))
	}
	for _, line := range inputRules {
		script.WriteString(line + "\n")
	}
	script.WriteString("\t}\n")
	script.WriteString("\tchain output {\n\t\ttype filter hook output priority -5; policy accept;\n")
	script.WriteString("\t\toif \"lo\" accept\n\t\tct state established,related accept\n")
	if serverIP != nil {
		fam := "ip"
		if serverIP.To4() == nil {
			fam = "ip6"
		}
		script.WriteString(fmt.Sprintf("\t\t%s daddr %s accept\n", fam, serverIP.String()))
	}
	for _, line := range outputRules {
		script.WriteString(line + "\n")
	}
	script.WriteString("\t}\n}\n")

	if out, err := e.runStdin(script.String(), "nft", "-f", "-"); err != nil {
		errs = append(errs, fmt.Sprintf("nft vpatch apply failed: %v: %s", err, strings.TrimSpace(string(out))))
		return 0, errs
	}
	return applied, errs
}

func validateNFTAddrOrCIDR(raw string) (canonical, family string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", false
	}
	if ip := net.ParseIP(trimmed); ip != nil {
		if ip.To4() != nil {
			return ip.To4().String(), "ip", true
		}
		return ip.String(), "ip6", true
	}
	_, network, err := net.ParseCIDR(trimmed)
	if err != nil {
		return "", "", false
	}
	if network.IP.To4() != nil {
		return network.String(), "ip", true
	}
	return network.String(), "ip6", true
}

// CleanupAll removes the dedicated sentinel_vpatch nftables table.
func (e *NetShieldExecutor) CleanupAll() {
	_, _ = e.runCmd("nft", "delete", "table", "inet", linuxVPatchTable)
}
