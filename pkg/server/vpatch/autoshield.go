package vpatch

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"sentinel/pkg/common"
	"sentinel/pkg/server/enrichment"
	"sentinel/pkg/server/fleet"
)

// AutoShieldRequest configures automatic virtual patch generation for a host's
// detected CVEs (from OSV.dev / cached software inventory).
type AutoShieldRequest struct {
	HostID               string                            `json:"host_id"`
	Packages             []string                          `json:"packages,omitempty"`
	Mode                 string                            `json:"mode,omitempty"` // "enforce" (default) | "detect"
	IncludeNetworkShield bool                              `json:"include_network_shield,omitempty"`
	Vulnerabilities      []enrichment.PackageVulnerability `json:"vulnerabilities,omitempty"`
}

// AutoShieldItemResult describes how one vulnerable package was shielded.
type AutoShieldItemResult struct {
	Package        string   `json:"package"`
	Version        string   `json:"version"`
	CVEIDs         []string `json:"cve_ids"`
	RuleID         string   `json:"rule_id"`
	RuleName       string   `json:"rule_name"`
	Action         string   `json:"action"`          // "activated_builtin" | "created_custom" | "updated_custom" | "already_shielded"
	ProtectionType string   `json:"protection_type"` // "waf_and_runtime" | "network_and_runtime" | "runtime_guard" | "library_compensating_guard"
	Note           string   `json:"note,omitempty"`
}

// AutoShieldResult summarizes all virtual shields activated or generated for a host.
type AutoShieldResult struct {
	HostID            string                 `json:"host_id"`
	TotalPackages     int                    `json:"total_packages"`
	TotalCVEs         int                    `json:"total_cves"`
	ShieldedPackages  int                    `json:"shielded_packages"`
	CreatedRules      int                    `json:"created_rules"`
	ActivatedBuiltins int                    `json:"activated_builtins"`
	UpdatedRules      int                    `json:"updated_rules"`
	LibraryAdvisories int                    `json:"library_advisories"`
	Items             []AutoShieldItemResult `json:"items"`
	PushedAgents      int                    `json:"pushed_agents"`
	FleetWideChange   bool                   `json:"-"`
}

type packageProcessProfile struct {
	ParentProcesses []string
	IsLibraryOrCore bool
	Note            string
}

var defaultForbiddenChildren = []string{
	"sh", "bash", "dash", "cmd.exe", "powershell.exe", "pwsh.exe",
	"curl", "wget", "nc", "ncat", "socat", "python", "python3", "perl",
}

var defaultForbiddenCmdPatterns = []string{
	"/dev/shm/", "mkfifo", "base64 -d", "chmod +x /tmp/", "ld.so.preload",
}

var compensatingHostDaemons = []string{
	"nginx", "apache2", "httpd", "php-fpm", "php-cgi", "php-cgi.exe",
	"java", "java.exe", "tomcat", "python3", "node", "perl", "ruby",
	"sshd", "postfix", "exim4", "dovecot", "squid", "postgres", "mysqld",
	"mariadbd", "redis-server", "smbd", "w3wp.exe", "spoolsv.exe", "sqlservr.exe",
}

func resolvePackageProfile(pkgName string) packageProcessProfile {
	p := strings.ToLower(strings.TrimSpace(pkgName))
	switch {
	case strings.HasPrefix(p, "openssh") || p == "ssh":
		return packageProcessProfile{ParentProcesses: []string{"sshd"}}
	case strings.HasPrefix(p, "nginx"):
		return packageProcessProfile{ParentProcesses: []string{"nginx", "nginx.exe"}}
	case strings.HasPrefix(p, "apache2") || strings.HasPrefix(p, "httpd"):
		return packageProcessProfile{ParentProcesses: []string{"apache2", "httpd", "httpd.exe"}}
	case strings.HasPrefix(p, "php"):
		return packageProcessProfile{ParentProcesses: []string{"php-fpm", "php-cgi", "php-cgi.exe", "php"}}
	case p == "7zip" || strings.HasPrefix(p, "p7zip"):
		return packageProcessProfile{ParentProcesses: []string{"7z", "7zz", "7za", "7zr", "7z.exe"}}
	case p == "tar":
		return packageProcessProfile{ParentProcesses: []string{"tar"}}
	case p == "gzip" || strings.HasPrefix(p, "xz-utils") || p == "bzip2" || p == "unzip":
		return packageProcessProfile{ParentProcesses: []string{"gzip", "xz", "bzip2", "unzip"}}
	case p == "curl":
		return packageProcessProfile{ParentProcesses: []string{"curl", "curl.exe"}}
	case p == "wget":
		return packageProcessProfile{ParentProcesses: []string{"wget", "wget.exe"}}
	case p == "git":
		return packageProcessProfile{ParentProcesses: []string{"git", "git.exe"}}
	case strings.HasPrefix(p, "vim"):
		return packageProcessProfile{ParentProcesses: []string{"vim", "vim.basic", "vim.tiny"}}
	case p == "sudo":
		return packageProcessProfile{ParentProcesses: []string{"sudo"}}
	case strings.HasPrefix(p, "ffmpeg"):
		return packageProcessProfile{ParentProcesses: []string{"ffmpeg", "ffprobe"}}
	case strings.HasPrefix(p, "imagemagick"):
		return packageProcessProfile{ParentProcesses: []string{"convert", "magick", "identify"}}
	case strings.HasPrefix(p, "ghostscript"):
		return packageProcessProfile{ParentProcesses: []string{"gs"}}
	case strings.HasPrefix(p, "python"):
		return packageProcessProfile{ParentProcesses: []string{"python", "python3", "python.exe"}}
	case strings.HasPrefix(p, "perl"):
		return packageProcessProfile{ParentProcesses: []string{"perl", "perl.exe"}}
	case strings.HasPrefix(p, "ruby"):
		return packageProcessProfile{ParentProcesses: []string{"ruby", "ruby.exe"}}
	case strings.HasPrefix(p, "nodejs") || p == "node":
		return packageProcessProfile{ParentProcesses: []string{"node", "nodejs", "node.exe"}}
	case strings.HasPrefix(p, "openjdk") || strings.HasPrefix(p, "java"):
		return packageProcessProfile{ParentProcesses: []string{"java", "javaw.exe", "java.exe"}}
	case strings.HasPrefix(p, "tomcat"):
		return packageProcessProfile{ParentProcesses: []string{"java", "tomcat", "tomcat.exe"}}
	case strings.HasPrefix(p, "postgresql") || strings.HasPrefix(p, "postgres"):
		return packageProcessProfile{ParentProcesses: []string{"postgres", "postgres.exe"}}
	case strings.HasPrefix(p, "mariadb") || strings.HasPrefix(p, "mysql"):
		return packageProcessProfile{ParentProcesses: []string{"mariadbd", "mysqld", "mysqld.exe"}}
	case strings.HasPrefix(p, "redis"):
		return packageProcessProfile{ParentProcesses: []string{"redis-server"}}
	case strings.HasPrefix(p, "samba") || p == "smbd":
		return packageProcessProfile{ParentProcesses: []string{"smbd", "nmbd"}}
	case p == "postfix":
		return packageProcessProfile{ParentProcesses: []string{"master", "smtpd", "cleanup"}}
	case strings.HasPrefix(p, "exim"):
		return packageProcessProfile{ParentProcesses: []string{"exim4", "exim"}}
	case strings.HasPrefix(p, "dovecot"):
		return packageProcessProfile{ParentProcesses: []string{"dovecot", "imap", "pop3"}}
	case strings.HasPrefix(p, "bind9") || p == "named":
		return packageProcessProfile{ParentProcesses: []string{"named"}}
	case strings.HasPrefix(p, "cups"):
		return packageProcessProfile{ParentProcesses: []string{"cupsd"}}
	case p == "squid":
		return packageProcessProfile{ParentProcesses: []string{"squid"}}
	case strings.HasPrefix(p, "docker") || strings.HasPrefix(p, "containerd"):
		return packageProcessProfile{ParentProcesses: []string{"dockerd", "containerd"}}
	case p == "accountsservice":
		return packageProcessProfile{ParentProcesses: []string{"accounts-daemon"}}
	case p == "systemd":
		return packageProcessProfile{ParentProcesses: []string{"systemd", "systemd-journald", "systemd-logind"}}
	case isLibraryOrCorePackage(p):
		return packageProcessProfile{
			ParentProcesses: compensatingHostDaemons,
			IsLibraryOrCore: true,
			Note:            "Librería o componente base del SO: protegida con guardia compensatoria anti post-explotación sobre servicios expuestos. Se recomienda parcheo oficial (apt/SO).",
		}
	default:
		base := sanitizeIDSegment(p)
		if base == "" {
			base = p
		}
		return packageProcessProfile{
			ParentProcesses: []string{p, base},
			Note:            "Escudo runtime de contención post-explotación generado automáticamente para este paquete.",
		}
	}
}

func isLibraryOrCorePackage(lowerPkg string) bool {
	if strings.HasPrefix(lowerPkg, "lib") ||
		strings.HasPrefix(lowerPkg, "linux-image") ||
		strings.HasPrefix(lowerPkg, "linux-headers") ||
		strings.HasPrefix(lowerPkg, "linux-libc") {
		return true
	}
	switch lowerPkg {
	case "libc6", "glibc", "tzdata", "zlib1g", "openssl", "ca-certificates", "coreutils", "binutils":
		return true
	}
	return false
}

func sanitizeIDSegment(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if r == '-' || r == '_' || r == '.' {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 28 {
		out = out[:28]
	}
	return out
}

func shortHostID(hostID string) string {
	h := sanitizeIDSegment(hostID)
	if len(h) > 16 {
		h = h[:16]
	}
	if h == "" {
		return "host"
	}
	return h
}

func formatPrimaryCVE(ids []string) string {
	if len(ids) == 0 {
		return "OSV-AUTO"
	}
	if len(ids) == 1 {
		return strings.ToUpper(strings.TrimSpace(ids[0]))
	}
	return fmt.Sprintf("%s (+%d)", strings.ToUpper(strings.TrimSpace(ids[0])), len(ids)-1)
}

func formatSnippetList(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s (+%d más)", strings.Join(items[:max], ", "), len(items)-max)
}

func dedupSortedStrings(items []string) []string {
	seen := make(map[string]bool, len(items))
	var out []string
	for _, it := range items {
		trimmed := strings.TrimSpace(it)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, trimmed)
	}
	sort.Strings(out)
	return out
}

// AutoShieldHost activates matching built-in shields and generates host-scoped
// runtime virtual patch rules for every vulnerable package detected on the host.
// Shared libraries/kernel packages are consolidated into one clean compensating
// runtime guard per host so the dashboard stays readable while full exposure
// tracking marks every covered package as shielded.
func (m *Manager) AutoShieldHost(inv fleet.CachedInventory, req AutoShieldRequest) AutoShieldResult {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "detect" {
		mode = "enforce"
	}
	hostID := strings.TrimSpace(req.HostID)
	if hostID == "" {
		hostID = strings.TrimSpace(inv.HostID)
	}

	filterSet := make(map[string]bool, len(req.Packages))
	for _, p := range req.Packages {
		if pl := strings.ToLower(strings.TrimSpace(p)); pl != "" {
			filterSet[pl] = true
		}
	}

	vulns := inv.Vulnerabilities
	if len(req.Vulnerabilities) > 0 {
		vulns = req.Vulnerabilities
	}

	result := AutoShieldResult{
		HostID: hostID,
		Items:  []AutoShieldItemResult{},
	}
	if len(vulns) == 0 || hostID == "" {
		return result
	}

	now := time.Now().Unix()
	hostShort := shortHostID(hostID)

	var libPackages []string
	var libCVEs []string
	var libItemIndices []int

	m.mu.Lock()
	defer m.mu.Unlock()

	changed := false

	for _, v := range vulns {
		pkgName := strings.TrimSpace(v.Package)
		if pkgName == "" || len(v.VulnIDs) == 0 {
			continue
		}
		pkgLower := strings.ToLower(pkgName)
		if len(filterSet) > 0 && !filterSet[pkgLower] {
			continue
		}

		cves := dedupSortedStrings(v.VulnIDs)
		result.TotalPackages++
		result.TotalCVEs += len(cves)

		// 1. Prefer an existing built-in rule matching any CVE or target product.
		if builtinID, found := m.findBuiltinMatchLocked(cves, pkgLower); found {
			r := m.rules[builtinID]
			action := "already_shielded"
			if !r.Enabled || !strings.EqualFold(r.Mode, mode) || !ruleAppliesToHost(&r, hostID) {
				r.Enabled = true
				r.Mode = mode
				if len(r.TargetHosts) > 0 && !ruleAppliesToHost(&r, hostID) {
					r.TargetHosts = append(r.TargetHosts, hostID)
				}
				r.UpdatedAt = now
				m.rules[builtinID] = r
				action = "activated_builtin"
				changed = true
				result.ActivatedBuiltins++
				if len(r.TargetHosts) == 0 {
					result.FleetWideChange = true
				}
			}
			pType := "runtime_guard"
			if r.HTTPShield != nil && r.RuntimeGuard != nil {
				pType = "waf_and_runtime"
			} else if r.NetworkShield != nil {
				pType = "network_and_runtime"
			}
			result.ShieldedPackages++
			result.Items = append(result.Items, AutoShieldItemResult{
				Package:        pkgName,
				Version:        v.Version,
				CVEIDs:         cves,
				RuleID:         r.ID,
				RuleName:       r.Name,
				Action:         action,
				ProtectionType: pType,
				Note:           "Cubierto por escudo integrado oficial.",
			})
			continue
		}

		// 2. Determine process profile for this package.
		profile := resolvePackageProfile(pkgName)
		if profile.IsLibraryOrCore {
			libPackages = append(libPackages, pkgName)
			libCVEs = append(libCVEs, cves...)
			result.LibraryAdvisories++
			result.ShieldedPackages++
			libItemIndices = append(libItemIndices, len(result.Items))
			result.Items = append(result.Items, AutoShieldItemResult{
				Package:        pkgName,
				Version:        v.Version,
				CVEIDs:         cves,
				ProtectionType: "library_compensating_guard",
				Note:           profile.Note,
			})
			continue
		}

		// 3. Create or update dedicated per-host per-package runtime guard.
		ruleID := fmt.Sprintf("vp-auto-%s-%s", hostShort, sanitizeIDSegment(pkgName))
		ruleName := fmt.Sprintf("Escudo CVE: %s (%s)", pkgName, hostID)
		if len(ruleName) > 80 {
			ruleName = fmt.Sprintf("Escudo CVE: %s", pkgName)
		}
		desc := fmt.Sprintf("Guardia virtual post-explotación para %s %s en %s. CVEs: %s.",
			pkgName, v.Version, hostID, formatSnippetList(cves, 6))
		if profile.Note != "" {
			desc += " " + profile.Note
		}

		existing, exists := m.rules[ruleID]
		rule := common.VirtualPatchRule{
			ID:                ruleID,
			Name:              ruleName,
			CVEID:             formatPrimaryCVE(cves),
			Severity:          "high",
			Category:          "runtime_guard",
			Description:       desc,
			Enabled:           true,
			Mode:              mode,
			TargetHosts:       []string{hostID},
			TargetProducts:    []string{pkgName},
			MITRETags:         []string{"attack.initial_access", "attack.t1190", "attack.execution"},
			BuiltIn:           false,
			AutoBlockAttacker: false,
			RuntimeGuard: &common.RuntimeGuardConfig{
				ParentProcesses:      profile.ParentProcesses,
				ForbiddenChildren:    append([]string(nil), defaultForbiddenChildren...),
				ForbiddenCmdPatterns: append([]string(nil), defaultForbiddenCmdPatterns...),
				AutoContain:          mode == "enforce",
			},
			CreatedAt: now,
			UpdatedAt: now,
		}
		if exists {
			rule.CreatedAt = existing.CreatedAt
			m.rules[ruleID] = rule
			result.UpdatedRules++
			changed = true
		} else {
			m.rules[ruleID] = rule
			result.CreatedRules++
			changed = true
		}

		action := "created_custom"
		if exists {
			action = "updated_custom"
		}
		result.ShieldedPackages++
		result.Items = append(result.Items, AutoShieldItemResult{
			Package:        pkgName,
			Version:        v.Version,
			CVEIDs:         cves,
			RuleID:         rule.ID,
			RuleName:       rule.Name,
			Action:         action,
			ProtectionType: "runtime_guard",
			Note:           profile.Note,
		})
	}

	// 4. Create or update ONE consolidated compensating guard for shared libs/kernel packages.
	if len(libPackages) > 0 {
		libRuleID := fmt.Sprintf("vp-auto-%s-shared-libs", hostShort)
		libRuleName := fmt.Sprintf("Guardia Compensatoria Librerías SO (%s)", hostID)
		if len(libRuleName) > 80 {
			libRuleName = "Guardia Compensatoria Librerías SO"
		}
		existing, exists := m.rules[libRuleID]
		mergedProducts := append([]string(nil), libPackages...)
		if exists {
			mergedProducts = append(mergedProducts, existing.TargetProducts...)
		}
		mergedProducts = dedupSortedStrings(mergedProducts)
		uniqLibCVEs := dedupSortedStrings(libCVEs)

		libRule := common.VirtualPatchRule{
			ID:       libRuleID,
			Name:     libRuleName,
			CVEID:    formatPrimaryCVE(uniqLibCVEs),
			Severity: "high",
			Category: "runtime_guard",
			Description: fmt.Sprintf("Control compensatorio post-explotación para %d librería(s)/componente(s) base del SO (%s). Supervisa servicios expuestos ante ejecución de shells o payloads en /dev/shm. Recomendado aplicar parches oficiales del SO.",
				len(mergedProducts), formatSnippetList(mergedProducts, 8)),
			Enabled:           true,
			Mode:              mode,
			TargetHosts:       []string{hostID},
			TargetProducts:    mergedProducts,
			MITRETags:         []string{"attack.initial_access", "attack.t1190", "attack.privilege_escalation"},
			BuiltIn:           false,
			AutoBlockAttacker: false,
			RuntimeGuard: &common.RuntimeGuardConfig{
				ParentProcesses:      append([]string(nil), compensatingHostDaemons...),
				ForbiddenChildren:    append([]string(nil), defaultForbiddenChildren...),
				ForbiddenCmdPatterns: append([]string(nil), defaultForbiddenCmdPatterns...),
				AutoContain:          mode == "enforce",
			},
			CreatedAt: now,
			UpdatedAt: now,
		}
		if exists {
			libRule.CreatedAt = existing.CreatedAt
			result.UpdatedRules++
		} else {
			result.CreatedRules++
		}
		m.rules[libRuleID] = libRule
		changed = true

		action := "created_custom"
		if exists {
			action = "updated_custom"
		}
		for _, idx := range libItemIndices {
			result.Items[idx].RuleID = libRule.ID
			result.Items[idx].RuleName = libRule.Name
			result.Items[idx].Action = action
		}
	}

	if changed {
		m.saveRulesLocked()
	}
	return result
}

func (m *Manager) findBuiltinMatchLocked(cves []string, pkgLower string) (string, bool) {
	cveSet := make(map[string]bool, len(cves))
	for _, c := range cves {
		cveSet[strings.ToUpper(strings.TrimSpace(c))] = true
	}
	// Exact CVE match on built-in rules first.
	for id, r := range m.rules {
		if !r.BuiltIn {
			continue
		}
		if cveSet[strings.ToUpper(strings.TrimSpace(r.CVEID))] {
			return id, true
		}
	}
	// Product match on built-in rules only for non-library services/tools.
	if isLibraryOrCorePackage(pkgLower) {
		return "", false
	}
	for id, r := range m.rules {
		if !r.BuiltIn || len(r.TargetProducts) == 0 {
			continue
		}
		for _, prod := range r.TargetProducts {
			pl := strings.ToLower(strings.TrimSpace(prod))
			if pl != "" && (pl == pkgLower || strings.Contains(pkgLower, pl)) {
				return id, true
			}
		}
	}
	return "", false
}
