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
	HostID                string                 `json:"host_id"`
	TotalPackages         int                    `json:"total_packages"`
	TotalCVEs             int                    `json:"total_cves"`
	ShieldedPackages      int                    `json:"shielded_packages"`
	PatchRequiredPackages int                    `json:"patch_required_packages"`
	CreatedRules          int                    `json:"created_rules"`
	ActivatedBuiltins     int                    `json:"activated_builtins"`
	UpdatedRules          int                    `json:"updated_rules"`
	LibraryAdvisories     int                    `json:"library_advisories"`
	Items                 []AutoShieldItemResult `json:"items"`
	PushedAgents          int                    `json:"pushed_agents"`
	FleetWideChange       bool                   `json:"-"`
}

type packageProcessProfile struct {
	ParentProcesses []string
	IsLibraryOrCore bool
	PatchOnly       bool
	Note            string
}

var defaultForbiddenChildren = []string{
	"sh", "bash", "dash", "cmd.exe", "powershell.exe", "pwsh.exe",
	"curl", "wget", "nc", "ncat", "socat", "python", "python3", "perl",
}

var defaultForbiddenCmdPatterns = []string{
	"/dev/shm/", "mkfifo", "base64 -d", "chmod +x /tmp/", "ld.so.preload",
}

// compensatingHostDaemons lists only strict network-facing service daemons that
// should not legitimately spawn arbitrary shells or download utilities.
// General-purpose runtimes and sshd are intentionally excluded to avoid false positives.
var compensatingHostDaemons = []string{
	"nginx", "apache2", "httpd", "php-fpm", "php-cgi", "php-cgi.exe",
	"tomcat", "postgres", "mysqld", "mariadbd", "redis-server", "smbd",
	"exim4", "dovecot", "squid", "named", "cupsd",
	"w3wp.exe", "spoolsv.exe", "sqlservr.exe",
}

func isShellOrCLITool(lowerPkg string) bool {
	switch lowerPkg {
	case "dash", "bash", "sh", "zsh", "fish", "ash", "ksh", "csh", "tcsh", "mksh", "busybox",
		"systemd", "cron", "anacron", "at", "aide", "sudo", "su",
		"docker", "docker-ce", "docker.io", "containerd", "runc", "podman", "supervisord", "runit",
		"openssh-client",
		"git", "curl", "wget", "tar", "gzip", "xz-utils", "bzip2", "unzip", "7zip", "p7zip", "p7zip-full",
		"vim", "nano", "less", "grep", "sed", "awk", "gawk", "findutils", "dpkg", "apt",
		"python", "python3", "perl", "ruby", "nodejs", "node",
		"ffmpeg", "imagemagick", "ghostscript":
		return true
	}
	for _, prefix := range []string{"python3", "vim", "p7zip", "docker", "containerd", "nodejs", "ffmpeg", "imagemagick", "ghostscript"} {
		if strings.HasPrefix(lowerPkg, prefix) {
			return true
		}
	}
	return false
}

// isNonRuntimeShieldableCVE returns true when enriched vulnerability metadata is
// present and every advisory is a DoS or info-disclosure flaw that cannot be
// mitigated by blocking child processes.
func isNonRuntimeShieldableCVE(details []enrichment.VulnDetail) (bool, string) {
	if len(details) == 0 {
		return false, ""
	}
	for _, d := range details {
		cls := strings.ToLower(strings.TrimSpace(d.AttackClass))
		if cls != "dos" && cls != "info_disclosure" {
			return false, ""
		}
	}
	return true, "Vulnerabilidad clasificada como DoS/divulgación sin vector de ejecución de comandos; un bloqueo de procesos hijos no mitiga este CVE. Aplica el parche oficial del SO."
}

func resolvePackageProfile(pkgName string) packageProcessProfile {
	p := strings.ToLower(strings.TrimSpace(pkgName))
	switch {
	case isShellOrCLITool(p):
		return packageProcessProfile{
			PatchOnly: true,
			Note:      "Shell, runtime o herramienta CLI de propósito general: bloquear sus procesos hijos generaría falsos positivos (p. ej. healthchecks, cron o scripts). Requiere parche oficial del SO.",
		}
	case strings.HasPrefix(p, "nginx"):
		return packageProcessProfile{ParentProcesses: []string{"nginx", "nginx.exe"}}
	case strings.HasPrefix(p, "apache2") || strings.HasPrefix(p, "httpd"):
		return packageProcessProfile{ParentProcesses: []string{"apache2", "httpd", "httpd.exe"}}
	case strings.HasPrefix(p, "php"):
		return packageProcessProfile{ParentProcesses: []string{"php-fpm", "php-cgi", "php-cgi.exe", "php"}}
	case strings.HasPrefix(p, "tomcat"):
		return packageProcessProfile{ParentProcesses: []string{"tomcat", "tomcat.exe"}}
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
	case p == "accountsservice":
		return packageProcessProfile{ParentProcesses: []string{"accounts-daemon"}}
	case isLibraryOrCorePackage(p):
		return packageProcessProfile{
			ParentProcesses: compensatingHostDaemons,
			IsLibraryOrCore: true,
			Note:            "Librería o componente base del SO: protegida con guardia compensatoria anti post-explotación sobre servicios expuestos. Se recomienda parcheo oficial (apt/SO).",
		}
	default:
		return packageProcessProfile{
			PatchOnly: true,
			Note:      "Paquete sin perfil de servicio de red específico: no se crea bloqueo automático de procesos hijos para evitar falsos positivos. Aplica el parche oficial del SO o define una regla personalizada.",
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

		// 1. Prefer an existing built-in rule matching any exact CVE (or normalized alias).
		matchCVEs := append([]string(nil), cves...)
		for _, d := range v.Details {
			if d.ID != "" {
				matchCVEs = append(matchCVEs, d.ID)
			}
			matchCVEs = append(matchCVEs, d.Aliases...)
		}
		if builtinID, found := m.findBuiltinMatchLocked(matchCVEs, pkgLower); found {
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

		// 1b. Skip creating runtime child-process guards for DoS/info-disclosure-only CVEs.
		if nonShieldable, reason := isNonRuntimeShieldableCVE(v.Details); nonShieldable {
			staleID := fmt.Sprintf("vp-auto-%s-%s", hostShort, sanitizeIDSegment(pkgName))
			if existing, ok := m.rules[staleID]; ok && !existing.BuiltIn {
				delete(m.rules, staleID)
				changed = true
			}
			result.PatchRequiredPackages++
			result.Items = append(result.Items, AutoShieldItemResult{
				Package:        pkgName,
				Version:        v.Version,
				CVEIDs:         cves,
				Action:         "patch_required",
				ProtectionType: "advisory_patch_required",
				Note:           reason,
			})
			continue
		}

		// 2. Determine process profile for this package.
		profile := resolvePackageProfile(pkgName)
		if profile.PatchOnly {
			staleID := fmt.Sprintf("vp-auto-%s-%s", hostShort, sanitizeIDSegment(pkgName))
			if existing, ok := m.rules[staleID]; ok && !existing.BuiltIn {
				delete(m.rules, staleID)
				changed = true
			}
			result.PatchRequiredPackages++
			result.Items = append(result.Items, AutoShieldItemResult{
				Package:        pkgName,
				Version:        v.Version,
				CVEIDs:         cves,
				Action:         "patch_required",
				ProtectionType: "advisory_patch_required",
				Note:           profile.Note,
			})
			continue
		}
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

		// 3. Create or update dedicated per-host per-package compensating runtime guard.
		ruleID := fmt.Sprintf("vp-auto-%s-%s", hostShort, sanitizeIDSegment(pkgName))
		ruleName := fmt.Sprintf("Guardia Compensatoria: %s (%s)", pkgName, hostID)
		if len(ruleName) > 80 {
			ruleName = fmt.Sprintf("Guardia Compensatoria: %s", pkgName)
		}
		desc := fmt.Sprintf("Guardia compensatoria post-explotación para %s %s en %s. CVEs asociados (sin firma específica): %s.",
			pkgName, v.Version, hostID, formatSnippetList(cves, 6))
		if profile.Note != "" {
			desc += " " + profile.Note
		}

		existing, exists := m.rules[ruleID]
		rule := common.VirtualPatchRule{
			ID:                ruleID,
			Name:              ruleName,
			CVEID:             formatPrimaryCVE(cves),
			ShieldKind:        "compensating_guard",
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
			ID:         libRuleID,
			Name:       libRuleName,
			CVEID:      formatPrimaryCVE(uniqLibCVEs),
			ShieldKind: "compensating_guard",
			Severity:   "high",
			Category:   "runtime_guard",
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
				AutoContain:          false,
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

func normalizeCVEID(id string) string {
	upper := strings.ToUpper(strings.TrimSpace(id))
	for _, prefix := range []string{"DEBIAN-", "UBUNTU-", "ALPINE-", "RHSA-"} {
		if strings.HasPrefix(upper, prefix) {
			return strings.TrimPrefix(upper, prefix)
		}
	}
	return upper
}

func (m *Manager) findBuiltinMatchLocked(cves []string, _ string) (string, bool) {
	cveSet := make(map[string]bool, len(cves)*2)
	for _, c := range cves {
		upper := strings.ToUpper(strings.TrimSpace(c))
		if upper == "" {
			continue
		}
		cveSet[upper] = true
		cveSet[normalizeCVEID(upper)] = true
	}
	// Exact CVE / normalized distro-prefixed CVE match on built-in rules only.
	// Never match unrelated CVEs by loose product substring.
	for id, r := range m.rules {
		if !r.BuiltIn {
			continue
		}
		ruleCVE := strings.ToUpper(strings.TrimSpace(r.CVEID))
		if ruleCVE != "" && (cveSet[ruleCVE] || cveSet[normalizeCVEID(ruleCVE)]) {
			return id, true
		}
	}
	return "", false
}
