package posture

import (
	"strings"

	"sentinel/pkg/agent/trust"
)

// InferInstallDir determines a safe application installation directory from
// InstallLocation, DisplayIcon, or UninstallString registry fields.
func InferInstallDir(installLoc, displayIcon, uninstallStr string) string {
	if dir := cleanSafeInstallDir(installLoc); dir != "" {
		return dir
	}
	if exe := extractExePath(displayIcon); exe != "" {
		if dir := cleanSafeInstallDir(parentDirCross(exe)); dir != "" {
			return dir
		}
	}
	if exe := extractExePath(uninstallStr); exe != "" {
		if dir := cleanSafeInstallDir(parentDirCross(exe)); dir != "" {
			return dir
		}
	}
	return ""
}

func parentDirCross(p string) string {
	p = strings.TrimRight(strings.TrimSpace(p), `\/`)
	if idx := strings.LastIndexAny(p, `\/`); idx > 0 {
		return p[:idx]
	}
	return ""
}

// CollectInventoryInstallDirs returns deduplicated safe install directories
// discovered across an endpoint's installed software inventory.
func CollectInventoryInstallDirs(pkgs []PackageInfo) []string {
	seen := make(map[string]bool)
	var out []string
	for _, p := range pkgs {
		dir := InferInstallDir(p.InstallLocation, "", p.UninstallString)
		if dir == "" {
			continue
		}
		key := strings.ToLower(strings.ReplaceAll(dir, `\`, "/"))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, dir)
	}
	return out
}

// CollectInventoryPublishers returns deduplicated non-CA publisher names from inventory.
func CollectInventoryPublishers(pkgs []PackageInfo) []string {
	seen := make(map[string]bool)
	var out []string
	for _, p := range pkgs {
		pub := strings.TrimSpace(p.Publisher)
		if pub == "" || pub == "-" || len(pub) < 3 {
			continue
		}
		lower := strings.ToLower(pub)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			continue
		}
		if trust.IsCertificateAuthorityName(pub) {
			continue
		}
		if seen[lower] {
			continue
		}
		seen[lower] = true
		out = append(out, pub)
	}
	return out
}

func extractExePath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var candidate string
	if strings.HasPrefix(s, `"`) {
		if end := strings.Index(s[1:], `"`); end >= 0 {
			candidate = s[1 : 1+end]
		}
	} else {
		// Strip trailing icon index (,0) or CLI flags.
		if idx := strings.Index(strings.ToLower(s), ".exe"); idx >= 0 {
			candidate = s[:idx+4]
		} else {
			candidate = strings.Split(s, ",")[0]
		}
	}
	candidate = strings.TrimSpace(candidate)
	lower := strings.ToLower(candidate)
	if !strings.HasSuffix(lower, ".exe") {
		return ""
	}
	// Ignore generic OS helper launchers that do not point to the app's own folder.
	for _, skip := range []string{"msiexec.exe", "rundll32.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe"} {
		if strings.HasSuffix(lower, skip) {
			return ""
		}
	}
	return candidate
}

func cleanSafeInstallDir(raw string) string {
	d := strings.Trim(strings.TrimSpace(raw), `"`)
	d = strings.TrimRight(d, `\/`)
	if d == "" || len(d) < 4 {
		return ""
	}
	norm := strings.ToLower(strings.ReplaceAll(d, `\`, "/"))
	// Reject root drives, core OS folders, and user-writable portable drop folders.
	if len(norm) == 2 && norm[1] == ':' {
		return ""
	}
	for _, exact := range []string{
		"c:/windows", "c:/windows/system32", "c:/windows/syswow64",
		"c:/program files", "c:/program files (x86)",
		"c:/users", "/usr", "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/tmp", "/var/tmp",
	} {
		if norm == exact {
			return ""
		}
	}
	for _, seg := range []string{"/downloads", "/desktop", "/documents", "/temp", "/tmp/", "/dev/shm"} {
		if strings.Contains(norm, seg) {
			return ""
		}
	}
	return d
}
