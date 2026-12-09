package posture

import "strings"

const maxInventoryPackages = 1000

// ParseDPKGStatus parses Debian/Ubuntu /var/lib/dpkg/status into installed packages.
func ParseDPKGStatus(content string) []PackageInfo {
	var pkgs []PackageInfo
	var name, version, status string

	flush := func() {
		if name != "" && version != "" && strings.Contains(status, "installed") && len(pkgs) < maxInventoryPackages {
			pkgs = append(pkgs, PackageInfo{
				Name:      name,
				Version:   version,
				Ecosystem: "Debian",
				Source:    "dpkg",
			})
		}
		name, version, status = "", "", ""
	}

	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(line, "Package: "):
			name = strings.TrimSpace(strings.TrimPrefix(line, "Package: "))
		case strings.HasPrefix(line, "Version: "):
			version = strings.TrimSpace(strings.TrimPrefix(line, "Version: "))
		case strings.HasPrefix(line, "Status: "):
			status = strings.TrimSpace(strings.TrimPrefix(line, "Status: "))
		}
	}
	flush()
	return pkgs
}

// ParseAPKInstalled parses Alpine /lib/apk/db/installed into installed packages.
func ParseAPKInstalled(content string) []PackageInfo {
	var pkgs []PackageInfo
	var name, version string

	flush := func() {
		if name != "" && version != "" && len(pkgs) < maxInventoryPackages {
			pkgs = append(pkgs, PackageInfo{
				Name:      name,
				Version:   version,
				Ecosystem: "Alpine",
				Source:    "apk",
			})
		}
		name, version = "", ""
	}

	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			flush()
			continue
		}
		switch {
		case strings.HasPrefix(line, "P:"):
			name = strings.TrimSpace(strings.TrimPrefix(line, "P:"))
		case strings.HasPrefix(line, "V:"):
			version = strings.TrimSpace(strings.TrimPrefix(line, "V:"))
		}
	}
	flush()
	return pkgs
}
