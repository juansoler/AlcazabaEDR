package posture

import (
	"strconv"
	"strings"
)

const maxInventoryPackages = 1000

// DetectLinuxDistroEcosystem inspects /etc/os-release content to distinguish
// Ubuntu from Debian for accurate OSV/CVE vulnerability matching.
func DetectLinuxDistroEcosystem(osReleaseContent string) string {
	lower := strings.ToLower(osReleaseContent)
	for _, line := range strings.Split(lower, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "id=") {
			val := strings.Trim(strings.TrimPrefix(line, "id="), `"'`)
			switch val {
			case "ubuntu":
				return "Ubuntu"
			case "debian":
				return "Debian"
			case "alpine":
				return "Alpine"
			case "rhel", "centos", "rocky", "almalinux", "fedora":
				return "RPM"
			}
		}
	}
	if strings.Contains(lower, "ubuntu") {
		return "Ubuntu"
	}
	return "Debian"
}

// ParseDPKGStatus parses Debian/Ubuntu /var/lib/dpkg/status into installed packages.
func ParseDPKGStatus(content string) []PackageInfo {
	return ParseDPKGStatusForEcosystem(content, "Debian")
}

// ParseDPKGStatusForEcosystem parses /var/lib/dpkg/status with an explicit ecosystem
// label (e.g. "Ubuntu" vs "Debian") so downstream OSV/CVE lookups match the right branch.
func ParseDPKGStatusForEcosystem(content, ecosystem string) []PackageInfo {
	if strings.TrimSpace(ecosystem) == "" {
		ecosystem = "Debian"
	}
	var pkgs []PackageInfo
	var name, version, status, maintainer string
	var sizeKB int64

	flush := func() {
		if name != "" && version != "" && strings.Contains(status, "installed") && len(pkgs) < maxInventoryPackages {
			pkgs = append(pkgs, PackageInfo{
				Name:      name,
				Version:   version,
				Ecosystem: ecosystem,
				Source:    "dpkg",
				Publisher: maintainer,
				SizeKB:    sizeKB,
				Scope:     "machine",
				PackageID: name,
			})
		}
		name, version, status, maintainer = "", "", "", ""
		sizeKB = 0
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
		case strings.HasPrefix(line, "Maintainer: "):
			maintainer = strings.TrimSpace(strings.TrimPrefix(line, "Maintainer: "))
		case strings.HasPrefix(line, "Installed-Size: "):
			if v, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "Installed-Size: ")), 10, 64); err == nil && v > 0 {
				sizeKB = v
			}
		}
	}
	flush()
	return pkgs
}

// ParseAPKInstalled parses Alpine /lib/apk/db/installed into installed packages.
func ParseAPKInstalled(content string) []PackageInfo {
	var pkgs []PackageInfo
	var name, version, maintainer string
	var sizeKB int64

	flush := func() {
		if name != "" && version != "" && len(pkgs) < maxInventoryPackages {
			pkgs = append(pkgs, PackageInfo{
				Name:      name,
				Version:   version,
				Ecosystem: "Alpine",
				Source:    "apk",
				Publisher: maintainer,
				SizeKB:    sizeKB,
				Scope:     "machine",
				PackageID: name,
			})
		}
		name, version, maintainer = "", "", ""
		sizeKB = 0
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
		case strings.HasPrefix(line, "m:"):
			maintainer = strings.TrimSpace(strings.TrimPrefix(line, "m:"))
		case strings.HasPrefix(line, "I:"):
			if v, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "I:")), 10, 64); err == nil && v > 0 {
				sizeKB = v / 1024
			}
		}
	}
	flush()
	return pkgs
}

// ParseRPMQuery parses tab-separated `rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t%{SIZE}\n'` output.
func ParseRPMQuery(content string) []PackageInfo {
	var pkgs []PackageInfo
	for _, line := range strings.Split(content, "\n") {
		if len(pkgs) >= maxInventoryPackages {
			break
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		ver := strings.TrimSpace(parts[1])
		if name == "" || ver == "" {
			continue
		}
		var vendor string
		if len(parts) >= 3 {
			vendor = strings.TrimSpace(parts[2])
			if vendor == "(none)" {
				vendor = ""
			}
		}
		var sizeKB int64
		if len(parts) >= 4 {
			if b, err := strconv.ParseInt(strings.TrimSpace(parts[3]), 10, 64); err == nil && b > 0 {
				sizeKB = b / 1024
			}
		}
		pkgs = append(pkgs, PackageInfo{
			Name:      name,
			Version:   ver,
			Ecosystem: "RPM",
			Source:    "rpm",
			Publisher: vendor,
			SizeKB:    sizeKB,
			Scope:     "machine",
			PackageID: name,
		})
	}
	return pkgs
}

// ParseSnapList parses `snap list` output into installed snap packages.
func ParseSnapList(content string) []PackageInfo {
	var pkgs []PackageInfo
	for i, line := range strings.Split(content, "\n") {
		if len(pkgs) >= maxInventoryPackages {
			break
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if i == 0 && strings.EqualFold(fields[0], "Name") {
			continue
		}
		name := fields[0]
		ver := fields[1]
		var publisher string
		if len(fields) >= 5 {
			publisher = fields[4]
		}
		pkgs = append(pkgs, PackageInfo{
			Name:      name,
			Version:   ver,
			Ecosystem: "Snap",
			Source:    "snap",
			Publisher: publisher,
			Scope:     "machine",
			PackageID: name,
		})
	}
	return pkgs
}
