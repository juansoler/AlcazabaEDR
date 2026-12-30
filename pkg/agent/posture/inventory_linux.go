//go:build linux

package posture

import (
	"context"
	"os"
	"os/exec"
	"time"
)

// CollectInventory reads installed Linux packages from dpkg, apk, rpm, and snap.
func CollectInventory() []PackageInfo {
	var pkgs []PackageInfo
	if raw, err := os.ReadFile("/var/lib/dpkg/status"); err == nil {
		eco := "Debian"
		if osRel, err := os.ReadFile("/etc/os-release"); err == nil {
			eco = DetectLinuxDistroEcosystem(string(osRel))
		}
		pkgs = ParseDPKGStatusForEcosystem(string(raw), eco)
	} else if raw, err := os.ReadFile("/lib/apk/db/installed"); err == nil {
		pkgs = ParseAPKInstalled(string(raw))
	} else if _, err := exec.LookPath("rpm"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\t%{SIZE}\n").Output(); err == nil {
			pkgs = ParseRPMQuery(string(out))
		}
	}

	if _, err := exec.LookPath("snap"); err == nil && len(pkgs) < maxInventoryPackages {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, "snap", "list").Output(); err == nil {
			snaps := ParseSnapList(string(out))
			for _, s := range snaps {
				if len(pkgs) >= maxInventoryPackages {
					break
				}
				pkgs = append(pkgs, s)
			}
		}
	}
	return pkgs
}
