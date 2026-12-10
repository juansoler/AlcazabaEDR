//go:build linux

package sysmgmt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// CheckOSUpdates checks for pending package upgrades via apt, dnf, or apk.
func CheckOSUpdates(ctx context.Context, hostID string) OSUpdatesReport {
	rep := OSUpdatesReport{
		HostID:    hostID,
		OS:        runtime.GOOS,
		CheckedAt: time.Now().Unix(),
	}
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		rep.RebootRequired = true
	}

	switch {
	case hasBinary("apt-get"):
		rep.Manager = "apt"
		_, _, _ = runCommandCapture(ctx, "apt-get", []string{"update", "-qq"}, "DEBIAN_FRONTEND=noninteractive")
		out, err := runControlledOutput(ctx, "apt", []string{"list", "--upgradable"})
		if err != nil {
			rep.Error = err.Error()
			return rep
		}
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "Listing...") {
				continue
			}
			// format: pkg/repo version arch [upgradable from: old_ver]
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			name := strings.SplitN(fields[0], "/", 2)[0]
			avail := fields[1]
			cur := ""
			if idx := strings.Index(line, "upgradable from:"); idx != -1 {
				cur = strings.TrimSuffix(strings.TrimSpace(line[idx+len("upgradable from:"):]), "]")
			}
			rep.Updates = append(rep.Updates, OSUpdateInfo{
				ID:               name,
				Title:            name,
				CurrentVersion:   cur,
				AvailableVersion: avail,
				Category:         "apt",
			})
		}
		rep.Count = len(rep.Updates)
		return rep

	case hasBinary("dnf"):
		rep.Manager = "dnf"
		out, err := runControlledOutput(ctx, "dnf", []string{"check-update", "--quiet"})
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 100 {
				rep.Error = err.Error()
				return rep
			}
		}
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 {
				continue
			}
			name := strings.SplitN(fields[0], ".", 2)[0]
			rep.Updates = append(rep.Updates, OSUpdateInfo{
				ID:               name,
				Title:            fields[0],
				AvailableVersion: fields[1],
				Category:         fields[2],
			})
		}
		rep.Count = len(rep.Updates)
		return rep

	case hasBinary("apk"):
		rep.Manager = "apk"
		_, _, _ = runCommandCapture(ctx, "apk", []string{"update"})
		out, err := runControlledOutput(ctx, "apk", []string{"version", "-l", "<"})
		if err != nil {
			rep.Error = err.Error()
			return rep
		}
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 || fields[0] == "Installed:" {
				continue
			}
			rep.Updates = append(rep.Updates, OSUpdateInfo{
				ID:               fields[0],
				Title:            fields[0],
				CurrentVersion:   fields[0],
				AvailableVersion: fields[2],
				Category:         "apk",
			})
		}
		rep.Count = len(rep.Updates)
		return rep

	default:
		rep.Error = "no supported Linux package manager (apt/dnf/apk) found"
		return rep
	}
}

// ApplyOSUpdates upgrades all or specified validated packages on Linux.
func ApplyOSUpdates(ctx context.Context, packages []string) (string, error) {
	validPkgs := make([]string, 0, len(packages))
	for _, p := range packages {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if err := ValidatePackageID(p); err != nil {
			return "", err
		}
		validPkgs = append(validPkgs, p)
	}

	switch {
	case hasBinary("apt-get"):
		_, _, _ = runCommandCapture(ctx, "apt-get", []string{"update", "-qq"}, "DEBIAN_FRONTEND=noninteractive")
		args := []string{"upgrade", "-y"}
		if len(validPkgs) > 0 {
			args = append([]string{"install", "--only-upgrade", "-y"}, validPkgs...)
		}
		_, out, err := runCommandCapture(ctx, "apt-get", args, "DEBIAN_FRONTEND=noninteractive")
		return out, err
	case hasBinary("dnf"):
		args := []string{"upgrade", "-y"}
		if len(validPkgs) > 0 {
			args = append(args, validPkgs...)
		}
		_, out, err := runCommandCapture(ctx, "dnf", args)
		return out, err
	case hasBinary("apk"):
		args := []string{"upgrade", "--no-cache"}
		if len(validPkgs) > 0 {
			args = append([]string{"add", "--upgrade", "--no-cache"}, validPkgs...)
		}
		_, out, err := runCommandCapture(ctx, "apk", args)
		return out, err
	default:
		return "", fmt.Errorf("no supported Linux package manager found")
	}
}

func hasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
