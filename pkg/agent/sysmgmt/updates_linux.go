//go:build linux

package sysmgmt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const defaultLinuxPATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

var apkReleaseSuffixRe = regexp.MustCompile(`-r[0-9]+$`)

func linuxUpdateEnv(extra ...string) []string {
	env := []string{"LC_ALL=C"}
	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		env = append(env, "PATH="+defaultLinuxPATH)
	} else {
		missing := false
		for _, dir := range []string{"/usr/sbin", "/sbin"} {
			found := false
			for _, cur := range strings.Split(pathVal, ":") {
				if cur == dir {
					found = true
					break
				}
			}
			if !found {
				missing = true
				break
			}
		}
		if missing {
			env = append(env, "PATH="+defaultLinuxPATH+":"+pathVal)
		}
	}
	return append(env, extra...)
}

func aptUpdateEnv() []string {
	return linuxUpdateEnv(
		"DEBIAN_FRONTEND=noninteractive",
		"NEEDRESTART_MODE=a",
		"UCF_FORCE_CONFFOLD=1",
		"APT_LISTCHANGES_FRONTEND=none",
	)
}

func aptApplyArgs(validPkgs []string) []string {
	args := []string{
		"-y",
		"-o", "DPkg::Lock::Timeout=60",
		"-o", "Dpkg::Options::=--force-confdef",
		"-o", "Dpkg::Options::=--force-confold",
	}
	if len(validPkgs) > 0 {
		args = append(args, "install", "--only-upgrade")
		return append(args, validPkgs...)
	}
	return append(args, "upgrade", "--with-new-pkgs")
}

// parseAPKPackageName splits Alpine "<name>-<ver>-r<rel>" into package name and version.
func parseAPKPackageName(pkgVer string) (string, string) {
	pkgVer = strings.TrimSpace(pkgVer)
	loc := apkReleaseSuffixRe.FindStringIndex(pkgVer)
	if loc == nil {
		return pkgVer, ""
	}
	rel := pkgVer[loc[0]+1:]
	beforeRel := pkgVer[:loc[0]]
	sep := strings.LastIndex(beforeRel, "-")
	if sep <= 0 {
		return pkgVer, ""
	}
	return beforeRel[:sep], beforeRel[sep+1:] + "-" + rel
}

// parseZypperUpdates parses "zypper --non-interactive --quiet list-updates" output.
func parseZypperUpdates(out string) []OSUpdateInfo {
	var updates []OSUpdateInfo
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, "|") {
			continue
		}
		cols := strings.Split(line, "|")
		if len(cols) < 5 {
			continue
		}
		status := strings.TrimSpace(cols[0])
		if status == "S" || status == "Status" || strings.HasPrefix(status, "-") {
			continue
		}
		repo := strings.TrimSpace(cols[1])
		name := strings.TrimSpace(cols[2])
		cur := strings.TrimSpace(cols[3])
		avail := strings.TrimSpace(cols[4])
		if name == "" {
			continue
		}
		updates = append(updates, OSUpdateInfo{
			ID:               name,
			Title:            name,
			CurrentVersion:   cur,
			AvailableVersion: avail,
			Category:         repo,
		})
	}
	return updates
}

func checkRebootRequired(ctx context.Context, manager string) bool {
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		return true
	}
	switch manager {
	case "dnf", "yum":
		if hasBinary("needs-restarting") {
			cmd := exec.CommandContext(ctx, "needs-restarting", "-r")
			cmd.Env = append(os.Environ(), linuxUpdateEnv()...)
			if err := cmd.Run(); err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
					return true
				}
			}
		}
	case "zypper":
		if hasBinary("zypper") {
			cmd := exec.CommandContext(ctx, "zypper", "--non-interactive", "needs-rebooting")
			cmd.Env = append(os.Environ(), linuxUpdateEnv()...)
			if err := cmd.Run(); err != nil {
				var exitErr *exec.ExitError
				if errors.As(err, &exitErr) && exitErr.ExitCode() == 102 {
					return true
				}
			}
		}
	}
	return false
}

// CheckOSUpdates checks for pending package upgrades via apt, dnf, yum, zypper, or apk.
func CheckOSUpdates(ctx context.Context, hostID string) OSUpdatesReport {
	rep := OSUpdatesReport{
		HostID:    hostID,
		OS:        runtime.GOOS,
		CheckedAt: time.Now().Unix(),
	}

	switch {
	case hasBinary("apt-get"):
		rep.Manager = "apt"
		rep.RebootRequired = checkRebootRequired(ctx, "apt")
		_, _, _ = runCommandCapture(ctx, "apt-get", []string{"-o", "DPkg::Lock::Timeout=60", "update", "-qq"}, aptUpdateEnv()...)
		out, err := runControlledOutput(ctx, "apt", []string{"list", "--upgradable"}, linuxUpdateEnv()...)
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

	case hasBinary("dnf"), hasBinary("yum"):
		mgr := "dnf"
		if !hasBinary("dnf") {
			mgr = "yum"
		}
		rep.Manager = mgr
		rep.RebootRequired = checkRebootRequired(ctx, mgr)
		out, err := runControlledOutput(ctx, mgr, []string{"check-update", "--quiet"}, linuxUpdateEnv()...)
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 100 {
				rep.Error = fmt.Sprintf("%s check-update failed: %v (%s)", mgr, err, TruncateOutput(out, 1024))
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

	case hasBinary("zypper"):
		rep.Manager = "zypper"
		rep.RebootRequired = checkRebootRequired(ctx, "zypper")
		out, err := runControlledOutput(ctx, "zypper", []string{"--non-interactive", "--quiet", "list-updates"}, linuxUpdateEnv()...)
		if err != nil {
			rep.Error = fmt.Sprintf("zypper list-updates failed: %v (%s)", err, TruncateOutput(out, 1024))
			return rep
		}
		rep.Updates = parseZypperUpdates(string(out))
		rep.Count = len(rep.Updates)
		return rep

	case hasBinary("apk"):
		rep.Manager = "apk"
		rep.RebootRequired = checkRebootRequired(ctx, "apk")
		_, _, _ = runCommandCapture(ctx, "apk", []string{"update"}, linuxUpdateEnv()...)
		out, err := runControlledOutput(ctx, "apk", []string{"version", "-l", "<"}, linuxUpdateEnv()...)
		if err != nil {
			rep.Error = fmt.Sprintf("apk version failed: %v (%s)", err, TruncateOutput(out, 1024))
			return rep
		}
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 3 || fields[0] == "Installed:" {
				continue
			}
			name, cur := parseAPKPackageName(fields[0])
			rep.Updates = append(rep.Updates, OSUpdateInfo{
				ID:               name,
				Title:            name,
				CurrentVersion:   cur,
				AvailableVersion: fields[2],
				Category:         "apk",
			})
		}
		rep.Count = len(rep.Updates)
		return rep

	default:
		rep.Error = "no supported Linux package manager (apt/dnf/yum/zypper/apk) found"
		return rep
	}
}

// ApplyOSUpdates upgrades all or specified validated packages on Linux.
func ApplyOSUpdates(ctx context.Context, packages []string) (string, error) {
	if os.Geteuid() != 0 {
		return "", fmt.Errorf("applying OS updates on Linux requires root privileges (euid=%d)", os.Geteuid())
	}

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
		env := aptUpdateEnv()
		_, updOut, updErr := runCommandCapture(ctx, "apt-get", []string{"-o", "DPkg::Lock::Timeout=60", "update", "-qq"}, env...)
		if updErr != nil {
			return updOut, fmt.Errorf("apt-get update failed: %v (%s)", updErr, updOut)
		}
		_, out, err := runCommandCapture(ctx, "apt-get", aptApplyArgs(validPkgs), env...)
		if err != nil {
			return out, fmt.Errorf("apt-get failed: %v (%s)", err, out)
		}
		return out, nil

	case hasBinary("dnf"), hasBinary("yum"):
		mgr := "dnf"
		subcmd := "upgrade"
		if !hasBinary("dnf") {
			mgr = "yum"
			subcmd = "update"
		}
		args := []string{subcmd, "-y"}
		if len(validPkgs) > 0 {
			args = append(args, validPkgs...)
		}
		_, out, err := runCommandCapture(ctx, mgr, args, linuxUpdateEnv()...)
		if err != nil {
			return out, fmt.Errorf("%s failed: %v (%s)", mgr, err, out)
		}
		return out, nil

	case hasBinary("zypper"):
		env := linuxUpdateEnv()
		_, refOut, refErr := runCommandCapture(ctx, "zypper", []string{"--non-interactive", "refresh"}, env...)
		if refErr != nil {
			return refOut, fmt.Errorf("zypper refresh failed: %v (%s)", refErr, refOut)
		}
		args := []string{"--non-interactive", "update", "-y"}
		if len(validPkgs) > 0 {
			args = append(args, validPkgs...)
		}
		_, out, err := runCommandCapture(ctx, "zypper", args, env...)
		if err != nil {
			return out, fmt.Errorf("zypper update failed: %v (%s)", err, out)
		}
		return out, nil

	case hasBinary("apk"):
		env := linuxUpdateEnv()
		_, updOut, updErr := runCommandCapture(ctx, "apk", []string{"update"}, env...)
		if updErr != nil {
			return updOut, fmt.Errorf("apk update failed: %v (%s)", updErr, updOut)
		}
		args := []string{"upgrade", "--no-cache"}
		if len(validPkgs) > 0 {
			args = append([]string{"add", "--upgrade", "--no-cache"}, validPkgs...)
		}
		_, out, err := runCommandCapture(ctx, "apk", args, env...)
		if err != nil {
			return out, fmt.Errorf("apk failed: %v (%s)", err, out)
		}
		return out, nil

	default:
		return "", fmt.Errorf("no supported Linux package manager (apt/dnf/yum/zypper/apk) found")
	}
}

func hasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
