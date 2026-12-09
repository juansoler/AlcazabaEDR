//go:build linux

package posture

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"
)

// RunScan executes CIS-aligned Linux security posture checks.
func RunScan(hostID string) PostureReport {
	checks := []CheckResult{
		checkSSHSetting("CIS-LNX-SSH-ROOT", "SSH PermitRootLogin Disabled", "permitrootlogin", "no",
			"Set PermitRootLogin no in /etc/ssh/sshd_config."),
		checkSSHSetting("CIS-LNX-SSH-PASSAUTH", "SSH PasswordAuthentication Disabled", "passwordauthentication", "no",
			"Use SSH key authentication and set PasswordAuthentication no."),
		checkShadowPerms(),
		checkSysctl("CIS-LNX-ASLR", "Kernel ASLR Enabled", "/proc/sys/kernel/randomize_va_space", 2,
			"Set kernel.randomize_va_space = 2 in /etc/sysctl.conf."),
		checkSysctl("CIS-LNX-IP-FORWARD", "IPv4 Forwarding Disabled", "/proc/sys/net/ipv4/ip_forward", 0,
			"Set net.ipv4.ip_forward = 0 unless this host is a router."),
		checkUIDZero(),
		checkLDPreload(),
		checkSysctl("CIS-LNX-SUID-DUMPABLE", "Core Dumps for SUID Binaries Disabled", "/proc/sys/fs/suid_dumpable", 0,
			"Set fs.suid_dumpable = 0 in /etc/sysctl.conf."),
	}

	score, passed, failed, warned := CalculateScore(checks)
	return PostureReport{
		HostID:    hostID,
		OS:        runtime.GOOS,
		Score:     score,
		Passed:    passed,
		Failed:    failed,
		Warned:    warned,
		Checks:    checks,
		ScannedAt: time.Now().Unix(),
	}
}

func checkSSHSetting(id, title, key, want, remediation string) CheckResult {
	res := CheckResult{
		ID:          id,
		Title:       title,
		Category:    "ssh",
		Expected:    want,
		Remediation: remediation,
	}
	raw, err := os.ReadFile("/etc/ssh/sshd_config")
	if err != nil {
		res.Status = "warn"
		res.Current = "sshd_config not readable"
		return res
	}
	cfg := ParseSSHDConfig(string(raw))
	val, ok := cfg[key]
	if !ok {
		res.Status = "warn"
		res.Current = "not explicitly set"
		return res
	}
	res.Current = val
	if val == want {
		res.Status = "pass"
	} else {
		res.Status = "fail"
	}
	return res
}

func checkShadowPerms() CheckResult {
	res := CheckResult{
		ID:          "CIS-LNX-SHADOW-PERMS",
		Title:       "/etc/shadow Permissions Restricted",
		Category:    "filesystem",
		Expected:    "<= 0640",
		Remediation: "Run chmod 0640 /etc/shadow (or 0600).",
	}
	info, err := os.Stat("/etc/shadow")
	if err != nil {
		res.Status = "warn"
		res.Current = err.Error()
		return res
	}
	perm := info.Mode().Perm()
	res.Current = fmt.Sprintf("%04o", perm)
	if perm&0o137 == 0 {
		res.Status = "pass"
	} else {
		res.Status = "fail"
	}
	return res
}

func checkSysctl(id, title, path string, want int, remediation string) CheckResult {
	res := CheckResult{
		ID:          id,
		Title:       title,
		Category:    "kernel",
		Expected:    fmt.Sprintf("%d", want),
		Remediation: remediation,
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		res.Status = "warn"
		res.Current = "unreadable"
		return res
	}
	val, ok := ParseSysctlInt(string(raw))
	if !ok {
		res.Status = "warn"
		res.Current = strings.TrimSpace(string(raw))
		return res
	}
	res.Current = fmt.Sprintf("%d", val)
	if val == want {
		res.Status = "pass"
	} else {
		res.Status = "fail"
	}
	return res
}

func checkUIDZero() CheckResult {
	res := CheckResult{
		ID:          "CIS-LNX-UID0",
		Title:       "Only root Has UID 0",
		Category:    "accounts",
		Expected:    "root",
		Remediation: "Remove or reassign UID 0 from non-root accounts in /etc/passwd.",
	}
	raw, err := os.ReadFile("/etc/passwd")
	if err != nil {
		res.Status = "warn"
		res.Current = "unreadable"
		return res
	}
	users := FindUIDZeroUsers(string(raw))
	res.Current = strings.Join(users, ",")
	if len(users) == 1 && users[0] == "root" {
		res.Status = "pass"
	} else {
		res.Status = "fail"
	}
	return res
}

func checkLDPreload() CheckResult {
	res := CheckResult{
		ID:          "CIS-LNX-LDPRELOAD",
		Title:       "No Unauthorized /etc/ld.so.preload",
		Category:    "integrity",
		Expected:    "absent or empty",
		Remediation: "Inspect /etc/ld.so.preload for rootkit or library injection.",
	}
	raw, err := os.ReadFile("/etc/ld.so.preload")
	if os.IsNotExist(err) {
		res.Status = "pass"
		res.Current = "absent"
		return res
	}
	if err != nil {
		res.Status = "warn"
		res.Current = err.Error()
		return res
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		res.Status = "pass"
		res.Current = "empty"
	} else {
		res.Status = "fail"
		res.Current = trimmed
	}
	return res
}
