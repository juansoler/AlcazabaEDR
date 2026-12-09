//go:build windows

package posture

import (
	"fmt"
	"runtime"
	"time"

	"golang.org/x/sys/windows/registry"
)

// RunScan executes CIS-aligned Windows security posture checks via the Registry.
func RunScan(hostID string) PostureReport {
	checks := []CheckResult{
		checkWinDWORD(
			"CIS-WIN-UAC",
			"User Account Control (EnableLUA)",
			"access_control",
			registry.LOCAL_MACHINE,
			`SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`,
			"EnableLUA",
			1,
			"Enable UAC by setting EnableLUA=1 in Policies\\System.",
		),
		checkWinDWORD(
			"CIS-WIN-FW-DOMAIN",
			"Windows Firewall Domain Profile Enabled",
			"network",
			registry.LOCAL_MACHINE,
			`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile`,
			"EnableFirewall",
			1,
			"Enable Windows Defender Firewall for Domain profile.",
		),
		checkWinDWORD(
			"CIS-WIN-FW-PRIVATE",
			"Windows Firewall Private Profile Enabled",
			"network",
			registry.LOCAL_MACHINE,
			`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile`,
			"EnableFirewall",
			1,
			"Enable Windows Defender Firewall for Private profile.",
		),
		checkWinDWORD(
			"CIS-WIN-FW-PUBLIC",
			"Windows Firewall Public Profile Enabled",
			"network",
			registry.LOCAL_MACHINE,
			`SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`,
			"EnableFirewall",
			1,
			"Enable Windows Defender Firewall for Public profile.",
		),
		checkWinDefenderRTP(),
		checkWinSMBv1(),
		checkWinDWORD(
			"CIS-WIN-PS-SCRIPTBLOCK",
			"PowerShell ScriptBlock Logging Enabled",
			"auditing",
			registry.LOCAL_MACHINE,
			`SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`,
			"EnableScriptBlockLogging",
			1,
			"Enable PowerShell ScriptBlock Logging (Event ID 4104) via GPO or Registry.",
		),
		checkWinSysmon(),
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

func readRegDWORD(root registry.Key, path, valueName string) (uint64, bool) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(valueName)
	if err != nil {
		return 0, false
	}
	return v, true
}

func checkWinDWORD(id, title, cat string, root registry.Key, path, valueName string, want uint64, remediation string) CheckResult {
	v, ok := readRegDWORD(root, path, valueName)
	if !ok {
		return CheckResult{
			ID:          id,
			Title:       title,
			Category:    cat,
			Status:      "warn",
			Current:     "not configured",
			Expected:    fmt.Sprintf("%d", want),
			Remediation: remediation,
		}
	}
	status := "fail"
	if v == want {
		status = "pass"
	}
	return CheckResult{
		ID:          id,
		Title:       title,
		Category:    cat,
		Status:      status,
		Current:     fmt.Sprintf("%d", v),
		Expected:    fmt.Sprintf("%d", want),
		Remediation: remediation,
	}
}

func checkWinDefenderRTP() CheckResult {
	res := CheckResult{
		ID:          "CIS-WIN-DEFENDER-RTP",
		Title:       "Microsoft Defender Real-Time Protection",
		Category:    "endpoint_protection",
		Expected:    "DisableRealtimeMonitoring=0",
		Remediation: "Ensure Microsoft Defender Real-Time Protection is not disabled.",
	}
	if v, ok := readRegDWORD(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`, "DisableRealtimeMonitoring"); ok {
		if v == 1 {
			res.Status = "fail"
			res.Current = "disabled by policy (1)"
			return res
		}
		res.Status = "pass"
		res.Current = "enabled (0)"
		return res
	}
	if _, ok := readRegDWORD(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\WinDefend`, "Start"); ok {
		res.Status = "pass"
		res.Current = "WinDefend service present"
		return res
	}
	res.Status = "warn"
	res.Current = "unknown"
	return res
}

func checkWinSMBv1() CheckResult {
	res := CheckResult{
		ID:          "CIS-WIN-SMBV1",
		Title:       "SMBv1 Protocol Disabled",
		Category:    "network",
		Expected:    "SMB1=0",
		Remediation: "Disable SMBv1 in LanmanServer\\Parameters or Windows Features.",
	}
	v, ok := readRegDWORD(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`, "SMB1")
	if !ok {
		res.Status = "pass"
		res.Current = "not enabled"
		return res
	}
	if v == 0 {
		res.Status = "pass"
		res.Current = "0 (disabled)"
	} else {
		res.Status = "fail"
		res.Current = fmt.Sprintf("%d (enabled)", v)
	}
	return res
}

func checkWinSysmon() CheckResult {
	res := CheckResult{
		ID:          "CIS-WIN-SYSMON",
		Title:       "Sysmon Telemetry Service Installed",
		Category:    "auditing",
		Expected:    "Sysmon64/Sysmon service present",
		Remediation: "Install Sysinternals Sysmon for deep process, DNS, and registry telemetry.",
	}
	for _, svc := range []string{`SYSTEM\CurrentControlSet\Services\Sysmon64`, `SYSTEM\CurrentControlSet\Services\Sysmon`} {
		if _, ok := readRegDWORD(registry.LOCAL_MACHINE, svc, "Start"); ok {
			res.Status = "pass"
			res.Current = "installed"
			return res
		}
	}
	res.Status = "warn"
	res.Current = "not installed"
	return res
}
