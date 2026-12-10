//go:build windows

package sysmgmt

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"time"
)

const wuaCheckScript = `
$ErrorActionPreference = 'Stop'
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
$items = @()
foreach ($u in $result.Updates) {
  $kb = ''
  if ($u.KBArticleIDs.Count -gt 0) { $kb = 'KB' + $u.KBArticleIDs.Item(0) }
  else { $kb = $u.Identity.UpdateID }
  $cat = ''
  if ($u.Categories.Count -gt 0) { $cat = $u.Categories.Item(0).Name }
  $items += [PSCustomObject]@{
    id = $kb
    title = $u.Title
    category = $cat
    severity = [string]$u.MsrcSeverity
    reboot_required = [bool]$u.RebootRequired
  }
}
$sysInfo = New-Object -ComObject Microsoft.Update.SystemInfo
[PSCustomObject]@{
  reboot_required = [bool]$sysInfo.RebootRequired
  updates = $items
} | ConvertTo-Json -Depth 4 -Compress
`

// CheckOSUpdates queries the Windows Update Agent (WUA) COM API for pending updates.
func CheckOSUpdates(ctx context.Context, hostID string) OSUpdatesReport {
	rep := OSUpdatesReport{
		HostID:    hostID,
		OS:        runtime.GOOS,
		Manager:   "windows_update",
		CheckedAt: time.Now().Unix(),
	}

	out, err := runControlledCombinedOutput(ctx, "powershell.exe", []string{"-NoProfile", "-NonInteractive", "-Command", wuaCheckScript})
	if err != nil {
		rep.Error = fmt.Sprintf("windows update check failed: %v (%s)", err, TruncateOutput(out, 1024))
		return rep
	}

	var parsed struct {
		RebootRequired bool           `json:"reboot_required"`
		Updates        []OSUpdateInfo `json:"updates"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		rep.Error = fmt.Sprintf("parse windows update output: %v", err)
		return rep
	}
	rep.RebootRequired = parsed.RebootRequired
	rep.Updates = parsed.Updates
	rep.Count = len(parsed.Updates)
	return rep
}

// ApplyOSUpdates downloads and installs pending Windows updates (optionally filtered by validated KB IDs).
// Never forces an automatic reboot.
func ApplyOSUpdates(ctx context.Context, packages []string) (string, error) {
	filter := make([]string, 0, len(packages))
	for _, p := range packages {
		p = strings.ToUpper(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if !ValidateKBID(p) {
			return "", fmt.Errorf("invalid KB identifier %q", p)
		}
		filter = append(filter, "'"+p+"'")
	}

	kbFilterExpr := "@()"
	if len(filter) > 0 {
		kbFilterExpr = "@(" + strings.Join(filter, ",") + ")"
	}

	script := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$wanted = %s
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$searchRes = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
$toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $searchRes.Updates) {
  $kb = ''
  if ($u.KBArticleIDs.Count -gt 0) { $kb = 'KB' + $u.KBArticleIDs.Item(0) }
  if ($wanted.Count -eq 0 -or $wanted -contains $kb) {
    if (-not $u.EulaAccepted) { $u.AcceptEula() }
    [void]$toInstall.Add($u)
  }
}
if ($toInstall.Count -eq 0) {
  Write-Output "No matching pending updates to install."
  exit 0
}
$downloader = $session.CreateUpdateDownloader()
$downloader.Updates = $toInstall
[void]$downloader.Download()
$installer = $session.CreateUpdateInstaller()
$installer.Updates = $toInstall
$res = $installer.Install()
Write-Output ("Installed " + $toInstall.Count + " update(s). ResultCode=" + $res.ResultCode + " RebootRequired=" + $res.RebootRequired)
`, kbFilterExpr)

	out, err := runControlledCombinedOutput(ctx, "powershell.exe", []string{"-NoProfile", "-NonInteractive", "-Command", script})
	msg := TruncateOutput(out, defaultOutputLimit)
	if err != nil {
		return msg, fmt.Errorf("apply windows updates failed: %v (%s)", err, msg)
	}
	return msg, nil
}
