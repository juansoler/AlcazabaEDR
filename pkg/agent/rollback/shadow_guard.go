package rollback

import "strings"

// DetectShadowCopyTamper identifies commands attempting to destroy OS backups,
// Volume Shadow Copies, or LVM/Btrfs/ZFS snapshots prior to ransomware encryption.
func DetectShadowCopyTamper(cmdLine string) (bool, string) {
	lower := strings.ToLower(strings.TrimSpace(cmdLine))
	if lower == "" {
		return false, ""
	}
	patterns := []struct {
		match  string
		reason string
	}{
		{"vssadmin delete shadows", "Windows VSS shadow copy deletion"},
		{"win32_shadowcopy", "PowerShell/WMI shadow copy manipulation"},
		{"wmic shadowcopy delete", "WMIC shadow copy deletion"},
		{"wbadmin delete catalog", "Windows Backup catalog deletion"},
		{"bcdedit /set {default} recoveryenabled no", "Windows recovery disabled"},
		{"recoveryenabled no", "Windows boot recovery disabled"},
		{"lvremove ", "Linux LVM snapshot/volume removal"},
		{"btrfs subvolume delete", "Linux Btrfs snapshot deletion"},
		{"zfs destroy", "ZFS snapshot/dataset destruction"},
		{"rm -rf /var/backups", "Linux system backups deletion"},
	}
	for _, p := range patterns {
		if strings.Contains(lower, p.match) {
			return true, p.reason
		}
	}
	return false, ""
}
