//go:build windows

package appcontrol

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

const (
	driveRemovable = 2
	driveRemote    = 4
	driveCDROM     = 5
)

// IsRemovableOrNetworkPath reports whether path resides on a USB/removable drive,
// CD/DVD drive, mapped network drive, or UNC share.
func IsRemovableOrNetworkPath(path string) bool {
	p := strings.TrimSpace(path)
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, `\\`) {
		return true
	}
	vol := filepath.VolumeName(p)
	if len(vol) < 2 || vol[1] != ':' {
		return false
	}
	root, err := windows.UTF16PtrFromString(vol + `\`)
	if err != nil {
		return false
	}
	dt := windows.GetDriveType(root)
	return dt == driveRemovable || dt == driveRemote || dt == driveCDROM
}
