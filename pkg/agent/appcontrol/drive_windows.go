//go:build windows

package appcontrol

import (
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
)

const (
	driveRemovable = 2
	driveRemote    = 4
	driveCDROM     = 5
)

var (
	ntDeviceMapOnce sync.Once
	ntDeviceMap     map[string]string
)

func loadNTDeviceMap() map[string]string {
	ntDeviceMapOnce.Do(func() {
		m := make(map[string]string)
		buf := make([]uint16, 1024)
		for drive := 'A'; drive <= 'Z'; drive++ {
			dosName := string(drive) + ":"
			ptr, err := windows.UTF16PtrFromString(dosName)
			if err != nil {
				continue
			}
			n, err := windows.QueryDosDevice(ptr, &buf[0], uint32(len(buf)))
			if err != nil || n == 0 {
				continue
			}
			target := windows.UTF16ToString(buf[:n])
			if target != "" {
				m[strings.ToLower(target)] = dosName
			}
		}
		ntDeviceMap = m
	})
	return ntDeviceMap
}

// ResolveExecutablePath translates Windows NT kernel device paths
// (e.g. \Device\HarddiskVolume2\...) and \??\ prefixes into standard Win32 paths (C:\...).
func ResolveExecutablePath(path string) string {
	return TranslateNTDevicePath(path, loadNTDeviceMap())
}

// IsRemovableOrNetworkPath reports whether path resides on a USB/removable drive,
// CD/DVD drive, mapped network drive, or UNC share.
func IsRemovableOrNetworkPath(path string) bool {
	p := ResolveExecutablePath(strings.TrimSpace(path))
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
