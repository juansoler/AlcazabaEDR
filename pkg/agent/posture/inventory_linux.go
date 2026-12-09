//go:build linux

package posture

import "os"

// CollectInventory reads installed Linux packages from dpkg or apk databases.
func CollectInventory() []PackageInfo {
	if raw, err := os.ReadFile("/var/lib/dpkg/status"); err == nil {
		return ParseDPKGStatus(string(raw))
	}
	if raw, err := os.ReadFile("/lib/apk/db/installed"); err == nil {
		return ParseAPKInstalled(string(raw))
	}
	return nil
}
